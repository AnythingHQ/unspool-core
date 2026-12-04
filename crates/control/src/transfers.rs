use super::*;
use axum::{body::Bytes, extract::Path, http::HeaderMap};
use serde::{Deserialize, Serialize};
use unspool_proto::{
    device,
    seal::{self, Envelope, MAX_PAYLOAD, Route, TTL_SECONDS},
    signal::ServerMessage,
};

const UNAVAILABLE: Error = Error(StatusCode::SERVICE_UNAVAILABLE, "Mailbox is unavailable");
const FULL: Error = Error(StatusCode::PAYLOAD_TOO_LARGE, "Mailbox is full");
const INTERNAL: Error = Error(
    StatusCode::INTERNAL_SERVER_ERROR,
    "Service temporarily unavailable",
);
const SETTLED_RETENTION: i64 = 86_400;

#[derive(sqlx::FromRow, Serialize)]
pub(super) struct Transfer {
    id: String,
    pair: String,
    sender: String,
    receiver: String,
    payload: String,
    signature: String,
    bytes: i64,
    chunks: i32,
    state: String,
    receipt: Option<String>,
    created_at: i64,
    expires: i64,
}

#[derive(Serialize)]
pub(super) struct Detail {
    #[serde(flatten)]
    transfer: Transfer,
    received: Vec<i32>,
}

fn mailbox(app: &App) -> Result<&mailbox::Mailbox> {
    app.0.mailbox.as_ref().ok_or(UNAVAILABLE)
}

async fn participant(app: &App, headers: &HeaderMap, id: &str) -> Result<(String, Transfer)> {
    let (device, _) = auth::active_device(app, headers).await?;
    if !is_hex(id, 16) {
        return Err(MISSING);
    }
    let transfer = sqlx::query_as::<_, Transfer>("SELECT * FROM transfers WHERE id=$1")
        .bind(id)
        .fetch_optional(&app.0.db)
        .await?
        .ok_or(MISSING)?;
    if device != transfer.sender && device != transfer.receiver {
        return Err(MISSING);
    }
    Ok((device, transfer))
}

async fn key_of(app: &App, device: &str) -> Result<String> {
    Ok(
        sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id=$1")
            .bind(device)
            .fetch_one(&app.0.db)
            .await?,
    )
}

#[derive(Deserialize)]
pub(super) struct Create {
    payload: String,
    signature: String,
}

pub(super) async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Create>,
) -> Result<Json<serde_json::Value>> {
    let mailbox = mailbox(&app)?;
    let (sender, _) = auth::active_device(&app, &headers).await?;
    if !is_hex(&input.signature, 64) || input.payload.len() > MAX_PAYLOAD {
        return Err(BAD);
    }
    let envelope = Envelope::decode(&input.payload).ok_or(BAD)?;
    let record = pairing::find(&app, &envelope.pair).await?;
    let receiver = record.peer(&sender)?.to_owned();
    if !record.active || record.revoked {
        return Err(MISSING);
    }
    let route = Route {
        pair: &record.id,
        from: &sender,
        to: &receiver,
    };
    if !envelope.matches(route, now() * 1000) || envelope.bytes > mailbox.max_bytes {
        return Err(BAD);
    }
    let key = key_of(&app, &sender).await?;
    if !device::verify(
        &key,
        &device::seal_message(&input.payload),
        &input.signature,
    ) {
        return Err(AUTH);
    }
    let mut transaction = app.0.db.begin().await?;
    sqlx::query("SELECT id FROM devices WHERE id=$1 FOR UPDATE")
        .bind(&receiver)
        .execute(&mut *transaction)
        .await?;
    let (used, pending): (i64, i64) = sqlx::query_as(
        "SELECT COALESCE(SUM(bytes), 0)::bigint, COUNT(*) FROM transfers WHERE receiver=$1 AND state IN ('uploading','ready') AND expires > $2",
    )
    .bind(&receiver)
    .bind(now())
    .fetch_one(&mut *transaction)
    .await?;
    if pending >= mailbox::MAX_PENDING || used as u64 + envelope.bytes > mailbox.quota_bytes {
        return Err(FULL);
    }
    let expires = now() + TTL_SECONDS;
    sqlx::query(
        "INSERT INTO transfers (id, pair, sender, receiver, payload, signature, bytes, chunks, state, created_at, expires) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'uploading',$9,$10)",
    )
    .bind(&envelope.id)
    .bind(&record.id)
    .bind(&sender)
    .bind(&receiver)
    .bind(&input.payload)
    .bind(&input.signature)
    .bind(envelope.bytes as i64)
    .bind(envelope.chunks as i32)
    .bind(now())
    .bind(expires)
    .execute(&mut *transaction)
    .await?;
    transaction.commit().await?;
    Ok(Json(json!({"id": envelope.id, "expires": expires})))
}

pub(super) async fn list(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let (device, _) = auth::active_device(&app, &headers).await?;
    let inbox = sqlx::query_as::<_, Transfer>(
        "SELECT * FROM transfers WHERE receiver=$1 AND state='ready' AND expires > $2 ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&device)
    .bind(now())
    .fetch_all(&app.0.db)
    .await?;
    let outbox = sqlx::query_as::<_, Transfer>(
        "SELECT * FROM transfers WHERE sender=$1 AND state <> 'cancelled' AND expires > $2 ORDER BY created_at DESC LIMIT 100",
    )
    .bind(&device)
    .bind(now())
    .fetch_all(&app.0.db)
    .await?;
    Ok(Json(json!({"inbox": inbox, "outbox": outbox})))
}

pub(super) async fn get(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Detail>> {
    let (_, transfer) = participant(&app, &headers, &id).await?;
    if transfer.state == "cancelled" {
        return Err(MISSING);
    }
    let received = sqlx::query_scalar::<_, i32>(
        "SELECT idx FROM transfer_chunks WHERE transfer=$1 ORDER BY idx",
    )
    .bind(&id)
    .fetch_all(&app.0.db)
    .await?;
    Ok(Json(Detail { transfer, received }))
}

pub(super) async fn put_chunk(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, index)): Path<(String, u32)>,
    body: Bytes,
) -> Result<StatusCode> {
    let mailbox = mailbox(&app)?;
    let (device, transfer) = participant(&app, &headers, &id).await?;
    if device != transfer.sender || transfer.expires <= now() {
        return Err(MISSING);
    }
    let expected =
        seal::chunk_len(transfer.bytes as u64, transfer.chunks as u32, index).ok_or(MISSING)?;
    let stored = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM transfer_chunks WHERE transfer=$1 AND idx=$2)",
    )
    .bind(&id)
    .bind(index as i32)
    .fetch_one(&app.0.db)
    .await?;
    if stored {
        return Ok(StatusCode::NO_CONTENT);
    }
    if transfer.state != "uploading" {
        return Err(CONFLICT);
    }
    if body.len() as u64 != expected {
        return Err(BAD);
    }
    if let Err(error) = mailbox.write(&transfer.pair, &id, index, &body).await {
        tracing::error!(%error, "mailbox write failed");
        return Err(INTERNAL);
    }
    sqlx::query("INSERT INTO transfer_chunks VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&id)
        .bind(index as i32)
        .execute(&app.0.db)
        .await?;
    let completed = sqlx::query(
        "UPDATE transfers SET state='ready' WHERE id=$1 AND state='uploading' AND (SELECT COUNT(*) FROM transfer_chunks WHERE transfer=$1) = chunks",
    )
    .bind(&id)
    .execute(&app.0.db)
    .await?
    .rows_affected();
    if completed == 1 {
        signal::notify(
            &app,
            &transfer.receiver,
            ServerMessage::Transfer {
                pair: transfer.pair,
                id,
            },
        )
        .await;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn get_chunk(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, index)): Path<(String, u32)>,
) -> Result<Response> {
    let mailbox = mailbox(&app)?;
    let (device, transfer) = participant(&app, &headers, &id).await?;
    if device != transfer.receiver
        || transfer.expires <= now()
        || !matches!(transfer.state.as_str(), "uploading" | "ready")
    {
        return Err(MISSING);
    }
    let stored = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM transfer_chunks WHERE transfer=$1 AND idx=$2)",
    )
    .bind(&id)
    .bind(index as i32)
    .fetch_one(&app.0.db)
    .await?;
    if !stored {
        return Err(MISSING);
    }
    let data = mailbox
        .read(&transfer.pair, &id, index)
        .await
        .map_err(|_| MISSING)?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data).into_response())
}

#[derive(Deserialize)]
pub(super) struct Receipt {
    accepted: bool,
    signature: String,
}

pub(super) async fn receipt(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Receipt>,
) -> Result<StatusCode> {
    let mailbox = mailbox(&app)?;
    let (device, transfer) = participant(&app, &headers, &id).await?;
    if device != transfer.receiver {
        return Err(MISSING);
    }
    let key = key_of(&app, &device).await?;
    if !device::verify(
        &key,
        &device::receipt_message(&id, input.accepted),
        &input.signature,
    ) {
        return Err(AUTH);
    }
    let settled = sqlx::query(
        "UPDATE transfers SET state=$2, receipt=$3, expires=$4 WHERE id=$1 AND state='ready' AND expires > $5",
    )
    .bind(&id)
    .bind(if input.accepted { "delivered" } else { "failed" })
    .bind(&input.signature)
    .bind(now() + SETTLED_RETENTION)
    .bind(now())
    .execute(&app.0.db)
    .await?
    .rows_affected();
    if settled != 1 {
        return Err(CONFLICT);
    }
    mailbox.remove_transfer(&transfer.pair, &id).await;
    signal::notify(
        &app,
        &transfer.sender,
        ServerMessage::Receipt {
            pair: transfer.pair,
            id,
        },
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn cancel(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let mailbox = mailbox(&app)?;
    let (device, transfer) = participant(&app, &headers, &id).await?;
    if device != transfer.sender {
        return Err(MISSING);
    }
    let cancelled = sqlx::query(
        "UPDATE transfers SET state='cancelled', expires=$2 WHERE id=$1 AND state IN ('uploading','ready')",
    )
    .bind(&id)
    .bind(now() + 3600)
    .execute(&app.0.db)
    .await?
    .rows_affected();
    if cancelled != 1 {
        return Err(CONFLICT);
    }
    mailbox.remove_transfer(&transfer.pair, &id).await;
    signal::notify(
        &app,
        &transfer.receiver,
        ServerMessage::Cancelled {
            pair: transfer.pair,
            id,
        },
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}
