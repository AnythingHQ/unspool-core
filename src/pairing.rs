use super::*;
use axum::{body::Bytes, extract::Path, http::HeaderMap};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub(super) struct Claim {
    id: String,
    capability: String,
    mac: String,
    phone: String,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Transcript {
    version: u8,
    id: String,
    root: String,
    pub mac: String,
    pub phone: String,
    mac_key: String,
    phone_key: String,
    capability_hash: String,
    expires: i64,
}

#[derive(sqlx::FromRow, Serialize)]
pub(super) struct Pair {
    pub id: String,
    pub mac: String,
    pub phone: Option<String>,
    pub root: Option<String>,
    pub expires: i64,
    pub transcript: Option<String>,
    pub mac_signature: Option<String>,
    pub phone_signature: Option<String>,
    pub active: bool,
    pub revoked: bool,
}

pub(super) async fn find(app: &App, id: &str) -> Result<Pair> {
    if !hex_len(id, 16) {
        return Err(MISSING);
    }
    sqlx::query_as::<_, Pair>("SELECT * FROM pairs WHERE id = $1")
        .bind(id)
        .fetch_optional(&app.0.db)
        .await?
        .ok_or(MISSING)
}

impl Pair {
    pub fn peer(&self, device: &str) -> Result<&str> {
        match &self.phone {
            Some(phone) if device == phone => Ok(&self.mac),
            Some(phone) if device == self.mac => Ok(phone),
            _ => Err(MISSING),
        }
    }

    pub fn permits(&self, device: &str) -> bool {
        device == self.mac || self.phone.as_deref() == Some(device)
    }
}

pub(super) async fn create(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let (mac, _) = auth::active_device(&app, &headers).await?;
    let id = random(16);
    let capability = random(32);
    let expires = now() + 120;
    sqlx::query("INSERT INTO pairs (id, capability_hash, mac, expires) VALUES ($1, $2, $3, $4)")
        .bind(&id)
        .bind(digest(&capability))
        .bind(&mac)
        .bind(expires)
        .execute(&app.0.db)
        .await?;
    Ok(Json(
        json!({ "id": id, "capability": capability, "mac": mac, "expires": expires }),
    ))
}

pub(super) async fn claim(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<Pair>> {
    let (phone, _) = auth::active_device(&app, &headers).await?;
    let root = auth::root(&app, &headers, "/v1/pairs/claim", &body).await?;
    let input: Claim = serde_json::from_slice(&body).map_err(|_| BAD)?;
    if phone != input.phone || phone == input.mac || !hex_len(&input.capability, 32) {
        return Err(BAD);
    }
    let pair = find(&app, &input.id).await?;
    if pair.mac != input.mac || pair.revoked || pair.expires < now() {
        return Err(MISSING);
    }
    let mac_key = sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id = $1")
        .bind(&pair.mac)
        .fetch_one(&app.0.db)
        .await?;
    let phone_key = sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id = $1")
        .bind(&phone)
        .fetch_one(&app.0.db)
        .await?;
    let capability_hash = digest(&input.capability);
    let transcript = serde_json::to_string(&Transcript {
        version: 1,
        id: pair.id,
        root: root.clone(),
        mac: pair.mac,
        phone: phone.clone(),
        mac_key,
        phone_key,
        capability_hash: capability_hash.clone(),
        expires: pair.expires,
    })
    .map_err(|_| BAD)?;
    let mut transaction = app.0.db.begin().await?;
    sqlx::query("INSERT INTO accounts VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&root)
        .execute(&mut *transaction)
        .await?;
    let changed = sqlx::query("UPDATE pairs SET phone=$1, root=$2, transcript=$3 WHERE id=$4 AND phone IS NULL AND capability_hash=$5 AND expires >= $6 AND NOT revoked")
        .bind(&phone).bind(&root).bind(transcript).bind(&input.id).bind(capability_hash).bind(now())
        .execute(&mut *transaction).await?.rows_affected();
    if changed == 0 {
        return Err(CONFLICT);
    }
    transaction.commit().await?;
    Ok(Json(find(&app, &input.id).await?))
}

pub(super) async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Vec<Pair>>> {
    let (device, _) = auth::active_device(&app, &headers).await?;
    let pairs = sqlx::query_as::<_, Pair>("SELECT * FROM pairs WHERE (mac=$1 OR phone=$1) AND active AND NOT revoked ORDER BY expires DESC LIMIT 100")
        .bind(device).fetch_all(&app.0.db).await?;
    Ok(Json(pairs))
}

pub(super) async fn get(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Pair>> {
    let (device, _) = auth::active_device(&app, &headers).await?;
    let pair = find(&app, &id).await?;
    if !pair.permits(&device) || pair.revoked || (!pair.active && pair.expires < now()) {
        return Err(MISSING);
    }
    Ok(Json(pair))
}

#[derive(Deserialize)]
pub(super) struct Approval {
    signature: String,
}

pub(super) async fn approve(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<Approval>,
) -> Result<Json<Pair>> {
    let (device, _) = auth::active_device(&app, &headers).await?;
    let pair = find(&app, &id).await?;
    if !pair.permits(&device) || pair.revoked || pair.expires < now() {
        return Err(MISSING);
    }
    let transcript = pair.transcript.ok_or(CONFLICT)?;
    let key = sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id = $1")
        .bind(&device)
        .fetch_one(&app.0.db)
        .await?;
    if !auth::valid_device_signature(
        &key,
        &format!("unspool pair v1\n{transcript}"),
        &input.signature,
    ) {
        return Err(AUTH);
    }
    let query = if device == pair.mac {
        "UPDATE pairs SET mac_signature=COALESCE(mac_signature,$1), active=(phone_signature IS NOT NULL) WHERE id=$2 AND NOT revoked AND expires >= $3"
    } else {
        "UPDATE pairs SET phone_signature=COALESCE(phone_signature,$1), active=(mac_signature IS NOT NULL) WHERE id=$2 AND NOT revoked AND expires >= $3"
    };
    sqlx::query(query)
        .bind(input.signature)
        .bind(&id)
        .bind(now())
        .execute(&app.0.db)
        .await?;
    Ok(Json(find(&app, &id).await?))
}
