use super::*;
use axum::{body::Bytes, http::HeaderMap};
use serde::Deserialize;
use unspool_proto::{device, nostr};

#[derive(Deserialize)]
pub(super) struct Nonce {
    pub nonce: String,
}

pub(super) async fn challenge(State(app): State<App>) -> Result<Json<serde_json::Value>> {
    let nonce = random(32);
    sqlx::query("INSERT INTO challenges VALUES ($1, $2)")
        .bind(digest(&nonce))
        .bind(now() + 90)
        .execute(&app.0.db)
        .await?;
    Ok(Json(json!({"nonce": nonce})))
}

pub(super) async fn consume(app: &App, nonce: &str) -> Result<()> {
    if !is_hex(nonce, 32) {
        return Err(AUTH);
    }
    let removed = sqlx::query("DELETE FROM challenges WHERE nonce_hash = $1 AND expires >= $2")
        .bind(digest(nonce))
        .bind(now())
        .execute(&app.0.db)
        .await?
        .rows_affected();
    if removed == 1 { Ok(()) } else { Err(AUTH) }
}

#[derive(Deserialize)]
pub(super) struct Login {
    public_key: String,
    nonce: String,
    signature: String,
    agreement_key: Option<String>,
    agreement_signature: Option<String>,
}

pub(super) async fn device(
    State(app): State<App>,
    Json(input): Json<Login>,
) -> Result<impl IntoResponse> {
    let signed = device::login_message(&app.0.origin, &input.nonce);
    if !device::verify(&input.public_key, &signed, &input.signature) {
        return Err(AUTH);
    }
    let agreement = match (&input.agreement_key, &input.agreement_signature) {
        (None, None) => None,
        (Some(key), Some(signature))
            if seal::valid_agreement_key(key)
                && device::verify(
                    &input.public_key,
                    &device::agreement_message(key),
                    signature,
                ) =>
        {
            Some(key.clone())
        }
        _ => return Err(AUTH),
    };
    consume(&app, &input.nonce).await?;
    let device = device::id(&input.public_key).ok_or(BAD)?;
    sqlx::query(
        "INSERT INTO devices (id, public_key, agreement_key) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO UPDATE SET agreement_key = COALESCE(devices.agreement_key, EXCLUDED.agreement_key)",
    )
    .bind(&device)
    .bind(&input.public_key)
    .bind(&agreement)
    .execute(&app.0.db)
    .await?;
    let token = random(32);
    sqlx::query("INSERT INTO sessions VALUES ($1, $2, $3)")
        .bind(digest(&token))
        .bind(&device)
        .bind(now() + 3600)
        .execute(&app.0.db)
        .await?;
    let secure = if app.0.origin.starts_with("https:") {
        "; Secure"
    } else {
        ""
    };
    Ok((
        [(
            header::SET_COOKIE,
            format!(
                "unspool_device={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600{secure}"
            ),
        )],
        Json(json!({"id": device})),
    ))
}

pub(super) fn read_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Result<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|raw| raw.split(';'))
        .filter_map(|item| item.trim().split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
        .filter(|value| is_hex(value, 32))
        .ok_or(AUTH)
}

pub(super) async fn active_device(app: &App, headers: &HeaderMap) -> Result<(String, String)> {
    let token = read_cookie(headers, "unspool_device")?;
    let token = digest(token);
    let device = sqlx::query_scalar::<_, String>(
        "SELECT device FROM sessions WHERE token_hash = $1 AND expires > $2",
    )
    .bind(&token)
    .bind(now())
    .fetch_optional(&app.0.db)
    .await?
    .ok_or(AUTH)?;
    Ok((device, token))
}

pub(super) async fn root(
    app: &App,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Result<String> {
    let header = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or(AUTH)?;
    let url = format!("{}{path}", app.0.origin);
    let root = nostr::verify(header, &url, body, now()).ok_or(AUTH)?;
    let body: Nonce = serde_json::from_slice(body).map_err(|_| BAD)?;
    consume(app, &body.nonce).await?;
    Ok(root)
}

pub(super) async fn account(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Json<serde_json::Value>> {
    active_device(&app, &headers).await?;
    let root = root(&app, &headers, "/v1/auth/account", &body).await?;
    sqlx::query("INSERT INTO accounts VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&root)
        .execute(&app.0.db)
        .await?;
    Ok(Json(json!({"root": root})))
}
