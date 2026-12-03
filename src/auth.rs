use super::*;
use axum::{body::Bytes, http::HeaderMap};
use base64::{Engine, engine::general_purpose::STANDARD};
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use secp256k1::{Secp256k1, XOnlyPublicKey, schnorr};
use serde::Deserialize;
use std::str::FromStr;

pub(super) fn valid_device_signature(key: &str, message: &str, signature: &str) -> bool {
    if !hex_len(key, 65) || !hex_len(signature, 64) {
        return false;
    }
    let (Ok(key), Ok(signature)) = (hex::decode(key), hex::decode(signature)) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_sec1_bytes(&key),
        Signature::from_slice(&signature),
    ) else {
        return false;
    };
    key.verify(message.as_bytes(), &signature).is_ok()
}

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
    if !hex_len(nonce, 32) {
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
}

pub(super) async fn device(
    State(app): State<App>,
    Json(input): Json<Login>,
) -> Result<impl IntoResponse> {
    let signed = format!("unspool device v1\n{}\n{}", app.0.origin, input.nonce);
    if !valid_device_signature(&input.public_key, &signed, &input.signature) {
        return Err(AUTH);
    }
    consume(&app, &input.nonce).await?;
    let device = digest(hex::decode(&input.public_key).map_err(|_| BAD)?);
    sqlx::query("INSERT INTO devices (id, public_key) VALUES ($1, $2) ON CONFLICT DO NOTHING")
        .bind(&device)
        .bind(input.public_key)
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
        .filter(|value| hex_len(value, 32))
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

#[derive(Deserialize)]
struct Event {
    id: String,
    pubkey: String,
    created_at: i64,
    kind: i64,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

pub(super) async fn root(
    app: &App,
    headers: &HeaderMap,
    path: &str,
    body: &[u8],
) -> Result<String> {
    let event = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Nostr "))
        .ok_or(AUTH)?;
    let decoded = STANDARD.decode(event).map_err(|_| AUTH)?;
    let event: Event = serde_json::from_slice(&decoded).map_err(|_| AUTH)?;
    let absolute = format!("{}{path}", app.0.origin);
    let required = [
        ["u".into(), absolute],
        ["method".into(), "POST".into()],
        ["payload".into(), digest(body)],
    ];
    if !hex_len(&event.pubkey, 32)
        || event.kind != 27235
        || event.created_at.abs_diff(now()) > 60
        || !event.content.is_empty()
        || event.tags.len() != required.len()
        || required
            .iter()
            .any(|tag| !event.tags.iter().any(|entry| entry == tag))
    {
        return Err(AUTH);
    }
    let canonical = serde_json::to_vec(&json!([
        0,
        event.pubkey,
        event.created_at,
        event.kind,
        event.tags,
        event.content
    ]))
    .map_err(|_| AUTH)?;
    let hash: [u8; 32] = Sha256::digest(canonical).into();
    if hex::encode(hash) != event.id {
        return Err(AUTH);
    }
    let public_key = XOnlyPublicKey::from_str(&event.pubkey).map_err(|_| AUTH)?;
    let signature = schnorr::Signature::from_str(&event.sig).map_err(|_| AUTH)?;
    Secp256k1::verification_only()
        .verify_schnorr(&signature, &hash, &public_key)
        .map_err(|_| AUTH)?;
    let body: Nonce = serde_json::from_slice(body).map_err(|_| BAD)?;
    consume(app, &body.nonce).await?;
    Ok(event.pubkey)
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
