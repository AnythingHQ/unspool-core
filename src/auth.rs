use super::*;
use axum::http::HeaderMap;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde::Deserialize;

pub(super) fn valid_device_signature(key: &str, message: &str, signature: &str) -> bool {
    if !hex_len(key, 65) || !hex_len(signature, 64) {
        return false;
    }
    let Ok(key) = VerifyingKey::from_sec1_bytes(&hex::decode(key).unwrap()) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&hex::decode(signature).unwrap()) else {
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

pub(super) async fn active_device(app: &App, headers: &HeaderMap) -> Result<(String, String)> {
    let token = headers
        .get(header::COOKIE)
        .and_then(|text| text.to_str().ok())
        .and_then(|cookies| {
            cookies
                .split(';')
                .find_map(|item| item.trim().strip_prefix("unspool_device="))
        })
        .filter(|value| hex_len(value, 32))
        .ok_or(AUTH)?;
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
