use super::*;
use axum::{body::Bytes, extract::Query, http::HeaderMap, response::Redirect};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header, jwk::JwkSet};
use serde::Deserialize;

const DISABLED: Error = Error(
    StatusCode::SERVICE_UNAVAILABLE,
    "Google recovery is unavailable",
);
const ISSUER: &str = "https://accounts.google.com";

pub(super) struct Google {
    id: String,
    secret: String,
    callback: String,
    client: reqwest::Client,
}

impl Google {
    pub fn from_env(origin: &str) -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        match (
            std::env::var("GOOGLE_CLIENT_ID").ok(),
            std::env::var("GOOGLE_CLIENT_SECRET").ok(),
        ) {
            (None, None) => Ok(None),
            (Some(id), Some(secret)) if !id.is_empty() && !secret.is_empty() => Ok(Some(Self {
                id,
                secret,
                callback: format!("{origin}/v1/recovery/callback"),
                client: reqwest::Client::builder()
                    .timeout(Duration::from_secs(10))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?,
            })),
            _ => Err("Set both GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET".into()),
        }
    }
}

#[derive(Deserialize)]
pub(super) struct Link {
    ciphertext: String,
}

pub(super) async fn link(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response> {
    auth::active_device(&app, &headers).await?;
    let root = auth::root(&app, &headers, "/v1/recovery/link", &body).await?;
    let input: Link = serde_json::from_slice(&body).map_err(|_| BAD)?;
    if input.ciphertext.len() != 162
        || !input.ciphertext.starts_with("ncryptsec1")
        || !input
            .ciphertext
            .bytes()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
    {
        return Err(BAD);
    }
    sqlx::query("INSERT INTO accounts VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(&root)
        .execute(&app.0.db)
        .await?;
    begin(&app, Some(root), Some(input.ciphertext)).await
}

pub(super) async fn start(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    auth::active_device(&app, &headers).await?;
    begin(&app, None, None).await
}

fn cookie(app: &App, name: &str, value: &str, lifetime: u32, same_site: &str) -> String {
    let secure = if app.0.origin.starts_with("https:") {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; HttpOnly; Path=/v1/recovery; Max-Age={lifetime}; SameSite={same_site}{secure}"
    )
}

fn read_cookie<'a>(headers: &'a HeaderMap, key: &str) -> Result<&'a str> {
    headers
        .get(header::COOKIE)
        .and_then(|header| header.to_str().ok())
        .and_then(|raw| {
            raw.split(';')
                .filter_map(|item| item.trim().split_once('='))
                .find_map(|(name, value)| (name == key).then_some(value))
        })
        .filter(|value| hex_len(value, 32))
        .ok_or(AUTH)
}

async fn begin(app: &App, root: Option<String>, ciphertext: Option<String>) -> Result<Response> {
    let google = app.0.google.as_ref().ok_or(DISABLED)?;
    let state = random(32);
    let nonce = random(32);
    let verifier = random(32);
    sqlx::query("INSERT INTO google_flows VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(digest(&state))
        .bind(&verifier)
        .bind(&nonce)
        .bind(root)
        .bind(ciphertext)
        .bind(now() + 300)
        .execute(&app.0.db)
        .await?;
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier));
    let url = url::Url::parse_with_params(
        "https://accounts.google.com/o/oauth2/v2/auth",
        &[
            ("client_id", google.id.as_str()),
            ("redirect_uri", google.callback.as_str()),
            ("response_type", "code"),
            ("scope", "openid"),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
            ("prompt", "select_account"),
        ],
    )
    .map_err(|_| DISABLED)?;
    Ok((
        [(
            header::SET_COOKIE,
            cookie(app, "unspool_google_state", &state, 300, "Lax"),
        )],
        Json(json!({"url": url.as_str()})),
    )
        .into_response())
}

#[derive(Deserialize)]
pub(super) struct Callback {
    state: Option<String>,
    code: Option<String>,
}

#[derive(sqlx::FromRow)]
struct Flow {
    verifier: String,
    nonce: String,
    root: Option<String>,
    ciphertext: Option<String>,
}

#[derive(Deserialize)]
struct Token {
    id_token: String,
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    nonce: String,
    azp: Option<String>,
}

async fn finish(app: &App, headers: &HeaderMap, values: Callback) -> Result<Option<String>> {
    let google = app.0.google.as_ref().ok_or(DISABLED)?;
    let state = values.state.ok_or(AUTH)?;
    if read_cookie(headers, "unspool_google_state")? != state {
        return Err(AUTH);
    }
    let code = values.code.filter(|code| code.len() < 4096).ok_or(AUTH)?;
    let flow = sqlx::query_as::<_, Flow>("DELETE FROM google_flows WHERE state_hash=$1 AND expires > $2 RETURNING verifier, nonce, root, ciphertext")
        .bind(digest(state)).bind(now()).fetch_optional(&app.0.db).await?.ok_or(AUTH)?;
    let token = google
        .client
        .post("https://oauth2.googleapis.com/token")
        .form(&[
            ("code", code.as_str()),
            ("client_id", &google.id),
            ("client_secret", &google.secret),
            ("redirect_uri", &google.callback),
            ("grant_type", "authorization_code"),
            ("code_verifier", &flow.verifier),
        ])
        .send()
        .await
        .map_err(|_| DISABLED)?
        .error_for_status()
        .map_err(|_| AUTH)?
        .json::<Token>()
        .await
        .map_err(|_| AUTH)?;
    let header = decode_header(&token.id_token).map_err(|_| AUTH)?;
    if header.alg != Algorithm::RS256 {
        return Err(AUTH);
    }
    let kid = header.kid.ok_or(AUTH)?;
    let keys = google
        .client
        .get("https://www.googleapis.com/oauth2/v3/certs")
        .send()
        .await
        .map_err(|_| DISABLED)?
        .error_for_status()
        .map_err(|_| DISABLED)?
        .json::<JwkSet>()
        .await
        .map_err(|_| AUTH)?;
    let key = keys.find(&kid).ok_or(AUTH)?;
    let key = DecodingKey::from_jwk(key).map_err(|_| AUTH)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[&google.id]);
    validation.set_issuer(&[ISSUER, "accounts.google.com"]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    validation.leeway = 0;
    let claims = decode::<Claims>(&token.id_token, &key, &validation)
        .map_err(|_| AUTH)?
        .claims;
    if claims.nonce != flow.nonce
        || claims.sub.is_empty()
        || claims.sub.len() > 255
        || claims.azp.is_some_and(|value| value != google.id)
    {
        return Err(AUTH);
    }
    if let (Some(root), Some(ciphertext)) = (flow.root, flow.ciphertext) {
        let changed = sqlx::query("INSERT INTO recoveries VALUES ($1,$2,$3) ON CONFLICT (root) DO UPDATE SET ciphertext=$3 WHERE recoveries.subject=$1")
            .bind(claims.sub).bind(root).bind(ciphertext).execute(&app.0.db).await?.rows_affected();
        if changed != 1 {
            return Err(CONFLICT);
        }
        return Ok(None);
    }
    let root = sqlx::query_scalar::<_, String>("SELECT root FROM recoveries WHERE subject=$1")
        .bind(claims.sub)
        .fetch_optional(&app.0.db)
        .await?
        .ok_or(MISSING)?;
    let ticket = random(32);
    sqlx::query("INSERT INTO recovery_tickets VALUES ($1,$2,$3)")
        .bind(digest(&ticket))
        .bind(root)
        .bind(now() + 120)
        .execute(&app.0.db)
        .await?;
    Ok(Some(ticket))
}

pub(super) async fn callback(
    State(app): State<App>,
    headers: HeaderMap,
    Query(values): Query<Callback>,
) -> Response {
    let clear = cookie(&app, "unspool_google_state", "", 0, "Lax");
    let (ticket, target) = match finish(&app, &headers, values).await {
        Ok(Some(ticket)) => (Some(ticket), "/?view=send&recovery=unlock"),
        Ok(None) => (None, "/?view=send&recovery=linked"),
        Err(_) => (None, "/?view=send&recovery=failed"),
    };
    let mut response = Redirect::to(target).into_response();
    response
        .headers_mut()
        .append(header::SET_COOKIE, HeaderValue::from_str(&clear).unwrap());
    if let Some(ticket) = ticket {
        let ticket = cookie(&app, "unspool_recover", &ticket, 120, "Strict");
        response
            .headers_mut()
            .append(header::SET_COOKIE, HeaderValue::from_str(&ticket).unwrap());
    }
    response
}

pub(super) async fn backup(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    let ticket = read_cookie(&headers, "unspool_recover")?;
    let record = sqlx::query_as::<_, (String, String)>("DELETE FROM recovery_tickets t USING recoveries r WHERE t.token_hash=$1 AND t.expires > $2 AND t.root=r.root RETURNING r.root, r.ciphertext")
        .bind(digest(ticket)).bind(now()).fetch_optional(&app.0.db).await?.ok_or(MISSING)?;
    Ok(Json(json!({"root": record.0, "ciphertext": record.1})))
}

pub(super) async fn unlink(
    State(app): State<App>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode> {
    let root = auth::root(&app, &headers, "/v1/recovery/unlink", &body).await?;
    let mut transaction = app.0.db.begin().await?;
    for query in [
        "DELETE FROM recoveries WHERE root=$1",
        "DELETE FROM google_flows WHERE root=$1",
        "DELETE FROM recovery_tickets WHERE root=$1",
    ] {
        sqlx::query(query)
            .bind(&root)
            .execute(&mut *transaction)
            .await?;
    }
    transaction.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
