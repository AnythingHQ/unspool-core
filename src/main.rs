mod auth;
mod pairing;
mod recovery;
mod signal;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::RwLock;
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};

#[derive(Clone)]
struct App(Arc<Config>);

struct Config {
    db: PgPool,
    origin: String,
    stun: Option<String>,
    google: Option<recovery::Google>,
    sockets: RwLock<HashMap<String, signal::Client>>,
}

#[derive(Debug)]
struct Error(StatusCode, &'static str);

type Result<T> = std::result::Result<T, Error>;

const BAD: Error = Error(StatusCode::BAD_REQUEST, "Invalid request");
const AUTH: Error = Error(StatusCode::UNAUTHORIZED, "Authentication failed");
const MISSING: Error = Error(
    StatusCode::NOT_FOUND,
    "This pairing or session is unavailable",
);
const CONFLICT: Error = Error(
    StatusCode::CONFLICT,
    "This action has already been completed or is unavailable",
);

impl From<sqlx::Error> for Error {
    fn from(error: sqlx::Error) -> Self {
        if error
            .as_database_error()
            .is_some_and(|db| db.is_unique_violation() || db.is_foreign_key_violation())
        {
            return CONFLICT;
        }
        eprintln!("Database operation failed");
        Self(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Service temporarily unavailable",
        )
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn random(bytes: usize) -> String {
    let mut buffer = vec![0; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn hex_len(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

async fn origin_guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let origin_matches = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        == Some(&app.0.origin);
    if (req.method() != Method::GET || req.uri().path() == "/v1/signal") && !origin_matches {
        return Error(StatusCode::FORBIDDEN, "Origin rejected").into_response();
    }
    next.run(req).await
}

async fn config(State(app): State<App>) -> Json<serde_json::Value> {
    Json(json!({"stun": app.0.stun, "google": app.0.google.is_some()}))
}

async fn health(State(app): State<App>) -> Result<StatusCode> {
    sqlx::query("SELECT 1").execute(&app.0.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn expire(app: App) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    loop {
        interval.tick().await;
        for query in [
            "DELETE FROM challenges WHERE expires < $1",
            "DELETE FROM sessions WHERE expires < $1",
            "DELETE FROM pairs WHERE (NOT active OR revoked) AND expires < $1",
            "DELETE FROM devices d WHERE d.created_at < ($1 - 7200)
             AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device=d.id)
             AND NOT EXISTS (SELECT 1 FROM pairs p WHERE p.mac=d.id OR p.phone=d.id)",
            "DELETE FROM google_flows WHERE expires < $1",
            "DELETE FROM recovery_tickets WHERE expires < $1",
        ] {
            if sqlx::query(query)
                .bind(now())
                .execute(&app.0.db)
                .await
                .is_err()
            {
                eprintln!("Expiry cleanup failed");
            }
        }
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let origin = std::env::var("UNSPOOL_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into());
    let url = url::Url::parse(&origin)?;
    if url.origin().ascii_serialization() != origin
        || (url.scheme() != "https" && !matches!(url.host_str(), Some("localhost" | "127.0.0.1")))
    {
        return Err("UNSPOOL_ORIGIN must be an HTTPS origin or HTTP loopback origin".into());
    }
    let stun = std::env::var("UNSPOOL_STUN").ok();
    if stun.as_ref().is_some_and(|value| {
        !(value.starts_with("stun:") || value.starts_with("stuns:"))
            || value
                .chars()
                .any(|character| character.is_whitespace() || character == ',')
    }) {
        return Err("UNSPOOL_STUN must be one STUN URL".into());
    }
    let origin_connect = origin
        .replacen("https:", "wss:", 1)
        .replacen("http:", "ws:", 1);
    let csp = format!(
        "default-src 'self'; connect-src 'self' {origin_connect}; img-src 'self' data:; script-src 'self'; style-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    );
    let db = PgPoolOptions::new()
        .max_connections(10)
        .connect(&std::env::var("DATABASE_URL")?)
        .await?;
    sqlx::migrate!().run(&db).await?;
    let google = recovery::Google::from_env(&origin)?;
    let app = App(Arc::new(Config {
        db,
        origin,
        stun,
        google,
        sockets: RwLock::new(HashMap::new()),
    }));
    tokio::spawn(expire(app.clone()));
    let api = Router::new()
        .route("/config", get(config))
        .route("/health", get(health))
        .route("/auth/challenge", post(auth::challenge))
        .route("/auth/device", post(auth::device))
        .route("/auth/account", post(auth::account))
        .route("/auth/delete-account", post(pairing::delete_account))
        .route("/pairs", get(pairing::list).post(pairing::create))
        .route("/pairs/claim", post(pairing::claim))
        .route("/pairs/{id}", get(pairing::get))
        .route("/pairs/{id}/approve", post(pairing::approve))
        .route("/pairs/{id}/revoke", post(pairing::revoke))
        .route("/pairs/revoke-account", post(pairing::revoke_account))
        .route("/pairs/account", post(pairing::list_account))
        .route("/signal", get(signal::upgrade))
        .route("/recovery/link", post(recovery::link))
        .route("/recovery/start", post(recovery::start))
        .route("/recovery/callback", get(recovery::callback))
        .route("/recovery/backup", post(recovery::backup))
        .route("/recovery/unlink", post(recovery::unlink))
        .fallback(|| async { MISSING })
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(SetResponseHeaderLayer::overriding(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        ))
        .route_layer(middleware::from_fn_with_state(app.clone(), origin_guard));
    let web = std::env::var("UNSPOOL_WEB").unwrap_or_else(|_| "../../web/dist".into());
    let router = Router::new()
        .nest("/v1", api)
        .fallback_service(ServeDir::new(web))
        .layer(SetResponseHeaderLayer::overriding(
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_str(&csp)?,
        ))
        .with_state(app);
    let bind = std::env::var("UNSPOOL_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    println!("Unspool listening on {bind}");
    axum::serve(listener, router).await?;
    Ok(())
}
