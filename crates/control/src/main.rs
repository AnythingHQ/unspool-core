mod auth;
mod ice;
mod limit;
mod mailbox;
mod pairing;
mod recovery;
mod signal;
#[cfg(test)]
mod tests;
mod transfers;

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, MatchedPath, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use rand::{RngCore, rngs::OsRng};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::{RwLock, watch};
use tower_http::{services::ServeDir, set_header::SetResponseHeaderLayer};
use unspool_proto::{digest, is_hex, seal};

#[derive(Clone)]
struct App(Arc<Config>);

struct Config {
    db: PgPool,
    origin: String,
    signal_origin: Option<String>,
    stun: Option<String>,
    turn: Option<ice::Turn>,
    mailbox: Option<mailbox::Mailbox>,
    google: Option<recovery::Google>,
    sockets: RwLock<HashMap<String, signal::Client>>,
    limiter: limit::Limiter,
    /// Read the client address from the last `X-Forwarded-For` entry (set by the TLS proxy).
    trust_proxy: bool,
    /// Flips to `true` on shutdown so open WebSockets close and graceful shutdown can finish.
    shutdown: watch::Sender<bool>,
}

impl Config {
    fn new(
        db: PgPool,
        origin: String,
        stun: Option<String>,
        google: Option<recovery::Google>,
        trust_proxy: bool,
    ) -> Self {
        Self {
            db,
            origin,
            signal_origin: None,
            stun,
            turn: None,
            mailbox: None,
            google,
            sockets: RwLock::new(HashMap::new()),
            limiter: limit::Limiter::default(),
            trust_proxy,
            shutdown: watch::channel(false).0,
        }
    }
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
const TOO_MANY: Error = Error(StatusCode::TOO_MANY_REQUESTS, "Too many requests");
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
        tracing::error!(%error, "database operation failed");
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
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn random(bytes: usize) -> String {
    let mut buffer = vec![0; bytes];
    OsRng.fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// The route pattern as registered (for example `/v1/signal`), never the raw URI, so logs and
/// limits cannot be influenced by path parameters or query strings.
fn route(req: &Request) -> &str {
    req.extensions()
        .get::<MatchedPath>()
        .map_or("", MatchedPath::as_str)
}

async fn origin_guard(State(app): State<App>, req: Request, next: Next) -> Response {
    let origin_matches = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        == Some(&app.0.origin);
    if (req.method() != Method::GET || route(&req) == "/v1/signal") && !origin_matches {
        return Error(StatusCode::FORBIDDEN, "Origin rejected").into_response();
    }
    next.run(req).await
}

const GENERAL: limit::Rate = limit::Rate {
    burst: 60.0,
    per_second: 2.0,
};
const BULK: limit::Rate = limit::Rate {
    burst: 120.0,
    per_second: 20.0,
};
/// Unauthenticated routes that write a row or start an OAuth flow.
const STRICT: limit::Rate = limit::Rate {
    burst: 10.0,
    per_second: 0.5,
};

fn client_address(app: &App, req: &Request) -> Option<IpAddr> {
    if app.0.trust_proxy {
        let forwarded = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.rsplit(',').next())
            .and_then(|value| value.trim().parse().ok());
        if forwarded.is_some() {
            return forwarded;
        }
    }
    req.extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.ip())
}

async fn throttle(State(app): State<App>, req: Request, next: Next) -> Response {
    let (class, rate) = match route(&req) {
        "/v1/auth/challenge"
        | "/v1/auth/device"
        | "/v1/recovery/start"
        | "/v1/recovery/callback" => ("strict", STRICT),
        "/v1/transfers/{id}/chunks/{index}" => ("bulk", BULK),
        _ => ("general", GENERAL),
    };
    let key = format!(
        "{class}:{}",
        client_address(&app, &req).map_or_else(|| "unknown".into(), limit::client_key)
    );
    match app.0.limiter.check(&key, rate, Instant::now()) {
        Ok(()) => next.run(req).await,
        Err(retry) => {
            let mut response = TOO_MANY.into_response();
            response
                .headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(retry));
            response
        }
    }
}

/// One line per request. Logs the route pattern only: URIs can carry OAuth codes and state.
async fn access_log(req: Request, next: Next) -> Response {
    let method = req.method().clone();
    let path = route(&req).to_owned();
    let started = Instant::now();
    let response = next.run(req).await;
    tracing::info!(
        %method,
        %path,
        status = response.status().as_u16(),
        elapsed_ms = started.elapsed().as_millis() as u64,
        "request"
    );
    response
}

async fn config(State(app): State<App>) -> Json<serde_json::Value> {
    let mut config = json!({
        "stun": app.0.stun,
        "turn": app.0.turn.is_some(),
        "mailbox": app.0.mailbox.is_some(),
        "google": app.0.google.is_some()
    });
    if let Some(origin) = &app.0.signal_origin {
        config["signal_origin"] = json!(origin);
    }
    Json(config)
}

async fn health(State(app): State<App>) -> Result<StatusCode> {
    sqlx::query("SELECT 1").execute(&app.0.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn expire(app: App) {
    let mut interval = tokio::time::interval(Duration::from_secs(60));
    let mut ticks = 0u32;
    loop {
        interval.tick().await;
        ticks = ticks.wrapping_add(1);
        mailbox::expire(&app).await;
        if ticks % 10 == 1 {
            mailbox::sweep(&app).await;
        }
        for query in [
            "DELETE FROM challenges WHERE expires < $1",
            "DELETE FROM sessions WHERE expires < $1",
            "DELETE FROM signal_tickets WHERE expires < $1",
            "DELETE FROM pairs WHERE (NOT active OR revoked) AND expires < $1",
            "DELETE FROM devices d WHERE d.created_at < ($1 - 7200)
             AND NOT EXISTS (SELECT 1 FROM sessions s WHERE s.device=d.id)
             AND NOT EXISTS (SELECT 1 FROM pairs p WHERE p.mac=d.id OR p.phone=d.id)",
            "DELETE FROM google_flows WHERE expires < $1",
            "DELETE FROM recovery_tickets WHERE expires < $1",
        ] {
            if let Err(error) = sqlx::query(query).bind(now()).execute(&app.0.db).await {
                tracing::error!(%error, query, "expiry cleanup failed");
            }
        }
        app.0
            .limiter
            .prune(Instant::now(), Duration::from_secs(600));
    }
}

fn validate_origin(origin: &str) -> std::result::Result<(), &'static str> {
    const MESSAGE: &str = "UNSPOOL_ORIGIN must be an HTTPS origin or HTTP loopback origin";
    let url = url::Url::parse(origin).map_err(|_| MESSAGE)?;
    if url.origin().ascii_serialization() != origin
        || (url.scheme() != "https" && !matches!(url.host_str(), Some("localhost" | "127.0.0.1")))
    {
        return Err(MESSAGE);
    }
    Ok(())
}

fn validate_stun(value: &str) -> std::result::Result<(), &'static str> {
    if !unspool_proto::ice::stun_url(value) {
        return Err("UNSPOOL_STUN must be one STUN URL");
    }
    Ok(())
}

fn content_security_policy(
    origin: &str,
) -> std::result::Result<HeaderValue, Box<dyn std::error::Error>> {
    let origin_connect = origin
        .replacen("https:", "wss:", 1)
        .replacen("http:", "ws:", 1);
    Ok(HeaderValue::from_str(&format!(
        "default-src 'self'; connect-src 'self' {origin_connect}; img-src 'self' data:; script-src 'self'; style-src 'self'; worker-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ))?)
}

fn api(app: &App) -> Router<App> {
    Router::new()
        .route("/config", get(config))
        .route("/health", get(health))
        .route("/ice", get(ice::config))
        .route("/transfers", get(transfers::list).post(transfers::create))
        .route(
            "/transfers/{id}",
            get(transfers::get).delete(transfers::cancel),
        )
        .route("/transfers/{id}/receipt", post(transfers::receipt))
        .route(
            "/transfers/{id}/chunks/{index}",
            put(transfers::put_chunk)
                .get(transfers::get_chunk)
                .layer(DefaultBodyLimit::max(seal::CHUNK + seal::TAG)),
        )
        .route("/connections", post(ice::report))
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
        .route("/signal-ticket", post(signal::issue_ticket))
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
        // Innermost first: origin check, then rate limit, then the access log around both.
        .route_layer(middleware::from_fn_with_state(app.clone(), origin_guard))
        .route_layer(middleware::from_fn_with_state(app.clone(), throttle))
        .route_layer(middleware::from_fn(access_log))
}

fn router(app: App, web: &str, csp: HeaderValue) -> Router {
    Router::new()
        .nest("/v1", api(&app))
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
            csp,
        ))
        .with_state(app)
}

async fn termination() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "unspool_control=info,warn".into()),
        )
        .init();
    let origin = std::env::var("UNSPOOL_ORIGIN").unwrap_or_else(|_| "http://localhost:8080".into());
    validate_origin(&origin)?;
    let signal_origin = std::env::var("UNSPOOL_SIGNAL_ORIGIN").ok();
    if let Some(value) = &signal_origin {
        validate_origin(value)
            .map_err(|_| "UNSPOOL_SIGNAL_ORIGIN must be an HTTPS origin or HTTP loopback origin")?;
    }
    let stun = std::env::var("UNSPOOL_STUN").ok();
    if let Some(value) = &stun {
        validate_stun(value)?;
    }
    let trust_proxy = matches!(
        std::env::var("UNSPOOL_TRUST_PROXY").as_deref(),
        Ok("1" | "true")
    );
    let csp = content_security_policy(&origin)?;
    let db = PgPoolOptions::new()
        .max_connections(10)
        .acquire_timeout(Duration::from_secs(5))
        .connect(&std::env::var("DATABASE_URL")?)
        .await?;
    sqlx::migrate!().run(&db).await?;
    let google = recovery::Google::from_env(&origin)?;
    let mut config = Config::new(db, origin, stun, google, trust_proxy);
    config.signal_origin = signal_origin;
    config.turn = ice::Turn::from_env()?;
    config.mailbox = mailbox::Mailbox::from_env()?;
    let relay = config.turn.is_some();
    let mailbox = config.mailbox.is_some();
    let app = App(Arc::new(config));
    tokio::spawn(expire(app.clone()));
    let web = std::env::var("UNSPOOL_WEB").unwrap_or_else(|_| "../../web/dist".into());
    let router = router(app.clone(), &web, csp);
    let bind = std::env::var("UNSPOOL_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, trust_proxy, relay, mailbox, "unspool listening");
    axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        termination().await;
        tracing::info!("shutting down");
        let _ = app.0.shutdown.send(true);
    })
    .await?;
    Ok(())
}
