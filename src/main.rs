use axum::{Router, http::StatusCode, routing::get};

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let bind = std::env::var("UNSPOOL_BIND").unwrap_or_else(|_| "127.0.0.1:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    let router = Router::new().route("/v1/health", get(|| async { StatusCode::NO_CONTENT }));
    axum::serve(listener, router).await?;
    Ok(())
}
