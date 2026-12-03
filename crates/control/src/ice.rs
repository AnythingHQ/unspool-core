use super::*;
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use unspool_proto::{
    ice::{IceConfig, IceServer, MAX_URLS, turn_url},
    quality::Report,
};

pub(super) const TTL: i64 = 3600;
const MIN_SECRET: usize = 32;

pub(super) struct Turn {
    urls: Vec<String>,
    secret: Vec<u8>,
}

impl Turn {
    pub fn parse(urls: &str, secret: &str) -> std::result::Result<Self, &'static str> {
        let urls: Vec<String> = urls.split(',').map(|url| url.trim().to_owned()).collect();
        if urls.is_empty() || urls.len() > MAX_URLS || !urls.iter().all(|url| turn_url(url)) {
            return Err(
                "UNSPOOL_TURN_URLS must hold one to four comma-separated turn: or turns: URLs",
            );
        }
        if secret.len() < MIN_SECRET {
            return Err("UNSPOOL_TURN_SECRET must be at least 32 characters");
        }
        Ok(Self {
            urls,
            secret: secret.as_bytes().to_vec(),
        })
    }

    pub fn from_env() -> std::result::Result<Option<Self>, Box<dyn std::error::Error>> {
        match (
            std::env::var("UNSPOOL_TURN_URLS").ok(),
            std::env::var("UNSPOOL_TURN_SECRET").ok(),
        ) {
            (None, None) => Ok(None),
            (Some(urls), Some(secret)) => Ok(Some(Self::parse(&urls, &secret)?)),
            _ => Err("Set both UNSPOOL_TURN_URLS and UNSPOOL_TURN_SECRET".into()),
        }
    }

    pub fn credentials(&self, device: &str, expires: i64) -> (String, String) {
        let username = format!("{expires}:{}", &digest(format!("turn:{device}"))[..16]);
        let mut mac =
            Hmac::<Sha1>::new_from_slice(&self.secret).expect("HMAC takes any key length");
        mac.update(username.as_bytes());
        (username, STANDARD.encode(mac.finalize().into_bytes()))
    }
}

pub(super) async fn config(State(app): State<App>, headers: HeaderMap) -> Result<Json<IceConfig>> {
    let (device, _) = auth::active_device(&app, &headers).await?;
    let paired = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM pairs WHERE (mac=$1 OR phone=$1) AND active AND NOT revoked)",
    )
    .bind(&device)
    .fetch_one(&app.0.db)
    .await?;
    if !paired {
        return Err(MISSING);
    }
    let mut ice_servers = Vec::new();
    if let Some(stun) = &app.0.stun {
        ice_servers.push(IceServer {
            urls: vec![stun.clone()],
            username: None,
            credential: None,
        });
    }
    if let Some(turn) = &app.0.turn {
        let (username, credential) = turn.credentials(&device, now() + TTL);
        ice_servers.push(IceServer {
            urls: turn.urls.clone(),
            username: Some(username),
            credential: Some(credential),
        });
    }
    Ok(Json(IceConfig {
        ice_servers,
        ttl: TTL,
        relay: app.0.turn.is_some(),
    }))
}

pub(super) async fn report(
    State(app): State<App>,
    headers: HeaderMap,
    Json(report): Json<Report>,
) -> Result<StatusCode> {
    auth::active_device(&app, &headers).await?;
    if !report.valid() {
        return Err(BAD);
    }
    tracing::info!(
        outcome = ?report.outcome,
        path = ?report.path,
        setup_ms = report.setup_ms,
        relay_enabled = app.0.turn.is_some(),
        "connection"
    );
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "north-secret-0123456789abcdef0123456789";

    #[test]
    fn credentials_match_the_coturn_rest_scheme() {
        let turn = Turn::parse("turn:t.example:3478", SECRET).unwrap();
        let (username, credential) = turn.credentials("device", 1_800_003_600);
        let (expiry, user) = username.split_once(':').unwrap();
        assert_eq!(expiry, "1800003600");
        assert_eq!(user.len(), 16);
        let reference = Turn::parse("turn:t.example", SECRET).unwrap();
        assert_eq!(reference.credentials("device", 1_800_003_600).1, credential);
    }

    #[test]
    fn credential_equals_an_independent_hmac_sha1() {
        let turn = Turn::parse("turn:t.example", SECRET).unwrap();
        let mut mac = Hmac::<Sha1>::new_from_slice(SECRET.as_bytes()).unwrap();
        mac.update(b"1800003600:abcdef0123456789");
        assert_eq!(
            STANDARD.encode(mac.finalize().into_bytes()),
            "sCLGiIoC5H23S0MLe4V/KZG5/aA="
        );
        let (username, _) = turn.credentials("device", 1_800_003_600);
        assert!(username.starts_with("1800003600:"));
    }

    #[test]
    fn usernames_are_unlinkable_to_signaling_ids_but_stable_per_device() {
        let turn = Turn::parse("turn:t.example", SECRET).unwrap();
        let (first, _) = turn.credentials("device", 5);
        assert_eq!(first, turn.credentials("device", 5).0);
        assert_ne!(first, turn.credentials("other", 5).0);
        assert!(!first.contains("device"));
    }

    #[test]
    fn configuration_is_validated() {
        assert!(Turn::parse("turn:a,turns:b:5349", SECRET).is_ok());
        for urls in [
            "",
            "stun:a",
            "turn:a,,turn:b",
            "turn:a b",
            "turn:a,turn:b,turn:c,turn:d,turn:e",
        ] {
            assert!(Turn::parse(urls, SECRET).is_err(), "{urls}");
        }
        assert!(Turn::parse("turn:a", "short").is_err());
    }
}
