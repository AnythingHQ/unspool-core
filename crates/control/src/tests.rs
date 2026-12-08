//! Integration tests. Each `#[sqlx::test]` gets its own freshly migrated database, so these need a
//! reachable PostgreSQL named by `DATABASE_URL` (a role that may create databases).

use super::*;
use axum::{
    body::{Body, to_bytes},
    http::HeaderMap,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};
use tower::ServiceExt;
use unspool_proto::{
    device as wire, nostr as nostr_wire,
    pairing::Transcript,
    seal::{self, Envelope, Header, Manifest, Random},
};

const LOCAL: &str = "http://localhost:8080";

struct Harness {
    app: App,
    router: Router,
    dir: std::path::PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

const STUN: &str = "stun:stun.example:3478";
const TURN_URLS: &str = "turn:turn.example:3478?transport=udp,turns:turn.example:5349";
const TURN_SECRET: &str = "north-secret-0123456789abcdef0123456789";

impl Harness {
    fn new(db: PgPool, origin: &str) -> Self {
        Self::build(db, origin, false)
    }

    fn build(db: PgPool, origin: &str, relay: bool) -> Self {
        Self::build_with_signal_origin(db, origin, relay, None)
    }

    fn build_with_signal_origin(
        db: PgPool,
        origin: &str,
        relay: bool,
        signal_origin: Option<String>,
    ) -> Self {
        let stun = relay.then(|| STUN.to_owned());
        let dir = std::env::temp_dir().join(format!("unspool-test-{}", random(8)));
        let mut config = Config::new(db, origin.into(), stun, None, false);
        config.signal_origin = signal_origin;
        config.mailbox = Some(mailbox::Mailbox::new(dir.clone(), 4 << 20, 6 << 20).unwrap());
        if relay {
            config.turn = Some(ice::Turn::parse(TURN_URLS, TURN_SECRET).unwrap());
        }
        let app = App(Arc::new(config));
        let router = router(
            app.clone(),
            "/nonexistent",
            content_security_policy(origin).unwrap(),
        );
        Self { app, router, dir }
    }

    fn call(&self, method: &'static str, path: &str) -> Call<'_> {
        Call {
            harness: self,
            method,
            path: path.into(),
            ip: [10, 0, 0, 1].into(),
            cookie: None,
            auth: None,
            origin: Some(self.app.0.origin.clone()),
            body: Vec::new(),
        }
    }

    fn origin(&self) -> &str {
        &self.app.0.origin
    }
}

struct Call<'a> {
    harness: &'a Harness,
    method: &'static str,
    path: String,
    ip: IpAddr,
    cookie: Option<String>,
    auth: Option<String>,
    origin: Option<String>,
    body: Vec<u8>,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    json: Value,
    bytes: Vec<u8>,
}

impl Call<'_> {
    fn from(mut self, ip: [u8; 4]) -> Self {
        self.ip = ip.into();
        self
    }
    fn session(mut self, device: &Device) -> Self {
        self.cookie = Some(device.cookie.clone());
        self.ip = device.ip;
        self
    }
    fn auth(mut self, value: String) -> Self {
        self.auth = Some(value);
        self
    }
    fn origin(mut self, origin: Option<&str>) -> Self {
        self.origin = origin.map(str::to_owned);
        self
    }
    fn json(mut self, value: &Value) -> Self {
        self.body = serde_json::to_vec(value).unwrap();
        self
    }
    fn raw(mut self, body: &[u8]) -> Self {
        self.body = body.to_vec();
        self
    }

    async fn send(self) -> Reply {
        let mut builder = axum::http::Request::builder()
            .method(self.method)
            .uri(&self.path)
            .header(header::CONTENT_TYPE, "application/json");
        if let Some(origin) = &self.origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        if let Some(cookie) = &self.cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(auth) = &self.auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        let mut request = builder.body(Body::from(self.body)).unwrap();
        request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(self.ip, 40000)));
        let response = self.harness.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = to_bytes(response.into_body(), 4 << 20).await.unwrap();
        Reply {
            status,
            headers,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            bytes: bytes.to_vec(),
        }
    }
}

struct Device {
    secret: Vec<u8>,
    agree: Vec<u8>,
    id: String,
    cookie: String,
    ip: IpAddr,
}

impl Device {
    fn sign(&self, message: &str) -> String {
        sign(&self.secret, message)
    }
}

fn secret() -> Vec<u8> {
    hex::decode(random(32)).unwrap()
}

fn sign(secret: &[u8], message: &str) -> String {
    wire::sign(secret, message).unwrap()
}

fn public_hex(secret: &[u8]) -> String {
    wire::public_key(secret).unwrap()
}

async fn challenge(harness: &Harness, ip: IpAddr) -> String {
    let mut call = harness.call("POST", "/v1/auth/challenge");
    call.ip = ip;
    let reply = call.send().await;
    assert_eq!(reply.status, StatusCode::OK);
    reply.json["nonce"].as_str().unwrap().to_owned()
}

async fn login(harness: &Harness, ip: [u8; 4]) -> Device {
    let ip: IpAddr = ip.into();
    let secret = secret();
    let agree = self::secret();
    let agreement = seal::agreement_public(&agree).unwrap();
    let public = public_hex(&secret);
    let nonce = challenge(harness, ip).await;
    let signature = sign(&secret, &wire::login_message(harness.origin(), &nonce));
    let mut call = harness.call("POST", "/v1/auth/device").json(&json!({
        "public_key": public, "nonce": nonce, "signature": signature,
        "agreement_key": agreement,
        "agreement_signature": sign(&secret, &wire::agreement_message(&agreement)),
    }));
    call.ip = ip;
    let reply = call.send().await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json);
    let set = reply.headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = set.split(';').next().unwrap().to_owned();
    Device {
        secret,
        agree,
        id: reply.json["id"].as_str().unwrap().to_owned(),
        cookie,
        ip,
    }
}

fn nostr(seed: u8, origin: &str, path: &str, signed_body: &[u8], created_at: i64) -> String {
    nostr_wire::authorization(
        &[seed; 32],
        &[0; 32],
        &format!("{origin}{path}"),
        signed_body,
        created_at,
    )
    .unwrap()
}

fn nostr_root(seed: u8) -> String {
    nostr_wire::public_key(&[seed; 32]).unwrap()
}

/// Performs a signed Nostr request from `device`, using a fresh challenge nonce.
async fn nostr_call(
    harness: &Harness,
    device: &Device,
    seed: u8,
    path: &str,
    mut body: Value,
) -> Reply {
    body["nonce"] = json!(challenge(harness, device.ip).await);
    let bytes = serde_json::to_vec(&body).unwrap();
    harness
        .call("POST", path)
        .session(device)
        .auth(nostr(seed, harness.origin(), path, &bytes, now()))
        .raw(&bytes)
        .send()
        .await
}

struct Paired {
    mac: Device,
    phone: Device,
    id: String,
}

async fn pair(harness: &Harness) -> Paired {
    let mac = login(harness, [10, 0, 1, 1]).await;
    let phone = login(harness, [10, 0, 1, 2]).await;
    let slot = harness.call("POST", "/v1/pairs").session(&mac).send().await;
    assert_eq!(slot.status, StatusCode::OK);
    let id = slot.json["id"].as_str().unwrap().to_owned();
    let claim = nostr_call(
        harness,
        &phone,
        7,
        "/v1/pairs/claim",
        json!({"id": id, "capability": slot.json["capability"], "mac": mac.id, "phone": phone.id}),
    )
    .await;
    assert_eq!(claim.status, StatusCode::OK, "{}", claim.json);
    assert_eq!(claim.json["active"], false);
    let transcript = claim.json["transcript"].as_str().unwrap();
    for device in [&mac, &phone] {
        let reply = harness
            .call("POST", &format!("/v1/pairs/{id}/approve"))
            .session(device)
            .json(&json!({"signature": device.sign(&format!("unspool pair v1\n{transcript}"))}))
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.json);
    }
    Paired { mac, phone, id }
}

#[sqlx::test]
async fn device_login_consumes_each_challenge_once(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let key = secret();
    let nonce = challenge(&harness, [10, 0, 0, 1].into()).await;
    let body = json!({
        "public_key": public_hex(&key), "nonce": nonce,
        "signature": sign(&key, &format!("unspool device v1\n{LOCAL}\n{nonce}")),
    });
    let first = harness
        .call("POST", "/v1/auth/device")
        .json(&body)
        .send()
        .await;
    assert_eq!(first.status, StatusCode::OK);
    let cookie = first.headers[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.contains("HttpOnly") && cookie.contains("SameSite=Strict"));
    let replay = harness
        .call("POST", "/v1/auth/device")
        .json(&body)
        .send()
        .await;
    assert_eq!(replay.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn device_login_rejects_signatures_for_another_origin_or_key(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let key = secret();
    let other = secret();
    let nonce = challenge(&harness, [10, 0, 0, 1].into()).await;
    for (signer, origin) in [(&key, "https://evil.example"), (&other, LOCAL)] {
        let body = json!({
            "public_key": public_hex(&key), "nonce": nonce,
            "signature": sign(signer, &format!("unspool device v1\n{origin}\n{nonce}")),
        });
        let reply = harness
            .call("POST", "/v1/auth/device")
            .json(&body)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    // Failed attempts must not burn the challenge: the real owner can still use it.
    let body = json!({
        "public_key": public_hex(&key), "nonce": nonce,
        "signature": sign(&key, &format!("unspool device v1\n{LOCAL}\n{nonce}")),
    });
    let reply = harness
        .call("POST", "/v1/auth/device")
        .json(&body)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test]
async fn expired_challenges_are_refused(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let key = secret();
    let nonce = challenge(&harness, [10, 0, 0, 1].into()).await;
    sqlx::query("UPDATE challenges SET expires = 0")
        .execute(&pool)
        .await
        .unwrap();
    let body = json!({
        "public_key": public_hex(&key), "nonce": nonce,
        "signature": sign(&key, &format!("unspool device v1\n{LOCAL}\n{nonce}")),
    });
    let reply = harness
        .call("POST", "/v1/auth/device")
        .json(&body)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

#[sqlx::test]
async fn state_changing_and_signaling_requests_need_the_exact_origin(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    for origin in [
        None,
        Some("https://evil.example"),
        Some("http://localhost:8081"),
    ] {
        let reply = harness
            .call("POST", "/v1/auth/challenge")
            .origin(origin)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    // The guard itself, not just the handler, must reject cross-origin WebSocket upgrades.
    let device = login(&harness, [10, 0, 0, 5]).await;
    let reply = harness
        .call("GET", "/v1/signal")
        .session(&device)
        .origin(Some("https://evil.example"))
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    // Plain reads stay origin-agnostic so health probes work.
    let reply = harness.call("GET", "/v1/health").origin(None).send().await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
}

#[sqlx::test]
async fn nostr_proofs_are_single_use_fresh_and_bound_to_the_body(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let device = login(&harness, [10, 0, 0, 2]).await;
    let path = "/v1/auth/account";

    let ok = nostr_call(&harness, &device, 3, path, json!({})).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.json["root"], nostr_root(3));

    // Replaying the identical signed request is rejected because its nonce is spent.
    let nonce = challenge(&harness, device.ip).await;
    let body = serde_json::to_vec(&json!({"nonce": nonce})).unwrap();
    let header = nostr(3, LOCAL, path, &body, now());
    for expected in [StatusCode::OK, StatusCode::UNAUTHORIZED] {
        let reply = harness
            .call("POST", path)
            .session(&device)
            .auth(header.clone())
            .raw(&body)
            .send()
            .await;
        assert_eq!(reply.status, expected);
    }

    // Stale, future, body-tampered, and wrong-route proofs.
    let nonce = challenge(&harness, device.ip).await;
    let body = serde_json::to_vec(&json!({"nonce": nonce})).unwrap();
    let tampered = serde_json::to_vec(&json!({"nonce": nonce, "x": 1})).unwrap();
    let cases = [
        (nostr(3, LOCAL, path, &body, now() - 120), &body),
        (nostr(3, LOCAL, path, &body, now() + 120), &body),
        (nostr(3, LOCAL, path, &body, now()), &tampered),
        (nostr(3, LOCAL, "/v1/pairs/claim", &body, now()), &body),
        (nostr(3, "https://evil.example", path, &body, now()), &body),
    ];
    for (header, sent) in cases {
        let reply = harness
            .call("POST", path)
            .session(&device)
            .auth(header)
            .raw(sent)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    // None of the rejected attempts consumed the nonce, so a correct proof still works with it.
    let header = nostr(3, LOCAL, path, &body, now());
    let reply = harness
        .call("POST", path)
        .session(&device)
        .auth(header)
        .raw(&body)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::OK);
}

#[sqlx::test]
async fn pairing_needs_both_signatures_and_a_single_claim(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let mac = login(&harness, [10, 0, 1, 1]).await;
    let phone = login(&harness, [10, 0, 1, 2]).await;
    let thief = login(&harness, [10, 0, 1, 3]).await;
    let slot = harness.call("POST", "/v1/pairs").session(&mac).send().await;
    let id = slot.json["id"].as_str().unwrap().to_owned();
    let capability = slot.json["capability"].clone();
    let claim_body = |device: &Device, capability: &Value| json!({"id": id, "capability": capability, "mac": mac.id, "phone": device.id});

    // Wrong capability and claiming for someone else's device id are refused.
    let wrong = json!("0".repeat(64));
    let reply = nostr_call(
        &harness,
        &phone,
        7,
        "/v1/pairs/claim",
        claim_body(&phone, &wrong),
    )
    .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    let reply = nostr_call(
        &harness,
        &thief,
        7,
        "/v1/pairs/claim",
        claim_body(&phone, &capability),
    )
    .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);

    let claim = nostr_call(
        &harness,
        &phone,
        7,
        "/v1/pairs/claim",
        claim_body(&phone, &capability),
    )
    .await;
    assert_eq!(claim.status, StatusCode::OK, "{}", claim.json);
    // The slot is single-use even for a device that holds the capability.
    let again = nostr_call(
        &harness,
        &thief,
        8,
        "/v1/pairs/claim",
        claim_body(&thief, &capability),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);

    let transcript = claim.json["transcript"].as_str().unwrap();
    let message = format!("unspool pair v1\n{transcript}");
    let approve = |device: &Device, signature: String| {
        harness
            .call("POST", &format!("/v1/pairs/{id}/approve"))
            .session(device)
            .json(&json!({ "signature": signature }))
    };

    // Strangers cannot read or approve; a signature over a different transcript is refused.
    let reply = harness
        .call("GET", &format!("/v1/pairs/{id}"))
        .session(&thief)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = approve(&thief, thief.sign(&message)).send().await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = approve(&mac, mac.sign("unspool pair v1\n{}")).send().await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    // A phone signature cannot stand in for the Mac's.
    let reply = approve(&mac, phone.sign(&message)).send().await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);

    // One signature is not enough, whichever side goes first, and approving twice changes nothing.
    let reply = approve(&mac, mac.sign(&message)).send().await;
    assert_eq!(reply.json["active"], false);
    let reply = approve(&mac, mac.sign(&message)).send().await;
    assert_eq!(reply.json["active"], false);
    let listed = harness
        .call("GET", "/v1/pairs")
        .session(&phone)
        .send()
        .await;
    assert_eq!(listed.json, json!([]));
    let reply = approve(&phone, phone.sign(&message)).send().await;
    assert_eq!(reply.json["active"], true);

    for device in [&mac, &phone] {
        let listed = harness
            .call("GET", "/v1/pairs")
            .session(device)
            .send()
            .await;
        assert_eq!(listed.json.as_array().unwrap().len(), 1);
    }
    let listed = harness
        .call("GET", "/v1/pairs")
        .session(&thief)
        .send()
        .await;
    assert_eq!(listed.json, json!([]));

    // Revocation by either side removes the pairing from both lists.
    let reply = harness
        .call("POST", &format!("/v1/pairs/{id}/revoke"))
        .session(&thief)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = harness
        .call("POST", &format!("/v1/pairs/{id}/revoke"))
        .session(&phone)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let listed = harness.call("GET", "/v1/pairs").session(&mac).send().await;
    assert_eq!(listed.json, json!([]));
}

#[sqlx::test]
async fn expired_pairing_slots_cannot_be_claimed(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let mac = login(&harness, [10, 0, 1, 1]).await;
    let phone = login(&harness, [10, 0, 1, 2]).await;
    let slot = harness.call("POST", "/v1/pairs").session(&mac).send().await;
    sqlx::query("UPDATE pairs SET expires = 0")
        .execute(&pool)
        .await
        .unwrap();
    let reply = nostr_call(
        &harness,
        &phone,
        7,
        "/v1/pairs/claim",
        json!({"id": slot.json["id"], "capability": slot.json["capability"], "mac": mac.id, "phone": phone.id}),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn account_authority_lists_and_revokes_pairings(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let paired = pair(&harness).await;
    // The claiming Nostr key (seed 7) is the account root; another key sees nothing.
    let stranger = nostr_call(&harness, &paired.phone, 9, "/v1/pairs/account", json!({})).await;
    assert_eq!(stranger.json, json!([]));
    let mine = nostr_call(&harness, &paired.phone, 7, "/v1/pairs/account", json!({})).await;
    assert_eq!(mine.json.as_array().unwrap().len(), 1);

    let denied = nostr_call(
        &harness,
        &paired.phone,
        9,
        "/v1/pairs/revoke-account",
        json!({"id": paired.id}),
    )
    .await;
    assert_eq!(denied.status, StatusCode::NOT_FOUND);
    let revoked = nostr_call(
        &harness,
        &paired.phone,
        7,
        "/v1/pairs/revoke-account",
        json!({"id": paired.id}),
    )
    .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    let after = harness
        .call("GET", "/v1/pairs")
        .session(&paired.mac)
        .send()
        .await;
    assert_eq!(after.json, json!([]));
}

#[sqlx::test]
async fn deleting_an_account_removes_its_pairings(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let paired = pair(&harness).await;
    let reply = nostr_call(
        &harness,
        &paired.mac,
        7,
        "/v1/auth/delete-account",
        json!({}),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM pairs")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test]
async fn unauthenticated_routes_are_rate_limited_per_client(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let mut statuses = Vec::new();
    for _ in 0..12 {
        statuses.push(
            harness
                .call("POST", "/v1/auth/challenge")
                .from([192, 0, 2, 1])
                .send()
                .await,
        );
    }
    let accepted = statuses
        .iter()
        .filter(|r| r.status == StatusCode::OK)
        .count();
    assert_eq!(accepted, 10, "strict burst");
    let limited = statuses.last().unwrap();
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(limited.headers.contains_key(header::RETRY_AFTER));
    // A different client is unaffected, and the strict bucket does not starve other routes.
    let other = harness
        .call("POST", "/v1/auth/challenge")
        .from([192, 0, 2, 2])
        .send()
        .await;
    assert_eq!(other.status, StatusCode::OK);
    let health = harness
        .call("GET", "/v1/health")
        .from([192, 0, 2, 1])
        .send()
        .await;
    assert_eq!(health.status, StatusCode::NO_CONTENT);
}

#[sqlx::test]
async fn forwarded_for_is_ignored_unless_the_proxy_is_trusted(pool: PgPool) {
    let build = |trust| {
        let app = App(Arc::new(Config::new(
            pool.clone(),
            LOCAL.into(),
            None,
            None,
            trust,
        )));
        let request = |forwarded: &str| {
            axum::http::Request::builder()
                .uri("/")
                .header("x-forwarded-for", forwarded)
                .body(Body::empty())
                .unwrap()
        };
        (app, request)
    };
    let (untrusted, request) = build(false);
    assert_eq!(client_address(&untrusted, &request("203.0.113.9")), None);
    let (trusted, request) = build(true);
    // Only the entry appended by our own proxy (the last one) is believable.
    assert_eq!(
        client_address(&trusted, &request("198.51.100.1, 203.0.113.9")),
        Some("203.0.113.9".parse().unwrap())
    );
}

#[test]
fn startup_configuration_is_validated() {
    for good in [
        "https://unspool.example",
        "http://localhost:8080",
        "http://127.0.0.1:9",
    ] {
        assert!(validate_origin(good).is_ok(), "{good}");
    }
    for bad in [
        "http://unspool.example",
        "https://unspool.example/",
        "https://unspool.example/path",
        "unspool.example",
        "",
    ] {
        assert!(validate_origin(bad).is_err(), "{bad}");
    }
    assert!(validate_stun("stun:stun.example:3478").is_ok());
    assert!(validate_stun("stuns:stun.example").is_ok());
    for bad in ["turn:x", "stun:a, stun:b", "stun:a b", "https://x"] {
        assert!(validate_stun(bad).is_err(), "{bad}");
    }
}

async fn serve(pool: PgPool, relay: bool) -> (Harness, u16, tokio::task::JoinHandle<()>) {
    serve_with_signal_origin(pool, relay, None).await
}

async fn serve_with_signal_origin(
    pool: PgPool,
    relay: bool,
    signal_origin: Option<String>,
) -> (Harness, u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let harness = Harness::build_with_signal_origin(pool, &origin, relay, signal_origin);
    let app = harness.app.clone();
    let router = router(
        app.clone(),
        "/nonexistent",
        content_security_policy(&origin).unwrap(),
    );
    let server = tokio::spawn(async move {
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            let _ = app
                .0
                .shutdown
                .subscribe()
                .wait_for(|stopping| *stopping)
                .await;
        })
        .await
        .unwrap();
    });
    (harness, port, server)
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect(port: u16, device: &Device) -> Socket {
    let mut request = format!("ws://127.0.0.1:{port}/v1/signal")
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        header::ORIGIN,
        format!("http://127.0.0.1:{port}").parse().unwrap(),
    );
    request
        .headers_mut()
        .insert(header::COOKIE, device.cookie.parse().unwrap());
    connect_async(request).await.unwrap().0
}

#[sqlx::test]
async fn split_host_signaling_needs_an_origin_bound_single_use_ticket(pool: PgPool) {
    let (harness, port, _server) =
        serve_with_signal_origin(pool.clone(), false, Some("https://core.example.com".into()))
            .await;
    let config = harness.call("GET", "/v1/config").send().await;
    assert_eq!(config.json["signal_origin"], "https://core.example.com");
    let route = "/v1/signal-ticket";
    assert_eq!(
        harness.call("POST", route).send().await.status,
        StatusCode::UNAUTHORIZED
    );
    let device = login(&harness, [10, 0, 2, 1]).await;
    let issue = || harness.call("POST", route).session(&device).send();
    let reply = issue().await;
    assert_eq!(reply.status, StatusCode::OK);
    let connect = |ticket: String, origin: &str| {
        let mut request = format!("ws://127.0.0.1:{port}/v1/signal")
            .into_client_request()
            .unwrap();
        request
            .headers_mut()
            .insert(header::ORIGIN, origin.parse().unwrap());
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            format!("unspool-signal-v1, ticket.{ticket}")
                .parse()
                .unwrap(),
        );
        connect_async(request)
    };
    let ticket = reply.json["ticket"].as_str().unwrap().to_owned();
    assert!(
        connect(ticket.clone(), "https://other.example.com")
            .await
            .is_err()
    );
    let (mut socket, response) = connect(ticket.clone(), harness.origin()).await.unwrap();
    assert_eq!(
        response.headers()[header::SEC_WEBSOCKET_PROTOCOL],
        "unspool-signal-v1"
    );
    assert!(connect(ticket, harness.origin()).await.is_err());
    socket.close(None).await.unwrap();

    let reply = issue().await;
    let ticket = reply.json["ticket"].as_str().unwrap();
    sqlx::query("UPDATE signal_tickets SET expires=0 WHERE token_hash=$1")
        .bind(digest(ticket))
        .execute(&pool)
        .await
        .unwrap();
    assert!(connect(ticket.into(), harness.origin()).await.is_err());
}

async fn say(socket: &mut Socket, value: Value) {
    socket.send(Message::text(value.to_string())).await.unwrap();
}

/// Next JSON message, failing the test instead of hanging.
async fn hear(socket: &mut Socket) -> Value {
    let message = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("timed out waiting for a message")
        .expect("socket closed")
        .expect("socket error");
    serde_json::from_str(message.to_text().unwrap()).unwrap()
}

async fn closes(socket: &mut Socket) {
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match socket.next().await {
                None | Some(Err(_) | Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "socket stayed open");
}

fn offer(paired: &Paired, sdp: &str) -> Value {
    let payload = json!({
        "v": 1, "id": random(16), "pair": paired.id, "from": paired.phone.id,
        "to": paired.mac.id, "time": now() * 1000, "kind": "offer", "sdp": sdp
    })
    .to_string();
    json!({
        "type": "signal", "pair": paired.id,
        "signature": paired.phone.sign(&format!("unspool signal v1\n{payload}")),
        "payload": payload,
    })
}

#[sqlx::test]
async fn signaling_relays_to_ready_peers_and_stops_on_revoke(pool: PgPool) {
    let (harness, port, _server) = serve(pool, false).await;
    let paired = pair(&harness).await;
    let sdp = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=candidate:0 1 udp 1 192.0.2.1 5000 typ host\r\n";

    let mut mac = connect(port, &paired.mac).await;
    let mut phone = connect(port, &paired.phone).await;

    // The Mac has not announced readiness, so an offer is not relayed.
    say(&mut phone, offer(&paired, sdp)).await;
    assert_eq!(hear(&mut phone).await["type"], "unavailable");

    say(&mut mac, json!({"type": "presence", "ready": true})).await;
    loop {
        say(&mut phone, json!({"type": "lease", "pair": paired.id})).await;
        let lease = hear(&mut phone).await;
        assert_eq!(lease["type"], "lease");
        if lease["ready"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let sent = offer(&paired, sdp);
    say(&mut phone, sent.clone()).await;
    let relayed = hear(&mut mac).await;
    assert_eq!(relayed["type"], "signal");
    assert_eq!(relayed["payload"], sent["payload"]);
    assert_eq!(relayed["signature"], sent["signature"]);

    // Revoking from the HTTP API notifies both live sockets, and signaling is then refused.
    let reply = harness
        .call("POST", &format!("/v1/pairs/{}/revoke", paired.id))
        .session(&paired.mac)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    for socket in [&mut mac, &mut phone] {
        let note = hear(socket).await;
        assert_eq!(note["type"], "revoked");
        assert_eq!(note["pair"], paired.id);
    }
    say(&mut phone, offer(&paired, sdp)).await;
    closes(&mut phone).await;
}

#[sqlx::test]
async fn signaling_drops_peers_that_send_relays_forgeries_or_wrong_roles(pool: PgPool) {
    let (harness, port, _server) = serve(pool, false).await;
    let paired = pair(&harness).await;
    let direct = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
    let relay = format!("{direct}a=candidate:0 1 udp 1 192.0.2.1 5000 typ relay\r\n");
    let mut forged = offer(&paired, direct);
    forged["signature"] = json!("0".repeat(128));
    let mut wrong_role = offer(&paired, direct);
    let payload = wrong_role["payload"]
        .as_str()
        .unwrap()
        .replace("\"offer\"", "\"answer\"");
    wrong_role["signature"] = json!(paired.phone.sign(&format!("unspool signal v1\n{payload}")));
    wrong_role["payload"] = json!(payload);

    for message in [offer(&paired, &relay), forged, wrong_role] {
        let mut phone = connect(port, &paired.phone).await;
        say(&mut phone, message).await;
        closes(&mut phone).await;
    }
    // Sockets from other origins never open, even with a valid session.
    let mut request = format!("ws://127.0.0.1:{port}/v1/signal")
        .into_client_request()
        .unwrap();
    request
        .headers_mut()
        .insert(header::ORIGIN, "https://evil.example".parse().unwrap());
    request
        .headers_mut()
        .insert(header::COOKIE, paired.phone.cookie.parse().unwrap());
    assert!(connect_async(request).await.is_err());
}

#[sqlx::test]
async fn shutdown_closes_open_signaling_sockets(pool: PgPool) {
    let (harness, port, server) = serve(pool, false).await;
    let device = login(&harness, [10, 0, 2, 1]).await;
    let mut socket = connect(port, &device).await;
    say(&mut socket, json!({"type": "presence", "ready": true})).await;
    harness.app.0.shutdown.send(true).unwrap();
    closes(&mut socket).await;
    // With its sockets gone, the server finishes draining instead of hanging.
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("server did not stop")
        .unwrap();
}

#[sqlx::test]
async fn ice_config_requires_a_session_and_an_active_pairing(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let reply = harness.call("GET", "/v1/ice").send().await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    let lonely = login(&harness, [10, 0, 3, 1]).await;
    let reply = harness.call("GET", "/v1/ice").session(&lonely).send().await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);

    let paired = pair(&harness).await;
    let reply = harness
        .call("GET", "/v1/ice")
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.json,
        json!({"ice_servers": [], "ttl": 3600, "relay": false})
    );

    harness
        .call("POST", &format!("/v1/pairs/{}/revoke", paired.id))
        .session(&paired.mac)
        .send()
        .await;
    let reply = harness
        .call("GET", "/v1/ice")
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[sqlx::test]
async fn ice_config_issues_expiring_credentials_per_device(pool: PgPool) {
    let harness = Harness::build(pool, LOCAL, true);
    let paired = pair(&harness).await;
    let fetch = |device: &Device| harness.call("GET", "/v1/ice").session(device).send();
    let phone = fetch(&paired.phone).await;
    let mac = fetch(&paired.mac).await;
    assert_eq!(phone.status, StatusCode::OK);
    assert_eq!(phone.json["relay"], true);
    assert_eq!(phone.json["ttl"], 3600);
    let servers = phone.json["ice_servers"].as_array().unwrap();
    assert_eq!(servers.len(), 2);
    assert_eq!(servers[0], json!({"urls": [STUN]}));
    assert_eq!(
        servers[1]["urls"],
        json!([
            "turn:turn.example:3478?transport=udp",
            "turns:turn.example:5349"
        ])
    );

    let username = servers[1]["username"].as_str().unwrap();
    let (expiry, _) = username.split_once(':').unwrap();
    let remaining = expiry.parse::<i64>().unwrap() - now();
    assert!((3590..=3600).contains(&remaining), "{remaining}");
    assert!(!username.contains(&paired.phone.id));
    let turn = ice::Turn::parse(TURN_URLS, TURN_SECRET).unwrap();
    let (_, credential) = turn.credentials(&paired.phone.id, expiry.parse().unwrap());
    assert_eq!(servers[1]["credential"], credential);
    assert_ne!(
        mac.json["ice_servers"][1]["username"], servers[1]["username"],
        "each device gets its own TURN identity"
    );
}

#[sqlx::test]
async fn relay_candidates_are_relayed_only_when_turn_is_configured(pool: PgPool) {
    let relay = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=candidate:0 1 udp 1 192.0.2.1 5000 typ relay raddr 0.0.0.0 rport 0\r\n";
    let (harness, port, _server) = serve(pool, true).await;
    let paired = pair(&harness).await;
    let mut mac = connect(port, &paired.mac).await;
    let mut phone = connect(port, &paired.phone).await;
    say(&mut mac, json!({"type": "presence", "ready": true})).await;
    loop {
        say(&mut phone, json!({"type": "lease", "pair": paired.id})).await;
        if hear(&mut phone).await["ready"] == true {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let sent = offer(&paired, relay);
    say(&mut phone, sent.clone()).await;
    let relayed = hear(&mut mac).await;
    assert_eq!(relayed["payload"], sent["payload"]);
}

#[sqlx::test]
async fn public_config_advertises_whether_relay_is_available(pool: PgPool) {
    for (relay, stun) in [(false, Value::Null), (true, json!(STUN))] {
        let harness = Harness::build(pool.clone(), LOCAL, relay);
        let reply = harness.call("GET", "/v1/config").send().await;
        assert_eq!(
            reply.json,
            json!({"stun": stun, "turn": relay, "mailbox": true, "google": false})
        );
    }
}

#[sqlx::test]
async fn connection_reports_are_validated_and_session_bound(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let device = login(&harness, [10, 0, 3, 2]).await;
    let post = |body: Value| {
        harness
            .call("POST", "/v1/connections")
            .session(&device)
            .json(&body)
            .send()
    };
    for body in [
        json!({"outcome": "connected", "path": "relay", "setup_ms": 900}),
        json!({"outcome": "connected", "path": "lan", "setup_ms": 40}),
        json!({"outcome": "failed", "path": null, "setup_ms": 15000}),
    ] {
        assert_eq!(post(body).await.status, StatusCode::NO_CONTENT);
    }
    for body in [
        json!({"outcome": "connected", "path": null, "setup_ms": 1}),
        json!({"outcome": "failed", "path": "relay", "setup_ms": 1}),
        json!({"outcome": "failed", "path": null, "setup_ms": 120001}),
    ] {
        assert_eq!(post(body).await.status, StatusCode::BAD_REQUEST);
    }
    for body in [
        json!({"outcome": "connected", "path": "wifi", "setup_ms": 1}),
        json!({"outcome": "connected", "path": "lan", "setup_ms": 1, "device": "x"}),
        json!({"outcome": "connected", "path": "lan", "setup_ms": -1}),
    ] {
        assert!(post(body).await.status.is_client_error());
    }
    let anonymous = harness
        .call("POST", "/v1/connections")
        .json(&json!({"outcome": "failed", "path": null, "setup_ms": 1}))
        .send()
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
}

fn bytes<const N: usize>() -> [u8; N] {
    hex::decode(random(N)).unwrap().try_into().unwrap()
}

struct Upload {
    id: String,
    key: [u8; 32],
    payload: String,
    signature: String,
    plain: Vec<u8>,
    chunks: u32,
}

impl Upload {
    fn new(
        paired: &Paired,
        transcript: &Transcript,
        from: &Device,
        to: &Device,
        plain: Vec<u8>,
    ) -> Self {
        Self::at(paired, transcript, from, to, plain, now() * 1000)
    }

    fn at(
        paired: &Paired,
        transcript: &Transcript,
        from: &Device,
        to: &Device,
        plain: Vec<u8>,
        created: i64,
    ) -> Self {
        let id = random(16);
        let random = Random {
            file_key: bytes(),
            eph_secret: bytes(),
            wrap_nonce: bytes(),
            manifest_nonce: bytes(),
        };
        let manifest = Manifest {
            name: "a.bin".into(),
            mime: "application/octet-stream".into(),
            size: plain.len() as u64,
            sha256: digest(&plain),
        };
        let header = Header {
            id: &id,
            pair: &paired.id,
            from: &from.id,
            to: &to.id,
            created,
        };
        let envelope = seal::seal_envelope(
            header,
            &manifest,
            transcript.agreement_for(&to.id).unwrap(),
            &random,
        )
        .unwrap();
        let payload = envelope.encode();
        Self {
            signature: from.sign(&wire::seal_message(&payload)),
            chunks: envelope.chunks,
            key: random.file_key,
            id,
            payload,
            plain,
        }
    }

    fn chunk(&self, index: u32) -> Vec<u8> {
        let part = self
            .plain
            .chunks(seal::CHUNK)
            .nth(index as usize)
            .unwrap_or(&[]);
        seal::seal_chunk(&self.key, &self.id, index, self.chunks, part).unwrap()
    }

    fn body(&self) -> Value {
        json!({"payload": self.payload, "signature": self.signature})
    }
}

fn data(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 7) as u8).collect()
}

async fn transcript_of(harness: &Harness, paired: &Paired) -> Transcript {
    let listed = harness
        .call("GET", "/v1/pairs")
        .session(&paired.mac)
        .send()
        .await;
    Transcript::decode(listed.json[0]["transcript"].as_str().unwrap()).unwrap()
}

async fn create(harness: &Harness, from: &Device, upload: &Upload) -> Reply {
    harness
        .call("POST", "/v1/transfers")
        .session(from)
        .json(&upload.body())
        .send()
        .await
}

async fn put(harness: &Harness, who: &Device, id: &str, index: u32, body: &[u8]) -> Reply {
    harness
        .call("PUT", &format!("/v1/transfers/{id}/chunks/{index}"))
        .session(who)
        .raw(body)
        .send()
        .await
}

async fn fetch(harness: &Harness, who: &Device, id: &str, index: u32) -> Reply {
    harness
        .call("GET", &format!("/v1/transfers/{id}/chunks/{index}"))
        .session(who)
        .send()
        .await
}

async fn detail(harness: &Harness, who: &Device, id: &str) -> Reply {
    harness
        .call("GET", &format!("/v1/transfers/{id}"))
        .session(who)
        .send()
        .await
}

fn blob_files(harness: &Harness) -> usize {
    fn count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |entries| {
            entries
                .flatten()
                .map(|entry| {
                    if entry.path().is_dir() {
                        count(&entry.path())
                    } else {
                        1
                    }
                })
                .sum()
        })
    }
    count(&harness.dir)
}

#[sqlx::test]
async fn a_transfer_survives_resume_and_is_opened_only_by_its_receiver(pool: PgPool) {
    let (harness, port, _server) = serve(pool, false).await;
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let mut mac_socket = connect(port, &paired.mac).await;
    let mut phone_socket = connect(port, &paired.phone).await;
    let plain = data(seal::CHUNK * 2 + 100);
    let upload = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        plain.clone(),
    );
    let id = upload.id.clone();
    assert_eq!(upload.chunks, 3);

    assert_eq!(
        create(&harness, &paired.phone, &upload).await.status,
        StatusCode::OK
    );
    for index in [0, 2] {
        let reply = put(&harness, &paired.phone, &id, index, &upload.chunk(index)).await;
        assert_eq!(reply.status, StatusCode::NO_CONTENT);
    }
    let repeat = put(&harness, &paired.phone, &id, 0, &upload.chunk(0)).await;
    assert_eq!(repeat.status, StatusCode::NO_CONTENT);
    let progress = detail(&harness, &paired.phone, &id).await;
    assert_eq!(progress.json["state"], "uploading");
    assert_eq!(progress.json["received"], json!([0, 2]));
    let inbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.mac)
        .send()
        .await;
    assert_eq!(inbox.json["inbox"], json!([]));
    assert_eq!(
        fetch(&harness, &paired.mac, &id, 1).await.status,
        StatusCode::NOT_FOUND
    );

    let last = put(&harness, &paired.phone, &id, 1, &upload.chunk(1)).await;
    assert_eq!(last.status, StatusCode::NO_CONTENT);
    let note = hear(&mut mac_socket).await;
    assert_eq!(
        note,
        json!({"type": "transfer", "pair": paired.id, "id": id})
    );

    let inbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.mac)
        .send()
        .await;
    let entry = &inbox.json["inbox"][0];
    assert_eq!(entry["state"], "ready");
    let payload = entry["payload"].as_str().unwrap();
    let signature = entry["signature"].as_str().unwrap();
    let sender_key = transcript.key_for(&paired.phone.id).unwrap();
    assert!(wire::verify(
        sender_key,
        &wire::seal_message(payload),
        signature
    ));
    let envelope = Envelope::decode(payload).unwrap();
    let route = seal::Route {
        pair: &paired.id,
        from: &paired.phone.id,
        to: &paired.mac.id,
    };
    assert!(envelope.matches(route, now() * 1000));
    assert_eq!(
        envelope.open(&paired.phone.agree),
        None,
        "sender cannot reopen"
    );
    let (key, manifest) = envelope.open(&paired.mac.agree).unwrap();
    let mut assembled = Vec::new();
    for index in 0..envelope.chunks {
        let reply = fetch(&harness, &paired.mac, &id, index).await;
        assert_eq!(reply.status, StatusCode::OK);
        assembled
            .extend(seal::open_chunk(&key, &id, index, envelope.chunks, &reply.bytes).unwrap());
    }
    assert_eq!(assembled, plain);
    assert_eq!(digest(&assembled), manifest.sha256);
    assert_eq!(
        fetch(&harness, &paired.phone, &id, 0).await.status,
        StatusCode::NOT_FOUND
    );

    let accepted =
        json!({"accepted": true, "signature": paired.mac.sign(&wire::receipt_message(&id, true))});
    let post = |body: &Value| {
        harness
            .call("POST", &format!("/v1/transfers/{id}/receipt"))
            .session(&paired.mac)
            .json(body)
            .send()
    };
    assert_eq!(post(&accepted).await.status, StatusCode::NO_CONTENT);
    assert_eq!(post(&accepted).await.status, StatusCode::CONFLICT);
    let note = hear(&mut phone_socket).await;
    assert_eq!(
        note,
        json!({"type": "receipt", "pair": paired.id, "id": id})
    );
    let outbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.phone)
        .send()
        .await;
    let settled = &outbox.json["outbox"][0];
    assert_eq!(settled["state"], "delivered");
    let mac_key = transcript.key_for(&paired.mac.id).unwrap();
    assert!(wire::verify(
        mac_key,
        &wire::receipt_message(&id, true),
        settled["receipt"].as_str().unwrap()
    ));
    assert_eq!(blob_files(&harness), 0);
    assert_eq!(
        fetch(&harness, &paired.mac, &id, 0).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test]
async fn transfers_work_in_both_directions_and_support_empty_files(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let upload = Upload::new(&paired, &transcript, &paired.mac, &paired.phone, Vec::new());
    assert_eq!(
        create(&harness, &paired.mac, &upload).await.status,
        StatusCode::OK
    );
    assert_eq!(upload.chunks, 1);
    let reply = put(&harness, &paired.mac, &upload.id, 0, &upload.chunk(0)).await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let inbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(inbox.json["inbox"][0]["id"], upload.id);
}

#[sqlx::test]
async fn transfer_access_is_limited_to_the_right_party_and_state(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let paired = pair(&harness).await;
    let thief = login(&harness, [10, 0, 4, 9]).await;
    let transcript = transcript_of(&harness, &paired).await;
    let upload = Upload::new(&paired, &transcript, &paired.phone, &paired.mac, data(3000));
    let id = upload.id.clone();

    let anonymous = harness
        .call("POST", "/v1/transfers")
        .json(&upload.body())
        .send()
        .await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        create(&harness, &paired.phone, &upload).await.status,
        StatusCode::OK
    );
    assert_eq!(
        create(&harness, &paired.phone, &upload).await.status,
        StatusCode::CONFLICT
    );

    let early = harness
        .call("POST", &format!("/v1/transfers/{id}/receipt"))
        .session(&paired.mac)
        .json(&json!({"accepted": true, "signature": paired.mac.sign(&wire::receipt_message(&id, true))}))
        .send()
        .await;
    assert_eq!(
        early.status,
        StatusCode::CONFLICT,
        "nothing to acknowledge yet"
    );
    assert_eq!(
        put(&harness, &paired.mac, &id, 0, &upload.chunk(0))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(&harness, &thief, &id, 0, &upload.chunk(0)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        detail(&harness, &thief, &id).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        fetch(&harness, &thief, &id, 0).await.status,
        StatusCode::NOT_FOUND
    );
    let stolen = harness
        .call("DELETE", &format!("/v1/transfers/{id}"))
        .session(&thief)
        .send()
        .await;
    assert_eq!(stolen.status, StatusCode::NOT_FOUND);

    let short = upload.chunk(0)[..10].to_vec();
    assert_eq!(
        put(&harness, &paired.phone, &id, 0, &short).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        put(&harness, &paired.phone, &id, 1, &upload.chunk(0))
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(&harness, &paired.phone, &id, 0, &upload.chunk(0))
            .await
            .status,
        StatusCode::NO_CONTENT
    );

    let wrong_key = json!({"accepted": true, "signature": paired.phone.sign(&wire::receipt_message(&id, true))});
    let wrong_outcome =
        json!({"accepted": true, "signature": paired.mac.sign(&wire::receipt_message(&id, false))});
    for body in [wrong_key, wrong_outcome] {
        let reply = harness
            .call("POST", &format!("/v1/transfers/{id}/receipt"))
            .session(&paired.mac)
            .json(&body)
            .send()
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
    }
    let sender_receipt = harness
        .call("POST", &format!("/v1/transfers/{id}/receipt"))
        .session(&paired.phone)
        .json(&json!({"accepted": true, "signature": paired.phone.sign(&wire::receipt_message(&id, true))}))
        .send()
        .await;
    assert_eq!(sender_receipt.status, StatusCode::NOT_FOUND);

    let rejected = json!({"accepted": false, "signature": paired.mac.sign(&wire::receipt_message(&id, false))});
    let reply = harness
        .call("POST", &format!("/v1/transfers/{id}/receipt"))
        .session(&paired.mac)
        .json(&rejected)
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let outbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(outbox.json["outbox"][0]["state"], "failed");
}

#[sqlx::test]
async fn new_transfers_are_validated_before_anything_is_stored(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let mut forged = Upload::new(&paired, &transcript, &paired.phone, &paired.mac, data(10));
    forged.signature = paired.mac.sign(&wire::seal_message(&forged.payload));
    assert_eq!(
        create(&harness, &paired.phone, &forged).await.status,
        StatusCode::UNAUTHORIZED
    );

    let reversed = Upload::new(&paired, &transcript, &paired.mac, &paired.phone, data(10));
    assert_eq!(
        create(&harness, &paired.phone, &reversed).await.status,
        StatusCode::BAD_REQUEST
    );
    let stale = Upload::at(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(10),
        now() * 1000 - 600_000,
    );
    assert_eq!(
        create(&harness, &paired.phone, &stale).await.status,
        StatusCode::BAD_REQUEST
    );
    let huge = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(4 << 20),
    );
    assert_eq!(
        create(&harness, &paired.phone, &huge).await.status,
        StatusCode::BAD_REQUEST
    );
    for body in [
        json!({"payload": "{}", "signature": "0".repeat(128)}),
        json!({"payload": "x".repeat(9000), "signature": "0".repeat(128)}),
        json!({"payload": "{}", "signature": "short"}),
    ] {
        let reply = harness
            .call("POST", "/v1/transfers")
            .session(&paired.phone)
            .json(&body)
            .send()
            .await;
        assert!(reply.status.is_client_error(), "{}", reply.status);
    }
    let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM transfers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, 0);
}

#[sqlx::test]
async fn pending_transfers_are_limited_per_receiver(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let big = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(3 << 20),
    );
    assert_eq!(
        create(&harness, &paired.phone, &big).await.status,
        StatusCode::OK
    );
    let second = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(3 << 20),
    );
    assert_eq!(
        create(&harness, &paired.phone, &second).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let small = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(1 << 20),
    );
    assert_eq!(
        create(&harness, &paired.phone, &small).await.status,
        StatusCode::OK
    );

    let cancel = harness
        .call("DELETE", &format!("/v1/transfers/{}", big.id))
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(cancel.status, StatusCode::NO_CONTENT);
    assert_eq!(
        create(&harness, &paired.phone, &second).await.status,
        StatusCode::OK
    );

    sqlx::query(
        "INSERT INTO transfers (id, pair, sender, receiver, payload, signature, bytes, chunks, state, created_at, expires)
         SELECT md5(g::text) || md5(g::text || 'x'), $1, $2, $3, '', '', 1, 1, 'ready', 0, $4 FROM generate_series(1, 50) g",
    )
    .bind(&paired.id)
    .bind(&paired.phone.id)
    .bind(&paired.mac.id)
    .bind(now() + 1000)
    .execute(&pool)
    .await
    .unwrap();
    let crowded = Upload::new(&paired, &transcript, &paired.phone, &paired.mac, data(1));
    assert_eq!(
        create(&harness, &paired.phone, &crowded).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

#[sqlx::test]
async fn cancelling_stops_uploads_and_frees_storage(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let upload = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(seal::CHUNK + 5),
    );
    create(&harness, &paired.phone, &upload).await;
    put(&harness, &paired.phone, &upload.id, 0, &upload.chunk(0)).await;
    assert_eq!(blob_files(&harness), 1);
    let path = format!("/v1/transfers/{}", upload.id);
    assert_eq!(
        harness
            .call("DELETE", &path)
            .session(&paired.mac)
            .send()
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        harness
            .call("DELETE", &path)
            .session(&paired.phone)
            .send()
            .await
            .status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        harness
            .call("DELETE", &path)
            .session(&paired.phone)
            .send()
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(blob_files(&harness), 0);
    assert_eq!(
        put(&harness, &paired.phone, &upload.id, 1, &upload.chunk(1))
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        detail(&harness, &paired.mac, &upload.id).await.status,
        StatusCode::NOT_FOUND
    );
    let outbox = harness
        .call("GET", "/v1/transfers")
        .session(&paired.phone)
        .send()
        .await;
    assert_eq!(outbox.json["outbox"], json!([]));
}

#[sqlx::test]
async fn revoking_or_deleting_a_pairing_discards_pending_transfers(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let first = pair(&harness).await;
    let transcript = transcript_of(&harness, &first).await;
    let upload = Upload::new(
        &first,
        &transcript,
        &first.phone,
        &first.mac,
        data(seal::CHUNK + 5),
    );
    create(&harness, &first.phone, &upload).await;
    put(&harness, &first.phone, &upload.id, 0, &upload.chunk(0)).await;
    assert_eq!(blob_files(&harness), 1);
    harness
        .call("POST", &format!("/v1/pairs/{}/revoke", first.id))
        .session(&first.mac)
        .send()
        .await;
    assert_eq!(blob_files(&harness), 0);
    assert_eq!(
        detail(&harness, &first.phone, &upload.id).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        put(&harness, &first.phone, &upload.id, 1, &upload.chunk(1))
            .await
            .status,
        StatusCode::CONFLICT
    );

    let second = pair(&harness).await;
    let transcript = transcript_of(&harness, &second).await;
    let upload = Upload::new(
        &second,
        &transcript,
        &second.phone,
        &second.mac,
        data(seal::CHUNK + 5),
    );
    create(&harness, &second.phone, &upload).await;
    put(&harness, &second.phone, &upload.id, 0, &upload.chunk(0)).await;
    assert_eq!(blob_files(&harness), 1);
    let removed = nostr_call(
        &harness,
        &second.phone,
        7,
        "/v1/auth/delete-account",
        json!({}),
    )
    .await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT);
    assert_eq!(blob_files(&harness), 0);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM transfers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

#[sqlx::test]
async fn expired_transfers_and_orphaned_files_are_collected(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let stale = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(seal::CHUNK + 5),
    );
    let live = Upload::new(
        &paired,
        &transcript,
        &paired.phone,
        &paired.mac,
        data(seal::CHUNK + 5),
    );
    for upload in [&stale, &live] {
        create(&harness, &paired.phone, upload).await;
        put(&harness, &paired.phone, &upload.id, 0, &upload.chunk(0)).await;
    }
    sqlx::query("UPDATE transfers SET expires = 0 WHERE id = $1")
        .bind(&stale.id)
        .execute(&pool)
        .await
        .unwrap();
    mailbox::expire(&harness.app).await;
    assert_eq!(blob_files(&harness), 1);
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM transfers")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rows, 1);

    let orphan = harness.dir.join(random(16)).join(random(16));
    std::fs::create_dir_all(&orphan).unwrap();
    std::fs::write(orphan.join("0"), b"x").unwrap();
    let foreign = harness.dir.join("keep-me");
    std::fs::create_dir_all(&foreign).unwrap();
    std::fs::write(foreign.join("note"), b"x").unwrap();
    mailbox::sweep(&harness.app).await;
    assert!(!orphan.exists());
    assert!(
        foreign.join("note").exists(),
        "unrelated files are never touched"
    );
    assert_eq!(blob_files(&harness), 2);
    let kept = fetch(&harness, &paired.mac, &live.id, 0).await;
    assert_eq!(kept.status, StatusCode::OK);
}

#[sqlx::test]
async fn agreement_keys_must_be_proven_and_cannot_be_swapped(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let secret = secret();
    let public = public_hex(&secret);
    let agree = seal::agreement_public(&bytes::<32>()).unwrap();
    let attempt = |key: Option<&str>, signature: Option<String>| {
        let harness = &harness;
        let secret = &secret;
        let public = public.clone();
        let key = key.map(str::to_owned);
        async move {
            let nonce = challenge(harness, [10, 0, 5, 1].into()).await;
            let mut body = json!({
                "public_key": public, "nonce": nonce,
                "signature": sign(secret, &wire::login_message(harness.origin(), &nonce)),
            });
            if let Some(key) = key {
                body["agreement_key"] = json!(key);
            }
            if let Some(signature) = signature {
                body["agreement_signature"] = json!(signature);
            }
            harness
                .call("POST", "/v1/auth/device")
                .json(&body)
                .send()
                .await
        }
    };
    let proof = |key: &str| sign(&secret, &wire::agreement_message(key));
    assert_eq!(
        attempt(Some(&agree), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt(None, Some(proof(&agree))).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt(Some(&agree), Some(proof("other"))).await.status,
        StatusCode::UNAUTHORIZED
    );
    let zero = "0".repeat(64);
    assert_eq!(
        attempt(Some(&zero), Some(proof(&zero))).await.status,
        StatusCode::UNAUTHORIZED
    );
    let foreign = sign(&self::secret(), &wire::agreement_message(&agree));
    assert_eq!(
        attempt(Some(&agree), Some(foreign)).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        attempt(Some(&agree), Some(proof(&agree))).await.status,
        StatusCode::OK
    );

    let other = seal::agreement_public(&bytes::<32>()).unwrap();
    assert_eq!(
        attempt(Some(&other), Some(proof(&other))).await.status,
        StatusCode::OK
    );
    let stored: String = sqlx::query_scalar("SELECT agreement_key FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(stored, agree, "the first registered key is permanent");
}

#[sqlx::test]
async fn pairing_requires_agreement_keys_from_both_devices(pool: PgPool) {
    let harness = Harness::new(pool, LOCAL);
    let mac = login(&harness, [10, 0, 6, 1]).await;
    let secret = secret();
    let nonce = challenge(&harness, [10, 0, 6, 2].into()).await;
    let reply = harness
        .call("POST", "/v1/auth/device")
        .from([10, 0, 6, 2])
        .json(&json!({
            "public_key": public_hex(&secret), "nonce": nonce,
            "signature": sign(&secret, &wire::login_message(harness.origin(), &nonce)),
        }))
        .send()
        .await;
    let bare = Device {
        secret,
        agree: Vec::new(),
        id: reply.json["id"].as_str().unwrap().to_owned(),
        cookie: reply.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned(),
        ip: [10, 0, 6, 2].into(),
    };
    let slot = harness.call("POST", "/v1/pairs").session(&mac).send().await;
    let claim = nostr_call(
        &harness,
        &bare,
        7,
        "/v1/pairs/claim",
        json!({"id": slot.json["id"], "capability": slot.json["capability"], "mac": mac.id, "phone": bare.id}),
    )
    .await;
    assert_eq!(claim.status, StatusCode::BAD_REQUEST);
}

#[sqlx::test]
async fn mailbox_endpoints_are_unavailable_when_storage_is_not_configured(pool: PgPool) {
    let harness = Harness::new(pool.clone(), LOCAL);
    let paired = pair(&harness).await;
    let transcript = transcript_of(&harness, &paired).await;
    let upload = Upload::new(&paired, &transcript, &paired.phone, &paired.mac, data(10));
    let mut config = Config::new(pool, LOCAL.into(), None, None, false);
    config.mailbox = None;
    let app = App(Arc::new(config));
    let bare = Harness {
        router: router(
            app.clone(),
            "/nonexistent",
            content_security_policy(LOCAL).unwrap(),
        ),
        app,
        dir: harness.dir.join("unused"),
    };
    let reply = bare
        .call("POST", "/v1/transfers")
        .session(&paired.phone)
        .json(&upload.body())
        .send()
        .await;
    assert_eq!(reply.status, StatusCode::SERVICE_UNAVAILABLE);
}
