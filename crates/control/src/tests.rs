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
use unspool_proto::{device as wire, nostr as nostr_wire};

const LOCAL: &str = "http://localhost:8080";

struct Harness {
    app: App,
    router: Router,
}

const STUN: &str = "stun:stun.example:3478";
const TURN_URLS: &str = "turn:turn.example:3478?transport=udp,turns:turn.example:5349";
const TURN_SECRET: &str = "north-secret-0123456789abcdef0123456789";

impl Harness {
    fn new(db: PgPool, origin: &str) -> Self {
        Self::build(db, origin, false)
    }

    fn build(db: PgPool, origin: &str, relay: bool) -> Self {
        let stun = relay.then(|| STUN.to_owned());
        let mut config = Config::new(db, origin.into(), stun, None, false);
        if relay {
            config.turn = Some(ice::Turn::parse(TURN_URLS, TURN_SECRET).unwrap());
        }
        let app = App(Arc::new(config));
        let router = router(
            app.clone(),
            "/nonexistent",
            content_security_policy(origin).unwrap(),
        );
        Self { app, router }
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
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        Reply {
            status,
            headers,
            json: serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        }
    }
}

struct Device {
    secret: Vec<u8>,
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
    let public = public_hex(&secret);
    let nonce = challenge(harness, ip).await;
    let signature = sign(&secret, &wire::login_message(harness.origin(), &nonce));
    let mut call = harness.call("POST", "/v1/auth/device").json(&json!({
        "public_key": public, "nonce": nonce, "signature": signature
    }));
    call.ip = ip;
    let reply = call.send().await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.json);
    let set = reply.headers[header::SET_COOKIE].to_str().unwrap();
    let cookie = set.split(';').next().unwrap().to_owned();
    Device {
        secret,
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
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let harness = Harness::build(pool, &origin, relay);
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
            json!({"stun": stun, "turn": relay, "google": false})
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
