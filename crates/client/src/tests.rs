use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::SET_COOKIE},
    routing::{get, post, put},
};
use serde_json::{Value, json};
use unspool_proto::{
    device, digest, nostr,
    pairing::{Invite, Transcript},
    seal::{self, Envelope},
};

use crate::{
    Client, ClientError, Secrets, UploadProgress, generate_secrets,
    identity::Identity,
    pairing::{PairInfo, acceptable, verify},
};

const PAIR: &str = "fedcba9876543210fedcba9876543210";
const CAPABILITY: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

#[derive(Default)]
struct Inner {
    payload: String,
    signature: String,
    chunks: BTreeMap<u32, Vec<u8>>,
    puts: Vec<u32>,
    fail_first_put: bool,
    failed: bool,
    approved: bool,
    state: Option<&'static str>,
    cancelled: bool,
    claim_auth: Option<String>,
}

struct Mock {
    inner: Mutex<Inner>,
    origin: String,
    mac: Identity,
    phone: Identity,
    hostile: bool,
}

type Shared = Arc<Mock>;

fn transcript(mock: &Mock, capability: &str) -> Transcript {
    Transcript {
        version: Transcript::VERSION,
        id: PAIR.into(),
        root: mock.phone.root_public.clone(),
        mac: mock.mac.id.clone(),
        phone: mock.phone.id.clone(),
        mac_key: mock.mac.public_key.clone(),
        phone_key: mock.phone.public_key.clone(),
        mac_agree: mock.mac.agreement_key.clone(),
        phone_agree: if mock.hostile {
            "11".repeat(32)
        } else {
            mock.phone.agreement_key.clone()
        },
        capability_hash: digest(capability),
        expires: 9_999_999_999,
    }
}

fn info(mock: &Mock, transcript: &Transcript, active: bool) -> Value {
    let text = transcript.encode();
    let message = device::pair_message(&text);
    json!({
        "id": PAIR,
        "mac": mock.mac.id,
        "phone": mock.phone.id,
        "transcript": text,
        "mac_signature": device::sign(&mock.mac.device, &message),
        "phone_signature": device::sign(&mock.phone.device, &message),
        "active": active,
        "revoked": false,
    })
}

async fn pairs(State(mock): State<Shared>) -> Json<Value> {
    Json(json!([info(&mock, &transcript(&mock, CAPABILITY), true)]))
}

async fn claim(State(mock): State<Shared>, headers: HeaderMap, body: Bytes) -> Json<Value> {
    let value: Value = serde_json::from_slice(&body).unwrap();
    let capability = value["capability"].as_str().unwrap().to_owned();
    let url = format!("{}/v1/pairs/claim", mock.origin);
    let header = headers["authorization"].to_str().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let root = nostr::verify(header, &url, &body, now).unwrap();
    assert_eq!(root, mock.phone.root_public);
    mock.inner.lock().unwrap().claim_auth = Some(root);
    let mut pending = info(&mock, &transcript(&mock, &capability), false);
    pending["mac_signature"] = Value::Null;
    pending["phone_signature"] = Value::Null;
    Json(pending)
}

async fn approve(State(mock): State<Shared>) -> Json<Value> {
    mock.inner.lock().unwrap().approved = true;
    Json(info(&mock, &transcript(&mock, CAPABILITY), true))
}

async fn create(State(mock): State<Shared>, Json(body): Json<Value>) -> Json<Value> {
    let mut inner = mock.inner.lock().unwrap();
    inner.payload = body["payload"].as_str().unwrap().into();
    inner.signature = body["signature"].as_str().unwrap().into();
    Json(json!({}))
}

async fn detail(
    State(mock): State<Shared>,
    Path(id): Path<String>,
) -> Result<Json<Value>, StatusCode> {
    let inner = mock.inner.lock().unwrap();
    let envelope = Envelope::decode(&inner.payload).ok_or(StatusCode::NOT_FOUND)?;
    assert_eq!(id, envelope.id);
    Ok(Json(json!({
        "id": id, "state": inner.state.unwrap_or("uploading"), "bytes": envelope.bytes, "chunks": envelope.chunks,
        "payload": inner.payload, "received": inner.chunks.keys().collect::<Vec<_>>(),
    })))
}

async fn put_chunk(
    State(mock): State<Shared>,
    Path((_, index)): Path<(String, u32)>,
    body: Bytes,
) -> StatusCode {
    let mut inner = mock.inner.lock().unwrap();
    if inner.fail_first_put && !inner.failed {
        inner.failed = true;
        return StatusCode::SERVICE_UNAVAILABLE;
    }
    inner.puts.push(index);
    inner.chunks.insert(index, body.to_vec());
    StatusCode::NO_CONTENT
}

async fn cancel(State(mock): State<Shared>) -> StatusCode {
    mock.inner.lock().unwrap().cancelled = true;
    StatusCode::NO_CONTENT
}

struct World {
    mock: Shared,
    client: Arc<Client>,
    mac_secrets: Secrets,
    phone: Identity,
}

fn world(configure: impl FnOnce(&mut Inner), hostile: bool) -> World {
    let phone_secrets = generate_secrets();
    let mac_secrets = generate_secrets();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let mut inner = Inner::default();
    configure(&mut inner);
    let mock = Arc::new(Mock {
        inner: Mutex::new(inner),
        origin: origin.clone(),
        mac: Identity::new(&mac_secrets).unwrap(),
        phone: Identity::new(&phone_secrets).unwrap(),
        hostile,
    });
    let app = Router::new()
        .route(
            "/v1/auth/challenge",
            post(|| async { Json(json!({"nonce": "00"})) }),
        )
        .route(
            "/v1/auth/device",
            post(|| async {
                (
                    [(SET_COOKIE, format!("unspool_device={}", "ab".repeat(32)))],
                    Json(json!({})),
                )
            }),
        )
        .route("/v1/pairs", get(pairs))
        .route("/v1/pairs/claim", post(claim))
        .route("/v1/pairs/{id}/approve", post(approve))
        .route("/v1/transfers", post(create))
        .route("/v1/transfers/{id}", get(detail).delete(cancel))
        .route("/v1/transfers/{id}/chunks/{index}", put(put_chunk))
        .with_state(mock.clone());
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
    });
    World {
        client: Client::new(origin, phone_secrets.clone()).unwrap(),
        phone: Identity::new(&phone_secrets).unwrap(),
        mac_secrets,
        mock,
    }
}

fn file(length: usize) -> (tempfile::TempDir, String, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let bytes: Vec<u8> = (0..length).map(|i| (i * 7 % 253) as u8).collect();
    let path = dir.path().join("photo.heic");
    std::fs::write(&path, &bytes).unwrap();
    (dir, path.to_string_lossy().into_owned(), bytes)
}

struct Record(Mutex<Vec<(u64, u64)>>, Option<usize>);

impl UploadProgress for Record {
    fn update(&self, sent: u64, total: u64) -> bool {
        let mut seen = self.0.lock().unwrap();
        seen.push((sent, total));
        self.1.is_none_or(|stop| seen.len() < stop)
    }
}

fn open_all(world: &World) -> (Envelope, seal::Manifest, Vec<u8>) {
    let inner = world.mock.inner.lock().unwrap();
    let envelope = Envelope::decode(&inner.payload).unwrap();
    let (key, manifest) = envelope.open(&world.mac_secrets.agreement).unwrap();
    let mut plain = Vec::new();
    for index in 0..envelope.chunks {
        let sealed = inner.chunks.get(&index).expect("chunk stored");
        plain.extend(seal::open_chunk(&key, &envelope.id, index, envelope.chunks, sealed).unwrap());
    }
    (envelope, manifest, plain)
}

#[test]
fn secrets_are_valid_and_unique() {
    let a = generate_secrets();
    let b = generate_secrets();
    assert!(Identity::new(&a).is_ok());
    assert_ne!(a.device, b.device);
    assert_ne!(a.root, b.root);
    assert!(
        Identity::new(&Secrets {
            device: vec![0; 32],
            ..a.clone()
        })
        .is_err()
    );
    assert!(
        Identity::new(&Secrets {
            root: vec![0; 32],
            ..a.clone()
        })
        .is_err()
    );
    assert!(
        Identity::new(&Secrets {
            agreement: vec![1; 5],
            ..a
        })
        .is_err()
    );
}

#[test]
fn only_bare_origins_are_accepted() {
    for bad in [
        "unspool.example",
        "ftp://x",
        "https://",
        "https://x/p",
        "https://u@x",
    ] {
        assert!(
            Client::new(bad.into(), generate_secrets()).is_err(),
            "{bad}"
        );
    }
    assert!(Client::new("https://unspool.example/".into(), generate_secrets()).is_ok());
}

#[test]
fn a_file_is_sealed_for_the_mac_and_uploaded_with_retries() {
    let world = world(|inner| inner.fail_first_put = true, false);
    let (_dir, path, bytes) = file(2 * seal::CHUNK + 4321);
    let progress = Arc::new(Record(Mutex::default(), None));
    let id = world
        .client
        .send(
            PAIR.into(),
            path,
            None,
            Some("image/heic".into()),
            Some(progress.clone()),
        )
        .unwrap();

    let (envelope, manifest, plain) = open_all(&world);
    assert_eq!(envelope.id, id);
    assert_eq!(plain, bytes);
    assert_eq!(manifest.name, "photo.heic");
    assert_eq!(manifest.mime, "image/heic");
    assert_eq!(manifest.size, bytes.len() as u64);
    assert_eq!(manifest.sha256, digest(&bytes));
    let inner = world.mock.inner.lock().unwrap();
    assert!(device::verify(
        &world.phone.public_key,
        &device::seal_message(&inner.payload),
        &inner.signature
    ));
    let route = seal::Route {
        pair: PAIR,
        from: &world.phone.id,
        to: &world.mock.mac.id,
    };
    assert!(envelope.matches(route, envelope.created));
    assert_eq!(inner.puts, vec![0, 1, 2]);
    let seen = progress.0.lock().unwrap();
    assert_eq!(seen.last(), Some(&(bytes.len() as u64, bytes.len() as u64)));
    assert!(seen.windows(2).all(|w| w[0].0 < w[1].0));
    assert!(envelope.open(&world.phone.agree).is_none());
}

#[test]
fn empty_files_are_sent_as_one_empty_chunk() {
    let world = world(|_| {}, false);
    let (_dir, path, _) = file(0);
    world
        .client
        .send(PAIR.into(), path, Some("empty".into()), None, None)
        .unwrap();
    let (_, manifest, plain) = open_all(&world);
    assert!(plain.is_empty());
    assert_eq!(manifest.name, "empty");
    assert_eq!(manifest.mime, "application/octet-stream");
}

#[test]
fn an_interrupted_upload_resumes_without_resending_stored_chunks() {
    let world = world(|_| {}, false);
    let (_dir, path, bytes) = file(3 * seal::CHUNK + 10);
    let stop = Arc::new(Record(Mutex::default(), Some(1)));
    let error = world
        .client
        .send(PAIR.into(), path.clone(), None, None, Some(stop))
        .unwrap_err();
    assert!(matches!(error, ClientError::Cancelled));
    let id = Envelope::decode(&world.mock.inner.lock().unwrap().payload)
        .unwrap()
        .id;
    assert_eq!(world.client.status(id.clone()).unwrap().stored, Some(1));

    world.client.resume(id, path, None).unwrap();
    assert_eq!(world.mock.inner.lock().unwrap().puts, vec![0, 1, 2, 3]);
    assert_eq!(open_all(&world).2, bytes);
}

#[test]
fn resuming_rejects_a_file_of_a_different_size() {
    let world = world(|_| {}, false);
    let (_dir, path, _) = file(seal::CHUNK + 5);
    let stop = Arc::new(Record(Mutex::default(), Some(1)));
    let _ = world.client.send(PAIR.into(), path, None, None, Some(stop));
    let id = Envelope::decode(&world.mock.inner.lock().unwrap().payload)
        .unwrap()
        .id;
    let (_other, other, _) = file(seal::CHUNK + 6);
    assert!(matches!(
        world.client.resume(id, other, None),
        Err(ClientError::Invalid { .. })
    ));
}

#[test]
fn sending_requires_a_verified_pairing_and_an_existing_file() {
    let world = world(|_| {}, false);
    let (_dir, path, _) = file(10);
    assert!(matches!(
        world.client.send("ee".repeat(16), path, None, None, None),
        Err(ClientError::Invalid { .. })
    ));
    assert!(matches!(
        world
            .client
            .send(PAIR.into(), "/nonexistent/file".into(), None, None, None),
        Err(ClientError::Io { .. })
    ));
    assert!(world.mock.inner.lock().unwrap().payload.is_empty());
}

#[test]
fn long_names_are_clipped_on_a_character_boundary() {
    let world = world(|_| {}, false);
    let (_dir, path, _) = file(10);
    world
        .client
        .send(PAIR.into(), path, Some("é".repeat(400)), None, None)
        .unwrap();
    let (_, manifest, _) = open_all(&world);
    assert!(manifest.name.len() <= 255 && manifest.name.chars().all(|c| c == 'é'));
}

#[test]
fn pairing_signs_only_a_transcript_that_binds_this_phone() {
    let world = world(|_| {}, false);
    let invite = Invite {
        v: Invite::VERSION,
        origin: world.mock.origin.clone(),
        id: PAIR.into(),
        capability: CAPABILITY.into(),
        mac: world.mock.mac.id.clone(),
    };
    let pairing = world.client.pair(invite.uri()).unwrap();
    assert_eq!(pairing.id, PAIR);
    assert_eq!(pairing.peer, world.mock.mac.id);
    let inner = world.mock.inner.lock().unwrap();
    assert!(inner.approved);
    assert_eq!(
        inner.claim_auth.as_deref(),
        Some(world.phone.root_public.as_str())
    );
    drop(inner);

    let other = Invite {
        origin: "https://elsewhere.example".into(),
        ..invite.clone()
    };
    assert!(matches!(
        world.client.pair(other.uri()),
        Err(ClientError::Invalid { .. })
    ));
    assert!(matches!(
        world.client.pair("junk".into()),
        Err(ClientError::Invalid { .. })
    ));
}

#[test]
fn a_hostile_transcript_is_never_signed() {
    let world = world(|_| {}, true);
    let invite = Invite {
        v: Invite::VERSION,
        origin: world.mock.origin.clone(),
        id: PAIR.into(),
        capability: CAPABILITY.into(),
        mac: world.mock.mac.id.clone(),
    };
    assert!(matches!(
        world.client.pair(invite.uri()),
        Err(ClientError::Invalid { .. })
    ));
    assert!(!world.mock.inner.lock().unwrap().approved);
    assert!(world.client.pairings().unwrap().is_empty());
}

#[test]
fn pairings_must_bind_this_phone_and_carry_both_signatures() {
    let world = world(|_| {}, false);
    let good = transcript(&world.mock, CAPABILITY);
    let stranger = Identity::new(&generate_secrets()).unwrap();
    let parse = |value: Value| serde_json::from_value::<PairInfo>(value).unwrap();
    let ok = |value: Value| verify(&parse(value), &world.phone).is_some();
    assert!(ok(info(&world.mock, &good, true)));
    assert!(!ok(info(&world.mock, &good, false)));
    assert!(verify(&parse(info(&world.mock, &good, true)), &stranger).is_none());
    for change in [
        (|t: &mut Transcript| t.root = "00".repeat(32)) as fn(&mut Transcript),
        |t| t.phone_agree = "11".repeat(32),
        |t| t.mac_agree = "0".repeat(64),
        |t| t.mac = "ee".repeat(32),
        |t| t.id = "ee".repeat(16),
    ] {
        let mut altered = good.clone();
        change(&mut altered);
        assert!(!ok(info(&world.mock, &altered, true)));
    }
    let mut forged = info(&world.mock, &good, true);
    forged["mac_signature"] = forged["phone_signature"].clone();
    assert!(!ok(forged));
    let invite = Invite {
        v: Invite::VERSION,
        origin: world.mock.origin.clone(),
        id: PAIR.into(),
        capability: "ab".repeat(32),
        mac: world.mock.mac.id.clone(),
    };
    assert!(!acceptable(&good, &invite, &world.phone));
}

#[test]
fn cancel_reaches_the_service() {
    let world = world(|_| {}, false);
    world.client.cancel("ab".repeat(16)).unwrap();
    assert!(world.mock.inner.lock().unwrap().cancelled);
}

#[test]
fn resuming_a_finished_transfer_is_a_no_op_and_a_dead_one_is_an_error() {
    let world = world(|_| {}, false);
    let (_dir, path, _) = file(seal::CHUNK + 5);
    let stop = Arc::new(Record(Mutex::default(), Some(1)));
    let _ = world
        .client
        .send(PAIR.into(), path.clone(), None, None, Some(stop));
    let id = Envelope::decode(&world.mock.inner.lock().unwrap().payload)
        .unwrap()
        .id;
    for state in ["ready", "delivered"] {
        world.mock.inner.lock().unwrap().state = Some(state);
        world.client.resume(id.clone(), path.clone(), None).unwrap();
        assert_eq!(world.mock.inner.lock().unwrap().puts, vec![0]);
    }
    world.mock.inner.lock().unwrap().state = Some("failed");
    assert!(matches!(
        world.client.resume(id, path, None),
        Err(ClientError::Invalid { .. })
    ));
}
