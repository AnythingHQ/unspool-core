use std::{
    collections::{HashMap, VecDeque},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::Result;
use axum::{
    Json, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{post, put},
};
use mdns_sd::{ServiceDaemon, ServiceInfo};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use unspool_proto::{
    device,
    seal::{self, Envelope},
};

use crate::{
    receive::{self, Opened, Sink},
    rules::Decision,
    watch::Agent,
};

const SERVICE: &str = "_unspool._tcp.local.";
const MAX_SESSIONS: usize = 4;
const IDLE: Duration = Duration::from_secs(60);
const REMEMBERED: usize = 64;

struct Session {
    opened: Opened,
    sink: Sink,
    next: u32,
    touched: Instant,
}

pub struct Lan {
    agent: Arc<Agent>,
    sessions: Mutex<HashMap<String, Session>>,
    finished: Mutex<VecDeque<String>>,
}

type Shared = Arc<Lan>;
type Reply = (StatusCode, Json<Value>);

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn refuse(code: StatusCode, why: &str) -> Reply {
    (code, Json(json!({"error": why})))
}

fn receipt(agent: &Agent, id: &str, accepted: bool) -> Value {
    let signature = device::sign(
        &agent.me.device_secret,
        &device::receipt_message(id, accepted),
    );
    json!({"accepted": accepted, "receipt": signature})
}

#[derive(Deserialize)]
struct Open {
    payload: String,
    signature: String,
}

impl Lan {
    async fn sweep(&self) {
        let stale: Vec<Session> = {
            let mut sessions = self.sessions.lock().await;
            let ids: Vec<String> = sessions
                .iter()
                .filter(|(_, s)| s.touched.elapsed() > IDLE)
                .map(|(id, _)| id.clone())
                .collect();
            ids.iter().filter_map(|id| sessions.remove(id)).collect()
        };
        for session in stale {
            session.sink.abort().await;
        }
    }
}

async fn open(State(lan): State<Shared>, Json(input): Json<Open>) -> Reply {
    lan.sweep().await;
    let agent = &lan.agent;
    let Some(envelope) = Envelope::decode(&input.payload) else {
        return refuse(StatusCode::BAD_REQUEST, "malformed envelope");
    };
    let peers = agent.trusted();
    let Some(peer) = peers
        .iter()
        .find(|p| p.pair == envelope.pair && p.phone == envelope.from)
    else {
        return refuse(StatusCode::FORBIDDEN, "unknown sender");
    };
    if envelope.created.abs_diff(now_ms() as i64) > seal::CREATED_SKEW_MS {
        return refuse(StatusCode::CONFLICT, "stale envelope");
    }
    if lan.finished.lock().await.contains(&envelope.id) {
        return refuse(StatusCode::CONFLICT, "already received");
    }
    let opened = match receive::open(
        &agent.me,
        peer,
        &envelope.id,
        &input.payload,
        &input.signature,
        (envelope.bytes, envelope.chunks),
    ) {
        Ok(opened) => opened,
        Err(why) => return refuse(StatusCode::FORBIDDEN, why),
    };
    if agent.rules.decide(&opened.manifest, false) != Decision::Accept {
        return refuse(StatusCode::CONFLICT, "use the service");
    }
    let mut sessions = lan.sessions.lock().await;
    if sessions.len() >= MAX_SESSIONS || sessions.contains_key(&envelope.id) {
        return refuse(StatusCode::CONFLICT, "busy");
    }
    let Ok(sink) = Sink::create(&agent.dest, &envelope.id, &opened.manifest).await else {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "cannot write");
    };
    sessions.insert(
        envelope.id.clone(),
        Session {
            opened,
            sink,
            next: 0,
            touched: Instant::now(),
        },
    );
    (StatusCode::NO_CONTENT, Json(Value::Null))
}

async fn chunk(
    State(lan): State<Shared>,
    Path((id, index)): Path<(String, u32)>,
    body: Bytes,
) -> Reply {
    let agent = &lan.agent;
    let Some(mut session) = lan.sessions.lock().await.remove(&id) else {
        return refuse(StatusCode::NOT_FOUND, "no such transfer");
    };
    let envelope = session.opened.envelope.clone();
    if index != session.next {
        session.sink.abort().await;
        return refuse(StatusCode::CONFLICT, "chunks must arrive in order");
    }
    if seal::chunk_len(envelope.bytes, envelope.chunks, index) != Some(body.len() as u64) {
        session.sink.abort().await;
        return refuse(StatusCode::BAD_REQUEST, "wrong chunk size");
    }
    let Some(plain) =
        seal::open_chunk(&session.opened.file_key, &id, index, envelope.chunks, &body)
    else {
        session.sink.abort().await;
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(receipt(agent, &id, false)),
        );
    };
    if session.sink.write(&plain).await.is_err() {
        session.sink.abort().await;
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "cannot write");
    }
    session.next += 1;
    session.touched = Instant::now();
    if session.next < envelope.chunks {
        lan.sessions.lock().await.insert(id, session);
        return (StatusCode::NO_CONTENT, Json(Value::Null));
    }
    match session.sink.finish(&agent.dest).await {
        Ok(Ok(delivered)) => {
            if agent.deliver(&delivered).await.is_err() {
                return refuse(StatusCode::INTERNAL_SERVER_ERROR, "cannot deliver");
            }
            let mut finished = lan.finished.lock().await;
            finished.push_back(id.clone());
            if finished.len() > REMEMBERED {
                finished.pop_front();
            }
            (StatusCode::OK, Json(receipt(agent, &id, true)))
        }
        Ok(Err(_)) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(receipt(agent, &id, false)),
        ),
        Err(_) => refuse(StatusCode::INTERNAL_SERVER_ERROR, "cannot write"),
    }
}

pub fn router(agent: Arc<Agent>) -> Router {
    let lan = Arc::new(Lan {
        agent,
        sessions: Mutex::new(HashMap::new()),
        finished: Mutex::new(VecDeque::new()),
    });
    Router::new()
        .route(
            "/lan/v1/transfers",
            post(open).layer(DefaultBodyLimit::max(16 * 1024)),
        )
        .route(
            "/lan/v1/transfers/{id}/chunks/{index}",
            put(chunk).layer(DefaultBodyLimit::max(seal::CHUNK + seal::TAG)),
        )
        .with_state(lan)
}

pub async fn serve(agent: Arc<Agent>) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("0.0.0.0:0").await?;
    let port = listener.local_addr()?.port();
    let id = agent.me.id.clone();
    let daemon = ServiceDaemon::new()?;
    let info = ServiceInfo::new(
        SERVICE,
        &id[..16],
        &format!("unspool-{}.local.", &id[..16]),
        "",
        port,
        &[("id", id.as_str())][..],
    )?
    .enable_addr_auto();
    daemon.register(info)?;
    tracing::info!(port, "listening for nearby phones");
    let served = axum::serve(listener, router(agent)).await;
    let _ = daemon.shutdown();
    Ok(served?)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use unspool_proto::{
        content,
        seal::{Header, Manifest, Random, seal_chunk, seal_envelope},
    };

    use super::*;
    use crate::{
        pair::{
            Peer,
            tests::{identity, phone},
        },
        rules::{Clip, Rules},
        store::Home,
    };

    const PAIR: &str = "fedcba9876543210fedcba9876543210";

    struct Rig {
        base: String,
        agent: Arc<Agent>,
        dest: tempfile::TempDir,
        phone_secret: [u8; 32],
        phone_id: String,
        _home: tempfile::TempDir,
        _keep: tempfile::TempDir,
    }

    struct Sent {
        id: String,
        payload: String,
        signature: String,
        chunks: Vec<Vec<u8>>,
    }

    async fn rig(rules: Rules) -> Rig {
        let (keep, me) = identity();
        let home_dir = tempfile::tempdir().unwrap();
        let dest = tempfile::tempdir().unwrap();
        let phone = phone();
        let (_pause, paused) = tokio::sync::watch::channel(false);
        let (agent, _updates) = Agent::new(
            "http://127.0.0.1:1",
            dest.path().to_path_buf(),
            &Home::at(home_dir.path()),
            Arc::new(me),
            rules,
            paused,
        )
        .unwrap();
        agent.trust(vec![Peer {
            pair: PAIR.into(),
            phone: phone.id.clone(),
            phone_key: phone.key.clone(),
        }]);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/lan/v1/transfers", listener.local_addr().unwrap());
        let app = router(agent.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Rig {
            base,
            agent,
            dest,
            phone_secret: phone.secret,
            phone_id: phone.id,
            _home: home_dir,
            _keep: keep,
        }
    }

    impl Rig {
        fn send(&self, id: &str, name: &str, mime: &str, plain: &[u8], created: i64) -> Sent {
            let key = [5u8; 32];
            let manifest = Manifest {
                name: name.into(),
                mime: mime.into(),
                size: plain.len() as u64,
                sha256: hex::encode(sha2::Sha256::digest(plain)),
            };
            let envelope = seal_envelope(
                Header {
                    id,
                    pair: PAIR,
                    from: &self.phone_id,
                    to: &self.agent.me.id,
                    created,
                },
                &manifest,
                &self.agent.me.agreement_key,
                &Random {
                    file_key: key,
                    eph_secret: [6; 32],
                    wrap_nonce: [7; 24],
                    manifest_nonce: [8; 24],
                },
            )
            .unwrap();
            let chunks = plain
                .chunks(seal::CHUNK)
                .map(<[u8]>::to_vec)
                .chain(plain.is_empty().then(Vec::new))
                .enumerate()
                .map(|(i, part)| seal_chunk(&key, id, i as u32, envelope.chunks, &part).unwrap())
                .collect();
            let payload = envelope.encode();
            Sent {
                id: id.into(),
                signature: device::sign(&self.phone_secret, &device::seal_message(&payload))
                    .unwrap(),
                payload,
                chunks,
            }
        }

        async fn open(&self, sent: &Sent) -> u16 {
            reqwest::Client::new()
                .post(&self.base)
                .json(&json!({"payload": sent.payload, "signature": sent.signature}))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }

        async fn put(&self, sent: &Sent, index: usize, data: Vec<u8>) -> (u16, Value) {
            let response = reqwest::Client::new()
                .put(format!("{}/{}/chunks/{index}", self.base, sent.id))
                .body(data)
                .send()
                .await
                .unwrap();
            let code = response.status().as_u16();
            (code, response.json().await.unwrap_or(Value::Null))
        }

        fn files(&self) -> Vec<PathBuf> {
            let mut names: Vec<PathBuf> = std::fs::read_dir(self.dest.path())
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            names.sort();
            names
        }

        fn proven(&self, id: &str, reply: &Value, accepted: bool) -> bool {
            reply["accepted"] == accepted
                && device::verify(
                    &self.agent.me.public_key,
                    &device::receipt_message(id, accepted),
                    reply["receipt"].as_str().unwrap_or_default(),
                )
        }
    }

    fn now() -> i64 {
        now_ms() as i64
    }

    fn payload(length: usize) -> Vec<u8> {
        (0..length).map(|i| (i * 13 % 251) as u8).collect()
    }

    use sha2::Digest;

    const ID: &str = "0123456789abcdef0123456789abcdef";

    #[tokio::test]
    async fn a_paired_phone_delivers_a_multi_chunk_file_with_a_signed_receipt() {
        let rig = rig(Rules::default()).await;
        let plain = payload(2 * seal::CHUNK + 777);
        let sent = rig.send(ID, "holiday.bin", "application/octet-stream", &plain, now());
        assert_eq!(rig.open(&sent).await, 204);
        for index in 0..2 {
            assert_eq!(
                rig.put(&sent, index, sent.chunks[index].clone()).await.0,
                204
            );
        }
        let (code, reply) = rig.put(&sent, 2, sent.chunks[2].clone()).await;
        assert_eq!(code, 200);
        assert!(rig.proven(ID, &reply, true));
        assert_eq!(
            std::fs::read(rig.dest.path().join("holiday.bin")).unwrap(),
            plain
        );
        assert_eq!(rig.files().len(), 1);
        assert_eq!(rig.open(&sent).await, 409);
    }

    #[tokio::test]
    async fn out_of_order_or_damaged_chunks_leave_nothing_and_say_so() {
        let rig = rig(Rules::default()).await;
        let plain = payload(seal::CHUNK + 5);
        let sent = rig.send(ID, "a.bin", "application/octet-stream", &plain, now());
        assert_eq!(rig.open(&sent).await, 204);
        assert_eq!(rig.put(&sent, 1, sent.chunks[1].clone()).await.0, 409);
        assert!(rig.files().is_empty());
        assert_eq!(rig.put(&sent, 0, sent.chunks[0].clone()).await.0, 404);

        assert_eq!(rig.open(&sent).await, 204);
        let mut bad = sent.chunks[0].clone();
        bad[7] ^= 1;
        let (code, reply) = rig.put(&sent, 0, bad).await;
        assert_eq!(code, 422);
        assert!(rig.proven(ID, &reply, false));
        assert!(rig.files().is_empty());

        assert_eq!(rig.open(&sent).await, 204);
        assert_eq!(rig.put(&sent, 0, vec![0; 10]).await.0, 400);
        assert!(rig.files().is_empty());
    }

    #[tokio::test]
    async fn only_fresh_signed_envelopes_from_paired_phones_open_a_session() {
        let rig = rig(Rules::default()).await;
        let plain = payload(10);
        let mut sent = rig.send(ID, "a.bin", "application/octet-stream", &plain, now());
        sent.signature = "00".repeat(64);
        assert_eq!(rig.open(&sent).await, 403);

        let stale = rig.send(
            ID,
            "a.bin",
            "application/octet-stream",
            &plain,
            now() - 3_600_000,
        );
        assert_eq!(rig.open(&stale).await, 409);

        rig.agent.trust(Vec::new());
        let sent = rig.send(ID, "a.bin", "application/octet-stream", &plain, now());
        assert_eq!(rig.open(&sent).await, 403);
        assert!(rig.files().is_empty());
    }

    #[tokio::test]
    async fn anything_needing_approval_is_declined_so_the_sender_uses_the_service() {
        let rig = rig(Rules {
            max_bytes: 100,
            ..Rules::default()
        })
        .await;
        let held = rig.send(
            ID,
            "run.command",
            "application/octet-stream",
            b"echo",
            now(),
        );
        assert_eq!(rig.open(&held).await, 409);
        let big = rig.send(
            ID,
            "big.bin",
            "application/octet-stream",
            &payload(101),
            now(),
        );
        assert_eq!(rig.open(&big).await, 409);
        let clip = rig.send(ID, "c.txt", content::CLIPBOARD_MIME, b"secret", now());
        assert_eq!(rig.open(&clip).await, 409);
        assert!(rig.files().is_empty());
    }

    #[tokio::test]
    async fn links_are_saved_as_bookmarks_and_clipboard_falls_back_to_a_file() {
        let rig = rig(Rules {
            clipboard: Clip::Copy,
            ..Rules::default()
        })
        .await;
        let link = rig.send(
            ID,
            "x.url",
            content::LINK_MIME,
            b"https://example.com/a?b=1&c=2",
            now(),
        );
        assert_eq!(rig.open(&link).await, 204);
        assert_eq!(rig.put(&link, 0, link.chunks[0].clone()).await.0, 200);
        let saved = std::fs::read_to_string(rig.dest.path().join("example.com.webloc")).unwrap();
        assert!(saved.contains("https://example.com/a?b=1&amp;c=2"));

        let id = "11111111111111111111111111111111";
        let clip = rig.send(
            id,
            "clipboard.txt",
            content::CLIPBOARD_MIME,
            "héllo".as_bytes(),
            now(),
        );
        assert_eq!(rig.open(&clip).await, 204);
        assert_eq!(rig.put(&clip, 0, clip.chunks[0].clone()).await.0, 200);
        assert_eq!(
            std::fs::read_to_string(rig.dest.path().join("clipboard.txt")).unwrap(),
            "héllo"
        );

        let id = "22222222222222222222222222222222";
        let evil = rig.send(
            id,
            "x.url",
            content::LINK_MIME,
            b"javascript:alert(1)",
            now(),
        );
        assert_eq!(rig.open(&evil).await, 204);
        let (code, reply) = rig.put(&evil, 0, evil.chunks[0].clone()).await;
        assert_eq!(code, 422);
        assert!(rig.proven(id, &reply, false));
        assert_eq!(rig.files().len(), 2);
    }

    #[tokio::test]
    async fn only_a_few_sessions_may_be_open_at_once() {
        let rig = rig(Rules::default()).await;
        for n in 0..MAX_SESSIONS {
            let id = format!("{n:032x}");
            let sent = rig.send(
                &id,
                "a.bin",
                "application/octet-stream",
                &payload(10),
                now(),
            );
            assert_eq!(rig.open(&sent).await, 204);
        }
        let extra = rig.send(ID, "a.bin", "application/octet-stream", &payload(10), now());
        assert_eq!(rig.open(&extra).await, 409);
    }
}
