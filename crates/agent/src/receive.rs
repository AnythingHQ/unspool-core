use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use unspool_proto::{
    device,
    seal::{self, Envelope, Manifest},
};

use crate::{
    api::{Api, TransferInfo, status_of},
    pair::Peer,
    store::Identity,
};

pub enum Outcome {
    Delivered(Delivered),
    Rejected(String),
    Gone,
}

pub struct Delivered {
    pub path: PathBuf,
}

enum Streamed {
    Done,
    Bad(&'static str),
    Gone,
}

const MAX_NAME_BYTES: usize = 200;

pub fn sanitize(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim_end_matches('.');
    let mut end = trimmed.len().min(MAX_NAME_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let name = trimmed[..end].trim();
    if name.is_empty() {
        "file".to_owned()
    } else {
        name.to_owned()
    }
}

fn numbered(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_owned();
    }
    match name.rfind('.').filter(|dot| *dot > 0) {
        Some(dot) => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        None => format!("{name} ({n})"),
    }
}

fn place(part: &Path, dest: &Path, name: &str) -> Result<PathBuf> {
    for n in 0..10_000 {
        let candidate = dest.join(numbered(name, n));
        match std::fs::hard_link(part, &candidate) {
            Ok(()) => {
                std::fs::remove_file(part)?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("too many files share the name {name}")
}

#[cfg(target_os = "macos")]
async fn quarantine(path: &Path) {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let _ = tokio::process::Command::new("/usr/bin/xattr")
        .args([
            "-w",
            "com.apple.quarantine",
            &format!("0081;{stamp:x};Unspool;"),
        ])
        .arg(path)
        .status()
        .await;
}

#[cfg(not(target_os = "macos"))]
async fn quarantine(_: &Path) {}

async fn chunk(api: &Api, id: &str, index: u32) -> Result<Option<Vec<u8>>> {
    let mut delay = Duration::from_millis(500);
    for attempt in 0..4 {
        match api.chunk(id, index).await {
            Ok(data) => return Ok(Some(data)),
            Err(error) if status_of(&error) == Some(404) => return Ok(None),
            Err(error) if attempt == 3 => return Err(error),
            Err(_) => {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
        }
    }
    Ok(None)
}

async fn stream(
    api: &Api,
    envelope: &Envelope,
    file_key: &[u8; 32],
    manifest: &Manifest,
    part: &Path,
) -> Result<Streamed> {
    let mut file = tokio::fs::File::create(part)
        .await
        .with_context(|| format!("cannot write {}", part.display()))?;
    let mut hasher = Sha256::new();
    let mut written = 0u64;
    for index in 0..envelope.chunks {
        let Some(sealed) = chunk(api, &envelope.id, index).await? else {
            return Ok(Streamed::Gone);
        };
        if seal::chunk_len(envelope.bytes, envelope.chunks, index) != Some(sealed.len() as u64) {
            return Ok(Streamed::Bad("a chunk has the wrong size"));
        }
        let Some(plain) = seal::open_chunk(file_key, &envelope.id, index, envelope.chunks, &sealed)
        else {
            return Ok(Streamed::Bad("a chunk failed authentication"));
        };
        hasher.update(&plain);
        written += plain.len() as u64;
        file.write_all(&plain).await?;
    }
    file.sync_all().await?;
    if written != manifest.size {
        return Ok(Streamed::Bad("the file size does not match its manifest"));
    }
    if hex::encode(hasher.finalize()) != manifest.sha256 {
        return Ok(Streamed::Bad("the file hash does not match its manifest"));
    }
    Ok(Streamed::Done)
}

pub async fn fetch(
    api: &Api,
    me: &Identity,
    peer: &Peer,
    transfer: &TransferInfo,
    dest: &Path,
) -> Result<Outcome> {
    let reject = |why: &str| Ok(Outcome::Rejected(why.to_owned()));
    if transfer.pair != peer.pair || transfer.sender != peer.phone || transfer.receiver != me.id {
        return reject("the transfer does not belong to this pairing");
    }
    if !device::verify(
        &peer.phone_key,
        &device::seal_message(&transfer.payload),
        &transfer.signature,
    ) {
        return reject("the sender's signature is invalid");
    }
    let Some(envelope) = Envelope::decode(&transfer.payload) else {
        return reject("the envelope is malformed");
    };
    let route = seal::Route {
        pair: &peer.pair,
        from: &peer.phone,
        to: &me.id,
    };
    if envelope.id != transfer.id
        || envelope.bytes != transfer.bytes
        || envelope.chunks != transfer.chunks
        || !envelope.matches(route, envelope.created)
    {
        return reject("the envelope does not match the transfer");
    }
    let Some((file_key, manifest)) = envelope.open(&me.agree_secret) else {
        return reject("the envelope cannot be opened with this device's key");
    };
    tokio::fs::create_dir_all(dest)
        .await
        .with_context(|| format!("cannot create {}", dest.display()))?;
    let part = dest.join(format!(".unspool-{}.part", transfer.id));
    let streamed = stream(api, &envelope, &file_key, &manifest, &part).await;
    let outcome = match streamed {
        Ok(Streamed::Done) => {
            let path = place(&part, dest, &sanitize(&manifest.name))?;
            quarantine(&path).await;
            Ok(Outcome::Delivered(Delivered { path }))
        }
        Ok(Streamed::Bad(why)) => reject(why),
        Ok(Streamed::Gone) => Ok(Outcome::Gone),
        Err(error) => Err(error),
    };
    let _ = tokio::fs::remove_file(&part).await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_escape_or_hide() {
        for (input, expected) in [
            ("photo.heic", "photo.heic"),
            ("../../etc/passwd", "passwd"),
            ("..\\..\\boot.ini", "boot.ini"),
            ("/abs/path/file.txt", "file.txt"),
            (".bashrc", "bashrc"),
            ("..", "file"),
            ("", "file"),
            ("   ", "file"),
            ("a/b/", "file"),
            ("re:port?.pdf", "re_port_.pdf"),
            ("tab\there\0.txt", "tab_here_.txt"),
            ("trailing.. ", "trailing"),
            (".unspool-x.part", "unspool-x.part"),
        ] {
            assert_eq!(sanitize(input), expected, "{input:?}");
        }
        let long = "é".repeat(300);
        let clean = sanitize(&long);
        assert!(clean.len() <= MAX_NAME_BYTES && clean.chars().all(|c| c == 'é'));
    }

    #[test]
    fn duplicates_are_numbered_before_the_extension() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("archive.tar.gz", 1), "archive.tar (1).gz");
        assert_eq!(numbered("README", 3), "README (3)");
        assert_eq!(numbered("x", 1), "x (1)");
    }

    #[test]
    fn placing_never_overwrites_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "old").unwrap();
        for content in ["one", "two"] {
            let part = dir.path().join(".part");
            std::fs::write(&part, content).unwrap();
            place(&part, dir.path(), "a.txt").unwrap();
            assert!(!part.exists());
        }
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
            "old"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a (1).txt")).unwrap(),
            "one"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("a (2).txt")).unwrap(),
            "two"
        );
    }

    mod pipeline {
        use std::sync::Arc;

        use axum::{
            Json, Router,
            extract::Path as Route,
            http::{StatusCode, header::SET_COOKIE},
            response::IntoResponse,
            routing::{get, post},
        };
        use serde_json::json;
        use unspool_proto::seal::{Header, Random, seal_chunk, seal_envelope};

        use super::*;
        use crate::pair::tests::{identity, phone};

        const ID: &str = "0123456789abcdef0123456789abcdef";
        const PAIR: &str = "fedcba9876543210fedcba9876543210";

        async fn serve(chunks: Vec<Vec<u8>>) -> String {
            let chunks = Arc::new(chunks);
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
                .route(
                    "/v1/transfers/{id}/chunks/{index}",
                    get(move |Route((_, index)): Route<(String, usize)>| {
                        let chunks = chunks.clone();
                        async move {
                            match chunks.get(index) {
                                Some(data) => data.clone().into_response(),
                                None => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    }),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            tokio::spawn(async move { axum::serve(listener, app).await });
            format!("http://{address}")
        }

        struct Sent {
            transfer: TransferInfo,
            chunks: Vec<Vec<u8>>,
        }

        fn send(
            plain: &[u8],
            from: &str,
            to: &str,
            recipient: &str,
            claimed_sha: Option<String>,
            signer: &[u8; 32],
        ) -> Sent {
            let key = [5u8; 32];
            let manifest = Manifest {
                name: "../holiday photo.bin".into(),
                mime: "application/octet-stream".into(),
                size: plain.len() as u64,
                sha256: claimed_sha.unwrap_or_else(|| hex::encode(Sha256::digest(plain))),
            };
            let envelope = seal_envelope(
                Header {
                    id: ID,
                    pair: PAIR,
                    from,
                    to,
                    created: 1_700_000_000_000,
                },
                &manifest,
                recipient,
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
                .map(|(i, part)| seal_chunk(&key, ID, i as u32, envelope.chunks, &part).unwrap())
                .collect();
            let payload = envelope.encode();
            Sent {
                transfer: TransferInfo {
                    id: ID.into(),
                    pair: PAIR.into(),
                    sender: from.into(),
                    receiver: to.into(),
                    signature: device::sign(signer, &device::seal_message(&payload)).unwrap(),
                    payload,
                    bytes: envelope.bytes,
                    chunks: envelope.chunks,
                },
                chunks,
            }
        }

        fn plain() -> Vec<u8> {
            (0..2 * seal::CHUNK + 4321)
                .map(|i| (i * 31 % 251) as u8)
                .collect()
        }

        struct World {
            me: Identity,
            peer: Peer,
            phone_secret: [u8; 32],
            dir: tempfile::TempDir,
            _home: tempfile::TempDir,
        }

        fn world() -> World {
            let (home, me) = identity();
            let phone = phone();
            World {
                peer: Peer {
                    pair: PAIR.into(),
                    phone: phone.id,
                    phone_key: phone.key,
                },
                phone_secret: phone.secret,
                me,
                dir: tempfile::tempdir().unwrap(),
                _home: home,
            }
        }

        async fn receive(world: &World, sent: &Sent) -> Outcome {
            let origin = serve(sent.chunks.clone()).await;
            let me = Arc::new(Identity {
                device_secret: world.me.device_secret,
                agree_secret: world.me.agree_secret,
                public_key: world.me.public_key.clone(),
                agreement_key: world.me.agreement_key.clone(),
                id: world.me.id.clone(),
            });
            let api = Api::new(&origin, me).unwrap();
            fetch(
                &api,
                &world.me,
                &world.peer,
                &sent.transfer,
                world.dir.path(),
            )
            .await
            .unwrap()
        }

        fn files(world: &World) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(world.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        fn standard(world: &World, plain: &[u8]) -> Sent {
            send(
                plain,
                &world.peer.phone,
                &world.me.id,
                &world.me.agreement_key,
                None,
                &world.phone_secret,
            )
        }

        fn assert_rejected(outcome: Outcome) {
            assert!(matches!(outcome, Outcome::Rejected(_)));
        }

        #[tokio::test]
        async fn a_valid_transfer_is_written_byte_for_byte_without_clobbering() {
            let world = world();
            std::fs::write(world.dir.path().join("holiday photo.bin"), "mine").unwrap();
            let plain = plain();
            let sent = standard(&world, &plain);
            let Outcome::Delivered(done) = receive(&world, &sent).await else {
                panic!("not delivered");
            };
            assert_eq!(done.path.file_name().unwrap(), "holiday photo (1).bin");
            assert_eq!(std::fs::read(&done.path).unwrap(), plain);
            assert_eq!(
                std::fs::read_to_string(world.dir.path().join("holiday photo.bin")).unwrap(),
                "mine"
            );
            assert_eq!(files(&world).len(), 2);
        }

        #[tokio::test]
        async fn empty_and_single_chunk_files_are_delivered() {
            for plain in [Vec::new(), b"hello".to_vec()] {
                let world = world();
                let sent = standard(&world, &plain);
                let Outcome::Delivered(done) = receive(&world, &sent).await else {
                    panic!("not delivered");
                };
                assert_eq!(std::fs::read(done.path).unwrap(), plain);
            }
        }

        #[tokio::test]
        async fn tampered_or_inconsistent_data_is_rejected_and_leaves_nothing_behind() {
            let world = world();
            let plain = plain();
            let strangers = identity();
            let good = standard(&world, &plain);

            let mut flipped = standard(&world, &plain);
            flipped.chunks[1][100] ^= 1;
            let mut reordered = standard(&world, &plain);
            reordered.chunks.swap(0, 1);
            let mut truncated = standard(&world, &plain);
            truncated.chunks[2].pop();
            let wrong_hash = send(
                &plain,
                &world.peer.phone,
                &world.me.id,
                &world.me.agreement_key,
                Some("00".repeat(32)),
                &world.phone_secret,
            );
            let forged = send(
                &plain,
                &world.peer.phone,
                &world.me.id,
                &world.me.agreement_key,
                None,
                &[3u8; 32],
            );
            let other_recipient = send(
                &plain,
                &world.peer.phone,
                &world.me.id,
                &strangers.1.agreement_key,
                None,
                &world.phone_secret,
            );
            let mut wrong_sender = standard(&world, &plain);
            wrong_sender.transfer.sender = "ee".repeat(32);
            let mut wrong_size = standard(&world, &plain);
            wrong_size.transfer.bytes += 1;

            for sent in [
                flipped,
                reordered,
                truncated,
                wrong_hash,
                forged,
                other_recipient,
                wrong_sender,
                wrong_size,
            ] {
                assert_rejected(receive(&world, &sent).await);
                assert_eq!(files(&world), Vec::<String>::new());
            }
            assert!(matches!(
                receive(&world, &good).await,
                Outcome::Delivered(_)
            ));
        }

        #[tokio::test]
        async fn a_withdrawn_transfer_is_dropped_quietly() {
            let world = world();
            let mut sent = standard(&world, &plain());
            sent.chunks.truncate(1);
            assert!(matches!(receive(&world, &sent).await, Outcome::Gone));
            assert_eq!(files(&world), Vec::<String>::new());
        }
    }
}
