use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use tokio::{fs::File, io::AsyncWriteExt};
use unspool_proto::{
    content::{self, Kind},
    seal::{self, Envelope, Manifest},
};

use crate::{
    api::{Api, TransferInfo, status_of},
    pair::Peer,
    rules::{Decision, Rules},
    store::Identity,
    system,
};

pub enum Outcome {
    Delivered(Delivered),
    Rejected(String),
    Held(String, Manifest),
    Gone,
}

#[derive(Debug)]
pub struct Delivered {
    pub kind: Kind,
    pub name: String,
    pub path: Option<PathBuf>,
    pub text: Option<String>,
}

pub struct Opened {
    pub envelope: Envelope,
    pub file_key: [u8; 32],
    pub manifest: Manifest,
}

pub fn open(
    me: &Identity,
    peer: &Peer,
    id: &str,
    payload: &str,
    signature: &str,
    shape: (u64, u32),
) -> Result<Opened, &'static str> {
    let accepted = seal::accept(
        payload,
        signature,
        &peer.phone_key,
        seal::Route {
            pair: &peer.pair,
            from: &peer.phone,
            to: &me.id,
        },
        &me.agree_secret,
    )
    .map_err(seal::Refusal::reason)?;
    let envelope = accepted.envelope;
    if envelope.id != id || (envelope.bytes, envelope.chunks) != shape {
        return Err("the envelope does not match the transfer");
    }
    Ok(Opened {
        envelope,
        file_key: accepted.file_key,
        manifest: accepted.manifest,
    })
}

pub struct Sink {
    manifest: Manifest,
    kind: Kind,
    part: Option<(PathBuf, File)>,
    buffer: Vec<u8>,
    hasher: Sha256,
    written: u64,
}

impl Sink {
    pub async fn create(dest: &Path, id: &str, manifest: &Manifest) -> Result<Self> {
        let kind = Kind::of(&manifest.mime);
        let part = if kind == Kind::File {
            tokio::fs::create_dir_all(dest)
                .await
                .with_context(|| format!("cannot create {}", dest.display()))?;
            let path = dest.join(format!(".unspool-{id}.part"));
            let file = File::create(&path)
                .await
                .with_context(|| format!("cannot write {}", path.display()))?;
            Some((path, file))
        } else {
            None
        };
        Ok(Self {
            manifest: manifest.clone(),
            kind,
            part,
            buffer: Vec::new(),
            hasher: Sha256::new(),
            written: 0,
        })
    }

    pub async fn write(&mut self, plain: &[u8]) -> Result<()> {
        self.hasher.update(plain);
        self.written += plain.len() as u64;
        match &mut self.part {
            Some((_, file)) => file.write_all(plain).await?,
            None => self.buffer.extend_from_slice(plain),
        }
        Ok(())
    }

    pub async fn abort(self) {
        if let Some((path, _)) = self.part {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    pub async fn finish(mut self, dest: &Path) -> Result<Result<Delivered, &'static str>> {
        if let Some((_, file)) = &mut self.part {
            file.sync_all().await?;
        }
        let flaw = if self.written != self.manifest.size {
            Some("the file size does not match its manifest")
        } else if hex::encode(self.hasher.clone().finalize()) != self.manifest.sha256 {
            Some("the file hash does not match its manifest")
        } else {
            None
        };
        if let Some(flaw) = flaw {
            self.abort().await;
            return Ok(Err(flaw));
        }
        let name = content::sanitize(&self.manifest.name);
        let delivered = match self.part.take() {
            Some((part, file)) => {
                drop(file);
                let placed = place(&part, dest, &name);
                let _ = tokio::fs::remove_file(&part).await;
                let path = placed?;
                system::quarantine(&path).await;
                Delivered {
                    kind: self.kind,
                    name,
                    path: Some(path),
                    text: None,
                }
            }
            None => {
                let text = match self.kind {
                    Kind::Link => String::from_utf8(self.buffer)
                        .ok()
                        .and_then(|text| content::link(&text)),
                    _ => content::clipboard(&self.buffer),
                };
                let Some(text) = text else {
                    return Ok(Err("the content is not valid for its type"));
                };
                Delivered {
                    kind: self.kind,
                    name,
                    path: None,
                    text: Some(text),
                }
            }
        };
        Ok(Ok(delivered))
    }
}

pub fn place(part: &Path, dest: &Path, name: &str) -> Result<PathBuf> {
    for n in 0..10_000 {
        let candidate = dest.join(content::numbered(name, n));
        match std::fs::hard_link(part, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("too many files share the name {name}")
}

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

enum Streamed {
    Done(Delivered),
    Bad(&'static str),
    Gone,
}

async fn stream(api: &Api, opened: &Opened, dest: &Path) -> Result<Streamed> {
    let envelope = &opened.envelope;
    let mut sink = Sink::create(dest, &envelope.id, &opened.manifest).await?;
    for index in 0..envelope.chunks {
        let step = async {
            let Some(sealed) = chunk(api, &envelope.id, index).await? else {
                return Ok(Some(Streamed::Gone));
            };
            if seal::chunk_len(envelope.bytes, envelope.chunks, index) != Some(sealed.len() as u64)
            {
                return Ok(Some(Streamed::Bad("a chunk has the wrong size")));
            }
            let Some(plain) = seal::open_chunk(
                &opened.file_key,
                &envelope.id,
                index,
                envelope.chunks,
                &sealed,
            ) else {
                return Ok(Some(Streamed::Bad("a chunk failed authentication")));
            };
            sink.write(&plain).await?;
            Ok::<_, anyhow::Error>(None)
        }
        .await;
        match step {
            Ok(None) => {}
            Ok(Some(stop)) => {
                sink.abort().await;
                return Ok(stop);
            }
            Err(error) => {
                sink.abort().await;
                return Err(error);
            }
        }
    }
    Ok(match sink.finish(dest).await? {
        Ok(delivered) => Streamed::Done(delivered),
        Err(why) => Streamed::Bad(why),
    })
}

pub async fn fetch(
    api: &Api,
    me: &Identity,
    peer: &Peer,
    transfer: &TransferInfo,
    dest: &Path,
    rules: &Rules,
    forced: bool,
) -> Result<Outcome> {
    let reject = |why: &str| Ok(Outcome::Rejected(why.to_owned()));
    if transfer.pair != peer.pair || transfer.sender != peer.phone || transfer.receiver != me.id {
        return reject("the transfer does not belong to this pairing");
    }
    let opened = match open(
        me,
        peer,
        &transfer.id,
        &transfer.payload,
        &transfer.signature,
        (transfer.bytes, transfer.chunks),
    ) {
        Ok(opened) => opened,
        Err(why) => return reject(why),
    };
    match rules.decide(&opened.manifest, forced) {
        Decision::Reject(why) => return reject(&why),
        Decision::Hold(why) => return Ok(Outcome::Held(why, opened.manifest)),
        Decision::Accept => {}
    }
    Ok(match stream(api, &opened, dest).await? {
        Streamed::Done(delivered) => Outcome::Delivered(delivered),
        Streamed::Bad(why) => Outcome::Rejected(why.to_owned()),
        Streamed::Gone => Outcome::Gone,
    })
}

#[cfg(test)]
mod tests {
    use unspool_proto::device;

    use super::*;

    #[test]
    fn placing_never_overwrites_an_existing_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.txt"), "old").unwrap();
        for content in ["one", "two"] {
            let part = dir.path().join(".part");
            std::fs::write(&part, content).unwrap();
            place(&part, dir.path(), "a.txt").unwrap();
            std::fs::remove_file(&part).unwrap();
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
                &Rules::default(),
                false,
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
            assert_eq!(
                done.path.as_ref().unwrap().file_name().unwrap(),
                "holiday photo (1).bin"
            );
            assert_eq!(std::fs::read(done.path.as_ref().unwrap()).unwrap(), plain);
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
                assert_eq!(std::fs::read(done.path.unwrap()).unwrap(), plain);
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
