use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    time::Duration,
};

use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use unspool_proto::{
    content::{self, Kind},
    device, seal,
};

use crate::{
    Client, Error,
    http::{Body, Http},
    pairing::Verified,
    send::retryable,
};

#[derive(Debug, Clone, uniffi::Record)]
pub struct Incoming {
    pub id: String,
    pub pair: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct Received {
    pub id: String,
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub kind: String,
    pub path: Option<String>,
    pub text: Option<String>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
    pair: String,
    sender: String,
    receiver: String,
    payload: String,
    signature: String,
    bytes: u64,
    chunks: u32,
}

#[derive(Deserialize)]
struct Listing {
    inbox: Vec<Entry>,
}

fn label(kind: Kind) -> String {
    match kind {
        Kind::File => "file",
        Kind::Link => "link",
        Kind::Clipboard => "clipboard",
    }
    .to_owned()
}

fn place(part: &Path, dir: &Path, name: &str) -> Result<PathBuf, Error> {
    for n in 0..10_000 {
        let candidate = dir.join(content::numbered(name, n));
        match fs::hard_link(part, &candidate) {
            Ok(()) => {
                fs::remove_file(part)?;
                return Ok(candidate);
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::invalid("too many files share that name"))
}

fn chunk(http: &Http, id: &str, index: u32) -> Result<Vec<u8>, Error> {
    let mut delay = Duration::from_millis(500);
    for attempt in 0..4 {
        match http.call(
            Method::GET,
            &format!("/v1/transfers/{id}/chunks/{index}"),
            Body::Empty,
            None,
        ) {
            Ok(response) => {
                return response
                    .bytes()
                    .map(|bytes| bytes.to_vec())
                    .map_err(|e| Error::Network {
                        message: e.to_string(),
                    });
            }
            Err(error) if attempt < 3 && retryable(&error) => {
                std::thread::sleep(delay);
                delay *= 2;
            }
            Err(error) => return Err(error),
        }
    }
    Err(Error::invalid("unreachable"))
}

impl Client {
    fn open_entry(
        &self,
        entry: &Entry,
        peers: &[Verified],
    ) -> Result<seal::Accepted, seal::Refusal> {
        let me = &self.http.me;
        let peer = peers
            .iter()
            .find(|v| v.id == entry.pair && v.peer == entry.sender && entry.receiver == me.id)
            .ok_or(seal::Refusal::Route)?;
        let accepted = seal::accept(
            &entry.payload,
            &entry.signature,
            &peer.peer_key,
            seal::Route {
                pair: &entry.pair,
                from: &entry.sender,
                to: &me.id,
            },
            &me.agree,
        )?;
        let shape = (entry.bytes, entry.chunks);
        if accepted.envelope.id == entry.id && seal::layout(accepted.manifest.size) == shape {
            Ok(accepted)
        } else {
            Err(seal::Refusal::Envelope)
        }
    }

    fn settle(&self, id: &str, accepted: bool) -> Result<(), Error> {
        let signature = device::sign(&self.http.me.device, &device::receipt_message(id, accepted))
            .ok_or_else(|| Error::invalid("cannot sign"))?;
        let body = serde_json::to_vec(&json!({"accepted": accepted, "signature": signature}))
            .map_err(|_| Error::invalid("cannot encode the receipt"))?;
        match self.http.call(
            Method::POST,
            &format!("/v1/transfers/{id}/receipt"),
            Body::Json(body),
            None,
        ) {
            Ok(_) | Err(Error::Status { code: 404 | 409 }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn entry(&self, id: &str) -> Result<Entry, Error> {
        self.http.json(
            Method::GET,
            &format!("/v1/transfers/{id}"),
            Body::Empty,
            None,
        )
    }
}

#[uniffi::export]
impl Client {
    pub fn inbox(&self) -> Result<Vec<Incoming>, Error> {
        let peers = self.verified()?;
        let listing: Listing = self
            .http
            .json(Method::GET, "/v1/transfers", Body::Empty, None)?;
        Ok(listing
            .inbox
            .iter()
            .filter_map(|entry| {
                let accepted = self.open_entry(entry, &peers).ok()?;
                let manifest = accepted.manifest;
                Some(Incoming {
                    id: entry.id.clone(),
                    pair: entry.pair.clone(),
                    kind: label(Kind::of(&manifest.mime)),
                    name: manifest.name,
                    mime: manifest.mime,
                    size: manifest.size,
                })
            })
            .collect())
    }

    pub fn receive(&self, transfer: String, directory: String) -> Result<Received, Error> {
        let entry = self.entry(&transfer)?;
        let accepted = match self.open_entry(&entry, &self.verified()?) {
            Ok(accepted) => accepted,
            Err(refusal) => {
                self.settle(&transfer, false)?;
                return Err(Error::invalid(refusal.reason()));
            }
        };
        let manifest = &accepted.manifest;
        let kind = Kind::of(&manifest.mime);
        if kind
            .limit()
            .is_some_and(|limit| manifest.size > limit as u64)
        {
            self.settle(&transfer, false)?;
            return Err(Error::invalid("the content is too large for its type"));
        }
        let dir = PathBuf::from(&directory);
        fs::create_dir_all(&dir)?;
        let part = dir.join(format!(".unspool-{transfer}.part"));
        let mut file = fs::File::create(&part)?;
        let result = (|| -> Result<Option<&'static str>, Error> {
            let mut hasher = Sha256::new();
            let mut written = 0u64;
            for index in 0..accepted.envelope.chunks {
                let sealed = chunk(&self.http, &transfer, index)?;
                if seal::chunk_len(entry.bytes, entry.chunks, index) != Some(sealed.len() as u64) {
                    return Ok(Some("a chunk has the wrong size"));
                }
                let Some(plain) =
                    seal::open_chunk(&accepted.file_key, &transfer, index, entry.chunks, &sealed)
                else {
                    return Ok(Some("a chunk failed authentication"));
                };
                hasher.update(&plain);
                written += plain.len() as u64;
                file.write_all(&plain)?;
            }
            file.sync_all()?;
            Ok(if written != manifest.size {
                Some("the file size does not match its manifest")
            } else if hex::encode(hasher.finalize()) != manifest.sha256 {
                Some("the file hash does not match its manifest")
            } else {
                None
            })
        })();
        let flaw = match result {
            Ok(flaw) => flaw,
            Err(error) => {
                let _ = fs::remove_file(&part);
                return Err(error);
            }
        };
        if let Some(reason) = flaw {
            let _ = fs::remove_file(&part);
            self.settle(&transfer, false)?;
            return Err(Error::invalid(reason));
        }
        let mut received = Received {
            id: transfer.clone(),
            name: content::sanitize(&manifest.name),
            mime: manifest.mime.clone(),
            size: manifest.size,
            kind: label(kind),
            path: None,
            text: None,
        };
        match kind {
            Kind::File => {
                received.path = Some(
                    place(&part, &dir, &received.name)?
                        .to_string_lossy()
                        .into_owned(),
                );
            }
            Kind::Link | Kind::Clipboard => {
                let bytes = fs::read(&part)?;
                let _ = fs::remove_file(&part);
                let text = if kind == Kind::Link {
                    String::from_utf8(bytes)
                        .ok()
                        .and_then(|t| content::link(&t))
                } else {
                    content::clipboard(&bytes)
                };
                let Some(text) = text else {
                    self.settle(&transfer, false)?;
                    return Err(Error::invalid("the content is not valid for its type"));
                };
                received.text = Some(text);
            }
        }
        self.settle(&transfer, true)?;
        Ok(received)
    }

    pub fn reject(&self, transfer: String) -> Result<(), Error> {
        self.settle(&transfer, false)
    }
}
