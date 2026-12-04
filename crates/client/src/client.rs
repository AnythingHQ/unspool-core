use std::{
    collections::HashSet,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use rand::{RngCore, rngs::OsRng};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;
use unspool_proto::content;
use unspool_proto::{
    device, nostr,
    pairing::{Invite, Transcript},
    seal::{self, Envelope, Header, Manifest},
};

use crate::{
    Error, Pairing, Secrets, TransferStatus, UploadProgress,
    http::{Body, Http},
    identity::Identity,
    lan,
    pairing::{self as trust, PairInfo, Verified},
    send::{self, Upload},
};

const MAX_NAME_BYTES: usize = 255;
const MAX_MIME_BYTES: usize = 127;

#[derive(uniffi::Object)]
pub struct Client {
    pub(crate) http: Http,
    lan: AtomicBool,
}

#[derive(Deserialize)]
pub(crate) struct Detail {
    pub id: String,
    pub state: String,
    pub bytes: u64,
    pub chunks: u32,
    #[serde(default)]
    pub payload: String,
    #[serde(default)]
    received: Vec<u32>,
}

#[derive(Deserialize)]
struct Outbox {
    outbox: Vec<Detail>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
}

fn clip(value: &str, limit: usize) -> String {
    let mut end = value.len().min(limit);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_owned()
}

fn status(detail: &Detail, stored: bool) -> TransferStatus {
    TransferStatus {
        id: detail.id.clone(),
        state: detail.state.clone(),
        bytes: detail.bytes,
        chunks: detail.chunks,
        stored: stored.then_some(detail.received.len() as u32),
    }
}

impl Client {
    pub(crate) fn verified(&self) -> Result<Vec<Verified>, Error> {
        let pairs: Vec<PairInfo> = self
            .http
            .json(Method::GET, "/v1/pairs", Body::Empty, None)?;
        Ok(pairs
            .iter()
            .filter_map(|info| trust::verify(info, &self.http.me))
            .collect())
    }

    pub(crate) fn detail(&self, id: &str) -> Result<Detail, Error> {
        self.http.json(
            Method::GET,
            &format!("/v1/transfers/{id}"),
            Body::Empty,
            None,
        )
    }

    fn create(&self, id: &str, payload: &str, signature: &str) -> Result<(), Error> {
        let body = serde_json::to_vec(&json!({"payload": payload, "signature": signature}))
            .map_err(|_| Error::invalid("cannot encode the transfer"))?;
        let mut last = Error::invalid("unreachable");
        for _ in 0..3 {
            match self.http.call(
                Method::POST,
                "/v1/transfers",
                Body::Json(body.clone()),
                None,
            ) {
                Ok(_) => return Ok(()),
                Err(error @ Error::Network { .. }) => {
                    if self.detail(id).is_ok() {
                        return Ok(());
                    }
                    last = error;
                    std::thread::sleep(std::time::Duration::from_millis(500));
                }
                Err(error) => return Err(error),
            }
        }
        Err(last)
    }
}

pub(crate) struct Sealed {
    pub(crate) id: String,
    pub(crate) payload: String,
    pub(crate) signature: String,
    pub(crate) size: u64,
    pub(crate) chunks: u32,
    pub(crate) target: Verified,
}

impl Client {
    pub(crate) fn seal(
        &self,
        pair: &str,
        path: &str,
        name: Option<String>,
        mime: Option<String>,
    ) -> Result<Sealed, Error> {
        let target = self
            .verified()?
            .into_iter()
            .find(|v| v.id == pair)
            .ok_or_else(|| Error::invalid("this device is not paired with that computer"))?;
        let (size, sha256) = send::hash_file(path)?;
        let name = name
            .filter(|n| !n.trim().is_empty())
            .or_else(|| {
                std::path::Path::new(path)
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "file".into());
        let mime = mime
            .filter(|m| !m.is_empty() && m.len() <= MAX_MIME_BYTES)
            .unwrap_or_else(|| "application/octet-stream".into());
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let id = hex::encode(raw);
        let me = &self.http.me;
        let envelope = seal::seal_envelope(
            Header {
                id: &id,
                pair,
                from: &me.id,
                to: &target.peer,
                created: now_ms(),
            },
            &Manifest {
                name: clip(&name, MAX_NAME_BYTES),
                mime,
                size,
                sha256,
            },
            &target.peer_agree,
            &send::randoms(&me.agree, &id),
        )
        .ok_or_else(|| Error::invalid("cannot seal the transfer"))?;
        let payload = envelope.encode();
        let signature = device::sign(&me.device, &device::seal_message(&payload))
            .ok_or_else(|| Error::invalid("cannot sign"))?;
        Ok(Sealed {
            id,
            payload,
            signature,
            size,
            chunks: envelope.chunks,
            target,
        })
    }

    fn upload(
        &self,
        id: &str,
        path: &str,
        size: u64,
        chunks: u32,
        stored: &HashSet<u32>,
        progress: &Option<Arc<dyn UploadProgress>>,
    ) -> Result<(), Error> {
        Upload {
            id,
            key: &send::randoms(&self.http.me.agree, id).file_key,
            path,
            size,
            chunks,
            stored,
            progress,
        }
        .run(|index, sealed| send::put(&self.http, id, index, sealed))
    }

    fn nearby(
        &self,
        sealed: &Sealed,
        path: &str,
        progress: &Option<Arc<dyn UploadProgress>>,
    ) -> Result<bool, Error> {
        let Some(address) = lan::discover(&sealed.target.peer, lan::DISCOVERY) else {
            return Ok(false);
        };
        match lan::push(
            address,
            sealed,
            path,
            &send::randoms(&self.http.me.agree, &sealed.id).file_key,
            progress,
        ) {
            Ok(delivered) => Ok(delivered),
            Err(Error::Cancelled) => Err(Error::Cancelled),
            Err(_) => Ok(false),
        }
    }

    fn send_text(
        &self,
        pair: String,
        bytes: &[u8],
        name: String,
        mime: &str,
    ) -> Result<String, Error> {
        let mut raw = [0u8; 8];
        OsRng.fill_bytes(&mut raw);
        let path = std::env::temp_dir().join(format!("unspool-{}", hex::encode(raw)));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        crate::private::file(&mut options);
        options
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, bytes))?;
        let result = self.send(
            pair,
            path.to_string_lossy().into_owned(),
            Some(name),
            Some(mime.to_owned()),
            None,
        );
        let _ = std::fs::remove_file(&path);
        result
    }
}

#[uniffi::export]
impl Client {
    #[uniffi::constructor]
    pub fn new(origin: String, secrets: Secrets) -> Result<Arc<Self>, Error> {
        let origin = origin.trim().trim_end_matches('/');
        let rest = origin
            .strip_prefix("https://")
            .or_else(|| origin.strip_prefix("http://"))
            .ok_or_else(|| Error::invalid("the server must start with https://"))?;
        if rest.is_empty() || rest.contains(['/', '?', '#', ' ', '@']) {
            return Err(Error::invalid("the server must be a bare origin"));
        }
        Ok(Arc::new(Self {
            http: Http::new(origin, Identity::new(&secrets)?)?,
            lan: AtomicBool::new(true),
        }))
    }

    pub fn device_id(&self) -> String {
        self.http.me.id.clone()
    }

    pub fn pair(&self, invite: String) -> Result<Pairing, Error> {
        let invite =
            Invite::parse(&invite).ok_or_else(|| Error::invalid("not an Unspool invite"))?;
        if invite.origin != self.http.origin {
            return Err(Error::invalid("the invite is for a different server"));
        }
        let me = &self.http.me;
        let root = me
            .root
            .ok_or_else(|| Error::invalid("pairing needs the account key"))?;
        let nonce = self.http.challenge()?;
        let body = serde_json::to_vec(&json!({
            "nonce": nonce,
            "id": invite.id,
            "capability": invite.capability,
            "mac": invite.mac,
            "phone": me.id,
        }))
        .map_err(|_| Error::invalid("cannot encode the claim"))?;
        let mut aux = [0u8; 32];
        OsRng.fill_bytes(&mut aux);
        let authorization = nostr::authorization(
            &root,
            &aux,
            &format!("{}/v1/pairs/claim", self.http.origin),
            &body,
            now_ms() / 1000,
        )
        .ok_or_else(|| Error::invalid("cannot sign the claim"))?;
        let claimed: PairInfo = self.http.json(
            Method::POST,
            "/v1/pairs/claim",
            Body::Json(body),
            Some(&authorization),
        )?;
        let text = claimed
            .transcript
            .as_deref()
            .ok_or_else(|| Error::invalid("the service returned no transcript"))?;
        if !Transcript::decode(text).is_some_and(|t| trust::acceptable(&t, &invite, me)) {
            return Err(Error::invalid(
                "the service returned a pairing that does not match this device",
            ));
        }
        let signature = device::sign(&me.device, &device::pair_message(text))
            .ok_or_else(|| Error::invalid("cannot sign"))?;
        let approve = serde_json::to_vec(&json!({"signature": signature}))
            .map_err(|_| Error::invalid("cannot encode the approval"))?;
        let path = format!("/v1/pairs/{}/approve", invite.id);
        let mut info: PairInfo = self
            .http
            .json(Method::POST, &path, Body::Json(approve), None)?;
        for _ in 0..60 {
            if let Some(verified) = trust::verify(&info, me) {
                return Ok(Pairing {
                    id: verified.id,
                    peer: verified.peer,
                    name: invite.name.clone(),
                });
            }
            if info.revoked {
                break;
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
            info = self.http.json(
                Method::GET,
                &format!("/v1/pairs/{}", invite.id),
                Body::Empty,
                None,
            )?;
        }
        Err(Error::invalid(
            "the other device did not confirm the pairing",
        ))
    }

    pub fn pairings(&self) -> Result<Vec<Pairing>, Error> {
        Ok(self
            .verified()?
            .into_iter()
            .map(|v| Pairing {
                id: v.id,
                peer: v.peer,
                name: None,
            })
            .collect())
    }

    pub fn remember_session(&self, path: String) {
        self.http.remember(path.into());
    }

    pub fn set_lan(&self, enabled: bool) {
        self.lan.store(enabled, Ordering::Relaxed);
    }

    pub fn send(
        &self,
        pair: String,
        path: String,
        name: Option<String>,
        mime: Option<String>,
        progress: Option<Arc<dyn UploadProgress>>,
    ) -> Result<String, Error> {
        let sealed = self.seal(&pair, &path, name, mime)?;
        if self.lan.load(Ordering::Relaxed) && self.nearby(&sealed, &path, &progress)? {
            return Ok(sealed.id);
        }
        self.create(&sealed.id, &sealed.payload, &sealed.signature)?;
        self.upload(
            &sealed.id,
            &path,
            sealed.size,
            sealed.chunks,
            &HashSet::new(),
            &progress,
        )?;
        Ok(sealed.id)
    }

    pub fn prepare(
        &self,
        pair: String,
        path: String,
        name: Option<String>,
        mime: Option<String>,
    ) -> Result<String, Error> {
        let sealed = self.seal(&pair, &path, name, mime)?;
        self.create(&sealed.id, &sealed.payload, &sealed.signature)?;
        Ok(sealed.id)
    }

    pub fn send_link(&self, pair: String, url: String) -> Result<String, Error> {
        let url = content::link(&url).ok_or_else(|| Error::invalid("not a web link"))?;
        let name = format!("{}.url", content::host(&url));
        self.send_text(pair, url.as_bytes(), name, content::LINK_MIME)
    }

    pub fn send_clipboard(&self, pair: String, text: String) -> Result<String, Error> {
        if text.is_empty() || text.len() > content::MAX_CLIPBOARD {
            return Err(Error::invalid("the clipboard text is empty or too large"));
        }
        self.send_text(
            pair,
            text.as_bytes(),
            "clipboard.txt".into(),
            content::CLIPBOARD_MIME,
        )
    }

    pub fn resume(
        &self,
        transfer: String,
        path: String,
        progress: Option<Arc<dyn UploadProgress>>,
    ) -> Result<(), Error> {
        let detail = self.detail(&transfer)?;
        match detail.state.as_str() {
            "uploading" => {}
            "ready" | "delivered" => return Ok(()),
            _ => return Err(Error::invalid("the transfer is no longer accepting data")),
        }
        let envelope = Envelope::decode(&detail.payload)
            .ok_or_else(|| Error::invalid("the transfer has no valid envelope"))?;
        let size = std::fs::metadata(&path)?.len();
        if seal::layout(size) != (detail.bytes, detail.chunks) {
            return Err(Error::invalid("this is not the file that was started"));
        }
        let stored: HashSet<u32> = detail.received.iter().copied().collect();
        self.upload(&envelope.id, &path, size, detail.chunks, &stored, &progress)
    }

    pub fn status(&self, transfer: String) -> Result<TransferStatus, Error> {
        Ok(status(&self.detail(&transfer)?, true))
    }

    pub fn outbox(&self) -> Result<Vec<TransferStatus>, Error> {
        let outbox: Outbox = self
            .http
            .json(Method::GET, "/v1/transfers", Body::Empty, None)?;
        Ok(outbox.outbox.iter().map(|d| status(d, false)).collect())
    }

    pub fn cancel(&self, transfer: String) -> Result<(), Error> {
        self.http.call(
            Method::DELETE,
            &format!("/v1/transfers/{transfer}"),
            Body::Empty,
            None,
        )?;
        Ok(())
    }
}
