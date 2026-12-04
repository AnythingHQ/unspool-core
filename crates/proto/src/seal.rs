use chacha20poly1305::{
    Key, KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::is_hex;

pub const CHUNK: usize = 1 << 20;
pub const TAG: usize = 16;
pub const MAX_CHUNKS: u32 = 4096;
pub const MAX_MANIFEST_HEX: usize = 4096;
pub const MAX_PAYLOAD: usize = 8192;
pub const CREATED_SKEW_MS: u64 = 300_000;
pub const TTL_SECONDS: i64 = 72 * 3600;
const FULL: u64 = (CHUNK + TAG) as u64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub name: String,
    pub mime: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub v: u8,
    pub id: String,
    pub pair: String,
    pub from: String,
    pub to: String,
    pub created: i64,
    pub bytes: u64,
    pub chunks: u32,
    pub eph: String,
    pub wrap_nonce: String,
    pub wrapped: String,
    pub manifest_nonce: String,
    pub manifest: String,
}

#[derive(Debug, Clone, Copy)]
pub struct Route<'a> {
    pub pair: &'a str,
    pub from: &'a str,
    pub to: &'a str,
}

#[derive(Debug, Clone, Copy)]
pub struct Header<'a> {
    pub id: &'a str,
    pub pair: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub created: i64,
}

pub struct Random {
    pub file_key: [u8; 32],
    pub eph_secret: [u8; 32],
    pub wrap_nonce: [u8; 24],
    pub manifest_nonce: [u8; 24],
}

pub fn layout(size: u64) -> (u64, u32) {
    let chunks = size.div_ceil(CHUNK as u64).max(1);
    (size + chunks * TAG as u64, chunks as u32)
}

pub fn chunk_len(bytes: u64, chunks: u32, index: u32) -> Option<u64> {
    if chunks == 0 || chunks > MAX_CHUNKS || index >= chunks {
        return None;
    }
    if index + 1 < chunks {
        return Some(FULL);
    }
    let last = bytes.checked_sub((chunks as u64 - 1) * FULL)?;
    (TAG as u64..=FULL).contains(&last).then_some(last)
}

pub fn agreement_public(secret: &[u8]) -> Option<String> {
    let secret = StaticSecret::from(<[u8; 32]>::try_from(secret).ok()?);
    Some(hex::encode(PublicKey::from(&secret).as_bytes()))
}

pub fn valid_agreement_key(key: &str) -> bool {
    is_hex(key, 32) && key != "0".repeat(64)
}

fn cipher(key: &[u8]) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key))
}

fn wrap_key(shared: &[u8], eph: &[u8], recipient: &[u8], id: &str) -> Option<[u8; 32]> {
    let salt = [eph, recipient].concat();
    let mut key = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(format!("unspool seal v1\n{id}").as_bytes(), &mut key)
        .ok()?;
    Some(key)
}

fn wrap_aad(id: &str, pair: &str, from: &str, to: &str) -> Vec<u8> {
    format!("unspool wrap v1\n{id}\n{pair}\n{from}\n{to}").into_bytes()
}

fn manifest_aad(id: &str, bytes: u64, chunks: u32) -> Vec<u8> {
    format!("unspool manifest v1\n{id}\n{bytes}\n{chunks}").into_bytes()
}

fn chunk_aad(id: &str, index: u32, chunks: u32) -> Vec<u8> {
    let mut aad = format!("unspool chunk v1\n{id}\n").into_bytes();
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&chunks.to_be_bytes());
    aad
}

fn chunk_nonce(index: u32) -> XNonce {
    let mut nonce = [0u8; 24];
    nonce[20..].copy_from_slice(&index.to_be_bytes());
    nonce.into()
}

pub fn seal_envelope(
    header: Header<'_>,
    manifest: &Manifest,
    recipient: &str,
    random: &Random,
) -> Option<Envelope> {
    if !is_hex(header.id, 16) || !valid_agreement_key(recipient) {
        return None;
    }
    let (bytes, chunks) = layout(manifest.size);
    let recipient_key: [u8; 32] = hex::decode(recipient).ok()?.try_into().ok()?;
    let eph_secret = StaticSecret::from(random.eph_secret);
    let eph = PublicKey::from(&eph_secret);
    let shared = eph_secret.diffie_hellman(&PublicKey::from(recipient_key));
    if !shared.was_contributory() {
        return None;
    }
    let key = wrap_key(shared.as_bytes(), eph.as_bytes(), &recipient_key, header.id)?;
    let wrapped = cipher(&key)
        .encrypt(
            XNonce::from_slice(&random.wrap_nonce),
            Payload {
                msg: &random.file_key,
                aad: &wrap_aad(header.id, header.pair, header.from, header.to),
            },
        )
        .ok()?;
    let sealed = cipher(&random.file_key)
        .encrypt(
            XNonce::from_slice(&random.manifest_nonce),
            Payload {
                msg: &serde_json::to_vec(manifest).ok()?,
                aad: &manifest_aad(header.id, bytes, chunks),
            },
        )
        .ok()?;
    Some(Envelope {
        v: Envelope::VERSION,
        id: header.id.into(),
        pair: header.pair.into(),
        from: header.from.into(),
        to: header.to.into(),
        created: header.created,
        bytes,
        chunks,
        eph: hex::encode(eph.as_bytes()),
        wrap_nonce: hex::encode(random.wrap_nonce),
        wrapped: hex::encode(wrapped),
        manifest_nonce: hex::encode(random.manifest_nonce),
        manifest: hex::encode(sealed),
    })
}

impl Envelope {
    pub const VERSION: u8 = 1;

    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn decode(payload: &str) -> Option<Self> {
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        serde_json::from_str(payload).ok()
    }

    pub fn matches(&self, route: Route<'_>, now_ms: i64) -> bool {
        self.v == Self::VERSION
            && self.pair == route.pair
            && self.from == route.from
            && self.to == route.to
            && is_hex(&self.id, 16)
            && valid_agreement_key(&self.eph)
            && is_hex(&self.wrap_nonce, 24)
            && is_hex(&self.wrapped, 32 + TAG)
            && is_hex(&self.manifest_nonce, 24)
            && self.manifest.len() <= MAX_MANIFEST_HEX
            && self.manifest.len() >= 2 * TAG
            && self.manifest.len() % 2 == 0
            && self
                .manifest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && self.created.abs_diff(now_ms) <= CREATED_SKEW_MS
            && chunk_len(self.bytes, self.chunks, self.chunks.saturating_sub(1)).is_some()
    }

    pub fn open(&self, secret: &[u8]) -> Option<([u8; 32], Manifest)> {
        let secret = StaticSecret::from(<[u8; 32]>::try_from(secret).ok()?);
        let recipient = PublicKey::from(&secret);
        let eph: [u8; 32] = hex::decode(&self.eph).ok()?.try_into().ok()?;
        let shared = secret.diffie_hellman(&PublicKey::from(eph));
        if !shared.was_contributory() {
            return None;
        }
        let key = wrap_key(shared.as_bytes(), &eph, recipient.as_bytes(), &self.id)?;
        let file_key: [u8; 32] = cipher(&key)
            .decrypt(
                XNonce::from_slice(&hex::decode(&self.wrap_nonce).ok()?),
                Payload {
                    msg: &hex::decode(&self.wrapped).ok()?,
                    aad: &wrap_aad(&self.id, &self.pair, &self.from, &self.to),
                },
            )
            .ok()?
            .try_into()
            .ok()?;
        let manifest: Manifest = serde_json::from_slice(
            &cipher(&file_key)
                .decrypt(
                    XNonce::from_slice(&hex::decode(&self.manifest_nonce).ok()?),
                    Payload {
                        msg: &hex::decode(&self.manifest).ok()?,
                        aad: &manifest_aad(&self.id, self.bytes, self.chunks),
                    },
                )
                .ok()?,
        )
        .ok()?;
        (layout(manifest.size) == (self.bytes, self.chunks) && is_hex(&manifest.sha256, 32))
            .then_some((file_key, manifest))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Signature,
    Envelope,
    Route,
    Key,
}

impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Signature => "the sender's signature is invalid",
            Self::Envelope => "the envelope is malformed",
            Self::Route => "the envelope does not belong to this pairing",
            Self::Key => "the envelope cannot be opened with this device's key",
        }
    }
}

pub struct Accepted {
    pub envelope: Envelope,
    pub file_key: [u8; 32],
    pub manifest: Manifest,
}

pub fn accept(
    payload: &str,
    signature: &str,
    sender_key: &str,
    route: Route<'_>,
    secret: &[u8],
) -> Result<Accepted, Refusal> {
    if !crate::device::verify(sender_key, &crate::device::seal_message(payload), signature) {
        return Err(Refusal::Signature);
    }
    let envelope = Envelope::decode(payload).ok_or(Refusal::Envelope)?;
    if !envelope.matches(route, envelope.created) {
        return Err(Refusal::Route);
    }
    let (file_key, manifest) = envelope.open(secret).ok_or(Refusal::Key)?;
    Ok(Accepted {
        envelope,
        file_key,
        manifest,
    })
}

pub fn seal_chunk(
    file_key: &[u8],
    id: &str,
    index: u32,
    chunks: u32,
    plain: &[u8],
) -> Option<Vec<u8>> {
    if chunks == 0 || chunks > MAX_CHUNKS || index >= chunks || plain.len() > CHUNK {
        return None;
    }
    if index + 1 < chunks && plain.len() != CHUNK {
        return None;
    }
    cipher(file_key)
        .encrypt(
            &chunk_nonce(index),
            Payload {
                msg: plain,
                aad: &chunk_aad(id, index, chunks),
            },
        )
        .ok()
}

pub fn open_chunk(
    file_key: &[u8],
    id: &str,
    index: u32,
    chunks: u32,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    if chunks == 0 || chunks > MAX_CHUNKS || index >= chunks || sealed.len() < TAG {
        return None;
    }
    cipher(file_key)
        .decrypt(
            &chunk_nonce(index),
            Payload {
                msg: sealed,
                aad: &chunk_aad(id, index, chunks),
            },
        )
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const NOW: i64 = 1_800_000_000_000;

    fn random() -> Random {
        Random {
            file_key: [1; 32],
            eph_secret: [2; 32],
            wrap_nonce: [3; 24],
            manifest_nonce: [4; 24],
        }
    }

    fn manifest(size: u64) -> Manifest {
        Manifest {
            name: "photo.heic".into(),
            mime: "image/heic".into(),
            size,
            sha256: "ab".repeat(32),
        }
    }

    fn header() -> Header<'static> {
        Header {
            id: ID,
            pair: "pair",
            from: "phone",
            to: "mac",
            created: NOW,
        }
    }

    fn route() -> Route<'static> {
        Route {
            pair: "pair",
            from: "phone",
            to: "mac",
        }
    }

    fn recipient() -> ([u8; 32], String) {
        ([9; 32], agreement_public(&[9; 32]).unwrap())
    }

    fn envelope(size: u64) -> Envelope {
        seal_envelope(header(), &manifest(size), &recipient().1, &random()).unwrap()
    }

    #[test]
    fn layout_matches_chunk_lengths() {
        for size in [
            0u64,
            1,
            CHUNK as u64 - 1,
            CHUNK as u64,
            CHUNK as u64 + 1,
            5 * CHUNK as u64 + 7,
        ] {
            let (bytes, chunks) = layout(size);
            let total: u64 = (0..chunks)
                .map(|i| chunk_len(bytes, chunks, i).unwrap())
                .sum();
            assert_eq!(total, bytes, "{size}");
            assert_eq!(chunk_len(bytes, chunks, chunks), None);
        }
        assert_eq!(layout(0), (TAG as u64, 1));
        assert_eq!(chunk_len(10, 1, 0), None);
        assert_eq!(chunk_len(FULL + 1, 2, 1), None);
        assert_eq!(chunk_len(FULL + TAG as u64, 2, 1), Some(TAG as u64));
        assert_eq!(chunk_len(FULL * 2 + 1, 2, 1), None);
        assert_eq!(chunk_len(0, 0, 0), None);
        assert_eq!(chunk_len(u64::MAX, MAX_CHUNKS + 1, 0), None);
    }

    #[test]
    fn envelope_opens_only_for_the_intended_recipient() {
        let envelope = envelope(1234);
        assert!(envelope.matches(route(), NOW));
        let (secret, _) = recipient();
        assert_eq!(envelope.open(&secret), Some(([1; 32], manifest(1234))));
        assert_eq!(envelope.open(&[8; 32]), None);
        assert_eq!(envelope.open(&[0; 5]), None);
    }

    #[test]
    fn envelope_round_trips_through_its_payload() {
        let sealed = envelope(1234);
        assert_eq!(Envelope::decode(&sealed.encode()), Some(sealed));
        assert_eq!(Envelope::decode(&"x".repeat(MAX_PAYLOAD + 1)), None);
        let extra = sealed_with(|value| value["x"] = serde_json::json!(1));
        assert_eq!(Envelope::decode(&extra), None);
    }

    fn sealed_with(change: impl Fn(&mut serde_json::Value)) -> String {
        let mut value = serde_json::to_value(envelope(1234)).unwrap();
        change(&mut value);
        value.to_string()
    }

    #[test]
    fn every_envelope_field_is_bound() {
        let (secret, _) = recipient();
        let flip = |text: &str| {
            let mut bytes = hex::decode(text).unwrap();
            bytes[0] ^= 1;
            hex::encode(bytes)
        };
        let mut cases: Vec<Envelope> = Vec::new();
        for edit in [
            (|e: &mut Envelope| e.id = "f".repeat(32)) as fn(&mut Envelope),
            |e| e.pair = "other".into(),
            |e| e.from = "mac".into(),
            |e| e.to = "phone".into(),
            |e| e.bytes += 1,
            |e| e.chunks += 1,
        ] {
            let mut tampered = envelope(1234);
            edit(&mut tampered);
            cases.push(tampered);
        }
        for field in ["eph", "wrap_nonce", "wrapped", "manifest_nonce", "manifest"] {
            let mut tampered = envelope(1234);
            match field {
                "eph" => tampered.eph = flip(&tampered.eph),
                "wrap_nonce" => tampered.wrap_nonce = flip(&tampered.wrap_nonce),
                "wrapped" => tampered.wrapped = flip(&tampered.wrapped),
                "manifest_nonce" => tampered.manifest_nonce = flip(&tampered.manifest_nonce),
                _ => tampered.manifest = flip(&tampered.manifest),
            }
            cases.push(tampered);
        }
        for tampered in cases {
            assert_eq!(tampered.open(&secret), None, "{tampered:?}");
        }
    }

    #[test]
    fn route_freshness_and_shape_are_enforced() {
        let sealed = envelope(1234);
        assert!(sealed.matches(route(), NOW + CREATED_SKEW_MS as i64));
        assert!(!sealed.matches(route(), NOW + CREATED_SKEW_MS as i64 + 1));
        assert!(!sealed.matches(route(), NOW - CREATED_SKEW_MS as i64 - 1));
        for wrong in [
            Route {
                pair: "x",
                ..route()
            },
            Route {
                from: "x",
                ..route()
            },
            Route { to: "x", ..route() },
        ] {
            assert!(!sealed.matches(wrong, NOW));
        }
        let broken = |change: fn(&mut Envelope)| {
            let mut value = envelope(1234);
            change(&mut value);
            !value.matches(route(), NOW)
        };
        assert!(broken(|e| e.v = 2));
        assert!(broken(|e| e.id = "AB".repeat(16)));
        assert!(broken(|e| e.eph = "0".repeat(64)));
        assert!(broken(|e| e.wrapped.pop().map(drop).unwrap_or(())));
        assert!(broken(|e| e.manifest = "ab".repeat(MAX_MANIFEST_HEX)));
        assert!(broken(|e| e.manifest = "zz".repeat(20)));
        assert!(broken(|e| e.bytes = 3));
        assert!(broken(|e| e.chunks = 0));
    }

    #[test]
    fn sealing_refuses_unusable_recipients() {
        let seal = |id: &str, key: &str| {
            seal_envelope(Header { id, ..header() }, &manifest(1), key, &random())
        };
        assert!(seal(ID, &recipient().1).is_some());
        assert!(seal(ID, &"0".repeat(64)).is_none());
        assert!(seal(ID, "abcd").is_none());
        assert!(seal("short", &recipient().1).is_none());
    }

    #[test]
    fn low_order_ephemeral_keys_are_rejected() {
        let mut forged = envelope(1);
        forged.eph = "01".to_string() + &"00".repeat(31);
        assert_eq!(forged.open(&recipient().0), None);
    }

    #[test]
    fn chunks_round_trip_and_are_bound_to_position_and_transfer() {
        let key = [1u8; 32];
        let plain = vec![7u8; CHUNK];
        let sealed = seal_chunk(&key, ID, 1, 3, &plain).unwrap();
        assert_eq!(sealed.len(), CHUNK + TAG);
        assert_eq!(open_chunk(&key, ID, 1, 3, &sealed), Some(plain));
        assert_eq!(open_chunk(&key, ID, 0, 3, &sealed), None, "index");
        assert_eq!(open_chunk(&key, ID, 1, 4, &sealed), None, "count");
        assert_eq!(
            open_chunk(&key, &"f".repeat(32), 1, 3, &sealed),
            None,
            "transfer"
        );
        assert_eq!(open_chunk(&[2; 32], ID, 1, 3, &sealed), None, "key");
        let mut flipped = sealed.clone();
        flipped[5] ^= 1;
        assert_eq!(open_chunk(&key, ID, 1, 3, &flipped), None, "ciphertext");
        assert_eq!(
            open_chunk(&key, ID, 1, 3, &sealed[..sealed.len() - 1]),
            None
        );
    }

    #[test]
    fn truncation_is_detected_by_the_signed_chunk_count() {
        let key = [1u8; 32];
        let last = seal_chunk(&key, ID, 1, 2, b"tail").unwrap();
        assert_eq!(open_chunk(&key, ID, 1, 2, &last), Some(b"tail".to_vec()));
        assert_eq!(open_chunk(&key, ID, 1, 3, &last), None);
        assert_eq!(open_chunk(&key, ID, 0, 1, &last), None);
    }

    #[test]
    fn chunk_sizes_are_enforced_when_sealing() {
        let key = [1u8; 32];
        assert!(seal_chunk(&key, ID, 0, 2, &[0; CHUNK - 1]).is_none());
        assert!(seal_chunk(&key, ID, 1, 2, &[0; CHUNK + 1]).is_none());
        assert!(seal_chunk(&key, ID, 2, 2, b"").is_none());
        assert!(seal_chunk(&key, ID, 0, 0, b"").is_none());
        assert!(seal_chunk(&key, ID, 0, 1, b"").is_some());
        assert_eq!(seal_chunk(&key, ID, 0, 1, b"").unwrap().len(), TAG);
    }

    #[test]
    fn full_transfer_reassembles_and_matches_the_manifest() {
        let data: Vec<u8> = (0..CHUNK * 2 + 100).map(|i| (i * 31) as u8).collect();
        let size = data.len() as u64;
        let sealed = envelope(size);
        let (secret, _) = recipient();
        let (key, opened) = sealed.open(&secret).unwrap();
        assert_eq!(opened.size, size);
        let mut output = Vec::new();
        for (index, part) in data.chunks(CHUNK).enumerate() {
            let ct = seal_chunk(&key, ID, index as u32, sealed.chunks, part).unwrap();
            assert_eq!(
                ct.len() as u64,
                chunk_len(sealed.bytes, sealed.chunks, index as u32).unwrap()
            );
            output.extend(open_chunk(&key, ID, index as u32, sealed.chunks, &ct).unwrap());
        }
        assert_eq!(output, data);
    }

    #[test]
    fn accept_checks_signature_route_and_key_in_that_order() {
        use crate::device;
        let sender = [9u8; 32];
        let sender_key = device::public_key(&sender).unwrap();
        let recipient_secret = [5u8; 32];
        let recipient = agreement_public(&recipient_secret).unwrap();
        let envelope = seal_envelope(
            Header {
                id: ID,
                pair: "p",
                from: "a",
                to: "b",
                created: NOW,
            },
            &manifest(10),
            &recipient,
            &random(),
        )
        .unwrap();
        let payload = envelope.encode();
        let signature = device::sign(&sender, &device::seal_message(&payload)).unwrap();
        let route = Route {
            pair: "p",
            from: "a",
            to: "b",
        };
        let ok = accept(&payload, &signature, &sender_key, route, &recipient_secret).unwrap();
        assert_eq!(ok.manifest, manifest(10));
        assert_eq!(ok.envelope, envelope);
        let other_key = device::public_key(&[8u8; 32]).unwrap();
        let wrong = |sig: &str, key: &str, r: Route<'_>, secret: &[u8]| {
            accept(&payload, sig, key, r, secret).err()
        };
        assert_eq!(
            wrong(&signature, &other_key, route, &recipient_secret),
            Some(Refusal::Signature)
        );
        assert_eq!(
            wrong(
                &signature,
                &sender_key,
                Route { to: "c", ..route },
                &recipient_secret
            ),
            Some(Refusal::Route)
        );
        assert_eq!(
            wrong(&signature, &sender_key, route, &[6u8; 32]),
            Some(Refusal::Key)
        );
        let junk = "{}";
        let junk_sig = device::sign(&sender, &device::seal_message(junk)).unwrap();
        assert_eq!(
            accept(junk, &junk_sig, &sender_key, route, &recipient_secret).err(),
            Some(Refusal::Envelope)
        );
    }
}
