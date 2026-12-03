use base64::{Engine, engine::general_purpose::STANDARD};
use k256::schnorr::{Signature, SigningKey, VerifyingKey, signature::hazmat::PrehashVerifier};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{digest, is_hex};

pub const KIND: i64 = 27235;
pub const MAX_SKEW_SECONDS: u64 = 60;

#[derive(Serialize, Deserialize)]
struct Event {
    id: String,
    pubkey: String,
    created_at: i64,
    kind: i64,
    tags: Vec<Vec<String>>,
    content: String,
    sig: String,
}

fn event_hash(
    pubkey: &str,
    created_at: i64,
    tags: &[Vec<String>],
    content: &str,
) -> Option<[u8; 32]> {
    let canonical =
        serde_json::to_vec(&json!([0, pubkey, created_at, KIND, tags, content])).ok()?;
    Some(Sha256::digest(canonical).into())
}

fn request_tags(url: &str, body: &[u8]) -> Vec<Vec<String>> {
    vec![
        vec!["u".into(), url.into()],
        vec!["method".into(), "POST".into()],
        vec!["payload".into(), digest(body)],
    ]
}

pub fn public_key(secret: &[u8]) -> Option<String> {
    let key = SigningKey::from_bytes(secret).ok()?;
    Some(hex::encode(key.verifying_key().to_bytes()))
}

pub fn authorization(
    secret: &[u8],
    aux: &[u8; 32],
    url: &str,
    body: &[u8],
    created_at: i64,
) -> Option<String> {
    let key = SigningKey::from_bytes(secret).ok()?;
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let tags = request_tags(url, body);
    let hash = event_hash(&pubkey, created_at, &tags, "")?;
    let signature = key.sign_raw(&hash, aux).ok()?;
    let event = Event {
        id: hex::encode(hash),
        pubkey,
        created_at,
        kind: KIND,
        tags,
        content: String::new(),
        sig: hex::encode(signature.to_bytes()),
    };
    Some(format!(
        "Nostr {}",
        STANDARD.encode(serde_json::to_vec(&event).ok()?)
    ))
}

/// Returns the signer's x-only public key when the header proves a fresh POST of exactly `body` to `url`.
pub fn verify(header: &str, url: &str, body: &[u8], now: i64) -> Option<String> {
    let decoded = STANDARD.decode(header.strip_prefix("Nostr ")?).ok()?;
    let event: Event = serde_json::from_slice(&decoded).ok()?;
    let required = request_tags(url, body);
    if !is_hex(&event.pubkey, 32)
        || !is_hex(&event.sig, 64)
        || event.kind != KIND
        || event.created_at.abs_diff(now) > MAX_SKEW_SECONDS
        || !event.content.is_empty()
        || event.tags.len() != required.len()
        || required.iter().any(|tag| !event.tags.contains(tag))
    {
        return None;
    }
    let hash = event_hash(&event.pubkey, event.created_at, &event.tags, &event.content)?;
    if hex::encode(hash) != event.id {
        return None;
    }
    let key = VerifyingKey::from_bytes(&hex::decode(&event.pubkey).ok()?).ok()?;
    let signature = Signature::try_from(hex::decode(&event.sig).ok()?.as_slice()).ok()?;
    key.verify_prehash(&hash, &signature).ok()?;
    Some(event.pubkey)
}

#[cfg(test)]
mod tests {
    use super::*;
    use secp256k1::{Keypair, Secp256k1, XOnlyPublicKey, schnorr};
    use std::str::FromStr;

    const SECRET: [u8; 32] = [3; 32];
    const URL: &str = "https://unspool.example/v1/auth/account";
    const BODY: &[u8] = br#"{"nonce":"n"}"#;
    const NOW: i64 = 1_800_000_000;

    fn header(body: &[u8], created_at: i64) -> String {
        authorization(&SECRET, &[0; 32], URL, body, created_at).unwrap()
    }

    #[test]
    fn accepts_a_fresh_proof_and_names_the_signer() {
        let signer = verify(&header(BODY, NOW), URL, BODY, NOW).unwrap();
        assert_eq!(Some(signer), public_key(&SECRET));
    }

    #[test]
    fn rejects_stale_future_tampered_and_misdirected_proofs() {
        for (header, url, body) in [
            (header(BODY, NOW - 61), URL, BODY),
            (header(BODY, NOW + 61), URL, BODY),
            (header(BODY, NOW), URL, br#"{"nonce":"m"}"#.as_slice()),
            (
                header(BODY, NOW),
                "https://unspool.example/v1/pairs/claim",
                BODY,
            ),
            (
                header(BODY, NOW),
                "https://evil.example/v1/auth/account",
                BODY,
            ),
        ] {
            assert_eq!(verify(&header, url, body, NOW), None);
        }
        assert!(verify(&header(BODY, NOW - 60), URL, BODY, NOW).is_some());
    }

    #[test]
    fn rejects_malformed_headers() {
        let good = header(BODY, NOW);
        for bad in [
            String::new(),
            "Nostr ".into(),
            "Nostr !!!".into(),
            good.replacen("Nostr ", "Bearer ", 1),
            format!("{good}A"),
        ] {
            assert_eq!(verify(&bad, URL, BODY, NOW), None, "{bad}");
        }
    }

    #[test]
    fn rejects_an_altered_event() {
        let good = header(BODY, NOW);
        let mut event: serde_json::Value = serde_json::from_slice(
            &STANDARD
                .decode(good.strip_prefix("Nostr ").unwrap())
                .unwrap(),
        )
        .unwrap();
        event["content"] = json!("x");
        let forged = format!("Nostr {}", STANDARD.encode(event.to_string()));
        assert_eq!(verify(&forged, URL, BODY, NOW), None);
    }

    #[test]
    fn matches_the_reference_secp256k1_implementation() {
        let secp = Secp256k1::new();
        let keypair = Keypair::from_seckey_slice(&secp, &SECRET).unwrap();
        assert_eq!(
            public_key(&SECRET).unwrap(),
            keypair.x_only_public_key().0.to_string()
        );
        for aux in [[0u8; 32], [9u8; 32]] {
            let header = authorization(&SECRET, &aux, URL, BODY, NOW).unwrap();
            let event: Event = serde_json::from_slice(
                &STANDARD
                    .decode(header.strip_prefix("Nostr ").unwrap())
                    .unwrap(),
            )
            .unwrap();
            let hash = hex::decode(&event.id).unwrap();
            secp.verify_schnorr(
                &schnorr::Signature::from_str(&event.sig).unwrap(),
                &hash,
                &XOnlyPublicKey::from_str(&event.pubkey).unwrap(),
            )
            .unwrap();
        }
        let hash: [u8; 32] = Sha256::digest(b"reference").into();
        let signature = secp.sign_schnorr_no_aux_rand(&hash, &keypair);
        let key = VerifyingKey::from_bytes(&keypair.x_only_public_key().0.serialize()).unwrap();
        key.verify_prehash(
            &hash,
            &Signature::try_from(&signature.to_byte_array()[..]).unwrap(),
        )
        .unwrap();
    }
}
