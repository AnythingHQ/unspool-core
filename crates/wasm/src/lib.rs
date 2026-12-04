use serde::{Deserialize, Serialize};
use unspool_proto::{
    device, nostr,
    pairing::Transcript,
    quality::{self, Path, Quality},
    seal::{self, Envelope, Header, Manifest, Random},
    signal::{self, Description, Kind, Policy, Route},
};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(js_name = loginMessage)]
pub fn login_message(origin: &str, nonce: &str) -> String {
    device::login_message(origin, nonce)
}

#[wasm_bindgen(js_name = pairMessage)]
pub fn pair_message(transcript: &str) -> String {
    device::pair_message(transcript)
}

#[wasm_bindgen(js_name = signalMessage)]
pub fn signal_message(payload: &str) -> String {
    device::signal_message(payload)
}

#[wasm_bindgen(js_name = deviceId)]
pub fn device_id(public_key: &str) -> Option<String> {
    device::id(public_key)
}

#[wasm_bindgen(js_name = verifyDevice)]
pub fn verify_device(public_key: &str, message: &str, signature: &str) -> bool {
    device::verify(public_key, message, signature)
}

fn policy(allow_relay: bool) -> Policy {
    if allow_relay {
        Policy::AllowRelay
    } else {
        Policy::Direct
    }
}

#[wasm_bindgen(js_name = sdpAllowed)]
pub fn sdp_allowed(sdp: &str, allow_relay: bool) -> bool {
    signal::sdp_allowed(sdp, policy(allow_relay))
}

#[wasm_bindgen(js_name = candidatePath)]
pub fn candidate_path(candidate_type: &str) -> Option<String> {
    Path::from_candidate_type(candidate_type).map(|path| {
        match path {
            Path::Lan => "lan",
            Path::Direct => "direct",
            Path::Relay => "relay",
        }
        .into()
    })
}

#[wasm_bindgen(js_name = connectionQuality)]
pub fn connection_quality(candidate_type: &str, setup_ms: u32) -> Option<String> {
    let path = Path::from_candidate_type(candidate_type)?;
    Some(
        match quality::classify(path, setup_ms) {
            Quality::Good => "good",
            Quality::Slow => "slow",
            Quality::Relayed => "relayed",
        }
        .into(),
    )
}

#[wasm_bindgen(js_name = descriptionMatches)]
pub fn description_matches(
    payload: &str,
    pair: &str,
    from: &str,
    to: &str,
    kind: &str,
    now_ms: f64,
    allow_relay: bool,
) -> bool {
    let kind = match kind {
        "offer" => Kind::Offer,
        "answer" => Kind::Answer,
        _ => return false,
    };
    Description::decode(payload).is_some_and(|description| {
        description.matches(
            Route {
                pair,
                from,
                to,
                kind,
                policy: policy(allow_relay),
            },
            now_ms as i64,
        )
    })
}

#[wasm_bindgen(js_name = transcriptRoot)]
pub fn transcript_root(transcript: &str) -> Option<String> {
    Transcript::decode(transcript).map(|parsed| parsed.root)
}

#[wasm_bindgen(js_name = nostrPublicKey)]
pub fn nostr_public_key(secret_hex: &str) -> Option<String> {
    nostr::public_key(&hex::decode(secret_hex).ok()?)
}

#[wasm_bindgen(js_name = nostrAuthorization)]
pub fn nostr_authorization(
    secret_hex: &str,
    aux_hex: &str,
    url: &str,
    body: &[u8],
    created_at: f64,
) -> Option<String> {
    let aux: [u8; 32] = hex::decode(aux_hex).ok()?.try_into().ok()?;
    nostr::authorization(
        &hex::decode(secret_hex).ok()?,
        &aux,
        url,
        body,
        created_at as i64,
    )
}

#[wasm_bindgen(js_name = agreementMessage)]
pub fn agreement_message(agreement_key: &str) -> String {
    device::agreement_message(agreement_key)
}

#[wasm_bindgen(js_name = sealMessage)]
pub fn seal_message(payload: &str) -> String {
    device::seal_message(payload)
}

#[wasm_bindgen(js_name = receiptMessage)]
pub fn receipt_message(transfer: &str, accepted: bool) -> String {
    device::receipt_message(transfer, accepted)
}

#[wasm_bindgen(js_name = agreementPublicKey)]
pub fn agreement_public_key(secret_hex: &str) -> Option<String> {
    seal::agreement_public(&hex::decode(secret_hex).ok()?)
}

#[derive(Deserialize)]
struct SealInput {
    id: String,
    pair: String,
    from: String,
    to: String,
    created: i64,
    recipient: String,
    manifest: Manifest,
    file_key: String,
    eph_secret: String,
    wrap_nonce: String,
    manifest_nonce: String,
}

fn fixed<const N: usize>(text: &str) -> Option<[u8; N]> {
    hex::decode(text).ok()?.try_into().ok()
}

#[wasm_bindgen(js_name = sealEnvelope)]
pub fn seal_envelope(input: &str) -> Option<String> {
    let input: SealInput = serde_json::from_str(input).ok()?;
    let random = Random {
        file_key: fixed(&input.file_key)?,
        eph_secret: fixed(&input.eph_secret)?,
        wrap_nonce: fixed(&input.wrap_nonce)?,
        manifest_nonce: fixed(&input.manifest_nonce)?,
    };
    let header = Header {
        id: &input.id,
        pair: &input.pair,
        from: &input.from,
        to: &input.to,
        created: input.created,
    };
    Some(seal::seal_envelope(header, &input.manifest, &input.recipient, &random)?.encode())
}

#[derive(Serialize)]
struct Opened {
    file_key: String,
    manifest: Manifest,
    bytes: u64,
    chunks: u32,
}

#[wasm_bindgen(js_name = openEnvelope)]
pub fn open_envelope(payload: &str, secret_hex: &str) -> Option<String> {
    let envelope = Envelope::decode(payload)?;
    let (file_key, manifest) = envelope.open(&hex::decode(secret_hex).ok()?)?;
    serde_json::to_string(&Opened {
        file_key: hex::encode(file_key),
        manifest,
        bytes: envelope.bytes,
        chunks: envelope.chunks,
    })
    .ok()
}

#[wasm_bindgen(js_name = envelopeMatches)]
pub fn envelope_matches(payload: &str, pair: &str, from: &str, to: &str, now_ms: f64) -> bool {
    Envelope::decode(payload)
        .is_some_and(|envelope| envelope.matches(seal::Route { pair, from, to }, now_ms as i64))
}

#[wasm_bindgen(js_name = sealChunk)]
pub fn seal_chunk(
    file_key_hex: &str,
    id: &str,
    index: u32,
    chunks: u32,
    plain: &[u8],
) -> Option<Vec<u8>> {
    seal::seal_chunk(&hex::decode(file_key_hex).ok()?, id, index, chunks, plain)
}

#[wasm_bindgen(js_name = openChunk)]
pub fn open_chunk(
    file_key_hex: &str,
    id: &str,
    index: u32,
    chunks: u32,
    sealed: &[u8],
) -> Option<Vec<u8>> {
    seal::open_chunk(&hex::decode(file_key_hex).ok()?, id, index, chunks, sealed)
}

#[wasm_bindgen(js_name = transferLayout)]
pub fn transfer_layout(size: f64) -> Vec<f64> {
    let (bytes, chunks) = seal::layout(size as u64);
    vec![bytes as f64, chunks as f64]
}

#[wasm_bindgen(js_name = chunkLength)]
pub fn chunk_length(bytes: f64, chunks: u32, index: u32) -> Option<f64> {
    seal::chunk_len(bytes as u64, chunks, index).map(|length| length as f64)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "0303030303030303030303030303030303030303030303030303030303030303";
    const AUX: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn authorization_verifies_with_the_published_proto() {
        let url = "https://unspool.example/v1/auth/account";
        let header = nostr_authorization(SECRET, AUX, url, b"{}", 100.0).unwrap();
        assert_eq!(
            nostr::verify(&header, url, b"{}", 100),
            nostr_public_key(SECRET)
        );
        assert_eq!(nostr_authorization("zz", AUX, url, b"{}", 100.0), None);
        assert_eq!(nostr_authorization(SECRET, "00", url, b"{}", 100.0), None);
    }

    #[test]
    fn description_check_rejects_unknown_kinds() {
        assert!(!description_matches(
            "{}", "p", "a", "b", "rollback", 0.0, true
        ));
        assert!(!description_matches(
            "{}", "p", "a", "b", "offer", 0.0, false
        ));
    }

    #[test]
    fn quality_and_policy_mirror_proto() {
        let relay = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\na=candidate:0 1 udp 1 192.0.2.1 5000 typ relay\r\n";
        assert!(!sdp_allowed(relay, false));
        assert!(sdp_allowed(relay, true));
        assert_eq!(candidate_path("srflx").as_deref(), Some("direct"));
        assert_eq!(connection_quality("relay", 1).as_deref(), Some("relayed"));
        assert_eq!(connection_quality("host", 9_000).as_deref(), Some("slow"));
        assert_eq!(connection_quality("host", 10).as_deref(), Some("good"));
        assert_eq!(connection_quality("nope", 10), None);
    }

    #[test]
    fn sealed_transfers_round_trip_through_the_json_boundary() {
        let secret = "09".repeat(32);
        let input = serde_json::json!({
            "id": "ab".repeat(16), "pair": "p", "from": "f", "to": "t", "created": 1000,
            "recipient": agreement_public_key(&secret).unwrap(),
            "manifest": {"name": "n", "mime": "m", "size": 5, "sha256": "cd".repeat(32)},
            "file_key": "01".repeat(32), "eph_secret": "02".repeat(32),
            "wrap_nonce": "03".repeat(24), "manifest_nonce": "04".repeat(24),
        });
        let payload = seal_envelope(&input.to_string()).unwrap();
        assert!(envelope_matches(&payload, "p", "f", "t", 1000.0));
        assert!(!envelope_matches(&payload, "p", "t", "f", 1000.0));
        let opened: serde_json::Value =
            serde_json::from_str(&open_envelope(&payload, &secret).unwrap()).unwrap();
        assert_eq!(opened["file_key"], "01".repeat(32));
        assert_eq!(opened["manifest"]["size"], 5);
        assert!(open_envelope(&payload, &"08".repeat(32)).is_none());
        let key = "01".repeat(32);
        let sealed = seal_chunk(&key, &"ab".repeat(16), 0, 1, b"hello").unwrap();
        assert_eq!(
            open_chunk(&key, &"ab".repeat(16), 0, 1, &sealed).as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(transfer_layout(5.0), vec![21.0, 1.0]);
        assert_eq!(chunk_length(21.0, 1, 0), Some(21.0));
        assert_eq!(chunk_length(21.0, 1, 1), None);
    }
}
