use unspool_proto::{
    device, nostr,
    pairing::Transcript,
    signal::{self, Description, Kind, Route},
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

#[wasm_bindgen(js_name = directSdp)]
pub fn direct_sdp(sdp: &str) -> bool {
    signal::direct_sdp(sdp)
}

#[wasm_bindgen(js_name = descriptionMatches)]
pub fn description_matches(
    payload: &str,
    pair: &str,
    from: &str,
    to: &str,
    kind: &str,
    now_ms: f64,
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
        assert!(!description_matches("{}", "p", "a", "b", "rollback", 0.0));
        assert!(!description_matches("{}", "p", "a", "b", "offer", 0.0));
    }
}
