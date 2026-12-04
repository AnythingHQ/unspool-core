use p256::ecdsa::{
    Signature, SigningKey, VerifyingKey,
    signature::{Signer, Verifier},
};

use crate::{digest, is_hex};

pub const PUBLIC_KEY_BYTES: usize = 65;
pub const SIGNATURE_BYTES: usize = 64;

pub fn login_message(origin: &str, nonce: &str) -> String {
    format!("unspool device v1\n{origin}\n{nonce}")
}

pub fn pair_message(transcript: &str) -> String {
    format!("unspool pair v1\n{transcript}")
}

pub fn signal_message(payload: &str) -> String {
    format!("unspool signal v1\n{payload}")
}

pub fn agreement_message(agreement_key: &str) -> String {
    format!("unspool agree v1\n{agreement_key}")
}

pub fn seal_message(payload: &str) -> String {
    format!("unspool seal v1\n{payload}")
}

pub fn receipt_message(transfer: &str, accepted: bool) -> String {
    let outcome = if accepted { "stored" } else { "rejected" };
    format!("unspool receipt v1\n{transfer}\n{outcome}")
}

pub fn id(public_key: &str) -> Option<String> {
    is_hex(public_key, PUBLIC_KEY_BYTES)
        .then(|| hex::decode(public_key).ok())
        .flatten()
        .map(digest)
}

pub fn verify(public_key: &str, message: &str, signature: &str) -> bool {
    if !is_hex(public_key, PUBLIC_KEY_BYTES) || !is_hex(signature, SIGNATURE_BYTES) {
        return false;
    }
    let (Ok(key), Ok(signature)) = (hex::decode(public_key), hex::decode(signature)) else {
        return false;
    };
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::from_sec1_bytes(&key),
        Signature::from_slice(&signature),
    ) else {
        return false;
    };
    key.verify(message.as_bytes(), &signature).is_ok()
}

pub fn public_key(secret: &[u8]) -> Option<String> {
    let key = SigningKey::from_slice(secret).ok()?;
    Some(hex::encode(
        key.verifying_key().to_encoded_point(false).as_bytes(),
    ))
}

pub fn sign(secret: &[u8], message: &str) -> Option<String> {
    let key = SigningKey::from_slice(secret).ok()?;
    let signature: Signature = key.sign(message.as_bytes());
    Some(hex::encode(signature.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [7; 32];

    #[test]
    fn signatures_verify_only_for_the_signing_key_and_message() {
        let public = public_key(&SECRET).unwrap();
        let other = public_key(&[8; 32]).unwrap();
        let message = login_message("https://unspool.example", "n");
        let signature = sign(&SECRET, &message).unwrap();
        assert!(verify(&public, &message, &signature));
        assert!(!verify(&other, &message, &signature));
        assert!(!verify(
            &public,
            &login_message("https://evil.example", "n"),
            &signature
        ));
        assert!(!verify(&public, &message, &signature.to_uppercase()));
        assert!(!verify(&public, &message, &"0".repeat(128)));
    }

    #[test]
    fn domains_never_collide() {
        let signature = sign(&SECRET, &pair_message("x")).unwrap();
        let public = public_key(&SECRET).unwrap();
        assert!(!verify(&public, &signal_message("x"), &signature));
        assert!(!verify(&public, &login_message("x", ""), &signature));
        assert!(!verify(&public, &agreement_message("x"), &signature));
        assert!(!verify(&public, &seal_message("x"), &signature));
        assert!(!verify(&public, &receipt_message("x", true), &signature));
        assert_ne!(receipt_message("x", true), receipt_message("x", false));
    }

    #[test]
    fn id_is_the_digest_of_the_uncompressed_key() {
        let public = public_key(&SECRET).unwrap();
        assert_eq!(id(&public).unwrap(), digest(hex::decode(&public).unwrap()));
        assert_eq!(id("abcd"), None);
        assert_eq!(id(&"G".repeat(130)), None);
    }

    #[test]
    fn invalid_secrets_yield_nothing() {
        assert_eq!(sign(&[0; 32], "x"), None);
        assert_eq!(public_key(&[1; 5]), None);
    }
}
