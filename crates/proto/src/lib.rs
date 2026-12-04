pub mod content;
pub mod device;
pub mod ice;
pub mod nostr;
pub mod pairing;
pub mod quality;
pub mod seal;
pub mod signal;

use sha2::{Digest, Sha256};

pub fn is_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn digest(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_must_be_lowercase_and_exact_length() {
        assert!(is_hex("00ff", 2));
        assert!(!is_hex("00FF", 2));
        assert!(!is_hex("00f", 2));
        assert!(!is_hex("00fg", 2));
        assert!(!is_hex("00ff00", 2));
    }

    #[test]
    fn digest_is_lowercase_sha256() {
        assert_eq!(
            digest(""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
