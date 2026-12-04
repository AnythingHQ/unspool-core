use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

use crate::is_hex;

pub const SLOT_SECONDS: i64 = 120;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transcript {
    pub version: u8,
    pub id: String,
    pub root: String,
    pub mac: String,
    pub phone: String,
    pub mac_key: String,
    pub phone_key: String,
    pub mac_agree: String,
    pub phone_agree: String,
    pub capability_hash: String,
    pub expires: i64,
}

impl Transcript {
    pub fn agreement_for(&self, device: &str) -> Option<&str> {
        if device == self.mac {
            Some(&self.mac_agree)
        } else if device == self.phone {
            Some(&self.phone_agree)
        } else {
            None
        }
    }

    pub fn key_for(&self, device: &str) -> Option<&str> {
        if device == self.mac {
            Some(&self.mac_key)
        } else if device == self.phone {
            Some(&self.phone_key)
        } else {
            None
        }
    }

    pub const VERSION: u8 = 2;

    pub fn encode(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn decode(text: &str) -> Option<Self> {
        serde_json::from_str(text)
            .ok()
            .filter(|parsed: &Self| parsed.version == Self::VERSION)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    pub v: u8,
    pub origin: String,
    pub id: String,
    pub capability: String,
    pub mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl Invite {
    pub const MAX_NAME: usize = 64;

    pub const VERSION: u8 = 1;
    const PREFIX: &str = "unspool://pair#";

    pub fn uri(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        format!("{}{}", Self::PREFIX, URL_SAFE_NO_PAD.encode(json))
    }

    pub fn parse(uri: &str) -> Option<Self> {
        let encoded = uri.trim().strip_prefix(Self::PREFIX)?;
        if encoded.len() > 1024 {
            return None;
        }
        let invite: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(encoded).ok()?).ok()?;
        (invite.v == Self::VERSION
            && is_hex(&invite.id, 16)
            && is_hex(&invite.capability, 32)
            && is_hex(&invite.mac, 32)
            && (invite.origin.starts_with("https://") || invite.origin.starts_with("http://"))
            && !invite.origin.ends_with('/')
            && invite.name.as_ref().is_none_or(|name| {
                !name.trim().is_empty()
                    && name.chars().count() <= Self::MAX_NAME
                    && !name.chars().any(char::is_control)
            }))
        .then_some(invite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Transcript {
        Transcript {
            version: Transcript::VERSION,
            id: "a".into(),
            root: "b".into(),
            mac: "c".into(),
            phone: "d".into(),
            mac_key: "e".into(),
            phone_key: "f".into(),
            mac_agree: "h".into(),
            phone_agree: "i".into(),
            capability_hash: "g".into(),
            expires: 5,
        }
    }

    #[test]
    fn wire_format_is_stable() {
        assert_eq!(
            sample().encode(),
            r#"{"version":2,"id":"a","root":"b","mac":"c","phone":"d","mac_key":"e","phone_key":"f","mac_agree":"h","phone_agree":"i","capability_hash":"g","expires":5}"#
        );
    }

    #[test]
    fn decode_round_trips_and_rejects_other_versions() {
        assert_eq!(Transcript::decode(&sample().encode()), Some(sample()));
        let other = Transcript {
            version: 1,
            ..sample()
        };
        assert_eq!(Transcript::decode(&other.encode()), None);
        assert_eq!(Transcript::decode("{}"), None);
    }

    #[test]
    fn keys_are_looked_up_by_device() {
        let transcript = sample();
        assert_eq!(transcript.agreement_for("c"), Some("h"));
        assert_eq!(transcript.agreement_for("d"), Some("i"));
        assert_eq!(transcript.key_for("c"), Some("e"));
        assert_eq!(transcript.key_for("d"), Some("f"));
        assert_eq!(transcript.agreement_for("z"), None);
        assert_eq!(transcript.key_for("z"), None);
    }

    #[test]
    fn invites_round_trip_and_reject_anything_malformed() {
        let invite = Invite {
            v: Invite::VERSION,
            origin: "https://unspool.example".into(),
            id: "ab".repeat(16),
            capability: "cd".repeat(32),
            mac: "ef".repeat(32),
            name: Some("Ritu's PC (Windows)".into()),
        };
        assert_eq!(Invite::parse(&invite.uri()), Some(invite.clone()));
        let unnamed = Invite {
            name: None,
            ..invite.clone()
        };
        assert_eq!(Invite::parse(&unnamed.uri()), Some(unnamed));
        assert_eq!(
            Invite::parse(&format!(" {}\n", invite.uri())),
            Some(invite.clone())
        );
        let bad = |change: fn(&mut Invite)| {
            let mut value = invite.clone();
            change(&mut value);
            Invite::parse(&value.uri()).is_none()
        };
        assert!(bad(|i| i.v = 2));
        assert!(bad(|i| i.id = "AB".repeat(16)));
        assert!(bad(|i| i.capability = "cd".into()));
        assert!(bad(|i| i.mac = String::new()));
        assert!(bad(|i| i.name = Some(String::new())));
        assert!(bad(|i| i.name = Some("a\nb".into())));
        assert!(bad(|i| i.name = Some("x".repeat(65))));
        assert!(bad(|i| i.origin = "ftp://unspool.example".into()));
        assert!(bad(|i| i.origin = "https://unspool.example/".into()));
        assert_eq!(Invite::parse("unspool://pair#"), None);
        assert_eq!(Invite::parse("https://x"), None);
        assert_eq!(
            Invite::parse(&format!("unspool://pair#{}", "A".repeat(2000))),
            None
        );
    }
}
