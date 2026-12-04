use serde::{Deserialize, Serialize};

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
}
