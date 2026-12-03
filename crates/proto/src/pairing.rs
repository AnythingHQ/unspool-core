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
    pub capability_hash: String,
    pub expires: i64,
}

impl Transcript {
    pub const VERSION: u8 = 1;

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
            capability_hash: "g".into(),
            expires: 5,
        }
    }

    #[test]
    fn wire_format_is_stable() {
        assert_eq!(
            sample().encode(),
            r#"{"version":1,"id":"a","root":"b","mac":"c","phone":"d","mac_key":"e","phone_key":"f","capability_hash":"g","expires":5}"#
        );
    }

    #[test]
    fn decode_round_trips_and_rejects_other_versions() {
        assert_eq!(Transcript::decode(&sample().encode()), Some(sample()));
        let other = Transcript {
            version: 2,
            ..sample()
        };
        assert_eq!(Transcript::decode(&other.encode()), None);
        assert_eq!(Transcript::decode("{}"), None);
    }
}
