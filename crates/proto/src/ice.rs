use serde::{Deserialize, Serialize};

pub const MAX_URLS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServer {
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceConfig {
    pub ice_servers: Vec<IceServer>,
    pub ttl: i64,
    pub relay: bool,
}

pub fn stun_url(url: &str) -> bool {
    scheme_url(url, &["stun:", "stuns:"])
}

pub fn turn_url(url: &str) -> bool {
    scheme_url(url, &["turn:", "turns:"])
}

fn scheme_url(url: &str, schemes: &[&str]) -> bool {
    schemes.iter().any(|scheme| {
        url.strip_prefix(scheme)
            .is_some_and(|rest| !rest.is_empty())
    }) && !url
        .chars()
        .any(|character| character.is_whitespace() || character == ',')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_schemes_are_checked_per_kind() {
        assert!(stun_url("stun:a.example:3478"));
        assert!(stun_url("stuns:a.example"));
        assert!(!stun_url("turn:a.example"));
        assert!(turn_url("turn:a.example:3478?transport=udp"));
        assert!(turn_url("turns:a.example:5349"));
        for bad in [
            "turn:",
            "turn:a b",
            "turn:a,turn:b",
            "https://a",
            "TURN:a",
            "",
        ] {
            assert!(!turn_url(bad), "{bad}");
        }
    }

    #[test]
    fn config_serializes_in_the_shape_browsers_accept() {
        let config = IceConfig {
            ice_servers: vec![
                IceServer {
                    urls: vec!["stun:a".into()],
                    username: None,
                    credential: None,
                },
                IceServer {
                    urls: vec!["turn:b".into()],
                    username: Some("u".into()),
                    credential: Some("c".into()),
                },
            ],
            ttl: 60,
            relay: true,
        };
        assert_eq!(
            serde_json::to_value(&config).unwrap(),
            serde_json::json!({
                "ice_servers": [
                    {"urls": ["stun:a"]},
                    {"urls": ["turn:b"], "username": "u", "credential": "c"}
                ],
                "ttl": 60,
                "relay": true
            })
        );
    }
}
