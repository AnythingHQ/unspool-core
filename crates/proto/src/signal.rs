use serde::{Deserialize, Serialize};

use crate::is_hex;

pub const MAX_PAYLOAD: usize = 16_000;
pub const MAX_SDP: usize = 14_000;
pub const MAX_SKEW_MS: u64 = 45_000;
pub const LEASE_SECONDS: i64 = 26;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ClientMessage {
    Presence {
        ready: bool,
    },
    Lease {
        pair: String,
    },
    Signal {
        pair: String,
        payload: String,
        signature: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    Lease {
        pair: String,
        ready: bool,
        expires: i64,
    },
    Revoked {
        pair: String,
    },
    Unavailable {
        pair: String,
    },
    Transfer {
        pair: String,
        id: String,
    },
    Receipt {
        pair: String,
        id: String,
    },
    Cancelled {
        pair: String,
        id: String,
    },
    Signal {
        pair: String,
        payload: String,
        signature: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Offer,
    Answer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Description {
    pub v: u8,
    pub id: String,
    pub pair: String,
    pub from: String,
    pub to: String,
    pub time: i64,
    pub kind: Kind,
    pub sdp: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Policy {
    Direct,
    AllowRelay,
}

#[derive(Debug, Clone, Copy)]
pub struct Route<'a> {
    pub pair: &'a str,
    pub from: &'a str,
    pub to: &'a str,
    pub kind: Kind,
    pub policy: Policy,
}

impl Description {
    pub const VERSION: u8 = 1;

    pub fn decode(payload: &str) -> Option<Self> {
        if payload.len() > MAX_PAYLOAD {
            return None;
        }
        serde_json::from_str(payload).ok()
    }

    pub fn matches(&self, route: Route<'_>, now_ms: i64) -> bool {
        self.v == Self::VERSION
            && self.kind == route.kind
            && self.pair == route.pair
            && self.from == route.from
            && self.to == route.to
            && is_hex(&self.id, 16)
            && self.time.abs_diff(now_ms) <= MAX_SKEW_MS
            && sdp_allowed(&self.sdp, route.policy)
    }
}

pub fn sdp_allowed(sdp: &str, policy: Policy) -> bool {
    if sdp.len() > MAX_SDP || !sdp.starts_with("v=0") {
        return false;
    }
    let mut media = 0;
    for line in sdp.lines() {
        if line.starts_with("m=") {
            media += 1;
            if !line.starts_with("m=application ") {
                return false;
            }
        }
        if line.starts_with("a=candidate:") {
            let mut fields = line.split_ascii_whitespace();
            let allowed = match (fields.nth(6), fields.next()) {
                (Some("typ"), Some("host" | "srflx" | "prflx")) => true,
                (Some("typ"), Some("relay")) => policy == Policy::AllowRelay,
                _ => false,
            };
            if !allowed {
                return false;
            }
        }
    }
    media == 1
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const BASE: &str = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";

    fn description() -> Description {
        Description {
            v: 1,
            id: "ab".repeat(16),
            pair: "p".into(),
            from: "phone".into(),
            to: "mac".into(),
            time: 1_000_000,
            kind: Kind::Offer,
            sdp: BASE.into(),
        }
    }

    fn route() -> Route<'static> {
        Route {
            pair: "p",
            from: "phone",
            to: "mac",
            kind: Kind::Offer,
            policy: Policy::Direct,
        }
    }

    fn candidate(kind: &str) -> String {
        format!("{BASE}a=candidate:0 1 udp 1 192.0.2.1 5000 typ {kind} raddr 0.0.0.0 rport 0\r\n")
    }

    #[test]
    fn direct_policy_allows_only_candidates_that_need_no_relay() {
        for kind in ["host", "srflx", "prflx"] {
            assert!(sdp_allowed(&candidate(kind), Policy::Direct));
        }
        assert!(!sdp_allowed(&candidate("relay"), Policy::Direct));
    }

    #[test]
    fn relay_policy_adds_relay_candidates_and_nothing_else() {
        for kind in ["host", "srflx", "prflx", "relay"] {
            assert!(sdp_allowed(&candidate(kind), Policy::AllowRelay));
        }
        for bad in ["bogus", "RELAY", ""] {
            assert!(!sdp_allowed(&candidate(bad), Policy::AllowRelay));
        }
        assert!(!sdp_allowed(
            &format!("{BASE}a=candidate:0 1 udp 1 192.0.2.1 5000 type relay\r\n"),
            Policy::AllowRelay
        ));
    }

    #[test]
    fn sdp_must_be_one_data_channel_of_bounded_size() {
        for policy in [Policy::Direct, Policy::AllowRelay] {
            assert!(!sdp_allowed(
                &format!("{BASE}m=video 1 UDP/TLS/RTP/SAVPF 99\r\n"),
                policy
            ));
            assert!(!sdp_allowed("v=0\r\n", policy));
            assert!(!sdp_allowed(
                &format!("{BASE}{}", "a=x\r\n".repeat(4000)),
                policy
            ));
        }
    }

    #[test]
    fn description_must_match_its_route_and_be_fresh() {
        let at = description().time;
        assert!(description().matches(route(), at));
        assert!(description().matches(route(), at + 45_000));
        assert!(!description().matches(route(), at + 45_001));
        assert!(!description().matches(route(), at - 45_001));
        let swapped = |change: fn(&mut Description)| {
            let mut value = description();
            change(&mut value);
            !value.matches(route(), at)
        };
        assert!(swapped(|d| d.v = 2));
        assert!(swapped(|d| d.kind = Kind::Answer));
        assert!(swapped(|d| d.pair = "q".into()));
        assert!(swapped(|d| d.from = "mac".into()));
        assert!(swapped(|d| d.to = "phone".into()));
        assert!(swapped(|d| d.id = "AB".repeat(16)));
        assert!(swapped(|d| d.sdp = "v=0".into()));
        let relayed = Description {
            sdp: candidate("relay"),
            ..description()
        };
        assert!(!relayed.matches(route(), at));
        let allow = Route {
            policy: Policy::AllowRelay,
            ..route()
        };
        assert!(relayed.matches(allow, at));
    }

    #[test]
    fn decode_rejects_unknown_fields_kinds_and_oversize_payloads() {
        let text = serde_json::to_string(&description()).unwrap();
        assert_eq!(Description::decode(&text), Some(description()));
        let mut extra: serde_json::Value = serde_json::from_str(&text).unwrap();
        extra["x"] = json!(1);
        assert_eq!(Description::decode(&extra.to_string()), None);
        assert_eq!(
            Description::decode(&text.replace("offer", "rollback")),
            None
        );
        assert_eq!(Description::decode(&" ".repeat(MAX_PAYLOAD + 1)), None);
    }

    #[test]
    fn client_messages_use_the_published_wire_format() {
        let parse = |text| serde_json::from_str::<ClientMessage>(text).ok();
        assert_eq!(
            parse(r#"{"type":"presence","ready":true}"#),
            Some(ClientMessage::Presence { ready: true })
        );
        assert_eq!(
            parse(r#"{"type":"lease","pair":"p"}"#),
            Some(ClientMessage::Lease { pair: "p".into() })
        );
        assert_eq!(parse(r#"{"type":"lease","pair":"p","x":1}"#), None);
        assert_eq!(parse(r#"{"type":"other"}"#), None);
    }

    #[test]
    fn server_messages_use_the_published_wire_format() {
        let text = |message: ServerMessage| serde_json::to_value(message).unwrap();
        assert_eq!(
            text(ServerMessage::Lease {
                pair: "p".into(),
                ready: true,
                expires: 9
            }),
            json!({"type":"lease","pair":"p","ready":true,"expires":9})
        );
        assert_eq!(
            text(ServerMessage::Revoked { pair: "p".into() }),
            json!({"type":"revoked","pair":"p"})
        );
        assert_eq!(
            text(ServerMessage::Unavailable { pair: "p".into() }),
            json!({"type":"unavailable","pair":"p"})
        );
        for (message, kind) in [
            (
                ServerMessage::Transfer {
                    pair: "p".into(),
                    id: "t".into(),
                },
                "transfer",
            ),
            (
                ServerMessage::Receipt {
                    pair: "p".into(),
                    id: "t".into(),
                },
                "receipt",
            ),
            (
                ServerMessage::Cancelled {
                    pair: "p".into(),
                    id: "t".into(),
                },
                "cancelled",
            ),
        ] {
            assert_eq!(text(message), json!({"type": kind, "pair": "p", "id": "t"}));
        }
        assert_eq!(
            text(ServerMessage::Signal {
                pair: "p".into(),
                payload: "x".into(),
                signature: "s".into()
            }),
            json!({"type":"signal","pair":"p","payload":"x","signature":"s"})
        );
    }
}
