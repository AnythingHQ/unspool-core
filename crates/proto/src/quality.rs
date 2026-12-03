use serde::{Deserialize, Serialize};

pub const SLOW_SETUP_MS: u32 = 8_000;
pub const MAX_SETUP_MS: u32 = 120_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Path {
    Lan,
    Direct,
    Relay,
}

impl Path {
    pub fn from_candidate_type(kind: &str) -> Option<Self> {
        match kind {
            "host" => Some(Self::Lan),
            "srflx" | "prflx" => Some(Self::Direct),
            "relay" => Some(Self::Relay),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Connected,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Quality {
    Good,
    Slow,
    Relayed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub outcome: Outcome,
    pub path: Option<Path>,
    pub setup_ms: u32,
}

impl Report {
    pub fn valid(&self) -> bool {
        self.setup_ms <= MAX_SETUP_MS
            && match self.outcome {
                Outcome::Connected => self.path.is_some(),
                Outcome::Failed => self.path.is_none(),
            }
    }
}

pub fn classify(path: Path, setup_ms: u32) -> Quality {
    match path {
        Path::Relay => Quality::Relayed,
        _ if setup_ms > SLOW_SETUP_MS => Quality::Slow,
        _ => Quality::Good,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn candidate_types_map_to_paths() {
        assert_eq!(Path::from_candidate_type("host"), Some(Path::Lan));
        assert_eq!(Path::from_candidate_type("srflx"), Some(Path::Direct));
        assert_eq!(Path::from_candidate_type("prflx"), Some(Path::Direct));
        assert_eq!(Path::from_candidate_type("relay"), Some(Path::Relay));
        assert_eq!(Path::from_candidate_type("peer"), None);
    }

    #[test]
    fn relayed_connections_are_flagged_regardless_of_speed() {
        assert_eq!(classify(Path::Relay, 10), Quality::Relayed);
        assert_eq!(classify(Path::Lan, 10), Quality::Good);
        assert_eq!(classify(Path::Direct, SLOW_SETUP_MS), Quality::Good);
        assert_eq!(classify(Path::Direct, SLOW_SETUP_MS + 1), Quality::Slow);
    }

    #[test]
    fn reports_must_be_self_consistent_and_bounded() {
        let report = |outcome, path, setup_ms| Report {
            outcome,
            path,
            setup_ms,
        };
        assert!(report(Outcome::Connected, Some(Path::Lan), 1).valid());
        assert!(report(Outcome::Failed, None, MAX_SETUP_MS).valid());
        assert!(!report(Outcome::Connected, None, 1).valid());
        assert!(!report(Outcome::Failed, Some(Path::Relay), 1).valid());
        assert!(!report(Outcome::Failed, None, MAX_SETUP_MS + 1).valid());
    }

    #[test]
    fn reports_use_the_published_wire_format() {
        let parsed: Report =
            serde_json::from_str(r#"{"outcome":"connected","path":"relay","setup_ms":900}"#)
                .unwrap();
        assert_eq!(
            parsed,
            Report {
                outcome: Outcome::Connected,
                path: Some(Path::Relay),
                setup_ms: 900
            }
        );
        assert!(
            serde_json::from_str::<Report>(
                r#"{"outcome":"failed","path":null,"setup_ms":1,"x":1}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<Report>(r#"{"outcome":"failed","path":"wifi","setup_ms":1}"#)
                .is_err()
        );
    }
}
