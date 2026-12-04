use serde::{Deserialize, Serialize};
use unspool_proto::{
    content::{self, Kind},
    seal::Manifest,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Accept,
    Hold,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Links {
    Save,
    Open,
    Hold,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Clip {
    Copy,
    Hold,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Accept,
    Hold(String),
    Reject(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    pub max_bytes: u64,
    pub files: Mode,
    pub links: Links,
    pub clipboard: Clip,
    pub hold_extensions: Vec<String>,
    pub lan: bool,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            max_bytes: 1 << 30,
            files: Mode::Accept,
            links: Links::Save,
            clipboard: Clip::Hold,
            hold_extensions: [
                "app", "command", "tool", "terminal", "workflow", "scpt", "pkg", "jar",
            ]
            .map(String::from)
            .to_vec(),
            lan: true,
        }
    }
}

impl Rules {
    pub fn decide(&self, manifest: &Manifest, forced: bool) -> Decision {
        let kind = Kind::of(&manifest.mime);
        if manifest.size > self.max_bytes {
            return Decision::Reject("larger than the size limit".into());
        }
        if kind
            .limit()
            .is_some_and(|limit| manifest.size > limit as u64)
        {
            return Decision::Reject("too large for its type".into());
        }
        let held = match kind {
            Kind::File => match self.files {
                Mode::Reject => return Decision::Reject("files are not accepted".into()),
                Mode::Hold => Some("files wait for approval".to_owned()),
                Mode::Accept => {
                    let ext = content::extension(&content::sanitize(&manifest.name));
                    self.hold_extensions
                        .iter()
                        .any(|held| held.trim_start_matches('.').eq_ignore_ascii_case(&ext))
                        .then(|| format!("a .{ext} file waits for approval"))
                }
            },
            Kind::Link => match self.links {
                Links::Reject => return Decision::Reject("links are not accepted".into()),
                Links::Hold => Some("links wait for approval".to_owned()),
                Links::Save | Links::Open => None,
            },
            Kind::Clipboard => match self.clipboard {
                Clip::Reject => return Decision::Reject("clipboard text is not accepted".into()),
                Clip::Hold => Some("clipboard text waits for approval".to_owned()),
                Clip::Copy => None,
            },
        };
        match held {
            Some(reason) if !forced => Decision::Hold(reason),
            _ => Decision::Accept,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(name: &str, mime: &str, size: u64) -> Manifest {
        Manifest {
            name: name.into(),
            mime: mime.into(),
            size,
            sha256: "00".repeat(32),
        }
    }

    fn file(rules: &Rules, name: &str, size: u64, forced: bool) -> Decision {
        rules.decide(&manifest(name, "application/octet-stream", size), forced)
    }

    #[test]
    fn defaults_accept_files_save_links_and_hold_clipboard_and_executables() {
        let rules = Rules::default();
        assert_eq!(file(&rules, "photo.heic", 10, false), Decision::Accept);
        assert!(matches!(
            file(&rules, "Setup.COMMAND", 10, false),
            Decision::Hold(_)
        ));
        assert!(matches!(
            file(&rules, "tool.app", 10, false),
            Decision::Hold(_)
        ));
        assert_eq!(file(&rules, "readme", 10, false), Decision::Accept);
        assert_eq!(
            rules.decide(&manifest("x.url", content::LINK_MIME, 20), false),
            Decision::Accept
        );
        assert!(matches!(
            rules.decide(&manifest("c.txt", content::CLIPBOARD_MIME, 5), false),
            Decision::Hold(_)
        ));
    }

    #[test]
    fn approval_overrides_a_hold_but_never_a_rejection() {
        let rules = Rules::default();
        assert_eq!(file(&rules, "run.command", 10, true), Decision::Accept);
        assert_eq!(
            rules.decide(&manifest("c.txt", content::CLIPBOARD_MIME, 5), true),
            Decision::Accept
        );
        let strict = Rules {
            files: Mode::Reject,
            max_bytes: 100,
            ..Rules::default()
        };
        assert!(matches!(
            file(&strict, "a.txt", 10, true),
            Decision::Reject(_)
        ));
        assert!(matches!(
            file(&Rules::default(), "a.txt", u64::MAX, true),
            Decision::Reject(_)
        ));
        assert!(matches!(
            file(&strict, "a.txt", 101, true),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn size_limits_apply_to_every_kind() {
        let rules = Rules::default();
        let big = content::MAX_LINK as u64 + 1;
        assert!(matches!(
            rules.decide(&manifest("x.url", content::LINK_MIME, big), true),
            Decision::Reject(_)
        ));
        assert!(matches!(
            rules.decide(
                &manifest(
                    "c",
                    content::CLIPBOARD_MIME,
                    content::MAX_CLIPBOARD as u64 + 1
                ),
                true
            ),
            Decision::Reject(_)
        ));
        assert!(matches!(
            file(&rules, "a", (1 << 30) + 1, true),
            Decision::Reject(_)
        ));
    }

    #[test]
    fn configured_modes_change_the_outcome() {
        let rules = Rules {
            files: Mode::Hold,
            links: Links::Hold,
            clipboard: Clip::Copy,
            hold_extensions: vec![".dmg".into()],
            ..Rules::default()
        };
        assert!(matches!(file(&rules, "a.txt", 1, false), Decision::Hold(_)));
        assert_eq!(file(&rules, "a.txt", 1, true), Decision::Accept);
        assert!(matches!(
            rules.decide(&manifest("x", content::LINK_MIME, 5), false),
            Decision::Hold(_)
        ));
        assert_eq!(
            rules.decide(&manifest("c", content::CLIPBOARD_MIME, 5), false),
            Decision::Accept
        );
        let open = Rules {
            files: Mode::Accept,
            hold_extensions: vec!["dmg".into()],
            ..rules
        };
        assert!(matches!(
            file(&open, "Disk.DMG", 1, false),
            Decision::Hold(_)
        ));
        assert_eq!(file(&open, "app", 1, false), Decision::Accept);
    }

    #[test]
    fn a_config_file_is_strict_and_partial() {
        let rules: Rules = serde_json::from_str(r#"{"files":"hold","links":"open"}"#).unwrap();
        assert_eq!((rules.files, rules.links), (Mode::Hold, Links::Open));
        assert_eq!(rules.max_bytes, Rules::default().max_bytes);
        assert!(serde_json::from_str::<Rules>(r#"{"files":"maybe"}"#).is_err());
        assert!(serde_json::from_str::<Rules>(r#"{"typo":1}"#).is_err());
    }
}
