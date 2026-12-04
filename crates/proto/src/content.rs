pub const LINK_MIME: &str = "text/uri-list";
pub const CLIPBOARD_MIME: &str = "text/x-unspool-clipboard";
pub const MAX_LINK: usize = 2048;
pub const MAX_CLIPBOARD: usize = 64 * 1024;
pub const MAX_NAME_BYTES: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Link,
    Clipboard,
}

impl Kind {
    pub fn of(mime: &str) -> Self {
        let essence = mime.split(';').next().unwrap_or_default().trim();
        if essence.eq_ignore_ascii_case(LINK_MIME) {
            Self::Link
        } else if essence.eq_ignore_ascii_case(CLIPBOARD_MIME) {
            Self::Clipboard
        } else {
            Self::File
        }
    }

    pub fn limit(self) -> Option<usize> {
        match self {
            Self::File => None,
            Self::Link => Some(MAX_LINK),
            Self::Clipboard => Some(MAX_CLIPBOARD),
        }
    }

    pub fn mime(self) -> Option<&'static str> {
        match self {
            Self::File => None,
            Self::Link => Some(LINK_MIME),
            Self::Clipboard => Some(CLIPBOARD_MIME),
        }
    }
}

pub fn link(text: &str) -> Option<String> {
    let text = text.trim();
    let rest = text
        .strip_prefix("https://")
        .or_else(|| text.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let valid = text.len() <= MAX_LINK
        && !host.is_empty()
        && !host.starts_with(['@', ':'])
        && text.chars().all(|c| !c.is_control() && !c.is_whitespace());
    valid.then(|| text.to_owned())
}

pub fn host(link: &str) -> String {
    let rest = link.split_once("://").map_or(link, |(_, rest)| rest);
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = host.rsplit('@').next().unwrap_or_default();
    host.split(':').next().unwrap_or_default().to_owned()
}

pub fn clipboard(bytes: &[u8]) -> Option<String> {
    (bytes.len() <= MAX_CLIPBOARD)
        .then(|| String::from_utf8(bytes.to_vec()).ok())
        .flatten()
}

pub fn sanitize(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '<' | '>' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim().trim_start_matches('.').trim_end_matches('.');
    let mut end = trimmed.len().min(MAX_NAME_BYTES);
    while !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let name = trimmed[..end].trim();
    if name.is_empty() {
        "file".to_owned()
    } else {
        name.to_owned()
    }
}

pub fn numbered(name: &str, n: u32) -> String {
    if n == 0 {
        return name.to_owned();
    }
    match name.rfind('.').filter(|dot| *dot > 0) {
        Some(dot) => format!("{} ({n}){}", &name[..dot], &name[dot..]),
        None => format!("{name} ({n})"),
    }
}

pub fn extension(name: &str) -> String {
    name.rsplit_once('.')
        .filter(|(stem, _)| !stem.is_empty())
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_follow_the_mime_type_exactly() {
        assert_eq!(Kind::of("text/uri-list"), Kind::Link);
        assert_eq!(Kind::of("TEXT/URI-LIST; charset=utf-8"), Kind::Link);
        assert_eq!(Kind::of("text/x-unspool-clipboard"), Kind::Clipboard);
        for other in [
            "text/plain",
            "text/uri-list-x",
            "",
            "application/octet-stream",
        ] {
            assert_eq!(Kind::of(other), Kind::File, "{other}");
        }
        assert_eq!(Kind::File.limit(), None);
        assert_eq!(Kind::Link.mime(), Some(LINK_MIME));
    }

    #[test]
    fn only_plain_web_links_are_links() {
        for good in [
            "https://example.com",
            " http://example.com/a?b=1#c \n",
            "https://u@example.com:8080/x",
        ] {
            assert!(link(good).is_some(), "{good}");
        }
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://exa mple.com",
            "https://example.com\nhttps://evil.example",
            "https://ex\u{0}ample.com",
            "example.com",
            "",
        ] {
            assert!(link(bad).is_none(), "{bad:?}");
        }
        assert!(link(&format!("https://e.com/{}", "a".repeat(MAX_LINK))).is_none());
        assert_eq!(link(" https://e.com ").unwrap(), "https://e.com");
    }

    #[test]
    fn hosts_drop_credentials_and_ports() {
        assert_eq!(host("https://u:p@example.com:8080/x?y"), "example.com");
        assert_eq!(host("http://example.com"), "example.com");
    }

    #[test]
    fn clipboard_text_must_be_bounded_utf8() {
        assert_eq!(clipboard("héllo".as_bytes()).unwrap(), "héllo");
        assert!(clipboard(&[0xff, 0xfe]).is_none());
        assert!(clipboard(&vec![b'a'; MAX_CLIPBOARD + 1]).is_none());
        assert!(clipboard(&vec![b'a'; MAX_CLIPBOARD]).is_some());
    }

    #[test]
    fn names_cannot_escape_or_hide() {
        for (input, expected) in [
            ("photo.heic", "photo.heic"),
            ("../../etc/passwd", "passwd"),
            ("..\\..\\boot.ini", "boot.ini"),
            ("/abs/path/file.txt", "file.txt"),
            (".bashrc", "bashrc"),
            ("..", "file"),
            ("", "file"),
            ("   ", "file"),
            ("a/b/", "file"),
            ("re:port?.pdf", "re_port_.pdf"),
            ("tab\there\0.txt", "tab_here_.txt"),
            ("trailing.. ", "trailing"),
            (".unspool-x.part", "unspool-x.part"),
        ] {
            assert_eq!(sanitize(input), expected, "{input:?}");
        }
        let clean = sanitize(&"é".repeat(300));
        assert!(clean.len() <= MAX_NAME_BYTES && clean.chars().all(|c| c == 'é'));
    }

    #[test]
    fn duplicates_are_numbered_before_the_extension() {
        assert_eq!(numbered("a.txt", 0), "a.txt");
        assert_eq!(numbered("a.txt", 2), "a (2).txt");
        assert_eq!(numbered("archive.tar.gz", 1), "archive.tar (1).gz");
        assert_eq!(numbered("README", 3), "README (3)");
    }

    #[test]
    fn extensions_are_lowercase_and_ignore_dotfiles() {
        assert_eq!(extension("Run.COMMAND"), "command");
        assert_eq!(extension("archive.tar.gz"), "gz");
        assert_eq!(extension(".bashrc"), "");
        assert_eq!(extension("README"), "");
    }
}
