use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

const FRESH_SECONDS: u64 = 3000;

#[derive(Serialize, Deserialize)]
struct Saved {
    origin: String,
    device: String,
    cookie: String,
    at: u64,
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn load(path: &Path, origin: &str, device: &str) -> Option<String> {
    let saved: Saved = serde_json::from_slice(&fs::read(path).ok()?).ok()?;
    (saved.origin == origin
        && saved.device == device
        && saved.cookie.starts_with("unspool_device=")
        && now().saturating_sub(saved.at) < FRESH_SECONDS)
        .then_some(saved.cookie)
}

pub fn save(path: &Path, origin: &str, device: &str, cookie: &str) {
    let saved = Saved {
        origin: origin.to_owned(),
        device: device.to_owned(),
        cookie: cookie.to_owned(),
        at: now(),
    };
    let Some(dir) = path.parent() else { return };
    let _ = fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir);
    let Ok(bytes) = serde_json::to_vec(&saved) else {
        return;
    };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = std::path::PathBuf::from(tmp);
    let written = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .and_then(|mut file| file.write_all(&bytes));
    if written.is_ok() {
        let _ = fs::rename(&tmp, path);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_saved_session_is_private_scoped_and_expires() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/session.json");
        assert_eq!(load(&path, "http://a", "d"), None);
        save(&path, "http://a", "d", "unspool_device=abc");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            load(&path, "http://a", "d").as_deref(),
            Some("unspool_device=abc")
        );
        assert_eq!(load(&path, "http://b", "d"), None);
        assert_eq!(load(&path, "http://a", "other"), None);
        let old = Saved {
            origin: "http://a".into(),
            device: "d".into(),
            cookie: "unspool_device=abc".into(),
            at: now() - FRESH_SECONDS - 1,
        };
        fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        assert_eq!(load(&path, "http://a", "d"), None);
        fs::write(&path, "{").unwrap();
        assert_eq!(load(&path, "http://a", "d"), None);
    }
}
