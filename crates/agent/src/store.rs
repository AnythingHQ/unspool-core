use std::{
    collections::HashMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use unspool_proto::{device, seal};

use crate::rules::Rules;

#[derive(Clone)]
pub struct Home(PathBuf);

impl Home {
    pub fn locate() -> Result<Self> {
        if let Some(dir) = std::env::var_os("UNSPOOL_AGENT_DIR") {
            return Ok(Self(dir.into()));
        }
        if cfg!(windows) {
            let base = std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
                .context("APPDATA is not set")?;
            return Ok(Self(base.join("Unspool")));
        }
        let home = home_dir()?;
        Ok(Self(if cfg!(target_os = "macos") {
            home.join("Library/Application Support/Unspool")
        } else {
            std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".local/share"))
                .join("unspool")
        }))
    }

    #[cfg(test)]
    pub fn at(dir: impl Into<PathBuf>) -> Self {
        Self(dir.into())
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn dir(&self) -> &Path {
        &self.0
    }
}

pub fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .context("HOME is not set")
}

pub fn default_dest() -> Result<PathBuf> {
    Ok(home_dir()?.join("Downloads/Unspool"))
}

#[cfg(unix)]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn private_file(options: &mut fs::OpenOptions) {
    use std::os::unix::fs::OpenOptionsExt;
    options.mode(0o600);
}

#[cfg(not(unix))]
fn private_file(_: &mut fs::OpenOptions) {}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().context("path has no parent")?;
    private_dir(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    private_file(&mut options);
    let mut file = options.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Secrets {
    device: String,
    agreement: String,
}

pub struct Identity {
    pub device_secret: [u8; 32],
    pub agree_secret: [u8; 32],
    pub public_key: String,
    pub agreement_key: String,
    pub id: String,
}

impl Identity {
    fn from_secrets(device_secret: [u8; 32], agree_secret: [u8; 32]) -> Result<Self> {
        let public_key = device::public_key(&device_secret).context("invalid device key")?;
        Ok(Self {
            id: device::id(&public_key).context("invalid device key")?,
            agreement_key: seal::agreement_public(&agree_secret)
                .context("invalid agreement key")?,
            device_secret,
            agree_secret,
            public_key,
        })
    }

    pub fn load_or_create(home: &Home) -> Result<Self> {
        let path = home.path("identity.json");
        match fs::read(&path) {
            Ok(bytes) => {
                check_private(&path)?;
                let secrets: Secrets = serde_json::from_slice(&bytes)
                    .with_context(|| format!("{} is corrupt", path.display()))?;
                Self::from_secrets(decode(&secrets.device)?, decode(&secrets.agreement)?)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut device_secret = [0u8; 32];
                loop {
                    OsRng.fill_bytes(&mut device_secret);
                    if device::public_key(&device_secret).is_some() {
                        break;
                    }
                }
                let mut agree_secret = [0u8; 32];
                OsRng.fill_bytes(&mut agree_secret);
                let secrets = Secrets {
                    device: hex::encode(device_secret),
                    agreement: hex::encode(agree_secret),
                };
                write_private(&path, &serde_json::to_vec(&secrets)?)?;
                Self::from_secrets(device_secret, agree_secret)
            }
            Err(error) => Err(error).with_context(|| format!("cannot read {}", path.display())),
        }
    }
}

fn decode(value: &str) -> Result<[u8; 32]> {
    hex::decode(value)
        .ok()
        .and_then(|bytes| bytes.try_into().ok())
        .context("identity holds an invalid key")
}

#[cfg(unix)]
fn check_private(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is readable by other users; run `chmod 600` on it",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private(_: &Path) -> Result<()> {
    Ok(())
}

#[derive(Serialize, Deserialize, Default)]
pub struct Config {
    pub origin: Option<String>,
    #[serde(default)]
    pub rules: Rules,
}

impl Config {
    pub fn load(home: &Home) -> Result<Self> {
        match fs::read(home.path("config.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes).context("config.json is corrupt")?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(error) => Err(error.into()),
        }
    }

    pub fn save(&self, home: &Home) -> Result<()> {
        write_private(&home.path("config.json"), &serde_json::to_vec(self)?)
    }
}

pub fn normalize_origin(value: &str) -> Result<String> {
    let value = value.trim().trim_end_matches('/');
    let rest = value
        .strip_prefix("https://")
        .or_else(|| value.strip_prefix("http://"))
        .context("the server must start with https:// or http://")?;
    if rest.is_empty() || rest.contains(['/', '?', '#', ' ', '@']) {
        bail!("the server must be a bare origin such as https://unspool.example");
    }
    Ok(value.to_owned())
}

pub struct Journal {
    path: PathBuf,
    entries: HashMap<String, String>,
}

impl Journal {
    pub fn load(home: &Home) -> Self {
        let path = home.path("delivered.json");
        let entries = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self { path, entries }
    }

    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    pub fn record(&mut self, id: &str, path: &Path) -> Result<()> {
        self.entries
            .insert(id.to_owned(), path.display().to_string());
        self.flush()
    }

    pub fn forget(&mut self, id: &str) -> Result<()> {
        if self.entries.remove(id).is_some() {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&self) -> Result<()> {
        write_private(&self.path, &serde_json::to_vec(&self.entries)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_is_created_once_and_kept_private() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path().join("agent"));
        let first = Identity::load_or_create(&home).unwrap();
        let again = Identity::load_or_create(&home).unwrap();
        assert_eq!(first.id, again.id);
        assert_eq!(first.agreement_key, again.agreement_key);
        assert_eq!(first.device_secret, again.device_secret);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = fs::metadata(home.path("identity.json")).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
            let folder = fs::metadata(home.dir()).unwrap();
            assert_eq!(folder.permissions().mode() & 0o777, 0o700);
        }
    }

    #[cfg(unix)]
    #[test]
    fn identity_in_a_shared_file_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        Identity::load_or_create(&home).unwrap();
        let path = home.path("identity.json");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Identity::load_or_create(&home).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&path, "{").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Identity::load_or_create(&home).is_err());
    }

    #[test]
    fn origins_are_normalized_and_validated() {
        assert_eq!(
            normalize_origin(" https://unspool.example/ ").unwrap(),
            "https://unspool.example"
        );
        assert_eq!(
            normalize_origin("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        for bad in [
            "unspool.example",
            "ftp://x",
            "https://",
            "https://x/path",
            "https://u@x",
            "https://x?q=1",
        ] {
            assert!(normalize_origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn journal_survives_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let home = Home::at(dir.path());
        let mut journal = Journal::load(&home);
        assert!(!journal.contains("a"));
        journal.record("a", Path::new("/x/file")).unwrap();
        assert!(Journal::load(&home).contains("a"));
        journal.forget("a").unwrap();
        journal.forget("a").unwrap();
        assert!(!Journal::load(&home).contains("a"));
    }
}
