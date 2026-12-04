use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use unspool_client::{Client, ClientError, Secrets, generate_secrets};
use unspool_proto::pairing::Invite;

#[derive(Parser)]
#[command(version, about = "Send files, links, and text to your paired devices")]
struct Cli {
    #[arg(long, global = true, help = "id or name of the computer to send to")]
    pair: Option<String>,
    #[arg(long, global = true)]
    no_lan: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    Pair {
        invite: String,
    },
    Status,
    Use {
        computer: String,
    },
    Send {
        files: Vec<PathBuf>,
    },
    Link {
        url: String,
    },
    Clip {
        text: Option<String>,
    },
    Inbox,
    Receive {
        #[arg(long)]
        dir: Option<PathBuf>,
    },
}

#[derive(Serialize, Deserialize)]
struct Identity {
    device: String,
    agreement: String,
    root: String,
}

#[derive(Serialize, Deserialize, Default)]
struct State {
    origin: Option<String>,
    pair: Option<String>,
    #[serde(default)]
    names: std::collections::BTreeMap<String, String>,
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

#[cfg(unix)]
fn shared(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(path)
        .map_err(|e| e.to_string())?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} is readable by others; run chmod 600",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn shared(_: &Path) -> Result<(), String> {
    Ok(())
}

fn profile() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
}

fn home() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("UNSPOOL_HOME") {
        return Ok(dir.into());
    }
    if cfg!(windows) {
        let base = std::env::var_os("APPDATA").ok_or("APPDATA is not set")?;
        return Ok(PathBuf::from(base).join("Unspool"));
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| profile().map(|home| home.join(".config")))
        .ok_or("HOME is not set")?;
    Ok(base.join("unspool"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent directory")?;
    private_dir(dir).map_err(|e| e.to_string())?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    private_file(&mut options);
    let mut file = options.open(&tmp).map_err(|e| e.to_string())?;
    file.write_all(bytes).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    fs::rename(tmp, path).map_err(|e| e.to_string())
}

fn secrets(home: &Path) -> Result<Secrets, String> {
    let path = home.join("identity.json");
    let decode =
        |value: &str| hex::decode(value).map_err(|_| "identity.json is corrupt".to_owned());
    match fs::read(&path) {
        Ok(bytes) => {
            shared(&path)?;
            let id: Identity =
                serde_json::from_slice(&bytes).map_err(|_| "identity.json is corrupt")?;
            Ok(Secrets {
                device: decode(&id.device)?,
                agreement: decode(&id.agreement)?,
                root: decode(&id.root)?,
            })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let fresh = generate_secrets();
            let id = Identity {
                device: hex::encode(&fresh.device),
                agreement: hex::encode(&fresh.agreement),
                root: hex::encode(&fresh.root),
            };
            write_private(&path, &serde_json::to_vec(&id).map_err(|e| e.to_string())?)?;
            Ok(fresh)
        }
        Err(error) => Err(error.to_string()),
    }
}

fn state(home: &Path) -> State {
    fs::read(home.join("state.json"))
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

fn save(home: &Path, state: &State) -> Result<(), String> {
    write_private(
        &home.join("state.json"),
        &serde_json::to_vec(state).map_err(|e| e.to_string())?,
    )
}

fn client(home: &Path, state: &State, lan: bool) -> Result<Arc<Client>, String> {
    let origin = state
        .origin
        .clone()
        .ok_or("not paired; run `unspool pair <invite>`")?;
    let client = Client::new(origin, secrets(home)?).map_err(|e| e.to_string())?;
    client.set_lan(lan);
    client.remember_session(home.join("session.json").to_string_lossy().into_owned());
    Ok(client)
}

fn target(client: &Client, state: &State, flag: Option<&str>) -> Result<String, String> {
    let pairings = client.pairings().map_err(|e| e.to_string())?;
    let name = |id: &str| {
        state
            .names
            .get(id)
            .cloned()
            .unwrap_or_default()
            .to_lowercase()
    };
    if let Some(wanted) = flag {
        let lower = wanted.to_lowercase();
        let hits: Vec<_> = pairings
            .iter()
            .filter(|p| p.id == wanted || (!lower.is_empty() && name(&p.id).contains(&lower)))
            .collect();
        return match hits.as_slice() {
            [one] => Ok(one.id.clone()),
            [] => Err(format!("no paired computer matches \"{wanted}\"")),
            _ => Err(format!(
                "\"{wanted}\" matches several computers; be more specific"
            )),
        };
    }
    match pairings.as_slice() {
        [] => Err("not paired; run `unspool pair <invite>`".into()),
        [only] => Ok(only.id.clone()),
        many => state
            .pair
            .as_deref()
            .filter(|id| many.iter().any(|p| p.id == *id))
            .map(str::to_owned)
            .ok_or_else(|| {
                "several computers are paired; choose with --pair or `unspool use`".into()
            }),
    }
}

fn label(state: &State, id: &str) -> String {
    state
        .names
        .get(id)
        .cloned()
        .unwrap_or_else(|| id[..12].to_owned())
}

fn route(client: &Client, id: &str) -> &'static str {
    match client.status(id.to_owned()) {
        Err(ClientError::Status { code: 404 }) => "nearby",
        _ => "via the service",
    }
}

fn downloads() -> Result<PathBuf, String> {
    profile()
        .map(|home| home.join("Downloads").join("Unspool"))
        .ok_or_else(|| "HOME is not set".into())
}

fn run(cli: Cli) -> Result<(), String> {
    let home = home()?;
    let mut current = state(&home);
    let lan = !cli.no_lan;
    match cli.command {
        Command::Pair { invite } => {
            let parsed = Invite::parse(&invite).ok_or("not an Unspool invite")?;
            current.origin = Some(parsed.origin);
            let client = client(&home, &current, lan)?;
            let pairing = client.pair(invite).map_err(|e| e.to_string())?;
            current.pair = Some(pairing.id.clone());
            if let Some(name) = &pairing.name {
                current.names.insert(pairing.id.clone(), name.clone());
            }
            save(&home, &current)?;
            println!("paired with {}", label(&current, &pairing.id));
        }
        Command::Status => {
            let client = client(&home, &current, lan)?;
            println!("server {}", current.origin.as_deref().unwrap_or_default());
            println!("device {}", client.device_id());
            for pairing in client.pairings().map_err(|e| e.to_string())? {
                let default = if current.pair.as_deref() == Some(pairing.id.as_str()) {
                    " (default)"
                } else {
                    ""
                };
                println!(
                    "pair   {}  {}{default}",
                    pairing.id,
                    label(&current, &pairing.id)
                );
            }
        }
        Command::Use { computer } => {
            let client = client(&home, &current, lan)?;
            let id = target(&client, &current, Some(&computer))?;
            current.pair = Some(id.clone());
            save(&home, &current)?;
            println!("default destination is now {}", label(&current, &id));
        }
        Command::Send { files } => {
            let client = client(&home, &current, lan)?;
            let pair = target(&client, &current, cli.pair.as_deref())?;
            for file in files {
                let path = file
                    .canonicalize()
                    .map_err(|e| format!("{}: {e}", file.display()))?;
                let id = client
                    .send(
                        pair.clone(),
                        path.to_string_lossy().into_owned(),
                        None,
                        None,
                        None,
                    )
                    .map_err(|e| e.to_string())?;
                println!(
                    "sent {} {} ({})",
                    file.display(),
                    route(&client, &id),
                    &id[..8]
                );
            }
        }
        Command::Link { url } => {
            let client = client(&home, &current, lan)?;
            let pair = target(&client, &current, cli.pair.as_deref())?;
            let id = client.send_link(pair, url).map_err(|e| e.to_string())?;
            println!("sent link {} ({})", route(&client, &id), &id[..8]);
        }
        Command::Clip { text } => {
            let client = client(&home, &current, lan)?;
            let pair = target(&client, &current, cli.pair.as_deref())?;
            let text = match text.as_deref() {
                Some(text) if text != "-" => text.to_owned(),
                _ => {
                    let mut input = String::new();
                    std::io::stdin()
                        .read_to_string(&mut input)
                        .map_err(|e| e.to_string())?;
                    input
                }
            };
            let id = client
                .send_clipboard(pair, text)
                .map_err(|e| e.to_string())?;
            println!("sent clipboard {} ({})", route(&client, &id), &id[..8]);
        }
        Command::Inbox => {
            let client = client(&home, &current, lan)?;
            let items = client.inbox().map_err(|e| e.to_string())?;
            if items.is_empty() {
                println!("nothing is waiting");
            }
            for item in items {
                println!(
                    "{}  {}  {} bytes  {}",
                    item.id, item.kind, item.size, item.name
                );
            }
        }
        Command::Receive { dir } => {
            let client = client(&home, &current, lan)?;
            let dir = match dir {
                Some(dir) => dir,
                None => downloads()?,
            };
            for item in client.inbox().map_err(|e| e.to_string())? {
                let got = client
                    .receive(item.id.clone(), dir.to_string_lossy().into_owned())
                    .map_err(|e| e.to_string())?;
                match (got.path, got.text) {
                    (Some(path), _) => println!("saved {path}"),
                    (None, Some(text)) => println!("{} {text}", got.kind),
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("unspool: {message}");
            ExitCode::FAILURE
        }
    }
}
