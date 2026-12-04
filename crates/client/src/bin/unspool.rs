use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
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
    #[arg(long, global = true)]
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
}

fn home() -> Result<PathBuf, String> {
    if let Some(dir) = std::env::var_os("UNSPOOL_HOME") {
        return Ok(dir.into());
    }
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config")))
        .ok_or("HOME is not set")?;
    Ok(base.join("unspool"))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("no parent directory")?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|e| e.to_string())?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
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
            let mode = fs::metadata(&path)
                .map_err(|e| e.to_string())?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{} is readable by others; run chmod 600",
                    path.display()
                ));
            }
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
    let wanted = flag.or(state.pair.as_deref());
    match (wanted, pairings.as_slice()) {
        (Some(id), _) if pairings.iter().any(|p| p.id == id) => Ok(id.to_owned()),
        (Some(_), _) => Err("no verified pairing has that id".into()),
        (None, [only]) => Ok(only.id.clone()),
        (None, []) => Err("not paired; run `unspool pair <invite>`".into()),
        (None, _) => Err("several pairings exist; choose one with --pair".into()),
    }
}

fn route(client: &Client, id: &str) -> &'static str {
    match client.status(id.to_owned()) {
        Err(ClientError::Status { code: 404 }) => "nearby",
        _ => "via the service",
    }
}

fn downloads() -> Result<PathBuf, String> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join("Downloads/Unspool"))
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
            save(&home, &current)?;
            println!("paired {} with device {}", pairing.id, &pairing.peer[..12]);
        }
        Command::Status => {
            let client = client(&home, &current, lan)?;
            println!("server {}", current.origin.as_deref().unwrap_or_default());
            println!("device {}", client.device_id());
            for pairing in client.pairings().map_err(|e| e.to_string())? {
                println!("pair   {} with {}", pairing.id, &pairing.peer[..12]);
            }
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
