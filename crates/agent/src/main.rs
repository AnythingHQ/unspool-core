mod api;
mod autostart;
mod lan;
mod launchd;
#[cfg(any(target_os = "macos", windows))]
mod menu;
mod pair;
mod receive;
mod rules;
mod store;
mod system;
mod watch;

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use qrcode::{QrCode, render::unicode::Dense1x2};
use tokio::sync::watch as channel;
use unspool_client::{Client, Secrets};

use crate::{
    api::Api,
    rules::Rules,
    store::{Config, Home, Identity, default_dest, normalize_origin},
};

#[derive(Parser)]
#[command(version, about = "Receives files sent from your phone")]
struct Cli {
    #[arg(long, env = "UNSPOOL_SERVER", global = true)]
    server: Option<String>,
    #[arg(long, env = "UNSPOOL_DEST", global = true)]
    dest: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    Run {
        #[arg(long)]
        headless: bool,
    },
    Pair,
    Status,
    Unpair {
        id: String,
    },
    Install,
    Uninstall,
    Rules,
    Pending,
    Accept {
        id: String,
    },
    Reject {
        id: String,
    },
    Send {
        files: Vec<PathBuf>,
        #[arg(long)]
        pair: Option<String>,
    },
    Link {
        url: String,
        #[arg(long)]
        pair: Option<String>,
    },
    Clip {
        text: Option<String>,
        #[arg(long)]
        pair: Option<String>,
    },
}

struct Setup {
    home: Home,
    me: Arc<Identity>,
    origin: String,
    dest: PathBuf,
    rules: Rules,
}

fn setup(cli: &Cli, persist: bool) -> Result<Setup> {
    let home = Home::locate()?;
    let mut config = Config::load(&home)?;
    let origin = match (&cli.server, &config.origin) {
        (Some(server), _) => normalize_origin(server)?,
        (None, Some(origin)) => origin.clone(),
        (None, None) => bail!("no server configured; pass --server https://your-unspool-host"),
    };
    if persist && config.origin.as_deref() != Some(&origin) {
        config.origin = Some(origin.clone());
        config.save(&home)?;
    }
    let me = Arc::new(Identity::load_or_create(&home)?);
    let dest = match &cli.dest {
        Some(dest) => dest.clone(),
        None => default_dest()?,
    };
    Ok(Setup {
        home,
        me,
        origin,
        dest,
        rules: config.rules,
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn agent(
    setup: &Setup,
) -> Result<(
    Arc<watch::Agent>,
    tokio::sync::watch::Receiver<watch::Status>,
    tokio::sync::watch::Sender<bool>,
)> {
    let (pause, paused) = channel::channel(false);
    let (agent, updates) = watch::Agent::new(
        &setup.origin,
        setup.dest.clone(),
        &setup.home,
        setup.me.clone(),
        setup.rules.clone(),
        paused,
    )?;
    Ok((agent, updates, pause))
}

fn phone_client(setup: &Setup) -> Result<Arc<Client>> {
    let client = Client::new(
        setup.origin.clone(),
        Secrets {
            device: setup.me.device_secret.to_vec(),
            agreement: setup.me.agree_secret.to_vec(),
            root: Vec::new(),
        },
    )?;
    client.set_lan(false);
    client.remember_session(
        setup
            .home
            .path("phone-session.json")
            .to_string_lossy()
            .into_owned(),
    );
    Ok(client)
}

fn target(client: &Client, pair: Option<&str>) -> Result<String> {
    let pairings = client.pairings()?;
    match (pair, pairings.as_slice()) {
        (Some(id), _) if pairings.iter().any(|p| p.id == id) => Ok(id.to_owned()),
        (Some(_), _) => bail!("no verified pairing has that id"),
        (None, [only]) => Ok(only.id.clone()),
        (None, []) => bail!("no paired phone; run `unspool-agent pair`"),
        (None, _) => bail!("several phones are paired; choose one with --pair"),
    }
}

fn clipboard_text() -> Result<String> {
    Ok(system::read_clipboard()?)
}

fn log_file() -> Option<std::fs::File> {
    let path = Home::locate().ok()?.path("agent.log");
    std::fs::create_dir_all(path.parent()?).ok()?;
    let oversized = std::fs::metadata(&path).is_ok_and(|meta| meta.len() > 5 << 20);
    std::fs::OpenOptions::new()
        .create(true)
        .append(!oversized)
        .write(true)
        .truncate(oversized)
        .open(path)
        .ok()
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let tray = matches!(cli.command, None | Some(Command::Run { headless: false }));
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "unspool_agent=info".into());
    match log_file().filter(|_| cfg!(windows) && tray) {
        Some(file) => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(file))
            .init(),
        None => tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(std::io::stderr)
            .init(),
    }
    match cli
        .command
        .as_ref()
        .unwrap_or(&Command::Run { headless: false })
    {
        Command::Run { headless } => run(&cli, *headless),
        Command::Pair => runtime()?.block_on(pair(&cli)),
        Command::Status => runtime()?.block_on(status(&cli)),
        Command::Unpair { id } => runtime()?.block_on(unpair(&cli, id)),
        Command::Install => autostart::install(&setup(&cli, true)?.home),
        Command::Uninstall => autostart::uninstall(),
        Command::Rules => {
            let setup = setup(&cli, false)?;
            println!("{}", serde_json::to_string_pretty(&setup.rules)?);
            println!(
                "edit \"rules\" in {} and restart the agent",
                setup.home.path("config.json").display()
            );
            Ok(())
        }
        Command::Pending => runtime()?.block_on(pending(&cli)),
        Command::Accept { id } => runtime()?.block_on(resolve(&cli, id, true)),
        Command::Reject { id } => runtime()?.block_on(resolve(&cli, id, false)),
        Command::Send { files, pair } => {
            let setup = setup(&cli, false)?;
            let client = phone_client(&setup)?;
            let pair = target(&client, pair.as_deref())?;
            for file in files {
                let path = file
                    .canonicalize()
                    .with_context(|| file.display().to_string())?;
                let id = client.send(
                    pair.clone(),
                    path.to_string_lossy().into_owned(),
                    None,
                    None,
                    None,
                )?;
                println!("sent {} ({})", file.display(), &id[..8]);
            }
            Ok(())
        }
        Command::Link { url, pair } => {
            let client = phone_client(&setup(&cli, false)?)?;
            let id = client.send_link(target(&client, pair.as_deref())?, url.clone())?;
            println!("sent link ({})", &id[..8]);
            Ok(())
        }
        Command::Clip { text, pair } => {
            let client = phone_client(&setup(&cli, false)?)?;
            let text = match text {
                Some(text) => text.clone(),
                None => clipboard_text()?,
            };
            let id = client.send_clipboard(target(&client, pair.as_deref())?, text)?;
            println!("sent clipboard ({})", &id[..8]);
            Ok(())
        }
    }
}

fn run(cli: &Cli, headless: bool) -> Result<()> {
    let setup = setup(cli, false)?;
    let (agent, updates, pause) = agent(&setup)?;
    let runtime = runtime()?;
    tracing::info!(server = %setup.origin, dest = %setup.dest.display(), "starting");
    #[cfg(any(target_os = "macos", windows))]
    if !headless {
        let handle = runtime.handle().clone();
        let phone = phone_client(&setup)?;
        let send_clipboard: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            let outcome = clipboard_text()
                .and_then(|text| Ok(phone.send_clipboard(target(&phone, None)?, text)?));
            let message = match outcome {
                Ok(_) => "Clipboard sent to your phone".to_owned(),
                Err(error) => format!("Could not send: {error}"),
            };
            handle.spawn(async move { system::notify("Clipboard", &message).await });
        });
        #[cfg(windows)]
        unsafe {
            windows_sys::Win32::System::Console::FreeConsole();
        }
        return menu::run(agent, updates, pause, setup.dest, send_clipboard, runtime);
    }
    let _ = (&pause, headless);
    runtime.block_on(async {
        let mut updates = updates;
        let announce = async {
            let mut last = String::new();
            while updates.changed().await.is_ok() {
                let line = updates.borrow().line();
                if line != last {
                    tracing::info!("{line}");
                    last = line;
                }
            }
        };
        tokio::select! {
            () = announce => Ok(()),
            () = agent.run() => Ok(()),
            result = tokio::signal::ctrl_c() => result.context("cannot listen for ctrl-c"),
        }
    })
}

async fn pair(cli: &Cli) -> Result<()> {
    let setup = setup(cli, true)?;
    let api = Api::new(&setup.origin, setup.me.clone())?;
    let slot = api.create_pair().await?;
    let uri = pair::invite(&api, &slot).uri();
    let code = QrCode::new(uri.as_bytes())?
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build();
    println!("{code}\n\nScan this with Unspool on your phone within two minutes.\n{uri}\n");
    let peer = pair::wait_for_phone(&api, &slot, &setup.me, || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    })
    .await?;
    println!("Paired with phone {}", &peer.phone[..12]);
    Ok(())
}

async fn status(cli: &Cli) -> Result<()> {
    let setup = setup(cli, false)?;
    let api = Api::new(&setup.origin, setup.me.clone())?;
    println!(
        "server  {}\ndevice  {}\nfolder  {}",
        setup.origin,
        setup.me.id,
        setup.dest.display()
    );
    let pairs = api.pairs().await?;
    let mut trusted = 0;
    for info in &pairs {
        let verified = pair::verify(info, &setup.me);
        trusted += usize::from(verified.is_some());
        println!(
            "pair    {} phone {} {}",
            info.id,
            info.phone.as_deref().map_or("-", |p| &p[..p.len().min(12)]),
            if verified.is_some() {
                "verified"
            } else {
                "NOT VERIFIED"
            }
        );
    }
    if trusted == 0 {
        println!("No paired phones. Run `unspool-agent pair`.");
    }
    Ok(())
}

async fn unpair(cli: &Cli, id: &str) -> Result<()> {
    let setup = setup(cli, false)?;
    Api::new(&setup.origin, setup.me)?.revoke(id).await?;
    println!("Revoked {id}");
    Ok(())
}

async fn pending(cli: &Cli) -> Result<()> {
    let (agent, _updates, _pause) = agent(&setup(cli, false)?)?;
    let held = agent.pending().await?;
    if held.is_empty() {
        println!("Nothing is waiting.");
    }
    for item in held {
        println!(
            "{}  {:?}  {} bytes  {}  ({})",
            item.id, item.kind, item.size, item.name, item.reason
        );
    }
    Ok(())
}

async fn resolve(cli: &Cli, id: &str, approve: bool) -> Result<()> {
    let (agent, _updates, _pause) = agent(&setup(cli, false)?)?;
    agent.resolve(id, approve).await?;
    println!("{} {id}", if approve { "Accepted" } else { "Rejected" });
    Ok(())
}
