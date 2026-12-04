mod api;
mod launchd;
#[cfg(target_os = "macos")]
mod menu;
mod pair;
mod receive;
mod store;
mod watch;

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use qrcode::{QrCode, render::unicode::Dense1x2};
use tokio::sync::watch as channel;

use crate::{
    api::Api,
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
}

struct Context_ {
    home: Home,
    me: Arc<Identity>,
    origin: String,
    dest: PathBuf,
}

fn context(cli: &Cli, persist: bool) -> Result<Context_> {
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
    Ok(Context_ {
        home,
        me,
        origin,
        dest,
    })
}

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?)
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "unspool_agent=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match cli
        .command
        .as_ref()
        .unwrap_or(&Command::Run { headless: false })
    {
        Command::Run { headless } => run(&cli, *headless),
        Command::Pair => runtime()?.block_on(pair(&cli)),
        Command::Status => runtime()?.block_on(status(&cli)),
        Command::Unpair { id } => runtime()?.block_on(unpair(&cli, id)),
        Command::Install => {
            let ctx = context(&cli, true)?;
            launchd::install(&ctx.home)
        }
        Command::Uninstall => launchd::uninstall(),
    }
}

fn run(cli: &Cli, headless: bool) -> Result<()> {
    let ctx = context(cli, false)?;
    let (pause, paused) = channel::channel(false);
    let runtime = runtime()?;
    let (agent, updates) =
        watch::Agent::new(&ctx.origin, ctx.dest.clone(), &ctx.home, ctx.me, paused)?;
    tracing::info!(server = %ctx.origin, dest = %ctx.dest.display(), "starting");
    #[cfg(target_os = "macos")]
    if !headless {
        return menu::run(agent, updates, pause, ctx.dest, runtime);
    }
    let _ = (&updates, &pause, headless);
    runtime.block_on(async {
        tokio::select! {
            () = agent.run() => Ok(()),
            result = tokio::signal::ctrl_c() => result.context("cannot listen for ctrl-c"),
        }
    })
}

async fn pair(cli: &Cli) -> Result<()> {
    let ctx = context(cli, true)?;
    let api = Api::new(&ctx.origin, ctx.me.clone())?;
    let slot = api.create_pair().await?;
    let uri = pair::invite(&api, &slot).uri();
    let code = QrCode::new(uri.as_bytes())?
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build();
    println!("{code}\n\nScan this with Unspool on your phone within two minutes.\n{uri}\n");
    let peer = pair::wait_for_phone(&api, &slot, &ctx.me, || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    })
    .await?;
    println!("Paired with phone {}", &peer.phone[..12]);
    Ok(())
}

async fn status(cli: &Cli) -> Result<()> {
    let ctx = context(cli, false)?;
    let api = Api::new(&ctx.origin, ctx.me.clone())?;
    println!(
        "server  {}\ndevice  {}\nfolder  {}",
        ctx.origin,
        ctx.me.id,
        ctx.dest.display()
    );
    let pairs = api.pairs().await?;
    let mut trusted = 0;
    for info in &pairs {
        let verified = pair::verify(info, &ctx.me);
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
    let ctx = context(cli, false)?;
    Api::new(&ctx.origin, ctx.me)?.revoke(id).await?;
    println!("Revoked {id}");
    Ok(())
}
