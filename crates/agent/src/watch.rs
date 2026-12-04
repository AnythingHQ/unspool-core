use std::{
    path::PathBuf,
    sync::{Arc, Mutex as StdMutex},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{Context, Result};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Mutex, watch};
use tokio_tungstenite::tungstenite::{
    Message,
    client::IntoClientRequest,
    http::header::{COOKIE, HeaderValue, ORIGIN},
};
use unspool_proto::signal::{ClientMessage, ServerMessage};

use crate::{
    api::Api,
    pair::{self, Peer},
    receive::{self, Outcome},
    store::{Home, Identity, Journal},
};

const HEARTBEAT: Duration = Duration::from_secs(15);
const SILENCE: Duration = Duration::from_secs(45);
const POLL: Duration = Duration::from_secs(60);
const RECENT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Starting,
    Online,
    Offline,
    Paused,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub path: PathBuf,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub peers: usize,
    pub receiving: bool,
    pub recent: Vec<Recent>,
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl Status {
    pub fn line(&self) -> String {
        match (self.state, self.peers) {
            (State::Paused, _) => "Paused".into(),
            (_, _) if self.receiving => "Receiving…".into(),
            (State::Starting, _) => "Connecting…".into(),
            (State::Offline, _) => "Offline — retrying".into(),
            (State::Online, 0) => "Not paired — run `unspool-agent pair`".into(),
            (State::Online, 1) => "Ready · 1 phone".into(),
            (State::Online, n) => format!("Ready · {n} phones"),
        }
    }
}

pub struct Agent {
    api: Api,
    me: Arc<Identity>,
    dest: PathBuf,
    journal: StdMutex<Journal>,
    drain_lock: Mutex<()>,
    status: watch::Sender<Status>,
    paused: watch::Receiver<bool>,
}

impl Agent {
    pub fn new(
        origin: &str,
        dest: PathBuf,
        home: &Home,
        me: Arc<Identity>,
        paused: watch::Receiver<bool>,
    ) -> Result<(Arc<Self>, watch::Receiver<Status>)> {
        let (status, receiver) = watch::channel(Status {
            state: State::Starting,
            peers: 0,
            receiving: false,
            recent: Vec::new(),
        });
        let agent = Arc::new(Self {
            api: Api::new(origin, me.clone())?,
            me,
            dest,
            journal: StdMutex::new(Journal::load(home)),
            drain_lock: Mutex::new(()),
            status,
            paused,
        });
        Ok((agent, receiver))
    }

    fn set_state(&self, state: State) {
        self.status.send_if_modified(|s| {
            let changed = s.state != state;
            s.state = state;
            changed
        });
    }

    pub async fn run(self: Arc<Self>) {
        let mut delay = Duration::from_secs(1);
        loop {
            let started = Instant::now();
            let error = self.session().await;
            if let Err(error) = &error {
                tracing::warn!("{error:#}");
            }
            self.set_state(State::Offline);
            if started.elapsed() > Duration::from_secs(30) {
                delay = Duration::from_secs(1);
            }
            tokio::time::sleep(delay).await;
            delay = (delay * 2).min(Duration::from_secs(60));
        }
    }

    async fn peers(&self) -> Result<Vec<Peer>> {
        let pairs = self.api.pairs().await?;
        let peers: Vec<Peer> = pairs
            .iter()
            .filter_map(|info| pair::verify(info, &self.me))
            .collect();
        self.status.send_if_modified(|s| {
            let changed = s.peers != peers.len();
            s.peers = peers.len();
            changed
        });
        Ok(peers)
    }

    pub async fn drain(&self) -> Result<()> {
        if *self.paused.borrow() {
            return Ok(());
        }
        let _guard = self.drain_lock.lock().await;
        let peers = self.peers().await?;
        for transfer in self.api.inbox().await? {
            let Some(peer) = peers
                .iter()
                .find(|peer| peer.pair == transfer.pair && peer.phone == transfer.sender)
            else {
                tracing::warn!(transfer = %transfer.id, "ignoring a transfer from an unknown sender");
                continue;
            };
            if let Err(error) = self.accept(peer, &transfer).await {
                tracing::warn!(transfer = %transfer.id, "{error:#}");
            }
            self.status.send_modify(|s| s.receiving = false);
        }
        Ok(())
    }

    async fn accept(&self, peer: &Peer, transfer: &crate::api::TransferInfo) -> Result<()> {
        let id = &transfer.id;
        let known = self.journal.lock().unwrap().contains(id);
        if known {
            self.api.receipt(id, true).await?;
            self.journal.lock().unwrap().forget(id)?;
            return Ok(());
        }
        self.status.send_modify(|s| s.receiving = true);
        match receive::fetch(&self.api, &self.me, peer, transfer, &self.dest).await? {
            Outcome::Delivered(done) => {
                self.journal.lock().unwrap().record(id, &done.path)?;
                self.api.receipt(id, true).await?;
                self.journal.lock().unwrap().forget(id)?;
                tracing::info!(transfer = %id, path = %done.path.display(), "received");
                notify(&done.path).await;
                self.status.send_modify(|s| {
                    s.recent.insert(0, Recent { path: done.path });
                    s.recent.truncate(RECENT);
                });
            }
            Outcome::Rejected(reason) => {
                tracing::warn!(transfer = %id, reason, "rejected");
                self.api.receipt(id, false).await?;
            }
            Outcome::Gone => tracing::info!(transfer = %id, "withdrawn by the sender"),
        }
        Ok(())
    }

    async fn session(&self) -> Result<()> {
        let cookie = self.api.session().await?;
        let url = format!(
            "{}/v1/signal",
            self.api
                .origin()
                .replacen("https://", "wss://", 1)
                .replacen("http://", "ws://", 1)
        );
        let mut request = url.into_client_request()?;
        request
            .headers_mut()
            .insert(ORIGIN, HeaderValue::from_str(self.api.origin())?);
        request
            .headers_mut()
            .insert(COOKIE, HeaderValue::from_str(&cookie)?);
        let (mut socket, _) = tokio_tungstenite::connect_async(request)
            .await
            .context("cannot open the signaling socket")?;
        let presence = serde_json::to_string(&ClientMessage::Presence { ready: true })?;
        socket.send(Message::text(presence.clone())).await?;
        self.set_state(State::Online);
        tracing::info!("online");
        self.drain().await?;

        let mut paused = self.paused.clone();
        let mut beat = tokio::time::interval(HEARTBEAT);
        let mut poll = tokio::time::interval(POLL);
        poll.reset();
        let mut heard = Instant::now();
        let mut clock = SystemTime::now();
        loop {
            tokio::select! {
                frame = socket.next() => {
                    let frame = frame.context("the signaling socket closed")??;
                    heard = Instant::now();
                    if let Message::Text(text) = frame {
                        if let Ok(
                            ServerMessage::Transfer { .. }
                            | ServerMessage::Cancelled { .. }
                            | ServerMessage::Revoked { .. },
                        ) = serde_json::from_str::<ServerMessage>(&text)
                        {
                            self.drain().await?;
                        }
                    }
                }
                _ = beat.tick() => {
                    let jumped = clock.elapsed().map_or(true, |gap| gap > HEARTBEAT * 2);
                    clock = SystemTime::now();
                    if jumped || heard.elapsed() > SILENCE {
                        anyhow::bail!("the connection went quiet; reconnecting");
                    }
                    socket.send(Message::text(presence.clone())).await?;
                    socket.send(Message::Ping(Default::default())).await?;
                }
                _ = poll.tick() => self.drain().await?,
                changed = paused.changed() => {
                    changed?;
                    let now = *paused.borrow();
                    self.set_state(if now { State::Paused } else { State::Online });
                    if !now { self.drain().await?; }
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
async fn notify(path: &std::path::Path) {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().replace(['\\', '"'], "_"))
        .unwrap_or_default();
    let script =
        format!("display notification \"{name}\" with title \"Unspool\" subtitle \"Received\"");
    let _ = tokio::process::Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .status()
        .await;
}

#[cfg(not(target_os = "macos"))]
async fn notify(_: &std::path::Path) {}
