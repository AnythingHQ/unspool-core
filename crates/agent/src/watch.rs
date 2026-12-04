use std::{
    collections::HashSet,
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
use unspool_proto::{
    content::{self, Kind},
    signal::{ClientMessage, ServerMessage},
};

use crate::{
    api::{Api, TransferInfo},
    lan,
    pair::{self, Peer},
    receive::{self, Delivered, Outcome},
    rules::{Decision, Links, Rules},
    store::{Home, Identity, Journal},
    system,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recent {
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    pub id: String,
    pub name: String,
    pub size: u64,
    pub kind: Kind,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub peers: usize,
    pub held: usize,
    pub receiving: bool,
    pub recent: Vec<Recent>,
}

impl Status {
    pub fn line(&self) -> String {
        let waiting = match self.held {
            0 => String::new(),
            n => format!(" · {n} waiting"),
        };
        match (self.state, self.peers) {
            (State::Paused, _) => "Paused".into(),
            _ if self.receiving => "Receiving…".into(),
            (State::Starting, _) => "Connecting…".into(),
            (State::Offline, _) => "Offline — retrying".into(),
            (State::Online, 0) => "Not paired — run `unspool-agent pair`".into(),
            (State::Online, 1) => format!("Ready · 1 phone{waiting}"),
            (State::Online, n) => format!("Ready · {n} phones{waiting}"),
        }
    }
}

enum Handled {
    Done,
    Held(Held),
}

pub struct Agent {
    pub(crate) api: Api,
    pub(crate) me: Arc<Identity>,
    pub(crate) dest: PathBuf,
    pub(crate) rules: Rules,
    home: Home,
    journal: StdMutex<Journal>,
    trusted: StdMutex<Vec<Peer>>,
    announced: StdMutex<HashSet<String>>,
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
        rules: Rules,
        paused: watch::Receiver<bool>,
    ) -> Result<(Arc<Self>, watch::Receiver<Status>)> {
        let (status, receiver) = watch::channel(Status {
            state: State::Starting,
            peers: 0,
            held: 0,
            receiving: false,
            recent: Vec::new(),
        });
        let trusted = std::fs::read(home.path("peers.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        let agent = Arc::new(Self {
            api: Api::new(origin, me.clone())?.with_session_file(home.path("session.json")),
            me,
            dest,
            rules,
            home: home.clone(),
            journal: StdMutex::new(Journal::load(home)),
            trusted: StdMutex::new(trusted),
            announced: StdMutex::new(HashSet::new()),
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

    #[cfg(test)]
    pub fn trust(&self, peers: Vec<Peer>) {
        *self.trusted.lock().unwrap() = peers;
    }

    pub fn trusted(&self) -> Vec<Peer> {
        self.trusted.lock().unwrap().clone()
    }

    pub async fn run(self: Arc<Self>) {
        if self.rules.lan {
            let agent = self.clone();
            tokio::spawn(async move {
                if let Err(error) = lan::serve(agent).await {
                    tracing::warn!("nearby receiving is off: {error:#}");
                }
            });
        }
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

    pub async fn peers(&self) -> Result<Vec<Peer>> {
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
        let changed = {
            let mut trusted = self.trusted.lock().unwrap();
            let changed = *trusted != peers;
            trusted.clone_from(&peers);
            changed
        };
        if changed && let Ok(bytes) = serde_json::to_vec(&peers) {
            let _ = std::fs::write(self.home.path("peers.json"), bytes);
        }
        Ok(peers)
    }

    pub async fn drain(&self) -> Result<()> {
        if *self.paused.borrow() {
            return Ok(());
        }
        let _guard = self.drain_lock.lock().await;
        let peers = self.peers().await?;
        let mut held = HashSet::new();
        for transfer in self.api.inbox().await? {
            let Some(peer) = peers
                .iter()
                .find(|peer| peer.pair == transfer.pair && peer.phone == transfer.sender)
            else {
                tracing::warn!(transfer = %transfer.id, "ignoring a transfer from an unknown sender");
                continue;
            };
            match self.accept(peer, &transfer, false).await {
                Ok(Handled::Held(item)) => {
                    held.insert(item.id.clone());
                    self.announce(&item).await;
                }
                Ok(Handled::Done) => {}
                Err(error) => tracing::warn!(transfer = %transfer.id, "{error:#}"),
            }
            self.status.send_modify(|s| s.receiving = false);
        }
        self.status.send_modify(|s| s.held = held.len());
        self.announced
            .lock()
            .unwrap()
            .retain(|id| held.contains(id));
        Ok(())
    }

    async fn announce(&self, item: &Held) {
        if self.announced.lock().unwrap().insert(item.id.clone()) {
            tracing::info!(transfer = %item.id, reason = %item.reason, "waiting for approval");
            system::notify(
                "Waiting for approval",
                &format!("{}: run unspool-agent pending", item.name),
            )
            .await;
        }
    }

    pub async fn pending(&self) -> Result<Vec<Held>> {
        let peers = self.peers().await?;
        let mut held = Vec::new();
        for transfer in self.api.inbox().await? {
            let Some(peer) = peers
                .iter()
                .find(|p| p.pair == transfer.pair && p.phone == transfer.sender)
            else {
                continue;
            };
            let Ok(opened) = receive::open(
                &self.me,
                peer,
                &transfer.id,
                &transfer.payload,
                &transfer.signature,
                (transfer.bytes, transfer.chunks),
            ) else {
                continue;
            };
            if let Decision::Hold(reason) = self.rules.decide(&opened.manifest, false) {
                held.push(Held {
                    id: transfer.id,
                    name: content::sanitize(&opened.manifest.name),
                    size: opened.manifest.size,
                    kind: Kind::of(&opened.manifest.mime),
                    reason,
                });
            }
        }
        Ok(held)
    }

    pub async fn resolve(&self, id: &str, approve: bool) -> Result<()> {
        let _guard = self.drain_lock.lock().await;
        let peers = self.peers().await?;
        let transfer = self
            .api
            .inbox()
            .await?
            .into_iter()
            .find(|t| t.id == id)
            .context("no waiting transfer has that id")?;
        if !approve {
            return self.api.receipt(id, false).await;
        }
        let peer = peers
            .iter()
            .find(|p| p.pair == transfer.pair && p.phone == transfer.sender)
            .context("the sender is not a verified pairing")?;
        match self.accept(peer, &transfer, true).await? {
            Handled::Done => Ok(()),
            Handled::Held(_) => anyhow::bail!("the transfer is still held"),
        }
    }

    async fn accept(&self, peer: &Peer, transfer: &TransferInfo, forced: bool) -> Result<Handled> {
        let id = &transfer.id;
        let known = self.journal.lock().unwrap().contains(id);
        if known {
            self.api.receipt(id, true).await?;
            self.journal.lock().unwrap().forget(id)?;
            return Ok(Handled::Done);
        }
        self.status.send_modify(|s| s.receiving = true);
        let outcome = receive::fetch(
            &self.api,
            &self.me,
            peer,
            transfer,
            &self.dest,
            &self.rules,
            forced,
        )
        .await?;
        match outcome {
            Outcome::Delivered(done) => {
                let placed = self.deliver(&done).await?;
                let marker = placed.unwrap_or_default();
                self.journal.lock().unwrap().record(id, &marker)?;
                self.api.receipt(id, true).await?;
                self.journal.lock().unwrap().forget(id)?;
                tracing::info!(transfer = %id, name = %done.name, "received");
            }
            Outcome::Rejected(reason) => {
                tracing::warn!(transfer = %id, reason, "rejected");
                self.api.receipt(id, false).await?;
            }
            Outcome::Held(reason, manifest) => {
                return Ok(Handled::Held(Held {
                    id: id.clone(),
                    name: content::sanitize(&manifest.name),
                    size: manifest.size,
                    kind: Kind::of(&manifest.mime),
                    reason,
                }));
            }
            Outcome::Gone => tracing::info!(transfer = %id, "withdrawn by the sender"),
        }
        Ok(Handled::Done)
    }

    pub async fn deliver(&self, done: &Delivered) -> Result<Option<PathBuf>> {
        let placed = self.act(done).await?;
        if let Some(path) = placed.clone() {
            self.status.send_modify(|s| {
                s.recent.insert(0, Recent { path });
                s.recent.truncate(RECENT);
            });
        }
        Ok(placed)
    }

    async fn act(&self, done: &Delivered) -> Result<Option<PathBuf>> {
        match (done.kind, done.path.as_ref(), done.text.as_deref()) {
            (Kind::File, Some(path), _) => {
                system::notify("Received", &done.name).await;
                Ok(Some(path.clone()))
            }
            (Kind::Link, _, Some(url)) => {
                if self.rules.links == Links::Open && system::open_url(url).await {
                    system::notify("Opened link", url).await;
                    return Ok(None);
                }
                let name = format!("{}.webloc", content::sanitize(&content::host(url)));
                let path = self.save_text(&name, &system::webloc(url)).await?;
                system::notify("Saved link", url).await;
                Ok(Some(path))
            }
            (Kind::Clipboard, _, Some(text)) => {
                if system::copy(text).await {
                    system::notify(
                        "Copied to clipboard",
                        &format!("{} characters", text.chars().count()),
                    )
                    .await;
                    return Ok(None);
                }
                let path = self.save_text("clipboard.txt", text).await?;
                system::notify("Saved clipboard text", &done.name).await;
                Ok(Some(path))
            }
            _ => anyhow::bail!("the delivery is incomplete"),
        }
    }

    async fn save_text(&self, name: &str, text: &str) -> Result<PathBuf> {
        tokio::fs::create_dir_all(&self.dest).await?;
        let mut raw = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut raw);
        let part = self
            .dest
            .join(format!(".unspool-{}.part", hex::encode(raw)));
        tokio::fs::write(&part, text).await?;
        let placed = receive::place(&part, &self.dest, name);
        let _ = tokio::fs::remove_file(&part).await;
        let path = placed?;
        system::quarantine(&path).await;
        Ok(path)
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
                    if let Message::Text(text) = frame
                        && let Ok(
                            ServerMessage::Transfer { .. }
                            | ServerMessage::Cancelled { .. }
                            | ServerMessage::Revoked { .. },
                        ) = serde_json::from_str::<ServerMessage>(&text)
                    {
                        self.drain().await?;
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
