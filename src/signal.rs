use super::*;
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::HeaderMap,
};
use serde::Deserialize;
use tokio::sync::mpsc;

pub(super) struct Client {
    generation: String,
    send: mpsc::Sender<String>,
    ready: bool,
    heartbeat: i64,
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
enum Incoming {
    Presence {
        ready: bool,
    },
    Lease {
        pair: String,
    },
    Signal {
        pair: String,
        payload: String,
        signature: String,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Description {
    v: u8,
    id: String,
    pair: String,
    from: String,
    to: String,
    time: i64,
    kind: String,
    sdp: String,
}

pub(super) async fn upgrade(
    State(app): State<App>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&app.0.origin) {
        return Err(AUTH);
    }
    let (device, token) = auth::active_device(&app, &headers).await?;
    Ok(ws
        .max_message_size(24 * 1024)
        .max_frame_size(24 * 1024)
        .on_upgrade(move |socket| listen(app, device, token, socket)))
}

async fn valid_session(app: &App, token: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE token_hash=$1 AND expires > $2)",
    )
    .bind(token)
    .bind(now())
    .fetch_one(&app.0.db)
    .await
    .unwrap_or(false)
}

async fn listen(app: App, device: String, token: String, mut socket: WebSocket) {
    let generation = random(16);
    let (send, mut receive) = mpsc::channel(24);
    app.0.sockets.write().await.insert(
        device.clone(),
        Client {
            generation: generation.clone(),
            send,
            ready: false,
            heartbeat: now(),
        },
    );
    let mut interval = tokio::time::interval(Duration::from_secs(10));
    let mut stop = app.0.shutdown.subscribe();
    let mut messages = 0;
    loop {
        tokio::select! {
            _ = async { let _ = stop.wait_for(|stopping| *stopping).await; } => break,
            message = socket.recv() => {
                match message {
                    Some(Ok(Message::Text(text))) => {
                        messages += 1;
                        if messages > 60 || handle(&app, &device, &generation, &mut socket, &text).await.is_err() { break; }
                    }
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => break,
                }
            }
            message = receive.recv() => {
                let Some(message) = message else { break };
                if transmit(&mut socket, message).await.is_err() { break; }
            }
            _ = interval.tick() => {
                messages = 0;
                let current = app.0.sockets.read().await.get(&device).is_some_and(|client| {
                    client.generation == generation && now() - client.heartbeat < 35
                });
                if !current || !valid_session(&app, &token).await { break; }
            }
        }
    }
    let mut sockets = app.0.sockets.write().await;
    if sockets
        .get(&device)
        .is_some_and(|client| client.generation == generation)
    {
        sockets.remove(&device);
    }
}

async fn transmit(socket: &mut WebSocket, value: String) -> Result<()> {
    tokio::time::timeout(
        Duration::from_secs(4),
        socket.send(Message::Text(value.into())),
    )
    .await
    .map_err(|_| MISSING)?
    .map_err(|_| MISSING)
}

async fn handle(
    app: &App,
    device: &str,
    generation: &str,
    socket: &mut WebSocket,
    text: &str,
) -> Result<()> {
    match serde_json::from_str::<Incoming>(text).map_err(|_| BAD)? {
        Incoming::Presence { ready } => {
            let mut sockets = app.0.sockets.write().await;
            let client = sockets
                .get_mut(device)
                .filter(|client| client.generation == generation)
                .ok_or(AUTH)?;
            client.ready = ready;
            client.heartbeat = now();
        }
        Incoming::Lease { pair } => {
            let record = pairing::find(app, &pair).await?;
            let peer = record.peer(device)?;
            if !record.active || record.revoked {
                return transmit(socket, json!({"type":"revoked","pair":pair}).to_string()).await;
            }
            let ready = app
                .0
                .sockets
                .read()
                .await
                .get(peer)
                .is_some_and(|client| client.ready && now() - client.heartbeat < 25);
            transmit(
                socket,
                json!({"type":"lease","pair":pair,"ready":ready,"expires":now()+26}).to_string(),
            )
            .await?;
        }
        Incoming::Signal {
            pair,
            payload,
            signature,
        } => {
            if !hex_len(&signature, 64) || payload.len() > 16_000 {
                return Err(BAD);
            }
            let record = pairing::find(app, &pair).await?;
            let peer = record.peer(device)?;
            if !record.active || record.revoked {
                return Err(AUTH);
            }
            let description: Description = serde_json::from_str(&payload).map_err(|_| BAD)?;
            let kind = if device == record.mac {
                "answer"
            } else {
                "offer"
            };
            if description.v != 1
                || description.kind != kind
                || description.pair != pair
                || description.from != device
                || description.to != peer
                || !hex_len(&description.id, 16)
                || description.time.abs_diff(now() * 1000) > 45_000
                || !direct_sdp(&description.sdp)
            {
                return Err(BAD);
            }
            let key = sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id=$1")
                .bind(device)
                .fetch_one(&app.0.db)
                .await?;
            if !auth::valid_device_signature(
                &key,
                &format!("unspool signal v1\n{payload}"),
                &signature,
            ) {
                return Err(AUTH);
            }
            let sent = app.0.sockets.read().await.get(peer)
                .filter(|client| client.ready && now() - client.heartbeat < 25)
                .is_some_and(|client| client.send.try_send(json!({"type":"signal","pair":pair,"payload":payload,"signature":signature}).to_string()).is_ok());
            if !sent {
                transmit(
                    socket,
                    json!({"type":"unavailable","pair":pair}).to_string(),
                )
                .await?;
            }
        }
    }
    Ok(())
}

pub(super) async fn notify_revoked(app: &App, pair: &pairing::Pair) {
    let sockets = app.0.sockets.read().await;
    for device in std::iter::once(&pair.mac).chain(pair.phone.iter()) {
        if let Some(client) = sockets.get(device) {
            let _ = client
                .send
                .try_send(json!({"type":"revoked","pair":pair.id}).to_string());
        }
    }
}

fn direct_sdp(sdp: &str) -> bool {
    if sdp.len() > 14_000 || !sdp.starts_with("v=0") {
        return false;
    }
    let mut media = 0;
    for line in sdp.lines() {
        if line.starts_with("m=") {
            media += 1;
            if !line.starts_with("m=application ") {
                return false;
            }
        }
        if line.starts_with("a=candidate:") {
            let mut fields = line.split_ascii_whitespace();
            if fields.nth(6) != Some("typ")
                || !matches!(fields.next(), Some("host" | "srflx" | "prflx"))
            {
                return false;
            }
        }
    }
    media == 1
}

#[cfg(test)]
mod tests {
    use super::direct_sdp;

    #[test]
    fn allows_only_direct_data_candidates() {
        let base = "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n";
        for kind in ["host", "srflx", "prflx"] {
            assert!(direct_sdp(&format!(
                "{base}a=candidate:0 1 udp 1 192.0.2.1 5000 typ {kind}\r\n"
            )));
        }
        assert!(!direct_sdp(&format!(
            "{base}a=candidate:0 1 udp 1 192.0.2.1 5000 typ relay\r\n"
        )));
        assert!(!direct_sdp(&format!(
            "{base}m=video 1 UDP/TLS/RTP/SAVPF 99\r\n"
        )));
    }
}
