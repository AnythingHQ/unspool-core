use super::*;
use axum::{
    extract::ws::{Message, WebSocket, WebSocketUpgrade},
    http::HeaderMap,
};
use tokio::sync::mpsc;
use unspool_proto::{
    device,
    signal::{
        ClientMessage, Description, Kind, LEASE_SECONDS, MAX_PAYLOAD, Policy, Route, ServerMessage,
    },
};

pub(super) struct Client {
    generation: String,
    send: mpsc::Sender<String>,
    ready: bool,
    heartbeat: i64,
}

const TICKET_PROTOCOL: &str = "unspool-signal-v1";
const TICKET_PREFIX: &str = "ticket.";

pub(super) async fn issue_ticket(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<serde_json::Value>> {
    if app.0.signal_origin.is_none() {
        return Err(MISSING);
    }
    let (_, session) = auth::active_device(&app, &headers).await?;
    let ticket = random(32);
    sqlx::query(
        "INSERT INTO signal_tickets (session_hash, token_hash, expires) VALUES ($1, $2, $3)
         ON CONFLICT (session_hash) DO UPDATE SET token_hash=EXCLUDED.token_hash, expires=EXCLUDED.expires",
    )
    .bind(session)
    .bind(digest(&ticket))
    .bind(now() + 30)
    .execute(&app.0.db)
    .await?;
    Ok(Json(json!({"ticket": ticket})))
}

async fn claim_ticket(app: &App, ticket: &str) -> Result<(String, String)> {
    if app.0.signal_origin.is_none() || !is_hex(ticket, 32) {
        return Err(AUTH);
    }
    sqlx::query_as::<_, (String, String)>(
        "DELETE FROM signal_tickets t USING sessions s
         WHERE t.session_hash=s.token_hash AND t.token_hash=$1 AND t.expires > $2 AND s.expires > $2
         RETURNING s.device, s.token_hash",
    )
    .bind(digest(ticket))
    .bind(now())
    .fetch_optional(&app.0.db)
    .await?
    .ok_or(AUTH)
}

pub(super) async fn upgrade(
    State(app): State<App>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Result<Response> {
    if headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(&app.0.origin) {
        return Err(AUTH);
    }
    let protocols = || {
        headers
            .get_all(header::SEC_WEBSOCKET_PROTOCOL)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(',').map(str::trim))
    };
    let mut tickets = protocols().filter_map(|value| value.strip_prefix(TICKET_PREFIX));
    let (ws, (device, token)) = if let Some(ticket) = tickets.next() {
        if tickets.next().is_some() || !protocols().any(|value| value == TICKET_PROTOCOL) {
            return Err(AUTH);
        }
        (
            ws.protocols([TICKET_PROTOCOL]),
            claim_ticket(&app, ticket).await?,
        )
    } else {
        (ws, auth::active_device(&app, &headers).await?)
    };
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

fn encode(message: ServerMessage) -> String {
    serde_json::to_string(&message).unwrap_or_default()
}

async fn handle(
    app: &App,
    device: &str,
    generation: &str,
    socket: &mut WebSocket,
    text: &str,
) -> Result<()> {
    match serde_json::from_str::<ClientMessage>(text).map_err(|_| BAD)? {
        ClientMessage::Presence { ready } => {
            let mut sockets = app.0.sockets.write().await;
            let client = sockets
                .get_mut(device)
                .filter(|client| client.generation == generation)
                .ok_or(AUTH)?;
            client.ready = ready;
            client.heartbeat = now();
        }
        ClientMessage::Lease { pair } => {
            let record = pairing::find(app, &pair).await?;
            let peer = record.peer(device)?;
            if !record.active || record.revoked {
                return transmit(socket, encode(ServerMessage::Revoked { pair })).await;
            }
            let ready = app
                .0
                .sockets
                .read()
                .await
                .get(peer)
                .is_some_and(|client| client.ready && now() - client.heartbeat < 25);
            let expires = now() + LEASE_SECONDS;
            transmit(
                socket,
                encode(ServerMessage::Lease {
                    pair,
                    ready,
                    expires,
                }),
            )
            .await?;
        }
        ClientMessage::Signal {
            pair,
            payload,
            signature,
        } => {
            if !is_hex(&signature, 64) || payload.len() > MAX_PAYLOAD {
                return Err(BAD);
            }
            let record = pairing::find(app, &pair).await?;
            let peer = record.peer(device)?;
            if !record.active || record.revoked {
                return Err(AUTH);
            }
            let kind = if device == record.mac {
                Kind::Answer
            } else {
                Kind::Offer
            };
            let route = Route {
                pair: &pair,
                from: device,
                to: peer,
                kind,
                policy: if app.0.turn.is_some() {
                    Policy::AllowRelay
                } else {
                    Policy::Direct
                },
            };
            if !Description::decode(&payload).is_some_and(|d| d.matches(route, now() * 1000)) {
                return Err(BAD);
            }
            let key = sqlx::query_scalar::<_, String>("SELECT public_key FROM devices WHERE id=$1")
                .bind(device)
                .fetch_one(&app.0.db)
                .await?;
            if !device::verify(&key, &device::signal_message(&payload), &signature) {
                return Err(AUTH);
            }
            let relayed = encode(ServerMessage::Signal {
                pair: pair.clone(),
                payload,
                signature,
            });
            let sent = app
                .0
                .sockets
                .read()
                .await
                .get(peer)
                .filter(|client| client.ready && now() - client.heartbeat < 25)
                .is_some_and(|client| client.send.try_send(relayed).is_ok());
            if !sent {
                transmit(socket, encode(ServerMessage::Unavailable { pair })).await?;
            }
        }
    }
    Ok(())
}

pub(super) async fn notify(app: &App, device: &str, message: ServerMessage) {
    if let Some(client) = app.0.sockets.read().await.get(device) {
        let _ = client.send.try_send(encode(message));
    }
}

pub(super) async fn notify_revoked(app: &App, pair: &pairing::Pair) {
    for device in std::iter::once(&pair.mac).chain(pair.phone.iter()) {
        notify(
            app,
            device,
            ServerMessage::Revoked {
                pair: pair.id.clone(),
            },
        )
        .await;
    }
}
