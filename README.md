# Unspool Core

Unspool Core is the Rust control service for browser-to-browser file transfers. It authenticates devices, remembers approved pairings, and exchanges signed WebRTC connection messages. The browsers transfer the files directly. File writes, verification, and receipts run on the receiving device.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/proto` | `unspool-proto`: the wire protocol with no I/O. Signed message formats, P-256 device signatures, NIP-98 proofs, pairing transcripts, signaling messages, and SDP rules. |
| `crates/control` | `unspool-control`: the HTTP and WebSocket service, PostgreSQL storage, and migrations. |
| `crates/wasm` | `unspool-wasm`: `wasm-bindgen` exports of `unspool-proto` for the browser app. |

The browser and the service share one implementation of every signed string and validation rule. Device keys stay in WebCrypto, whose raw P-256 signatures are already the wire format, while the Nostr key is signed through `unspool-wasm`.

Build the browser module with the `wasm-bindgen` CLI at the version pinned in `Cargo.lock`:

```sh
cargo build --locked -p unspool-wasm --target wasm32-unknown-unknown --release
wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/unspool_wasm.wasm
```

## Run locally

Install Rust and PostgreSQL. Create a local database named `unspool`. The service applies the checked-in SQL migrations on startup.

```sh
createdb unspool
DATABASE_URL=postgresql://localhost/unspool cargo run --locked -p unspool-control
```

The database-backed readiness endpoint returns HTTP 204 when the service can reach PostgreSQL.

```sh
curl --fail --include http://localhost:8080/v1/health
```

## Configuration

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Required PostgreSQL connection URL. |
| `UNSPOOL_ORIGIN` | Exact public browser origin. The default is `http://localhost:8080`. Use HTTPS outside loopback. |
| `UNSPOOL_BIND` | Listen address. The default is `127.0.0.1:8080`. |
| `UNSPOOL_WEB` | Optional path to a separate Unspool web build. Defaults to `../../web/dist`. |
| `UNSPOOL_TRUST_PROXY` | Set to `1` behind a TLS proxy that appends the client address to `X-Forwarded-For`. The last entry is used for rate limiting. Leave unset when clients connect directly, or the header could be spoofed. |
| `RUST_LOG` | Log filter. The default is `unspool_control=info,warn`. |
| `UNSPOOL_TURN_URLS` and `UNSPOOL_TURN_SECRET` | Optional relay fallback. Set both. The URLs are one to four comma-separated `turn:` or `turns:` URLs. The secret is the coturn `static-auth-secret` and must be at least 32 characters. |
| `UNSPOOL_STUN` | Optional single STUN discovery URL. Use a `stun:` or `stuns:` URL. |
| `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` | Optional credentials for Google recovery. Set both and register `/v1/recovery/callback` on the configured HTTPS origin. |

The checkout contains the backend. Serve the browser build from the same public origin and route `/v1/` to the service, or point `UNSPOOL_WEB` at the browser build. Run one service instance behind a TLS proxy with WebSocket support. The service rate limits per client address in memory (60 requests burst, 2 per second sustained, and a stricter 10 burst, one per two seconds for challenge, device login, and recovery start and callback; IPv6 clients are keyed by /64). Still apply connection limits at the proxy. The service handles `SIGTERM` and `Ctrl-C` by closing signaling sockets and draining in-flight requests. Logs record one line per request with the method, route pattern, status, and latency only. Never add request URIs, headers, or cookies to them.

## Protocol

| Route | Responsibility |
| --- | --- |
| `GET /v1/config`, `GET /v1/health` | Browser configuration and database readiness. |
| `POST /v1/auth/challenge`, `POST /v1/auth/device` | Exchange a single-use challenge for a browser session after verifying a P-256 device signature. |
| `POST /v1/auth/account`, `POST /v1/auth/delete-account` | Register or remove an account using a signed Nostr proof. |
| `GET /v1/pairs`, `POST /v1/pairs`, `POST /v1/pairs/claim` | List device pairings, issue a one-time receiver slot, or claim that slot. |
| `GET /v1/pairs/{id}`, `POST /v1/pairs/{id}/approve` | Read the pairing record and approve the exact transcript. Both device signatures are required. |
| `POST /v1/pairs/{id}/revoke`, `POST /v1/pairs/account`, `POST /v1/pairs/revoke-account` | Revoke by device or manage pairings through account authority. |
| `GET /v1/signal` | Authenticated WebSocket for presence, short leases, and signed SDP offers and answers. Direct candidate types are always accepted. `relay` candidates are accepted only when TURN is configured. |
| `GET /v1/ice` | STUN and TURN servers for a device with an active pairing. TURN credentials are ephemeral, valid for one hour, and unique per device. |
| `POST /v1/connections` | Records a connection outcome (`connected` or `failed`, the path `lan`, `direct`, or `relay`, and setup time in milliseconds) so the share of relayed transfers can be measured. Devices and pairings are never logged with it. |
| `/v1/recovery/*` | Optional Google OpenID Connect flow for linking, retrieving, or removing an encrypted Nostr key backup. The recovery code is handled by the browser. |

Device session proofs sign `unspool device v1`, the exact browser origin, and the nonce, joined by newline characters. Pair approvals and SDP messages sign the exact JSON string prefixed by `unspool pair v1\n` or `unspool signal v1\n`. The device signature wire format is lowercase hexadecimal over the raw P-256 signature halves. Account proofs use NIP-98 with a hash of the exact request body and a single-use nonce. [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md)

PostgreSQL stores account and device keys, pairing records, hashed session identifiers, and optional encrypted backups. Signaling and presence live in memory. There is no server-side media storage.

## TURN fallback

Direct WebRTC fails on carrier-grade NAT, client-isolated Wi-Fi, and some corporate networks. With TURN configured, browsers gather relay candidates, prefer a direct path whenever one works, and relay only when nothing else connects. The relay carries DTLS-encrypted data channel traffic and cannot read file contents. The service verifies that relayed SDP still describes a single data channel.

Browsers call `GET /v1/ice` before creating each `RTCPeerConnection` and pass `ice_servers` as `iceServers`. After the connection is selected, they read the chosen candidate type, classify it with `connectionQuality` from `unspool-wasm` (`good`, `slow`, or `relayed`), show that to the person, and send `POST /v1/connections`. A `relayed` result is the cue to say the transfer is using a slower route.

Credentials follow the coturn REST scheme: the username is `expiry:identity`, where the identity is a per-device hash that cannot be linked to signaling ids, and the password is the base64 HMAC-SHA1 of the username under the shared secret. A minimal hardened `turnserver.conf` that matches `UNSPOOL_TURN_SECRET`:

```
realm=turn.example.com
use-auth-secret
static-auth-secret=<UNSPOOL_TURN_SECRET>
fingerprint
no-cli
no-tcp-relay
no-multicast-peers
user-quota=4
total-quota=200
max-bps=1500000
bps-capacity=100000000
cert=/etc/ssl/turn.pem
pkey=/etc/ssl/turn.key
denied-peer-ip=0.0.0.0-0.255.255.255
denied-peer-ip=10.0.0.0-10.255.255.255
denied-peer-ip=100.64.0.0-100.127.255.255
denied-peer-ip=127.0.0.0-127.255.255.255
denied-peer-ip=169.254.0.0-169.254.255.255
denied-peer-ip=172.16.0.0-172.31.255.255
denied-peer-ip=192.168.0.0-192.168.255.255
denied-peer-ip=::1
denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
```

The peer address denials stop the relay from reaching private networks. Keep the quotas: any paired device can obtain credentials. To check a deployment, fetch `/v1/ice` with a device session and run `turnutils_uclient -u <username> -w <credential> turn.example.com`.

## Checks

```sh
cargo fmt --check
cargo clippy --locked --workspace --all-targets -- -D warnings
DATABASE_URL=postgresql://localhost/postgres cargo test --locked --workspace
```

The integration tests use `#[sqlx::test]`: each test creates and migrates its own temporary database, so `DATABASE_URL` must name a server where the role can create databases. They cover device login and challenge replay, Nostr proof freshness and body binding, the full pairing and revocation flow, origin checks, rate limiting, live WebSocket signaling, and shutdown. CI runs the same commands against a PostgreSQL service.

Live Google recovery requires a configured OAuth client. Direct transfer qualification uses the separate browser app on physical iPhone Safari and Mac Chrome over HTTPS.
