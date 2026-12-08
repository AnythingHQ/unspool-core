# Unspool Core

Unspool Core is the Rust control service for browser-to-browser file transfers. It authenticates devices, remembers approved pairings, and exchanges signed WebRTC connection messages. When both devices are online the browsers transfer the files directly. When the receiver is offline, an encrypted mailbox holds the file until it returns. File writes, verification, and receipts run on the receiving device.

## Workspace

| Crate | Responsibility |
| --- | --- |
| `crates/proto` | `unspool-proto`: the wire protocol with no I/O. Signed message formats, P-256 device signatures, NIP-98 proofs, pairing transcripts, signaling messages, and SDP rules. |
| `crates/agent` | `unspool-agent`: the desktop receiver for macOS and Windows (headless on Linux). A menu-bar or tray app that holds a signaling connection, collects the mailbox, verifies and decrypts files, and writes them to `Downloads/Unspool`. |
| `crates/client` | `unspool-client`: the phone-side engine. Pairs with a device, seals files, links, and clipboard text, and uploads them in resumable chunks or sends them straight to a Mac on the same network. Receives too. Exposed to Swift and Kotlin through UniFFI, and builds the `unspool` command with `--features cli`. |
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

## Try it end to end on one machine

This walks through a full transfer on a single Mac, using the `unspool` command as a stand-in for the phone. It has been run this way. A real phone needs the native apps, which are not yet built or run (see Phone apps).

You need Rust and PostgreSQL. Use four terminals, all in the repository root.

**1. Start the service.** `UNSPOOL_MAILBOX_DIR` enables the mailbox, which is required for transfers through the service.

```sh
createdb unspool    # once
DATABASE_URL=postgresql://localhost/unspool \
UNSPOOL_MAILBOX_DIR=/tmp/unspool-mailbox \
cargo run --locked -p unspool-control
```

Leave it running. In another terminal, `curl --fail --include http://localhost:8080/v1/health` should return HTTP 204.

**2. Build the agent and the command line tool.**

```sh
cargo build --release -p unspool-agent
cargo build --release -p unspool-client --features cli
```

**3. Pair.** The agent prints a QR code and an invite beginning `unspool://pair#`. It waits for the other side, so leave it running and claim the invite from a second terminal. The `UNSPOOL_HOME` directory gives the stand-in phone its own identity.

```sh
# terminal A
./target/release/unspool-agent --server http://localhost:8080 pair

# terminal B
UNSPOOL_HOME=/tmp/fakephone ./target/release/unspool pair 'unspool://pair#…'
```

Terminal B prints `paired with <your computer>`. Invites expire; if one is rejected, run the agent's `pair` again for a new one.

**4. Send.** Sending works before the receiver is running, because the file waits in the mailbox.

```sh
echo hello > /tmp/test.txt
UNSPOOL_HOME=/tmp/fakephone ./target/release/unspool send --no-lan /tmp/test.txt
```

`--no-lan` forces the path through the service. Leave it off to try the direct path over the local network.

**5. Receive.** Start the agent. It collects anything waiting in the mailbox when it starts, then stays connected for new transfers. Add `--headless` to skip the menu-bar icon.

```sh
./target/release/unspool-agent --server http://localhost:8080 run
```

```sh
ls ~/Downloads/Unspool
cat ~/Downloads/Unspool/test.txt    # hello
```

A notification appears for each file. With the agent still running, send another file from terminal B and it arrives within a second or two.

Other things to try: `unspool link https://example.com`, `unspool clip "text"` (clipboard text is held for approval by default, see `unspool-agent pending` and `accept`), and `unspool-agent send <file>` then `unspool receive` to go from the Mac to the stand-in phone.

To start over, stop everything and remove `/tmp/fakephone`, `/tmp/unspool-mailbox`, and the agent's state in `~/Library/Application Support/Unspool`.

## Configuration

| Variable | Purpose |
| --- | --- |
| `DATABASE_URL` | Required PostgreSQL connection URL. |
| `UNSPOOL_ORIGIN` | Exact public browser origin. The default is `http://localhost:8080`. Use HTTPS outside loopback. |
| `UNSPOOL_SIGNAL_ORIGIN` | Optional public origin for a separate signaling socket. The browser exchanges its session cookie for a single-use 30-second ticket before opening the socket on this origin. |
| `UNSPOOL_BIND` | Listen address. The default is `127.0.0.1:8080`. |
| `UNSPOOL_WEB` | Optional path to a separate Unspool web build. Defaults to `../../web/dist`. |
| `UNSPOOL_TRUST_PROXY` | Set to `1` behind a TLS proxy that appends the client address to `X-Forwarded-For`. The last entry is used for rate limiting. Leave unset when clients connect directly, or the header could be spoofed. |
| `RUST_LOG` | Log filter. The default is `unspool_control=info,warn`. |
| `UNSPOOL_TURN_URLS` and `UNSPOOL_TURN_SECRET` | Optional relay fallback. Set both. The URLs are one to four comma-separated `turn:` or `turns:` URLs. The secret is the coturn `static-auth-secret` and must be at least 32 characters. |
| `UNSPOOL_MAILBOX_DIR` | Optional directory for encrypted mailbox chunks. Setting it enables the mailbox. Put it on a volume with space for the quota. |
| `UNSPOOL_MAILBOX_MAX_BYTES` | Largest transfer, counting encryption overhead. The default is 1 GiB and the ceiling is 4 GiB. |
| `UNSPOOL_MAILBOX_QUOTA_BYTES` | Pending bytes allowed per receiving device. The default is 2 GiB and it cannot be below the largest transfer. A device may hold at most 50 pending transfers. |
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
| `GET /v1/transfers`, `POST /v1/transfers` | List a device's inbox (ready transfers) and outbox, or create a transfer from a signed sealed envelope. |
| `GET /v1/transfers/{id}`, `DELETE /v1/transfers/{id}` | Read a transfer with the chunk indexes already stored, which is how an upload resumes, or let the sender cancel it. |
| `PUT /v1/transfers/{id}/chunks/{index}`, `GET /v1/transfers/{id}/chunks/{index}` | The sender stores one encrypted chunk, idempotently. The receiver downloads it. |
| `POST /v1/transfers/{id}/receipt` | The receiver confirms with a device signature that it stored or rejected the file. The service then deletes the chunks. |
| `POST /v1/connections` | Records a connection outcome (`connected` or `failed`, the path `lan`, `direct`, or `relay`, and setup time in milliseconds) so the share of relayed transfers can be measured. Devices and pairings are never logged with it. |
| `/v1/recovery/*` | Optional Google OpenID Connect flow for linking, retrieving, or removing an encrypted Nostr key backup. The recovery code is handled by the browser. |

Device session proofs sign `unspool device v1`, the exact browser origin, and the nonce, joined by newline characters. Pair approvals and SDP messages sign the exact JSON string prefixed by `unspool pair v1\n` or `unspool signal v1\n`. The device signature wire format is lowercase hexadecimal over the raw P-256 signature halves. Account proofs use NIP-98 with a hash of the exact request body and a single-use nonce. [NIP-98](https://github.com/nostr-protocol/nips/blob/master/98.md)

PostgreSQL stores account and device keys, pairing records, hashed session identifiers, transfer metadata, and optional encrypted backups. Signaling and presence live in memory. The only file data the service ever holds is the encrypted mailbox chunks described below.

## Mailbox for offline receivers

A transfer to a device that is closed, asleep, or offline is sealed on the sender and held by the service until the receiver collects it. The service cannot read it.

Each device registers an X25519 agreement key at login, signed by its device key. The first registered key is permanent. Pairing records both agreement keys in the transcript that both devices sign, so a sender reads the receiver's key from something the service cannot alter. Pairs created before this change must be repeated.

To send, the sender:

1. Picks a random file key and wraps it to the receiver's agreement key with an ephemeral X25519 exchange, HKDF-SHA256, and XChaCha20-Poly1305. The wrap is bound to the transfer id, pair, sender, and receiver.
2. Seals a manifest (name, type, size, SHA-256) under the file key, and signs the whole envelope with its device key. The service learns only ids, sizes, and timing. Receivers check the signature against the sender key in the pairing transcript and ignore anything else.
3. Encrypts each 1 MiB chunk with XChaCha20-Poly1305. The transfer id, chunk index, and chunk count are authenticated data, so chunks cannot be reordered, dropped from the end, or moved between transfers.
4. Creates the transfer, then uploads chunks in any order. `GET /v1/transfers/{id}` lists the stored indexes, and re-uploading a stored chunk is a no-op, so an interrupted upload resumes.

The transfer becomes `ready` when every chunk is stored, and the receiver's open signaling socket gets a `transfer` message. A receiver that was offline lists `GET /v1/transfers` when it returns. After decrypting and checking the SHA-256 from the manifest, the receiver posts a signed receipt, the service deletes the chunks, and the sender's socket gets a `receipt` message. A rejected receipt marks the transfer `failed`.

Transfers expire after 72 hours whether or not they completed, and the sweeper also removes any chunk directory the database does not know about. Revoking a pairing, removing an account, or cancelling a transfer deletes its chunks immediately. A closed laptop on battery will usually pick files up when it wakes, not while it sleeps.

Chunks are stored on the local filesystem, so a single instance owns the mailbox. Add disk monitoring: the quotas bound each receiver, not the whole volume.

## Supported combinations

| Send from | To a Mac | To a Windows PC | To a Linux machine |
| --- | --- | --- | --- |
| iPhone | yes | yes | yes, headless |
| Android | yes | yes | yes, headless |
| Another computer (`unspool`) | yes | yes | yes, headless |
| A Mac or Windows PC (`unspool-agent send`) | to a phone or another computer running `unspool` | same | same |

Nothing in the protocol cares about the platform: a pairing is two device keys and two agreement keys, and the sealed envelope is the same everywhere. A phone can be paired with several computers at once. Each invite carries the computer's name, such as `Work-PC (Windows)`, the phone remembers it, and the share sheet asks where to send when there is more than one choice (`unspool send --pair work`, `unspool use work` on the command line). Pair once per computer with `unspool-agent pair` on that computer.

What the Windows agent does differently: the tray icon replaces the menu-bar icon, notifications are toasts, links open through the default browser, clipboard text goes through PowerShell, downloads get the Mark of the Web (`Zone.Identifier`) in place of the macOS quarantine flag, and `unspool-agent install` adds a `Run` registry entry that starts it when you sign in. State lives in `%APPDATA%\Unspool` and logs in `agent.log` there. The first time it listens, Windows Firewall asks whether to allow it on private networks; declining only turns off the nearby path and sends fall back to the service. The agent is not yet a signed installer: build it with `cargo build --release -p unspool-agent`.

The Windows code is compiled and linted by CI on a Windows runner and type-checked locally, but it has not been run on a Windows machine by the author yet. Treat the tray menu, toasts, clipboard, and startup entry as untested until you have tried them.

## Phone apps

`crates/client` holds everything a phone does, so the native apps stay thin. It is blocking by design: call it from a background thread.

```
Client(origin, secrets)          secrets come from generateSecrets() and live in the Keychain or Keystore
client.pair(invite)              claim the Mac's slot, verify the transcript, sign, wait for the Mac
client.prepare(pair, path, ...)  seal and create the transfer; returns its id
client.resume(id, path, progress) upload the missing chunks; safe to repeat and to call after a crash
client.send(...)                 prepare then resume
client.sendLink(pair, url), sendClipboard(pair, text)
client.inbox(), receive(id, directory), reject(id)
client.status(id), outbox(), cancel(id), pairings(), setLan(enabled), rememberSession(path)
```

The phone signs a pairing only if the transcript names its own device key, agreement key, and account key, the invite's capability, and a Mac key that hashes to the Mac's id. Sending uses only pairings whose two signatures verify, and the file is sealed to the agreement key in that signed transcript.

Resume needs no stored key. The file key and the envelope's other random values come from HKDF over the sender's agreement secret and the transfer id, so a killed Share Extension or a Worker retry continues the same transfer from whatever chunks the service already holds. The cost is that someone who obtains the phone's secrets while a transfer is still pending can derive its key. Transfers are deleted on receipt and expire after 72 hours, and such a person already holds the signing key.

Files are streamed one 1 MiB chunk at a time, so memory stays flat inside an iOS extension. Chunk uploads retry with backoff on network errors, 429, and 5xx. A progress callback returning `false` stops the upload and leaves the transfer resumable.

Links and clipboard text are ordinary transfers whose manifest MIME type is `text/uri-list` or `text/x-unspool-clipboard`, so the service and wire format are unchanged and the receiver decides what each kind does. `receive` hands links and clipboard text back as text instead of saving a file, and rejects anything that is not a plain `http` or `https` link.

`send` first looks for the paired Mac over mDNS for about a second and a half and, if it answers, pushes the same sealed envelope and chunks straight to it, so it works with the service down and does not touch the service at all. The Mac answers with a receipt signed by its device key, which the sender checks, so another device on the network cannot claim delivery. If the Mac is not found, declines the transfer, or anything fails, `send` uses the service instead. On iOS this needs the Local Network permission and the `_unspool._tcp` Bonjour entry that `apps/ios/project.yml` declares. The Android client has it switched off until a multicast lock is added.

Generate the bindings with `scripts/bindings.sh` (Swift and Kotlin land in `target/bindings`). Native shells:

- `apps/ios`: a SwiftUI app that pairs through an `unspool://pair#…` link (the QR code opens it from the Camera app) and a Share Extension. The extension copies each file into the shared App Group outbox, then sends it. A transfer it cannot finish stays in the outbox and the app finishes it when opened. Run `scripts/xcframework.sh` on a Mac with Xcode to build the static library and project.
- `apps/android`: a share target for `SEND` and `SEND_MULTIPLE`, with a WorkManager worker that retries on network failure and continues the same transfer. Run `scripts/android.sh` with `cargo-ndk` and the NDK, then build with Gradle.

The Swift code that does not depend on UIKit (`Store`, `Outbox`, `Session`) is exercised on macOS against a live service and the Mac agent. The UIKit share controller, the iOS project, and all Android code have not been built or run in this repository's checks.

## Command line

`cargo build --release -p unspool-client --features cli` builds `unspool`, a sender and receiver for any machine that is not the Mac running the agent.

```
unspool pair 'unspool://pair#…'   pair with the agent; the invite is printed by `unspool-agent pair`
unspool send a.pdf b.png          files go nearby when the Mac is on the LAN, otherwise through the service
unspool link https://example.com
unspool clip "text"               or pipe text in with `unspool clip -`
unspool inbox                     what the Mac sent
unspool receive [--dir D]         save files, print links and clipboard text
unspool status
```

`--no-lan` skips discovery and `--pair` picks a pairing. State lives in `~/.config/unspool` (`UNSPOOL_HOME` overrides it). `identity.json` is private to its owner and the command refuses to run if it is not. The one-hour session is kept in `session.json` so quick successive commands do not trip the login rate limit.

## Desktop agent

`unspool-agent` is the receiving end on a Mac or Windows PC. It keeps a signaling connection open, collects anything waiting in the mailbox on start, on reconnect, and on every `transfer` message, and writes the file to `~/Downloads/Unspool`.

```
cargo build --release -p unspool-agent
unspool-agent --server https://unspool.example pair     # prints a QR code and unspool://pair#… invite
unspool-agent install                                     # launch at login and restart if it exits
unspool-agent status                                      # lists pairings and whether each verifies
unspool-agent unpair <pair-id>
unspool-agent run [--headless]                            # what launchd runs
unspool-agent rules | pending | accept <id> | reject <id>  # see Rules, approvals, and sending
unspool-agent send <files> | link <url> | clip [text]      # Mac to phone
```

The menu-bar icon shows the state, the last five files (click to reveal in Finder), an Open Folder shortcut, and a Pause toggle. A notification appears for each file. `--headless` runs without the icon and works on Linux.

Pairing: the agent registers its device and agreement keys, requests a slot, and shows the invite. After the phone claims it, the agent checks that the transcript names its own device key, its own agreement key, the slot's capability hash and expiry, and a phone key that hashes to the phone's id. Only then does it sign. If the service returns anything else it refuses.

Trust is re-derived from the service on every collection and is never cached: a pairing is accepted only if it is active and both signatures verify over the transcript against the keys inside it. The agent accepts transfers only from the paired phone, checks the envelope signature, and checks the route and the manifest, the size, and the SHA-256. It then writes to a hidden `.part` file, hard links it into place so an existing file is never replaced, and sends a signed receipt. A failed check sends a signed rejection and saves nothing. A transfer the sender withdrew is dropped. The receipt is journaled, so a crash between saving and acknowledging never downloads the file twice.

File names are reduced to a single safe component: directories, control characters, and leading dots are removed, long names are cut, and clashes become `name (1).ext`. Saved files carry the macOS quarantine attribute, as downloads do.

State lives in `~/Library/Application Support/Unspool` (override with `UNSPOOL_AGENT_DIR`). `identity.json` holds the device and agreement secrets in a file readable only by its owner, and the agent refuses to start if it is not. Other overrides are `UNSPOOL_SERVER` and `UNSPOOL_DEST`.

The agent cannot wake a sleeping Mac. After the Mac wakes or regains a network it detects the dead connection at the next heartbeat (within about a minute), reconnects, and collects. macOS Power Nap may run it earlier on AC power. Waking a Mac with a closed lid on battery needs Apple Push Notifications, which require a signed app bundle with the push entitlement and an Apple Developer account. That is not part of this crate.

### Rules, approvals, and sending from the Mac

What the agent does with each kind of content is set by `rules` in `config.json` (`unspool-agent rules` prints the effective values). Every key is optional and unknown keys are an error. Restart the agent after editing.

| Key | Values | Default |
| --- | --- | --- |
| `max_bytes` | largest accepted transfer | 1 GiB |
| `files` | `accept`, `hold`, `reject` | `accept` |
| `hold_extensions` | extensions that always wait for approval | `app command tool terminal workflow scpt pkg jar` |
| `links` | `save` a `.webloc` bookmark, `open` in the browser, `hold`, `reject` | `save` |
| `clipboard` | `copy` to the clipboard, `hold`, `reject` | `hold` |
| `lan` | accept transfers sent directly over the local network | `true` |

A rejected transfer sends the sender a signed rejection and stores nothing. A held one stays in the mailbox (up to its 72-hour expiry) and is announced once with a notification. `unspool-agent pending` lists what is waiting and why, and `accept <id>` or `reject <id>` resolves it. Approving overrides a hold, never a rejection or the size limit. Links and clipboard text must be a plain web link or UTF-8 text within 2 KiB and 64 KiB, or they are rejected.

Direct transfers use `/lan/v1` on an ephemeral port that the agent advertises as `_unspool._tcp` with its device id. Only a pairing the agent last verified is accepted, so a phone that was revoked while the Mac was offline is still trusted until the Mac next reaches the service. The envelope's signature, route, and freshness are checked, chunks must arrive in order and authenticate, a finished id is refused a second time, at most four sessions are open at once, and idle ones expire after a minute. Anything that would need approval or break a limit is declined so the sender falls back to the service. The traffic is ciphertext, so the local network sees sizes and timing but not content.

The Mac can send too: `unspool-agent send <files>`, `link <url>`, and `clip [text]` (with no text it sends the clipboard), plus a "Send Clipboard to Phone" item in the menu. Add `--pair` when several phones are paired. Clipboard sync is always an explicit action; nothing watches the clipboard.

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

The integration tests use `#[sqlx::test]`: each test creates and migrates its own temporary database, so `DATABASE_URL` must name a server where the role can create databases. They cover device login and challenge replay, Nostr proof freshness and body binding, the full pairing and revocation flow, origin checks, rate limiting, live WebSocket signaling, and shutdown. The agent's tests cover pairing checks, file naming, and the whole receive pipeline against a mock mailbox: tampering, reordering, truncation, forged senders, and withdrawn transfers. CI runs the same commands against a PostgreSQL service.

Live Google recovery requires a configured OAuth client. Direct transfer qualification uses the separate browser app on physical iPhone Safari and Mac Chrome over HTTPS.
