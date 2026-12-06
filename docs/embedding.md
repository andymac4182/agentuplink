# Embedding the relay in Node and the client in Electron

Status: implemented on `embed-node-electron`; see task rows E1-01 to E1-11 in [tasks.md](tasks.md) for what is verified and by which gate. Nothing here changes the standalone `tunnel-relay` and `tunnel-client` executables or the mTLS device listener.

Two native addons, built with napi-rs, carry the existing Rust code into a host process. They hold no protocol logic.

| Addon | Crate | What it runs |
|---|---|---|
| `relay-napi` | `crates/relay-napi` | A cluster relay with no public listener, served by your Node web server |
| `client-napi` | `crates/client-napi` | The supervised client (reconnect, backoff, rotation), dialling out by itself |

## The deployment this is for

- Your Node server owns the public HTTP server and its routes. The relay opens **no** public listener; Node forwards tunnel traffic into it.
- TLS is terminated before Node (a load balancer). **No client certificate reaches Node or the relay**, so devices prove their key in protocol ([protocol.md](protocol.md#key-proof-in-protocol)).
- Several Node instances run behind the load balancer, so **every instance runs in cluster mode**: its own private UDP peer listener and peer certificate, signed membership, the checkpoint authority, and the shared Redis over TLS, exactly as [cluster.md](cluster.md) and [authority.md](authority.md) describe for the executable. A device's control and data sockets may land on different instances; the private HTTP/3 peer path joins them.
- The load balancer must allow WebSocket upgrades and must not buffer them. Its idle timeout must exceed 10 s: the relay sends a WebSocket Ping on every device control **and data** socket every 10 s, which is what keeps an idle device connected through it.

## Relay configuration

An embedded relay reads the same `ServeConfig` file as `tunnel-relay serve`, with an `[embedded]` table and without listener TLS material:

```toml
# ... oidc_*, redis_*, node_id, deployment_incarnation, [cluster], [recovery] as for serve ...
device_tls_client_ca = "device-ca.pem"   # the authority device key proofs must chain to

[embedded]
relay_hostnames = ["app.example.com"]    # the public names devices dial; signed into every proof
path_prefix = "/tunnel"                  # optional: where your server mounts the relay
```

`[embedded]` requires `[cluster]`, refuses `device_tls_cert_chain`, `device_tls_private_key` and the `consumer_tls_*` paths, and `tunnel-relay serve` refuses a file that has it. `tunnel-relay check-serve-config` and `tunnel-relay initialize` accept it. `relay_hostnames` comes from configuration and never from a request's `Host` header.

### Limits

- **Device sockets.** Device socket capacity is `2 × max_devices`, taken by a device only after its key proof verifies. Sockets still in their proof are bounded separately: 32 per relay instance, each for at most the 10 s proof deadline; one more `+keyproof` upgrade is refused `429 SOCKET_LIMIT` and the client retries with backoff. Unauthenticated sockets therefore cannot use up device capacity, but they can occupy those 32 slots: put a per-source connection limit on the load balancer or in your server, which see the client address; the relay does not ([protocol.md](protocol.md#key-proof-in-protocol)).
- **Connections in their HTTP phase.** `max_connections` (twice `listener_max_connections`) bounds handed-in streams that have not been upgraded yet; an upgraded socket no longer counts, and the pending-proof and device socket limits above take over.
- **Control message limit.** A device key proof may be up to 28 KiB, and it arrives on a socket whose message limit is the relay's control limit (`RelayLimits::max_control_bytes`, 32 KiB by default; not a `ServeConfig` key). An embedded relay started through the library with a control limit below 28 KiB is refused at startup with a message naming both numbers.

## Server: handing traffic to the relay

```js
const { EmbeddedRelay } = require('@agentuplink/relay-napi')
const relay = await EmbeddedRelay.start('relay.toml')

// Plain requests: your middleware decides the path, the relay answers.
app.use('/tunnel', (req, res) => relay.handleRequest(req, res))
// Only if you serve MCP over http-forward: RFC 9728 metadata lives at the origin root.
// It is public; send it to the relay without your authentication.
app.get('/.well-known/oauth-protected-resource/tunnel/*path', (req, res) => relay.handleRequest(req, res))
// Upgrades: device sockets and consumer WebSockets.
server.on('upgrade', (req, socket, head) => {
  if (req.url.startsWith('/tunnel/')) relay.handleUpgrade(req, socket, head)
})
process.on('SIGTERM', async () => { server.close(); await relay.shutdown(); process.exit(0) })
```

- **Plain HTTP:** the addon is given the method, target, headers and the body as a stream; the relay's router is called as a service and the response is streamed back with backpressure both ways.
- **WebSocket:** the addon returns a byte stream; the wrapper writes the request head as received and pipes the raw socket. The relay serves that stream with its own HTTP stack.
- **One request per handed-in stream.** Your server hands a socket over because of the one upgrade request it routed. If the relay refuses that upgrade (`401`, `404`, `426`, `429`), it answers once with `Connection: close` and closes the stream; it does not keep the connection alive, and does not speak HTTP/2 on it. A further request written on the same socket is never read, so nothing reaches the relay without passing your server's own routing, authentication and limits. The stream's `max_connections` permit is released when the answer is written.
- `relay.shutdown()` drains in order and releases ownership leases; call it before the process exits on a deploy.
- **Restarts:** `EmbeddedRelay.start` rejects with `cluster membership bootstrap did not reach ready` while membership is not ready. That is normal for up to about 20 s after a restart: a relay keeps the membership version it had accepted fenced and is ready again only when the membership authority publishes its next round ([cluster.md](cluster.md), [authority.md](authority.md)). Retry the start, or let your process manager restart the process; do not route traffic to the instance until it resolves.
- **Discovery at the origin root:** RFC 9728 fixes the metadata for a resource `/tunnel/v1/…/http/…` at `/.well-known/oauth-protected-resource/tunnel/v1/…/http/…`, which is outside the prefix. The relay answers that path when you hand it over, names the resource with the prefix, and its `401` challenge points there. Hand over only that path; every other root path stays yours. Set `http_forward.public_url` to your public origin when the `Host` header your server sees is not the public one.

### Consumer authentication

The relay is not changed. Your server authenticates the user however it already does, then signs a short-lived (about 60 s) **RS256** token the relay's ordinary OIDC verifier accepts, and replaces the caller's credentials with it before forwarding:

- claims: `iss`, `aud`, `sub`, `iat`, `exp`, the `scope` for what this user may do (`echo:invoke`, for example; a token without the route's scope is refused `403`), and `tenant_id` where you scope by tenant, matching the relay's `oidc_issuer` / `oidc_audience` and the catalog's user binding;
- the public key goes in the JWKS file `oidc_jwks_path` names on every instance; the private key stays in your server;
- never forward the user's own cookie or bearer token to the relay.

`crates/tunnel-test-harness/tests/e1_embedded_node/host.js` is a complete small example.

## Client: Electron

```js
const { startClient } = require('@agentuplink/client-napi')
const client = startClient(
  { profileToml, certificatePem, privateKeyPem, serverCaPem },
  (event) => { /* ready, status, disconnected, backoff, reconnected, stopped */ },
)
// later: client.stop(); await client.wait()
```

The profile is the TOML `tunnel-client` reads, with:

```toml
[connection]
device_auth = "key-proof"            # required behind a TLS terminator; default is "mtls"
# proxy = "http://proxy.corp:3128"   # optional HTTP CONNECT proxy; no proxy authentication, no environment lookup
```

- **Credentials stay in memory.** Pass the PEM text (from the OS credential store, for example); the profile's credential paths are required by the format and are not read. No profile lock or supervisor socket is used, so run one client per device.
- **Run it in a `utilityProcess`**, not the main process: `utilityProcess.fork(path.join(__dirname, 'tunnel-worker.js'))`, and exchange events over its message port. The client then cannot stall the UI, and a fault in it cannot take the application down.
- **Unpack the native files.** In electron-builder set `asarUnpack` for `**/*.node` and for the `tunnel-deadman` executable; an executable cannot be spawned from inside an asar archive. Set `TUNNEL_DEADMAN_BIN` to the unpacked path (`process.resourcesPath/app.asar.unpacked/...`) before starting the client, so supervised child processes are still ended if the application dies.
- The client supervisor is the library's (`tunnel_client::supervisor::run`), the same loop the CLI runs. A key proof the relay refused on its merits (`DEVICE_PROOF_REJECTED`) or a revoked device ends it with a terminal `CREDENTIAL_ERROR`; network loss, a relay restart, an owner failure and every other close during the key proof (a proof that did not arrive in time, for example) are retried with bounded backoff.
- Computer-control (CUA) exports are never enabled through the addon.
- In the utility process, call `process.exit()` once `client.wait()` settles. The process does not exit by itself when the supervisor ends: in the smoke test below it was still running 30 s after `wait()` resolved when that call was removed.

### Electron utilityProcess smoke

`crates/tunnel-test-harness/tests/e1_electron_utility.rs` runs the addon in a real Electron `utilityProcess` (task row E1-15). It is an explicit gate, not part of `cargo test --workspace`:

```sh
(cd tests/electron-host && npm ci && node node_modules/electron/install.js)   # Electron 45.6.1; the binary is ~130 MB to download, ~260 MB unpacked
CARGO_PROFILE_DEV_STRIP=none cargo build --locked -p client-napi
CARGO_PROFILE_DEV_STRIP=none cargo test --locked -p tunnel-test-harness --test e1_electron_utility -- --ignored --nocapture
```

The test starts an embedded relay in its own process (memory catalog, a TLS terminator with no client authentication), then starts Electron on `tests/electron-host`: `main.js` creates no window, forks `utility.js` with `utilityProcess.fork`, and passes the profile and the generated device credentials over the message port.

- **It proves**, on macOS arm64 with Electron 45.6.1: the addon from a plain `cargo build` loads in the utility process without a rebuild for Electron (N-API); the supervisor reaches `ready` by key proof; supervisor events and the status snapshot reach the main process over the message port; a consumer echo through the relay is answered by the device in the utility process; `stop()` ends the supervisor in order, the utility process exits 0, Electron quits by itself with 0, and no process of the run is left.
- **It does not prove:** Linux or Windows; a packaged application (`asarUnpack`, `process.resourcesPath`, `TUNNEL_DEADMAN_BIN`); code signing, notarisation or the hardened runtime loading the library; reconnect, rotation or a terminal credential error under Electron (E1-10 covers those under plain Node); any other Electron version; a renderer or a window. `tests/electron-host` is a test fixture with Electron as its only dependency, not an example application.

## Building

```sh
cargo build --release -p relay-napi -p client-napi
# then rename the library to <name>.node beside the package's index.js:
#   target/release/librelay_napi.{so,dylib}  -> crates/relay-napi/relay-napi.node
#   target/release/libclient_napi.{so,dylib} -> crates/client-napi/client-napi.node
```

Do not strip the macOS libraries with Xcode's `strip` (Cargo does this when a profile sets `strip`, or `debug = 0` on the dev profile): on the toolchain used for local verification the stripped library was refused by the loader ("mis-aligned LINKEDIT string pool"). Build with `strip = "none"`.

## Verification

`crates/tunnel-test-harness/tests/e1_embedded_node.rs` runs the whole deployment locally: Envoy terminating TLS with a 15 s idle timeout in front of three Node hosts embedding `relay-napi` in cluster mode, the real `tunnel-authority serve`, Redis behind a TLS forwarder, and a headless device through `client-napi`. See task row E1-10 for the command and its recorded result.
