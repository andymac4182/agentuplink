# Integration guide: the relay in a Node server, the client in an Electron app

This guide takes an existing Node web server and an existing Electron application from nothing to a working deployment of `@agentuplink/relay-napi` and `@agentuplink/client-napi`. It assumes you know Node and Electron and have never used this repository.

[embedding.md](embedding.md) is the reference for the two addons' behaviour: every handler rule, buffer bound, event and verification gate. This guide links to it instead of repeating it. Where this guide states something that was read from the source and not run by one of the repository's gates, or that could not be checked at all, it says so in place.

Contents:

1. [What you get](#1-what-you-get)
2. [Install](#2-install)
3. [The relay, from zero](#3-the-relay-from-zero)
4. [Cluster mode](#4-cluster-mode)
5. [Load balancer, health, shutdown, limits, observability](#5-load-balancer-health-shutdown-limits-observability)
6. [The Electron client](#6-the-electron-client)
7. [Packaging and signing the Electron application](#7-packaging-and-signing-the-electron-application)
8. [Security model and checklist](#8-security-model-and-checklist)
9. [Troubleshooting](#9-troubleshooting)
10. [Known limits](#10-known-limits)
11. [Samples and publishing](#11-samples-and-publishing)

## 1. What you get

| Package | What it runs | Where it runs |
|---|---|---|
| `@agentuplink/relay-napi` | A cluster relay with **no public listener**. Your Node server owns the HTTP server and hands tunnel requests and WebSocket upgrades to it. | Each instance of your Node server |
| `@agentuplink/client-napi` | The supervised device client: it dials out to your server, proves its key, reconnects with backoff and rotates its data socket. | A `utilityProcess` of your Electron application |

Both are native addons built with napi-rs from the same Rust code as the `tunnel-relay` and `tunnel-client` executables. They contain no protocol logic of their own.

The deployment they are built for:

- TLS ends at a load balancer in front of your Node instances. No client certificate reaches Node, so each device proves possession of its key inside the WebSocket ([protocol.md](protocol.md#key-proof-in-protocol)).
- Every Node instance embeds one relay, and every relay is a full member of a relay cluster: it has its own private UDP peer listener and peer certificate, a signed membership record, access to a separately run membership authority, and the shared Redis over TLS. There is no single-relay embedded mode: a configuration with `[embedded]` and without `[cluster]` is refused.
- A device opens two WebSockets (control and data). The load balancer may place them on different instances; the relays join them over the private peer path.

### Supported platforms

| Package | Prebuilt for |
|---|---|
| `relay-napi` | `darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64` |
| `client-napi` | the same four, plus `win32-x64` |

- Linux builds are glibc only, built against glibc 2.28 (RHEL 8, Debian 10, Ubuntu 20.04, Amazon Linux 2023 and later). **musl (Alpine) is not supported.**
- **There is no Windows relay.** The relay does not run on Windows (task row M6-C83); only the client is built for `win32-x64`. `win32-arm64` is not built for either package.

### Node and Electron versions

- Both addons use Node-API version 8, so one binary serves every Node and Electron version that provides it; nothing is rebuilt for Electron.
- `package.json` declares `"engines": { "node": ">=20" }`.
- What this repository's CI actually runs: Node 24, and Electron 45.6.1 for the client. Other versions are expected to work through Node-API and are not exercised.

### Versioning

The package version equals the repository's Cargo workspace version (`0.1.0` now). Before 1.0, **a breaking API or configuration change bumps the minor version**: pin `~0.1.0`, not `^0`, and read the release notes before taking a new minor. Keep the relay and client packages on the same version. The device protocol negotiates its own version separately; a relay and a client that share no protocol major end with `PROTOCOL_ERROR`.

## 2. Install

```sh
npm install @agentuplink/relay-napi     # in the Node server
npm install @agentuplink/client-napi    # in the Electron application
```

**Until the first npm publish these names are not on the registry.** Install from the tarballs the `napi` GitHub workflow builds (its run's artifacts):

```sh
npm install ./agentuplink-relay-napi-0.1.0.tgz
npm install ./agentuplink-client-napi-0.1.0.tgz
```

[npm-publishing.md](npm-publishing.md) describes how the tarballs are built and published.

The packages have no dependencies and **no install scripts**: nothing is downloaded or compiled at install time, and `npm install --ignore-scripts` changes nothing. Each tarball holds `index.js`, `index.d.ts`, `package.json`, `README.md`, `LICENSE` and one binary per supported platform under `prebuilds/<platform>-<arch>/`.

### How the loader picks its binary

`index.js` loads exactly one file, by absolute path inside its own package directory, trying in order:

1. `<name>.node` beside `index.js` (`relay-napi.node` or `client-napi.node`). A published package never contains this file; it exists only when you copy a local `cargo build` there.
2. `prebuilds/${process.platform}-${process.arch}/<name>.node`.

No environment variable, option, `NODE_PATH` entry or package-name lookup can point it at another library. Two errors come from the loader, both thrown by `require()` with a `code`:

| `error.code` | Meaning |
|---|---|
| `UNSUPPORTED_PLATFORM` | Neither file exists for this platform and architecture (the message names it and the supported list), or this is Linux without glibc (Alpine): glibc 2.28 or later is required. |
| `ADDON_VERSION_MISMATCH` | The binary's built-in version differs from the package's `package.json` version: a stale locally built `<name>.node` beside `index.js`, or a package whose files were mixed from two versions. Remove the stray file or reinstall. |

## 3. The relay, from zero

### 3.1 What must exist before `EmbeddedRelay.start` can succeed

The relay needs seven things from outside your server. The project ships command-line tools for some of them (`tunnel-relay`, `tunnel-authority`, `tunnel-client`, in the release archives on the repository's GitHub releases page) and **ships no certificate authority**: every certificate below is signed by an issuer you run.

| # | Prerequisite | What it is | Produced with | Detail |
|---|---|---|---|---|
| 1 | Redis over TLS | One Redis primary that every instance and the authority reach with a `rediss://` URL. It is the only shared store: the catalog (tenants, users, devices, services, grants) and the short-lived coordination records. | Your Redis. Durability settings the design asks for: `appendonly yes`, `appendfsync always`, `no-appendfsync-on-rewrite no`, `maxmemory-policy noeviction`. | [redis-tls.md](redis-tls.md), [operator.md section 2.4](operator.md#24-redis-credentials), [cluster.md](cluster.md#redis-durability-backup-and-recovery) |
| 2 | Device certificate authority | The CA that signs device certificates. The relay verifies every key proof against its public certificate. | Your issuer. Each device certificate must be X.509 v3 with client-authentication usage and the URI SAN `urn:agent-tunnel:device:<device UUID>`. | [operator.md section 2.1](operator.md#21-device-credentials) |
| 3 | Relay peer certificates | One certificate and key per instance for the private peer listener, plus the CA they chain to. | Your issuer. This repository's own fixtures issue them with the URI SAN `urn:agent-tunnel:peer:<node_id>`, a DNS or IP SAN matching the instance's `server_name` in the authority inventory, and both server and client authentication usage. | [cluster.md](cluster.md#relay-trust-bootstrap-and-redis-key-distribution) |
| 4 | Membership authority | A separate process, `tunnel-authority serve`, on a separate host. It signs each relay's membership record into Redis every 20 s and answers each starting relay with a signed checkpoint over HTTPS with mutual TLS. | `tunnel-authority generate-key --purpose membership`, `initialize-membership`, `check-config`, `serve` | [authority.md](authority.md) |
| 5 | Consumer token key | An RSA key pair owned by your server. Your server signs a short-lived token for each tunnel request; the relay verifies it with the public half, read from a JWKS file. | `openssl genrsa` or Node's `crypto.generateKeyPair`; the JWKS file is the public key as JSON (section 3.6). | Section 3.6 |
| 6 | Catalog records | The tenant, users, devices, services and grants the relay authorizes against, in Redis. | `tunnel-relay activate-first-incarnation`, `provision-catalog`, then `add-user`, `add-device`, `add-service`, `set-grant` | [operator.md sections 2.3 and 2.5](operator.md#23-tenant-scoped-authorization-and-the-first-incarnation) |
| 7 | Local relay state | One small file per instance that records the highest membership version the instance has accepted. It must survive restarts and must never be reset or restored from an older copy. | `tunnel-relay initialize --config relay.toml` | [operator.md section 3.3](operator.md#33-a-cluster) |

### 3.2 Order of operations for a first deployment

Run the command-line tools on Linux or macOS. Each step names the document that owns its detail.

1. **Choose the identifiers.** One `deployment_id`, one `redis_namespace`, one `deployment_incarnation` for the whole deployment; one `node_id` per instance (section 4.3).
2. **Issue the certificates**: the device CA, the peer CA and one peer certificate per instance, the authority's HTTPS server certificate, and one checkpoint client certificate per instance. An instance may use its peer certificate as its checkpoint client certificate, as this repository's embedded gate does; the two approvals are still separate inventory fields.
3. **Write one `relay.toml` per instance** (section 3.3) and check each: `tunnel-relay check-serve-config --config relay.toml`. It reads the document only, opens no socket and prints `Relay embedded configuration is valid: ...`.
4. **Initialize each instance's local state**, once, in a directory only the server's user can read (`mkdir -m 700 state`): `tunnel-relay initialize --config relay.toml`. A second run is refused (`membership state already exists`); that is correct.
5. **Activate the namespace and write the first catalog records**, once for the deployment, with any one instance's file:

   ```sh
   tunnel-relay activate-first-incarnation --config relay.toml
   tunnel-relay provision-catalog --config relay.toml --records catalog.toml
   ```

   `catalog.toml` holds one tenant, one user (its `oidc_subject` is the `sub` your server will put in tokens), one device with its signed certificate, one service and one grant; `examples/m6-catalog.toml` in the repository is a complete example. `--dry-run` checks the records without contacting Redis.
6. **Set up and start the authority**: generate its membership key, write `authority.toml` and the inventory that lists every instance (`node_id`, `peer_endpoint`, `server_name`, the SHA-256 of each peer certificate's public key, the checkpoint client pins), then `initialize-membership`, `check-config`, `serve`. Install the public trust file it emitted on every instance (`membership_signer_trust_path`). All of this is [authority.md](authority.md).
7. **Start your Node instances.**

Not run by a gate: the repository's embedded gate (`e1_embedded_node`) runs `check-serve-config`-shaped configuration, `tunnel-relay initialize` and the real `tunnel-authority` against an `[embedded]` file, but seeds its catalog through a test fixture. `activate-first-incarnation` and `provision-catalog` parse the same configuration document and are exercised with non-embedded files by `scripts/m6-provisioning-verify.sh`; their use with an `[embedded]` file is read from the code.

The SHA-256 the inventory wants for a certificate is the digest of its DER-encoded SubjectPublicKeyInfo, lower-case hex:

```sh
openssl x509 -in relay-a-peer.pem -noout -pubkey \
  | openssl pkey -pubin -outform DER | openssl dgst -sha256
```

### 3.3 The relay configuration

`EmbeddedRelay.start(path)` reads one TOML file, the same `ServeConfig` document `tunnel-relay serve` reads, with an `[embedded]` table and without listener TLS material. Unknown keys are refused. **Relative paths resolve from the process's working directory**, not from the file; use absolute paths. Secrets are never inline: every key and certificate is a path.

```toml
# relay.toml for one instance.  Values are placeholders.

# --- Consumer tokens (section 3.6) -------------------------------------------
oidc_issuer = "https://app.example.com/"         # required. Must equal the token's `iss` exactly.
oidc_audience = ["agentuplink"]                  # required, at least one. The token's `aud` must be one of them.
oidc_jwks_path = "/etc/agentuplink/jwks.json"    # required. RSA public keys, read once at start.

# --- Redis (the only shared store) --------------------------------------------
redis_url = "rediss://redis.internal:6379/0"   # required. Only rediss:// is accepted. Credentials: see redis-tls.md.
redis_namespace = "agentuplink-prod"             # required. 1..=96 of A-Z a-z 0-9 . - _ ; same on every instance.
# redis_tls_root_ca_path = "/etc/agentuplink/redis-ca.pem"        # optional; see redis-tls.md
# redis_tls_client_cert_path = "/etc/agentuplink/redis-client.pem" # optional, with the key
# redis_tls_client_key_path = "/etc/agentuplink/redis-client.key"

# --- Devices ------------------------------------------------------------------
device_tls_client_ca = "/etc/agentuplink/device-ca.pem"   # required. Key proofs must chain to it.

# --- This instance ------------------------------------------------------------
node_id = "relay-a"                              # required. Unique per instance, stable across restarts (section 4.3).
deployment_incarnation = "prod-1"                # required. Same on every instance (section 4.3).
# Do not set boot_id: cluster mode refuses it and generates a fresh one per process.

# --- Optional limits (defaults shown) -----------------------------------------
# max_devices_per_user = 16                      # 1..=64
# max_pending_operations_per_owner = 64          # 1..=128; in-flight consumer operations per (tenant, device)
# max_queue_bytes = 4194304                      # 262144..=67108864
# listener_max_connections = 64                  # 1..=4096. Embedded: the HTTP-phase bound is twice this (section 5.4).

# [rotation]                                     # data-socket rotation policy; defaults shown
# interval_seconds = 300
# handshake_timeout_seconds = 10
# overlap_seconds = 30                           # handshake < overlap < interval

[embedded]                                       # required for an embedded relay
relay_hostnames = ["app.example.com"]            # required, 1..=16, no port. The public names devices dial.
path_prefix = "/tunnel"                          # optional. Where your server mounts the relay; absent = at the root.

[cluster]                                        # required with [embedded]
deployment_id = "example-prod"                   # required. Same on every instance and in the authority inventory.
peer_bind = "10.42.0.11:8443"                    # required. UDP address of this instance's private peer listener.
peer_tls_cert_chain = "/etc/agentuplink/relay-a-peer.pem"    # required
peer_tls_private_key = "/etc/agentuplink/relay-a-peer.key"   # required
peer_tls_client_ca = "/etc/agentuplink/peer-ca.pem"          # required. The CA of the other instances' peer certificates.
membership_signer_trust_path = "/etc/agentuplink/membership-public.json"   # required (or the direct-key pair below)
# membership_signer_public_key_path = "..."      # alternative: one raw or hex key ...
# membership_signer_key_id = "membership-1"      # ... which then needs its key id
checkpoint_authority_endpoint = "https://authority.internal:8444/v1/checkpoint"   # required, https only
checkpoint_authority_trust_path = "/etc/agentuplink/authority-ca.pem"              # required. CA of the authority's HTTPS certificate.
checkpoint_authority_client_cert_chain = "/etc/agentuplink/relay-a-peer.pem"       # both or neither; `tunnel-authority serve` requires them
checkpoint_authority_client_private_key = "/etc/agentuplink/relay-a-peer.key"      # mode 0600, regular file, no symlink in the path
membership_version_state_path = "/var/lib/agentuplink/relay-a/membership-version-state.json"   # required. Created by `tunnel-relay initialize`.

[cluster.endpoint_policy]                        # which signed peer endpoints this instance will accept
allowed_ports = [8443]                           # default [8443]; must contain every instance's peer port
# allowed_hosts = []                             # default empty: only private IP literals are accepted
# allowed_server_names = []                      # lower-case names peers' certificates may carry
# require_private_ip = true                      # default; must stay true when allowed_hosts is empty

# Optional [cluster] timings; each defaults to its maximum.
# membership_record_lifetime_seconds = 60        # 1..=60
# membership_refresh_seconds = 20                # 1..=20
# membership_reconcile_seconds = 5               # 1..=5
# peer_idle_timeout_seconds = 60                 # 1..=60
# peer_drain_timeout_seconds = 30                # 1..=30
# checkpoint_timeout_seconds = 2                 # 1..=2
# max_clock_skew_seconds = 5                     # 0..=5

# [http_forward]                                 # only if you serve MCP or ACP services (section 10 first)
# profiles = ["mcp-2025-11-25"]                  # of: mcp-2026-07-28, mcp-2025-11-25, acp-http-v1, computer-v1
# public_url = "https://app.example.com"         # set when the Host header your server sees is not the public one
# request_body_bytes = 1048576                   # default 1 MiB, at most 16 MiB
# response_body_bytes = 67108864                 # default 64 MiB, at most 1 GiB
# deadline_seconds = 300                         # default 300, at most 86400

# [recovery]                                     # only for the operator recovery commands; see recovery-cli.md
# fence_path = "/var/lib/agentuplink/relay-a/recovery-approval-fence.json"
# trusted_keys_path = "/etc/agentuplink/recovery-approval-keys.json"
```

Keys of the same document that an embedded relay must not or need not carry:

| Key | With `[embedded]` |
|---|---|
| `device_tls_cert_chain`, `device_tls_private_key`, `consumer_tls_cert_chain`, `consumer_tls_private_key`, `consumer_tls_client_ca` | **Refused.** An embedded relay opens no public listener. |
| `boot_id` | **Refused** in cluster mode. |
| `redis_restart_continuity_seconds` | **Refused** with `[cluster]`: it is a single-relay feature. |
| `consumer_bind`, `device_bind` | Accepted and unused: no listener is bound. Leave them out. |
| `metrics_bind` | Accepted by the parser and **not acted on**: the embedded start opens no metrics listener (section 5.5). |
| `listener_refusal_margin`, `listener_turnover_max_age_seconds`, `listener_turnover_max_requests` | Settings of the relay's own TCP listeners, which an embedded relay does not open. |
| `peer_tls_next_cert_chain`, `peer_tls_next_private_key`, `peer_rekey_*` | Accepted, but the trigger that stages a successor peer key is a `SIGHUP` handler in the `tunnel-relay` executable; the addon installs none (section 10). |

`tunnel-relay serve` refuses a file that has `[embedded]`; `check-serve-config` and `initialize` accept it.

### 3.4 Wiring into `node:http`

```js
const http = require('node:http')
const { EmbeddedRelay, initLogging } = require('@agentuplink/relay-napi')

const PREFIX = '/tunnel'                       // must equal [embedded].path_prefix
const WELL_KNOWN = `/.well-known/oauth-protected-resource${PREFIX}/`
const DEVICE_SOCKETS = new Set([`${PREFIX}/v1/tunnel/control`, `${PREFIX}/v1/tunnel/data`])
const pathOf = (req) => req.url.split('?')[0]

async function startRelay(configPath) {
  // A restart is refused for up to about 20 s (section 4.5): retry that, fail on anything else.
  const deadline = Date.now() + 90_000
  for (;;) {
    try {
      return await EmbeddedRelay.start(configPath)
    } catch (error) {
      const waiting = /membership bootstrap did not reach ready/.test(String(error.message))
      if (!waiting || Date.now() > deadline) throw error
      await new Promise((resolve) => setTimeout(resolve, 2_000))
    }
  }
}

async function main() {
  initLogging()                                // optional: relay logs as JSON lines on stderr (section 5.5)
  const relay = await startRelay('/etc/agentuplink/relay.toml')

  const server = http.createServer((req, res) => {
    const route = pathOf(req)
    if (route === `${PREFIX}/livez` || route === `${PREFIX}/readyz`) {
      relay.handleRequest(req, res)            // unauthenticated health (section 5.2)
    } else if (route === PREFIX || route.startsWith(`${PREFIX}/`)) {
      const user = authenticate(req)           // YOUR login check
      if (!user) { res.writeHead(401).end(); return }
      withConsumerToken(req, user)             // section 3.6
      relay.handleRequest(req, res)
    } else if (route.startsWith(WELL_KNOWN)) {
      relay.handleRequest(req, res)            // public RFC 9728 metadata: no login, no token
    } else {
      yourOwnRoutes(req, res)
    }
  })

  server.on('upgrade', (req, socket, head) => {
    const route = pathOf(req)
    if (DEVICE_SOCKETS.has(route)) {
      // A device socket: no login here. The device proves its key to the relay.
    } else if (route.startsWith(`${PREFIX}/`)) {
      const user = authenticate(req)           // a consumer WebSocket
      if (!user) { socket.end('HTTP/1.1 401 Unauthorized\r\nconnection: close\r\ncontent-length: 0\r\n\r\n'); return }
      withConsumerToken(req, user)
    } else {
      return yourOwnUpgrades(req, socket, head)
    }
    relay.handleUpgrade(req, socket, head)
  })

  relay.stopped.then(({ reason, error }) => {
    if (reason === 'failed') { console.error('relay stopped itself:', error); process.exit(1) }
  })

  let stopping = false
  const stop = async () => {
    if (stopping) return
    stopping = true
    server.close()
    server.closeIdleConnections()
    try { await relay.shutdown(); process.exit(0) } catch { process.exit(1) }
  }
  process.on('SIGTERM', stop)
  process.on('SIGINT', stop)
  server.listen(3000)
}
main().catch((error) => { console.error(error); process.exit(1) })
```

What the two handlers promise (the full rules are in [embedding.md](embedding.md#server-handing-traffic-to-the-relay)):

- `handleRequest(req, res)` and `handleUpgrade(req, socket, head)` return promises that **resolve when the exchange is over and do not reject for anything a client sends**. You need not `await` or `catch` them. They throw only for a programming error (an argument that is not a request).
- Both use `req.originalUrl || req.url` as the request target, so the relay sees the prefix it is configured under.
- An upgrade's request head is passed to the relay as received, from `req.rawHeaders`. A plain request's hop-by-hop headers are not forwarded in either direction.
- One request is served per handed-in socket. A refused upgrade is answered once with `Connection: close`.

### 3.5 Wiring into Express

Not run in this repository's CI unless the `examples/node-server` sample carries an Express variant; the handler semantics below are the wrapper's, read from `index.js`.

```js
const app = express()

// 1. The relay FIRST, before any body parser.
app.use('/tunnel', (req, res) => {
  if (req.path === '/livez' || req.path === '/readyz') return relay.handleRequest(req, res)
  const user = authenticate(req)
  if (!user) return res.status(401).end()
  withConsumerToken(req, user)
  relay.handleRequest(req, res)
})
// Only if you serve MCP over http-forward. Public: no login.
app.use('/.well-known/oauth-protected-resource/tunnel', (req, res) => relay.handleRequest(req, res))

// 2. Your body parsers and routes after it.
app.use(express.json())
// ...

const server = http.createServer(app)
server.on('upgrade', /* exactly as in section 3.4 */)
```

- **Order relative to body parsers.** `handleRequest` streams the body from the request object. If `express.json()` (or any parser) ran first and read the body to its end, the relay is given an **empty body**, not the parsed one. A body read in part reaches the relay without the part already read. Mount the relay before every body-reading middleware, or scope those middlewares to your own paths.
- **`originalUrl`.** Inside `app.use('/tunnel', ...)` Express strips the mount path from `req.url`. The wrapper reads `req.originalUrl` first, so the relay still sees `/tunnel/...`. Do not rewrite `originalUrl`.
- **Upgrades never reach Express.** Attach the `upgrade` listener to the `http.Server`.
- **`Expect: 100-continue`** is answered by Node before your handler runs; see [embedding.md](embedding.md#server-handing-traffic-to-the-relay) if you need the relay to refuse an upload before it starts.

### 3.6 Consumer authentication

The relay does not know your users' sessions. Your server authenticates the caller however it already does, then **replaces the caller's credentials with a token it signs itself**:

```js
const crypto = require('node:crypto')
const jwtKey = crypto.createPrivateKey(fs.readFileSync('/etc/agentuplink/consumer-jwt.key'))
const b64 = (value) => Buffer.from(value).toString('base64url')

function mintConsumerToken(user) {
  const now = Math.floor(Date.now() / 1000)
  const header = b64(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'app-1' }))
  const claims = b64(JSON.stringify({
    iss: 'https://app.example.com/',   // = oidc_issuer, exactly
    aud: 'agentuplink',                // one of oidc_audience
    sub: user.tunnelSubject,           // = the catalog user's oidc_subject
    scope: 'echo:invoke',              // space-separated operations this user may ask for
    exp: now + 60,
  }))
  const signature = crypto.sign('RSA-SHA256', Buffer.from(`${header}.${claims}`), jwtKey)
  return `${header}.${claims}.${b64(signature)}`
}

// Drop the caller's own credentials and add the relay's, in the raw header list.
function withConsumerToken(req, user) {
  const raw = []
  for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i].toLowerCase()
    if (name === 'authorization' || name === 'cookie') continue
    raw.push(req.rawHeaders[i], req.rawHeaders[i + 1])
  }
  raw.push('authorization', `Bearer ${mintConsumerToken(user)}`)
  req.rawHeaders = raw
}
```

What the relay checks, read from its verifier (`crates/tunnel-catalog/src/oidc.rs`) and JWKS loader:

- The header must carry a `kid` that names a key in the JWKS file, and `alg` `RS256`. The JWKS file accepts RSA keys only (`"kty": "RSA"`, `alg` absent or `RS256`), modulus 2048 to 4096 bits:

  ```json
  { "keys": [ { "kid": "app-1", "kty": "RSA", "alg": "RS256", "n": "<base64url modulus>", "e": "AQAB" } ] }
  ```

  Node prints it: `crypto.createPublicKey(pem).export({ format: 'jwk' })` gives `n` and `e`.
- Required claims: `iss` (equal to `oidc_issuer`), `aud` (one of `oidc_audience`), `sub`, `exp`. `exp` is strict: a token is refused at the instant it expires. `nbf`, if present, is honoured with 60 s of leeway. `scope` is a space-separated list; a route refuses a token without its operation's scope (`403`).
- **No other claim is read.** The user is found in the catalog by (`iss`, `sub`); the tenant comes from that record, not from the token. A `tenant_id` or `iat` claim is harmless and ignored.
- The JWKS file is read once, at start. To rotate the signing key, add the new public key to the file under a new `kid`, restart every instance, then switch the signer.
- Keep the token short-lived (about 60 s). A long-lived stream or WebSocket is admitted with the token it was opened with.

Authorization is the catalog's: a valid token for a user with no grant on the requested service is refused.

### 3.7 Path prefix and the RFC 9728 well-known route

With `path_prefix = "/tunnel"` every relay route lives under it:

| Route (under the prefix) | Purpose |
|---|---|
| `GET /livez`, `GET /readyz` | Health, unauthenticated at the relay (section 5.2) |
| `GET /v1/devices`, `GET /v1/devices/{device}/services` | Listing, for an authenticated consumer |
| `POST /v1/devices/{device}/services/{service}/echo`, `GET .../stream` | The echo service and its WebSocket |
| `ANY /v1/devices/{device}/services/{service}/http/{path}` | MCP and ACP over http-forward |
| `ANY /v1/devices/{device}/services/{service}/fs` | Filesystem descriptor and 9P WebSocket |
| `GET /v1/tunnel/control`, `GET /v1/tunnel/data` | Device sockets (WebSocket upgrades) |

One relay path is **outside** the prefix. RFC 9728 fixes the protected-resource metadata of `/tunnel/v1/.../http/...` at `/.well-known/oauth-protected-resource/tunnel/v1/.../http/...`. Hand exactly that path family to `relay.handleRequest`, without your authentication: it is public metadata. Every other root path stays yours; the relay answers `404` for anything else it is handed outside the prefix. You need this only when `[http_forward]` is configured.

The prefix must be one or more `/segment` parts of ASCII letters, digits, `.`, `-`, `_` or `~`, at most 128 bytes, with no trailing slash.

### 3.8 `initLogging`

`initLogging()` sends the relay's logs to **stderr as JSON lines**, filtered by the `RUST_LOG` environment variable (default `info`), exactly as the `tunnel-relay` executable does. It is optional; without it the relay logs nothing. Calling it twice is harmless. It installs a process-global logger, so call it once, before `EmbeddedRelay.start`. Logs carry identifiers, phases and counters, not payloads or credentials.

## 4. Cluster mode

Every embedded relay is a cluster member, including when you run one instance. [cluster.md](cluster.md) is the contract; this section is what an integrator must arrange.

### 4.1 The UDP peer listener

- Each instance binds `[cluster].peer_bind`, a **UDP** socket, and speaks HTTP/3 over QUIC (TLS 1.3, mutual certificate authentication) to the other instances on it. It also opens a second UDP socket on the same IP address with an ephemeral port for its outbound peer connections.
- **Every instance must reach every other instance's `peer_endpoint` over UDP**, in both directions. There is no TCP or HTTP/2 fallback: a blocked peer path makes instances unready.
- Firewall: allow UDP to the peer port from the other instances' addresses, and replies to their ephemeral source ports (a stateful rule on the peer port is enough). Do not expose the peer port to the internet or route it through the public load balancer.
- The default accepted peer port is `8443` (`endpoint_policy.allowed_ports`). By default a peer endpoint must be a **private IP literal**; to use DNS names list them in `endpoint_policy.allowed_hosts`.
- Both ends send a QUIC keep-alive every 5 s, and a peer connection that has received nothing for 15 s is closed. That also keeps NAT and stateful-firewall mappings alive.
- In containers, each instance needs a peer address the others can route to; the address it binds and the `peer_endpoint` the authority's inventory lists for it must be the same reachable address.

### 4.2 Peer identities, signed membership and the authority

- An instance's peer certificate proves which node it is; the **authority's inventory** decides which nodes and which keys are members. The inventory lists each node's `node_id`, `peer_endpoint`, `server_name`, peer key digests with validity windows, and checkpoint client pins. A certificate from the right CA that the inventory does not list is refused.
- The authority writes a signed record per node into Redis every 20 s; a record lives 60 s. Relays verify the signature against `membership_signer_trust_path` and accept nothing from Redis that is not signed. Redis is a distribution channel, not a trust root.
- At start, each relay asks the authority for a fresh signed checkpoint over HTTPS with its client certificate. **A relay cannot start while the authority is unreachable.** Running relays keep serving through an authority outage only until their current records expire (60 s plus the 5 s clock-skew allowance); after that they are unready.
- The authority is one process on its own host with its own durable state. It has no active/active mode. Its private signing key never goes on a relay host. Changing the inventory (adding or removing an instance, rotating a key) is stop, `approve-membership`, start ([authority.md](authority.md#change-approval-while-stopped)).
- Clocks: every relay, the authority and Redis must agree within 5 s. A relay more than 5 s from Redis's clock answers `/readyz` `503`. Run NTP everywhere.

### 4.3 `node_id` and `deployment_incarnation`

| Identifier | Rule |
|---|---|
| `node_id` | **Unique per running instance and stable across restarts and redeploys of that instance.** It names the instance's membership record, its peer certificate (`urn:agent-tunnel:peer:<node_id>`), its inventory entry and its local state file. Two live processes must never share one. |
| `boot_id` | Generated fresh by every process; never configured. A restarted instance is the same node with a new boot. |
| `deployment_incarnation` | **The same on every instance, and unchanged by ordinary restarts and redeploys.** It was fixed by `activate-first-incarnation`. It changes only through the operator recovery procedure after Redis was restored or replaced ([recovery-cli.md](recovery-cli.md)); it is not a release number. |
| `deployment_id`, `redis_namespace` | The same on every instance, forever. |

Consequences for a platform that replaces instances (autoscaling groups, containers):

- **Node identifiers are slots, not instance names.** The membership directory holds at most 32 distinct `node_id`s over the namespace's whole lifetime, and removing a node does not free its slot (task row M6-C236). Give a replacement instance the `node_id` of the one it replaces. Do not derive `node_id` from a container id or a hostname that changes on every deploy.
- A node's local state file (`membership_version_state_path`) belongs to that `node_id` and must follow it: put it on storage that survives the instance being replaced. A node started without its state file does not start; `tunnel-relay initialize` creates the file once and is not a repair for a lost one.
- What changes on a redeploy: the process, and so the `boot_id`. What must not: `node_id`, the state file, `deployment_incarnation`, the peer endpoint and key the inventory approves (unless you approve new ones first).
- A blue/green deploy that runs old and new processes of the **same** `node_id` at once is not supported. Stop the old process of a node before starting the new one, or give the green set its own approved node identifiers.

### 4.4 Adding and removing an instance

Adding:

1. Pick a `node_id` (reuse a retired one where possible), issue its peer certificate, decide its peer address.
2. Stop the authority; approve a new inventory revision that includes the node; start the authority and wait for a confirmed publication round ([authority.md](authority.md#change-approval-while-stopped)). Checkpoints are unavailable while the authority is stopped, so no instance can start during that window; keep it well under 60 s.
3. If the new peer port or host is outside the other instances' `endpoint_policy`, that needs a configuration change and a restart of those instances first.
4. Write the new instance's `relay.toml`, run `tunnel-relay initialize`, start it, and put it behind the load balancer when `/readyz` answers `200`.

Removing:

1. Take the instance out of the load balancer and call `relay.shutdown()`. An ordered shutdown releases the devices it owned and announces its departure, so the remaining instances stay ready (see section 4.5 for the window).
2. If it is gone for good, approve an inventory revision without it. A node that is in the inventory but not running is tolerated: the others excuse it once its liveness beacon has lapsed, and it is not routable while it is gone.

A member that is in the inventory and **has never been started** is excused the same way, so instances do not wait for the whole inventory before serving.

### 4.5 Restarts: the roughly 20 s window

`EmbeddedRelay.start` rejects with an error whose message begins `cluster membership bootstrap did not reach ready` while membership is not ready. **After a restart that is normal for up to about 20 s**: a relay keeps the membership version it had already accepted fenced, and is ready again only when the authority publishes its next round (every 20 s). Retry the start as in section 3.4, or let your process manager restart the process. Do not route traffic to the instance until `start` has resolved and `/readyz` answers `200`.

What the other instances do while one is away:

| How the instance stopped | The others |
|---|---|
| `relay.shutdown()` completed | Measured in this repository: excused about 5.6 s after the stop; they may answer `/readyz` `503` for part of that time (task row E1-39). |
| Killed, crashed, or the host exited without `shutdown()` | **Unready** (`503 CLUSTER_UNREADY`, nothing dispatched) until the dead instance's beacon lapses and two refresh passes confirm it: at most about 35 s with the defaults, at least about 15 s. |
| Running but unreachable from its peers (a partition, a blocked UDP path) | Unready for as long as it lasts. A live instance is never excused. |

So a rolling deploy must call `relay.shutdown()` and wait for it, one instance at a time. A request for a device whose owner has just been killed is answered `503 PEER_UNAVAILABLE` within about 15 s; the device reconnects by itself and is owned by a surviving instance.

## 5. Load balancer, health, shutdown, limits, observability

### 5.1 Load balancer requirements

| Requirement | Why |
|---|---|
| **WebSocket upgrades** (HTTP/1.1 `Upgrade`) passed through to Node for the tunnel paths | Device and consumer sockets are WebSockets, and Node's `upgrade` event is HTTP/1.1. This repository's gate runs Envoy with HTTP/1.1 on both sides; WebSocket over HTTP/2 (RFC 8441) is not exercised. |
| **No request or response buffering** on the tunnel paths | Streams are long-lived and flow-controlled end to end. |
| **Idle timeout above 10 s** for upgraded connections | The relay sends a WebSocket Ping on every device control and data socket every 10 s; that is what keeps an idle device connected. The gate runs with 15 s. If the timeout is 10 s or less, devices reconnect in a loop. |
| **TLS 1.3** offered on the public listener | The client's key-proof profile is TLS 1.3 only. A terminator that negotiates less is retried by the device with code `TLS_VERSION_UNSUPPORTED` and never connects. |
| **A certificate the device trusts** | The client validates the load balancer's certificate against the `serverCaPem` you give it and nothing else: no system trust store is consulted. If the certificate is from a public CA, `serverCaPem` must hold that CA's root. |
| **A per-source connection limit** | The relay never sees client addresses. Unauthenticated sockets can occupy the relay's 32 pending-proof slots (section 5.4); only the load balancer or your server can limit them per source. |
| **No sticky sessions** | Not needed. A device's two sockets and a consumer's requests may land on any instance; the peer path routes them to the owner. The gate balances round-robin. |
| **No forwarded client certificates** | The relay reads no certificate header. Do not configure the load balancer to forward one, and do not rely on one. |
| **A stream or request timeout that allows long requests** | An http-forward exchange may run up to `http_forward.deadline_seconds` (default 300 s). |

The relay host name the device dials (the host in its `relay_url`) must be listed in `[embedded].relay_hostnames`: it is signed into every key proof and is taken from configuration, never from the `Host` header.

### 5.2 Readiness and health

The relay serves two unauthenticated endpoints under the prefix:

| Endpoint | Answers | Use |
|---|---|---|
| `GET /tunnel/livez` | `200 {"status":"live"}` | The relay answers. It consults nothing. Not for routing. |
| `GET /tunnel/readyz` | `200 {"status":"ready"}` or `503 {"status":"unready"}` | Whether this instance should receive new tunnel work: membership current, every required peer route reachable or excused, approved peer keys present, clock within 5 s of Redis. |

Expose `/tunnel/readyz` to the load balancer's health check (route it to `relay.handleRequest` without your login, as in section 3.4), or wrap it in a health route of your own that also reflects your server's state and a drain flag. There is no JavaScript method that returns readiness; the route is the interface.

- **`EmbeddedRelay.start` rejecting** means this instance has no relay. Membership not ready is retried (section 4.5); anything else (a configuration fault, Redis unreachable, a missing state file) is not transient: exit non-zero and fix it. Do not listen for tunnel traffic before `start` resolves.
- **`relay.stopped` resolving with `{ reason: 'failed', error }`** means the relay stopped itself because one of its tasks failed. It does not come back. From that moment plain requests and upgrades are answered `503` with code `RELAY_STOPPED` and `Retry-After: 1`. Take the instance out of rotation and exit so the process manager starts a new one. `relay.stopped` never rejects; `{ reason: 'shutdown' }` follows your own `shutdown()`.
- Expect short `503` episodes on `/readyz` in ordinary operation (a peer restarting, a membership change). Mark an instance down only after several consecutive failures. Three different `503` bodies can come from this path: `{"status":"unready"}`, `CONNECTION_LIMIT` and `RELAY_STOPPED`.
- A relay that is not ready refuses public work with `503` and `"execution":"not_dispatched"`: nothing was executed, and the caller may retry.
- Health checks say nothing about the UDP peer path between instances except through `/readyz`.

### 5.3 Shutdown on deploy

1. Fail your health check or otherwise take the instance out of the load balancer.
2. `server.close()` and `server.closeIdleConnections()` so no new request arrives. An embedded relay has no listener of its own: **your server is what stops accepting.**
3. `await relay.shutdown()`. It stops admitting, closes device sessions in order, releases device ownership and announces the departure to the other instances. Upgraded sockets are closed by the relay; `server.close()` does not close them.
4. `process.exit()`.

`shutdown()` may be called more than once and gives the same answer each time. It rejects with `the relay's shutdown failed: ...` or, if the relay had already stopped itself, `the relay had already stopped itself: ...`; exit either way. The relay bounds its own ordered shutdown at 10 s internally (`RUNNING_RELAY_SHUTDOWN_TIMEOUT`, read from the source); the total time of `shutdown()` including the tasks joined after it was not measured for this guide. Give the process manager a termination grace period comfortably above that before it kills the process, because a killed instance costs the others the unready window of section 4.5.

Devices that were connected reconnect by themselves, with backoff, to another instance.

### 5.4 Limits and backpressure

Per relay instance, with the defaults:

| Limit | Value | When it is reached |
|---|---|---|
| Connections in their HTTP phase (plain requests in flight plus upgrades not yet upgraded) | `2 × listener_max_connections` = 128 | `503` `CONNECTION_LIMIT`, `Retry-After: 1`, not queued. An upgraded socket no longer counts. A plain request holds its permit until its response is complete. |
| Device sockets | 2 × 1024 devices (`max_devices` is not a configuration key) | Close `1013 SOCKET_LIMIT` after the key proof; the device retries. |
| Sockets still in their key proof | 32, each for at most the 10 s proof deadline | `429 SOCKET_LIMIT` before the upgrade; the device retries with backoff. |
| In-flight consumer operations | 128 per relay, 64 per (tenant, device) (`max_pending_operations_per_owner`) | `429` or `503` with a retry hint; nothing dispatched. |
| Devices per user | 16 (`max_devices_per_user`) | The device's registration is refused. |
| Streams per device | 64 | The stream is refused. |
| Echo request body | 64 KiB | `413`. |
| http-forward bodies | request 1 MiB, response 64 MiB by default (`[http_forward]`) | Typed refusal or reset. |
| Request headers | 100 | `431`, code `BAD_REQUEST`, from the addon. |
| Key proof message | 28 KiB | The socket is closed. |

Backpressure is end to end and every queue is bounded: a consumer that does not read stops the relay reading the device's response, and a slow relay pauses the upload from your server's socket. The per-socket and per-request buffer bounds are in [embedding.md](embedding.md#server-handing-traffic-to-the-relay) ("Buffering"). Two things follow for your server:

- **Set your own HTTP timeouts** (`server.requestTimeout`, `headersTimeout`, socket timeouts). A plain request is not bounded by any relay deadline before it is dispatched, because your server has already read its head; a consumer that never reads its response holds a connection permit until your server ends the connection.
- Clients must honour `Retry-After` on `CONNECTION_LIMIT`. The shipped client does.

### 5.5 Observability

- **Logs.** `initLogging()` (section 3.8) is the only log sink: JSON lines on the process's stderr, level by `RUST_LOG`. Relay refusals carry a `stage` and a fixed reason word; the addon logs connection-limit refusals at `warn`, at most one line a second.
- **Metrics: there is no metrics endpoint in embedded mode.** The relay has a Prometheus-style listener (`metrics_bind`, [operator.md section 5](operator.md#5-metrics-logs-and-audit-retention)), but only the `tunnel-relay` executable opens it. The embedded start never reads `metrics_bind`, and the addon exports no method that returns counters or diagnostics. The series cluster.md and operator.md name (`tunnel_relay_peer_routes_excused` and the rest) are therefore not reachable from an embedded relay today.
- **What you can observe from outside:** `/tunnel/readyz` and `/tunnel/livez`; the relay's log lines; `relay.stopped`; process warnings with code `RELAY_DELIVERY_THREW` (an exception while writing to your response or socket); and your own request metrics around `handleRequest` and `handleUpgrade`, whose promises settle when each exchange ends.
- **On the device side** `client.status()` is a full snapshot (section 6.5).

## 6. The Electron client

### 6.1 Run it in a `utilityProcess`

Run the client in a utility process, not the main process: it then cannot stall the UI, and a fault in it cannot take the application down.

```js
// main.js (main process)
const { app, utilityProcess, powerMonitor } = require('electron')
const path = require('node:path')

if (!app.requestSingleInstanceLock()) { app.quit(); return }   // section 6.6

let child = null, childExited = false, stopRequested = false
const stopInOrder = () => {                    // every stop goes through this one guard
  if (stopRequested || !child || childExited) return
  stopRequested = true
  child.postMessage({ type: 'stop' })
}

app.whenReady().then(async () => {
  child = utilityProcess.fork(path.join(__dirname, 'tunnel-worker.js'), [], { serviceName: 'tunnel client' })
  child.on('spawn', async () => child.postMessage({ type: 'start', options: await loadClientOptions() }))
  child.on('message', (message) => { /* events and status for your UI */ })
  child.on('exit', (code) => { childExited = true /* code 0: stopped in order; else a terminal cause */ })
  powerMonitor.on('resume', () => { if (child && !childExited && !stopRequested) child.postMessage({ type: 'reconnect-now' }) })
})

app.on('before-quit', (event) => {             // section 6.6
  if (!child || childExited) return
  event.preventDefault()
  stopInOrder()
  setTimeout(() => { if (!childExited) child.kill() }, 5000)
})
// when the utility process has exited: app.quit() again (now it is not prevented)
```

```js
// tunnel-worker.js (utility process)
const { startClient } = require('@agentuplink/client-napi')
const port = process.parentPort
let client = null

port.on('message', ({ data }) => {
  if (data.type === 'start') {
    if (client) { port.postMessage({ type: 'start_refused' }); return }   // a Client is single-use; this process runs one
    client = startClient(data.options, (event) => port.postMessage({ type: 'event', event }))
    client.wait().then(
      () => { port.postMessage({ type: 'ended', ok: true }); process.exit(0) },
      (error) => { port.postMessage({ type: 'ended', ok: false, code: error.code }); process.exit(3) },
    )
  } else if (data.type === 'stop') {
    if (client) client.stop(); else process.exit(0)
  } else if (data.type === 'reconnect-now') {
    if (client) client.reconnectNow()
  } else if (data.type === 'status') {
    const status = client ? client.status() : null
    port.postMessage({ type: 'status', status: status === null ? null : JSON.parse(status) })
  }
})
```

`process.exit()` after `wait()` settles is required: a utility process does not exit by itself when it has nothing left to do (measured with Electron 45.6.1 on macOS; [embedding.md](embedding.md#lifecycle)).

`startClient(options, onEvent)` takes exactly these options; any other key is refused with `INVALID_CONFIG`:

| Option | Type | Meaning |
|---|---|---|
| `profileToml` | string, required | The device profile (section 6.2) |
| `certificatePem` | string, required | The device certificate chain, PEM |
| `privateKeyPem` | string, required | The device private key, PEM. Held in memory only. |
| `serverCaPem` | string, required | The CA your load balancer's certificate chains to, PEM |
| `reconnect` | boolean, optional | `false` switches the profile's `[reconnect]` off: the client ends at the first end of session |

Each string must be non-empty and at most 1 048 576 characters. `startClient` throws synchronously with `error.code` `INVALID_CONFIG` (a bad option or a refused profile; the message names the key, never its value) or `CREDENTIAL_ERROR` (PEM that is not a usable certificate, key and CA, or a key that is not the certificate's).

### 6.2 The profile

The profile is the TOML document `tunnel-client` reads. Unknown keys are refused.

```toml
device_id = "33333333-3333-4333-8333-333333333333"   # required. The catalog device UUID; the certificate's SAN names the same UUID.
relay_url = "wss://app.example.com/tunnel/v1/tunnel/control"   # required. wss:// only, must end in /control,
                                                               # prefix included; no query, fragment or credentials.

# Required by the format and NOT read by the addon: the PEM strings are used instead.
# Any three distinct placeholder paths will do.
[credentials]
client_certificate = "unused-device-cert.pem"
client_key = "unused-device-key.pem"
server_ca = "unused-server-ca.pem"

[connection]
device_auth = "key-proof"            # required behind a TLS terminator. The default, "mtls", cannot work there.
# proxy = "http://proxy.corp:3128"   # optional HTTP CONNECT proxy (section 6.7)

# One table per service this device serves, named by the catalog service UUID.
[exports."44444444-4444-4444-8444-444444444444"]
type = "echo"
device_canary = "my-device"

# Optional; defaults shown.
# [reconnect]
# enabled = true
# initial_delay_ms = 1000            # 100..=300000
# max_delay_ms = 60000               # initial_delay_ms..=300000
# max_attempts = 0                   # 0 = no limit

# [rotation]
# interval_seconds = 300
# handshake_timeout_seconds = 10
# overlap_seconds = 30

# [limits]
# max_streams = 64                   # 1..=64
# max_queue_frames = 128             # 1..=1024
# max_queue_bytes = 8388608          # 262144..=8388608
# grant_timeout_ms = 5000            # 1..=5000
# operation_timeout_ms = 30000       # 1..=300000
```

- The host name in `relay_url` must be one of the relay's `[embedded].relay_hostnames`, and the path must be `<path_prefix>/v1/tunnel/control`.
- If `[exports]` is omitted the profile gets one export named `echo`, which matches no catalog service UUID; always write the table.
- Other export types (`http-forward` with an `mcp` or `acp` table, `fs`) take the same tables the `tunnel-client` executable takes; [mcp.md](mcp.md), [acp.md](acp.md) and [filesystem-api.md](filesystem-api.md) own them, and the example catalog files in `examples/` show the matching export table in their comments. Filesystem exports are refused on Windows. **Computer-control (CUA) exports are never enabled through the addon.**
- The profile's `[supervisor]` table has no effect: the addon runs without the status socket and without a profile lock, so **run one client per device identity** (section 6.6).

### 6.3 PEM credentials and where they come from

A device needs three PEM documents: its private key, its certificate chain, and the CA that signed your load balancer's certificate. There is no self-service enrolment endpoint in this project; **device enrolment is a flow you build** from these parts:

1. **Generate the key on the device and a certificate signing request (CSR) for it.** On Linux and macOS the shipped tool does both and never overwrites:

   ```sh
   tunnel-client credentials create --config client.toml --csr-out device.csr
   ```

   It generates the key with the default of the `rcgen` library, which is ECDSA P-256 as far as that library's documentation says; the algorithm is not named in this repository's source. `credentials create` and `credentials import` **refuse to run on Windows**, and inside an Electron application you will normally not shell out at all: generate the key pair and CSR in your own code and keep the key in the operating system's credential store. The key proof accepts Ed25519, ECDSA P-256 and P-384, and RSA-PSS ([protocol.md](protocol.md#key-proof-in-protocol)); which of those are exercised through the addon was not checked for this guide.
2. **Sign the CSR with your device CA.** The certificate must be X.509 v3 and carry `extendedKeyUsage = clientAuth` and `subjectAltName = URI:urn:agent-tunnel:device:<device UUID>`. [operator.md section 2.1](operator.md#21-device-credentials) shows a complete `openssl` rehearsal.
3. **Register the device in the catalog** so the relay will admit it, from a host that has the relay configuration:

   ```sh
   tunnel-relay add-device  --config relay.toml --records device.toml    # names the owner user and the certificate file
   tunnel-relay add-service --config relay.toml --records service.toml
   tunnel-relay set-grant   --config relay.toml --records grant.toml
   ```

   These take effect on the next connection with no restart ([operator.md section 2.5](operator.md#25-day-2-catalog-changes-more-users-and-devices-grants-revocation)). There is no HTTP API for them: your enrolment service runs the commands. Keep the `credential=` identifier `add-device` prints; `revoke-credential` needs it and no command lists credentials.
4. **Hand the certificate back to the device** and pass the three PEM strings to `startClient` from the main process over the message port.

To remove a device: `tunnel-relay revoke-device --config relay.toml --tenant <tenant UUID> --device <device UUID>`. A revoked device's client ends with a terminal `CREDENTIAL_ERROR`; how quickly a session that is already live is closed was not measured for this guide.

- **Credentials stay in memory.** The private key is held in one native buffer that is wiped when the client no longer needs it. The JavaScript string you passed is not wiped (V8 owns it): drop your references, and do not log the `start` message.
- **Device certificates cannot be renewed** (task row M6-C56): before a certificate expires, enrol the device again with a new device UUID and revoke the old one.

### 6.4 Events

`onEvent` receives one object per supervisor event: identifiers, phases, counters and codes only.

| `type` | Fields | Meaning |
|---|---|---|
| `ready` | `sessionId`, `epoch`, `generation`, `failurePolicy` | The first session is established |
| `status` | `phase`, `sessionId`, `epoch`, `generation`, `connectionId`, `candidateGeneration`, `rotationId`, `streams` | A rate-limited session snapshot; the first to be dropped under pressure |
| `disconnected` | `attempt`, `sessions`, `sessionId`, `readyMs`, `code`, `message` | A session or attempt ended; `code` says why |
| `backoff` | `attempt`, `sessions`, `code`, `message`, `delayMs` | Waiting before the next attempt |
| `reconnecting` | `attempt`, `sessions` | An attempt is starting |
| `reconnected` | `attempt`, `sessions`, `sessionId` | A later session is established |
| `children_unreaped` | `unreaped`, `boundMs` | Child processes of an export were still running after the 5 s reap wait |
| `renewal_recovered` | `recovery` | From the credential-renewal path of the CLI; not expected with in-memory credentials |
| `ipc_unavailable` | `code`, `message` | From the status-socket path of the CLI; not expected, the addon runs without it |
| `stopped` | `failurePolicy`, `request` | The last event of an ordered stop |

- **The callback must not throw.** If it does, or returns a promise that rejects, the client keeps running and the error is emitted as a process warning (`name` `ClientEventHandlerWarning`, `code` `CLIENT_EVENT_HANDLER_THREW`).
- **The event queue is bounded** at `EVENT_QUEUE_CAPACITY` (128, exported by the package). While the JavaScript thread is busy, events past the bound are dropped: `status` events first, then the oldest. The final `stopped` event is never dropped. `status().events_dropped` counts the drops.
- Every event has been passed to `onEvent` before `wait()` or the promise of `stop()` settles, and none is passed afterwards.
- Show `backoff` events' `code` to the user or your telemetry. `RELAY_UNTRUSTED` and `TLS_VERSION_UNSUPPORTED` usually mean the network the device is on (a captive portal, an intercepting proxy), not the device.

### 6.5 `status`, `stop`, `abort`, `wait`, `reconnectNow`

| Method | Behaviour |
|---|---|
| `status()` | The current snapshot as a JSON **string**, or `null` before the first one exists. Fields include `state` (`starting`, `connecting`, `ready`, `backoff`, `stopping`), `sessions`, `attempt`, `retry_delay_ms`, `last_error_code`, `certificate_expires_at_unix`, `session`, `exports`, `socket_receive_timeouts` and `events_dropped`. After the end it is the last snapshot. |
| `stop()` | Asks for an ordered stop. Idempotent: every call returns the same promise, which resolves when the client has ended and never rejects. |
| `wait()` | Resolves when the client stopped because `stop()` was called, in any phase. **Rejects** with an error whose `code` is the terminal cause when something else ended it. Read `code`; do not parse the message. |
| `abort()` | Stops without waiting for what an ordered stop waits for: a connect attempt in flight or a live session's drain is abandoned, `wait()` rejects `CANCELLED`, and there is no `stopped` event. Valid after `stop()`, to give up on a stop that takes too long. If the client was only waiting to reconnect it behaves as `stop()`. See E1-65 in section 10. |
| `reconnectNow()` | If the client is waiting to reconnect (`state` is `backoff`), ends the wait and starts the next attempt at once. In any other state it does nothing and is not remembered. |

The order for a clean end is `stop()`, then `await wait()`, then `process.exit()`. A `Client` is single-use: once ended, its methods do nothing and `startClient` starts another. Keep the returned object: garbage-collecting it does not stop the client, and without it nothing but the process ending can.

Terminal causes `wait()` rejects with:

| `code` | Meaning for the application |
|---|---|
| `CREDENTIAL_ERROR` | The relay refused the key proof or the certificate on its merits, or the device is revoked or unknown. Enrol again; do not restart with the same credentials. |
| `OWNER_BUSY` | Another client still held this device identity 60 s after this one started (section 6.6). |
| `INVALID_CONFIG`, `CONFIG_ERROR` | The profile is refused, an export cannot be set up, or the proxy demands authentication. |
| `PROTOCOL_ERROR` | The relay and this client share no protocol version. Update one of them. |
| `TRANSPORT_ERROR`, `SESSION_CLOSED`, `DEADLINE_EXCEEDED`, `AUTHORIZATION_STALE`, `RESOURCE_EXHAUSTED`, `RELAY_UNTRUSTED`, `TLS_VERSION_UNSUPPORTED` | Retried while reconnect is on. Terminal only with `reconnect: false` or after the profile's `max_attempts`. |
| `CANCELLED` | `abort()` abandoned something, or an ordered stop's drain did not finish within its bound (handshake timeout plus overlap, 40 s by default). |
| `SUPERVISOR_FAILED` | An internal failure. |

Treat any other string as terminal too. The table of which conditions are retried and which end the client is in [embedding.md](embedding.md#client-electron).

### 6.6 Single-instance lock, quitting, power events

- **Take `app.requestSingleInstanceLock()` before starting the client, and quit if it is refused.** A second application instance would start a second client for the same device identity, which the relay refuses `OWNER_BUSY` for as long as the first holds the device. The lock is per user-data directory.
- A relaunch right after a crash or a forced quit meets its **own previous session**: the relay keeps a dead session's ownership for up to about 30 s. The client therefore retries `OWNER_BUSY` for its first 60 s (you see `backoff` events with that code) and only then ends with a terminal `OWNER_BUSY`.
- **Handle `before-quit`.** Quitting the application ends the utility process with it, and the relay then sees the device vanish instead of leave. Call `event.preventDefault()`, send the stop through your one guard, quit when the utility process has exited, and bound the wait (the repository's test fixture waits 5 s, then kills the utility process).
- **Call `reconnectNow()` on `powerMonitor`'s `resume` event and when the network returns.** The reconnect wait is timed by a monotonic clock that, on macOS, does not advance while the machine sleeps, so after a wake most of a long wait would still be ahead. A session that was live when the machine slept needs no call: the client ends a socket on which nothing has arrived for 25 s and reconnects. The `resume` event actually firing, and a real sleep, are not exercised by this repository's gates (task row E1-56).
- Main-process control channels: make every write to a closed stream non-throwing and install `process.on('uncaughtException')` in the main process, or an exception there leaves Electron sitting in its modal error dialog ([embedding.md](embedding.md#electron-utilityprocess-smoke) describes the two defects this repository hit).

### 6.7 Proxy

```toml
[connection]
device_auth = "key-proof"
proxy = "http://proxy.corp:3128"
```

The client sends `CONNECT` to the proxy and runs TLS to your server inside the tunnel, so the proxy sees only the host name and port. The value must be `http://host:port` and nothing else. **No proxy authentication is supported and no environment variable is read** (`HTTPS_PROXY` is ignored, and so are the system and Electron proxy settings): a proxy that answers `407` ends the client with a terminal `INVALID_CONFIG`. If your application discovers the proxy at run time (for example with Electron's `session.resolveProxy`), write it into the profile text before `startClient`.

## 7. Packaging and signing the Electron application

**None of the configuration in this section is exercised by this repository's CI** (task row E1-56). The repository's packaged gate builds its own `app.asar` and unpacks `*.node` files without electron-builder or Electron Forge, unsigned beyond ad-hoc linker signatures. Treat the snippets as starting points and run the checks at the end of each subsection.

### 7.1 Unpack the native files

A native library must be a real file on disk. Unpack from the asar archive:

- the addon: `node_modules/@agentuplink/client-napi/prebuilds/**` (every `.node` file);
- `tunnel-deadman`, **only if** your profile has exports that start child processes (an MCP stdio server, an ACP agent). It is a small executable that ends those children if the application dies. It is **not in the npm package**: take it from the release archive for the platform and ship it in your application. It is Unix only; there is no equivalent on Windows. Set `TUNNEL_DEADMAN_BIN` in the utility process's environment to the unpacked path (`path.join(process.resourcesPath, 'app.asar.unpacked', ...)`) before starting the client, because the default search looks beside the running executable. This path is not exercised by any gate (E1-56).

Nothing needs to be rebuilt for Electron: the addon is Node-API, and the package has no `binding.gyp` and no install script, so `@electron/rebuild` has nothing to do.

electron-builder (`package.json` `build` or `electron-builder.yml`):

```yaml
asarUnpack:
  - "**/node_modules/@agentuplink/client-napi/prebuilds/**"
  - "**/tunnel-deadman"            # only if you ship it
npmRebuild: false                  # nothing to rebuild
```

Electron Forge (`forge.config.js`):

```js
module.exports = {
  packagerConfig: {
    asar: { unpack: '**/{*.node,tunnel-deadman}' },
  },
  // or: plugins: [{ name: '@electron-forge/plugin-auto-unpack-natives', config: {} }]
}
```

If you bundle the utility process's script with webpack, Vite or esbuild, mark `@agentuplink/client-napi` as **external** so it stays in `node_modules`: its loader resolves the binary relative to its own `index.js`, and a bundled copy of `index.js` would look in the wrong directory.

You may delete the `prebuilds/<platform>-<arch>` directories of platforms you do not ship to reduce size. The loader only ever opens the one for the running platform.

**Check that the unpacking worked.** Left inside the archive the addon still loads, because Electron extracts a temporary copy, so "it works" proves nothing. In the utility process, after `require`:

```js
const mapped = process.report.getReport().sharedObjects.find((p) => /client-napi\.node$/i.test(p))
// Must be under .../app.asar.unpacked/node_modules/@agentuplink/client-napi/
```

The repository's packaged gate makes this check with the library beside `index.js`; the same check with the `prebuilds/` layout under electron-builder or Forge is yours to run.

### 7.2 macOS: signing, hardened runtime, notarisation

- **Sign the addon with the application's own Developer ID (the same Team ID as the application)**, before the bundle is sealed, with the hardened runtime and a secure timestamp. Under the hardened runtime, library validation refuses a library whose Team ID differs from the process that maps it. electron-builder and `@electron/osx-sign` sign Mach-O files they find under `app.asar.unpacked`; verify that they did:

  ```sh
  codesign -dv --verbose=4 "MyApp.app/Contents/Resources/app.asar.unpacked/node_modules/@agentuplink/client-napi/prebuilds/darwin-arm64/client-napi.node"
  # expect: TeamIdentifier=<your team>, flags=...runtime..., a Timestamp line
  codesign --verify --deep --strict --verbose=2 MyApp.app
  spctl -a -t exec -vv MyApp.app
  ```

  Sign `tunnel-deadman` the same way if you ship it.
- **Entitlements.** The addon needs none of its own. Electron needs `com.apple.security.cs.allow-jit`. **Do not add `com.apple.security.cs.disable-library-validation`** for the addon: with the addon signed by your Team ID it is unnecessary, and it turns off the check that makes signing the addon worth doing. What was actually tried in this repository, by hand, is only an **ad-hoc** signature with the hardened runtime: there Electron itself does not start without `disable-library-validation` (an ad-hoc signature has no Team ID), and with `allow-jit` plus `disable-library-validation` the packaged cases pass. That shows the hardened runtime does not stop the utility process or the addon; it does not show a Developer ID build, which nobody here has run.
- **Notarisation.** Notarise the application as usual (`notarytool`, or the packager's notarise step). Every Mach-O in the bundle must be signed with the hardened runtime and a timestamp, the unpacked `.node` files included; an unsigned prebuild for the other macOS architecture left in the bundle will fail notarisation, so sign it or remove it. Not exercised here.
- The published prebuilds are not stripped with Xcode's `strip` (see "mis-aligned LINKEDIT" in section 9). Do not strip them in your build.

### 7.3 Windows: Authenticode

Sign `client-napi.node` with your Authenticode certificate, like every other executable file in the installer. A `.node` file is a DLL:

```powershell
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a path\to\client-napi.node
signtool verify /pa /v path\to\client-napi.node
```

electron-builder signs `.exe` and `.dll` files by default; whether your version signs `.node` files without being told is for you to verify with `signtool verify` on the installed file (electron-builder's `signExts` option adds extensions). Windows does not check the signature when a process loads an unsigned DLL unless a policy (WDAC, AppLocker) says so, so an unsigned addon works on an unmanaged machine and fails on a managed one. Not exercised here: no Authenticode signature is made by this repository.

### 7.4 Universal macOS builds

The one package contains both `prebuilds/darwin-arm64/client-napi.node` and `prebuilds/darwin-x64/client-napi.node`, each a single-architecture Mach-O, and the loader picks by `process.arch` at run time. So a universal application does **not** need a universal (`lipo`'d) addon: both files simply ship, and each slice of the application loads its own.

The difficulty is the merge tool. `@electron/universal` (used by electron-builder's `universal` target and by Forge) compares the x64 and arm64 application builds; a Mach-O file that is identical in both and is not a universal binary is, as far as we understand that tool, an error unless it matches the `x64ArchFiles` pattern. Both prebuild files are present and identical in both builds. **Untested here**; the two approaches we would try, in order:

1. Tell the merge to leave them alone:

   ```yaml
   mac:
     target: [{ target: dmg, arch: universal }]
     x64ArchFiles: "**/node_modules/@agentuplink/client-napi/prebuilds/**"
   ```

   (Forge: `osxUniversal: { x64ArchFiles: '...' }`.) Despite its name the option accepts both single-architecture files.
2. If the merge still refuses, make one universal file and put it where the loader looks first, then remove the two prebuild directories, in an `afterPack`-style hook that runs **before signing**:

   ```sh
   lipo -create prebuilds/darwin-arm64/client-napi.node prebuilds/darwin-x64/client-napi.node \
        -output client-napi.node        # beside the package's index.js
   ```

   The loader's first candidate is `client-napi.node` beside `index.js`, and the version check still applies to it.

Either way, finish with the mapped-library check of section 7.1 under both architectures (`arch -x86_64` on Apple silicon) and `codesign --verify --deep --strict`.

## 8. Security model and checklist

What the relay trusts, and nothing else:

| Input | Trusted for |
|---|---|
| The device CA (`device_tls_client_ca`) | Which keys are devices. Every device socket carries a key proof: a signature over a relay-chosen nonce, the relay host name from configuration, the socket role, the protocol major and the attachment ticket. |
| The catalog in Redis | Which device, user, service and grant exist and are not revoked. Looked up on every connection and request; nothing is cached across them. |
| The JWKS file (`oidc_jwks_path`) | Which key may sign consumer tokens. **Whoever holds the private half can act as any user in the catalog.** |
| The membership signer's public key and the peer CA | Which processes are relays of this deployment. Redis only distributes signed records; a key that merely appears in Redis is not trusted. |
| Its own configuration | The public host names (`relay_hostnames`) and the prefix. Never the `Host` header, never a forwarded certificate header. |

What the relay does **not** do, and your server therefore must:

- It does not authenticate your users. Anything you hand to `handleRequest` or `handleUpgrade` under the prefix with a valid consumer token is served as that token's user.
- It does not see client addresses and applies no per-source limit.
- The key proof is not bound to the TLS channel between the device and the load balancer. Whoever can read plaintext between the load balancer and Node can observe sessions (as under any TLS-terminating design); they cannot mint a proof.

Checklist:

- [ ] Every consumer path under the prefix passes your own authentication **before** `handleRequest` or `handleUpgrade`; only the two device socket paths, `/livez`, `/readyz` and the well-known metadata path skip it.
- [ ] The caller's `Authorization` header and cookies are **removed** and replaced by the minted token. Never forward a user's own credential to the relay.
- [ ] Minted tokens live about 60 s, carry only the scopes that user may use, and use a `sub` you map from your own user record, never from request input.
- [ ] The token-signing private key, peer keys, checkpoint client keys and the Redis URL (it may hold a password) are in your secret store, mode `0600`, **never in the repository or the image**. The membership signing key and all CA keys are not on any Node host at all.
- [ ] The load balancer or your server limits connections per source address on the tunnel paths.
- [ ] Only the well-known metadata path is handed to the relay outside the prefix. No other root path.
- [ ] The UDP peer port and the authority's HTTPS port are reachable only from the instances' private network.
- [ ] `relay_hostnames` lists exactly the public names devices dial.
- [ ] On devices: the private key lives in the OS credential store and reaches the utility process only over the message port; nothing logs the `start` message; `serverCaPem` is pinned to the CA you intend.
- [ ] A revocation path exists and has been tried: `tunnel-relay revoke-device`, and `revoke-grant` for one user's access.
- [ ] Redis runs with TLS, authentication, `appendfsync always` and `noeviction`, and its clock is disciplined like the relays'.

## 9. Troubleshooting

Relay side:

| Symptom | Cause | Action |
|---|---|---|
| `require()` throws, `code` `UNSUPPORTED_PLATFORM` | No prebuilt binary for this platform and architecture, or Linux with musl (Alpine) | Use a supported platform (section 1). For the relay on Windows there is none. |
| `require()` throws, `code` `ADDON_VERSION_MISMATCH` | A stale `<name>.node` beside `index.js`, or mixed package files | Remove the stray file; reinstall the package. |
| `dlopen` fails on macOS mentioning "mis-aligned LINKEDIT" | The library was stripped with Xcode's `strip` (a locally built addon with a `strip` profile, or a post-processing step of your packager) | Use the published prebuild unmodified; build locally with `strip = "none"`. |
| `start` rejects: `relay configuration <path>: ...` | The file cannot be read. Relative paths resolve from the working directory. | Use absolute paths. |
| `start` rejects with a message naming a key (`[embedded] requires [cluster]`, `[embedded] opens no public listener: remove ...`, `cluster mode requires a fresh process boot_id ...`, `embedded.relay_hostnames must list ...`) | Configuration refused | `tunnel-relay check-serve-config --config relay.toml` gives the same verdict without starting anything. |
| `start` rejects: `Redis catalog connection failed; stage=... class=...` | Redis unreachable or refusing. `class=unbound`: the namespace was never activated. `class=unprovisioned`: activated, no catalog. `class=run_changed`: Redis restarted. `tls_certificate`, `auth`, `dns`, `timeout` say what they mean. | [operator.md section 2.4](operator.md#24-redis-credentials) lists every stage and class. For a cluster, a Redis restart is recovered with the recovery procedure ([recovery-cli.md](recovery-cli.md)). |
| `start` rejects: `cluster membership bootstrap did not reach ready: readiness=... reason=... category=...` | Normal for up to about 20 s after a restart. Persisting: read `category`. `authority`/`checkpoint`: the authority is unreachable, refuses this client certificate, or has no confirmed round. `membership`: this node or its key is not in the approved inventory, or its record expired. `persistence`: the state file is missing or unreadable. `catalog`: Redis. | Retry (section 3.4). If it persists beyond a minute, fix the named category. |
| `start` rejects: `cluster membership contains no approved peer keys` | The inventory approves no usable key | Fix the inventory's key windows; approve a new revision. |
| `start` rejects: `relay departure marker could not be cleared before startup (...)` | Redis did not acknowledge a startup write in three attempts | Check Redis; restart. |
| `start` rejects with `Address already in use` | `peer_bind` is taken: another process of the same node is still running, or the port is shared | One process per `node_id`; one peer port per instance on a host. (An unexplained single occurrence is recorded as E1-49.) |
| A plain request gets `503` `CONNECTION_LIMIT` | More than `2 × listener_max_connections` requests and not-yet-upgraded sockets at once | Retry after `Retry-After`. Check for consumers holding responses open (your server's timeouts); raise `listener_max_connections`. |
| `503` `RELAY_STOPPED` | The relay is shutting down or stopped itself | During a deploy: expected. Otherwise read `relay.stopped` and the `error` log; exit and restart the process. |
| `503` `CLUSTER_UNREADY` (`not_dispatched`), `/readyz` `503` | A required peer is unreachable and not yet excused, membership is stale, or the clock is off | Section 4.5; check UDP reachability between instances, the authority, NTP. |
| `503` `PEER_UNAVAILABLE` | The device's owning instance just stopped or was killed | Retry; the device re-homes within seconds to about 35 s. |
| `400` `BAD_REQUEST` or `431` from the addon | The request target, method or a header is not representable, or more than 100 headers | Fix the client or the middleware that rewrote the request. |
| `502` `relay unavailable` | The relay failed before answering | Read the relay log; if `relay.stopped` resolved, restart. |
| `401` on a consumer request you authenticated | The minted token is refused: `iss`/`aud` do not equal the configuration, no `kid` or an unknown one, expired (`exp` is strict; check the clock), or not `RS256` | Compare the token with section 3.6. The relay logs the stage; the consumer is not told which check failed. |
| `403` or `404` on a consumer request | The token lacks the route's scope, the user has no grant on the service, or the service's type or http-forward profile is not served | Check `scope`, `set-grant`, and `[http_forward] profiles`. |
| `400` `HTTP_INVALID_HEAD` on an MCP or ACP route, with a `header` field | The http-forward profile refuses a header it does not list, such as one your load balancer added (`x-forwarded-for`, `x-request-id`) or a browser's `origin` | Remove unlisted headers from `req.rawHeaders` before `handleRequest` on those routes (section 10). |
| `501` `HTTP_UNSUPPORTED_FEATURE` on an ACP route | ACP is HTTP/2 only and the addon presents plain requests as HTTP/1.1 | Section 10. |
| The relay answers a `POST` as if the body were empty | A body parser ran before `handleRequest` | Mount the relay before body parsers (section 3.5). |
| `404` for every tunnel path under Express | The relay does not see the prefix: `originalUrl` was rewritten, or `path_prefix` differs from the mount path | Make them equal; leave `originalUrl` alone. |
| Devices reconnect about every 10 to 60 s | The load balancer's idle timeout is 10 s or less, or it buffers or does not pass WebSocket upgrades | Section 5.1. |
| No logs at all | `initLogging()` was not called, or `RUST_LOG` filters them | Section 3.8. |
| Process warning `RELAY_DELIVERY_THREW` | Writing the relay's bytes to your response or socket threw | That exchange was ended; the relay keeps running. Look at what wraps `res` or the socket. |

Client side (the `code` of `backoff` and `disconnected` events, or of `wait()`'s rejection):

| Symptom | Cause | Action |
|---|---|---|
| `startClient` throws `INVALID_CONFIG` | An option of the wrong type, an unknown key, or a refused profile (`relay_url must be the explicit control endpoint ending in /control`, `server CA path is required`, ...) | The message names the key. The `[credentials]` paths must be present even though they are not read. |
| `startClient` throws `CREDENTIAL_ERROR` | PEM without a certificate or key, a key that is not the certificate's, or an empty CA | Fix the PEM you pass. |
| Backoff with `RELAY_UNTRUSTED` | The endpoint's certificate does not validate against `serverCaPem`: wrong CA, wrong host name, a captive portal or an intercepting proxy | Check `serverCaPem` against the load balancer's chain; otherwise it is the network. Retried at the maximum delay. |
| Backoff with `TLS_VERSION_UNSUPPORTED` | The TLS terminator negotiated less than TLS 1.3 | Enable TLS 1.3 on the load balancer. |
| Terminal `CREDENTIAL_ERROR` | The relay refused the proof on its merits (the host in `relay_url` is not in `relay_hostnames`, the certificate does not chain to the device CA or lacks the device SAN, the device named is not the certificate's), or the device is unknown or revoked in the catalog, or the certificate is expired on the device's own clock | Check `relay_hostnames`, the certificate, `add-device`. The relay's log line `device session refused` names the refusal. |
| Backoff with `OWNER_BUSY`, terminal after 60 s | Another client holds this device identity: a second application instance, the same credentials on two machines, or the previous process's session (up to about 30 s) | Single-instance lock; one identity per installation. |
| Backoff with `TRANSPORT_ERROR` after `429 SOCKET_LIMIT` | The relay's 32 pending-proof slots or its device sockets are all in use | The client retries; limit connections per source at the load balancer. |
| Backoff with `TRANSPORT_ERROR`, sessions lasting seconds | The load balancer idle timeout, a `404` or `401` at the upgrade because your server did not route the device socket paths to `handleUpgrade`, or `503 CLUSTER_UNREADY` | Sections 3.4 and 5.1. |
| Terminal `INVALID_CONFIG` mentioning the proxy | The proxy answered `407` | Proxy authentication is not supported (section 6.7). |
| Terminal `PROTOCOL_ERROR` | No common protocol version | Align the two package versions. |
| `status().socket_receive_timeouts` grows | Sockets went silent for 25 s: sleep, a changed network, a NAT that forgot the flow | Expected after sleep; otherwise check the network path. |
| The utility process never exits | `process.exit()` missing after `wait()` | Section 6.1. |
| The application hangs in a dialog on quit | An uncaught exception in the main process | Section 6.6. |
| macOS: the addon is refused with a Team ID or library-validation message | The `.node` file is unsigned or signed with another identity | Section 7.2. |

## 10. Known limits

Open task rows in [tasks.md](tasks.md) an integrator can meet, and gaps this guide found. Row identifiers are given so each can be followed there.

Platforms and packaging:

- **No Windows relay (M6-C83, closed as a decision).** The relay is not built, tested or shipped for Windows and refuses to start there. Run your Node server's relay on Linux or macOS.
- **No musl, no `win32-arm64`.** Alpine-based images cannot load either addon.
- **A signed or notarised Electron application is not exercised (E1-56).** Not covered by any gate: signing with a real Team ID with library validation on, notarisation, Authenticode, the unpacked `tunnel-deadman` and `TUNNEL_DEADMAN_BIN`, a bundle produced by `@electron/packager` or electron-builder, an installer or update, the asar-integrity fuse, a real sleep and `powerMonitor` resume, and reconnect, rotation and a terminal credential error under Electron (those three are covered under plain Node).
- **One relay per process.** Two real relays in one process are not tested, and `initLogging` is process-global.
- **Device certificates cannot be renewed (M6-C56).** Enrol again before expiry.
- **One tenant.** A second tenant, and changing or deactivating a user or a service, are not supported by the catalog commands ([operator.md section 2.5](operator.md#25-day-2-catalog-changes-more-users-and-devices-grants-revocation)).
- **At most 32 distinct `node_id`s per namespace, ever (M6-C236).** There is no cleanup command.
- **No rolling or mixed-version upgrade is supported in general** ([operator.md](operator.md#what-the-alpha-can-and-cannot-do-today); the service-management and upgrade row M6-C23 is open). A deploy that briefly runs two versions of the relay side by side is outside what has been verified.
- **The authority is a single process with no failover** ([authority.md](authority.md)). While it is down no relay can start, and running relays go unready when their records expire.

Embedded relay behaviour:

- **Header bytes outside ASCII on plain requests.** Header values cross between Node and the addon as JavaScript strings. A request header value with bytes `0x80` to `0xFF` reaches the relay re-encoded as UTF-8; a non-ASCII response header value is re-encoded on the way out, and one Node cannot write is answered `502`. Upgraded sockets carry the request head as received.
- **No metrics or diagnostics in embedded mode** (section 5.5). No task row records this.
- **Live peer-key rotation has no trigger in embedded mode.** The successor key is staged by a `SIGHUP` handler in the `tunnel-relay` executable; the addon exposes no equivalent, so rotating an embedded instance's peer key means approving both keys in the inventory and restarting the instance with the new files. Read from the source; no task row records it.
- **Survivors are excused about 5.6 s after a graceful stop, not at once (E1-39).** A stopping relay's peer listener stops before its ownership release completes and its departure is announced, so the other instances may be unready for a few seconds after every ordered `shutdown()`. Nothing is admitted that should not be.
- **The graceful-departure announcement is a deliberate change still awaiting verification (E1-38), with accepted limits (E1-40):** two live processes sharing one `node_id` can race it; a relay handle garbage-collected with the event loop running, and a relay that stopped itself, announce by a path that is read, not tested; requests on already-accepted keep-alive connections are served until the relay's sessions close; and an embedded relay has no listener, so your server must stop accepting.
- **`/readyz` can read ready just before a refusal after a trust change (E1-43).** After a peer key withdrawal, a retirement or a membership re-sign, a relay can answer `/readyz` `200` and then, at its next refresh pass (within 5 s), refuse public work with `503 CLUSTER_UNREADY` or `PEER_UNTRUSTED`, normally for milliseconds. The refusal is explicit and `not_dispatched`; a caller that polls readiness once and then sends can be refused. Retry.
- **Scheduled rotation can back up on a degraded relay (E1-42).** At most 8 scheduled data-socket rotations prepare at once. With several hundred sessions due and candidates failing, a session waits about n / 8 handshake windows before its rotation starts, so socket lifetime grows with the session count. Read, not measured under load.
- **A rotation candidate the load balancer itself answers `429` or `503` (E1-62, item 6).** The client redials a candidate refused before the upgrade on the premise that the relay refused it. An edge that produces those statuses itself is outside that premise and untested.
- **A residual admission freeze at a rotation deadline (E1-62, item 4).** If the client's own handshake deadline passes before the relay's abort arrives, the session's admission freezes for the delivery time of that abort. Narrowed, not closed, and left as is by decision.
- **A rotation candidate refused or closed after the WebSocket upgrade (E1-41).** Such a candidate used to freeze the session until the candidate deadline; the client now reports the failure so the relay aborts promptly. Implemented, with only partial real-socket evidence (see E1-63).
- **No test runs a relay and a client built before and after the `rotate-candidate-failed-v1` feature against each other (E1-63, item 3).** Compatibility across that boundary rests on the negotiation tests with the feature absent on each side.
- **`abort()` during a connect attempt could end as an ordered stop (E1-65).** Seen once in hosted CI: `wait()` resolved and a `stopped` event was delivered where `CANCELLED` is promised. A fix is in; the cause was derived from the code and not reproduced, so the row is open. `abort()` during a live session's drain through the addon has no test. Treat a resolved `wait()` after `abort()` as an ended client all the same.
- **Unexplained, seen once each in the embedded gate:** a device's control socket ended `TRANSPORT_ERROR "control read failed"` 106 s after ready under extreme CPU load (E1-29, 1 failure in 9 runs, not reproduced); a restarted host failed `Address already in use` on its peer port about 30 s after the port was freed, on a machine running other loops (E1-49). Both recover by the ordinary retry.
- **Other open E1 rows concern this repository's test harness, not the addons:** E1-34 and E1-44 (intermittent failures of an ACP cluster scenario; the E1-34 cause is addressed and awaiting verification) and E1-59 (other gates' socket-count assumptions under candidate redials).

Gaps found while writing this guide, **read from the source and not run**, that no task row records:

- **ACP (`acp-http-v1`) is not reachable through `handleRequest`.** The ACP profile admits HTTP/2 requests only and answers HTTP/1.1 with `501 HTTP_UNSUPPORTED_FEATURE`. The addon is given a method, a target and headers, builds the relay's request without a version, and so always presents it as HTTP/1.1, whatever your server spoke to its client. MCP over http-forward accepts HTTP/1.1 and is not affected.
- **http-forward routes refuse headers a load balancer adds.** On MCP and ACP routes the relay drops `user-agent`, `accept-encoding`, `accept-language`, `sec-fetch-mode`, `cache-control` (and `accept` where the profile does not list it) and refuses every other header the profile does not list with `400 HTTP_INVALID_HEAD`. Behind a load balancer the request your server hands over usually carries `x-forwarded-for`, `x-forwarded-proto`, `x-request-id` or `via`. Remove them from `req.rawHeaders` before `handleRequest` on those routes. The embedded gate exercises the echo route and the metadata route behind Envoy, not an MCP exchange, so this path is untested end to end.
- **`tunnel-deadman` is not distributed with the npm package** (section 7.1).
- **The catalog has no API.** Enrolment and revocation are `tunnel-relay` commands that need the relay configuration and Redis access; on a host that runs only Node you need the release archive's `tunnel-relay` binary beside your server, or a separate administration host.

## 11. Samples and publishing

- [`examples/node-server/`](../examples/node-server/): a minimal Node server embedding the relay with `node:http`.
- [`examples/electron-app/`](../examples/electron-app/): a minimal Electron application running the client in a `utilityProcess`, with PEM credentials passed over the message port, an ordered stop on quit and the single-instance lock.
- [`scripts/napi-samples-verify.sh`](../scripts/napi-samples-verify.sh) runs both samples from packed tarballs.
- [npm-publishing.md](npm-publishing.md): how the tarballs are built, the release tag form and the publish step.
- [embedding.md](embedding.md): the behavioural reference and the verification gates.
- `crates/tunnel-test-harness/tests/e1_embedded_node/host.js` and `tests/electron-host/` in the repository are the test fixtures the snippets in this guide follow.
