# Sample: a Node server that embeds the relay

A small web server that keeps its own HTTP server, routes and login, and
serves the agentuplink relay under `/tunnel` through
`@agentuplink/relay-napi`. The relay opens no public listener of its own:
your server hands it requests and WebSocket upgrades.

| File | What it is |
|---|---|
| `server.js` | The sample, with `node:http` only. Read this one; every step says why it is there. |
| `server-express.js` | The same server for Express 5. Its header lists what differs. |
| `consumer-auth.js` | Verifies the host login through your callback and signs a short-lived relay token on each request or upgrade. |
| `host.js` | Shared routing, upgrade handling, startup retries and graceful shutdown. |
| `relay.example.toml` | The relay's configuration, every field explained. |
| `package.json`, `package-lock.json` | The manifest pins the relay's exact workspace version and the lock pins Express's tree. The unpublished relay is added to a copy of the lock by `scripts/napi-install.cjs`. |

Supported: macOS (arm64, x64) and Linux with glibc 2.28 or later (x64,
arm64), Node 24 or later for the sample application. The underlying native
relay addon supports Node 20 or later. The relay does not run on Windows or on Alpine
(musl).

The reference for everything here is [docs/embedding.md](../../docs/embedding.md).

## What has to exist first

Even a single embedded relay uses cluster mode. Prepare Redis over TLS,
a device CA, a private peer CA and one peer certificate and key per instance,
the authority inventory and keys, and the consumer signing key and public
JWKS below. Give each relay its own durable local state file.

Follow the [first deployment order](../../docs/embedding-guide.md#32-order-of-operations-for-a-first-deployment)
with the `tunnel-relay` and `tunnel-authority` executables from the same revision
as your addons. Build them with `cargo build --release --locked -p tunnel-relay -p tunnel-authority`.

1. Run `tunnel-relay initialize --config relay.toml` once **per instance**.
2. In an empty namespace, run `tunnel-relay activate-first-incarnation` and
   `tunnel-relay provision-catalog` **once for the cluster**. Supply your
   config and records as in the [operator guide](../../docs/operator.md).
3. Run `tunnel-authority initialize-membership`, `check-config` and `serve`.
   Publishing before step 2 would make the namespace nonempty and block provisioning.
4. Start each Node process. The authority must stay reachable for membership
   and signed checkpoints.

## Install

The package is not on the npm registry yet. From the application directory,
install the verified tarball (the installer keeps the manifest's exact
version and records the local archive in `package-lock.json`):

```sh
node /path/to/agentuplink/scripts/napi-install.cjs \
  --project . \
  --relay-tarball ./agentuplink-relay-napi-0.1.0.tgz \
  --checksums ./SHA256SUMS
```

`--checksums` is the workflow artifact's sidecar; omit it for a tarball you
just made locally.

That also installs Express from the lock file; `server.js` does not use it.
The package has no install script and no dependencies, and loads only the
native library inside itself. Keep `vendor/agentuplink-napi/` with the lock
file so a later `npm ci` remains offline from the addon registry.

## Configure

Copy `relay.example.toml` to `relay.toml` and fill it in, then check it:

```sh
tunnel-relay check-serve-config --config relay.toml
```

Make the consumer token key and the JWKS file `oidc_jwks_path` names:

```sh
openssl genrsa -out consumer-jwt-key.pem 2048
node -e "
const crypto = require('node:crypto'), fs = require('node:fs')
const jwk = crypto.createPublicKey(fs.readFileSync('consumer-jwt-key.pem')).export({ format: 'jwk' })
console.log(JSON.stringify({ keys: [{ kid: 'host-app-1', alg: 'RS256', ...jwk }] }))
" > consumer-jwks.json
```

The private key stays with your server. The JWKS file goes on every instance.

The server reads its settings from the environment:

| Variable | Meaning |
|---|---|
| `PORT` | Port to listen on. Default `3000`. |
| `RELAY_HTTP_HOST` | HTTP and WebSocket bind address. Defaults to `127.0.0.1`. With the demo login, only `127.0.0.1` and `::1` are accepted. |
| `METRICS_PORT` | Port on `127.0.0.1` the relay's metrics are served on. Default `9464`. |
| `RELAY_CONFIG` | Path of the relay's TOML file. Default `relay.toml` in the working directory. |
| `CONSUMER_JWT_KEY` | Path of the RSA private key (PEM) consumer tokens are signed with. |
| `CONSUMER_JWT_KID` | The key id the JWKS file gives that key (`host-app-1` above). |
| `CONSUMER_JWT_ISSUER` | Must equal `oidc_issuer` in `relay.toml`, character for character. |
| `CONSUMER_JWT_AUDIENCE` | Must be one of `oidc_audience` in `relay.toml`. |
| `CONSUMER_JWT_LIFETIME_SECONDS` | Lifetime of each relay token, 1–300 seconds. Defaults to 60. A verified login expiry can shorten it. |
| `CONSUMER_AUTH_PUBLIC_ORIGIN` | Trusted public HTTPS origin for route-specific MCP resource metadata in the login challenge. |
| `CONSUMER_AUTH_CHALLENGE` | Trusted `WWW-Authenticate` value for a missing login. Set this to match the host login scheme. |
| `CONSUMER_AUTH_TIMEOUT_MS` | Dispatcher budget for authentication in milliseconds. Defaults to 5000. The login provider has its own 2000 ms timeout. |
| `RELAY_START_TIMEOUT_MS`, `RELAY_START_RETRY_MS` | Membership startup budget and delay between retries. Defaults to 90000 and 2000 ms. |
| `RELAY_SHUTDOWN_GRACE_MS` | Shutdown grace period in milliseconds. Defaults to 15000. |
| `ACP_HTTP2_PORT`, `ACP_HTTP2_HOST` | Optional cleartext HTTP/2 listener. Off by default. When enabled, the same address restrictions apply as for `RELAY_HTTP_HOST`. |
| `DEMO_USERS` | The stub login's users, as JSON: `{"alice":{"sub":"<user name in the catalog>","tenant_id":"<tenant UUID>","scope":"echo:invoke"}}`. |
| `RELAY_LOGS` | `1` prints the relay's own log on stderr as JSON lines; `RUST_LOG` (`info`, `debug`) filters it. |

Relative paths inside `relay.toml` are resolved from the working directory of
the Node process, not from the file.

## Consumer login and refresh

To add the relay to an existing process, copy `host.js` and `consumer-auth.js`
and follow the [dispatcher example](../../docs/embedding-guide.md#34-wiring-into-nodehttp).
The executable samples own their listeners and signal handlers and exit the
process on shutdown. To use either sample as your server entry point, call
`main` once. Both samples accept the same options. Supply your own
`verifySession` and derive access from the authenticated session. Omit
`DEMO_USERS` outside a local demo. Keep even the loopback demo behind a
local-only proxy. Anyone who can reach it can name a demo user. To accept
traffic from a separate load balancer, pass a verified `login` callback to
`main` and explicitly set `RELAY_HTTP_HOST` to the private listener address.
Set `ACP_HTTP2_HOST` independently if using ACP.

```js
const { main, shutdown } = require('./server.js') // or ./server-express.js

function start(verifySession, onReady) {
  return main({
    async login(req, { signal }) {
      const session = await verifySession(req, { signal })
      if (!session) return null
      return {
        sub: session.catalogSubject,
        scope: session.allowedScopes,
        hostExpiresAt: session.expiresAtSeconds,
      }
    },
    onReady, // optional, receives the running relay for trusted host operations
  }).catch(() => shutdown('startup_failed', 1))
}
```

The host owns session renewal. Refresh a login through your identity
provider before it expires, then present the current cookie or bearer on
each new HTTP request and WebSocket handshake. The callback runs on both.
Return `null` for a missing login. A provider outage or timeout yields 503.
An expired login yields 401. The relay resolves the tenant from the catalog
binding for issuer and subject. Never take identity or scope from request
parameters.

`consumer-auth.js` mints a unique RS256 token for each call, bounded by
`hostExpiresAt` (Unix seconds or a Date). The bridge replaces authorization
and removes cookies and other credential headers. In your own dispatcher,
`await auth.forRequest(req)` returns `null` or a result with `options`,
`expiresAt` and `refreshAt`. Pass only `options` to `handleRequest` or
`handleUpgrade`. Keep signing keys and relay tokens on the server.

An open WebSocket keeps its admission deadline. Reconnect with a fresh
login before the deadline if uninterrupted service is needed. Reopen streams
or file handles in the new session. Reconcile any operation with an unknown
outcome before retrying it. Device certificate renewal is independent, see
[the Electron sample](../electron-app/README.md#rotate-device-credentials).

For filesystem sessions, plan the reconnect before `expiresAt`. The device
starts its authorization clock when it sends a challenge. It can stop work
slightly before the relay token expires. The SDK reports `SESSION_LOST`
(1011) for that lapse while the token is still valid and `AUTH_EXPIRED`
(1008) when the relay observes expiry or invalidation. Other failures can
also produce 1011. Check the operation's `outcome` separately. Either close
requires a fresh session to do more work.

## Run

```sh
CONSUMER_JWT_KEY=consumer-jwt-key.pem CONSUMER_JWT_KID=host-app-1 \
CONSUMER_JWT_ISSUER=https://app.example.com/ CONSUMER_JWT_AUDIENCE=agent-tunnel \
DEMO_USERS='{"alice":{"sub":"alice","tenant_id":"<tenant UUID>","scope":"echo:invoke"}}' \
RELAY_LOGS=1 node server.js          # or: node server-express.js
```

It logs one JSON line per step: `listening`, then `relay_ready`. For up to
about 20 s after a restart it logs `relay_waiting_for_membership` first; that
is normal. The retry deadline bounds this wait.

```sh
curl -i localhost:3000/healthz      # 200 as soon as the process listens
curl -i localhost:3000/readyz       # 200 "ready"; 503 "starting" before the relay is up, 503 "unready" while the relay says so
curl -s localhost:9464/metrics      # the relay's Prometheus text, on loopback only
# With a device connected (examples/electron-app) that exports an echo service:
curl -i -H 'x-demo-user: alice' --data hello \
  localhost:3000/tunnel/v1/devices/<device UUID>/services/<service UUID>/echo
```

`SIGTERM` (or Ctrl-C) shuts down in order and logs `stopping`, then
`stopped` with `"relay":"shutdown"`.

## Moving this into your server

- **Mount the relay before any body parser.** It streams the request body
  from `req`. A consumed or text-decoded body can no longer deliver the
  original bytes and the bridge rejects it.
- **Hand over three things:** plain requests under the prefix, the `upgrade`
  event for paths under the prefix, and (only for MCP) the public path
  `/.well-known/oauth-protected-resource/tunnel/...`.
- **The prefix is written once,** in `[embedded].path_prefix` of
  `relay.toml`. The running relay gives it back as `relay.pathPrefix`, and
  the metadata path as `relay.wellKnownPath`; the sample routes on those.
- **Keep the host and relay routes separate.** Reserve a non-empty prefix
  outside the host probes and `/.well-known`. The prefixed `/livez` and
  `/readyz` probes and the metadata path are public. The relay verifies the
  device proof on `/tunnel/v1/tunnel/control` and `/tunnel/v1/tunnel/data`.
  Authenticate all consumer calls including upgrades. Route unrelated
  upgrades to the application's handler. Use a fresh relay token per call.
  Pass the change to the handler: `relay.handleRequest(req, res, { headers:
  { authorization: 'Bearer ...' }, removeHeaders: ['cookie'] })`, and the
  same object as the fourth argument of `handleUpgrade`. Editing
  `req.headers` has no effect: the relay is given the raw list.
- **Never forward the user's own cookie or bearer token** to the relay.
- **Load balancer:** allow WebSocket upgrades without buffering; idle
  timeout above 10 s (the relay pings every device socket every 10 s); health
  check on `/readyz`; a per-source connection limit, because the relay cannot
  see client addresses.
- **`/readyz` is your state and then the relay's:** `await relay.ready()`
  is what the relay's own `/readyz` answers. When another instance dies
  without shutting down, every instance is not ready from a few seconds
  after the death until that instance's 15 s liveness beacon has lapsed
  (measured by the gate on two runs: from 6 s after the kill until 16 s and 21 s after it). Decide for your
  deployment whether the balancer should take instances out for that long;
  work the relay refuses meanwhile is an explicit, retryable `503`.
- **Retry the start on the code, not the message:** only
  `error.code === 'MEMBERSHIP_NOT_READY'` is worth retrying at once.
- **Metrics go on a loopback listener of their own** (`relay.metrics()`),
  never on the public server: the text has no authentication.
- **Headers your load balancer adds** are dropped by a built-in list when
  `[embedded].drop_request_headers` is absent; if devices export MCP or ACP
  services and your provider adds its own (`x-amzn-trace-id`, `cf-ray`),
  uncomment the full list in `relay.example.toml`.
- **ACP requires HTTP/2 end to end.** Enable `ACP_HTTP2_PORT` on a private
  interface and route ACP requests to it using HTTP/2 upstream. The public
  HTTP/1.1 port handles WebSocket upgrades and MCP. An ACP POST over HTTP/1.1
  is refused with 501. Restrict the cleartext upstream to your TLS terminator.
- **Deploys:** send `SIGTERM` and allow the shutdown to finish before
  `SIGKILL`. A relay that is killed leaves its devices owned for up to about
  30 s before another instance can take them.
- **A relay that stopped by itself does not restart in the same process.**
  `relay.stopped` tells you; exit and let your process manager start a new
  process, as the sample does.
- **One relay per process.**

## What this sample is not

The login is a stub. There is no TLS (terminate it before this server), no
rate limiting and no request logging. It is checked by
`scripts/napi-samples-verify.sh`, which exercises the samples with installed
native packages and a synthetic host login; [examples/README.md](../README.md) says how to run it and
what it proves.
