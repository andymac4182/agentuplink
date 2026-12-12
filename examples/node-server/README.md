# Sample: a Node server that embeds the relay

A small web server that keeps its own HTTP server, routes and login, and
serves the agentuplink relay under `/tunnel` through
`@agentuplink/relay-napi`. The relay opens no public listener of its own:
your server hands it requests and WebSocket upgrades.

| File | What it is |
|---|---|
| `server.js` | The sample, with `node:http` only. Read this one; every step says why it is there. |
| `server-express.js` | The same server for Express 5. Its header lists what differs. |
| `relay.example.toml` | The relay's configuration, every field explained. |
| `package.json`, `package-lock.json` | The lock pins Express's tree. It does not list `@agentuplink/relay-napi` yet, because that package is installed from a tarball until it is published. |

Supported: macOS (arm64, x64) and Linux with glibc 2.28 or later (x64,
arm64), Node 20 or later. The relay does not run on Windows or on Alpine
(musl).

The reference for everything here is [docs/embedding.md](../../docs/embedding.md).

## What has to exist first

An embedded relay always runs in cluster mode, also when you run one
instance, so it needs what a relay cluster needs. None of it is created by
this sample:

1. **Redis reached over TLS** (`rediss://`), shared by every instance, with a
   provisioned catalog: `tunnel-relay activate-first-incarnation`, then
   `tunnel-relay provision-catalog` ([docs/operator.md](../../docs/operator.md)).
   The catalog is where users, devices, services and grants live.
2. **A device certificate authority.** Devices hold certificates it issued;
   the relay checks a device's proof of its key against it
   (`device_tls_client_ca`).
3. **A peer certificate authority**, and one peer certificate and key per
   instance, for the private UDP listener instances reach each other on.
4. **`tunnel-authority serve`** running somewhere every instance can reach:
   it signs the list of approved instances and answers their checkpoints
   ([docs/authority.md](../../docs/authority.md)). Every instance's `node_id`,
   peer address and peer key must be in its inventory.
5. **`tunnel-relay initialize --config relay.toml`**, once per instance,
   which creates that instance's membership state file. The relay refuses to
   start without it.
6. **The consumer token key**: an RSA key your server signs with, and a JWKS
   file with its public half for the relay (below).

Steps 1, 4 and 5 use the `tunnel-relay` and `tunnel-authority` executables.
They are not part of the npm package; they come from this repository's
release archives or `cargo build --release -p tunnel-relay -p tunnel-authority`.

## Install

The package is not on the npm registry yet. Install the tarball you were
given:

```sh
npm install ./agentuplink-relay-napi-0.1.0.tgz
```

That also installs Express from the lock file; `server.js` does not use it.
The package has no install script and no dependencies, and loads only the
native library inside itself.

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
| `METRICS_PORT` | Port on `127.0.0.1` the relay's metrics are served on. Default `9464`. |
| `RELAY_CONFIG` | Path of the relay's TOML file. Default `relay.toml` in the working directory. |
| `CONSUMER_JWT_KEY` | Path of the RSA private key (PEM) consumer tokens are signed with. |
| `CONSUMER_JWT_KID` | The key id the JWKS file gives that key (`host-app-1` above). |
| `CONSUMER_JWT_ISSUER` | Must equal `oidc_issuer` in `relay.toml`, character for character. |
| `CONSUMER_JWT_AUDIENCE` | Must be one of `oidc_audience` in `relay.toml`. |
| `DEMO_USERS` | The stub login's users, as JSON: `{"alice":{"sub":"<user name in the catalog>","tenant_id":"<tenant UUID>","scope":"echo:invoke"}}`. |
| `RELAY_LOGS` | `1` prints the relay's own log on stderr as JSON lines; `RUST_LOG` (`info`, `debug`) filters it. |

Relative paths inside `relay.toml` are resolved from the working directory of
the Node process, not from the file.

## Run

```sh
CONSUMER_JWT_KEY=consumer-jwt-key.pem CONSUMER_JWT_KID=host-app-1 \
CONSUMER_JWT_ISSUER=https://app.example.com/ CONSUMER_JWT_AUDIENCE=agent-tunnel \
DEMO_USERS='{"alice":{"sub":"alice","tenant_id":"<tenant UUID>","scope":"echo:invoke"}}' \
RELAY_LOGS=1 node server.js          # or: node server-express.js
```

It logs one JSON line per step: `listening`, then `relay_ready`. For up to
about 20 s after a restart it logs `relay_waiting_for_membership` first; that
is normal (see `startRelay` in `server.js`).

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
  from `req`; a body that `express.json()` already read reaches it empty.
- **Hand over three things:** plain requests under the prefix, the `upgrade`
  event for paths under the prefix, and (only for MCP) the public path
  `/.well-known/oauth-protected-resource/tunnel/...`.
- **The prefix is written once,** in `[embedded].path_prefix` of
  `relay.toml`. The running relay gives it back as `relay.pathPrefix`, and
  the metadata path as `relay.wellKnownPath`; the sample routes on those.
- **Device sockets get no login.** `/tunnel/v1/tunnel/control` and
  `/tunnel/v1/tunnel/data` are authenticated by the relay itself. Everything
  else under the prefix is a consumer call: authenticate it your way, then
  replace the caller's credentials with the 60 s token the relay accepts.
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
`scripts/napi-samples-verify.sh`, which runs both servers unmodified from an
installed tarball; [examples/README.md](../README.md) says how to run it and
what it proves.
