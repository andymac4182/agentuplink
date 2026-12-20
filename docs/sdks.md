# Use the SDKs

Agent Uplink has separate calling-client, exit-node and relay boundaries rather
than one universal SDK. Use `tunnel-caller` or `@agentuplink/sdk` when an
application calls a granted service, `tunnel-exit-node` when a host owns the
outbound tunnel, and the relay binary or optional native relay binding when a
Node service owns the public listener.

This page is written for a company deployment with exit-node hosts and server
workloads. It describes the current checkout and the release artifacts
it can produce. It does not imply that an npm package, a hosted relay or an
external identity provider is already available to your company.

## Choose a role

| Company role | Recommended boundary | What it does | Current distribution status |
| --- | --- | --- | --- |
| Exit-node host | `tunnel-exit-node`, or `@agentuplink/sdk/exit-node` in a Node/Electron utility process | Opens the outbound control and data connections and serves only the fixed local exports | Rust release archive or source build. The optional native binding is installed from a matching local tarball until npm publication. |
| Company-owned relay | `tunnel-relay` | Owns the consumer and exit-node listeners, OIDC checks, Redis catalog and relay-to-relay path | Rust release archive or source build. Cluster and private HTTP/3 configuration are still a private-alpha deployment concern. |
| Existing Node web server | `@agentuplink/sdk/relay` | Embeds a relay behind the Node server and TLS terminator; Node owns the public listener | The wrapper lazily loads optional `@agentuplink/relay-napi`, installed from a matching local tarball until npm publication. |
| Calling application | `tunnel-caller`, HTTPS, or local `@agentuplink/sdk` | Sends a short-lived caller token and one exact exit-node/service selection | `tunnel-caller` is a workspace crate. The dependency-free Node SDK is in `packages/sdk` and is not published. |

An exit node is the enrolled host process. A calling client is the application
acting for an authorized user. For the dedicated `http-proxy-v1` profile it can
select an exit node or active-active group; protocol-specific transports use a
device. The calling client never chooses an upstream host: the exit node's
local configuration owns that destination.

## Rust on exit nodes and calling services

The Rust path is the least surprising choice for a fleet service or an exit-node
host. Build or install the `tunnel-exit-node` binary, place its certificate,
private key and server trust bundle in the operator-managed secret store, and
run its fixed profile. The same binary works on a desktop, a server or another
approved host; only the fixed local export changes.

For a source build, the pinned workspace toolchain and lockfile are required:

```sh
cargo build --release --locked \
  -p tunnel-caller -p tunnel-exit-node -p tunnel-relay \
  -p tunnel-authority -p tunnel-deadman
```

The [releases page](https://github.com/andymac4182/agentuplink/releases) carries
development pre-releases and platform archives when a matching build exists.
Those archives are not a production signing or notarisation claim. Verify the
published checksum and provenance policy before placing one in a company image.

Validate the paired HTTP proxy and CloudFront configuration templates before
starting the processes. These commands only check the documents. Replace
example values before serving traffic.

```sh
cargo run --locked -p tunnel-exit-node -- config check --config examples/http-proxy-client.toml
cargo run --locked -p tunnel-relay -- check-serve-config \
  --config examples/cloudfront-relay.toml
```

The [reusable-crate guide](reusable-crates.md) is for Rust programs that need a
smaller boundary. `tunnel-caller` is the bounded HTTPS caller for the dedicated
`http-proxy-v1` profile; `tunnel-identity` handles certificate roles and
signing; `tunnel-http-forward` handles the typed HTTP profile; and
`tunnel-fs-core` plus `tunnel-fs-ninep` handle filesystem records and codecs.
These libraries do not grant access or turn an arbitrary URL into a tunnel
call. The caller still owns identity, catalog authorization, cancellation and
bounded I/O.

### Rust calling client

Add the workspace crate to the Rust service that acts for an authorized caller.
`Caller::call` injects `X-Exit-Node-ID` or `X-Exit-Node-Group-ID` plus
`X-Service-ID`; do not add those routing headers with `CallRequest::with_header`.
The group variant is for the dedicated `http-proxy-v1` profile only. Protocol
routes such as MCP and filesystem use a specific device and their own client.

```rust
use bytes::Bytes;
use tunnel_caller::{CallRequest, Caller, CallerConfig, Origin, Target, Trust};
use uuid::Uuid;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let caller = Caller::new(
        Origin::https("https://relay.example.test:8443")?,
        CallerConfig {
            trust: Trust::CustomPem(std::fs::read("relay-ca.pem")?),
            require_hybrid: true, // strict direct profile
            ..CallerConfig::default()
        },
    )?;
    let device_id = Uuid::parse_str("33333333-3333-4333-8333-333333333333")?;
    let service_id = Uuid::parse_str("88888888-8888-4888-8888-888888888888")?;
    let target = Target::ExitNode(device_id); // direct HTTP target
    // let target = Target::Group(group_id); // active-active HTTP only
    let request = CallRequest::post("/status?detail=1")?
        .with_header("accept", "application/json")?
        .with_header("content-type", "application/octet-stream")?
        .with_bearer_token(&std::env::var("AGENT_UPLINK_TOKEN")?)?
        // Optional: use only when the service capability enables it.
        .with_workload_authorization("Bearer synthetic-workload-token")?
        .with_body(Bytes::from_static(b"synthetic request"));
    let response = caller
        .call(target, service_id, request)
        .await?;
    println!("status={}", response.status());
    Ok(())
}
```

For active-active HTTP routing, replace `Target::ExitNode(device_id)` with
`Target::Group(group_id)` and keep the same service UUID. Each group member
still needs its own exact tenant-scoped grant. `CallerConfig` bounds the body,
response and complete operation deadline; `Trust::CustomPem` is the private
relay CA, not a way to disable TLS verification. A transport error can leave a
side effect uncertain, so `tunnel-caller` never retries it.

`require_hybrid: true` is the strict direct-profile setting: the caller offers
only the TLS 1.3 `X25519MLKEM768` key-exchange group and fails before HTTP if the
relay cannot use it. The default `false` keeps classical groups available while
the AWS-LC provider prefers hybrid exchange. This setting controls key exchange
only; it does not require an ML-DSA-65 certificate or certificate signature.
Certificate public-key and chain-signature policy is a separate identity and
trust decision. Check the negotiated group and certificate signature separately.

#### Reuse a connection for repeated HTTP requests

`Caller::call` opens a fresh HTTPS connection for each HTTP/1.1 request.
For a service making many requests to one relay, start with a single
HTTP/2 connection. Share clones within the same application and trust
scope. Keep separate callers for separate tenants. Given the `caller`,
`target` and `service_id` above, the repeated-call path looks like this.

```rust
let session = caller.connect_http2().await?;
for path in ["/status", "/status?detail=1"] {
    let request = CallRequest::get(path)?
        .with_bearer_token(&std::env::var("AGENT_UPLINK_TOKEN")?)?;
    let response = session.call(target, service_id, request).await?;
    println!("status={}", response.status());
}
```

Each call supplies its own token, optional workload credential, exit or
group, and service. The relay still checks the caller and grant on every
request. One session can carry different requests at the same time.
This changes only the caller-to-relay leg. The exit still keeps one
control socket and one data socket in steady state.

For overlapping bulk transfers, replace the setup line with
`let session = caller.connect_http2_pool(3).await?;` and share its
clones among workers. A pool can have 1–16 connections. Try one, three
and six with the same application concurrency. Each connection has its
own HTTP/2 flow control and consumes a slot on the relay listener.
[Compare the measured trade-offs](production-readiness.md#how-many-http2-connections-should-a-caller-open)
before increasing the count. A larger pool does not change the relay's
per-stream authorization, exit selection, tunnel credit or replay bounds.
When downloads slow interactive work, [test one connection reserved
for small calls](production-readiness.md#should-small-requests-share-connections-with-large-transfers).
Use a separate pool for transfers and bound total admission in your
application. The same split reduced upload throughput in some tests.

* **Capacity.** All connections and clones share 16 call slots in total.
  `Http2CallError::Busy` means
  the SDK declined the call before dispatch. Bound application concurrency
  and leave room for the request and collected response of every active
  call. The HTTP/2 receive windows are 5 MiB per stream and 16 MiB per
  connection. They control flow separately from the configured body limits
  and [tunnel credit](http-load.md#measure-larger-http-windows).
* **Connection lifetime.** The HTTPS listener must negotiate `h2` through
  ALPN. All connections open in parallel under one `CallerConfig::timeout`.
  If any attempt fails, setup releases the rest. Each subsequent call has
  its own deadline. The caller rotates through connections, skipping
  known closures before dispatch. There is no fallback or automatic
  reconnect. Use `session.active_connections()` to monitor the remaining
  count. Open a replacement pool for future calls after a disconnect or
  a trust change. Let existing calls finish and drop all old clones.
* **Uncertain outcomes.** A timeout, disconnect or dropped future after
  dispatch can leave the service outcome unknown. Check the operation at
  the destination before deciding whether to submit it again. The SDK
  never replays a request.

### One exit node per identity

Give each exit-node host its own device UUID, certificate and private key.
For active-active service hosts, register the same service UUID separately on
each exit node and use one shared `exit_node_group_id`. The grants remain exact
tenant, principal, exit-node and service records. A group is a routing choice,
not a wildcard grant. An HTTP proxy request selects either:

```text
X-Exit-Node-ID: 33333333-3333-4333-8333-333333333333
X-Service-ID:  88888888-8888-4888-8888-888888888888
```

or:

```text
X-Exit-Node-Group-ID: 77777777-7777-4777-8777-777777777777
X-Service-ID:         88888888-8888-4888-8888-888888888888
```

The relay consumes these selectors before the fixed origin request. It never
trusts a tenant or user identity supplied in a routing header.

## Node and Electron exit nodes

Use `@agentuplink/sdk/exit-node` when a Node service or Electron application
must own the exit-node lifecycle. It is a dependency-free wrapper until the
role is started, then it lazily loads the optional native
`@agentuplink/client-napi` binding. In Electron, start it in a
`utilityProcess`, not the browser window or Electron main process, and unpack
the native `.node` file from an asar archive. A server-side Node process can
use the same boundary; a Rust binary is usually simpler for a headless host.
The `@agentuplink/sdk` package itself requires Node 22 or later; the optional
native binding has its own release compatibility matrix.

The wrapper exposes `startExitNode` and `createExitNodeCsr`. Your application
provides `issueAndRegister` to get a matching certificate from the issuer
and confirm registration with the relay.

```js
const {
  startExitNode,
  createExitNodeCsr,
} = require('@agentuplink/sdk/exit-node')

const { privateKeyPem, csrPem } = createExitNodeCsr(deviceId)
const certificatePem = await issueAndRegister(csrPem)
const exitNode = startExitNode(
  { profileToml, certificatePem, privateKeyPem, serverCaPem },
  event => {
    if (event.type === 'ready') console.log('exit node ready')
  },
)

process.on('SIGTERM', () => exitNode.stop())
await exitNode.wait()
```

`startClient` and `createDeviceCsr` remain compatibility aliases in the
subpath, and existing applications may continue to call those names from the
optional `@agentuplink/client-napi` package. The SDK wrapper reports
`NATIVE_CLIENT_UNAVAILABLE` if that optional binding is not installed. Keep
private keys and issued certificates outside the repository. Before stopping
the old process, call `exitNode.preflightCredentials(nextOptions)` in the
trusted worker to check the proposed credential pair locally. A thrown
error leaves the old process running. On success, stop and join the old
client, start its replacement and wait for a fresh `ready` event to confirm
admission. See the [device credential lifecycle
reference](embedding.md#device-credential-renewal).

## Standalone and embedded relays

### Standalone Rust relay

Run `tunnel-relay` when the company wants the relay to own its public HTTPS
listener and its mTLS exit-node listener. It needs the Redis TLS catalog, OIDC
issuer/audience/JWKS, relay and device trust material, and the operator's
cluster configuration. Redis is the authoritative catalog and coordination
store. The [operator guide](operator.md), [cluster guide](cluster.md) and
[CloudFront guide](cloudfront.md) define the certificate roles and deployment
order.

The dedicated `http-proxy-v1` consumer listener is a standalone-relay feature.
It authenticates a caller, selects an exit node and service, and forwards the
allowlisted request to the exit node's fixed origin. CloudFront is a device
connection path, not a general consumer proxy.

### Relay inside Node

Use `@agentuplink/sdk/relay` when the public HTTP server, login session and
load-balancer integration already belong to a Node service. It lazily wraps the
optional `@agentuplink/relay-napi` binding; the addon opens no public listener.
Your Node server passes authenticated requests and WebSocket upgrades to the
relay, and every Node instance is a cluster member with its own private peer
identity and the shared Redis TLS configuration.
The dependency-free wrapper itself requires Node 22 or later.

```js
const http = require('node:http')
const { startRelay } = require('@agentuplink/sdk/relay')

const relay = await startRelay('/etc/agentuplink/relay.toml')
const server = http.createServer((request, response) =>
  relay.handleRequest(request, response),
)
server.on('upgrade', (request, socket, head) =>
  relay.handleUpgrade(request, socket, head),
)
server.listen(8080)
process.on('SIGTERM', async () => {
  server.close()
  await relay.shutdown()
})
```

Terminate public TLS before Node, remove the caller's credentials, and have the
host supply the short-lived relay token as described in [embedding](embedding.md).
Do not put the relay in a browser route. The embedded listener intentionally
does not serve `http-proxy-v1` on its shared listener; use a dedicated standalone
relay listener for that profile. The Node wrapper also requires cluster mode,
private peer connectivity and Redis TLS. It is not a single-process shortcut
around catalog or ownership checks.

The native relay package supports Node 20 or later on macOS and Linux glibc, not
Windows or musl Linux. Install `@agentuplink/relay-napi` from a matching local
tarball or source build until npm publication. `EmbeddedRelay.start` remains
available through the wrapper for applications that prefer the class form, and
`startRelay` is its concise compatibility factory. The embedded listener does
not serve the dedicated `http-proxy-v1` profile, so grouped consumer calls must
use a standalone `tunnel-relay` HTTP listener.

## Calling examples

These examples use synthetic UUIDs and placeholder tokens. Store real tokens in
the caller's secret manager or token provider. Never commit a token, private
key, certificate chain or unredacted request body.

### HTTPS wire contract with curl

Use Bash and curl with OpenSSL 3.5 or newer. Replace the relay hostname
and catalog IDs before pasting this block. Enter the caller token at the
hidden prompt. The command sends the header through standard input and
requires hybrid TLS 1.3 to the relay.

```bash
(
  set +ax
  set -euo pipefail
  unset TOKEN
  read -rs -p 'Short-lived caller token > ' TOKEN
  printf '\n'
  curl -q --proto '=https' --tlsv1.3 --curves X25519MLKEM768 \
    --max-time 30 \
    -H 'X-Exit-Node-ID: 33333333-3333-4333-8333-333333333333' \
    -H 'X-Service-ID: 88888888-8888-4888-8888-888888888888' \
    'https://relay.example.test:8443/status?detail=1' \
    --header @- <<HEADERS
Authorization: Bearer $TOKEN
HEADERS
)
```

The access token must satisfy the configured issuer, audience, expiry and
`http:invoke` scope and the exact Redis grant. The relay strips it before the
fixed origin request. A group call replaces the first header with
`X-Exit-Node-Group-ID`; it does not send both selectors. The proxy preserves
the origin-form path and query, follows no redirects, and does not automatically
retry a request whose outcome is ambiguous.

### Node calling client for a fixed HTTP service

The new dependency-free package exposes the same boundary without loading a
native addon:

```js
const { createRelayClient } = require('@agentuplink/sdk')

const relay = createRelayClient({
  origin: 'https://relay.example.test:8443',
  token: () => getCurrentAccessToken(),
  ca: operatorCaPem,
  requireHybrid: true, // strict direct profile; omit for preference mode
  timeoutMs: 30_000,
})

const response = await relay.call({
  exitNodeId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
  path: '/status?detail=1',
  method: 'GET',
})
```

Use `exitNodeGroupId` instead of `exitNodeId` for active-active routing on this
dedicated standalone `http-proxy-v1` listener; never send both selectors. The
token provider is called once per call and becomes the relay `Authorization`
header. An optional `workloadToken` is a separate
`X-Authorization: Bearer ...` credential, only when the catalog capability and
caller opt in. The package rejects caller-supplied routing and sensitive
headers, fixes the origin to HTTPS, bounds request and response bodies, follows
no redirects and never retries. A transport error marked `uncertain` means the
origin may have applied a side effect; the application must decide whether a
new call is safe.

### Reuse Node HTTPS connections

For repeated calls to a standalone HTTP proxy, keep one pool per
application and trust context. The example uses the `relay` client above.

```js
const { createRelayCallPool } = require('@agentuplink/sdk')
const pool = createRelayCallPool(relay, 3)
const target = {
  exitNodeGroupId: '77777777-7777-4777-8777-777777777777',
  serviceId: '88888888-8888-4888-8888-888888888888',
}

try {
  for (const path of ['/status', '/status?detail=1']) {
    const response = await pool.call({ ...target, path })
    console.log(response.status)
  }
} finally {
  pool.close()
}
```

The limit of 1–16 covers concurrent calls, including token acquisition,
and caps HTTP/1.1 sockets. Connections open as needed. The pool asks for
a current token on every valid call and keeps the client's origin, CA,
TLS settings, deadline and body limits. Set a timeout in the token
provider itself. The HTTP deadline starts after it returns.

`POOL_BUSY` and `POOL_CLOSED` reject a call before token acquisition
or dispatch. `close()` stops admission immediately and releases sockets
when admitted calls finish. The pool never replays a request, including
after a disconnect. Treat `uncertain` errors as potentially applied.
Plain `relay.call()` and scoped protocol requests still open fresh
connections. This pool affects only the caller-to-relay leg.
See the [paired HTTP/1.1 measurements](production-readiness.md#how-much-does-node-keep-alive-save)
for the effect on serial and concurrent traffic.

The package declares Node 22 or later, but the current ML-DSA-65 and strict
hybrid verification path is tested with Node 26 and an OpenSSL 3.5-or-newer
build. `requireHybrid: true` offers only `X25519MLKEM768`; the default `false`
uses Node's TLS 1.3 groups and retains classical interoperability. It controls
key exchange independently of the relay certificate's public key and chain
signature, so an ML-DSA-65 certificate does not by itself prove that the
session used hybrid exchange.

The same client is available from `@agentuplink/sdk/client`; the
`@agentuplink/sdk/exit-node` and `@agentuplink/sdk/relay` subpaths are the
optional native-role wrappers described above. The package is present at
`packages/sdk` in the current checkout, has no runtime dependency, and is not
published. Run its local tests before using it:

```sh
cd packages/sdk
npm test
```

### Verify and install the packaged SDK

The reproducible packaging check is
[`scripts/sdk-pack-verify.sh`](../scripts/sdk-pack-verify.sh). From a checkout,
install the locked TypeScript toolchain it uses, then build a disposable
artifact directory:

```sh
(cd packages/client && npm ci --ignore-scripts)
bash scripts/sdk-pack-verify.sh "$PWD/dist/role-sdk"
(cd dist/role-sdk && shasum -a 256 -c SHA256SUMS)
```

The script runs the SDK tests, packs with install scripts disabled, installs
the tarball into a fresh consumer, type-checks all four export paths, loads the
exports, and writes `SHA256SUMS`. The `role-sdk` CI job uploads the same
directory as the `agentuplink-sdk` artifact. Download that artifact from the
matching CI run, verify it before installation, and install the exact tarball
into the company application:

```sh
gh run download RUN_ID -R andymac4182/agentuplink -n agentuplink-sdk -D role-sdk
(cd role-sdk && shasum -a 256 -c SHA256SUMS)
npm install --save-exact --ignore-scripts \
  ./role-sdk/agentuplink-sdk-0.1.0.tgz
```

This is a verified local/CI artifact, not a claim that the package is already
available from the public npm registry. Install matching optional native role
packages separately and verify their own tarballs.

### Protocol-specific transports

Do not treat ACP, MCP or 9P as generic HTTP proxy calls. Use the protocol's own
client and the exact service route. The local Node SDK supplies fixed-origin
transport adapters, not protocol implementations:

```js
const acp = relay.acp({
  deviceId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
})
const acpUrl = acp.url // pass to an HTTP/2-capable ACP client

const mcp = relay.mcp({
  deviceId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
  path: '/mcp', // the operator's explicitly configured HTTP export
})
```

These scoped helpers are device-specific; they do not accept an exit-node group
selector. The current ACP route is
`/v1/devices/{device_id}/services/{service_id}/http/acp` and requires an
HTTP/2-capable consumer. The SDK's generic `request` and `fetch` adapters use
HTTP/1.1 and do not implement ACP; use `acp.url` with the protocol client's
HTTP/2 transport. The computer-use route is the corresponding `/http/computer`
path and remains for a dedicated disposable VM only. MCP uses
`/v1/devices/{device_id}/services/{service_id}/http{export-path}`, where
`export-path` is the operator-configured path beginning with `/`; the SDK never
guesses `/mcp` for you. For files, use
`/v1/devices/{device_id}/services/{service_id}/fs` for the authenticated
descriptor and then the reviewed `agent-tunnel.9p.v1` WebSocket client from
`packages/client`. The SDK exposes the descriptor and WebSocket URLs but does
not implement 9P.

## Rollout boundaries

Keep these deployment facts visible in an internal runbook:

- Each tenant, user, exit node, service and grant is a separate catalog record.
  Reuse of a service UUID across an active-active group does not merge grants.
- Device private keys and OIDC signing material stay in the operator's secret
  store. Diagnostics expose identifiers, phases and counters, never tokens or
  payloads.
- A relay is trusted with traffic. The tunnel does not claim end-to-end
  encryption through an untrusted relay.
- The repository's local tests and pre-release checks are evidence for the
  checked-out revision only. They are not a hosted availability, issuer,
  Redis-durability or company acceptance result. Re-run the locked Rust checks,
  native package checks and a synthetic Redis/TLS/OIDC deployment in the target
  environment before rollout.
- The public npm package names and native archives are release interfaces, not a
  promise that the current checkout is installable from the public registry.
  Pin matching artifacts and record their checksums when creating a company
  image.

For the complete certificate, Redis, cluster and shutdown contract, continue to
the [embedding guide](embedding-guide.md), [operator guide](operator.md) and
[HTTP proxy guide](http-proxy.md).
