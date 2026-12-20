# @agentuplink/sdk

The Node 22+ SDK covers the three Agent Uplink roles.
This package is version `0.1.0` and is not a native addon. The native role
packages remain optional:

- `@agentuplink/sdk/exit-node` lazily wraps `@agentuplink/client-napi`.
- `@agentuplink/sdk/relay` lazily wraps `@agentuplink/relay-napi`.
- `@agentuplink/sdk` and `@agentuplink/sdk/client` contain only the HTTPS
  consumer client and Node built-ins.

Nothing is downloaded at install time. No native package is loaded merely by
requiring the SDK. No credentials are written to disk or included in errors.

## HTTP proxy client

`createRelayClient` is for a standalone relay listener serving the dedicated
`http-proxy-v1` profile. It is not the embedded relay listener from
`@agentuplink/relay-napi`, which deliberately does not serve that profile.

```js
const { createRelayClient } = require('@agentuplink/sdk')

const relay = createRelayClient({
  origin: 'https://relay.example.test:8443',
  token: async () => obtainCurrentAccessToken(),
  ca: operatorCaPem, // optional PEM string or Uint8Array
  timeoutMs: 30_000,
})

const answer = await relay.call({
  exitNodeId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
  path: '/echo?detail=1',
  method: 'POST',
  headers: { 'content-type': 'application/octet-stream' },
  body: Buffer.from('hello'),
  workloadToken: 'application-token', // optional X-Authorization credential
})
console.log(answer.status, answer.body)
```

Use `exitNodeGroupId` instead of `exitNodeId` for an active-active group, never
both. `serviceId` and the selected node/group are canonical UUIDs. The access
token provider is called once for each call and its return value becomes the
relay `Authorization: Bearer ...` header. `workloadToken` is separate and is
sent only as `X-Authorization: Bearer ...`.

The client accepts only the `http-proxy-v1` request header allowlist, rejects
caller-supplied routing, authorization, cookie, host, hop-by-hop and proxy
headers, and creates `Content-Length` itself. It accepts bounded byte bodies
up to 1 MiB and collects responses up to 16 MiB. It does not follow redirects,
use an HTTP proxy, replay a body, or retry an exchange. The origin is a fixed
HTTPS origin with TLS 1.3 and Node certificate verification. A DNS name is verified for
that name; an IP origin is verified through its IP SAN. A supplied `ca` replaces
Node’s default roots for this client. Verification always remains enabled.

`path` is an origin-form path and is sent byte-for-byte, including its query.
It cannot be an absolute URL, authority target, fragment, backslash or encoded
separator. Each call has one bounded deadline covering DNS, TLS, upload and
download. A `RelayClientError` has a stable `code`; transport errors after the
request may have `uncertain: true`, meaning the origin may have applied a side
effect. The SDK never retries such an error. Callers decide whether a fresh
attempt is safe.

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

## Scoped protocol transports

The SDK does not implement ACP, MCP, or 9P. It exposes typed, fixed-origin
transport boundaries that can be supplied to a real protocol SDK without
guessing a service, device, credential or path.

```js
const acp = relay.acp({
  deviceId: '33333333-3333-4333-8333-333333333333',
  serviceId: '88888888-8888-4888-8888-888888888888',
})
const response = await acp.request({ method: 'POST', body: jsonBytes })
```

ACP and computer endpoints use the active routes
`/v1/devices/{device_id}/services/{service_id}/http/acp` and
`/v1/devices/{device_id}/services/{service_id}/http/computer`. MCP requires
the operator's explicit exported HTTP path through `relay.mcp({ deviceId,
serviceId, path })`; the SDK does not invent `/mcp` or claim MCP conformance.
Each scoped endpoint also has a fixed-origin `fetch` adapter for a real SDK.

`relay.filesystem({ deviceId, serviceId })` provides the authenticated
descriptor request plus the HTTPS and WSS endpoint URLs. It intentionally does
not implement the 9P2000.L WebSocket protocol or pretend that a URL alone is a
Files SDK client. Use the repository's reviewed filesystem client and adapter
for that protocol.

Use Node 26 with an OpenSSL 3.5 or newer build to test ML-DSA-65
certificates. On the public caller connection the SDK uses the runtime's
default TLS 1.3 groups. Pass `requireHybrid: true` to `createRelayClient` to
allow only `X25519MLKEM768`. An unsupported server or runtime then fails the
request. The group controls key exchange independently of the certificate.

## Exit node

Run this in a trusted worker. Your application supplies `issueAndRegister`,
which sends only the CSR to the issuer and returns the registered certificate.

```js
const { startExitNode, createExitNodeCsr } = require('@agentuplink/sdk/exit-node')

const { privateKeyPem, csrPem } = createExitNodeCsr(deviceId)
const certificatePem = await issueAndRegister(csrPem)
const exitNode = startExitNode({ profileToml, certificatePem, privateKeyPem, serverCaPem }, event => {
  // identifiers, phases and counters; do not log credential inputs
  if (event.type === 'ready') console.log('ready')
})
await exitNode.wait()
```

`startClient` and `createDeviceCsr` are compatibility aliases. If the optional
native package is absent, invocation fails with `NATIVE_CLIENT_UNAVAILABLE`.
For rotation, call `exitNode.preflightCredentials(nextOptions)` with the new
pair in the same trusted worker. The native check is synchronous and leaves
the running client unchanged. If it succeeds, stop the old client, start
the new one and wait for its `ready` event before reporting success.

## Embedded relay

```js
const { EmbeddedRelay, startRelay } = require('@agentuplink/sdk/relay')
const relay = await startRelay('./relay.toml')
server.on('request', (req, res) => relay.handleRequest(req, res))
server.on('upgrade', (req, socket, head) => relay.handleUpgrade(req, socket, head))
```

`EmbeddedRelay.start` is also available. The wrapper re-exports the handler,
readiness, metrics, credential-operation, peer-key reload and shutdown
surfaces of `@agentuplink/relay-napi`. If that optional package is absent,
invocation fails with `NATIVE_RELAY_UNAVAILABLE`.

## Packaging and tests

Download `agentuplink-sdk` from the matching CI run, verify `SHA256SUMS`
in the extracted folder with `shasum -a 256 -c SHA256SUMS`, then run
`npm install --ignore-scripts ./agentuplink-sdk-0.1.0.tgz`. Install the
corresponding native package separately for each embedded role. The caller
has no runtime dependencies. The tarball can also be built in this directory.

```sh
npm test
npm pack --dry-run
```

The tests require Node 26 and OpenSSL 3.5 or newer. They use a synthetic ML-DSA-65 certificate
and a loopback HTTPS server. They cover exact path/query preservation,
authentication separation, redirect refusal, bounded bodies, cancellation,
optional native loading, endpoint paths and the packed file list.
