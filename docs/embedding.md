# Embedding the relay in Node and the client in Electron

Rust hosts can also use [caller verification](caller-authentication.md),
[ingress policy](embedded-ingress-policy.md) and [fixed HTTP mounts](embedded-http-mounts.md).
The [gateway client options](exit-gateway.md) let an exit present a separate
viewer identity while keeping its device proof. These Rust APIs do not
change the Node addon's default authentication.

Status: the E1 task rows in [tasks.md](tasks.md) say what is implemented,
verified and still open. Dated run identifiers in this document are historical
evidence and do not imply current hosted verification. The current checkout is
pinned to Rust 1.100.1. This document is the **reference** for the two addons'
behaviour. For the path from nothing to a working deployment (prerequisites, a
complete configuration, cluster setup, load balancer, Electron packaging and
signing, troubleshooting, known limits) read the [integration guide](embedding-guide.md).
Nothing here changes the standalone `tunnel-relay` and `tunnel-exit-node`
executables or the mTLS device listener.

Two native addons, built with napi-rs, carry the existing Rust code into a host process. They hold no protocol logic.

| Addon | Crate | What it runs |
|---|---|---|
| `relay-napi` | `crates/relay-napi` | A cluster relay with no public listener, served by your Node web server |
| `client-napi` | `crates/client-napi` | The supervised client (reconnect, backoff, rotation), dialling out by itself |

Rust exit owners that need a short-lived gateway or staff credential can use
the opt-in callback or owner-only broker file described in
[gateway-credentials.md](gateway-credentials.md). The gateway credential is
scoped to the device WSS routes and is independent of the device mTLS or
key-proof identity and the relay's data attachment ticket.

For a gateway that requests its own client certificate, the CLI and Rust
exit can use [a separate viewer pair](gateway-credentials.md#separate-viewer-certificate).
The Node client takes its device key in memory and rejects both file-based
options, `[viewer_mtls]` and `gateway_credential_file`. The embedded Node
relay needs no viewer key or chain.

## The deployment this is for

- Your Node server owns the public HTTP server and its routes. The relay opens **no** public listener; Node forwards tunnel traffic into it.
- TLS is terminated before Node (a load balancer). **No client certificate reaches Node or the relay**, so devices prove their key in protocol ([protocol.md](protocol.md#key-proof-in-protocol)).
- Several Node instances run behind the load balancer, so **every instance runs in cluster mode**: its own private UDP peer listener and peer certificate, signed membership, the checkpoint authority, and the shared Redis over TLS, exactly as [cluster.md](cluster.md) and [authority.md](authority.md) describe for the executable. A device's control and data sockets may land on different instances; the private HTTP/3 peer path joins them.
- The load balancer must allow WebSocket upgrades and must not buffer them. Its idle timeout must exceed 10 s: the relay sends a WebSocket Ping on every device control **and data** socket every 10 s, which is what keeps an idle device connected through it.

For end-user deployment, the Node relay, Redis primary, authority and public
HTTP server run on controlled server hosts. The enrolled desktop runs
`client-napi` inside Electron (or `tunnel-exit-node` directly), dials out, and
retains its private key locally; no server-side relay receives that key. Keep
computer-use and acceptance fixtures on a dedicated disposable VM, not an
operator's active desktop.

Direct device WebSocket/MASQUE and private peer TLS use AWS-LC, TLS 1.3,
strict ML-DSA-65 certificate-chain validation and the `X25519MLKEM768` hybrid
key exchange only. CloudFront viewer/origin passthrough is the explicit
classical-mTLS WebSocket/HTTP/1.1 compatibility exception; it is not the
direct-device or private-peer profile.

In this embedded deployment, the [exit node](../crates/tunnel-exit-node/src/credentials.rs)
proves possession of its ML-DSA-65 key inside each WebSocket. The separate
TLS 1.3 connection to your load balancer can use classical key exchange and
a classical server certificate. If you require hybrid key exchange, enforce
it at the load balancer and check the negotiated group on both sockets,
including after rotation. Protect the separate hop to Node as well. See the
[connection inventory](aws-pqc-compatibility.md#other-connections-to-account-for).

## Embedding the Rust relay

The `agentuplink-relay` registry package defaults to HTTP/2 for private peer
traffic. Embedded device connections can use WebSockets. Set both `cluster.peer_transport` and
`cluster.peer_accept` to include HTTP/2 on the peers this relay talks to.
Source builds can opt into HTTP/3 with the `tunnel-relay/http3` feature and
the workspace's vendor patches.

## Relay configuration

An embedded relay reads the same `ServeConfig` file as `tunnel-relay serve`, with an `[embedded]` table and without listener TLS material:

```toml
# ... oidc_*, redis_*, node_id, deployment_incarnation, [cluster], [recovery] as for serve ...
device_tls_client_ca = "device-ca.pem"   # strict ML-DSA-65 CA for device key proofs

[embedded]
relay_hostnames = ["app.example.com"]    # the public names devices dial; signed into every proof
path_prefix = "/tunnel"                  # optional: where your server mounts the relay
# Only if you serve MCP or ACP (http-forward): the request headers your load balancer,
# tracing and framework add.  See "Headers your infrastructure adds" below.
drop_request_headers = ["x-forwarded-for", "x-forwarded-proto", "x-request-id", "via", "forwarded", "traceparent", "tracestate"]
```

`[embedded]` requires `[cluster]`, refuses `device_tls_cert_chain`, `device_tls_private_key`, the `consumer_tls_*` paths and `metrics_bind` (an embedded relay opens no listener; see [Metrics](#metrics)), and `tunnel-relay serve` refuses a file that has it. `tunnel-relay check-serve-config` and `tunnel-relay initialize` accept it. `relay_hostnames` comes from configuration and never from a request's `Host` header.

An optional `[redis_cluster]` selects the same fixed catalog partition as
`serve` (see [Redis Cluster catalog partitions](redis-cluster.md)). The stock
`startup::start_embedded_with_credentials` path opens that profile from the
configuration. An embedder that supplies its own `SharedCatalog` to
`ServeConfig::start_embedded_with_peer` must open that catalog with
`startup::open_catalog` using the same configuration; the lower-level start
method does not choose or verify a Redis connection for the caller.

### Headers your infrastructure adds

An `http-forward` route (MCP, ACP, `computer-v1`) refuses a request that carries a header its profile does not list: `400` with `{"error":{"code":"HTTP_INVALID_HEAD","execution":"not_dispatched","header":"<name>"}}`, naming the first such header ([http-forwarding.md](http-forwarding.md), [mcp.md](mcp.md)). That is deliberate: nothing unlisted reaches a device, and a forwarded-identity header (`x-forwarded-*`, `forwarded`, `via`) can never be made to. Behind a load balancer every request has such headers, so **without configuration every MCP or ACP request through an embedded relay is refused that way**.

`drop_request_headers` is the explicit answer: the names listed are removed from every request, plain or upgrade, before any relay route sees it. When the key is absent the list is a built-in one (`x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-port`, `x-forwarded-host`, `forwarded`, `via`, `x-request-id`, `traceparent`, `tracestate`, `baggage`), so a relay behind a load balancer works without configuration; a list you write replaces it, and `[]` drops nothing. Nothing is dropped that is not in the list in force: a header that is neither listed here nor in the profile is still refused `400`, and the body's `header` field tells you which name to add.

- List what **your own** infrastructure adds, and only that: the load balancer's `x-forwarded-for`, `x-forwarded-proto`, `x-forwarded-port`, `x-forwarded-host`, `forwarded`, `via` and its request identifier (`x-request-id`, `x-amzn-trace-id`, `x-cloud-trace-context`, `cf-ray`, `fly-request-id`), W3C trace context (`traceparent`, `tracestate`, `baggage`), and whatever your framework's middleware sets. A dropped header reaches neither the relay nor the device; the relay never used any of them.
- At most 32 names, each 1 to 64 bytes of lower-case ASCII letters, digits, `-`, `_` or `.`, none repeated. Names only: there are no patterns or prefixes.
- **Refused at load** (`check-serve-config` and `EmbeddedRelay.start` both say so): `accept`, `authorization`, `connection`, `cookie`, `expect`, `host`, `keep-alive`, `last-event-id`, `origin`, `te`, `trailer`, `transfer-encoding`, `upgrade`, and any `content-*`, `mcp-*`, `acp-*`, `sec-websocket-*`, `proxy-*`, `tunnel-*` or `x-agent-tunnel-*` name. The relay reads these, a profile forwards them, or their refusal is itself a decision configuration must not undo.
- **Known limit: a browser is still refused.** `origin` cannot be listed. No `http-forward` endpoint is browser-capable ([mcp.md](mcp.md), M3-11), so a request that carries `Origin` is answered `400 HTTP_INVALID_HEAD` with `"header":"origin"` whatever is configured. If your own proxy adds `Origin` to server-to-server requests, remove it there.

### Limits

- **Device sockets.** After key proof, sockets share `2 × max_devices` steady slots plus eight slots reserved for data on each ingress. Controls must leave eight slots free. The owner still permits just one temporary candidate per device and enforces the drain fences. Sockets still in their proof are bounded separately: 32 per relay instance, each for at most the 10 s proof deadline; one more `+keyproof` upgrade is refused `429 SOCKET_LIMIT` and the client retries with backoff. Unauthenticated sockets therefore cannot use up device capacity, but they can occupy those 32 slots: put a per-source connection limit on the load balancer or in your server, which see the client address; the relay does not ([protocol.md](protocol.md#key-proof-in-protocol)).
- **Connections in their HTTP phase.** `max_connections` (twice `listener_max_connections`) bounds, together, handed-in streams that have not been upgraded yet and plain requests in flight; an upgraded socket no longer counts, and the pending-proof and device socket limits above take over. A plain request holds its permit from `handleRequest` until its response is complete or its consumer is gone, so a consumer that does not read its response keeps one: your server's own timeouts (`server.requestTimeout`, `headersTimeout`, socket timeouts) are what end such a connection, as the relay's listener relies on its peer or its routes to. One more request or upgrade is answered `503` `CONNECTION_LIMIT` with `Retry-After: 1`, not queued.
- **What bounds each path.** A handed-in stream (upgrade): the connection permit until upgraded; the relay listener's request-head deadline, first-request deadline and 100-header limit, enforced by the relay's HTTP stack on the bytes you pass; one request per stream. A plain request: the same connection permit until the response is over; the same 100-header limit (more is answered `431`); no relay deadline, because the relay listener's deadlines all end when a request is dispatched and your server has already read the head, under its own limits. After dispatch, on either path and on the relay's own listeners alike, a request is bounded by the route that serves it.
- **Control message limit.** A device key proof may be up to 28 KiB, and it arrives on a socket whose message limit is the relay's control limit (`RelayLimits::max_control_bytes`, 32 KiB by default; not a `ServeConfig` key). An embedded relay started through the library with a control limit below 28 KiB is refused at startup with a message naming both numbers.

## Server: handing traffic to the relay

[embedding-guide.md section 12](embedding-guide.md#12-a-first-working-setup-on-one-machine) is a complete setup on one machine, from certificates to an answered echo, with every command, as run by hand on 2026-12-11.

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
- **The HTTP version is your server's.** The relay is told the version your server received the request in (`req.httpVersion`). A request from Node's `http2` compatibility API (`http2.createServer` or `createSecureServer` with a request handler) is passed as HTTP/2: its pseudo-headers are not passed as headers, `:authority` is given to the relay as `host` when the request has no `Host`, and the answer is written without HTTP/1 connection headers. **ACP needs this:** the `acp-http-v1` profile admits HTTP/2 consumers only ([acp.md](acp.md)), and the version that counts is the one on the connection into Node, not the one the client spoke to your load balancer. A load balancer that speaks HTTP/1.1 to its backends, or a host on `node:http`, gets `501` with `{"error":{"code":"HTTP_UNSUPPORTED_FEATURE","execution":"not_dispatched"}}` for every ACP request; serve ACP from an `http2` server the balancer reaches over HTTP/2 (h2c or TLS). MCP and every other route accept both versions. The installed `node:http` and Express samples each verify ACP rejection on HTTP/1.1 and successful `initialize` with a connection ID on a separate cleartext HTTP/2 listener. Check prompts, permission callbacks, streaming and cancellation through your deployment before enabling those operations.
- **Replacing the caller's credentials: the handlers' options.** `handleRequest(req, res, options)` and `handleUpgrade(req, socket, head, options)` take `{ headers: { name: value | [values] }, removeHeaders: [names] }` and apply it to the headers the relay is given: a header that is set replaces every header the caller sent under that name, in any case, and is appended once per value; `removeHeaders` removes by name, in any case. For an upgrade the change is made in the request head the wrapper writes to the relay. `req` is not modified, and **editing `req.headers` has no effect**, because the relay is given `req.rawHeaders`. This is how your server swaps its user's `authorization` and `cookie` for the token the relay accepts: `relay.handleRequest(req, res, { headers: { authorization: `Bearer ${token}` }, removeHeaders: ['cookie'] })`. Options that are not valid throw synchronously, before anything is forwarded: a `TypeError` with `code` `INVALID_OPTIONS` for an unknown key, a name that is not an HTTP token (so no pseudo-header), or a value that is not a string or contains CR, LF or NUL (so nothing can be injected into an upgrade's head). The message names the key and never the value. Tested against a stand-in that returns the headers its side received (`crates/relay-napi/test/forward-options.test.js`); both sample servers and the embedded gate's host use it.
- **The handlers do not reject for anything a client sends.** `handleRequest` and `handleUpgrade` return promises you need not catch: they settle when the exchange is over, whether it completed, the relay refused it, or the client went away. A request the relay's HTTP types cannot represent (a target, method or header that is not valid) is answered `400`, and one with more than 100 headers `431`, with code `BAD_REQUEST` and `Connection: close` by the addon; the relay never sees it. If the relay fails before answering, the client gets `502`; if it fails after the head was sent, the response is destroyed. Only a programming error (calling a handler with something that is not a request) throws.
- **Hop-by-hop headers stay on their own connection.** On a plain request, `Connection`, `Keep-Alive`, `Transfer-Encoding`, `Upgrade`, `TE`, `Trailer`, every `Proxy-*` header and any header `Connection` nominates are not forwarded to the relay, and the same headers in the relay's answer are not passed to your consumer: your server's connection with its client is its own. An upgrade is different: its request head is passed as received.
- **Mount the relay before anything that reads request bodies.** `handleRequest` streams the body from the request you pass. If a body parser (`express.json()` and the like) already read it to its end, there is nothing left to stream: the relay is given an **empty body**, not the parsed one, and answers accordingly. A body read only in part reaches the relay without the part already read. A request destroyed before its body ended is not forwarded; its response is destroyed.
- **`Expect: 100-continue` is answered by Node, not by the relay.** Node's HTTP server sends `100 Continue` itself before your request handler runs, so a client that waits for it starts its upload before the relay has seen the request; the relay's early refusal (`401`, `413`) then arrives as an early answer, below. To decide first, handle the server's `checkContinue` event yourself: answer there, or call `res.writeContinue()` and then `relay.handleRequest(req, res)`.
- **Early answers:** the relay may answer before it has read the request body (`401`, `413`). The answer is written whole, the rest of the body is read and discarded so the client's connection is not reset under it, and the relay's side is cancelled only when the client's request or response fails or closes.
- **Refused requests and upgrades:** a plain request or an upgrade over the HTTP-phase bound (twice `listener_max_connections`; there is no `[embedded]` key for it) is answered `503` with `Retry-After: 1` and the relay listener's `CONNECTION_LIMIT` body; a refused upgrade also carries `Connection: close` and its socket is closed. The addon logs it at `warn`, at most one line a second with the number refused since the last line.
- **A stopped relay:** `relay.stopped` is a promise that resolves, and never rejects, when the relay has stopped: `{ reason: 'shutdown' }` after your `shutdown()` (with `error` if that failed), or `{ reason: 'failed', error }` when the relay stopped itself because one of its tasks failed (the reason is also logged at `error`). A relay that stopped itself does not come back: take the instance out of rotation and exit so your process manager starts a new one. A relay that was never shut down is still running, and a pending `relay.stopped` keeps the process alive like any other pending work; after `shutdown()` has resolved, nothing of the addon does. From the moment it is stopping, plain requests and upgrades are answered `503` with code `RELAY_STOPPED` and `Retry-After: 1` without reaching the relay. What is still in flight when the relay has finished stopping ends with it: a request the relay had not answered is answered that `503`; a response still streaming is cut (the consumer's connection closes without the body's end, so it is not mistaken for a complete response); an upgraded socket is sent whatever the relay last wrote and is closed. Until then the relay's own ordered shutdown is what closes sessions and answers requests.
- **Codes the embedding layer produces.** Two error codes in the relay's flat error shape come from the addon, not from the relay, and appear only in an embedded deployment: `BAD_REQUEST` (`400`, a plain request that cannot be represented; `431`, one with more than 100 headers) and `RELAY_STOPPED` (`503`, a plain request or an upgrade once the relay is stopping or has stopped). The `CONNECTION_LIMIT` body of a refused upgrade is the relay listener's own text, written by the addon. Every other code is the relay's.
- **Known limit: header bytes outside ASCII on plain requests.** Header values cross between Node and the addon as JavaScript strings, so they are not carried byte for byte. A request header value with bytes `0x80`-`0xFF` (obs-text) reaches the relay re-encoded as UTF-8; a response header value that is not ASCII is re-encoded on the way out, and one Node cannot write is answered `502`. ASCII header values, which is everything the relay's own API uses, are unaffected, and upgraded sockets carry the request head as received.
- **When the relay ends an upgraded stream, the socket is closed.** The relay ending its side (after a refusal, a close frame, or because it stopped) is the end of the stream: the wrapper ends the socket's write side, discards what the peer still sends, closes the socket when the peer ends its side, and destroys it after 2 s if the peer does neither. No upgraded socket is left half-open on a silent peer.
- **An exception while writing to your response or socket** inside the wrapper ends that one exchange and is reported with `process.emitWarning` (name `RelayDeliveryWarning`, code `RELAY_DELIVERY_THREW`, the thrown value as `cause`); it does not become an uncaught exception of your process.
- **One relay per process is the supported shape.** The wrapper itself keeps no per-process state, and two instances of it are tested side by side against a stand-in; two real relays in one process are not tested.
- **WebSocket:** the addon returns a byte stream; the wrapper writes the request head as received and pipes the raw socket. The relay serves that stream with its own HTTP stack.
- **One request per handed-in stream.** Your server hands a socket over because of the one upgrade request it routed. If the relay refuses that upgrade (`401`, `404`, `426`, `429`), it answers once with `Connection: close` and closes the stream; it does not keep the connection alive, and does not speak HTTP/2 on it. A further request written on the same socket is never read, so nothing reaches the relay without passing your server's own routing, authentication and limits. The stream's `max_connections` permit is released when the answer is written.
- **Buffering:** every queue between your sockets and the relay is bounded, and a full one stops the side that fills it. Per upgraded socket the addon holds at most 768 KiB toward the socket (a 256 KiB buffer and two delivered chunks of up to 256 KiB awaiting the socket) and four socket reads (64 KiB each from Node) toward the relay; per plain request, eight body chunks toward the relay (socket reads, 64 KiB each from Node) plus the one that found the queue full, and toward the consumer the relay's first body frame plus two delivered chunks of up to 256 KiB awaiting the socket. A side that is not reading is noticed as gone only when something is next written to or read from it: a paused socket is not read, so a peer that leaves while the relay is not reading holds its buffers until the relay reads again or its next keepalive write fails. `crates/relay-napi/bench/` measures the boundary and checks that a stalled reader stalls its writer.
- `relay.shutdown()` drains in order and releases ownership leases; call it before the process exits on a deploy. It may be called more than once and after the relay stopped: every call gets the same answer. It rejects with `the relay's shutdown failed: …` if the shutdown failed, and with `the relay had already stopped itself: <reason>` if the relay had stopped on its own before the call. Handlers called after it answer `503` as above.
- **Readiness for your load balancer.** The relay answers `GET <prefix>/readyz` (`200 {"status":"ready"}` or `503 {"status":"unready"}`) and `GET <prefix>/livez` through `handleRequest` like any other route, and `await relay.ready()` resolves with the same answer without a request: it reads the same state through the same function (`RunningRelay::readiness`, `health::relay_ready`), and is `false` once the relay is stopping. Make your health check the conjunction of your own state (draining or not) and `relay.ready()`; no login and no tunnel route is involved. The samples gate requires each sample server's `/readyz`, its relay's own `/tunnel/readyz` and the `tunnel_relay_ready` series to agree, ready and (after another instance is killed) not ready. `/readyz` is never ready while the relay would refuse public work for want of cluster readiness, so an instance that answers ready is one that would admit the request at that instant. It is false while the relay starts, while Redis or the membership authority is away, while a required peer instance is unreachable and not known to be gone, and, briefly, after a trust change among the instances (a peer key withdrawn, retired or re-signed, an instance added or moved): from the moment the relay learns of the change until it has proven the affected peer route again, normally milliseconds ([cluster.md](cluster.md), task row E1-43). Work refused meanwhile is answered `503` with `CLUSTER_UNREADY`, or with `PEER_UNTRUSTED` for a device owned by the instance whose key changed, both `not_dispatched`, and can be retried on another instance. Readiness is a statement about now: a balancer that checks every few seconds will still send some requests to an instance that has just become unready, and those get that same explicit refusal.
- **The peer port.** The only socket an embedded relay binds is the UDP peer listener, `[cluster].peer_bind`. It is bound without address reuse on purpose, so a second process with the same configuration is refused instead of sharing the port. UDP has no `TIME_WAIT`: the port is free the moment the previous process is gone, and a restart right after a crash or a kill binds it. If `EmbeddedRelay.start` rejects with `the cluster peer listener could not bind its UDP socket ([cluster].peer_bind): Address already in use`, another socket holds that port now: the previous process has not exited yet (wait for it; never start the replacement of an instance before the old one is gone, they share a node identity), or an unrelated socket was given the port. The second happens when the peer port lies in the operating system's ephemeral range (Linux 32768 to 60999 by default, macOS and Windows 49152 to 65535): while the relay is down the system may hand the port to any outgoing UDP socket on the host, including another relay's own peer client. Choose a peer port below that range. (This is the derived cause of task row E1-49, which is still open because the occurrence was not reproduced: the local gate takes its peer ports from the ephemeral range and lost one between a kill and the restart.)
- **A rejected start has a `code`.** `EmbeddedRelay.start` rejects with an `Error` whose message is `CODE: reason` and whose `code` is one of: `MEMBERSHIP_NOT_READY` (the cluster membership bootstrap did not reach ready), `CATALOG_UNAVAILABLE` (the Redis catalog connection failed, at any stage), `CONFIG_ERROR` (the file cannot be read, is refused, or has no `[embedded]` table) and `START_FAILED` (anything else). The code is derived from the relay's typed error (`startup::MembershipBootstrapUnready`, `RedisConnectionError`'s catalog-connection variants), never from its text; decide on the code and show the reason to a person. `CONFIG_ERROR` is tested against the real start and the others against the relay library's own error values (`crates/relay-napi/test/start-codes.test.js`).
- **Restarts:** `MEMBERSHIP_NOT_READY` can follow a restart: a relay keeps the membership version it had accepted fenced and is ready again only when the membership authority publishes its next round, every 20 s ([cluster.md](cluster.md), [authority.md](authority.md)). Retry the start on that code only, or let your process manager restart the process; do not route traffic to the instance until it resolves.
- **Where the relay is mounted.** `relay.pathPrefix` is `[embedded].path_prefix` as the relay mounted it (`''` at the root) and `relay.wellKnownPath` is the RFC 9728 path family outside the prefix that is also the relay's (`/.well-known/oauth-protected-resource` followed by the prefix). Both are read-only and come from the running relay (`EmbeddedIngress`), so a host writes the prefix in the relay's TOML only.
- **Discovery at the origin root:** RFC 9728 fixes the metadata for a resource `/tunnel/v1/…/http/…` at `/.well-known/oauth-protected-resource/tunnel/v1/…/http/…`, which is outside the prefix. The relay answers that path when you hand it over, names the resource with the prefix, and its `401` challenge points there. Hand over only that path; every other root path stays yours. Set `http_forward.public_url` to your public origin when the `Host` header your server sees is not the public one.

### Metrics

An embedded relay opens no metrics listener: `metrics_bind` is `tunnel-relay serve`'s, and a configuration that has it beside `[embedded]` is refused at load. Your server serves the scrape instead:

```js
// A listener of its own on a private address; never a route of the public server.
const internal = http.createServer(async (req, res) => {
  if (req.method !== 'GET' || req.url !== '/metrics') return res.writeHead(404).end()
  try {
    const text = await relay.metrics()
    res.writeHead(200, { 'content-type': 'text/plain; version=0.0.4; charset=utf-8' }).end(text)
  } catch {
    res.writeHead(503, { 'retry-after': '1' }).end()
  }
})
internal.listen(9464, '127.0.0.1')
```

- `relay.metrics()` resolves with the Prometheus text (format 0.0.4) the executable's private listener answers `GET /metrics` with: the same router, the same counters, the series [operator.md section 5](operator.md#5-metrics-logs-and-audit-retention) lists. Aggregates and fixed labels only: no tenant, device, session, subject, token, path or payload.
- **It must not be public.** The text has no authentication of its own and describes the deployment (versions, readiness causes, refusal counts). Serve it on a loopback or private address, or behind your own operator authentication, as `metrics_bind` is restricted to for the executable. The relay's public routes never answer it: `/metrics` under the prefix is `404`.
- One scrape runs at a time. `metrics()` rejects with `the relay's metrics are unavailable: scrape in progress` while another is running, with `... relay snapshot unavailable` when the relay does not answer within 2 s, and with `the relay is stopping or has stopped` afterwards; answer your scraper `503`. The text is refused, not truncated, above 1 MiB; the relay's is bounded by its closed label sets.
- Each instance reports its own process. There is no cluster-wide scrape: scrape every instance.
- The addon's own carrying (requests in flight, upgrade streams held, refusals it answered itself) has no series; `CONNECTION_LIMIT` refusals are logged by the addon at `warn` as above.

### Rotating the peer key

A live peer-key rotation is the one [operator.md section 3.4](operator.md) describes: configure `cluster.peer_tls_next_cert_chain` and `cluster.peer_tls_next_private_key`, provision the two files, stage them, then publish the signed membership record that approves both keys. `tunnel-relay serve` stages on `SIGHUP`. An embedded relay installs no signal handler in your process; you trigger the same step:

```js
process.on('SIGHUP', async () => {
  try {
    const { spkiSha256, convergenceHoldSeconds } = await relay.reloadPeerKeys()
    console.error(`peer identity staged: ${spkiSha256}; serves once approved for ${convergenceHoldSeconds}s`)
  } catch (error) {
    console.error(error.message)        // "peer rekey refused: ..."; nothing changed
  }
})
```

- `relay.reloadPeerKeys()` reads the two configured files at the call, validates them as the executable does and stages them. It is the same library step as the executable's handler. It resolves with the successor's public SPKI digest, which is the value the membership publisher must approve.
- **Staging serves nothing.** The relay switches to the staged key only after a signed membership record has approved it continuously for the convergence hold ([cluster.md](cluster.md)); the method cannot approve a key, and it never writes one anywhere.
- It rejects, and changes nothing, with `peer rekey refused: no cluster.peer_tls_next_* identity is configured, nothing staged`, `... cannot read cluster.peer_tls_next_cert_chain (<kind>)` (or `_private_key`), the relay's refusal of the identity (wrong CA, another node's certificate, a key that does not match, the key already served, a retired key, `a peer-key rotation is already in progress (phase ...)`), or `the relay is stopping or has stopped`.
- **Call it from an operator's trigger only** (a signal, an administrative command you authenticate): never from a public route. Anyone who can call it can make the relay read those two files and start a rotation the publisher has to follow.
- **Known limit: the paths are the ones read at start.** The method reads the `peer_tls_next_*` paths from the configuration the relay started with; it does not re-read the configuration file. After a rotation, a restarted relay serves whatever `peer_tls_cert_chain` names, so move the new files into place before the next restart (operator.md section 3.4, task row M8-C48).
- Tested in the relay library (`m7_readiness`, `the_configured_successor_is_read_and_staged_on_request_only`) and, for what the wrapper hands back, against a stand-in. A rotation triggered through the addon on a real cluster is not tested; the executable's is (`m8_relay_rekey_process`).

### Consumer authentication

An embedded host can configure [external caller verification](caller-verification.md)
for services, delegated users and staff. Pass the bearer and any required
`User-Context` through the same policy on requests and upgrades. A Rust host
can install a [caller provider](caller-auth.md) directly. The pinned gateway profile requires
the relay's own consumer TLS listener.

With the default OIDC provider, your server authenticates the user, then signs
a short-lived (about 60 s) **RS256** token that the relay accepts. Replace the
caller's credentials with it before forwarding.

- claims: `iss`, `aud`, `sub`, `iat`, `exp`, the `scope` for what this user may do (`echo:invoke`, for example; a token without the route's scope is refused `403`), matching the relay's `oidc_issuer` / `oidc_audience` and the catalog's user binding. The relay requires `iss`, `aud`, `sub` and `exp`, honours `nbf` and `scope`, and reads no other claim: `iat` is ignored, and so is a `tenant_id` claim, because the tenant comes from the catalog user found by (`iss`, `sub`);
- `oidc_jwks_path` may name one local JWKS file or one to eight distinct HTTPS
  JWKS URLs on every instance; remote keys refresh every five minutes and keep
  the last complete set for at most 15 minutes after a failed refresh. The
  private signing key stays in your server;
- never forward the user's own cookie or bearer token to the relay.

Rust embedders can instead configure `RelayOptions::new_with_caller_auth` with the public `tunnel_catalog::CallerIdentityProvider` API. A provider returns a bounded `VerifiedCaller`; tenant membership and grants still come from the Redis catalog. A host that already verified a caller may attach `TrustedCallerContext` to request extensions. Arbitrary identity headers are never a fallback. See [provider-neutral caller authentication](caller-auth.md) for the public types, synthetic example and remote-owner behavior. This Rust API does not change the Node addon's configuration surface.

The [Node sample](../examples/node-server/README.md#consumer-login-and-refresh) provides a login callback for HTTP and upgrades, a signer that caps expiry at the verified login deadline, and a separate public metadata route. The host refreshes its own login and issues a new relay token on each admission. An open socket keeps its original deadline. Reconnect for a fresh admission and reconcile ambiguous operations before retrying.

### Device credential renewal

Use the [embedded](embedding-guide.md#renew-the-same-device-before-expiry) or [Unix CLI](embedding-guide.md#renew-a-standalone-unix-cli-through-the-same-node-server) renewal procedure while the predecessor is still active. Keep the new private key on the device. Only a trusted server operation can call `relay.addDeviceCredential`. Resolve the tenant, device, owner and existing credential from authenticated inventory, require a newly issued certificate and choose a short overlap. Give the operation a stable fresh credential ID. On an unknown outcome, check `relay.isDeviceCredentialActive` against that same ID, owner, device and certificate before switching. The catalog keeps the device and grants, bounds the old credential and requires a new session with the new key. Never put the operation or the signing CA behind an unauthenticated route.

## Client: Electron

```js
// In the utility process.
const { startClient } = require('@agentuplink/client-napi')
const client = startClient(
  { profileToml, certificatePem, privateKeyPem, serverCaPem },
  (event) => { /* ready, status, disconnected, backoff, reconnecting, reconnected, stopped */ },
)
function finish(result, code) {
  // One client per worker. Allow the main process to receive the result.
  const timer = setTimeout(() => process.exit(1), 1500)
  process.parentPort.on('message', ({ data }) => {
    if (data?.type !== 'terminal-received') return
    clearTimeout(timer)
    process.exit(code)
  })
  process.parentPort.postMessage(result)
}
client.wait().then(
  () => finish({ type: 'ended', ok: true }, 0),
  (error) => finish({ type: 'ended', ok: false, code: error.code }, 1),
)
// on the main process's request: client.stop()
// when the system resumes from sleep or the network returns: client.reconnectNow()
```

In the main process, receive the final message and reply on that worker’s
port with `worker.postMessage({ type: 'terminal-received' })`. Exiting
immediately after posting can drop the result on Windows. The receipt covers
only the local message. Wait for the worker’s actual exit before starting
its replacement. The [worker](../examples/electron-app/tunnel-worker.js)
and [host](../examples/electron-app/client-host.js) also cover a rejected
startup, a stop before startup and a lost parent.

`startClient` validates its arguments before anything runs and throws an error whose `code` is `INVALID_CONFIG` and whose message names the key, never its value: `options` must be an object; `profileToml`, `certificatePem`, `privateKeyPem` and `serverCaPem` must be non-empty strings of at most 1 048 576 characters; `reconnect` must be a boolean or absent; `onEvent` must be a function or absent; and a key that is not one of those five is refused, so a typo (`reconect`) is not silently ignored. PEM text that is not a usable credential is `CREDENTIAL_ERROR`, and a profile the client refuses is `INVALID_CONFIG`.

The profile is the TOML `tunnel-exit-node` reads, with:

```toml
[connection]
device_auth = "key-proof"            # required behind a TLS terminator; default is "mtls"
# proxy = "http://proxy.corp:3128"   # optional HTTP CONNECT proxy; no proxy authentication, no environment lookup
```

**What ends an embedded client, and what never does.** Terminal is reserved for what an authenticated relay stated about this device (revoked, unknown, key proof rejected, certificate refused) and for host configuration the client can prove wrong by itself. Everything else is retried, at the profile's maximum delay when it is unlikely to clear soon, with a stable `code` in every `disconnected` and `backoff` event so the application can show it:

| Condition | Embedded client (`client-napi`) | `tunnel-exit-node connect` |
|---|---|---|
| The endpoint's certificate does not validate against `serverCaPem`: unknown issuer, wrong name, bad signature (a captive portal, an intercepting proxy, a mis-routed address) | retried at the maximum delay, `RELAY_UNTRUSTED` | terminal `CREDENTIAL_ERROR`, exit 3 |
| The key-proof profile is TLS 1.3 only and the terminator negotiated less | retried at the maximum delay, `TLS_VERSION_UNSUPPORTED` | terminal `PROTOCOL_ERROR`, exit 1 |
| A frame that is not the key proof's arrives where the challenge or the acceptance belongs (something other than this relay answered) | retried, `TRANSPORT_ERROR` | retried, `TRANSPORT_ERROR` |
| The relay refused the key proof on its merits (`DEVICE_PROOF_REJECTED`), the device is revoked or unknown, or the relay refused the device certificate | terminal `CREDENTIAL_ERROR` | terminal `CREDENTIAL_ERROR`, exit 3 |
| The profile's proxy answers `407` (it demands authentication the profile cannot carry) | terminal `INVALID_CONFIG` | terminal `INVALID_CONFIG`, exit 2 |
| The relay and this client do not agree on the protocol: no common major version, the subprotocol not selected, a `WELCOME` that does not decode | terminal `PROTOCOL_ERROR` | terminal `PROTOCOL_ERROR`, exit 1 |

The first two rows differ because nobody attends an embedded device: an untrusted certificate or an old TLS terminator says nothing about the device, and both can be caused by the network it happens to be on. The CLI keeps its published exit statuses, which an operator or a service manager reads. A `429` or `503` answer to the upgrade that carries `Retry-After: <seconds>` is waited for at least that long, capped at 300 s.

- **Credentials stay in memory.** Pass the PEM text (from the OS credential store, for example); the profile's credential paths are required by the format and are not read. No profile lock or supervisor socket is used, so run one client per device.
- **Run it in a `utilityProcess`**, not the main process: `utilityProcess.fork(path.join(__dirname, 'tunnel-worker.js'))`, and exchange events over its message port. The client then cannot stall the UI, and a fault in it cannot take the application down.
- **Unpack the native files.** In electron-builder set `asarUnpack` for `**/*.node` and for the `tunnel-deadman` executable; an executable cannot be spawned from inside an asar archive. The package needs no other change to be loaded from a packaged application: Electron redirects the package's `client-napi.node` to `app.asar.unpacked` (checked by the packaged cases of the gate below, with the library beside `index.js`; an installed package has it under `prebuilds/<platform>-<arch>/`, which the same `**/*.node` pattern unpacks). Do unpack it: left inside the archive it still loads, but not from that file: Electron maps a copy it extracts somewhere else. Set `TUNNEL_DEADMAN_BIN` to the unpacked path (`process.resourcesPath/app.asar.unpacked/...`) before starting the client, so supervised child processes are still ended if the application dies.
- The client supervisor is the library's (`tunnel_exit_node::supervisor::run`), the same loop the CLI runs. A key proof the relay refused on its merits (`DEVICE_PROOF_REJECTED`) or a revoked device ends it with a terminal `CREDENTIAL_ERROR`; network loss, a relay restart, an owner failure and every other close during the key proof (a proof that did not arrive in time, for example) are retried with bounded backoff.
- Computer-control (CUA) exports are never enabled through the addon.
- **The addon loads only its own binary**, from inside its own package directory: `client-napi.node` beside the package's `index.js` (a local build), or else `prebuilds/<platform>-<arch>/client-napi.node` (a published package). No environment variable or option names another library. See [Building and loading](#building-and-loading).

### Lifecycle

- **Stop the client, wait for it to end, then deliver the result before exiting.** Every call to `stop()` requests the same ordered stop and returns the same promise. It resolves when the client has ended and never rejects. `wait()` says how the client ended.
- **`abort()` abandons.** It stops without waiting for what an ordered stop waits for: a connect attempt in flight or a live session's drain is given up, `wait()` rejects `CANCELLED`, and no `stopped` event is delivered. If the client was only waiting to reconnect there is nothing to abandon and it is `stop()`. Idempotent, valid after `stop()` (to give up on a stop that takes too long), and it returns the promise `stop()` returns.
- **A `Client` is single-use.** Once it has ended it stays ended: `stop()`, `abort()` and `reconnectNow()` do nothing, `status()` is the last snapshot it published, and `wait()` keeps its outcome. Call `startClient` again for another; nothing of the first reaches the second.
- **`wait()` resolves** when the client stopped because `stop()` was called, in any phase: with a live session, during a connect attempt, or while waiting to reconnect.
- **Ordering.** Every event has been passed to `onEvent` before `wait()` (or the promise of `stop()`) settles, and none is passed afterwards. For an ordered stop the last one is `stopped`, and it is never dropped, however full the event queue is. An `async` callback has been called by then, not awaited.
- **`reconnectNow()` after a resume or a network change.** While the client waits to reconnect (`state` is `backoff`) the call ends that wait and the next attempt starts at once. In any other state it does nothing and is not remembered, and it changes no retry counter. Call it from `powerMonitor`'s `resume` event and when a renderer reports `online`: the wait is timed by a monotonic clock that, on macOS, does not advance while the machine sleeps, so after a wake most of a long wait would still be ahead. A session that was live when the machine slept needs no call: the client ends a socket on which the relay's keepalive has stopped arriving after 25 s (`socket_receive_timeouts` in `status()` counts those) and reconnects.
- **`wait()` rejects** when a terminal cause ended the client. The error's `code` is the cause code, the same vocabulary as the `tunnel-exit-node` exit causes; its message is `CODE: message`. Read `code`; do not parse the message. `startClient` throws with a `code` too.

  | `code` | Meaning for the host |
  |---|---|
  | `CREDENTIAL_ERROR` | The key proof or a certificate was refused, or the device is revoked. Re-enrol; do not restart with the same credentials. |
  | `OWNER_BUSY` | Another client still held this device 60 s after this one started. Retried until then, because a relaunch right after a crash or a forced quit meets its own previous session: the relay keeps a dead session's owner lease for up to about 30 s. See the single-instance lock below. |
  | `INVALID_CONFIG`, `CONFIG_ERROR` | The profile is refused, an export cannot be set up, or the proxy demands authentication. |
  | `PROTOCOL_ERROR` | The relay and this client do not agree on the protocol. |
  | `TRANSPORT_ERROR`, `SESSION_CLOSED`, `DEADLINE_EXCEEDED`, `AUTHORIZATION_STALE`, `RESOURCE_EXHAUSTED` | Retried while reconnect is on. Terminal only with `reconnect: false` or after the profile's `max_attempts`. |
  | `RELAY_UNTRUSTED`, `TLS_VERSION_UNSUPPORTED` | Retried at the profile's maximum delay while reconnect is on (see the table above); the same terminal conditions. Seen in `backoff` events: show them, they usually mean the network, not the device. |
  | `CANCELLED` | `abort()` abandoned a connect attempt or a drain, or the drain did not finish within its bound (the rotation handshake timeout plus overlap, 40 s by default). |
  | `SUPERVISOR_FAILED` | An internal failure. |

- **Keeping the returned `Client` is not required to keep the device connected.** Garbage-collecting it does not stop the client. Keep it anyway: without it nothing can call `stop()`, and only the process ending stops the device.
- **`process.exit()` is required in a utility process.** Measured with Electron 45.6.1 on macOS: a utility process is still running 30 s after `wait()` resolved when the call is omitted. Neither the addon nor the `parentPort` listener is what keeps it: removing the `message` listener after `wait()` settled changed nothing, and a utility script with no addon and no listener at all did not exit either. Under plain Node the same client lets the process exit by itself 2 ms after `wait()` resolves (`e1_client_addon`), so the addon holds nothing once the client has ended.
- **Handle `before-quit` in the main process.** Quitting the application ends the utility process with it: measured, the utility process exits with no `stopped` event, so the relay sees the device vanish instead of leave. Call `event.preventDefault()`, ask the utility process to `stop()`, and quit when it has exited; bound the wait and kill the utility process after it (`tests/electron-host/main.js` waits 5 s). Send every stop through one guard in the main process (the fixture's `stopInOrder`), whatever asked for it, and refuse a second `start` in the utility process without ending it: a `Client` is single-use and that process runs one.
- **Take `app.requestSingleInstanceLock()`** before starting the client, and quit if it is refused. A second instance would start a second client for the same device identity, which the relay refuses `OWNER_BUSY` for as long as the first holds the device. The newcomer retries that refusal for its first 60 s (`backoff` events with `code` `OWNER_BUSY`), because it cannot tell a live competitor from its own previous process, whose owner lease the relay keeps for up to about 30 s after a crash or a kill; after 60 s it ends with a terminal `OWNER_BUSY`. Once a client has had a ready session, an `OWNER_BUSY` within 60 s of that session ending is retried the same way. The lock is per user-data directory.

### Events

- `onEvent` receives one object per supervisor event: identifiers, phases, counters and codes only.
- **The callback must not throw.** If it does, or returns a promise that rejects, the client keeps running and later events still arrive; the error is emitted as a process warning (`process.on('warning', ...)`) with `name` `ClientEventHandlerWarning`, `code` `CLIENT_EVENT_HANDLER_THREW` and the thrown value as `cause`.
- **The event queue is bounded.** At most `EVENT_QUEUE_CAPACITY` (128) events are held in native memory while the JavaScript thread is busy, and the client never waits for JavaScript. Past the bound events are dropped: `status` events first, then the oldest, so the newest events (the client's last state) are the ones delivered when the thread is free again. The final `stopped` event is not subject to this: it has a slot of its own. `JSON.parse(client.status()).events_dropped` counts the drops; `client.status()` is always the current state.
- **The private key** is held in one native buffer that is wiped when the client no longer needs it. The JavaScript string you passed is not wiped (V8 owns it); drop your references to it.

The hosted-run identifiers in the Electron evidence below are historical
records of configured jobs. They are retained for provenance and do not assert
that hosted verification is currently available or passing.

### Electron utilityProcess smoke

`crates/tunnel-test-harness/tests/e1_electron_utility.rs` runs the addon in a real Electron `utilityProcess` (task rows E1-15 and E1-17), from a source directory and from a packaged layout. It is an explicit gate, not part of `cargo test --workspace`:

```sh
node --test tests/electron-host/terminal.test.cjs
(cd tests/electron-host && npm ci && node node_modules/electron/install.js)   # Electron 45.7.0; the binary is ~130 MB to download, ~260 MB unpacked
CARGO_PROFILE_DEV_STRIP=none cargo build --locked -p client-napi
CARGO_PROFILE_DEV_STRIP=none cargo test --locked -p tunnel-test-harness --test e1_electron_utility -- --ignored --nocapture
```

On Linux put `xvfb-run -a` in front of the `cargo test` when there is no display. Where unprivileged user namespaces are restricted (Ubuntu 24.04), either lift the restriction (`sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, which keeps Chromium's sandbox and is what the hosted job does) or set `E1_ELECTRON_ARGS=--no-sandbox`; the words of `E1_ELECTRON_ARGS` are passed to Electron.

The test starts an embedded relay in its own process (memory catalog, a TLS terminator with no client authentication: no Redis and no container, so it is the same on every platform), then starts Electron on `tests/electron-host`: `main.js` creates no window, forks `utility.js` with `utilityProcess.fork`, and passes the profile and the generated device credentials over the message port. The test runs a copy of that directory with the client package assembled under its `node_modules`, so the fixture requires `@agentuplink/client-napi` as an application does.

Seven cases: five from the source directory (`electron <directory>`), and the two full scenarios again from the packaged layout.

The test drives the main process over a loopback TCP connection (`DRIVER_PORT`): commands go in on it, and its end is how the application knows the driver is gone. It is not stdin, because on Windows the main process of Electron (a GUI-subsystem program) saw a piped stdin end at once: on `windows-latest` the fixture logged its stdin closed 2 ms after `ready`, before anything was sent, and stopped by itself (hosted job 146106316144, all five cases failed for that reason). Events still come back on stdout, which worked there. When the fixture concludes the driver is gone it says why (`driver_gone` with `reason`, the error `code`, whether it had connected and how many bytes it had read). Two cases cover the driver going away: its channel closing with stdout still open (the stop is in order, and the reason is reported), and everything closing at once with the connection reset, as when the driver is killed (the application must still exit and leave nothing).

Two defects in the fixture were found by killing the driver by hand, both of which left the Electron main process running, sitting in the modal dialog Electron shows for an uncaught exception in the main process. An application that reads a control channel in its main process has the same two to avoid:

- a write to a closed stdout threw before the call that ends the process. The fixture's logging no longer throws, and `process.stdout`/`process.stderr` have `error` listeners;
- `readline` passes its input's `error` on to the interface, so a socket reset (`read ECONNRESET`) was uncaught even with an `error` listener on the socket. The interface has its own listener now.

The fixture also installs `process.on('uncaughtException')` in the main process (it reports, leaves `main-uncaught.json` in the user-data directory, and exits 8), so nothing can leave a dialog behind; the killed-driver case requires that file to be absent.

- **It proves**, with Electron 45.6.1: the addon from a plain `cargo build` loads by its package name in the utility process without a rebuild for Electron (N-API); the supervisor reaches `ready` by key proof; supervisor events and the status snapshot reach the main process over the message port; a consumer echo through the relay is answered by the device in the utility process; `stop()` ends the supervisor in order, the utility process exits 0, Electron quits by itself with 0, and no process of the run is left; `app.quit()` is held until the client has stopped in order; a second instance on the same user-data directory refuses to run and does not disturb the first; `status` and `stop` before `start` do not fail; a second `start` is refused and the client keeps serving; `reconnect-now` reaches the addon and does nothing to a live session; `stop` twice followed by a quit is one stop request and one ordered stop.
- **It does not prove:** `TUNNEL_DEADMAN_BIN` and the unpacked `tunnel-deadman` executable (the fixture's export is `echo`, which starts no child process); code signing, notarisation or the hardened runtime (below); reconnect, rotation or a terminal credential error under Electron (E1-10 covers those under plain Node); `powerMonitor`'s `resume` actually firing, or a real sleep (the fixture's `reconnect-now` command stands in for it); any other Electron version; a renderer or a window. `tests/electron-host` is a test fixture with Electron as its only dependency, not an example application.

#### The packaged cases

The test makes the layout itself: a copy of the installed Electron distribution, the executable renamed (`E1Smoke`; on macOS `CFBundleExecutable` follows), `default_app.asar` removed, the application written as `resources/app.asar` with every `*.node` file unpacked, and the source directory deleted before the start. Electron is started with no argument. On top of the scenario above, each packaged case requires that:

- `app.isPackaged` is true, `process.defaultApp` is not set, and `app.getAppPath()` is the `app.asar` in the copy's resources directory;
- the utility process's script is `app.asar/utility.js`: `utilityProcess.fork` took a path inside the archive;
- `app.asar.unpacked` holds the addon and nothing else, and **the library the utility process mapped is that file**. The utility process reads the path from its own diagnostic report (`process.report.getReport().sharedObjects`). This is the check that the unpacking matters: with the addon left *inside* the archive the client still starts, because Electron maps a copy of the library extracted from the archive under another name, and the check then fails (run once by hand: `the utility process did not find the mapped addon`). So the package's loader, which names only `client-napi.node` beside `index.js`, needs nothing changed for a packaged application: Electron redirects that path to `app.asar.unpacked`.

The archive is written by `crates/tunnel-test-harness/src/asar.rs`, not by a packager. As resolved on 2026-12-06: `@electron/packager` 20.3.1 and `@electron/asar` 4.3.4 bring `glob`, `minimatch`, `minipass`, `path-scurry`, `lru-cache` and `@isaacs/nonrecursive-glob-match` under `BlueOak-1.0.0`, which `deny.toml` does not allow; `@electron/packager` 19.1.1 brings the same and two high advisories; 18.4.4 brings two high advisories and `CC-BY-3.0`/`CC0-1.0` packages; `@electron/asar` 3.4.1 is within the allowed licences only with `graceful-fs` held at 4.2.11, and carries two moderate advisories through `glob` 7. electron-builder was not resolved. (`tests/electron-host` already had `graceful-fs` 4.2.12 under `BlueOak-1.0.0` through `electron` itself; that is unchanged and still the owner's call on task row E1-17.) No allow-list entry or audit exception was added, and the gate has no new npm or Rust dependency. The writer was compared once by hand with `@electron/asar` 4.3.4 on the gate's application (macOS): equal indexes, offsets included, equal bytes, and `asar extract` of the writer's archive returns the source tree.

**Not covered by the packaged cases:** a bundle as `@electron/packager` or electron-builder rebrands it (renamed helper applications, edited property lists, icons, Windows resources); an installer or an update; the asar-integrity fuse (the integrity records are written; nothing checks them); code signing of any kind.

#### Code signing and the hardened runtime

Not covered. The layout is unsigned beyond the ad-hoc linker signatures Electron's and Cargo's arm64 binaries already carry; nothing is notarised, and no Authenticode signature is made.

- **macOS hardened runtime.** Tried by hand on the packaged layout with an ad-hoc signature (`codesign --force --deep --sign - --options runtime`), which is as far as it goes without a Developer ID. With no entitlement, and with `com.apple.security.cs.allow-jit` alone, Electron itself does not start: library validation refuses Electron's own framework ("mapping process and mapped file (non-platform) have different Team IDs"), because an ad-hoc signature has no Team ID. With `allow-jit` and `com.apple.security.cs.disable-library-validation` both packaged cases pass, the addon mapped from `app.asar.unpacked`. So the hardened runtime as such does not stop the utility process or the addon; what a real release needs, and what this cannot test, is the addon signed with the application's own Team ID so that library validation can stay on. Sign `client-napi.node` (and `tunnel-deadman`) with the application's identity before the bundle is sealed, and check that the signing tool did (`codesign -dv` on the unpacked file).
- **Windows SmartScreen** acts on a downloaded file that carries the mark of the web and is started through the shell; a locally built file started by a test does not meet it, so there is nothing to observe unsigned. Windows does not check a signature when a process loads an unsigned DLL unless a policy (WDAC, AppLocker) says so; none is in the test.
- **macOS Gatekeeper** likewise acts on quarantined downloads, and is not met.

#### Platforms

| Platform | Source directory | Packaged | Evidence |
|---|---|---|---|
| macOS arm64 (`macos-latest`) | 5 cases | 2 cases | local (all seven); historical hosted job `e1-electron` record required `test result: ok. 7 passed; 0 failed` in runs 47660678638 (`249536a9`) and 47665994417 (`6c1ca75b`) |
| Linux x86-64 (`ubuntu-latest`, `xvfb-run`, sandbox on) | 5 cases | 2 cases | historical hosted job `e1-electron` record required `test result: ok. 7 passed; 0 failed` in runs 47660678638 (`249536a9`) and 47665994417 (`6c1ca75b`), with the TCP driver channel |
| Windows x86-64 (`windows-latest`) | 5 cases | 2 cases | historical hosted job `e1-electron` record required `test result: ok. 7 passed; 0 failed` in runs 47660678638 (`249536a9`) and 47665994417 (`6c1ca75b`), with the TCP driver channel. The earlier run 47657189995 failed all five cases that existed then on the stdin channel (above) |

The historical hosted job was `e1-electron` in `.github/workflows/ci.yml` ("E1 Electron utility process, unpackaged and packaged"); its configured contract requires `test result: ok. 7 passed; 0 failed` on each runner, and runs `npm ci` and `npm audit --audit-level=high` in `tests/electron-host`. What the failed Windows run did show, because it got that far: the workspace's Windows code compiles (the harness fixture subset, the gate); the embedded relay starts in the test process; Electron starts from the source directory and from the packaged layout (`app.isPackaged` true, `getAppPath()` the `app.asar`, so the copy, the rename and the archive are accepted there); a utility process starts and says `hello`, from `app.asar/utility.js` when packaged; the PowerShell process listing runs and names the test process (about 2 s a listing); stdout carries the events. **The later passing records are historical too; the following list describes what that failed run left unproven, not a current hosted state.** Unproven by the failed run, because every case ended before reaching it: the addon loading under `electron.exe` and anything after it (key proof, echo, status, the second instance, the ordered stop and exit codes); the mapped-library check (`process.report` paths there); the three orphan checks seeing a live run (helpers carrying `--user-data-dir`, parent links) and finding nothing afterwards; `taskkill` ending a failed run; and the TCP driver channel itself, including a reset being read as `ECONNRESET`.

What differs by platform:

- **"No process of the run is left"** has three parts. (1) No process carries the run's user-data directory on its command line (Chromium passes it to every helper). (2) No process that descended from the Electron main process while the client was up is still there, by process id and command line. (3) Electron's process group is empty. Parts 1 and 2 run everywhere; the listing is `ps` on Unix and `Get-CimInstance Win32_Process` on Windows. **Part 3 is Unix only: a Windows process has no process group**, and nothing replaces it there (a job object would, but needs either `unsafe` or a new dependency). Each part is first required to see the run while it is up, so none can pass over nothing. **A parent link is an id, not a process, and on Windows it can be stale:** Windows does not give an orphan a new parent, and it reuses process ids, so a long-lived orphan of something else keeps naming an id that a process of the run may later be given. Hosted run 48820381238 failed one packaged case that way: the MSVC compiler's telemetry process (`VCTIP.EXE`), left by the build step earlier in the job, named as its parent the id the Electron utility process then held, was counted as a fourth descendant while the client was up, and was still there afterwards. The Windows listing therefore carries each process's creation time (`Win32_Process.CreationDate`), and a link is followed only from a parent to a child created no earlier than it; a link with a time missing on either side is followed, so a missing time can add a process to the check and never remove one, and the listing must give the test process's own creation time or the case fails. The Unix listing carries no times and follows every link, as before: an orphan there is given a living parent at once (`init` or a subreaper), so a link never names a process that has gone, and `ps` start times are whole seconds in a locale-dependent form. No process is excused by name. The parser and the descendant computation are functions of text and of a table, with cases that run on every platform without Electron (the reused id, a genuine chain, missing times, both listing forms); **the Windows listing command itself, and the rule against a live Windows process table, have not run anywhere yet** and first run in the hosted Windows job. Run once by hand on macOS with a stray `sleep` started by the main process: parts 2 and 3 failed the case, part 1 alone would not have.
- **Ending a failed run:** a kill of the process group on Unix; on Windows `taskkill /T /F` on the main process, then on whatever still carries the user-data directory.
- **Windows runs an embedded relay in the test process.** `tunnel-relay` is not supported on Windows (task row M6-C83) and its own tests are excluded there; the gate uses only the embedded relay with the memory catalog, which touches none of the file stores that failed on Windows. It ran there in the two historical hosted records in the table above. If it does not start, the Windows job fails at `deploy()`, before Electron.
- The harness library (`tunnel-test-harness`) is otherwise Unix-only; on Windows it now compiles its fixture subset (PKI, OIDC issuer, catalog topology, the addon package layout, the asar writer) and nothing else.

## Building and loading

The published npm packages carry a prebuilt library for each supported platform, so an application that installs them builds nothing: [npm-publishing.md](npm-publishing.md) covers how they are packed and released.

| Package | Prebuilt for (`process.platform`-`process.arch`) |
|---|---|
| `@agentuplink/relay-napi` | `darwin-arm64`, `darwin-x64`, `linux-x64`, `linux-arm64` |
| `@agentuplink/client-napi` | the same four, and `win32-x64` |

Linux means glibc 2.28 or later (RHEL 8, Debian 10, Ubuntu 20.04, Amazon Linux 2023 and newer). musl (Alpine) and Windows on arm64 are not supported, and the relay does not run on Windows at all (task row M6-C83).

**How a package finds its library.** `index.js` tries two fixed paths inside its own directory, in this order, and nothing else: no environment variable, option, package name or module search path takes part.

1. `<name>.node` beside `index.js`: a local build, renamed (below). A published package never contains it.
2. `prebuilds/<platform>-<arch>/<name>.node`: what a published package carries.

Requiring a package throws an `Error` with a `code` when that fails: `UNSUPPORTED_PLATFORM` when there is no library for the platform (on Linux also when the C library is not glibc, or is older than 2.28; checked before anything is loaded), and `ADDON_VERSION_MISMATCH` when the library found was built as another version than the package's `package.json` (each library reports its Cargo version; a stale local build or a mixed install is refused at load). Both packages export their `version`. A library that is present and fails to load is reported as that failure; the second path is not tried in its place.

To build from source instead:

```sh
cargo build --release -p relay-napi -p client-napi
# then copy the library to <name>.node beside the package's index.js:
#   target/release/librelay_napi.{so,dylib}  -> crates/relay-napi/relay-napi.node
#   target/release/libclient_napi.{so,dylib} -> crates/client-napi/client-napi.node
#   target/release/client_napi.dll           -> crates/client-napi/client-napi.node   (Windows)
```

To pack a tarball as the release workflow does (`npm install <tarball>` then works in any project): `node scripts/napi-pack.cjs --package client-napi --prebuild darwin-arm64=target/release/libclient_napi.dylib --out dist`.

Do not strip the macOS libraries with Xcode's `strip` (Cargo does this when a profile sets `strip`, or `debug = 0` on the dev profile): on the toolchain used for local verification the stripped library was refused by the loader ("mis-aligned LINKEDIT string pool"). Build with `strip = "none"`.

## Verification

`crates/tunnel-test-harness/tests/e1_client_addon.rs` checks the client package's contract from plain Node with no relay (an explicit gate: `cargo build --locked -p client-napi`, then `cargo test --locked -p tunnel-test-harness --test e1_client_addon -- --ignored`): the package loads only the library beside it; a throwing callback does not stop the client; `stop()` while offline resolves `wait()` after a `stopped` event; a terminal cause rejects with its `code`; collecting an unreferenced `Client` does not stop it; a blocked JavaScript thread holds a bounded number of events; Node exits by itself once the client has ended; an untrusted relay certificate and a TLS 1.2 terminator are retried at the maximum delay under their codes; a frame that is not the key proof's is retried; `Retry-After` on a `429` or `503` is honoured; `stop()` three times is one ordered stop and `abort()` rejects `CANCELLED`; a second client starts after the first has ended; `reconnectNow()` cuts a wait short once per call and is not remembered from a connect attempt; invalid options are `INVALID_CONFIG` naming the key; the final `stopped` event is delivered before `wait()` settles while a slow callback has events being dropped; `process.exit()` during a connect attempt to a silent, blackholed or unresolvable relay ends the process promptly. A scenario also fails if anything it started printed a native panic (`panicked at`) on stderr, whatever its exit status: a panic in one of the addon's tasks is caught by its runtime and would otherwise pass (task row E1-64).

The receive deadline is checked in `e1_key_proof_client.rs` (`a_path_that_goes_silent_ends_the_session_by_the_receive_deadline`): a TCP path is frozen under a live key-proof session and the session ends within 25 s as a retryable `TRANSPORT_ERROR`, counted in `socket_receive_timeouts`.

`crates/tunnel-test-harness/tests/e1_embedded_node.rs` runs the whole deployment locally: Envoy terminating TLS with a 15 s idle timeout in front of three Node hosts embedding `relay-napi` in cluster mode, the real `tunnel-authority serve`, Redis behind a TLS forwarder, and a headless device through `client-napi`. See task row E1-10 for the command and its recorded result.

## First activation behind a load balancer

`managed::serve` with plain `Limits` refuses application requests during
warmup. If traffic can arrive before the first activation signal, pass
`limits.with_activation_wait(Duration::from_secs(10), 16, |_, path|
path.starts_with("/invoke/"))?` instead. Choose a capacity below the
connection count and allow for the wait in the client and service budgets.
Only select known application routes. Probes bypass the queue.

The wait does not consume the request body or dispatch to an exit. The
original request goes through the normal filters and authorization only
after `Active(0)`. Control loss, a later epoch, withdrawal, an exhausted
queue or a timeout refuses the request. No warmup wait applies on rollback.

## Planned exit handoff

Some load balancers can still route application requests briefly after
withdrawal. On a managed relay, opt in with
`ServeOptions::from(limits).with_routing_grace(Duration::from_secs(1), |method, path| matches!(*method, http::Method::GET | http::Method::POST) && path.starts_with("/invoke/"))?`.
The same method works on options returned by `with_activation_wait`.
Select only fixed application mounts and allow time for this interval in
addition to the leave window. Default withdrawal is immediate.

During this grace period the previously active generation refuses readiness
and new device connections. Matching requests still use normal authorization
and request limits. The first observation of Inactive starts a single deadline
bounded by the configured leave window (at most 30 seconds). Size this
interval from observed routing propagation, including delayed changes. By default it
adds time before the first exit can move. The managed Inactive event marks
the end of this interval when the generation stops accepting work.
At expiry, the ordinary exit drain starts. A stop,
termination, rollback or loss of control ends the allowance early. This
cannot mask arbitrary routing delays. It never resubmits an operation.

When two pools cannot reach one another, waiting the full interval before
moving any exit can leave the replacement with no usable group members.
For a redundant HTTP group, configure the same pair on every host with
`options.with_early_handoff(tenant_id, first_device_id, reserve_device_id)?`
after setting routing grace. Choose members that serve the same callers and
service. The reserve must have a current route in the old pool. Its route
is only a liveness check. Every request still needs independent authorization.

Only the current owner of the first device can send it LET_GO. This uses
the idle rebalancing path, including its minimum residence of one minute,
ownership fence and rotation checks. A busy device stays connected. During
grace the relay makes at most 20 checks, at least 250 ms apart. Success
ends those checks while the other exits keep serving. The regular drain
then covers everyone left. The early departure precedes the drain counters.
An unavailable reserve or a failed check never forces a move.

Retain the running relay and its listener while draining. Call
`RunningRelay::drain_exits(window)` once with a positive window of at most
30 seconds. The first poll withdraws readiness and closes device admission
on existing embedded routers. The relay staggers LET_GO while active streams
have time to finish. Watch `drain_progress()` for idle releases, forced cuts
and remaining exits. For a cluster, configure a positive
`cluster.leave_seconds` on startup for peer response tracking.

Inspect the report's `all_gone`, peer writers and failures. A timeout is
incomplete. Always call `shutdown()` afterward, even when the drain future was
cancelled. Reserve `RunningRelay::SHUTDOWN_BUDGET` in addition to the window,
listener teardown and telemetry flushing. Keep the necessary peer links
alive for the ordered release. A rollback must create a fresh relay and
ingress after this generation has stopped.

Enable the `rolling-update` feature in both relay and client builds. Use
distinct node IDs and verify healthy replacement capacity before moving
traffic. A released connection does not establish that its last operation
completed. Never retry an ambiguous side effect.

## Bounded host measurements

Both Rust libraries re-export the same `observation` module. Pass
`observation::Recorder(record)` as the observer to `managed::serve`, or
pass a mutable reference to it to `supervisor::run_with_extensions`.
The synchronous `record` callback receives one `Measurement`. Record event
durations and bytes with the static operation and outcome names. Replace
the last active counts on each sample. A drain report carries idle and
forced counts even if it timed out. Check its completion flag separately.

The relay recorder also emits lifecycle spans and peer and drain diagnostics
at the `tunnel_relay` tracing target. Supply your own observer instead to
choose spans or inspect individual supervisor transitions. Use
`ClientExtensions::with_http_observer` for per-exchange exit spans and
byte counts. The host owns subscriber installation, export and bounded
shutdown. Do not attach identity or request data to metric labels.

To use OpenTelemetry 0.31, enable the optional `otel-metrics` feature on
`tunnel-core`. Construct `observation::otel::MetricsRecorder::new(meter)`
from your meter and pass its `recorder()` to either observer interface.
Use `with_event_callback(meter, callback)` instead to log one bounded
event per operation or drain. Gauge samples only update instruments.
The adapter records operation counts, seconds, bytes, active exits and
streams, and release counts by reason. Avoid a second metrics callback for
the same samples. This feature does not install a provider or subscriber.

## Composing a service group

Create one certificate-checked provisioning plan per device. Pass those
plans to `ProvisioningGroup::from_expected` with the host's tenant,
caller, allowed device set, service policy, scope and optional grant
deadline. Call `append_to` with the initial fixture and any explicitly
authorized additional principals. Each principal receives at most the
creator's operations and the earlier applicable expiry. Composition is
atomic in memory and rejects existing services or grants. Persist the
fixture only during initial provisioning. Never reseed a live catalog.

## Concurrent cluster startup

Use `startup::ensure_embedded_catalog_ready` for normal read-only startup.
For explicitly authorized first provisioning, use
`ensure_embedded_catalog_ready_with` with a side-effect-free fixture builder.
Unbound starters may each build records. Only the activation winner seeds
the catalog. A failed or interrupted first write requires operator recovery
when the marker remains absent. Do not repeat a write on a lost reply.

`EmbeddedRedisClusterBuilder::from_catalog` binds the configuration to a
connected namespace cluster. `startup::start_embedded_cluster` accepts fixed
HTTP exports and an optional trusted in-memory device CA. Omitting the CA
uses the configured file. For a checked group use
`ProvisioningGroup::require_creator_role` before composition to pin the role.

## Observing HTTP at the exit

Enable `http-observation` on the exit crate to pass a bounded
`Recorder` to `ClientExtensions::with_http_measurements`. The exit
creates a root span per exchange and emits elapsed time and transferred
bytes even if the operation fails. Handler cancellation or an incomplete
body takes precedence over a successful HTTP status. Choose this adapter
or the custom `with_http_observer` callback. Each replaces the other.
