# HTTP proxy

The HTTP-only profile carries one request through `curl -> relay HTTPS :8443 -> established device WebSocket -> tunnel-exit-node -> one fixed HTTP origin`. The relay authenticates the caller and selects the device and service from the request headers. The device uses the configured origin, so the caller cannot choose an upstream host, scheme, port, or path prefix.

Use the [interactive walkthrough](https://agentuplink.dev/docs/http-proxy) and the checked-in [`cloudfront-relay.toml`](../examples/cloudfront-relay.toml), [`http-proxy-client.toml`](../examples/http-proxy-client.toml), and [`m6-catalog-proxy.toml`](../examples/m6-catalog-proxy.toml) examples.

## Before you start

- Run the relay consumer listener on `8443` and device listener on `9443`.
- Enrol the device with one `http-forward` service UUID and fixed origin, and give the tenant principal one Redis grant with the `http:invoke` operation for that device and service.
- Configure the OIDC issuer, audience, JWKS and TLS identities. The caller checks the relay server certificate. The client checks the CloudFront distribution certificate.

See the [operator guide](operator.md), [CloudFront guide](cloudfront.md), and [AWS deployment guide](../deploy/aws/README.md).

## Relay and device configuration

Enable the dedicated listener with the standalone profile

```toml
consumer_bind = "0.0.0.0:8443"
device_bind = "0.0.0.0:9443"

[http_forward]
profiles = ["http-proxy-v1"]
```

`http-proxy-v1` is the only profile accepted on this listener. Its deployed limits are `1 MiB` per request and `16 MiB` per response. Codec bounds are `16 MiB` per request and `1 GiB` per response, while this standalone proxy is pinned to the smaller defaults. Request and response bodies stream through the bounded bridge.

The relay needs the consumer HTTPS certificate and device-listener certificate, private key, and client CA. A CloudFront origin deployment also uses an origin client CA and expected origin SPKI hash. Keep private keys and OIDC material outside source control.

The device fixes the service origin. A scalar `upstream` is sufficient for one
origin; a bounded `upstreams` list gives that export an active-active pool.
The `forward_authorization` switch is a separate, explicit opt-in for a
workload credential and is not needed for ordinary proxying.

```toml
[exports."88888888-8888-4888-8888-888888888888"]
type = "http-forward"

[exports."88888888-8888-4888-8888-888888888888".proxy]
upstream = "https://api.example.com"
# Optional, and only when this service is allowed to forward
# X-Authorization as the origin Authorization header.
forward_authorization = true
```

The origin is an absolute `http` or `https` origin with authority and no credentials, query, fragment, or non-root path prefix. HTTPS uses configured public roots and the origin server name. `upstreams` must contain two to eight distinct origins of one scheme. `host_header`, when set, changes only the HTTP `Host` authority; DNS resolution, dialing and HTTPS SNI/certificate selection remain bound to the configured origin authority. A different `host_header` cannot make an HTTPS certificate valid. The consumer accepts HTTP/1.1 and HTTP/2, while the device-side origin request uses HTTP/1.1.

The relay consumes the caller's `Authorization: Bearer ...` for OIDC and
Redis authorization and never sends that relay bearer to the device, Envoy,
ext_authz or the origin. An optional `X-Authorization: Bearer ...` is a
separate workload credential. When `forward_authorization = true` is enabled
in both the device export and the matching catalog service, the relay carries
that field separately and the exit maps it to the origin `Authorization` only
at the final hop. The exit may then use an upstream ext_authz exchange to
replace it with a scoped credential. Without both opt-ins, the field is
rejected. Proxy selectors are never forwarded, and cookies only for a
[service that allows them](#settings-of-a-service).

For a concrete two-exit/two-Envoy fixture with vhosts, an ext_authz exchange,
and a pre-handoff upstream pool fallback, see
[`examples/envoy/README.md`](../examples/envoy/README.md).

## Selectors, headers, and paths

Send one service ID and exactly one client or client group. A direct call uses

```text
X-Exit-Node-ID: 33333333-3333-4333-8333-333333333333
X-Service-ID: 88888888-8888-4888-8888-888888888888
```

The relay checks both UUIDs, tenant, OIDC identity, `http:invoke`, and the
Redis grant before dispatch. Selectors are consumed by the relay and do not
reach the device origin. `X-Destination-Host` and `X-Destination-Scheme` are
rejected. The service UUID is not a host selector: it must resolve to the
selected device's `http-proxy-v1` service and its fixed export.

For clients that select a target in headers, credentials follow these paths.

| Field | Accepted by | Final destination |
| --- | --- | --- |
| `Authorization` | relay consumer | consumed by relay; never forwarded |
| `X-Authorization` | relay only when both forward opt-ins are true | mapped by the exit to upstream `Authorization` |
| `X-Exit-Node-ID` or `X-Exit-Node-Group-ID` | relay | consumed by relay |
| `X-Service-ID` | relay | consumed by relay |

When a host selects the service in process with
[`Addressed`](../crates/tunnel-http-bridge/src/addressed.rs), the host
supplies the relay bearer separately. In that case an application
`Authorization` such as DPoP can pass through to a service with
`pass_through` enabled. A caller cannot create this extension with a header.

The relay discards caller-supplied proxy assertions, `User-Context`,
`Client-Cert`, `Client-Cert-Chain` and gateway credentials on pass-through
requests. A trusted HTTPS edge can attach `ForwardedOrigin` alongside
`Addressed`. The relay then regenerates `X-Forwarded-For`,
`X-Forwarded-Host` and `X-Forwarded-Proto` from the edge's typed values.
These fields describe routing. They confer no identity or permissions.

The exact request allowlist is `accept`, `content-type`, `accept-language`, `if-modified-since`, `if-none-match`, and `range`. The exact response allowlist is `content-type`, `content-language`, `etag`, `last-modified`, `accept-ranges`, `content-range`, `cache-control`, and `retry-after`. Each is singleton. `Host` comes from the fixed origin. Cookies, WebSockets and further headers need the [settings below](#settings-of-a-service). The relay authorization, proxy credentials, `CONNECT` and other upgrades without a setting for them, redirects, and forwarding headers are unavailable; origin `Authorization` exists only through the explicit workload mapping described above.

Use GET, HEAD, POST, PUT, PATCH, DELETE or OPTIONS. The target is a path beginning with `/`. Root, trailing slashes, nested paths, safe percent-encoded data and ordinary non-credential query keys retain their original bytes. Absolute URLs, authority-form targets, `*`, backslashes, controls, encoded traversal or delimiters, ambiguous paths, and credential query names fail closed. Avoid form-style `+` and `;` in queries.

Without routing headers, `/readyz` and `/livez` are relay health probes. With both selectors they go to the chosen service and require the same authorization as every other proxied request.

## Settings of a service

A service can let more through than the defaults above. Each setting is off
until it is set, and it is needed on both sides: the relay reads it from the
service in the catalog, the exit from its export, and each enforces its own.
Without settings both behave exactly as described above.

```toml
# In the exit's configuration
[exports."88888888-8888-4888-8888-888888888888".proxy.options]
websockets = true
cookies = true
request_headers = ["x-app-build"]
response_headers = ["x-app-version"]
request_body_bytes = 33554432
response_body_bytes = 268435456
timeout_seconds = 900
```

```toml
# In the record for `provision-catalog` or `add-service`
[service.proxy_options]
websockets = true
cookies = true
request_headers = ["x-app-build"]
response_headers = ["x-app-version"]
request_body_bytes = 33554432
response_body_bytes = 268435456
timeout_seconds = 900
```

| Setting | What it does | Default |
| --- | --- | --- |
| `pass_through` | passes requests and answers [as they are](#passing-requests-as-they-are); needs an `https` or loopback origin | the rules above |
| `websockets` | carries WebSockets of HTTP/1.1 callers, and the `Origin` header | refused |
| `connect` | [opens TCP and UDP connections](connect.md#through-the-http-proxy) through the exit, as far as its `connect_allow` says, for callers with a grant for `http:connect` | refused |
| `cookies` | passes `Cookie` to the origin and `Set-Cookie` back; needs an `https` or loopback origin | dropped |
| `request_headers`, `response_headers` | passes these headers too, at most 24 each | the lists above |
| `request_body_bytes`, `response_body_bytes` | the largest body, up to 1 GiB | 1 MiB and 16 MiB, or the relay's own limits |
| `timeout_seconds` | how long one ordinary request may take, up to a day, and how long the exit waits for its answer to begin | the relay's `deadline_seconds`; 30 seconds at the exit |

Update the relays and the exit before you use a setting. An older relay
ignores it in the catalog, and an older exit refuses to start with it.

- **WebSockets:** the origin accepts or refuses each one, and its answer
  reaches the caller. One lasts until either end closes it, for at most a day
  and never past the caller's token. An end that stops reading for ten minutes
  is cut off. Each holds one of the exit's request slots, and a new one can
  [wait for a slot](#when-an-exit-is-full) as any call can. The tunnel never
  [compresses](#compress-bodies-inside-the-tunnel) one. HTTP/2 callers cannot
  open one. With `tunnel-relay/rolling-update`, the relay can send a 1012 close
  if the origin exchange breaks between frames. It tries for one second and
  skips that close when a frame is incomplete or the service already sent a
  close. A stalled write still has a ten-minute progress limit and shutdown
  has a ten-second limit. Default builds drop a broken exchange.
- **Cookies:** every service of a relay shares the relay's host name, so a
  browser would send one service's cookies to the next. Use them with one
  service, with callers that keep them apart, or with
  [public addresses](public-services.md), which give each service a name.
- **Headers:** `Host`, credentials, forwarding headers, content codings and
  names that the relay uses itself cannot be added. All headers of a message
  still have to fit in 8 KiB, 32 fields and 4 KiB for each value. A request
  with a header that is not allowed is refused; such a header in a response is
  left out.

### Passing requests as they are

`pass_through = true` is for a service that signs its callers in itself, such as
one at a [public address](public-services.md). It lets through:

- every end-to-end header in any number up to 128, `Authorization`, cookies and
  repeated ones included. All of them together may have 16 KiB;
- any path and query as sent, up to 8 KiB each;
- bodies with any content coding, unread, up to 1 TiB or your
  `request_body_bytes` and `response_body_bytes`;
- answers that take a day to begin or to end, or your `timeout_seconds`.

What belongs to one connection never crosses: `Connection` and the headers it
names, `Transfer-Encoding`, `Upgrade`, `Proxy-Authorization`. WebSockets still need
`websockets`. The relay takes its own token out of `Authorization`, so a caller of
the dedicated proxy cannot send another there; the relay also removes
`X-Forwarded-*` and other claims of a caller about its address. A service at a
public address gets the client's `Authorization` and the relay's `X-Forwarded-*`.

If the origin does not accept, or closes without an answer, the exit answers 502
with `agent-uplink-error: service_unreachable`. A GET, HEAD, OPTIONS or TRACE without a
body is sent once more if the origin closed a connection that it had answered on
before, and not a byte came for this request.

At a public address the relay does the same when an exit's connection ends with a
request on its way, for example because the exit goes to another relay of the
cluster. The relay that the client asked decides, and it sends a request at most twice:

| Request | The service has certainly not seen it | The service may have seen it |
| --- | --- | --- |
| GET or HEAD, no body, no `Upgrade` | once more | once more |
| Any other method, no body | once more | never |
| With `Upgrade`, a WebSocket's too | once more, through the proxy only | never |
| With a body, whatever the method | never | never |

- "Certainly" is what the exit's relay says: `not_dispatched`. Without that word the
  service may have seen the request.
- Only a request without an answer goes again. Once the head of an answer is here, the
  client gets that answer. If it breaks off later, the client sees it break off.
- The second try goes to the relay where the exit is by then, and waits for it as any
  request does, for up to two seconds.
- If the second try brings no answer either, the client gets what the first one came to:
  502, and there is no third.
- Both tries together have the 300 seconds of one call until an answer begins.
- A public address names one exit. A call to an [exit group](#active-active-client-groups) can't come
  this way, so a group's own second choice never adds to these two tries.

## Safe curl request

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

The token needs the configured tenant OIDC issuer and audience and the `http:invoke` scope. `/status?detail=1` reaches the fixed `https://api.example.com` origin. A non-success origin status streams back and a redirect is not followed.

## Active-active client groups

For a large tenant, read [how Redis narrows a group lookup](exit-fleets.md#how-redis-narrows-a-group-lookup)
and the [offline index upgrade](exit-fleets.md#upgrade-an-existing-namespace)
before changing an existing installation.

Give A and B separate [device identities](device-certificate-lifecycle.md).
For the same logical service, each device exports the same service UUID.
The two exports can point to different instances of the same application.
Each device maintains its own control and data sockets and rotates them
independently. The relay controls group membership through service records.

| Device | Catalog device UUID | Service UUID | Eligible when |
| --- | --- | --- | --- |
| A | `33333333-3333-4333-8333-333333333333` | `88888888-8888-4888-8888-888888888888` | A is online and this caller can invoke the service on A |
| B | `44444444-4444-4444-8444-444444444444` | `88888888-8888-4888-8888-888888888888` | B is online and this caller can invoke the service on B |

Under `[service]` in each catalog record, use the same group UUID

```toml
type = "http-forward"
id = "88888888-8888-4888-8888-888888888888"
http_forward_profile = "http-proxy-v1"
exit_node_group_id = "77777777-7777-4777-8777-777777777777"
forward_authorization = true
operations = ["http:invoke"]
```

For the first device, uncomment the group in the [bootstrap example](../examples/m6-catalog-proxy.toml).
For each additional member, use `add-device` with its own certificate, then
`add-service` with the tenant, that device, a display name and the fields
above. Use `set-grant` separately for each user, device and service. A group
never grants access. An existing direct-only service can stay in place while
you register a new shared service on each client.

Give every service record in a group the same `proxy_options`. The relay does
not compare them when it picks an exit, so a call that one member allows can be
refused by another. Let callers use a new setting only once every member has it.
Give them the same `http_body_zstd` too: a call to a member that refuses it
stays plain, and one to another member does not.

To address the group, replace the direct exit-node selector with
`X-Exit-Node-Group-ID`. Keep the same service ID and the same TLS settings.

```bash
(
  set +ax
  set -euo pipefail
  unset TOKEN
  read -rs -p 'Short-lived caller token > ' TOKEN
  printf '\n'
  curl -q --proto '=https' --tlsv1.3 --curves X25519MLKEM768 \
    --max-time 30 \
    -H 'X-Exit-Node-Group-ID: 77777777-7777-4777-8777-777777777777' \
    -H 'X-Service-ID: 88888888-8888-4888-8888-888888888888' \
    'https://relay.example.test:8443/status?detail=1' \
    --header @- <<HEADERS
Authorization: Bearer $TOKEN
HEADERS
)
```

Each ingress relay rotates through authorized, eligible devices in UUID order
for this tenant, caller, group and service. With `exit_groups = "local-first"`
in its file it prefers its own exits and
[leaves them only when they are overloaded](exit-groups.md#which-exit-a-call-goes-to). The relay checks fresh ownership,
uses its local session state or a verified peer route, and rechecks the
selected service and grant before opening a stream. During a scheduled
handover, the relay first tries every eligible ready sibling. When
all their per-owner slots are taken, a locally frozen exit with the
negotiated [Bulk-64 or small-256 settings](http-forwarding.md#long-distance-http-profiles)
can hold a new proxy admission for at most 1.5 seconds. The relay reserves
one permit before reading the body. The owner enforces the existing
per-exit, tenant, relay and deadline limits. If every eligible exit is
locally frozen, round-robin selection and each exit's normal bounded
rotation hold still apply. A remote lease gives
no immediate view of the remote owner's freeze. A remote lease may still
be converging on a disconnect. A last-moment disconnect can therefore fail
one call. The next request makes a fresh selection. No accepted request is
replayed on a sibling. A group balances new requests and never migrates an
in-flight response.

- With one eligible member, all new calls go to that member. With no eligible
  online member, an authorized caller receives HTTP 503 before dispatch.
- With no visible authorized member, the relay returns HTTP 404. Mixed or
  duplicate selectors are rejected. Direct calls never fall over to a sibling.
- One Redis script reads the caller, up to 32 visible members, and each
  member's grant and owner, on a single relay and with peers alike. The chosen
  member's grant is then judged as for a call that names the exit. A call that
  [waited](#when-an-exit-is-full) reads its exit again.
  A failed lookup or timeout stops dispatch, even if a sibling is ready.
  The relay also refuses larger groups before dispatch.
  See [what a group costs](exit-groups.md#what-a-call-costs).
- Before reading the body, the ingress relay reserves one request slot on
  the next eligible exit in turn. If A has reached its per-owner limit on
  this relay, a new group request can go to B. When no permitted
  candidate has a free slot, the call [waits briefly](#when-an-exit-is-full).
  After that the relay returns HTTP 429 with `ADMISSION_LIMIT`
  and `not_dispatched`. A full relay lets the request [wait
  too](#when-the-relay-itself-is-full), and rejects it when it finds no place. It checks the token's signature first, so a request without a
  valid token gets `401` there too and takes no slot. Each relay tracks its own slots. This check cannot predict
  a later refusal at a remote owner, on the stream or at the destination.
- Each relay keeps up to 1,024 independent round-robin positions. A restart
  or eviction resets the position. Sessions, grants and bearer tokens are
  never cached in that table.

### When an exit is full

A proxy call to a full exit waits briefly for a free slot, first come, first
served. If no slot comes free in time, it gets the `429 ADMISSION_LIMIT` answer above. A
call that waits has read no body, reached no exit and holds no relay-wide
permit, so waiting takes no capacity from other exits or tenants. After the wait
the relay reads the grant again before it dispatches the call. A group call
takes the first free slot on any permitted exit, and passes over an exit that
has gone offline.

A call can get its slot while the exit replaces or recovers its data connection.
The owner then holds or refuses new calls for a moment. A call that waited keeps
its slot and tries again, so the refusals do not empty the queue. It does so
only when the owner says that it sent nothing, and only starts a try before the
longest wait is over. The relay reads the grant and the exit's owner again
before each try. A group call moves once to another exit with a free slot when
its exit is recovering. If the exit is not ready in time, the caller gets the
owner's `503`, which is safe to retry. Calls that did not wait get that answer
at once.

| Limit | Default profile | `small-256` | Setting |
| --- | ---: | ---: | --- |
| Longest wait | 1 s | 2 s | `exit_wait_ms`, 0 to 5,000 |
| Calls waiting for one exit of a tenant | 32 | 1,024 | `max_waiting_per_exit`, 0 to 4,096 |
| Calls waiting for one tenant | 64 | 2,048 | Twice the limit for one exit |
| Calls waiting on one relay | 128 | 4,096 | Four times the limit for one exit |
| Places on an exit that one caller leaves to others | None | At least 64 of 256 | `share_exit_between_callers`. On for `small-256`, off otherwise. |
| Relay-wide permits that calls which waited may not take | 16 of 128 | 64 of 512 | `new_call_reserve`, from 0 to below `max_pending_operations`. Default one eighth. |

The relay refuses at once when a limit is reached. The `message` in the answer
says which limit it was. A waiting call holds its request head, at most 32 KiB,
so 1,024 calls can hold up to 32 MiB.

The relay's metrics [count how each wait ended](production-monitoring.md#calls-that-wait-for-a-full-exit)
and how long it took.

To turn the wait off, set either setting to `0`. A full exit then refuses at
once. Other routes, such as MCP, always refuse a call to a full exit at once.

`max_pending_operations` limits the running calls on the whole relay. It can be
1 to 8,192, and at least 512 with `small-256`. Its default stays 128. Raise it
when several busy exits share one relay. A waiting call does not count.

Once a call gets its slot it needs one of those permits again. Without a limit, a
long backlog for two exits would take each permit that comes free, and calls to
an idle exit would get `429`. So calls that waited leave `new_call_reserve`
permits for calls that did not wait. The cost is that several exits with a
backlog together run at most the other seven eighths. If one tenant has the
relay to itself, set the reserve to `0`, or raise `max_pending_operations`.

The reserve is not a limit for each tenant. With 64 places one tenant can still
fill the relay with calls to many exits that are not full.

With `small-256` callers share an exit. A caller is one user of the catalog. It
gets another place only while it holds fewer than three times the places that are
free: 192 of 256 when it is alone, about 110 each when two are busy, and fewer as
more join. So a caller whose calls hang, or who sends hundreds at once, cannot
take the exit from the others. Its further calls wait like those for a full exit,
calls of other callers pass them, and one caller gets at most 15 of 16 waiting
places.

The same share holds for `max_pending_operations`, over all exits: 384 of 512 for
one caller. Without it a caller whose calls hang on three or four exits would hold
every permit of the relay.

The exit's owner applies the share of the exit once more to the calls that come through all relays.
No running call is ended. Set `share_exit_between_callers = false` where one
account makes the calls of many people, for example a gateway in front of the
relay. A caller that opens a connection for each call can still use up
`listener_max_connections`, which counts before the relay knows who calls. Set it
well above `max_pending_operations`. Calls through [public addresses](public-services.md) are not counted this
way, because all their clients are one catalog user, and the edge has a limit for
each client.

### When the relay itself is full

A relay runs `max_pending_operations` calls at once. The next ones wait up to 2
seconds in a line of `max_waiting_calls`, and get `429 ADMISSION_LIMIT` when the
line is full or their time is over. It can be 0 to 8,192. The default is 1,024,
which covers a second of silence from Redis at 1,000 calls a second. `0` refuses
such calls at once. The line covers the HTTP proxy, MCP, the echo routes, the
filesystem and the lists of devices and services.

- The relay has read no body and asked Redis nothing for a waiting call. It
  holds its head and at most 4 KiB of the relay's own. The rest of a full line's
  memory is that of its connections: with small heads the relay grew by 27 MiB
  while 1,024 calls waited. A head can be up to 32 KiB. The line itself takes no
  memory while nobody waits.
- When Redis answers again, the line empties at the relay's own pace, since only
  calls with a place ask Redis. At 1,000 calls a second and 1.2 seconds of
  silence that took 0.9 seconds, with 2.5 times the usual commands.
- A caller is one issuer and subject, so one person's or one program's sign-in.
  It is not the customer: only Redis knows that, and a waiting call doesn't ask
  it. A customer with many sign-ins gets a turn for each of them.
  One with 1,024 sign-ins can still fill the line with a call of each. The next
  caller is then refused at once, as without a line.
  Later the relay could remember the customer from a caller's last admitted
  call, and share out the turns by that.
- Free places go round the callers that wait, one each in turn. In a full line a
  caller displaces the newest call of the caller with the most, unless it would
  then have as many itself. The displaced call gets the same `429` as one that
  finds the line full. It is marked `not_dispatched`, so it is safe to send again.
- The relay checks the token again after the wait. If it expired meanwhile, or
  its signing key was withdrawn, the call gets `401`. A call that waited for a
  full exit is checked the same way.
- Calls that waited for a full exit get every other place while both kinds wait.
- A call leaves the line when its caller goes away.

When permits run short, the last ones go to exits with few open calls. An exit
gets another call only while it has at most eight open for each permit that is
still free, and one with no open call needs only a free permit. Without this,
two exits that stopped answering took all 128 permits, and calls to every other
exit got `429` until those calls ended. No running call is ended for it, so a
slow exit keeps its long calls. By default one busy exit still runs its 64 calls,
and two run about 60 each. Further calls wait like those for a full exit. Raise
`max_pending_operations` if several busy exits need all their slots.

One busy exit alone runs at most eight ninths of `max_pending_operations`,
whatever its own limit: 113 of 128, 227 of 256 or 455 of 512. An exit with 256
slots needs 288 permits to use them all, and one with 512 slots needs 576.

A call whose caller has left gives its permit back, but the relay waits for its
exit until the deadline. Up to four such calls for each permit are kept that way.
Each holds 35 to 70 KiB.

Callers that open a connection for each call can meet
`listener_max_connections` first, 64 by default. The relay answers those with
`503 CONNECTION_LIMIT` before it knows which exit they want, so the rule above
cannot help them. Callers with HTTP/2 share one connection.

Public addresses have permits of their own, and their edge decides who gets a
stream. It leaves a quarter of them free, so this rule refuses none of its calls.

If an exit disconnects while calls wait for it, each call gets an answer. Calls
that name the exit get `503 DEVICE_OFFLINE` once they reach the front of the
queue. Group calls go to another permitted exit when there is one.

[Redis](redis-tls.md) remains the authoritative tenant catalog. Group
membership alone never grants access. The grant is still attached
to one tenant user, one device and one service, and is checked again after a
group member is selected. If that member belongs to another relay owner, the
local relay uses the verified owner/peer route and repeats the service and
grant checks there. It does not fall back to an arbitrary remote device or
caller-selected host.

Try the [interactive group walkthrough](https://agentuplink.dev/docs/http-proxy#groups).
Use the [load guide](http-load.md) to test payload size, concurrency and
data-socket rotation through two exits.
For a disposable local run on a Unix host with Python 3.11+, OpenSSL 3.5 or newer, curl,
`redis-server`, and the pinned Rust toolchain, run

```sh
cargo build --locked -p tunnel-exit-node -p tunnel-relay
python3 -B deploy/aws/local_demo.py --check
python3 -B deploy/aws/local_demo.py --interactive
```

The local demo creates fresh test keys and uses direct loopback mTLS. It
starts a relay, private TLS Redis, two exit clients and two synthetic services.
It binds only to loopback and creates its own temporary catalog; it does not
use `TEST_REDIS_URL` or an operator's Redis database. Press Enter to call the
group, `a` or `b` to call a client directly, `1` or `2` to toggle a client and
`q` to stop.
The [AWS demo](../deploy/aws/README.md) adds CloudFront in front of the device
listener.

The Envoy gate is separate from the relay-only demo. Run the offline service
contract tests and then the real local two-exit/two-Envoy verifier from the
repository root:

```sh
node --test examples/envoy/test-services.cjs
cargo build --locked -p tunnel-exit-node -p tunnel-relay
python3 -B examples/envoy/verify.py
```

The verifier requires Python 3.11+, OpenSSL 3.5 or newer, Node 26, Docker with the
already-present pinned images, `redis-server` and `curl`; it uses
`--pull=never` and only ephemeral loopback ports. It is synthetic/local-only,
does not contact AWS or a live issuer, and does not prove a hosted Envoy or
CloudFront deployment. The fixture's ext_authz exchange is local JWT
verification plus a scoped opaque token, not AWS STS.

## Provisioning

For a new namespace, validate, activate the first deployment incarnation, dry-run the catalog, write it, and start the relay

```sh
tunnel-relay check-serve-config --config /etc/agent-tunnel/relay.toml
tunnel-relay activate-first-incarnation --config /etc/agent-tunnel/relay.toml
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/catalog.toml --dry-run
tunnel-relay provision-catalog --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/catalog.toml
tunnel-relay serve --config /etc/agent-tunnel/relay.toml
```

The service record uses `type = "http-forward"`, `http_forward_profile = "http-proxy-v1"`, and `operations = ["http:invoke"]`. The grant gives the tenant user that one operation for the service. Keep its UUID equal to the device export UUID.

For another fixed upstream while `serve` runs, dry-run and apply a new service record and grant

```sh
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/service-api.toml --dry-run
tunnel-relay add-service --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/service-api.toml
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/grant-api.toml --dry-run
tunnel-relay set-grant --config /etc/agent-tunnel/relay.toml \
  --records /etc/agent-tunnel/grant-api.toml
```

Add the new service UUID and fixed origin to the device export. The caller changes only `X-Service-ID` and sends no destination header.

## Compress bodies inside the tunnel

Bodies cross the tunnel compressed with zstd. The origin and the caller still see the original bytes and headers. It is on by default, and each of these switches can turn it off:

| Where | Setting | Default |
| --- | --- | --- |
| Relay configuration, top level | `http_body_zstd = false` | on |
| Catalog service record | `http_body_zstd = false` | on |
| Exit configuration, `[limits]` | `http_body_zstd = false` | on |

> **Turn it off for a service whose bodies mix secrets with text that an outsider can choose.** The length of a compressed piece depends on both. Someone who can see tunnel traffic sizes, choose the text and repeat the call can learn the secret. An example is a page that shows a visitor's search text beside a session token. The tunnel cannot detect this, and since large `no-store` answers are compressed, `no-store` does not prevent it. [Which services should turn it off](compression.md#which-services-should-turn-it-off).

Bodies that are likely to hold a password, a session or a token always stay plain: every call whose path is about signing in, tokens or keys, every answer with `Set-Cookie`, and every answer with `Cache-Control: no-store` that is shorter than 64 KiB. [The rule](compression.md#why-each-piece-stands-alone) goes by names, so it misses a token on a path that does not say so. It sees through a path that is encoded two or three times, and leaves one that is encoded more often plain.

Turn it off for one service, while the relay runs:

```sh
tunnel-relay set-body-zstd --config /etc/agent-tunnel/relay.toml \
  --tenant TENANT_UUID --device DEVICE_UUID --service SERVICE_UUID --state off
```

The next request follows it, with no restart. `--state on` turns it back on. A service that several devices share has a record for each of them, so run it once for each. For a new service, put `http_body_zstd = false` in its record.

Only `http-proxy-v1` services compress bodies. MCP, ACP, computer control and files stay plain, whatever their record says. So do [public addresses](public-services.md), except for a tenant with [`[http_proxy]`](public-services.md#as-a-service-of-the-http-proxy), whose file can turn it off. In a cluster, a call stays plain if the relay it enters or the relay that owns the exit has it off. Restart a relay or an exit after changing its own setting; it applies to new sessions.

**When you upgrade a relay from a version where this was off by default:**

- A service record without the setting now means **on**.
- No earlier release had this setting, so none can have lost an `http_body_zstd = false`. Only builds of the main branch from December 26, 2026, did: they accepted `false` and did not store it, and the catalog does not show it. If you wrote `false` with such a build, run `set-body-zstd --state off` for that service again, with the new program, before you start a new relay. From this version on, `false` is stored and stays.
- Relays and exits from before this version keep working beside new ones. Their calls stay plain. Even an exit that could compress gets plain bodies until you upgrade it, because it does not know which bodies hold a token.
- **Upgrade all relays first. Then use the new settings.** An older relay refuses to start with `http_body_zstd`, `http_body_zstd_min_rtt_ms` or `http_body_zstd_max_busy_percent` in its configuration, and does not take a tenant's file with `http_body_zstd`.
- **To go back to an older version, take those lines out first.** Records with `http_body_zstd = false` can stay: older relays read them as off.

What to expect:

- **An exit less than 2 ms away gets plain bodies.** That is an exit in the relay's own data centre or on the same machine, where compressing costs more time than it saves. The relay takes the shortest round trip of its Pings to that exit, one every 10 seconds, so the first calls after an exit connects are compressed wherever it is. Set `http_body_zstd_min_rtt_ms` at the top level of the relay configuration to another distance, up to 1000. With `0` it compresses at any distance, for example to pay for less traffic between two zones.
- **A relay that is at least 85% busy opens new calls without compression**, until its load has fallen to about half of that. Set `http_body_zstd_max_busy_percent` at the top level of the relay configuration to another limit, from 1 to 100. `100` never stops. [What it does, measured](compression.md#a-busy-relay).
- Only the leg between relay and exit gets smaller. Calls from the client to the relay, and from the exit to the origin, do not change.
- It helps most when the connection cannot yet carry a whole body in one round trip: a new connection, a long distance or a large body.
- Pieces under 512 bytes, such as single chat tokens, go plain. So do images, archives and other content that is compressed already.
- Request and response size limits apply to the original size.

[Metrics and how to switch it off](operator.md#compressed-http-bodies) · [What else is compressed, and why not](compression.md)

## Retry rules and limitations

The relay and device do not replay an accepted request. A break or timeout can leave an upstream side effect ambiguous. A refusal marked retryable may include a bounded hint for an admission or rotation condition. Retry only before dispatch and only when the application can prove replay is safe. The client never follows redirects or forwards cookies or credentials. A grant covers all supported methods and paths on the selected origin. Expose only a service suitable for that caller.

## Origin connection reuse

The exit checks DNS and address policy on every request. After a complete
HTTP/1.1 response it can reuse that socket for the same service, configured
origin and approved peer IP and port. The relay adds an opaque
`http_pool_scope` to the authorized HTTP `OPEN` metadata. This SHA-256
digest binds the tenant, principal, exit node, service, grant revision,
session and epoch. A different value keeps the two connections separate.
The authenticated owner supplies this key. It grants no permissions and
is independent of the per-frame fingerprints used for tunnel recovery.
The exit consumes this value internally. It never sends it as an HTTP
header. Each request still goes through normal authentication, grants,
ownership and stream admission.

Each export holds at most 64 idle sockets. When it has 64, the one that
waited longest makes room for the next.
A socket stays idle for two seconds, or as long as the service says in
`Keep-Alive: timeout=`, less one second. The time runs from the service's last
byte, not from when a slow caller has read it. The second is there because a request that meets the
service's own close is lost. A header that is doubled or isn't a whole number
of seconds from 1 to a day counts as none. The owner can set the time for a
service, from 0, which keeps none, to 60:

```toml
[exports."88888888-8888-4888-8888-888888888888".proxy]
upstream = "https://orders.example.com"
keep_idle_seconds = 30
```

A shorter time from the service still holds. Set it for a service that is far
from the exit or uses HTTPS, and only below the service's own limit where the
service doesn't say it. nginx keeps 75 seconds and says nothing by default.
An older exit refuses to start with this setting.

The reuse lifetime of a socket ends at 60 seconds or 8,192 completed
requests. An in-flight request keeps its
socket until the exchange ends. Missing or malformed scope, workload
authorization translation, a close response, cancellation, early
response during upload or an incomplete response prevent reuse.
No caller, token or body is queued in the idle pool.

If the origin closes an idle connection during handoff, that request
can fail with unknown execution. The exit never resends it. The next
request can dial a fresh socket. The two WebSocket tunnel connections
and the bounded third socket during rotation are independent of the
HTTP connections from the exit to its configured destinations.

## Local verification

Run the synthetic gate against a disposable local Redis instance

```sh
export TEST_REDIS_URL=redis://127.0.0.1:6379/
cargo run --locked -p tunnel-test-harness -- verify-http-proxy
```

It exercises two devices, multiple services, authorization and identity isolation, fixed routing, request shape, selector and credential stripping, redirect refusal, unavailable upstream handling, and a synthetic CloudFront origin path. It does not contact AWS or prove a hosted CloudFront deployment.
