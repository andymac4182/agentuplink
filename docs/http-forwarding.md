# Bounded HTTP forwarding over a logical tunnel stream

For a device-configured origin and ordinary HTTP paths, see the
[HTTP proxy profile](http-proxy.md). It uses the same stream, owner and
cancellation rules with distinct routing headers and header allowlists.
The implementation history below describes the original adapter profiles.

Status: implementation contract, 2026-09-09; amended 2026-09-15. The pure codec (implementation gate 1) is implemented in `crates/tunnel-http-forward`, with the choices it pins listed under [Pinned in code (gate 1)](#pinned-in-code-gate-1). The in-process streaming bridge (implementation gate 2) is implemented in `crates/tunnel-http-bridge` over a bounded in-process stand-in for the logical stream, with its choices listed under [Pinned in code (gate 2)](#pinned-in-code-gate-2). The real Axum → owner HTTP/3 → device WebSocket path (implementation gate 3) is implemented across `tunnel-protocol`, `tunnel-http-bridge`, `tunnel-relay` and `tunnel-exit-node`, with the harness gate `verify-m3-http-forward-real-path`; its choices and its unproven residue are listed under [Pinned in code (gate 3)](#pinned-in-code-gate-3). Rotation, the control `CANCEL`/queued RESET race and `outcome_unknown` (implementation gate 4) are implemented with the harness gate `verify-m3-http-forward-rotation`; its choices and residue are listed under [Pinned in code (gate 4)](#pinned-in-code-gate-4). **All four implementation gates are verified local at `db1da30`, 2026-09-16** (task rows M3-05, M3-06, M3-07 and M3-08): gates 1 and 2 through their crate suites inside the green workspace run and through the two path gates, and gates 3 and 4 through those gates directly, each passing 7 of 7 runs at that revision — 3 inside `scripts/m3-harness-verify.sh` and 4 standalone. Gate 5 is verified local for MCP only; beyond MCP it remains implemented, awaiting verification, and no ACP or CUA profile exists (M8 and M5). The residue each gate lists stays open, including HTTP/2 consumers, and so do the M7 defects M7-C80, M7-C81, M7-C82, M7-C83, M7-C84 and M7-C85.
- The enumerated per-profile allowlists and the buffer-before-dispatch policy for `mcp-2026-07-28` and `mcp-2025-11-25` are pinned in [mcp.md](mcp.md#pinned-in-code-m3-01-and-m3-02).
- A production relay serves an HTTP export only for profiles named in its `[http_forward]` configuration, and only to a catalog service whose `http_forward_profile` capability names one. Everything else still answers 404.
- The gate-5 fixture run so far is the official rmcp client and server through the in-process gate-2 bridge. The real-path MCP run is M3-03.
- ACP (M8) and the typed CUA facade (M5) profiles remain gate-5 work.

This document defines **`http-forward/1`**, an internal Agent Tunnel encoding; it is not a new public HTTP or ACP standard.

The intended route is **cloud agent → Agent Tunnel's Axum API → optional owner HTTP/3 hop → existing device data WebSocket → desktop adapter**. Responses follow the reverse route. The desktop adapter can be an in-process ACP HTTP-to-stdio service, an MCP bridge, or a typed CUA HTTP facade. The client CLI opens the device connections; no public inbound desktop port is required.

Read [runtime.md](runtime.md), [cluster.md](cluster.md), and [protocol.md](protocol.md) for authentication, owner fencing, admission, outer frames, credits, and socket rotation. This encoding preserves HTTP request/response structure; adapter documents retain authority over their application lifecycles and permissions.

## One exchange, one stream

An [idle HTTP/1.1 connection](http-proxy.md#origin-connection-reuse)
can serve sequential exchanges at one exit. Each exchange still uses a
new authorized tunnel stream. The optional `http_pool_scope` travels on
the outer `OPEN` only. It stays out of the record codec, the caller and
destination headers, and the private peer request. After the exit hands
a request to its origin connection, it never retries it on a fresh socket.

An authorized `OPEN` selects a fixed device export, its application compatibility profile, and `http-forward/1`. The accepted context binds tenant, principal, device, service, owner token, grant version, operation/request IDs, deadline, and negotiated byte limits. These authoritative fields are outside the HTTP heads. The caller cannot override them with HTTP headers, JSON fields, paths, or an embedded URL.

One admitted logical stream contains exactly one HTTP request in the owner→device direction and one HTTP response in the device→owner direction. A second HTTP request needs a new stream. A long-lived SSE GET keeps its stream; concurrent ACP POSTs get separate streams bound to the same independently authorized ACP connection. There is no HTTP pipelining or request multiplexing inside one logical stream.

The owner and device run this codec after the outer protocol has ordered and deduplicated DATA payloads. Bytes from successive DATA frames form a continuous byte stream in each direction. Record headers/payloads may cross DATA frames, and one DATA frame may contain several records. Outer WebSocket, HTTP/3, and DATA boundaries never define HTTP body or JSON-RPC message boundaries.

The cluster peer route wraps these records in its independently authenticated admission envelope. It preserves ordered request/response bodies and uses no new HTTP/3 route or arbitrary destination. An owner remains the sole authority for tunnel sequences. Consumer credentials may reach the owner for independent verification as specified in the cluster contract; they never appear in the device's HTTP heads.

## Exact v1 record encoding

Each record begins with this fixed eight-byte header. Integers use unsigned network byte order. `payload_length` excludes the eight-byte header.

| Offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 1 | Record kind |
| 1 | 1 | Flags, exactly zero in v1 |
| 2 | 2 | Reserved, exactly zero |
| 4 | 4 | Payload length |
| 8 | Declared length | Payload |

| Kind byte | Name | Payload |
| --- | --- | --- |
| `0x01` | `REQUEST_HEAD` | Bounded UTF-8 JSON request head |
| `0x02` | `RESPONSE_HEAD` | Bounded UTF-8 JSON response head |
| `0x03` | `BODY` | 1–65,528 raw body octets; no base64 or JSON escaping |
| `0x04` | `END` | Exactly zero bytes |
| `0x05` | `BODY_ZSTD` | One compressed piece of the body, only on a stream that [agreed to it](#compressed-bodies). Bytes 2–3 hold the original length |

The maximum complete record is 65,536 bytes, fitting the default DATA payload ceiling when unsplit. HEAD payloads have the smaller 16 KiB cap below. Reject unknown kinds, nonzero flags, nonzero reserved bytes (bytes 2–3 of `BODY_ZSTD` are a length instead), invalid kind-specific lengths, and allocation overflow immediately after reading the fixed header. The selected application encoding supplies the version; no redundant magic, stream ID, or application sequence number is added inside each record.

For example, the BODY record containing ASCII `hello` is:

```text
03 00 00 00 00 00 00 05 68 65 6c 6c 6f
```

The END record is always:

```text
04 00 00 00 00 00 00 00
```

The incremental decoder retains at most one unfinished eight-byte record header, one bounded HEAD, or one bounded BODY fragment. It must stream BODY fragments into credited downstream buffers; it must not collect the entire HTTP body before emitting it. Partial records have a fixed completion deadline and share the stream's queue/byte budget.

### Compressed bodies

`BODY_ZSTD` carries the same body bytes as `BODY`, compressed. A stream uses it only when both ends agreed to it at OPEN ([negotiation](protocol.md#compressed-http-bodies-m6-c867)). On any other stream it is an unknown kind and ends the call with `HTTP_BAD_RECORD`.

Each record stands alone: it is one zstd frame of 512 to 16,384 original bytes, with no history from earlier records. Heads are never compressed. The header must satisfy all three rules before any payload is read:

- the original length is 512 to 16,384 bytes
- the payload is shorter than the original
- the original is at most 32 times the payload

The first ten payload bytes are the frame's own header, and the record header fixes every one of them. A receiver compares them before it calls the zstd library, which rules out extra frames, dictionaries, checksums, trailing bytes and false sizes. Expansion must then give exactly the original length.

The sender tries only pieces that can gain. It sends a plain `BODY` when a piece is small, when the content type says that it is compressed already, or when compression saves less than a sixteenth. Body limits, `body_length` and deadlines apply to **original** bytes. Credit, replay and queues count **wire** bytes.

This is not HTTP content encoding. The origin and the caller see the original bytes and no new header.

A corrupt record ends the call with `HTTP_BAD_RECORD`. When the exit collects a fixed POST before it calls the origin, the origin is never called. Otherwise the origin sees the request break off, never a clean end. The relay can also answer `HTTP_STREAM_INTERRUPTED` with execution `unknown`, if the exit's reset arrives before its reason. In a response, the caller sees the body break off.

### Request head schema

All fields below are required; there are no additional fields in v1:

```json
{
  "method": "POST",
  "path": "/acp",
  "query": "",
  "http_version": "2",
  "headers": [
    ["content-type", "application/json"],
    ["accept", "application/json, text/event-stream"],
    ["acp-connection-id", "connection-demo"],
    ["acp-session-id", "session-demo"]
  ],
  "body_length": null
}
```

`method` is one of `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, or `OPTIONS`, restricted further by the selected route; `path` is a canonical path within the selected local service; `query` is the validated query component without `?`; `http_version` is the accepted consumer HTTP version (`"1.1"` or `"2"`), not the peer protocol. The ingress derives that version from its HTTP connection. ACP's HTTP/2 requirement is checked before admission and again against the selected profile.

`headers` is an ordered array of exactly two-string arrays, preserving separately allowed repeated field values. `body_length` is either `null` for an unknown streaming length or a canonical unsigned decimal string (`"0"` or a nonzero first digit followed by decimal digits), at most `u64::MAX`. No signs, leading zeros, floating point, or JSON-number coercion. Every request also has a finite configured cumulative body limit regardless of this field.

### Response head schema

All fields are required, with no additional fields:

```json
{
  "status": 200,
  "headers": [["content-type", "text/event-stream"], ["cache-control", "no-store"]],
  "body_length": null
}
```

`status` is an integer from 200 through 599. There is exactly one final response head. No reason phrase, raw status line, or informational 1xx record is carried. The ingress handles `Expect: 100-continue` locally after authorization/admission; backend 100/103 responses are consumed locally. A 101 upgrade, CONNECT, or protocol switch is unsupported by this profile and must fail before establishing a different tunnel.

`body_length` describes **actual response body bytes**, not a selected representation's hypothetical size. Responses to HEAD and status 204, 205, or 304 require `"0"`, no BODY, and END. Omit forwarded Content-Length metadata for these responses in v1: the device adapter drops a handler's representation-size Content-Length on a HEAD or 304 response rather than forwarding it, accepts only `0` on 204 or 205, and still rejects any actual body bytes. Applications requiring the representation-size hint need an explicit extension. Ordinary response lengths follow the request head's decimal-string rules.

JSON heads must be one object, contain valid UTF-8, and reject duplicate keys, unknown keys, invalid types, and trailing non-whitespace data. Require valid Unicode scalar values when decoding escapes. Do not rely on a deserializer that silently accepts duplicate keys or replaces invalid text. Whitespace and object-key order are insignificant; JSON serialization need not be canonical because identity is bound through authenticated admission rather than head signatures.

## Directional state machine

The successful grammar is:

```text
owner → device: REQUEST_HEAD, BODY*, END, outer FIN
device → owner: RESPONSE_HEAD, BODY*, END, outer FIN
```

| State | Accepted input | Transition |
| --- | --- | --- |
| `AwaitHead` | Correct head for this direction | Validate all fields and policy, then `Body` |
| `Body` | Nonempty BODY | Stream bytes, update checked counters, remain `Body` |
| `Body` | END | Check declared/actual length and body restrictions, then `AwaitFin` |
| `AwaitFin` | Outer ordered FIN, with no extra data | Mark direction complete |
| Any unfinished state | Outer RESET or unrecoverable carrier failure | Mark direction interrupted; preserve known dispatch state |

A second head, wrong-direction head, BODY before HEAD or after END, repeated END, record bytes after END, FIN before END, or EOF within a record is a protocol error. FIN must follow the final DATA containing END in sequence order, has no HTTP-record payload, and consumes the outer protocol sequence as usual. Request FIN half-closes only the request; it does not close the response stream or cancel the operation.

Directions progress independently. A backend may begin a final response after request HEAD and before the upload ends; the bridge must read/write both directions concurrently. This is essential for streaming and early rejection. An early response does not by itself claim request-body completion. Continue bounded upload forwarding or discard under the adapter's explicit rejection policy. If the response fully completes first, the request sender may reset an unfinished upload; preserve the already completed HTTP response while aborting remaining request work. Never fabricate a successful request END for bytes that were not received.

Do not dispatch an unvalidated head. The initial JSON-command profiles for ACP, MCP, and typed CUA additionally wait for their complete bounded request body and schema/policy validation before invocation; generic HTTP framing alone cannot authorize a partially parsed command. This is a selected-profile policy, not a universal requirement that every MCP HTTP request be buffered. A profile permitting streaming request dispatch must declare its partial-write/cancellation semantics, validation boundary, and budget before forwarding early body bytes to a mutating backend.

## Paths, headers, and HTTP normalization

This is a fixed-export bridge, not a general reverse proxy. The public route maps to a configured local service path. `path` has at most 1,024 ASCII bytes, starts with exactly one `/`, and uses only `/`, ASCII alphanumerics, `-`, `.`, `_`, and `~`. Reject empty, `.`/`..` segments, repeated slashes, backslashes, percent escapes, query/fragment delimiters, absolute URLs, authority forms, and NUL. `/` alone is valid only if that export declares it. The complete method/path pair must match an advertised route; filesystem names and user data belong in the adapter's typed body/parameters rather than a path splice.

`query` is empty unless the service profile names allowed query parameters. Maximum 2 KiB and 32 pairs; validate percent escapes and decode exactly once for policy checks. Reject invalid UTF-8 or decoded controls, unrecognized keys, credential-bearing parameters, and duplicates unless that specific parameter permits them. Preserve the accepted original query bytes for the target; downstream code must not perform a second authorization decode. A query cannot select another service, backend address, executable, or workspace.

Header names are lowercase ASCII HTTP token characters, 1–128 bytes. Values contain printable ASCII or horizontal tab only, at most 4 KiB; reject CR, LF, NUL, other controls, and obsolete folded lines. Trim boundary optional whitespace once at ingress. Permit at most 32 field entries and 8 KiB of total decoded name/value bytes, including repeats; the serialized head must still fit 16 KiB. Singleton fields must occur once; accepted list/repeated semantics belong to the profile, never generic comma concatenation.

Apply direction-specific header allowlists at ingress, owner, and device. Candidate fields include content type, accept, cache policy, request conditions, and the selected ACP/MCP version/session metadata. The implementation PR must enumerate the actual set for each pinned application profile. An unknown application header fails validation; it is not silently treated as supported.

Never pass HTTP routing/framing authority or credentials through this array: `host`, `connection` and every field it nominates, `keep-alive`, `proxy-connection`, `transfer-encoding`, `te`, `trailer`, `upgrade`, `expect`, `content-length`, `authorization`, `proxy-authorization`, `cookie`, `set-cookie`, forwarded identity headers, or `x-agent-tunnel-*` internal metadata. Public-layer OAuth challenges, browser cookies/CORS, and operation-ID headers are constructed by the authenticated ingress layer. Adapter-owned backend credentials are inserted locally from fixed configuration. Do not forward private backend WWW-Authenticate challenges as if they were relay login instructions.

The HTTP libraries validate their own message framing before the bridge strips transport headers. Reject conflicting/duplicate Content-Length and conflicting Transfer-Encoding/Content-Length requests before dispatch rather than laundering them through normalization. Decode HTTP transfer framing into body octets once; never copy chunk-size lines into BODY. Validate any incoming Content-Length against the actual bytes and carry its checked length as `body_length`. The receiving HTTP adapter may generate its own Content-Length or streaming framing from that typed value; it must not copy consumer framing verbatim. [HTTP field forwarding and length semantics](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1), [HTTP/1 message framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3)

No trailer records exist in v1. Reject declared trailers before dispatch; a nonempty trailer discovered during body reading causes a scoped reset rather than silently dropping potentially meaningful metadata. For the initial profiles accept identity content encoding only, request identity from fixed HTTP backends, and reject unsupported encodings. This prevents hidden decompression from changing body limits or byte counters. [Compressed bodies](#compressed-bodies) are a tunnel record, not a content encoding: both limits and counters use the original size. Other encodings require an explicit bounded profile.

Never follow backend redirects automatically. A permitted Location value must be mapped to a public route within the same authorized export; private addresses, credentials, or cross-service targets are errors. Fixed local HTTP services use operator-configured targets and no caller-supplied host/proxy settings. In-process desktop handlers construct typed Rust HTTP requests directly and require no local listener.

## Backpressure, streaming, and deadlines

BODY data is raw binary; preserve byte order and content exactly. For SSE, forward its headers and body bytes incrementally without parsing/reformatting events, inserting synthetic events, joining complete messages, or waiting for END. Body chunks may split UTF-8 characters, JSON, SSE lines, and blank event delimiters. The application/SSE parser consumes the reconstructed HTTP body. Flush available output promptly; response buffering and compression must be disabled in any proxy in front of the deployed streaming route. That rule is about proxies outside the tunnel; `BODY_ZSTD` records are sent as soon as their bytes arrive and never wait for more.

Every record byte, including headers and HEAD JSON, is charged to the existing directional credits and device/session budget. Per-hop pending queues also obey [cluster.md](cluster.md): initially 256 KiB per peer stream, 8 MiB per peer connection, and bounded request counts. The HTTP adapter has no independent unbounded body/event queue. Read upstream only with downstream capacity; do not issue WINDOW_UPDATE merely because bytes moved to another queue that remains charged. A replay of an existing outer sequence consumes no new logical credit.

The common profile requires concrete per-request request/response cumulative byte limits and a wall-clock deadline at admission. Known lengths above the selected limit fail before BODY allocation. Streaming responses may have a larger configured cumulative limit than finite JSON responses, but no unlimited sentinel is allowed. The adapter chooses useful finite limits and reports them in service discovery; the lower deployment/global limits still apply.

Starting transport progress budgets: first HEAD within 10 seconds after OPENED, a partly received record completed within 10 seconds from its first byte, output-credit stall bounded to 30 seconds, and FIN within 10 seconds after END. HEAD/record/FIN progress clocks pause only while this endpoint's recorded rotation freeze prevents sending, or while this receiver has deliberately withheld credit; the independently bounded overlap/credit-stall timers keep those pauses finite. The absolute application deadline never pauses. Application silence between records is governed by the ACP/MCP/CUA profile; an SSE connection is not killed merely because it has no current event. These values are configurable with hard ceilings. Trickled bytes do not restart progress budgets, and unrelated heartbeats do not extend them.

Reserve bounded control capacity for cancellation, reset/error handling, drain acknowledgments, and terminal status. A credit-stalled BODY cannot prevent the owner from processing cancellation. Do not hold a shared mutex across socket, HTTP-body, or child-process I/O; supervise separate directional pumps with one exchange owner and explicit shared terminal state.

### Large proxy uploads

When the receiving relay owns the exit and the validated request declares
more than 64 KiB, the HTTP proxy can send up to four already queued fragments
in one tunnel DATA frame. It never waits to fill a batch. The decoder reads
the same ordered byte stream, so a HEAD or END record may share a frame with
BODY bytes. A FIN, RESET or fragment that would exceed the limit stays next
in line. All included bytes remain charged until the carrier accepts the
write or cancellation drops it. An urgent reset can still interrupt a blocked
write.

Peer validation, other protocols, smaller requests, requests without a
declared length and the response path keep their original fragment order
without combining writes.

### HTTP windows on smaller relays

These are the default limits. For bulk transfers on high-latency links,
see [larger windows](#larger-http-windows) and budget memory at both ends.

An exit advertising `http-window-split-v1` in `HELLO` can split a
response record across small writes. The relay picks the two directions
independently when it sends `OPEN`. The exit sends responses using
`initial_send_window` and receives requests using `initial_receive_window`.
The owner uses the opposite directions. Neither side shrinks an existing
grant when another stream opens, a socket rotates or a session recovers.

* **Requests.** Initial credit is the smallest of 128 KiB, one sixteenth
  of the relay's data limit and the exit's advertised ceiling. The data
  limit excludes 128 KiB reserved for control. A 256 KiB session at
  either end starts with 8 KiB. At the default 4 MiB relay and 8 MiB
  exit it starts with 128 KiB.
* **Responses.** Each starts with at most the request credit. The relay
  sets aside at most three quarters of its data limit, capped at 2.5 MiB,
  for response windows. It counts all active grants, even on empty streams.
  The exit also limits outstanding replay locally. It leaves the smaller
  of 256 KiB or half the bulk budget available for inbound traffic, then
  divides the rest by three for replay, encoded frames and waiting writes.
  This local response pool has the same 2.5 MiB ceiling.
* **Exit replay.** The exit reserves a minimum for each of 64 possible
  streams. When a new exchange starts, the exit divides the bytes above
  those minimums among active responses, including the new one. The new
  limit includes one minimum plus that share, capped by unclaimed space
  and the credit in `OPEN`. The relay's wire credit remains unchanged.
  This prevents the first streams to finish from repeatedly taking most
  of a small pool while their siblings wait for acknowledgements.
* **Under load.** At default sizes a new stream can get the full 128 KiB
  for each of the first 13 simultaneous responses. The [budget calculation](../crates/tunnel-http-bridge/src/stream.rs)
  leaves at least 16 KiB for each of the remaining slots. A new stream
  gets up to its equal share of the pool, rounded down to a power of
  two, subject to space already promised. A read restores only the
  bytes it consumed. An ACK releases replay without increasing credit.

For example, a 256 KiB exit queue leaves 32 KiB for response replay,
with a 256 B minimum per slot and 16 KiB to share. With 8 KiB of
negotiated credit, the first four concurrent responses can have local
limits of 8 KiB, 8 KiB, 512 B and 512 B. When one of the large responses
finishes, its replacement gets 4 KiB. As the original responses finish,
four concurrent replacements can each use 4 KiB. Existing streams keep
their limits until they finish. Use the [queue checks](http-load.md#compare-small-and-large-requests)
to measure both throughput and slow requests when reducing memory.

Keep the default 8 MiB exit queue for bulk services unless you have measured
the smaller queue at the expected latency. At 512 B of local replay, a
4 MiB reply needs at least 8,192 rounds of credit or acknowledgement.
At 5 ms per round that is about 41 seconds, beyond the load tool's 30-second
timeout. A larger window on a sibling cannot lend memory to this stream.

An older exit needs credit for a whole 64 KiB response record. A lone
request gets at least that much response credit, up to 128 KiB. While
another reader is active, a new one gets 64 KiB. Before dispatch, the
owner counts existing queue charges, the unused part of each live
reader's window and the proposed grant against the same three-quarter,
2.5 MiB limit. Buffered responses count once. Unacknowledged request
bytes still count after cancellation. With a 256 KiB queue only one
legacy response fits. At defaults a 128 KiB response and 38 more
64 KiB grants can fit if no other bytes are charged.

When a live reader can free room, a caller waits up to one second in
total. Closing any reader wakes it. The owner rechecks the same session,
grant, token lifetime and available room before sending an OPEN.
If no reader can free space or the wait expires, the caller receives
HTTP 429 `STREAM_LIMIT` before dispatch. Pressure that develops
[after dispatch](m4-47-data-boundary.md) can still interrupt an
individual stream. No POST is replayed.

The relay advertises 1 MiB of [HTTP/2 connection credit](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.2)
to callers. A single upload can use all of it by default. At 200 ms RTT
that carries about 5 MiB/s of uploads on one connection, whatever its
concurrency. A relay with `http_window_large_pool = true` instead gives
its first 16 simultaneous HTTP/2 caller connections 16 MiB each, about
80 MiB/s at 200 ms. Later ones get 1 MiB until a slot is returned, so the
listener promises at most 240 MiB more than before. Each request can
still use 1 MiB. The `small-256` profile also raises those connections
from 100 streams to 256, the calls that one exit runs. A relay with the
`http-proxy-v1` profile adds the calls that may [wait for an
exit](http-proxy.md#when-an-exit-is-full), up to 1,024 streams. The count
is never above `max_pending_operations`, because a call needs one of those
permits before it can wait. So **1,024 streams need
`max_pending_operations = 1024` or more**. The minimum of 512 gives 512
streams, and further calls wait at the caller. The relay
buffers at most 128 KiB of response for each HTTP/2 stream that the
caller does not read. Without the large pool and with a relay
queue **below 1,152 KiB**, the data budget divided by 16 is less than
one full record. A request may have to wait for the legacy slot above.
The listener then limits each HTTP/2 upload to 128 KiB, leaving room
for the active upload to finish. Eight paused streams can still fill
the connection. The relay chooses the setting before it knows the exit,
so it also applies to new exits on that listener. On a high-latency path
this can [slow a single upload](production-readiness.md#caller-latency).
On larger relays an upload waiting for a legacy slot can hold all
the connection credit until admission or the one-second refusal.
Limit concurrency while [upgrading older exits](production-readiness.md#mixed-versions).
The caller sets its own windows for response bodies.

Start the updated relay before the exits. An older owner ignores the
[exit credit ceiling](protocol.md#flow-control-and-fairness). The updated
exit still limits outgoing writes, but concurrent uploads can exhaust
its space for incoming bytes. Keep the default exit queue for any
[mixed-version testing](production-readiness.md#mixed-versions). For AWS,
replace the [whole stopped bundle](aws-http-production.md#restart-and-rollback).

Each request write from a local or peer relay fits the smallest of
the window, 65,536 bytes and `floor((data_limit - 64) / 2)`. The last
term accounts for replay and the 64-byte frame header. A response write
fits both the local limit and 65,536 bytes. The exit charges replay and
the encoded copy together before sequencing. A waiting write already
counts against the session and moves to the carrier only when both
copies fit. Splitting records preserves their original byte stream.

A valid HTTP request that reaches an exit with no room even to retain
the next chunk ends that exchange with `HTTP_STREAM_INTERRUPTED` and
unknown execution. The exit still checks credit and duplicate identity,
tracks sequence numbers through the terminal and preserves sibling
streams. A changed duplicate or a credit violation remains a protocol
error. Do not replay a POST automatically. See the [queue boundary tests](m4-47-data-boundary.md).

### How an exit gets permission to send the next bytes

An exit can send response data up to the byte limit in `OPEN`. Two
messages from the relay let a large response keep moving.

* An `ACK` tells the exit which frames it can drop from replay memory.
* A `WINDOW_UPDATE` raises the limit by the bytes the relay's HTTP reader
  consumed. With a 128 KiB grant, reading two 64 KiB chunks allows the
  relay to raise the limit to **256 KiB total**. The exit can then send
  another 128 KiB if it has room for replay.

If the relay's data writer is full, the relay remembers how much credit
the reader released. Another command for the same session gives it an
early chance to send the update. It retries acknowledgements and pending
request endings first. An exit that has already sent a response may
still need the request `FIN` to release a slot for the next call.
The relay combines outstanding credit for a stream into one absolute
limit. It checks up to eight waiting streams in order of refusal before
retrying parked writes. A request's own data always precedes its FIN.
The [regular retry](protocol.md#returning-http-response-credit) still
runs every 500 ms when the tunnel is quiet.

### Local HTTP services on macOS

On macOS, the exit sets a 128 KiB receive buffer hint before connecting
to an approved loopback origin. This reduces how much of a large reply
the kernel reads ahead while the tunnel waits for more credit. The OS
can still resize the buffer. This setting applies only to the origin
connection. The tunnel's advertised credit and the caller's receive
window are independent.

### Larger HTTP windows

For large transfers over a delayed tunnel, the sender may spend much
of a request [waiting for credit](production-readiness.md#waiting-for-http-credit-on-one-data-socket).
To let it send more bytes before pausing, choose a per-stream ceiling
of 512 or 1,024 KiB. Keep the defaults for ordinary traffic. A larger
window ties up more memory, particularly if a caller stops reading.
It can also increase tail latency when many streams are active. Compare
[one pinned call](production-readiness.md#how-quickly-can-one-pinned-request-finish)
with [concurrent calls](production-readiness.md#when-should-i-stop-adding-concurrent-calls).

Upgrade both binaries with the old settings first. Enable this only on
a build that supports the new fields. For example, place these keys at
the top level of the relay TOML, before its first table.

```toml
max_queue_bytes = 67108864
http_window_kib = 512
```

Set both keys in the existing `[limits]` table of each participating
exit's TOML, or create the table once if absent.

```toml
[limits]
max_queue_bytes = 134217728
http_window_kib = 512
```

The [profile generator](https://agentuplink.dev/docs/configure) produces
both files. Switch off the hosted demo, enable an HTTP service and
choose the HTTP performance window. Save the exit profile and merge
the separate relay settings into the existing relay configuration.
All HTTP services on that exit share the selected ceiling.

Use `1024` on both sides to try 1 MiB. The relay needs a 64 MiB session
queue and the exit a 128 MiB queue for either size. Both require at
least 128 queue slots, the default. These settings bound the bytes
charged to queues. Actual process memory can be higher. Allow for every simultaneous exit
on the relay, TLS, the caller, service buffers and runtime overhead.
Measure resident memory with slow readers before rolling out.

The [session handshake](protocol.md#flow-control-and-fairness) selects
the lower supported ceiling. If either side stays at the default of
128 KiB or lacks the capability, the normal window rules apply. Queue
settings still apply locally. Roll back by removing both settings on
each side and restoring any previous queue values before starting an
older binary. A normal socket rotation keeps the negotiated session.
Changing settings requires a new session.

The relay assigns each new HTTP stream the same starting credit in
both directions. The ordinary extended profile has a 20 MiB allowance per direction, including
128 KiB reserved for each of 64 possible slots. The relay shares the
remaining 12 MiB among streams and keeps the grants of existing streams
fixed. With a 1 MiB ceiling, the first 13 simultaneous streams can
receive 1 MiB each. Later arrivals may get 512, 256 or 128 KiB. The exit
independently limits response replay and checks incoming grants before
starting a handler. The physical queue still bounds queued data, replay
and retained bytes after a stream closes. Acknowledgements and reads
release different reservations, as in the default profile.

The window size leaves frame size, caller HTTP/2 windows, the private HTTP/3
hop, authorization and rotation fences unchanged. There is still one
control and one data socket per exit in steady state. Compare the
[same workload with and without the setting](http-load.md#measure-larger-http-windows)
and use the smaller setting that meets your latency and memory budgets.
Measure [small calls sharing the exit](production-readiness.md#what-happens-when-small-calls-share-a-busy-exit)
as well. A larger window can let a bulk transfer finish sooner while
increasing the wait for a short reply.

Rust applications using struct literals for `ServeConfig`, `RelayLimits`
or `LimitsConfig` can use the type's defaults for the new fields.
The ordinary choices are `http_window_kib: HttpWindow::Standard`,
`http_window_large_pool: false` and `http_open_profile: HttpOpenProfile::Standard`.
The relay defaults `http_open_reservations` to `true`. Both
libraries export `HttpWindow` and `HttpOpenProfile`.
Use `HttpWindow::KiB512` or `HttpWindow::MiB1` with the matching
`HttpWindow::RELAY_QUEUE_BYTES` or `HttpWindow::EXIT_QUEUE_BYTES`.

### Long-distance HTTP profiles

Choose the setting for the wait you measured. All three options preserve
one control and one data connection in steady state. They take effect on
a new session. A scheduled rotation preserves the inner HTTP settings.
With [direct MASQUE](device-transports.md#credit-for-busy-exits), each
new connection negotiates its own transport credit separately.

| Goal | Selection | What changes |
| --- | --- | --- |
| Reduce the wait for a small GET or HEAD | `http_open_reservations = true` on the relay, which is the default | A matching exit offers slots on `OPENED`. The next eligible read can complete in one tunnel round trip. |
| Move more bytes on a long link | `http_window_large_pool = true` on both peers with the larger queues and `http_window_kib = 512` or `1024` | 32 MiB of shared credit in each direction. The ordinary 64 slots each have a 256 KiB floor. Up to 16 caller connections get 16 MiB of upload credit. |
| Keep enough small calls in flight at 200 ms | `http_open_profile = "small-256"` on both peers with all settings below | Up to 256 simultaneous local proxy calls and a compact rotation roster. The same 32 MiB pool is split across more streams. |

**Opening reservations.** The relay verifies the caller and reads fresh
authorization from Redis on each request. Only a
dedicated proxy GET or HEAD already known to have ended can consume a
[reservation](protocol.md#reserved-http-openings) on the 64-stream
profile. The exit checks the method and empty body again before calling
the handler. Opening reservations work independently of the window size.
The owner can use an offer for less than 500 ms after receiving it.
The exit independently enforces up to two seconds from issuing it,
including time spent in queues. The first request after a quiet period
or socket change and unbounded uploads use the ordinary challenge. A
request that another relay forwards uses an offer too, when both relays
have this version.
A read that reaches the exit after its offer ended is refused there, and
nothing of it runs. The relay then opens it once more in the ordinary way,
with the token, grant and owner read again. Any other refusal, a second one
and any doubt about whether the call ran are the caller's answer.

**Turning it off.** Reservations are on by default. Set
`http_open_reservations = false` at the top level of the relay's file and
restart it to give every request the ordinary opening. Sessions that exits
open from then on carry no offers. On a relay that serves only public names
this also keeps the ordinary 64-stream profile, because the wide one needs
reservations. In a cluster, set it on every relay: the relay that holds the
exit decides whether there are offers, and the one that forwards decides
whether it may use them. Versions before the setting's default changed know
the same key and have it off, so going back to one needs no change to the
file.

**Exits in use.** Set `http_open_renew = true` to also spare the
first request after a short pause that challenge. When a second eligible
request reaches an exit within 30 seconds, the relay asks the exit to go
on. The exit then sends one offer of about 200 bytes a second, until 30
seconds after the last such request. It sends none while requests keep
coming, because every `OPENED` already carries an offer. The relay asks
at most 1,024 exits at a time, so that is also the most offers it gets
in a second, however many exits are connected. The rest use the ordinary
challenge after a pause.

An offer grants nothing. The relay still reads the caller, the grant and
the owner from Redis for each request, and the exit still ends an offer
two seconds after making it. A removed grant stops at the next request,
as before. The relay uses such an offer for up to 1.2 seconds, or 500 ms
when the last measured trip to that exit took over 400 ms.

A machine that sleeps through its 30 seconds sends nothing when it wakes.
An offer that was already waiting for the socket is left out, and the
session goes on. The exit holds no wake lock and sets one timer a second
in that time, where it otherwise sets none. Set `http_open_renew = false` under the
exit's `[limits]` on a machine that should not do even that.

The matched `small-256` profile also allows a POST with one declared
length from 1 byte through 64 KiB to a configured HTTP proxy. The exit
checks the actual method, both declared lengths, every body byte count
and the clean end of input before invoking the handler once. A short,
oversized or cancelled request cannot pass that check. The staged body
costs up to 64 KiB per active POST.

Current peers can also start a larger POST with a declared length on a
reservation. The relay sends as much of it as the stream's granted credit
allows, without first waiting a round trip for the exit's reply. The exit
holds those bytes until the owner confirms the caller's access. It then
streams the body to the service without staging it. As for reads, the
offer lasts two seconds from its creation. If the control connection
stalls past that, the exit refuses the upload before dispatch and the
caller gets `503` with `not_dispatched`. An upload with no
declared length, any other method and an older peer use the ordinary
opening.
A timeout after dispatch still has an unknown outcome. Never retry a
write solely because the connection closed.

**Bulk transfers.** Start with these fragments on a dedicated test pair.
Use the top level of the relay TOML file and the existing `[limits]`
table on the exit. Replace existing keys in place.

```toml
# Relay
http_open_reservations = true
http_window_kib = 1024
http_window_large_pool = true
max_queue_bytes = 67108864
```

```toml
# Exit node
[limits]
http_window_kib = 1024
http_window_large_pool = true
max_queue_bytes = 134217728
```

**Scheduled rotations.** The owner can hold a new local HTTP proxy
admission while it commits a scheduled data connection. Bulk-64 is the
combination of a standard relay profile, negotiated opening reservations,
the 1 MiB stream window and the 32 MiB pool. It holds metadata for up to
`max_streams_per_device` requests, at most 64 per exit. A fully matched
`small-256` session can hold 256. Both profiles use one budget of 256
per tenant and 512 per relay. Each request already occupies its ingress
permit. Neither profile extends the 1.5-second hold deadline. No body
is copied into the hold. The request still goes through normal admission
and authorization after the freeze. The freeze retires every earlier
opening offer, so waiting here never makes an upload eligible for
early DATA.

Ordinary sessions, incomplete `small-256` negotiations, peer-forwarded
requests and other adapters keep the separate ordinary allowance of up to
eight per exit. See the [outcomes and limits](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).

**High concurrency.** On a matched `small-256` session, current peers
automatically [report freed exit slots](protocol.md#http-exit-capacity-feedback).
If all 512 journal slots might still be in use, a local proxy request
can wait up to one second for capacity before the owner sends an OPEN.
The relay prefers a ready sibling for group calls. Older peers can
still use the profile without this feedback. Update both ends together
when tuning a slow link.

For `small-256`, add the following settings to
the fragments above. Use this profile for a busy exit when the stream
count is the limiting factor. The 32 MiB per direction and the
per-stream ceiling stay fixed, so increasing concurrency can make large
transfers slower. The 84 KiB floor per slot leaves room for a framed
64 KiB body with a 16 KiB head. Together the floors reserve 21 MiB and
leave 11 MiB to share. The owner shares that original surplus across the
active streams including the new one. It caps the new stream's extra
credit at one eighth of the remaining surplus and rounds the grant
down to a power of two, subject to the floor. Current peers add 64 KiB
to a 1 MiB grant. A 1 MiB body and its framing then fit without another
round trip for credit. A peer without
[that capability](protocol.md#flow-control-and-fairness) keeps 1 MiB.

On an idle exit, if no streams close during a burst, streams 1–4 can
start with 1,088 KiB each, 5–13 with 512 KiB, 14–25 with 256 KiB, 26–48
with 128 KiB and the rest with 84 KiB. When a transfer ends, later
arrivals can use the freed credit. An existing grant never shrinks.
See [measured transfer times](http-distance.md#sharing-the-spare-11-mib).

Admission on this relay still has a shared ceiling. One tenant can have many independent exits without allocating a full
queue of payloads for every idle connection.

```toml
# Relay, top level
http_open_profile = "small-256"
max_streams_per_device = 256
max_pending_operations = 512
max_pending_operations_per_owner = 256
max_queue_messages = 1024
```

`max_pending_operations` may be 512 to 8,192. Use a higher value when more than
two busy exits share the relay, or 1,024 or more to let one proxy caller open
1,024 HTTP/2 streams on one connection.

```toml
# Exit node, inside [limits]
http_open_profile = "small-256"
max_streams = 256
max_queue_frames = 1024
```

When the last available stream is still closing, a local proxy call can
wait for its retirement for up to one second. The caller keeps its
ingress permits and its original request. No stream ID is allocated.
The relay checks the same session and the normal admission conditions
again once capacity is available. A timeout returns `STREAM_LIMIT`.
This wait cannot replay an operation already sent to an exit.

The queue ceilings apply per session. For a process memory budget, include
TLS, caller buffers, services and the number of simultaneously busy exits
in memory planning. Check the [local load test](http-load.md#test-a-distant-exit-at-200-ms)
for pressure, latency and origin receipts before increasing concurrency.
On a group, each member negotiates its own session. A standard peer
keeps its lower limits. To roll back, remove the added keys on both
sides, restore the previous queue and admission settings and reconnect.
Start an older binary only after removing settings it cannot parse.

### Response-head bound and long-lived streams (M4-71)

A long-lived SSE GET keeps its stream: an MCP standalone GET and an ACP connection-scoped stream are exchanges whose response never ends on its own. Before task row M4-71 the connector gave every `http-forward/1` exchange its single-request `limits.operation_timeout_ms` (30 s by default) as the actor's operation deadline and clamped the device bridge's absolute deadline to it, so such a stream was reset 30 s after its OPEN however live it was. The rule now (decided 2026-09-28 by the fix-m4-71 worker under the owner's delegation of trade-offs):

- **Until a response head exists, the single-request timeout applies.** `BridgeConfig::with_response_head_deadline` bounds how long an exchange may run with no response head: on the device from the exchange's start until the handler returns its response, on the owner until the device's `RESPONSE_HEAD` is decoded. The connector sets it to what remains of `limits.operation_timeout_ms` measured from the OPEN's receipt, so a handler that never answers, or answers a unary request too late, fails `HTTP_DEADLINE_EXCEEDED` exactly when it did before (see M4-73 for the code a non-owner ingress reports). An HTTP proxy export whose settings say how long an answer may take (`timeout_seconds`, `pass_through`) keeps that bound in place of `limits.operation_timeout_ms` (T3C-59). The bound never pauses, like the absolute deadline.
- **Once the head exists, the export's absolute deadline and the transport progress budgets bound the exchange.** `BridgeConfig::deadline()` (default 300 s, at most 24 h) is the documented application deadline; the credit-stall, record and FIN-after-END budgets still bound a stalled transport. The bridges and the connector add no idle bound between events, because an SSE connection is not killed merely because it has no current event. That holds on the device path and on an owner-local ingress. **Through a non-owner ingress the transport no longer closes a quiet hop, but the SSE case itself has not been re-measured:** since E1-23 the peer HTTP/3 connection sends a QUIC keep-alive every 5 s from both ends and its QUIC idle timeout (15 s) is connection liveness only, so a healthy peer connection is not closed however quiet its streams are (`tunnel-transport/src/peer.rs`, `quic_transport_config`; `crates/tunnel-transport/tests/e1_peer_liveness.rs` holds a silent stream on an otherwise idle connection for more than two liveness timeouts, and goes red with the keep-alive removed). Before E1-23 the QUIC idle timeout was `cluster.peer_idle_timeout_seconds` (default 60 s) with no keep-alive, and an SSE silent for longer than that on an otherwise idle peer connection was expected to lose its hop; one probe did not reproduce that (an SSE with two 16 s silences through relay-c survived the fixture's 10 s peer idle timeout, with the fixture's membership re-signer running). The end-to-end acceptance of task row M4-74 -- a silent SSE through a non-owner ingress on a genuinely idle peer connection -- has not been run against the keep-alive. Separately, a proxy or load balancer in front of the relay (Fly's edge, for example) may impose its own idle limit on the consumer's connection, which no setting here extends.
- **The connector actor's operation deadline is a backstop** behind the bridge's own terminal bound (the deadline plus discard grace, plus 5 s), so it never races the bridge's correctly coded failure with an `AUTHORIZATION_EXPIRED` reset.
- **Authorization has a separate deadline.** The exit [staggers HTTP renewals](protocol.md#authorization-deadlines-during-transfer) and holds buffered request bytes and FIN during a refresh. The handler receives those bytes only under a current grant. The exit returns their receive credit when the handler reads them. A lapse, revocation or epoch change can end the stream before its operation deadline.
- **The relay side needed no change.** The relay claims an HTTP stream's admission lease as soon as it is registered, so its `limits.operation_timeout` bounds only OPEN admission; the ingress and owner bridges are bounded by the configured `[http_forward] deadline_seconds` and the consumer token's remaining lifetime. The relay sets no response-head bound: an operator may raise a connector's `operation_timeout_ms` for a slow unary tool, and a relay-side bound would override that.

**Why a head bound rather than the 24-hour outer bound or an idle bound.** Giving `http-forward/1` the long-lived outer bound, as a filesystem session has (M4-55), would have widened a unary request that never answers from 30 s to the bridge's 300 s absolute deadline, a tenfold change to the single-request contract for no benefit to streaming. An idle or progress bound on the response body would kill exactly the silent SSE connection this section promises to keep. The response head is the one event that separates a request still being worked on from a stream that has begun; it is observable at both ends, and after it every existing bound still applies.

**Remaining limit.** The device side of an MCP, ACP or CUA export uses `BridgeConfig::default()`, so its absolute deadline is 300 s and is not configurable in the connector; the relay's `[http_forward] deadline_seconds` is. A long-lived stream therefore ends at 300 s at the latest until a connector setting exists (task row M4-72).

**Measured** by `verify-m3-http-forward-long-lived` (registered in `scripts/m3-harness-verify.sh`): with the fixture's background membership re-signer running, as production re-signs, through non-owner ingress, the peer hop and the device WebSocket, with the connector's `operation_timeout_ms` at 2 s, an SSE GET whose events are 3 s apart lasts 33 s -- longer than the connector's timeout and the relay's 30 s operation timeout -- and ends cleanly and byte-exact with no expired stream, across at least one same-key membership re-sign; a POST whose handler never answers, and the control, one whose handler answers only after twice the timeout, each fail at the connector's timeout. Through this non-owner ingress that failure reaches the consumer as `502 HTTP_STREAM_INTERRUPTED`, not the `504 HTTP_DEADLINE_EXCEEDED` the device recorded: the device's RESET is `ADAPTER_FAILURE` and its `RESULT_STATUS` detail naming the deadline does not reach relay-c. The pre-M4-71 code gave the same answer at the same instant; it is task row M4-73.

## Cancellation, resets, and execution uncertainty

Use the outer tunnel `RESET` exactly as defined in [protocol.md](protocol.md): one unsigned 16-bit reason code in network byte order, using the shared reason-code registry. There is no JSON reset payload and no extra HTTP error/reset record. HTTP forwarding uses the protocol's applicable adapter-failure/cancellation reason; HTTP-specific detail belongs in bounded `RESULT_STATUS` metadata and the scoped operation-status lookup, not a private numeric extension to RESET.

HTTP error detail uses a `code` chosen from `HTTP_BAD_RECORD`, `HTTP_INVALID_HEAD`, `HTTP_BODY_LIMIT`, `HTTP_LENGTH_MISMATCH`, `HTTP_UNSUPPORTED_FEATURE`, `HTTP_STREAM_INTERRUPTED`, `HTTP_CANCELLED`, or `HTTP_DEADLINE_EXCEEDED`, plus `execution` equal to `not_dispatched`, `dispatched`, or `unknown`. Limit this adapter-specific detail to 512 serialized bytes inside the normal bounded status envelope. It reports the emitting endpoint's knowledge; only the device's authoritative dispatch record can prove a command did not run. An ingress that lost the acknowledgment reports `unknown`, not `not_dispatched`. No HTTP bodies, arbitrary backend errors, private paths, or credentials belong in control/status metadata.

On local cancellation/error, stop local adapter delivery and unfinished pumps immediately, retain the terminal tombstone, and send a scoped control `CANCEL` promptly where remote cancellation is needed. `RESULT_STATUS` reports the actual or unknown outcome independently. Queue the outer RESET through the owner actor: it consumes a sequence, remains ordered behind previously assigned DATA/FIN, and participates in fences, ACKs, and replay. Reserved terminal capacity bypasses application-byte-credit exhaustion, **not sequence order or a rotation freeze**. Control cancellation can therefore stop work before the queued RESET reaches the peer.

Retain receive cursors, emitted frames, and drain-roster references until protocol-driven `STREAM_FORGET` permits reclamation. Consume/account for pre-reset in-flight peer frames in sequence as terminal discard without delivering them to the adapter. A received RESET triggers the local terminal response at most once as specified by the protocol. Resetting during rotation cannot erase a fence gap; crossed resets cannot resurrect a stream or overwrite a stronger known application result.

Consumer disconnect maps to bounded best-effort application cancellation plus RESET for unfinished exchanges. The ingress records a consumer that releases the response body after its head as its own outcome, `released`, rather than as an ordinary abort (M3-32): the relay does not interpret bodies, so it cannot tell a release after the application's final message (an MCP client drops a POST's SSE stream once the final JSON-RPC response has arrived) from one in the middle of it, and the device's record — which saw whether its response completed before the RESET arrived — is authoritative for the call, as its dispatch record is for execution. The RESET and `HTTP_CANCELLED` are unchanged, so a handler still running is told. A consumer that leaves before any response head is recorded at the ingress as well (M3-14). Cancellation of a response body is protocol-sensitive: current MCP and legacy MCP have separate rules, and an ACP GET loss has the connection cleanup policy in [acp.md](acp.md). `session/cancel` and permission responses are ordinary separately admitted ACP POSTs, not an HTTP forwarding codec feature. Request FIN and scheduled physical-socket closure never synthesize those messages.

Before public response headers are committed, a failure attributable to the consumer's own request is an ordinary 400, 413, 417 or 501 with the same sanitized metadata; a forwarding failure can become a scoped 502, 503, or 504 gateway response with sanitized Agent Tunnel error metadata. After headers/body begin, fail/reset that HTTP stream; never append a forged JSON-RPC error or successful SSE event to its body, and never turn truncation into an ordinary successful END. The host may already have seen partial output; the separate operation facility reports actual or unknown outcome. A completed HTTP response remains completed if only the unfinished upload is subsequently aborted.

Outer ACK, receipt of HEAD, HTTP 200/202, response END, and child/tool completion are distinct facts. The bridge records admission, dispatch, and HTTP completion separately from application outcome. No retry may reopen an HTTP exchange after forwarding could have reached the device. In particular, a GET may allocate an ACP subscriber or trigger application behavior; this codec does not infer retry safety from the method name. Only explicit adapter semantics plus proved `not_dispatched` permit an admission retry. Never replay an ambiguous prompt, tool call, write, or click under a fresh operation ID.

## Rotation and recovery

If the data socket drops while control stays connected, each side
checks the peer's receive cursors and sends only the missing sequences
on the replacement. A full replacement writer pauses replay at the
first unqueued frame. Replay keeps the original stream and sequence
numbers. The exit continues the same HTTP exchange at the origin.
See [how to test a loss during upload or download](http-load.md#interrupt-one-data-socket-during-a-transfer).

During scheduled handover, freeze old-generation DATA/FIN/RESET assignment, retain partial codec state and bounded pending bytes, drain through the immutable per-stream fences, commit the replacement, and resume the same stream/counters. HEAD does not repeat. BODY may resume partway through a record. END, FIN, and RESET queued during quiescence wait behind their preceding sequences and are sent only on activation or an explicit coordinated abort. Local cancellation and bounded control CANCEL/RESULT_STATUS remain available during freeze; closing the old physical socket has no HTTP completion meaning.

**Admission during a freeze** (task row M3-15; owner decision, 2026-09-25). New stream admission is paused from QUIESCE until COMMITTED or the attempt's end ([protocol.md, "Quiesce admission"](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire)). The owner holds the new exchange's OPEN, with no request bytes, for at most 1.5 s (never more than the handshake budget, half the operation timeout or half the peer idle timeout) with ordinary limits of 8 per device, 64 per tenant and 256 per relay. [Negotiated local HTTP proxy holds](#long-distance-http-profiles) have their own metadata budget. The owner resumes admission on the committed carrier or on the old carrier after a completed abort. The consumer sees an ordinary response, a little later. Only a freeze that outlasts the hold, or a full hold, reaches the consumer, and it does so as its own answer:

```
503 Service Unavailable
Retry-After: 1
{"code":"ROTATION_FREEZE","execution":"not_dispatched","message":"device data rotation is in progress; retry after the bounded hint","retryable":true,"retry_after_ms":250}
```

Nothing was dispatched, so a consumer or gateway may resend it after the hint. The owner-not-ready fault states keep their body unchanged: `503 PEER_UNAVAILABLE`, `not_dispatched`, `"selected owner is not ready; retry after the bounded hint"`, `retry_after_ms` 250. A consumer should not treat that body as a scheduled rotation, because the owner cannot say from it what an earlier request is doing. Across a cluster the owner makes the hold decision and signals a bound refusal to the ingress with the peer admission marker `rotation_freeze` (beside `owner_not_ready` and `capacity`), so a forwarded request's consumer sees the same `ROTATION_FREEZE` body as a local one. The ingress's peer fault diagnostics record it as cause `rotation_freeze`. An ingress older than this change does not know the marker and answers `503 PEER_UNAVAILABLE` `unknown` for it, so every relay in a cluster must run the same version, and with the same operation and peer idle timeouts ([cluster.md](cluster.md#scheduled-data-rotation-and-the-admission-hold)). A held exchange whose device session ends, leaving the device with no session, is answered `503 DEVICE_OFFLINE` `not_dispatched`, as an exchange that arrives after the session ended is (task row M6-C147; before it, the owner-not-ready body). The filesystem WebSocket upgrade and the finite unary echo are held the same way. The filesystem endpoint answers a freeze past the bound with `503 ROTATION_FREEZE` in its own error body ([filesystem-api.md](filesystem-api.md)), and the unary echo route with the body above.

Drain acknowledges transport receipt/accounting, not whole-response completion, so a long-lived SSE response cannot indefinitely pin the old socket. Control acknowledgments remain responsive during stalls; inability to drain within the overlap budget follows the protocol's explicit abort/recovery/failure path.

Recoverable loss with retained outer sequence/parser state replays only missing bounded transport bytes, deduplicated before this codec. An owner/process loss that destroys that state terminates the exchange. Do not reconstruct it by starting HTTP again, issue a second HEAD to a new handler, or infer resume from Content-Length. This transport has no ACP Last-Event-ID mechanism and cannot strengthen ACP/MCP recovery guarantees.

## Implementation and verification gates

1. Implement a pure bounded record decoder/encoder and directional state machine. Golden fixtures cover every kind, exact lengths/endianness, all split points, coalesced records, arbitrary binary BODY, and empty bodies. Fuzz malformed lengths, duplicate JSON keys, invalid UTF-8, flags, path/header ambiguities, wrong-direction records, FIN/END races, and integer limits.
2. Connect the codec to an in-process streaming Rust HTTP handler. Test early response during upload, request half-close with continuing response, 204/205/304/HEAD restrictions, exact Content-Length checks, trailers/encoding rejection, SSE split across every delimiter, cancellation, and absence of an inbound local listener.
3. Put the handler behind the real Axum→owner HTTP/3→device WebSocket path. Saturate one stream while another cancels/answers permission, measure bounded queues at every hop, and verify bytes with checksums. Confirm no private credentials/addresses cross the public/device headers.
4. Rotate through HEAD, partial BODY/header, END-before-FIN, early response, credit stalls, and long-lived SSE. Race control CANCEL with queued RESET during freeze and prove prompt local cancellation, no out-of-order RESET, preserved fence accounting, and eventual STREAM_FORGET. No duplicate dispatch, repeated HEAD, event rewriting, ordering loss, fabricated END, or extra steady-state device sockets is permitted. Inject owner loss and lost acknowledgments after a synthetic side effect and assert `outcome_unknown` without retry.
5. Run the selected official ACP and MCP client/server fixtures plus a synthetic CUA HTTP facade through the shared bridge. Advertise only application profiles that pass their own lifecycle gates. The common codec passing its tests does not establish application compatibility.

### Pinned in code (gate 1)

`crates/tunnel-http-forward` resolves the following points that the prose above leaves open. Each is peer-observable, so changing one is a protocol change.

- **Record payload limits.** A HEAD payload is 1–16,384 bytes; an empty HEAD is rejected. A BODY payload is 1–65,528 bytes. An END payload is exactly zero bytes.
- **Forbidden headers → `HTTP_INVALID_HEAD`.** These are rejected in both directions, and no policy can allow them: `host`, `connection`, `keep-alive`, `proxy-connection`, `content-length`, `authorization`, `proxy-authorization`, `proxy-authenticate`, `cookie`, `set-cookie`, and the `x-agent-tunnel-*` prefix. One profile has an exception: an `http-proxy-v1` service whose operator [allows cookies](http-proxy.md#settings-of-a-service) carries `cookie` and `set-cookie`.
- **Forwarded identity headers.** These are forbidden in the same way, including for pass-through profiles. The exact names include `forwarded`, `via`, `x-real-ip`, `x-client-ip`, `true-client-ip`, `cf-connecting-ip`, `cf-connecting-ipv6`, `x-remote-user`, `remote-user`, `remote-groups`, `x-auth-user`, `x-user`, `x-groups`, `x-roles`, `x-proxy-user`, `x-proxy-groups`, and `x-ms-client-principal`. The forbidden prefixes include `x-forwarded-*`, `x-auth-request-*`, `x-authenticated-*`, `x-identity-*`, `x-amzn-oidc-*`, `x-goog-authenticated-user-*`, `x-ms-client-principal-*`, and `x-ms-token-aad-*`. An explicitly opted-in HTTP proxy workload credential uses the separate `x-authorization` field and is not a caller identity assertion.
- **Unsupported headers → `HTTP_UNSUPPORTED_FEATURE`.** These are also rejected unconditionally and cannot be allowed: `transfer-encoding`, `te`, `trailer`, `upgrade`, and `expect`. A WebSocket of an `http-proxy-v1` service that [allows them](http-proxy.md#settings-of-a-service) crosses without `upgrade`: its opening is a `GET` with the `sec-websocket-*` fields and an open body, the answer to one that the origin switched is a 200 with `sec-websocket-accept`, and the two bodies carry the two directions. A consumer HTTP version that the selected policy does not accept also maps to `HTTP_UNSUPPORTED_FEATURE`.
- **Header values.** The codec rejects a value with leading or trailing space or tab; it does not trim. Ingress trims boundary optional whitespace once, as required above, before it encodes the head.
- **Header ordering.** The 32-field count is checked first. Then, per field in order: the name (lowercase token characters), the value (printable ASCII or tab), the running 8 KiB total, the forbidden and unsupported classification, the allowlist lookup, and the singleton repeat check.
- **Query alphabet.** Raw query bytes are RFC 3986 query characters, excluding `+` (form-decoding ambiguity) and `;` (legacy separator ambiguity).
- **Query pairs.** Pairs are split on `&`, and an empty pair is rejected. Only the first `=` separates key from value. A later `=` is value data, so base64 padding such as `cursor=YWJjZA==` is accepted.
- **Query keys.** Keys must be literal: a percent-encoded key is rejected even if it decodes to an allowed name. The decoded key is compared ASCII-case-insensitively against a credential list that no policy can allow: `access_token`, `id_token`, `refresh_token`, `token`, `api_key`, `apikey`, `api-key`, `key`, `password`, `passwd`, `secret`, `client_secret`, `auth`, `authorization`, `session_token`, `x-amz-security-token`, `x-amz-signature`, `sig`, and `signature`.
- **Query values.** Values are percent-decoded exactly once for the policy decision. The result must be valid UTF-8 with no Unicode control characters. The original query bytes are what is forwarded.
- **Paths.** A trailing slash (`/acp/`) is rejected as an empty segment. `/` alone passes syntax but must still match an advertised route.
- **Status.** `status` must be a JSON integer lexeme of exactly three digits in 200–599. Fractions and exponents are rejected, so `200.0` and `2e2` are invalid even though they equal 200.
- **Grammar errors.** An END or BODY record before HEAD is a protocol error (`HTTP_BAD_RECORD`), decided from the fixed header alone. Any byte after END fails on arrival and is classified by its kind byte, so the error does not depend on how the stream was split.
- **Per-record progress budget.** When a partly received record misses its completion budget, the caller reports `HTTP_DEADLINE_EXCEEDED`. That code is shared with the absolute application deadline. The codec is clock-free: the caller supplies progress-clock observations and pauses its clock during a freeze or withheld credit.
- **Body limit ceiling.** A configured cumulative body limit is finite and at most 1 TiB (2^40 bytes). A policy above the ceiling cannot be constructed, so no unlimited sentinel exists.

The implementation PR pins codec fixtures, all limits, per-profile header/path allowlists, HTTP library features, and the supported errors in code. Keep this codec independent of Axum extractors, ACP JSON-RPC types, and child supervision so its behavior can be reasoned about and tested without a running server.

### Pinned in code (gate 2)

`crates/tunnel-http-bridge` connects the codec to `http::Request`/`http::Response` values with streaming `http-body` bodies. The owner adapter is `forward`; the device adapter is `serve`, which takes frame queues and a handler and no address. It depends only on crates already in `Cargo.lock` and does not enable Tokio's `net` feature. It resolves these points beyond the prose above.

- **Stream stand-in.** Gate 2 runs over a bounded in-process queue per direction, not the tunnel. DATA is charged byte-for-byte against credit that is released only when the receiver takes it. FIN and RESET are ordered behind earlier DATA but use reserved slots, so exhausted credit never blocks them. Any RESET also raises an out-of-band signal, standing in for control `CANCEL`, so a receiver stalled on its own downstream stops promptly, including when the RESET is queued behind the sender's FIN (for example, a consumer that disconnects after its upload finished while the handler has not read it). The signal records whether FIN preceded the RESET. The device's request pump acts on any RESET: a RESET the owner queues after its request FIN can only mean the consumer or its deadline went away, and the request direction is only upload bytes the handler has not consumed, so no completed direction is lost. The owner's response pump, while delivering a response, acts only on a RESET sent before the device's FIN, so a later RESET never truncates a response the device completed. The RESET carries `code` and `execution` in place of the protocol reason code plus `RESULT_STATUS`. Mapping these to the numeric reason-code registry is gate-3 work.
- **Ingress consumes only transport fields.** The owner consumes `host`. For HTTP/1.1 it consumes `keep-alive`, and `connection` only when every option is `keep-alive` or `close`; any other option, including one that nominates a field, is `HTTP_UNSUPPORTED_FEATURE`. In an HTTP/2 request `connection`, `keep-alive` and `proxy-connection` make the request malformed (RFC 9113 section 8.2.2) and are `HTTP_INVALID_HEAD`. It consumes `expect: 100-continue`; any other expectation is `HTTP_UNSUPPORTED_FEATURE` with status 417. It consumes one HTTP/1.1 `transfer-encoding: chunked` without Content-Length, because the HTTP library has already decoded it. It consumes `content-length` into `body_length`. A URI scheme and authority are not forwarded. Every other field goes to the codec allowlist, so credentials such as `authorization` and `cookie` fail rather than being stripped: the gate-3 ingress must remove them after it verifies them.
- **Content-Length.** Exactly one field whose trimmed value is `1*DIGIT` (leading zeros are accepted, comma lists are not) becomes `body_length`. Two fields are `HTTP_INVALID_HEAD` even when equal, and so is Transfer-Encoding with Content-Length. Other transfer codings, and any transfer coding in HTTP/2 or in a handler response, are `HTTP_UNSUPPORTED_FEATURE`. A declared length above the direction's limit fails before dispatch with `HTTP_BODY_LIMIT`. The sending pump fails as soon as its bytes exceed the declared length, and at the end if they fall short. It never puts more BODY bytes on the wire than it declared.
- **Trailers and encodings.** A `trailer` field is `HTTP_UNSUPPORTED_FEATURE` before the codec runs. A non-empty trailer frame discovered while pumping resets the exchange with the same code; an empty trailer map is ignored. A `content-encoding` value other than `identity` (ASCII case-insensitive, per field line) is unsupported; `identity` is forwarded only when the profile allowlists the field.
- **Handler responses.** Only `content-length` is consumed, and it must equal the body's exact size hint when both exist. For HEAD and 304 a handler Content-Length is a representation-size hint: it is dropped, not forwarded and not checked against the body. For 204 and 205 only `0` is accepted; a non-zero value is `HTTP_LENGTH_MISMATCH`. None of these responses may have a known non-zero size, and the body is drained before the head is sent, so any data is a clean pre-header `HTTP_LENGTH_MISMATCH` rather than a truncated stream. The owner generates Content-Length from a checked `body_length`, except for these zero-body responses.
- **Gateway statuses.** Before response headers commit, a failure caused by the consumer's request maps `HTTP_BODY_LIMIT` to 413, an unsupported `expect` to 417 (RFC 9110 section 15.5.18), any other `HTTP_UNSUPPORTED_FEATURE` to 501, and any other code to 400. An upstream failure maps `HTTP_DEADLINE_EXCEEDED` to 504, `HTTP_STREAM_INTERRUPTED` with `not_dispatched` to 503, and anything else to 502. The body is exactly `{"error":{"code":"…","execution":"…"}}` with `cache-control: no-store`, and the same pair is attached as a typed response extension. One addition, at the public ingress only (M6-C58): when the codec refuses the request head because of a header the selected profile does not allowlist, the relay's body also carries `"header":"<name>"`, the first such header's lowercase name (never its value), so a consumer is told what to remove. Before the codec runs, the ingress drops `user-agent`, `accept-encoding`, `accept-language` and `sec-fetch-mode` unless the profile allowlists them, alongside the verified `authorization` and `cookie`; see [mcp.md](mcp.md). **Embedded relays only:** the names an operator lists in `embedded.drop_request_headers` are removed from every request before any route sees it, so that the headers a load balancer or tracing layer in front of the host adds (`x-forwarded-for`, `forwarded`, `via`, `traceparent`) do not fail every request. The list is empty by default, holds names only (at most 32), and is refused at load if it names a header the relay reads, a profile forwards, or whose refusal is a decision (`authorization`, `cookie`, `host`, `origin`, `accept`, `last-event-id`, `content-*`, `mcp-*`, `acp-*`, `tunnel-*`, `x-agent-tunnel-*`, the hop-by-hop and WebSocket handshake fields). It changes no codec rule: a forwarded-identity header is still forbidden in both directions and still never reaches a device, because a listed header is dropped at the ingress, not allowed; any header not listed is refused exactly as before. A relay with its own listeners has no such list: nothing sits between it and its consumer that it must tolerate. See [embedding.md](embedding.md#headers-your-infrastructure-adds).
- **Execution knowledge.** The owner reports `not_dispatched` until the REQUEST_HEAD record is wholly queued, then `unknown`. A head larger than the stream credit could be partly queued before a failure, so it is `unknown` from the start. It reports `dispatched` once a RESPONSE_HEAD arrives, because the device only sends one after the handler returns. It adopts the device's `execution` from a device RESET. The device records `dispatched` when it starts the handler task. That decision and the first-failure record share one lock, so a RESET never claims `not_dispatched` for a handler that starts afterwards. On cancellation the device waits for the aborted handler future to be dropped before it reports. A handler future can therefore be dropped without ever observing its body fail; only its synchronous `Drop` cleanup is guaranteed to run. Work that must outlive the handler belongs in a separate task that watches the request's `HandlerCancellation`.
- **END is not success.** A decoded body ends successfully only after the direction's FIN. END followed by RESET or carrier loss is an error on the body, never a clean end. Chunks already queued in order before a failure are delivered before the error; the queue is bounded to four chunks.
- **Terminal discard.** After a local failure, an endpoint keeps receiving and discarding peer frames until the peer's own FIN, RESET or carrier loss, so the peer learns of the RESET in order rather than seeing a vanished receiver. The discard is bounded by the exchange deadline plus a grace of `min(deadline, 5 s)` (`DISCARD_GRACE`), so a peer that never finishes cannot hold the exchange open, while a deadline abort still lets the peer see the RESET and record `HTTP_DEADLINE_EXCEEDED` rather than an interrupted carrier.
- **Early responses and uploads.** If the handler drops its request body, the device keeps validating the remaining upload records and discards the bytes. After the response completes, the owner keeps forwarding the upload. A later upload failure resets the stream, but the completed response stays complete in both endpoints' reports.
- **Backpressure bounds.** Each pump holds at most one local body frame and polls the next only after the previous one fits outbound credit. Decoded bodies queue at most `BridgeConfig::body_queue()` chunks (default 4, ceiling 64). Tests assert the handler cannot produce, and the ingress cannot read, more than one chunk plus credit, one DATA frame and the body queue while the other side is stalled.
- **Diagnostics.** `Debug` for stream frames, bodies and normalized heads prints lengths, counts, method, version and status only; never body bytes, header values, paths or query text.
- **Header order.** `http::HeaderMap` preserves the order of values within one name but not the interleaving across names. The head therefore lists each name's values together.
- **Not yet pinned.** The device dispatches after a validated head and streams the request body; the ACP/MCP/CUA buffer-before-dispatch rule and enumerated per-profile allowlists are gate-5 work (the test profile is a fixture only). `BridgeConfig::deadline()` is the absolute application deadline: it is always finite (default 300 seconds), and a value of zero or above the 24-hour ceiling cannot be configured. The per-record, first-HEAD and FIN progress budgets (`RecordDeadline`) are not wired into the pumps yet.

### Pinned in code (gate 3)

Gate 3 puts the gate-2 `forward`/`serve` behind the real path: consumer → public Axum route → (non-owner ingress: credited peer HTTP/3 hop →) owner actor stream → device data WebSocket → `tunnel-exit-node` → in-process handler. `forward` and `serve` are unchanged; each real hop is a carrier behind a trait. These choices are peer-observable unless marked local.

- **Carriers and handoffs.** A carrier implements `CarrierWriter` (`data`, `finish`, `reset`) and `CarrierReader` (`next`, plus an out-of-band `reset_signal`). `pump_outbound`/`pump_inbound` move frames between the carrier and the gate-2 channel, which becomes a *handoff* of `HANDOFF_CAPACITY` = 65,536 bytes (one DATA frame); a pump holds at most one frame outside it. A RESET the bridge raises before its FIN preempts an outstanding DATA write (exhausted carrier credit never delays it); a RESET after FIN is written in order, so a completed direction is never truncated; a direction the bridge drops before FIN is reset (`HTTP_STREAM_INTERRUPTED`, `unknown`), never finished. Inbound, a pump waiting on handoff credit reads at most one further event ahead and watches the carrier's signal: a peer RESET before the peer's FIN resets the bridge at once; one after FIN only raises the bridge's signal while the ordered DATA, FIN and RESET are still delivered. Carrier readers are cancel-safe: an outstanding read survives a dropped `next` future.
- **RESET reason registry.** `tunnel_protocol::reset_reason`: 4001 `AUTHORIZATION_EXPIRED`, 4002 `PROTOCOL`, 4003 `RECORD_LIMIT` (the three codes already in use), 4004 `ADAPTER_FAILURE`, 4005 `CANCELLED`, and 4006 `AUTHORIZATION_STALE` for a deadline or challenge-window lapse without a revocation verdict. A bridge failure maps `HTTP_CANCELLED` to 4005 and every other `HTTP_*` code to 4004. There is no private numeric extension; a receiver rejects an unregistered code on the peer hop.
- **RESULT_STATUS.** A new control message `RESULT_STATUS {message_id, session_id, epoch, stream_id, operation_id, outcome, detail?}`. `outcome` is one of `succeeded`, `failed`, `cancelled`, `outcome_unknown`; `detail` is `{code, execution}`, each 1–64 bytes of `[A-Za-z0-9_]`, at most 512 serialized bytes; unknown fields are rejected. For a bridge failure the exit sends `RESULT_STATUS` (`cancelled` for `HTTP_CANCELLED`, `outcome_unknown` for `unknown` execution, otherwise `failed`) on the control socket before it queues the RESET on the data socket. The owner correlates it by stream and operation identity and ignores it for a forgotten or non-HTTP stream. Because the two sockets are unordered, a reader that receives the RESET first waits at most 500 ms (local) for the status, then infers `{HTTP_CANCELLED or HTTP_STREAM_INTERRUPTED, unknown}` from the reason alone. The owner never sends `RESULT_STATUS` to a connector, and a connector rejects an unsolicited one as a protocol error.
- **First grant expires.** While the first authorization challenge for an `http_forward` stream is outstanding, the exit holds all request bytes and FIN. If that window lapses, the exit discards the input. With no competing cancellation or reset, it sends a correlated `failed` status with `HTTP_STREAM_INTERRUPTED` and `not_dispatched` before queuing `4006 AUTHORIZATION_STALE`. The status and reset can wait together for control capacity. The data terminal retains its reserved slot. An owner that receives this proof in time can return HTTP 503 before committing headers. The HTTP peer hop carries the ordinary bridge detail with reason 4004. The device socket keeps reason 4006. A refresh can follow dispatch, so it never supplies this proof. A bare 4006, a missed status or a competing failure can still leave execution `unknown`. No automatic replay occurs.
- **Service, grant and OPEN.** The catalog service type is `http-forward`; the grant operation and consumer token scope are `http:invoke`. Every path resolves the service through the shared resolver restricted to that type, so an echo service is never reachable through the HTTP route or the reverse. OPEN uses operation `http_forward` with [initial windows](#http-windows-on-smaller-relays) of up to 131,072 bytes in both directions. A connector admits it only for an export configured with `type = "http-forward"` *and* an in-process handler registered through `tunnel_exit_node::connect_with_http_handlers`; otherwise it answers `OPERATION_DENIED`. The M1 profile never admits it.
- **Public route.** `ANY /v1/devices/{device}/services/{service}/http/{*path}` on the consumer listener. A relay serves it only when started with an `HttpForwardExport` (profile plus `BridgeConfig`); every production caller passes none, so it answers 404 until gate 5. Order: cluster readiness, relay-global admission, bearer verification for `http:invoke`, device and typed service resolution, grant check, per-owner-scope admission. Only then are `authorization` and `cookie` removed: the bearer was verified; a cookie is never an accepted credential in the token profile (docs/cluster.md defers browser sessions), so it is removed without being honored. Every other credential, forwarded-identity or `x-agent-tunnel-*` field is left for the codec to reject (400). The export path is the *undecoded* request target after `/http`, with the original query; `/http` itself is not routed. The exchange deadline is the smaller of the export deadline and the verified token's remaining lifetime.
- **Peer hop.** A non-owner ingress opens the existing `POST /internal/v1/streams` exchange with `required_scope = http:invoke`. Ingress verifies the credentials and sends [bounded caller context](cluster.md#internal-request-contract) in the authenticated envelope. Bearer tokens and user-context credentials stay at ingress. The owner checks the peer policy, the original route, the caller's permissions and expiry, then resolves the typed service and checks the current grant before admitting the stream. Each `ConsumerChunk` body starts with a tag: `1` DATA (1–65,535 payload bytes), `2` FIN, `3` RESET (reason `u16` BE, `HTTP_*` code index, execution index; the reason must be registered and equal the code's mapping), `4` CREDIT (cumulative consumed encoded bytes and records, `u64` BE each). Each direction has its own window of `PEER_HOP_WINDOW_BYTES` = 196,608 encoded bytes (9 + payload per DATA record, within the 256 KiB per-stream peer budget) and `PEER_HOP_WINDOW_RECORDS` = 64 records. A sender writes DATA only within the window; the receiver reads continuously (so CREDIT and RESET are never stuck behind an unread body), counts a DATA record as consumed when it leaves its queue for the next hop, and closes the hop on a window violation. A writer still accepts RESET after its FIN, and finishes its HTTP/3 send only after its own and the peer's terminal.
- **Owner relay.** The owner relays the peer hop and its actor stream through two handoffs and remains the only authority for tunnel sequences and credit. It does not re-parse `http-forward/1` records; the ingress and the device both validate against their profile (see below).
- **Owner actor stream.** DATA carries raw record bytes. A write completes when its chunk is sequenced; it parks, charged to the session budget, while send credit or replay capacity is insufficient (an HTTP stream's replay and reorder limits cover its whole window) and is retried on WINDOW_UPDATE or ACK. Received DATA waits in a per-stream buffer, charged to the session budget and bounded by the advertised window, and WINDOW_UPDATE is issued only when the reader takes a chunk, never on receipt. A connector FIN half-closes only the response direction (no FIN reply). A connector RESET is mirrored as before and also published out of band with whether it followed the connector's FIN. Closing a stream sends FIN only if both directions already finished; otherwise it sends `RESET(CANCELLED)`, which may follow the owner's own FIN.
- **Connector stream.** The same discipline: request bytes release receive credit only when the handler side reads them; the request FIN half-closes only the request direction, and the connector sends its FIN only when the handler's response completes; a write parks (including while writes are frozen for rotation) instead of failing the session; a parked write whose retry is refused by the full carrier and pending-output queues (`QueueLimit`) is parked again, unsequenced, with its FIN still queued behind it, and a FIN refused the same way after the write is held and retried on the actor tick, while any other emit error still ends the session and fails both replies (task row M6-C277); a first write or a direct FIN refused the same way parks or is held likewise, and the exchange's own RESET refused the same way is held for its stream (one reason code, no payload) and retried on the tick, with no FIN accepted ahead of it; the `RESULT_STATUS` that precedes that RESET on control is held with it, one per stream, while the critical-control spill has no room beyond its fixed allowance (the connector has stopped reading control, task row M6-C120), and both are retried in order on the tick, status first, so a handler's status neither ends the session nor takes the allowance kept for control replies (task row M6-C303); a parked write is charged to the session budget once, so its retry does not ask for its own bytes again (task row M6-C277); an HTTP stream's RESET may follow its FIN; authorization refresh challenges run for HTTP streams exactly as for `echo_stream`, and each read re-checks the authorization and operation deadlines. Until the exchange is admitted its operation deadline is `limits.operation_timeout_ms`; once admitted, that timeout bounds only the wait for a response head and the export's absolute deadline bounds the rest (task row M4-71, [below](#response-head-bound-and-long-lived-streams-m4-71)).
- **Diagnostics (local).** `RelaySnapshot.http_forward` keeps at most 64 owner-stream records (receive buffer, parked and replay high-water, release `fin`/`reset`/`closed` and reason) and 64 exchange records per role (`ingress_local`, `ingress_remote`, `owner_peer`: handoff, response-body and peer-hop high-water marks and terminal labels). `HttpHandlers::diagnostics()` keeps 64 device records (receive buffer, parked, handoffs, request body and the device `ExchangeReport`). All are identifiers, byte counts and closed labels only.
- **Measured bounds (`verify-m3-http-forward-real-path`).** With one 16 MiB echo saturated in both directions, every run observed: handoffs ≤ 65,536; ingress response body ≤ 4 × 65,528; peer in-flight and receive queues ≤ 196,608; owner and device receive buffers ≤ 131,072; parked writes ≤ 65,528; owner replay ≤ 131,072; the owner session data high-water under its data limit. The gate also requires each saturated hop to have exceeded half its window, so the bounds are not met vacuously.
- **Not proven by gate 3.** Rotation, freeze, recovery and progress budgets on HTTP streams (addressed by gate 4 for scheduled rotation, below; recovery replay of a partly received record is still not exercised). Owner re-validation of `http-forward/1` records (added in gate 4). A control `CANCEL` for an HTTP stream (added in gate 4, sent only while a RESET is deferred behind a freeze). Still open: no scoped operation-status lookup exists; `RESULT_STATUS` correlation is bounded by a timing grace, not ordered; only HTTP/1.1 consumers are exercised; per-profile allowlists and buffer-before-dispatch profiles remain gate 5.

#### First grant status

On a device connection the control and data WebSockets can deliver
messages in either order. A peer `4006` can acknowledge every request
byte while its `RESULT_STATUS` is still on the way. That ACK releases
replay data. It says nothing about dispatch to the origin.

The owner keeps the status sender with the terminal stream while an
HTTP reader can still receive proof. The 500 ms limit starts when the
owner accepts the ordered peer RESET. Duplicate frames cannot extend
it. The first detail for that session, epoch, stream and operation
releases the wait. A deadline wake also checks for reclamation when
the socket is idle. The owner keeps at most one such wake per session.
An expired wait stays expired even when rotation or an outstanding ACK
keeps the stream in the table.

#### Proof that nothing ran

The caller's `execution` is `not_dispatched` only when one side can prove
that no handler started (task row M6-C821).

- **Relay.** The stream ended before the relay sequenced any request byte
  or FIN to the exit. The relay publishes the proof itself, so the caller
  gets it even when the exit never answers.
- **Exit.** A call that uses a reserved opening has its shape, body and live
  grant checked before the exit claims the handler. A failure or a lapse in
  those checks is `not_dispatched`. The exit checks the grant once more just
  before the handler runs. A failure there is `dispatched`.
- **A lapse after the first grant** queues a bare RESET (`4001` or `4006`). If
  the exchange then proves that no handler ran, the exit sends one
  `RESULT_STATUS` after that RESET. It sends none when a handler started,
  when it already sent one, or when the control queue has no room. The owner
  applies the 500 ms limit above to both reasons.

Without proof the outcome stays `unknown`. Nothing retries the call.

A prior status, local RESET, cancellation, response bytes or response
FIN rules out this wait. It also never starts on a synthetic owner
RESET or a filesystem stream. The owner cannot know whether the exit
accepted an earlier confirmation. A refresh failure before the first
response byte can therefore take the same bounded wait without proving
anything about dispatch. A lost session can end the wait early.
If the proof is unavailable, the reader keeps the conservative
`unknown` result. Queries of the origin or a retry are never automatic.

### Pinned in code (gate 4)

Gate 4 runs the gate-3 path through scheduled rotations and faults, and closes gate-3 review findings A–F. Items are local unless marked peer-observable.

- **Progress budgets (finding A).** `tunnel_http_bridge::ProgressBudgets` holds first HEAD (10 s), record completion (10 s), credit stall (30 s) and FIN after END (10 s), each finite and at most `MAX_PROGRESS_BUDGET` = 600 s. `serve_paused` (device) arms first HEAD, record and FIN-after-END clocks on its request pump; `forward_paused` (ingress) arms record and FIN-after-END clocks on its response pump; every carrier write arms the credit-stall clock, which restarts after each completed send. A clock counts only time spent waiting on the carrier: it stops while the endpoint's `PauseSignal` reports a rotation freeze, and time blocked on its own downstream (withheld credit) is not measured. Trickled bytes of one record do not restart the record clock. An expiry fails the exchange with `HTTP_DEADLINE_EXCEEDED` and is reported as `progress_expired` (`first_head`, `record`, `credit_stall`, `fin_after_end`) in `ExchangeReport` and in the relay and device diagnostics. The owner relay itself arms no progress budget; it is bounded by the exchange deadline and by the budgets of the two endpoints around it.
- **Freeze signals.** The owner actor publishes each HTTP stream's writer freeze to its exchange task. It does this after a command only for the session that command names (every data frame, control message and HTTP stream command names one; ticks and registrations consider every session), and it visits that session's streams only when the session's freeze state actually changed since the last publication. The exit starts each HTTP or 9P exchange clock in the current state. It notifies existing clocks when the writer freezes or thaws, even if both changes happen during the same actor turn. Ordinary DATA and ACKs skip that walk through the streams. **Peer-observable:** the peer hop gains record tag `5` PAUSE (one byte, `1` frozen, `0` thawed). The owner relays its freeze over the hop, and the remote ingress's clocks pause for exactly that freeze. A PAUSE carries no credit and is not a DATA record.
- **Deployment caveat: PAUSE has no version negotiation.** The hop carries no feature or version exchange. A peer built before gate 4 treats tag `5` as an unknown record and closes the hop, so during a mixed-version rollout any HTTP exchange crossing an old and a new relay is interrupted (`HTTP_STREAM_INTERRUPTED`). Roll all relays of a deployment together, or keep HTTP exports disabled until every relay serves gate 4.
- **Refused OPEN across the hop (task row M6-C213).** The owner answers the hop `200` before its connector admits the OPEN, so a refusal can only follow. **Peer-observable:** the hop gains record tag `6` REFUSED (one byte indexing `ROTATION_FREEZE`, `RESOURCE_EXHAUSTED`, `DEVICE_REJECTED`, the codes the owner's actor publishes for a refused OPEN). The owner sends it immediately before the RESET that ends its direction, and only for a stream whose OPEN its connector refused; the ingress accepts it only before any DATA (after DATA it is a protocol violation and the hop is lost) and then answers its consumer as the owner's local route does (`503 ROTATION_FREEZE` or `RESOURCE_EXHAUSTED` with a retry hint, or `503 DEVICE_REJECTED`, all `not_dispatched`) instead of the bridge's `502 HTTP_STREAM_INTERRUPTED` `unknown`. It carries no credit and is not a DATA record. Unlike PAUSE it needs no coordinated rollout: an ingress built before M6-C213 treats tag `6` as an unknown record and closes the hop, which answers the consumer `HTTP_STREAM_INTERRUPTED` `unknown`, the answer it gave a refused stream anyway; an index outside the table does not decode.
- **Owner re-validation (finding B).** The owner relay parses both directions with its own copy of the export profile (`RequestReader`, and `ResponseReader` keyed by the validated request method) before it forwards a chunk. A violation forwards nothing more, resets both directions and records the error on the `owner_peer` exchange record. A request head rejected at the owner was never forwarded, so it reports `not_dispatched`. A forged `x-agent-tunnel-*` head injected past the ingress is rejected with nothing forwarded.
- **Pure state helpers (finding C).** `HttpStreamState` (owner) and `DeviceHttpState` (connector) expose their read, park, credit, terminal, freeze and cancel decisions as pure functions with unit tests. The rotation gate is not their only evidence.
- **Aggregate hop bound (finding D).** Every HTTP hop to one peer shares a per-direction aggregate of `HOP_AGGREGATE_BYTES` = `CONNECTION_BYTE_BUDGET / 2` encoded bytes (4 MiB), keyed by peer node identity. A sender waits for aggregate room after it has hop credit; a receiver closes a stream whose peer exceeds the aggregate. Charges are released on consumption, on CREDIT and when a hop is dropped. A unit test drives 40 saturated fake hops and asserts the peak stays within the bound, with a control run that exceeds it without the aggregate. The aggregate is not the peer `ConnectionBudget`: that counter charges each record per physical connection (and per stream) only while the record is being received or sent, and a hop releases the reservation as soon as it decodes the record. The aggregate covers what happens after that early release, the hop bytes that are queued for the next hop or in flight awaiting CREDIT. It is keyed by peer node (so several connections to one node share it) and is independent of the per-connection reservation counter. The 8 MiB peer-connection ceiling in [cluster.md](cluster.md) is therefore not enforced as one number: the transient maximum for one peer is 4 MiB of aggregate hop bytes per direction plus whatever records the per-connection reservation counter holds at that instant (itself at most 8 MiB per connection).
- **Ingress validation before admission (finding E).** The public route runs `normalize::request_head` against the export profile directly after verification and credential removal, before owner routing, peer streams or tunnel streams. A rejected head is answered 400/413/417/501 and counted in `ingress_rejected_before_admission`. The gate proves that counter rises by one while ingress exchanges, owner streams, owner exchanges and handler invocations do not change.
- **Control CANCEL (finding F).** A local `RESET(CANCELLED)` that is not on the wire yet gets a scoped control `CANCEL` too, provided the device has neither finished nor reset its direction. This covers two cases:
  - The RESET is deferred behind the freeze (unsequenced, `reset_deferred_by_freeze`).
  - The data writer queue refused the RESET outside a freeze. The relay retains the RESET and retries it in order after activity on that session and on each 500 ms actor tick. The original deadline still applies. If it expires first, the session closes with `TERMINAL_FIN_TIMEOUT`.

  The connector's `handle_cancel` stops the HTTP exchange out of band at once. The bridge then emits the stream's own ordered `RESET(CANCELLED)` and `RESULT_STATUS`. The connector emits the RESET itself only for an exchange that already ended and is not settled (below). A CANCEL refused by the bounded control queue is recorded where it was refused, and the session is closed with `CANCEL_UNDELIVERABLE` after the command. When the RESET was queued normally, no CANCEL is sent, because the ordered RESET is not delayed.
- **Full writer queue (M6-C190, M6-C191).** A raw HTTP (or `fs_9p`) chunk the relay's bounded data writer queue refuses only because it is momentarily full is backpressure, not a failure. The chunk parks at the head of the stream's bounded FIFO, charged to the same per-stream and session budgets as a credit-held record; a later chunk and the owner's FIN wait behind it. Nothing is sequenced for it until then, so there is no sequence gap and nothing to replay. A record parked before the owner's FIN (for credit, replay room or the writer) is still sequenced ahead of that FIN. An echo record waits in the same way (MPATH-06).
  - **Retry.** The relay tracks parked streams per session. After a command for a session it gives owed ACKs, eligible FINs and RESETs, then [waiting credit updates](protocol.md#returning-http-response-credit) priority over the general retry of parked writes. The general retry checks for owed ACKs and free slots after each command and on the 500 ms tick. The relay fences the session if the carrier accepts none of its owed ACKs for 5 s. It retries parked streams in stream-ID order and checks capacity before popping a record. An incoming WINDOW_UPDATE or ACK that releases held records makes the same capacity check. A full writer therefore requires no copying or encoding on retry.
  - **Bound.** A drained writer is noticed at the next command or within 500 ms. New writes run before the retry and can take freed slots first, so a parked chunk has no priority over them. How long a chunk can stay parked is bounded by the device's own budgets (10 s first HEAD or record; the response-head bound, 30 s by default, before a response head, and the export's absolute deadline after it), after which the device resets the stream; by a consumer or relay RESET, which discards the parked records; and by the session's writer fences (a writer that takes none of the owed ACKs or terminal frames for their 5 s window closes the session).
  - **Counters.** `tunnel_relay_http_writer_parks_total` counts each parked chunk once; `tunnel_relay_http_writer_reparks_total` counts retries that popped a parked chunk and had to park it again (expected to stay at zero).
  - **A write the owner actor still refuses** (a closed carrier, an exhausted budget, a stream that is gone) makes an `http-forward/1` actor carrier reset the stream before it reports the carrier closed, so the device stops at once and the consumer is answered promptly with an explicit `HTTP_STREAM_INTERRUPTED` (execution `unknown` once any of the request may have reached the device); nothing is retried. A filesystem (`fs_9p`) carrier does not reset: its consumer close code is the device's RESET reason (`AUTHORIZATION_EXPIRED` is 1008) or the grant timer, and a relay RESET would end its reader with no code first.
  - Before M6-C190, the refusal ended the ingress's outbound pump without a RESET, and the device held the truncated request until its 10 s first-HEAD or record budget, or its 30 s operation deadline, which the consumer saw as `HTTP_DEADLINE_EXCEEDED` after 10 -- 30 s, some of them `dispatched` (M6-C181; [soak-2026-09-27.md](soak-2026-09-27.md)).
- **Failed-exchange diagnostics (M6-C190).** With `AGENT_TUNNEL_HTTP_EXCHANGE_LOG=1` (off by default; a routine consumer cancel releases a stream without both FINs, so the lines would otherwise scale with ordinary traffic), the relay logs one `warn` line per failed ingress exchange (`http_forward_exchange_failed`, the payload-free exchange record), how each carrier pump ended (`http_forward_exchange_pumps`), each refused actor write's closed code (`http_forward_actor_write_refused`), and each owner HTTP stream released without both FINs (`http_forward_owner_stream_unfinished`: the owner-stream record plus its age, authorization challenge counts, parked chunks, send credit and owed credit), and the connector writes one `http-exchange-failed` JSON line per failed exchange to stderr: the exchange report, request record counts, authorization state, send credit, replay use and parked bytes. All carry identifiers, counters, flags and elapsed milliseconds only. `scripts/m6-soak.py` sets the variable for both processes and extracts exactly these lines into `http-failures.jsonl`, the only log-derived file its artifact carries.
- **Owner stream records.** Owner-stream diagnostics carry request and response record positions, the owner's RESET sequence and carrier generation, `reset_deferred_by_freeze` and `cancel_sent`. A stream whose terminal is still deferred is recorded when it is reclaimed, so the record shows the sequence and carrier the terminal actually used; a session that ends first records every unrecorded HTTP stream once at teardown. Each published `STREAM_FORGET` is recorded (at most 64 retained).
- **Rotation observations.** At QUIESCE the owner captures each HTTP stream's sequenced request position, received response position, parked and receive-buffered bytes, deferred terminal and `last_emitted`. At the attempt's COMMIT decision, while the roster is still frozen, it records these with the relay and connector fences and acknowledgement cursors as `HttpRotationObservation` (64 retained). Recording at commit rather than at completion keeps streams that are forgotten right after activation.
- **Settled exchanges emit no RESET after FIN.** A connector HTTP stream is *settled* when its response FIN is sequenced, or already retained for the carrier behind a writer freeze or a full queue, and its request FIN or RESET was received in order. The relay sends that RESET when its consumer goes away after the last response byte (T3C-40). A settled stream skips authorization refresh and expiry, and a RESET that already waits for a full or frozen writer is dropped when the stream becomes settled. An owner `CANCEL` for it stops nothing further and queues no RESET. Without this, an expiry or a CANCEL could emit a RESET after FIN while the owner, having seen both terminals, was already publishing `STREAM_FORGET`. The owner never acknowledged that RESET, and the connector closed the session on "STREAM_FORGET terminal proof did not converge". Exit nodes from before T3C-40 still do that after the relay's RESET, whatever the relay's version; only updating them helps. `unneeded_resets` in `connect-status` and in the supervisor's `status` counts the RESETs that were not sent.
- **Declared-length public bodies.** Dropping an ingress response body after the reader took every octet of a declared `Content-Length` is not a cancellation. HTTP servers stop polling at the declared length, before END and FIN arrive. The exchange then completes on its own END and FIN, which the owner's response pump bounds: it arms the FIN-after-END budget at the last declared byte, so a device that never sends END and FIN fails the exchange with `fin_after_end` instead of holding it to the absolute deadline.
- **Fixture hold (test only).** `HttpForwardExport::fixture_hold` (`HttpRelayHold`, doc-hidden) stops the owner relay's next actor write once, at a named point: inside a BODY record header after N bytes, inside a BODY payload, or before the request FIN. It releases itself after `HOLD_CEILING` = 30 s. The ingress writes records back to back, so these positions are otherwise reachable only by timing. An `HttpRelayHold` can be constructed only with the `tunnel-relay` cargo feature `test-fixtures`, which `tunnel-test-harness` enables. A relay built without the feature refuses to start with a hold and never honours one. Cargo unifies features across one workspace build, so `cargo build --workspace` still compiles the relay binary with the feature; a production relay must be built on its own (`-p tunnel-relay`). An unarmed hold is a pass-through.
  - **Superseded in gate 5 (2026-09-16).** The `test-fixtures` feature is gone.
    - `tunnel-relay` now defines only the doc-hidden `HttpRelayInterposer` hook and the `HttpRelayHoldPoint` vocabulary.
    - `HttpRelayHold` and `HOLD_CEILING` live in `tunnel-test-harness` (`http_relay_hold`), attached through `HttpForwardExports::with_fixture_interposer`.
    - `serve` builds its exports only from `ServeConfig`, which cannot express an interposer. No relay artifact, workspace-built or not, contains a hold implementation.
    - Relay unit tests assert that configured exports carry no interposer and that the manifest has no `test-fixtures` feature.
- **Membership refresh interrupts peer hops (observed, not changed).** A newer signed membership record version invalidates every peer admission bound to the old version, and with it every in-flight peer HTTP hop (seen as `HTTP_STREAM_INTERRUPTED` at ingress and `RESET(CANCELLED)` at the owner). A long-lived SSE response through a non-owner ingress therefore does not survive a membership re-sign. The gate re-signs the fixture's 60-second records only at case boundaries, at most every 15 s, and waits for both ingress routes to answer `/ping` again. Re-signs in quick succession can leave every relay's peer readiness down (`CLUSTER_UNREADY`) with every readiness probe failing on a remote-closed HTTP/3 connection. Both are recorded as defects in [tasks.md](tasks.md) (M7-C80 and M7-C81) and in [cluster.md](cluster.md)'s interruption table.
- **Measured (`verify-m3-http-forward-rotation`).** The gate uses the three-relay production cluster: the owner is relay-a, the ingress is relay-c, and the rotation policy is `{interval 6 s, handshake 2 s, overlap 5 s}` with record, credit-stall and FIN-after-END budgets of 60 s, above its 44 s observation bound. Each case is observed at its own rotation: HEAD only (`boundary`); inside a BODY header (`partial_header`, 3 bytes); inside a BODY payload (`partial_body`); END sequenced before FIN; an early response during upload; a credit-stalled 6 MiB download with the owner receive buffer above half its window; and SSE across two rotations with events split inside UTF-8 and delimiters. Every case passes these checks:
  - the relay fence equals the frozen `last_emitted`;
  - both acknowledgement cursors reach their fences;
  - the new generation is newer;
  - one handler invocation, one device HEAD and one END with FIN;
  - status 200 with a SHA-256-exact or byte-exact body ending cleanly;
  - no device or ingress error or progress expiry;
  - an eventual `STREAM_FORGET`.

  The cancel race holds a freeze by pausing the active data socket's connector→relay bytes after one more response chunk is sequenced. It then disconnects the consumer and checks:
  - the handler's cancellation is observed while the owner stays frozen;
  - the owner defers an unsequenced RESET and sends `CANCEL`, and the device records `cancel_received`;
  - the owner RESET is sequence `fence + 1` on the new generation (4 after fence 3, generation 2);
  - device and ingress both record `HTTP_CANCELLED`, and the stream is forgotten.

  With relay-a↔relay-b blackholed after a synthetic side effect entered through relay-b, and with relay-a shut down after one entered through relay-c, each fault checks:
  - the handler ran exactly once before the fault and was not run again;
  - the consumer sees 502 `HTTP_STREAM_INTERRUPTED` with `execution: unknown`;
  - that code and execution map to `outcome_unknown` through the same rule the connector uses for `RESULT_STATUS`;
  - the ingress exchange record shows `unknown` execution.

  Every settled steady state had two device sockets (control plus one data socket); the peak was 3, during a candidate. The gate completed 9 rotations.
- **Red-then-green.** Each guard was temporarily removed, the evidence re-run, and the guard restored:
  - Not queuing the owner's `CANCEL` fails the gate: the handler is never cancelled during the freeze, and the held attempt expires into recovery.
  - Removing the early ingress normalization fails "forbidden head refused before admission": `rejected_before_admission_delta` is 0 and an ingress exchange opens.
  - Disabling owner re-validation fails the forged-head and grammar owner-relay tests.
  - Treating a stream as settled without its response FIN fails the connector authorization unit test.
  - The aggregate test carries its own control run.
- **Not proven by gate 4.**
  - A scoped operation-status lookup: the `outcome_unknown` verdict comes from the ingress record and gateway body, not from a lookup.
  - Ordered `RESULT_STATUS` correlation: it is still bounded by the 500 ms grace.
  - Rotation *recovery* replay of a partly received HTTP record, and forced retirement.
  - Progress budgets on the owner relay, and an expiry on the real path (the unit tests cover all four kinds).
  - HTTP/2 consumers.
  - A long-lived exchange spanning a membership refresh through a non-owner ingress (it is interrupted, above).
  - "No retry" beyond the moment of the outcome. The handler counter is read when the consumer receives its 502; a retry issued later, for example after a successor owner claims the device, would not be observed.
  - Per-profile allowlists and buffer-before-dispatch profiles, which remain gate 5.

### Pinned in code (gate 5, MCP)

Gate 5 for MCP is recorded in [mcp.md](mcp.md#pinned-in-code-m3-01-and-m3-02). The points that change this contract are:

- **Header prefix rules.** `HeaderPolicy::allow_prefix` admits a name family such as `mcp-param-`. The occurrence applies per complete name, and the bare prefix is not a member. A prefix cannot cover, or be covered by, any forbidden or unsupported name or prefix.
- **Enumerated profiles.** The MCP request and response allowlists are enumerated per profile. Everything unlisted fails validation at the ingress, owner and device, as gates 1–4 already enforce.
- **Profile selection.** The relay serves a set of profiles (`HttpForwardExports`) from `ServeConfig [http_forward]`. Each public request and each owner peer stream selects its profile from its own authorized catalog read of the service capability `http_forward_profile`. Where none matches, the answer is 404 before normalization or any stream.
- **Capability changes in flight.** The ingress and the owner read the catalog separately. If the capability changes between the two reads, the owner may validate under a different profile, or under none, and refuse the stream. That failure is closed: an owner re-validation `HTTP_INVALID_HEAD`, or a refused stream, never a head forwarded under the wrong profile.
- **Buffer before dispatch.** For both MCP profiles the device collects the complete bounded body and validates it before invoking a backend. The relay still streams request bodies; only the device dispatch waits. A request rejected there never reaches the backend, and its local JSON-RPC error is an ordinary completed HTTP response.
- **Fixture hold.** The hold moved to the harness; see gate 4.
- **Proven over the real path.** `verify-m3-mcp-cloud-client` (M3-03) runs both MCP profiles over the real Axum → HTTP/3 → owner actor → device WebSocket path with relay profile selection from `[http_forward]` and the catalog capability, across scheduled rotations; see [mcp.md](mcp.md#pinned-in-code-m3-03).
- **Not proven.** Consumer isolation, concurrent correlation and unknown outcomes for MCP (M3-04). The CUA allowlist remains open.

### Pinned in code (gate 5, ACP)

`crates/tunnel-acp` adds the `acp-http-v1` profile: `POST`/`GET`/`DELETE` at `/acp`, **HTTP/2 only**, an empty query, the request headers `content-type`, `accept`, `acp-connection-id`, `acp-session-id` and `tunnel-principal-binding`, and the response headers `content-type`, `cache-control`, `x-accel-buffering` and `acp-connection-id` — every one a singleton, and no prefix rule. Buffer-before-dispatch applies as it does for MCP: the device validates one complete bounded JSON-RPC message before anything is invoked. The enumerated table and its refusals are in [acp.md](acp.md#pinned-in-code-m8-01); the artifacts it is pinned against are in [sources.md](sources.md#acp).

This is gate 5's **profile table only**. It has not been served: no relay serves `acp-http-v1`, no device export exists, and no ACP fixture has been run through the bridge. The codec passing its tests does not establish application compatibility, and neither does a profile table passing its own.
