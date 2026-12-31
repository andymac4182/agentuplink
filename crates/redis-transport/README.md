# redis-transport

One bounded RESP2 transport for Redis and Valkey: connections that many callers share in batches, connections leased to one caller, and separately verified exclusive connections for connection-scoped modes. The relay catalog and public store use it for Redis connections.

```rust
let (endpoint, login) = Endpoint::from_url(&url, Some(tls))?; // rediss://…
let factory = Arc::new(Factory::new(endpoint, login, my_check, ConnectConfig::default()));

// Many callers, one connection.
let (shared, identity) = factory.connect(deadline).await?.share(SharedConfig::default());
let reply = shared.run(Request::new("GET").arg(key), deadline).await?;

// The same factory, kept and replaced when the socket fails.
let owner = Owner::new(factory, OwnerConfig::default());
let reply = owner.run(Request::new("GET").arg(key), deadline).await?;
let again = owner
    .run_with(Request::new("GET").arg(key), deadline, RetryPolicy::SafeRead)
    .await?;
if let Value::Bulk(bytes) = reply.value() { /* read where it lies */ }

// WATCH to EXEC, blocking reads, WAIT.
let leases = Leases::new(factory, LeaseConfig::default());
let mut mine = leases.lease(deadline).await?;
let request = Request::new("MULTI").and("INCR").arg(key).and("EXEC");
let reply = mine.run(request, deadline).await?;

// Redis Cluster's per-connection modes need a dedicated checked socket.
let mut cluster = factory.connect_exclusive(deadline).await?;
let reply = cluster.asking(Request::new("GET").arg(key), deadline).await?;
cluster.read_only(deadline).await?;
cluster.read_write(deadline).await?;
cluster.client_no_evict(ClientMode::On, deadline).await?;
cluster.client_no_touch(ClientMode::Off, deadline).await?;
```

- **Checked first.** `my_check` implements `Verify`: it asks the new connection what it is and says yes or no. Only a connection that passed gets shared, leased or exclusive use, and it is the same connection. The caller brings the TLS configuration with its provider. A URL with anything that is not known is refused, and no error or `Debug` shows a host, a login or an argument.
- **Sent or not.** One task owns the socket and every deadline. An error says `Sent::No`, `Sent::Unknown` or `Sent::Answered`, decided in the step that hands the bytes over. Nothing is sent twice, except a script's source once after Redis said that it does not know its name.
- **Prepared scripts.** `Script::prepare` pairs source with its SHA-1. `Shared::script` sends `EVALSHA` first. Only a complete top-level `NOSCRIPT` permits one `EVAL` on the same connection, keys, arguments and deadline. Eligible scripts reserve that top-level error for Redis. Nested errors, other server errors, partial replies and unknown outcomes never fall back. If the larger `EVAL` cannot be admitted, the error is `Sent::No`.
- **Diagnostics.** `Shared::diagnostics` returns a lock-free observer. Snapshots report queued commands and bytes, active requests, in-flight batches and retained reply slots against their limits, plus oversized, capacity, admission-timeout, cancellation, stall, reconnect and uncertain counts, and separate admission-wait and Redis-wait summaries. Snapshots contain no credentials, endpoints, keys, scripts, payloads or per-request labels.
- **Bounds.** Commands and bytes that wait, where a caller that leaves gives its room back at once, the bytes, lines, depth and values of an answer, and what is kept for the next command. An answer never takes more memory than it has bytes, twice while it grows.
- **Distance.** Two batches may be on their way at once. When batches only travel, and do not wait for each other at Redis, the connection finds that out and lets more go, 32 at most.
- **Silence.** The connection ends when Redis has owed an answer and completed none for two seconds. A slow Redis keeps it, a part of an answer does not. A connection that closes while idle is not used once more. Nor is one on which something came that nobody asked for: before a request leaves a connection that owes nothing, it looks for that, or a stale answer would be taken for the new one's. If the runtime that has its task is stopped, every caller hears of it at once.
- **Leased connections** go to the next caller only with every answer read and no transaction open. Any other one is closed and a new one takes its place. One that ended while idle is not handed out.
- **Connection modes** are available only on `Factory::connect_exclusive`, which logs in and verifies a fresh socket before returning it. `READONLY` and `READWRITE` return their Redis replies. `ASKING` waits for `+OK`, then sends exactly one validated command on the same socket under the original deadline; the reply exposed to the caller is the target command's reply. Typed `client_no_evict(ClientMode::{On, Off}, ..)` and `client_no_touch(..)` send one setting command and return its complete reply. A fully received server error is `Sent::Answered` and keeps the connection aligned. An unexpected acknowledgement, cancellation or an uncertain exchange retires the exclusive socket without replay or redial. Generic shared and leased requests continue to refuse connection modes.
- **No locks** in the crate, and none on the path of a shared command that finds room in the queue. Tokio has some inside: its timer, which each request on a leased connection sets and a shared connection sets about every two seconds, and its semaphore, for callers that find the queue full.

## RESP2 compatibility inventory

The transport writes generic RESP arrays of bulk-string command words. It
does not need a typed implementation for each Redis command. `Request`
accepts binary arguments, and ordinary commands that produce one RESP2 reply
can use the shared lane. The classifier moves transaction and blocking
operations to a lease and refuses connection modes; the separately verified
exclusive API explicitly exposes ASKING, READONLY, READWRITE, CLIENT NO-EVICT,
CLIENT NO-TOUCH, the Valkey CLIENT modes below, and caller-owned SCRIPT DEBUG sessions.

| Surface | Supported path | Boundary |
|---|---|---|
| RESP2 replies | Status (`+`), error (`-`), signed integer (`:`), bulk (`$`, including null), and array (`*`, including null and nesting). Binary bulk data is retained in place. Pub/Sub frames and MONITOR records use the same bounded scanner. | RESP3 markers, including its push marker (`>`), fail the scanner. Pub/Sub arrays are accepted only by an exclusive verified connection and must match one channel, pattern or shard frame shape. MONITOR accepts only its complete `+OK` startup acknowledgement and subsequent RESP2 status records. There is no RESP3 map, set, attribute, boolean, double, big-number or blob-error reader. |
| Shared command families | String and key/expiry operations; hashes, lists, sets, sorted sets, bit and geospatial operations; non-blocking stream reads; scripts and one-reply server, ACL, publish, and installed module commands (JSON, Bloom, Search and vector families). | The command is still the server's responsibility. Module availability, authorization and server version determine which verbs succeed. One top-level reply per command is required. |
| Leased command families | `WATCH`/`MULTI`/`EXEC`, blocking list and sorted-set reads, `XREAD`/`XREADGROUP` with `BLOCK`, plus `WAIT` and `WAITAOF`. Several commands in a request stay ordered on that caller's connection. | A connection returns to the pool only after every reply is read and no transaction remains open. Cancellation or an unsolicited reply discards it. |
| Connection setup | `AUTH`, `SELECT`, `CLIENT SETNAME`/`SETINFO`, and both `HELLO` and `HELLO 2` are available before sharing through `Fresh::setup`; `Login` performs its configured authentication and database selection first. | Setup commands are refused after sharing or leasing. `HELLO 3` remains refused. |
| Extra-response or connection modes | `PUBLISH` stays on the shared lane because it returns one count. Separately verified `PubSub` connections support mixed channel, pattern and shard subscriptions. Separately verified `Monitor` and `ReplyControl` connections support Redis MONITOR and `CLIENT REPLY` respectively. `SYNC` and `PSYNC` use the dedicated verified replication reader. `Exclusive` provides typed `CLIENT NO-EVICT` and `CLIENT NO-TOUCH` ON/OFF methods. These APIs are bounded and pull-based or one-shot. | Pub/Sub channel and pattern acknowledgements report their combined subscription count; shard acknowledgements report only shard channels. An empty unsubscribe sends the actual no-argument family command and checks Redis's null-name acknowledgement when that family is empty. In Redis Cluster, every shard channel in one `SSUBSCRIBE` call must hash to the same slot. Server errors such as `CROSSSLOT` are returned without redirect or retry, and the exclusive stream is retired. Pub/Sub, MONITOR, replication and reply-control streams have no internal queue, reconnect or replay; Pub/Sub also has no resubscribe path. MONITOR, Pub/Sub modes, replication commands, CLIENT TRACKING/CACHING, CLIENT NO-EVICT/NO-TOUCH and `CLIENT REPLY` remain refused on generic shared and leased requests. `ReplyControl` accepts `CLIENT REPLY ON` only with exact `+OK`; `OFF` has no reply, and `SKIP` and its immediately following command both have no reply. Replyless outcomes are typed as unconfirmed. A suppressed or skipped command retires its exclusive socket after the write. `Verified::reset` and `Verified::quit` each consume an exclusive socket after one exact acknowledgement. `ASKING`, `READONLY` and `READWRITE` are available only through `Factory::connect_exclusive`: ASKING requires exact `+OK` then one validated command on the same socket and deadline, and the mode changes return their exact replies. CLIENT NO-EVICT and CLIENT NO-TOUCH accept only the typed `ClientMode::On` or `ClientMode::Off`; Redis errors remain answered, and a cancelled or uncertain exchange retires the socket without replay. |
| Topology and retries | A caller can use one selected Redis endpoint. Each error says whether dispatch was absent, unknown or answered; automatic retry is opt-in for safe reads, with a single same-connection `NOSCRIPT` fallback for prepared scripts. | No cluster/Sentinel discovery or redirect routing. An unknown write outcome is never replayed automatically. |

Redis's [RESP2 Pub/Sub acknowledgement counts](https://redis.io/docs/latest/develop/pubsub/)
combine channel and pattern subscriptions; its [Redis 7.4 source](https://github.com/redis/redis/blob/7.4/src/pubsub.c#L2025-L2037)
keeps shard counts separate. Redis Cluster requires one `SSUBSCRIBE` call's
channels to share a slot ([`SSUBSCRIBE`](https://redis.io/docs/latest/commands/ssubscribe/)).
The exclusive API waits for every acknowledgement from a command before it
accepts another command, while `next` pulls one bounded frame at a time.

RESP2 client tracking uses two factory-verified, caller-owned connections. The
invalidation socket reads its own `CLIENT ID` and subscribes to
`__redis__:invalidate`; the data socket enables `CLIENT TRACKING ON REDIRECT`
with an explicit `TrackingMode`. The original `client_tracking` entry point
continues to select `OPTIN` with the same wire request. `TrackingData::run`
uses Redis's default, opt-out or broadcast tracking behavior. In `OPTIN`,
`cache_next` sends `CLIENT CACHING YES`; in `OPTOUT`, `do_not_cache_next`
sends `CLIENT CACHING NO`. Both require exact `+OK` and then send one ordinary
command on that same data socket under one absolute deadline. Broadcast mode
accepts binary prefixes, checks the complete RESP2 setup frame against
`max_command_bytes` before copying them into a request, and supports Redis's
all-keys behavior with an empty prefix list. `TrackingOptions::no_loop` passes
Redis's NOLOOP policy; for default and opt-out tracking Redis removes a
modified key from its tracking table even when it suppresses that invalidation.

The pull reader accepts bounded message arrays of keys and a null flush marker.
`TrackingData::disable` sends `CLIENT TRACKING OFF` on its owned data socket
and closes the invalidation lifecycle after exact `+OK`. Both handles expose
whether invalidations are active, explicitly disabled or lost. Losing either
handle fails closed; there is no local cache, reconnect, replay or resubscribe.
Callers must discard cached values on loss and handle Redis's documented race
between a read reply and its invalidation.

`CLIENT NO-EVICT` protects the current connection from client eviction and is
available in Redis 7.0 and later. `CLIENT NO-TOUCH` stops this connection's
commands from updating key LRU/LFU statistics, except explicit `TOUCH`, and is
available in Redis 7.2 and later. Both accept only `ON` or `OFF`, return RESP2
`+OK` on success, and return a simple error reply for invalid arguments or
unsupported server versions. Their typed methods keep a complete Redis error
answered and leave the same socket available. They do not reconnect or retry
an uncertain command.

Valkey connections can use `Exclusive::client_capa_redirect` to advertise
[redirect support](https://valkey.io/commands/client-capa/). A later
`REDIRECT` reaches the caller as an answered error. The client never
automatically follows it or retries the operation. Drop the exclusive
connection to discard its advertised capabilities.
`Exclusive::client_import_source` toggles the
[import-source flag](https://github.com/valkey-io/valkey/blob/9.2.2/src/networking.c#L5928-L5944).
Enabling requires the server to be in import mode. Neither method changes
server configuration. An exact `+OK` confirms the change and an unexpected
acknowledgement retires the line. Sending either operation through generic
requests, pipelines, shared connections or leases remains refused.

Generic `SCRIPT DEBUG` remains refused because it starts
Redis's Lua debugger protocol. On a verified `Exclusive`, callers can
explicitly use `script_debug(ScriptDebugMode::{Yes, Sync, No}, deadline)`.
Only exact `+OK` changes the recorded mode. While YES or SYNC is active,
ordinary exclusive requests are refused so callers must use `eval_debug` for
exactly one bounded EVAL/EVALSHA or send `SCRIPT DEBUG NO` first. Shared and
leased requests still refuse SCRIPT DEBUG.

The [Redis HELLO command](https://redis.io/docs/latest/commands/hello/) can
inspect a fresh RESP2 connection without selecting a protocol. An empty
argument differs from an omitted argument. Only an omitted protocol or the
single byte `2` may use this setup path. Both forms are refused on
shared and leased sockets.

### Terminal commands and routing evidence

A generic shared or leased request refuses `SHUTDOWN`, including in a
pipeline. Use `Verified::shutdown` with an explicit `Shutdown::Stop` or
`Shutdown::Abort`. The connection is consumed even on cancellation.
[Redis closes the socket on shutdown](https://redis.io/docs/latest/commands/shutdown/).
The client returns `ShutdownOutcome::Unconfirmed` for a close after dispatch.
Check server state through an independent supervisor. Only an exact `+OK` to
`ABORT` yields `Aborted`. A complete Redis error remains answered, and a
timeout before dispatch remains unsent. No outcome triggers a replay.

The `every_command_of_this_redis_has_a_place` test reads `COMMAND` and
checks individual and pipelined placement for every verb and nested
subcommand. Where available, `COMMAND LIST` must agree. The
[framing test](tests/support/resp2_inventory.rs) checks exact binary
requests and reply ordering for shared and leased entries against
in-memory peers. The disposable servers exercise selected operations and
protocol modes. See the [five-server results](../../docs/testing.md#resp2-server-matrix).

## Caller-owned Lua debugging

`SCRIPT DEBUG YES` starts forked debugging: Redis runs the session in a child
and discards its data changes when it ends. `SCRIPT DEBUG SYNC` blocks Redis
while debugging and retains data changes. `SCRIPT DEBUG NO` disables the
setting. These modes are distinct in the typed API and in terminal errors.

After an explicit YES or SYNC acknowledgement, `Exclusive::eval_debug` writes
one bounded Lua evaluation on the same verified socket and returns a pull-based
session. Redis 8.10.3 debugs EVAL and EVAL_RO. It returns a normal answered
error for EVALSHA and EVALSHA_RO while debugging is enabled.
Each `next` accepts one bounded RESP2 array of simple-string debugger messages.
The exact `<endsession>` message ends that stream; Redis then sends the
separate final EVAL/EVALSHA reply. The client returns the terminal array and
reply, and retires the socket because Redis closes it after either mode.
A direct Redis error before the first debugger array is returned as a rejected
session and leaves the aligned socket available. The caller can send
`SCRIPT DEBUG NO` before starting a session or after a rejection. Ordinary
exclusive requests resume on that socket when Redis acknowledges NO.

`ScriptDebugConfig` bounds encoded command bytes, caller commands, top-level
reply frames, aggregate reply bytes, and each frame's RESP2 limits. A lost
reply, cancellation, or dropped active session retires the socket without
replay. `ScriptDebugError` carries YES versus SYNC and its persistence rule;
`ScriptDebugStatus` keeps the mode and uncertain phase visible after a dropped
future. An uncertain SYNC result can have retained writes, while forked YES
keeps its rollback behavior. The synthetic and supervised live sources use
only small arithmetic scripts; no data-changing demonstration is needed to
preserve the mode distinction.

Wire references: the [SCRIPT DEBUG command documentation](https://redis.io/docs/latest/commands/script-debug/), the Redis 8.10.3 [`eval.c`](https://github.com/redis/redis/blob/8.10.3/src/eval.c) session writer, and [`redis-cli.c`](https://github.com/redis/redis/blob/8.10.3/src/redis-cli.c) end-marker reader. The source confirms the `<endsession>` array followed by a separate final EVAL/EVALSHA reply.

Official wire references: [CLIENT TRACKING](https://redis.io/docs/latest/commands/client-tracking/), [CLIENT CACHING](https://redis.io/docs/latest/commands/client-caching/), [CLIENT ID](https://redis.io/docs/latest/commands/client-id/), [CLIENT NO-EVICT](https://redis.io/docs/latest/commands/client-no-evict/), [CLIENT NO-TOUCH](https://redis.io/docs/latest/commands/client-no-touch/), and [client-side caching](https://redis.io/docs/latest/develop/reference/client-side-caching/).

The [supervised macOS trial](../../docs/testing.md#maintained-transport-trial-result)
at `575574744` passed 36 live selections on Redis 8.10.3. A separate run
passed all 35 cases in the `real` test binary, including the routing
inventory and terminal shutdown. These selections overlap. The server
advertised 301 top-level commands and 148 subcommands. The classifier
checked all 449 routes individually and in pipelines. This count describes
routing coverage, not 449 executed administrative operations.

Each [Linux source audit](../../tests/redis-transport-contract/upstream/README.md#maintained-transport-evidence)
passed all 511 mapped Transport rows. Separate [Lean and Kani checks](../../formal/workspace/redis-transport/README.md)
covered 59 named theorems and 40 production-linked harnesses with 145
reached covers. The contracts test the specified bounds and transitions.
They do not prove server behavior across versions or deployments.

The crate has a Rust 1.95 minimum. Repository qualification uses locked
dependencies on Rust 1.100.1. Live Redis cases use an opt-in disposable
supervisor. Follow the [fixture instructions](../../docs/testing.md#maintained-transport-trial-result).

## Exclusive replication

`Verified::replicate` consumes the connection returned by `Factory::connect`.
It cannot be shared or leased afterward. PSYNC sends one `REPLCONF capa eof
capa psync2` request, then one PSYNC request; SYNC sends no REPLCONF and
does not retry as PSYNC. The initial result is explicitly `Full` or `Partial`.
Full responses accept a fixed `$<length>` RDB frame or the diskless
`$EOF:<40-byte marker>` frame. Snapshot and replication bytes stay opaque. `ReplicationSession::pull` returns
bounded chunks. After a caller applies a PSYNC snapshot or stream bytes,
`acknowledge_applied` sends the verified applied offset under the caller’s
deadline. The write is unconfirmed because Redis sends no acknowledgement
response. For partial resumption the cursor names the first requested byte;
the initial applied offset is one byte earlier. Cancellation or failure
closes the socket.

The default snapshot cap is 512 MiB, the hard configurable cap is 64 GiB, one
pull is at most 64 KiB, and a control/header line is at most 1 KiB (256 bytes
by default). Diskless marker look-behind and bytes read beyond the marker stay
in a small bounded internal buffer so the next stream pull starts exactly
after the RDB. There is no reconnect or replay.

This first slice does not implement RDB-channel response variants (including
`+RDBCHANNELSYNC`), slot snapshots, compression negotiation, autonomous heartbeat or ACK scheduling, or
decoding/application of the replication command stream. SYNC is the legacy fixed-length request path;
diskless capability negotiation is sent for PSYNC. The PSYNC path needs a
server that accepts REPLCONF capabilities; Redis 2.8-only PSYNC without
REPLCONF is unsupported. No version fallback is attempted if REPLCONF or
PSYNC is refused. No `REPLCONF listening-port` is sent because this outbound
stream reader has no replica listener to announce. Synthetic duplex tests cover response framing and cancellation. A separate
supervised Redis 8.10.3 fixture verifies fixed SYNC, fixed PSYNC and diskless
PSYNC snapshots.

Protocol references: [Redis replication](https://redis.io/docs/latest/operate/oss_and_stack/management/replication/),
[`PSYNC`](https://redis.io/docs/latest/commands/psync/),
[`SYNC`](https://redis.io/docs/latest/commands/sync/), and
[`REPLCONF`](https://redis.io/docs/latest/commands/replconf/), plus the
[Redis replication implementation](https://github.com/redis/redis/blob/unstable/src/replication.c)
for the capability handshake.

## Beside today's client

`measure/` has the same work for this crate, for the catalog's `batch.rs`, for redis-rs alone and for `redis-twin`, whose figures stand below. One Linux machine with 4 cores, Redis 7.0.15.

Allocations for each request on a warm connection, one caller (`counts`):

| Answer | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|
| GET 256 B | 0 | 21 | 8 |
| script, 3 x 256 B | 0 | 27 | 14 |
| 32 pairs of integers | 0 | 54 | 41 |
| MGET 128 x 256 B | 0 | 174 | 161 |
| MGET 257 x 256 B | 0 | 318 | 305 |
| 64 x GET 256 B in one request | 0 | 350 | 211 |

The same with 512 callers that ask at once and all wait for the slowest: 0.02 for a GET, 11 with today's batches. A thread keeps up to 1,024 callers' boxes and 1 MiB of buffers for its next commands, and gives up what it had no use for. Requests that are larger than that together need some new buffers, at most 2.2 each here.

Instructions for each request without a server (`instructions.py`). Valgrind counts one for each byte that `rep movsb` copies, in all three:

| Answer | Callers | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|---:|
| GET 256 B | 1 | 4,940 | 22,427 | 10,020 |
| GET 256 B | 64 | 2,880 | 8,827 | 8,179 |
| script, 3 x 256 B | 64 | 4,377 | 17,657 | 17,109 |
| 32 pairs of integers | 64 | 34,411 | 132,604 | 131,436 |
| MGET 128 x 256 B | 64 | 89,006 | 301,914 | 286,850 |
| 64 x GET 256 B in one request | 1 | 74,945 | 318,981 | 220,226 |

On a leased connection a GET takes 2,595 instructions and no allocation, and 9,374 and one if it is leased for that command alone. Against a real Redis a lone call took 42 us leased, 45 us leased for that call, and 43 us shared.

Bytes that one connection keeps, without the buffers of TLS and of the system (`memory`):

| | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|
| New | 2,095 | 27,837 | 21,000 |
| Quiet for two seconds after some work | 2,477 | 28,416 | 22,024 |

A real Redis over TLS and loopback on a core of its own, 4 connections, 9 rounds (`speed.py`). "Worst" is the slowest call of a middle round:

| Answer | Callers | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|---:|
| GET 256 B, median us | 1 | 44 | 78 | 46 |
| GET 256 B, commands/s | 32 | 294,788 | 176,062 | 131,878 |
| GET 256 B, commands/s | 512 | 1,583,754 | 418,071 | 424,203 |
| GET 256 B, p99 / worst us | 512 | 580 / 1,507 | 2,263 / 2,929 | 2,603 / 3,910 |
| script, commands/s | 8 | 67,524 | 70,168 | 74,044 |
| script, commands/s | 512 | 219,141 | 135,216 | 129,577 |
| MGET 128 x 256 B, commands/s | 32 | 24,006 | 15,852 | 16,758 |

The same with answers that take 2 ms longer:

| Answer | Callers | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|---:|
| GET 256 B, median us | 32 | 2,467 | 4,936 | 2,466 |
| GET 256 B, commands/s | 512 | 193,979 | 115,952 | 184,032 |

With 8 callers the scripts are 4 to 11 % slower than with redis-rs alone. Redis never rests then with either client, and with this one it spends 13 to 19 % more time in the kernel for each command. Most likely it has to wake the client's threads more often, as they are done sooner and sleep. Over loopback Redis pays for that itself, and over a network it does not.

## Historical comparison with Redis Twin

These measurements are from the pre-consolidation runs. Redis Twin is now an independent test-only oracle in `tests/redis-transport-contract`; the figures below are historical. Both clients passed all 78 cases of that fixture. 0 ms of delay, 4 connections, over TLS; "worst" is again the slowest call of a middle round:

| Answer | Callers | | This crate | redis-twin | Today's batches |
|---|---:|---|---:|---:|---:|
| GET 256 B | 1 | median / p99 us | 45 / 87 | 46 / 97 | 82 / 230 |
| GET 256 B | 8 | commands/s | 104,848 | 108,632 | 95,263 |
| GET 256 B | 64 | commands/s | 492,638 | 464,208 | 230,576 |
| GET 256 B | 256 | commands/s | 1,122,611 | 934,817 | 329,003 |
| GET 256 B | 256 | p99 / worst us | 430 / 1,349 | 509 / 897 | 1,411 / 2,066 |
| GET 256 B | 512 | commands/s | 1,481,649 | 1,186,877 | 386,074 |
| GET 256 B | 512 | p99 / worst us | 642 / 1,380 | 822 / 1,593 | 2,491 / 3,466 |
| script, 3 x 256 B | 64 | commands/s | 154,611 | 157,873 | 109,232 |
| script, 3 x 256 B | 512 | commands/s | 219,400 | 208,220 | 132,371 |
| MGET 128 x 256 B | 64 | commands/s | 23,143 | 23,308 | 17,025 |
| GET 64 KiB | 64 | commands/s | 22,203 | 23,619 | 23,641 |

Per request, without a server:

| Answer | Callers | | This crate | redis-twin | Today's batches |
|---|---:|---|---:|---:|---:|
| GET 256 B | 64 | instructions | 2,861 | 3,289 | 8,839 |
| GET 256 B | 512 | instructions | 2,856 | 9,012 | 10,348 |
| script, 3 x 256 B | 64 | instructions | 4,377 | 4,465 | 17,700 |
| MGET 128 x 256 B | 64 | instructions | 89,006 | 107,394 | 301,893 |
| 64 x GET 256 B in one request | 1 | allocations | 0 | 130 | 350 |
| GET 64 KiB | 1 | allocations | 0 | 5 | 22 |
| MGET 128 x 256 B | 64 | allocations | 0.59 | 1.00 | 168 |
| MGET 128 x 256 B | 512 | allocations | 2.06 | 0.89 | 168 |
| none, quiet for two seconds | | bytes for a connection | 2,477 | 7,040 | 28,416 |

That an idle connection needs no buffer to notice its end comes from `redis-twin`.

## The parts without a lock

What callers and the connection's task share is in `src/words.rs`. `loom/` builds that file a second time with [Loom](https://docs.rs/loom)'s atomics and tries the orders in which its steps can happen: `cargo test` there. The limit of the queue holds, nobody in line sleeps through free room, every caller that left is found, and a request that was handed over is never called unsent. The crate itself does not know of Loom.
