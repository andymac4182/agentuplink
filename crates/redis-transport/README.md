# redis-transport

One bounded RESP2 transport for Redis and Valkey: connections that many callers share in batches, and connections that one caller has alone. Nothing in production uses it yet.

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
```

- **Checked first.** `my_check` implements `Verify`: it asks the new connection what it is and says yes or no. Only a connection that passed gets shared or leased, and it is the same connection. The caller brings the TLS configuration with its provider. A URL with anything that is not known is refused, and no error or `Debug` shows a host, a login or an argument.
- **Sent or not.** One task owns the socket and every deadline. An error says `Sent::No`, `Sent::Unknown` or `Sent::Answered`, decided in the step that hands the bytes over. Nothing is sent twice, except a script's source once after Redis said that it does not know its name.
- **Prepared scripts.** `Script::prepare` pairs source with its SHA-1. `Shared::script` sends `EVALSHA` first. Only a complete top-level `NOSCRIPT` permits one `EVAL` on the same connection, keys, arguments and deadline. Eligible scripts reserve that top-level error for Redis. Nested errors, other server errors, partial replies and unknown outcomes never fall back. If the larger `EVAL` cannot be admitted, the error is `Sent::No`.
- **Diagnostics.** `Shared::diagnostics` returns a lock-free observer. Snapshots report queued commands and bytes, active requests, in-flight batches and retained reply slots against their limits, plus oversized, capacity, admission-timeout, cancellation, stall, reconnect and uncertain counts, and separate admission-wait and Redis-wait summaries. Snapshots contain no credentials, endpoints, keys, scripts, payloads or per-request labels.
- **Bounds.** Commands and bytes that wait, where a caller that leaves gives its room back at once, the bytes, lines, depth and values of an answer, and what is kept for the next command. An answer never takes more memory than it has bytes, twice while it grows.
- **Distance.** Two batches may be on their way at once. When batches only travel, and do not wait for each other at Redis, the connection finds that out and lets more go, 32 at most.
- **Silence.** The connection ends when Redis has owed an answer and completed none for two seconds. A slow Redis keeps it, a part of an answer does not. A connection that closes while idle is not used once more. Nor is one on which something came that nobody asked for: before a request leaves a connection that owes nothing, it looks for that, or a stale answer would be taken for the new one's. If the runtime that has its task is stopped, every caller hears of it at once.
- **Leased connections** go to the next caller only with every answer read and no transaction open. Any other one is closed and a new one takes its place. One that ended while idle is not handed out.
- **No locks** in the crate, and none on the path of a shared command that finds room in the queue. Tokio has some inside: its timer, which each request on a leased connection sets and a shared connection sets about every two seconds, and its semaphore, for callers that find the queue full.

It builds with Rust 1.95 and tokio 1.53.3. The tests against a real Redis run with `cargo test -p redis-transport -- --include-ignored`.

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

## Beside redis-twin

The other new client, measured in the same runs. Both pass all 78 cases of `tests/redis-transport-contract`. 0 ms of delay, 4 connections, over TLS; "worst" is again the slowest call of a middle round:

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
