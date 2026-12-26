# redis-transport

One bounded RESP2 transport for Redis and Valkey. Callers share a connection in batches. Nothing in production uses it yet.

```rust
let reply = shared.run(Request::new("GET").arg(key), deadline).await?;
if let Value::Bulk(bytes) = reply.value() { /* read where it lies */ }
```

- **Sent or not.** One task owns the socket and every deadline. An error says `Sent::No`, `Sent::Unknown` or `Sent::Answered`, decided in the step that hands the bytes over. Nothing is sent twice, except a script's source once after Redis said that it does not know its name.
- **Bounds.** Commands and bytes that wait, the bytes, lines, depth and values of an answer, and what is kept for the next command. An answer never takes more memory than it has bytes, twice while it grows.
- **Silence.** The connection ends when Redis has owed an answer and completed none for two seconds. A slow Redis keeps it, a part of an answer does not. A connection that closes while idle is not used once more.
- **No locks** in the crate, and none on the path of a command that finds room in the queue. A caller that has to wait in line uses tokio's semaphore, and a new connection its timer, which have one inside.

## Beside today's client

`measure/` has the same work for this crate, for the catalog's `batch.rs` and for redis-rs alone. One Linux machine with 4 shared cores, Redis 7.0.15.

Allocations for each command on a warm connection, one caller (`counts`):

| Answer | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|
| GET 256 B | 0 | 21 | 8 |
| script, 3 x 256 B | 0 | 27 | 14 |
| 32 pairs of integers | 0 | 54 | 41 |
| MGET 128 x 256 B | 0 | 174 | 161 |

Instructions for each command without a server (`instructions.py`):

| Answer | Callers | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|---:|
| GET 256 B | 1 | 4,339 | 22,188 | 9,930 |
| GET 256 B | 64 | 2,965 | 8,704 | 8,030 |
| script, 3 x 256 B | 64 | 5,090 | 17,515 | 16,889 |
| MGET 128 x 256 B | 1 | 149,078 | 300,885 | 285,663 |

A real Redis over TLS and loopback, 4 connections (`speed.py`):

| Answer | Callers | This crate | Today's batches | redis-rs alone |
|---|---:|---:|---:|---:|
| GET 256 B, median us | 1 | 43 | 78 | 46 |
| GET 256 B, commands/s | 32 | 275,950 | 142,770 | 140,013 |
| GET 256 B, commands/s | 512 | 1,163,490 | 411,155 | 376,470 |
| script, commands/s | 32 | 118,344 | 86,938 | 79,062 |
| script, commands/s | 512 | 221,979 | 144,997 | 141,803 |

Redis, the client and its callers share the cores, so the last table is the machine's limit as much as a client's.
