# redis-twin

An experimental RESP2 transport for one already-connected asynchronous byte
stream. This standalone package is outside the root workspace and is not used
by production code. The caller opens, configures and replaces connections.
There is no background retry.

## Pick a connection model

* Use `Session::new(stream)` for serialized commands. `execute_with` projects a checked frame into the caller's result while the buffer belongs to the session. Set connection options with `initialize` before sharing.
* Use `session.into_lane()?` to pipeline independent calls. Clone the lane and call `query_with` for a projection, `query_view` for a retained response, or `query_args` to own the decoded value. `pipeline` sends an explicit group and preserves the position of each error as `Value::Rejected`. A group is not atomic.
* Use `Pool::new(sessions)?` with `lease(deadline)` to keep a write and its WAIT on one physical connection. An unusable session is retired. Monitor `capacity()` and replace a depleted pool. Keep stateful transactions, subscriptions, blocking operations and commands that alter the number of replies off shared lanes.

```rust
use redis_twin::{Error, Lane, wire::Frame};

async fn value_length(lane: &Lane, key: &[u8]) -> Result<Option<usize>, Error> {
    let response = lane.query_view(&[b"GET".as_slice(), key]).await?;
    match response.view() {
        Frame::Bulk(bytes) => Ok(bytes.map(<[u8]>::len)),
        _ => Err(Error::OutcomeUnknown),
    }
}
```

A view borrows the response. Drop the handle as soon as the data has been projected. Collecting a large group of handles before releasing any of them can exhaust all response slots and make the remaining calls time out. Collect owned values or project inside each future instead.

For an explicit group, pass existing vectors to `pipeline_view` or borrowed argument slices to `pipeline_slices_view`. The latter accepts rows of different lengths and needs no vector per row. Both views expose an array of replies in command order. Use `pipeline_slices` to return owned values.

```rust
use redis_twin::{Error, Lane, Response};
use tokio::time::Instant;

async fn fetch_pair(lane: &Lane, first: &[u8], second: &[u8], end: Instant) -> Result<Response, Error> {
    let a = [b"GET".as_slice(), first];
    let b = [b"GET".as_slice(), second];
    let rows = [a.as_slice(), b.as_slice()];
    lane.pipeline_slices_view_before(&rows, end).await
}
```

## Prepared scripts

Pass the matching cache identifier and Lua source to `Script::new`. Run a
prepared script on a lane, a session, or a lease. An explicit top-level
`NOSCRIPT` on `EVALSHA` permits one `EVAL` on the same connection within
the original deadline. Reserve that error code for Redis itself. A script
that returns it after writing could run twice. Never retry an uncertain
write. Use a lease if a following `WAIT` must refer to this connection.

## Deadlines and recovery

The `_before` APIs use absolute Tokio deadlines through admission and completion. An expired or cancelled queued request releases its reservations. Once a write starts, an abandoned call still occupies its position on the wire. The driver drains its reply or closes the stream. A partial response cannot satisfy the separate progress watchdog.

| Result | Meaning for the caller |
| --- | --- |
| `NotDispatched` | No command bytes committed to the transport. Check capacity, limits and the remaining deadline. |
| `OutcomeUnknown` | Dispatch may have happened. Reconcile the effect before considering another write. |
| `Server(code)` | Redis answered with an error. A rejected script can still have side effects. |

For a namespaced key, call `lane.query_prefixed_with(&[b"GET", key], 1, namespace, project)`. Key and namespace are byte slices. The command borrows both until admission, charges the combined wire length including decimal header growth, and joins them in the reserved request buffer. The second argument is the index of the field to prefix. Index zero is reserved for the verb. The projection receives a borrowed frame, like `query_with`.

## Resource bounds

The defaults admit 1,024 waiting requests and 4 MiB of encoded commands. Each batch targets 64 commands and 16 KiB. One request can exceed the byte target up to its 1 MiB hard limit. The default window starts at two batches and can grow to eight when more work waits on a consistently delayed connection. Cancelled calls still occupy their wire positions until the replies arrive or the connection closes. The default budget covers 1,153 admitted calls, including queued calls, in-flight commands and retained responses. A caller waiting for queue capacity holds no partial reservation. Larger windows share those same slots with the waiting queue.

A frame is limited to 2 MiB, with at most 4,096 bytes per line, 8,192 aggregate array items and 24 levels. A single explicit pipeline may retain up to 8 MiB of wire replies. Caller and progress timeouts default to two seconds. Idle reply storage caches up to 32 buffers of 64 KiB and up to 992 additional buffers of 2,114 bytes each (4 MiB total cached payload budget) before trimming. Active replies, caller-owned results, decoded array storage, socket buffers and task overhead count separately.

The driver owns all connection state. Shared bookkeeping uses atomic operations, per-request wakers, single-assignment cells and bounded concurrent queues. Tokio can lock internally during channel operations, permit release and waiter registration. Admission reserves a caller slot, a queue position and encoded bytes together. Up to 4,095 slots fit in the same atomic word. Larger configurations use a separate slot counter with rollback before any wait. When capacity runs out, one FIFO turn uses a Tokio semaphore and an atomic waker. A queue position and its bytes return when the driver stages or drops a request. The caller slot stays charged through the last retained reply. Pool leases have their own accounting. The internal Tokio MPSC channel publishes only requests holding both count and byte credit. Its unbounded API adds no second queue wait. The reply cache uses bounded concurrent rings and grows in tiers on demand. The crate uses no application mutex or read/write lock.

## Verification

Run from the repository root. Name the standalone manifest explicitly.
The root workspace builds the maintained Redis transport. The combined
[Linux trial](../../docs/testing.md#redis-contract-fixture-review) uses one
private target for both clients.

```sh
cargo test --locked --manifest-path crates/redis-twin/Cargo.toml
cargo test --locked --manifest-path crates/redis-twin/Cargo.toml --test redis
cargo run --locked --manifest-path tests/redis-transport-contract/Cargo.toml
cargo run --locked --manifest-path tests/redis-transport-contract/Cargo.toml --features transport
cargo test --release --locked --manifest-path crates/redis-twin/measure/Cargo.toml
```

Each optional live test starts its own `redis-server` on IPv4 loopback.
Leave Redis address settings unset. Each lane or pooled connection has
five seconds to connect and confirm the child PID and run ID on that
socket. The test explicitly closes its fixture. Follow the
[review hold and bounded run plan](../../docs/testing.md#redis-contract-fixture-review)
before enabling ignored tests.

The [measurement guide](measure/README.md) covers the standalone counting allocator, macOS retired instruction counters, negative controls, saturation and side-by-side runs. In-memory counters measure client and fixture work. They do not predict a network percentile.

Compare the catalog batcher and both candidate clients with the
[shared race](../../tests/redis-transport-contract/race/README.md). Keep
the same reply ownership, queue limits and number of connections when
drawing conclusions about per-call cost. Report default and matched
window results separately.
