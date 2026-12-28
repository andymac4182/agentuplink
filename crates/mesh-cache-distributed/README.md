# mesh-cache-distributed

Combine a bounded in-memory front with a backing store, or use the peer lookup and placement helpers independently. The crate has no dependency on a relay, filesystem, discovery service or a particular network transport. Rust 1.95 and newer.

## A local front over shared data

```rust
use mesh_cache_distributed::{MemoryStore, Store, layers::{Layered, Limits}};
use std::{sync::Arc, time::Duration};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let storage = Arc::new(MemoryStore::new(128, 32, 256 * 1024)?);
let local = MemoryStore::new(64, 8, 64 * 1024)?;
let cache = Layered::new(local, storage.clone(), Limits::default())?;
let key = b"project-a/asset-v7";
cache.put(key, b"small object", Duration::from_secs(10)).await?;
assert_eq!(cache.get(key).await?.unwrap().value, "small object");
cache.invalidate(key).await?;
# Ok(())
# }
```

Add `mesh-cache-distributed` as a path dependency in a checkout, or a Git dependency pinned to the reviewed commit. Add Tokio with the runtime and time driver enabled. The Redis backend is opt-in. These crates are internal Git dependencies and do not require a registry release.

Use the same [Store](../mesh-cache/src/store.rs) contract for an in-process store, Redis, or a [custom backend](examples/custom_store.rs). A cache miss, an empty value, and a read error are distinct. Keys and values may contain arbitrary bytes. A TTL below one millisecond removes an older value. A hit carries an absolute local expiry. Never recreate the original TTL when promoting an observation. A remote adapter should conservatively deduct transit time. Leave `COMPACT_HITS` at its default if returned buffers might retain a larger allocation.

* Start each layer with an empty, private local store. Choose bucket sizes for the largest **key plus value** to retain. Larger backing hits can still be returned without being cached locally.
* Local hits take an immutable snapshot and do not wait on other readers. On a miss, the layer admits a bounded number of readers and probes at most eight slots. Duplicate reads normally share one observation. A cancelled leader lets a waiter retry within its original deadline. A full table or a busy admission stripe can return `Busy`. Each stripe is shared by keys that hash to it.
* Expiry, invalidation and normal completion detach old observations. A caller already in progress can still receive its original observation. Misses and errors are never installed in the front. The backing store decides when a write is committed. A timed-out, failed or cancelled mutation evicts the local observation and may still reach the backing store. Reconcile before retrying.
* Each process has its own local front. For mutable keys, call `invalidate_local` in every reader process after a change, or use a new versioned key. A missed invalidation can leave the old value visible until the shorter of its local age limit and its original expiry. Do not use cached data to prove current ownership or write completion.
* The limits cover admitted readers and resident key/value bytes. Bound incoming work, payloads, store queues and writes separately. A Tokio timeout cannot preempt blocking code. Callers retaining replies also retain those bytes.

## Redis

Enable `features = ["redis"]` and give [RedisStore](src/redis.rs) an established `redis_transport::Shared` connection. Clone a store to share its connection and immutable namespace. See the [loopback example](examples/redis.rs). The application sets connection policy and installs a replacement connection if a connection ends.

Reads use one EVAL round trip for the remaining expiry and a bounded range in the same Redis observation. `RedisStore::with_prepared_scripts` opts into the shared `EVALSHA` path with one `EVAL` fallback after a complete top-level `NOSCRIPT`. The server runs PTTL and, for a live key, GETRANGE. A non-expiring value is ineligible, an oversized value is an error and an empty expiring value is a hit. Writes use SET PX and invalidations use DEL. There is no automatic replay. Choose key and value limits that leave space for the namespace, command framing and reply overhead in the lane. Set the application's own upper bound for request time and Redis memory.

## Peer reads and placement

`read::preferred_pair` returns two borrowed, distinct IDs in score order. Keep scoring and eligibility consistent across servers. `read::get_from_peers` enforces one absolute deadline plus an attempt limit. A delayed hedge permits at most two simultaneous reads. Set the deadline before discovery, choose the hedge from observed cross-zone latency and verify the bytes before use. The error callback distinguishes rejected values and failed requests from clean misses. Losing tasks are aborted at their next yield. Do not put side effects in speculative reads.

`maintenance::run` consumes bounded queues owned by the application. It drains ready hints in FIFO batches without waiting to fill a batch. Placement concurrency is capped. A separate heartbeat can proceed while placements or advertisements wait. Place a byte reservation in the work item to bound memory until the transfer ends. A handler should advertise a replica only after its own write succeeds.

## Checks

```sh
cargo test --locked -p mesh-cache-distributed --all-features
cargo run --locked -p mesh-cache-distributed --example custom_store
```

With a disposable Redis instance on loopback, set `REDIS_TWIN_TEST_ADDRESS` to its socket address and run the following in the same shell.

```sh
cargo test --locked -p mesh-cache-distributed --features redis --test redis_live --test store_contract -- --ignored --test-threads=1
cargo run --locked -p mesh-cache-distributed --features redis --example redis
```

The [standalone meter](measure/README.md) checks allocation limits and includes calibration instructions for CPU counts. Keep runtime, compiler and machine fixed when comparing instruction ceilings.
