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

To opt into managed replacement, pass a `redis_transport::Owner` to
`RedisStore::with_owner`. Its configured lane and waiting limits bound
replacement and concurrent callers. Cache reads use the owner's bounded
`SafeRead` policy under one absolute deadline, including connection setup and
prepared-script fallback. `put` and `invalidate` keep single-dispatch
semantics; a lost reply remains an unknown outcome and is never replayed.
`RedisStore::new(Shared, ...)` remains available with its existing policy.

Reads use one EVAL round trip for the remaining expiry and a bounded range in the same Redis observation. `RedisStore::with_prepared_scripts` opts into the shared `EVALSHA` path with one `EVAL` fallback after a complete top-level `NOSCRIPT`. The server runs PTTL and, for a live key, GETRANGE. A non-expiring value is ineligible, an oversized value is an error and an empty expiring value is a hit. Writes use SET PX and invalidations use DEL. There is no automatic replay. Choose key and value limits that leave space for the namespace, command framing and reply overhead in the lane. Set the application's own upper bound for request time and Redis memory.

## Peer reads and placement

`read::preferred_pair` returns two borrowed, distinct IDs in score order. Keep scoring and eligibility consistent across servers. `read::get_from_peers` enforces one absolute deadline plus an attempt limit. A delayed hedge permits at most two simultaneous reads. Set the deadline before discovery, choose the hedge from observed cross-zone latency and verify the bytes before use. The error callback distinguishes rejected values and failed requests from clean misses. Losing tasks are aborted at their next yield. Do not put side effects in speculative reads.

When a caller has trusted immutable content metadata, use
`Engine::get_verified_with_metadata`. The engine gives `PeerBackend::discover_holders`
only its currently approved peer set, the exact key plus content length and
SHA-256, a separately configured discovery deadline clipped by the peer
deadline, a lookup-work limit, a candidate limit and an encoded reply limit.
Returned IDs are intersected with the approved set
before they can affect read order. A stale or unavailable hint falls through
to the same approved peers and origin, and every returned value is checked
against both the metadata and the caller's verifier. Existing custom peer
backends keep working through the default empty discovery method. `get` and
`get_verified` retain their existing fallback path when the caller has no
immutable metadata.

`maintenance::run` consumes bounded queues owned by the application. It drains ready hints in FIFO batches without waiting to fill a batch. Placement concurrency is capped. A separate heartbeat can proceed while placements or advertisements wait. Place a byte reservation in the work item to bound memory until the transfer ends. A handler should advertise a replica only after its own write succeeds.

## Read-through engine

`Engine::new` takes a memory store, a disk or shared store, an origin and
a `PeerBackend` supplied by the application. A verified lookup checks memory,
disk, eligible peers and finally the origin. The optional `disk` feature
re-exports [`DiskStore`](../mesh-cache/README.md#filesystem-store).
A missing or corrupt disk entry can be filled from another tier. Use
immutable, versioned keys and validate every returned value against trusted
metadata. Plain `get` omits that check.

The peer scheduler rotates eligible readers, backs off failed peers and
uses observed latencies to decide when to hedge. It may read beyond the
preferred replicas. Writes target at most the configured replication factor
in stable rendezvous order. Discovery must return a bounded list of
authorized peers with stable IDs. Set `HolderDiscoveryConfig` on the engine
with `with_holder_discovery` to limit the optional lookup's time, holder
checks, candidates and reply bytes. The lookup cannot outlive the peer deadline. A
separate peer deadline leaves time for the origin.

Start the returned maintenance worker on the Tokio runtime. It writes a
replica before advertising it and refreshes the hint until expiry. Queue
capacity, per-value bytes, placement concurrency and renewals are bounded.
A full queue drops best-effort work. A successful `PeerBackend::put` is the
commit point; failed or cancelled writes are never advertised. Legacy
backends keep their existing `advertise` callback. Backends using fenced
holder advertisements can override `advertise_committed` and return its exact
renewable lease, which the worker renews and conditionally withdraws on
shutdown. A cancelled worker may leave the hint until its bounded TTL expires.
`prefetch_verified` reads at most `prefetch_limit` keys sequentially with a
key-aware verifier.

`coordination::ReplicaAdvertisementCoordinator` adapts
`mesh_coordination::HolderAdvertisements` for this path. Give it one namespace
per trust boundary, a stable holder token per peer, and an immutable,
versioned cache key. It binds the key, content length and content digest into
the object identity, so `read_metadata` checks the exact immutable object
without needing the bytes in the directory lookup. It caps each lease renewal
at the committed hit's original expiry and retains the exact fencing token and
generation. A duplicate current advertisement is left to its existing lease
owner; a stale renewal or withdrawal cannot change its replacement. Lost
holder processes recover by advertisement expiry.

### Coordinated fills

Enable `coordination` for the [lease adapter](src/coordination.rs). Use a
dedicated namespace per tenant and object format. The example uses separate
in-memory stores so it runs without a filesystem or network. To coordinate
across processes, also enable `redis` and pass a
[`RedisBackend`](../mesh-coordination/README.md) built on a Redis lane.

```rust
# #[cfg(feature = "coordination")]
# mod example {
use mesh_cache_distributed::{
    MemoryStore, Store, coordination::CacheCoordinator,
    engine::{Engine, EngineConfig, PeerBackend},
};
use mesh_coordination::InMemoryBackend;
use std::{sync::Arc, time::Duration};

async fn read<P: PeerBackend>(peers: P) -> Result<(), Box<dyn std::error::Error>> {
    let tier = || MemoryStore::new(16, 16, 64 * 1024);
    let origin = tier()?;
    origin.put(b"image/v3", b"thumbnail", Duration::from_secs(10)).await?;
    let backend = Arc::new(InMemoryBackend::new(1024)?);
    let (engine, maintenance) =
        Engine::new(EngineConfig::default(), tier()?, tier()?, origin, peers)?;
    let engine = engine.with_coordinator(CacheCoordinator::new(backend, "project-a"));
    let worker = tokio::spawn(maintenance.run());
    let hit = engine.get_verified(b"image/v3", |v| v == b"thumbnail").await?;
    assert!(hit.is_some());
    drop(engine);
    worker.await?;
    Ok(())
}
# }
```

The owner renews during the origin read. It atomically publishes the
verified bytes and releases the lease before replicating them. Followers
can reuse a publication for its remaining lifetime. The adapter caps
publication lifetime at 30 seconds and accepts values up to 64 KiB.
An unknown mutation outcome may have committed. The engine surfaces it
without retrying the origin. A cancelled owner stops renewing and the
lease expires.

### Origin amplification qualification

The `coordination` integration target implements the shared
[`Scenario`](../mesh-test-support/src/qualification.rs) contract. Its
`cache-origin-amplification-*` JSONL record includes five measurements:
100 simultaneous cold reads of one identity, a warm read, 100 uncoordinated
reads, and distinct-key and isolated-namespace controls. Each measurement
reports counted origin attempts and fills, leaders and followers, follower
acquisition attempts, the 5-second read deadline, latency percentiles, and
remaining owners. The report's amplification is origin attempts divided by
unique cache identities. Input keys and values are synthetic.

Run the in-process scenario with Rust 1.95:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
cargo +1.95.0 test --locked -p mesh-cache-distributed --features coordination \
  --test coordination origin_amplification_qualification_reports_memory_controls \
  -- --exact --nocapture
```

For cross-process coordination, start a fresh disposable Redis on loopback in
one terminal:

```sh
redis-server --bind 127.0.0.1 --port 16379 --save '' --appendonly no
```

Then run the ignored Redis scenario in another terminal and stop the server
after the test exits:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379 \
cargo +1.95.0 test --locked -p mesh-cache-distributed \
  --features 'coordination redis' --test coordination \
  origin_amplification_qualification_reports_redis_controls \
  -- --exact --ignored --nocapture
```

Use only a disposable Redis instance dedicated to this run; the test opens
100 independent connections and does not manage the Redis process.

### Large objects

Use [`stream::verify_to_stage`](src/stream.rs) with an object-delimited
reader, a private staging writer and an incremental integrity check. This
path uses a transfer buffer of at most 32 KiB. It checks the maximum size,
declared length, EOF, digest and flush under one deadline. Each speculative
read must have its own stage that discards its contents on drop. Promote
only the verified winner. The [peer race tests](tests/stream.rs) show the
cancellation and rejection paths. For larger coordinated transfers, use the
opt-in reference adapter below with an application-owned immutable reference,
trusted length and integrity data.

### Slow-primary hedge qualification

The opt-in `hedge_qualification` example compares the production `Engine`
peer scheduler with speculative concurrency limited to one or two reads. Each
replica response passes through `stream::verify_to_stage` into a private
synthetic stage before the engine can return it. The fixture runs a fast-primary
control, a first-byte-only stall, and a midstream-only stall. It uses no relay,
Redis, sockets, or other live service.

Each paired run keeps the same seed, payload, closed-loop load, deadlines, and
stall profile while alternating whether the unhedged or hedged variant runs
first. The JSONL output includes the raw #349 measurement records, matched
latency comparisons, fault-schedule traces, per-operation start order and
winner, logical payload bytes, peer payload bytes received before and after
cancellation, origin calls, attempt and concurrency peaks, and stage cleanup
counts. `attempted_wire_bytes` stays unknown because this fixture measures
synthetic peer payload bytes rather than transport framing.

Run the focused fixture with Rust 1.95.0 or newer:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
cargo +1.95.0 run --locked -p mesh-cache-distributed \
  --features hedge-qualification --example hedge_qualification -- \
  --seed 741 --rounds 3 --operations 8 \
  --output /tmp/mesh-hedge-354.jsonl
```

The output file contains every run and paired comparison as one JSON object
per line. Increase `--rounds` or `--operations` for more samples; the fixture
caps these values and the payload size so the run remains bounded.

### Coordinated large references

Enable the coordination feature and use
reference::ReferenceCoordinator for immutable objects larger than 64 KiB.
The ordinary Engine and CacheCoordinator byte path remains in place for
smaller values. The reference adapter uses the existing CacheCoordinator
lease, renewal and fenced publication operations; it does not add a peer
selection scheduler.

The application supplies a ReferenceStore for its reference format and
backing store, an immutable version, the trusted byte length, an incremental
Verifier factory, and a shared TierBudget for temporary stages. Each leader
and follower reserves the whole declared length before the store creates a
private stage. A source stage is committed only after exact length, EOF,
integrity and flush checks pass. Followers open the small published reference,
copy it to their own admitted private stage, and perform the same verification
before a caller can read the returned VerifiedObject.

References are keyed by the caller namespace, object key and version. The
coordination payload has a distinct type tag, and the tag plus encoded
reference must fit the existing 64 KiB limit. The caller store owns immutable
commit and stage cleanup. If the backing-store commit reaches its deadline or
the lease can no longer be renewed, the adapter drops the commit future and
returns an unknown outcome. The caller reconciles that exact version using
the store's contract before retrying the write. A lost coordination publication
reply is also typed unknown, and retrying the same object version first checks
for the committed shared reference before opening the source again. Expired
and stale leases cannot publish a shared reference.

## Checks

```sh
cargo test --locked -p mesh-cache-distributed --all-features
cargo test --locked -p mesh-cache-distributed --features coordination --test references
cargo run --locked -p mesh-cache-distributed --example custom_store
```

With a disposable Redis instance on loopback, set `REDIS_TWIN_TEST_ADDRESS` to its socket address and run the following in the same shell.

```sh
cargo test --locked -p mesh-cache-distributed --features redis --test redis_live --test store_contract -- --ignored --test-threads=1
cargo run --locked -p mesh-cache-distributed --features redis --example redis
```

The [standalone meter](measure/README.md) checks allocation limits and includes calibration instructions for CPU counts. Keep runtime, compiler and machine fixed when comparing instruction ceilings.

### Managed Redis qualification

The managed cache path passed on macOS arm64 with Rust 1.95 and
Redis 8.10.3. The same Store contract ran through Shared and Owner,
using direct and prepared reads and a layered store on each connection
mode. Six scripted fault cases covered one replacement for four pending
reads, caller cancellation before replacement, read retries and original
deadlines, conservative TTL, and exactly one modeled write when the SET
or DEL reply is lost. The underlying Redis outage and restart witnesses
are recorded in [#355](https://github.com/andymac4182/agentuplink/issues/355)
and [#356](https://github.com/andymac4182/agentuplink/issues/356).

```sh
cargo +1.95.0 test --locked -p mesh-cache-distributed --all-features
cargo +1.95.0 test --locked -p mesh-cache-distributed --no-default-features
cargo +1.95.0 test --locked -p redis-transport
```

With `REDIS_TWIN_TEST_ADDRESS` set to a dedicated loopback Redis instance,
run the shared contract:

```sh
cargo +1.95.0 test --locked -p mesh-cache-distributed --features redis --test store_contract \
  shared_managed_and_layered_redis_follow_the_same_contract -- --exact --ignored
```
