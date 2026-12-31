# Meshmallow Cache

Add it with `cargo add meshmallow-cache`. The Rust import is `meshmallow_cache`.

A process-local byte cache and small components for services with their own storage. Rust 1.95 and newer. Use [mesh-cache-distributed](../mesh-cache-distributed) for a local front over a second store, peer reads and background placement.

```rust
use meshmallow_cache::{memory::MemoryStore, store::Store};
use std::time::Duration;

# async fn example() -> Result<(), meshmallow_cache::memory::MemoryError> {
let cache = MemoryStore::new(256, 16, 64 * 1024)?;
cache.put(b"image/3", b"thumbnail", Duration::from_secs(2)).await?;
assert_eq!(cache.get(b"image/3").await?.unwrap().value, "thumbnail");
cache.invalidate(b"image/3").await?;
# Ok(())
# }
```

The example allows up to 4,096 entries and 16 MiB of keys and values. A bucket admits up to 16 entries and 64 KiB. Keys hash to a single bucket, so a skewed workload can evict data before the aggregate limit. Reads sample one immutable snapshot, search newest first and leave insertion order unchanged. Entries expire by the monotonic clock and are reclaimed on a subsequent write. Metadata, payloads still held by callers and snapshots during concurrent updates require additional memory.

## Selecting components

| Cargo feature | API | Intended use |
| --- | --- | --- |
| No default features | `admission`, `budget`, `expiry` | Checked count or byte reservations and a conservative earliest-expiration hint. No dependencies. |
| `tables` | `front`, `flights` | A bounded-probe lookup front and best-effort coalescing by exact key. |
| `turn` | `turn::KeyTurn` | One active reader per joined flight. Waiters use Tokio's FIFO semaphore only on contention. |
| `pending` | `pending::Pending` | Bounded publication queue with separate item and byte limits. |
| `store` (default) | `memory::MemoryStore`, `store::{Store, Hit}` | Binary keys and values, TTLs and a store interface. Includes `tables`. |
| `disk` | `disk::DiskStore` | Optional immutable filesystem tier with bounded I/O, startup reconciliation, active read pins, shared admission and integrity checks. |

Use `Capacity::try_charge` only where rejection is allowed. A capacity guard holds the charge through cancellation and releases it on drop. Use a bounded waiting primitive when the caller must wait. A flight table shares work when possible. A full probe window and a closing flight can lead to independent reads. Enforce a separate admission limit before starting I/O. Leave application-specific ordering, write durability and eviction policy with the owner.

A read through a slow backing store counts elapsed time against local age. Explicit puts and invalidations fence pending fills in the same bucket. Independent promotions can merge without copying existing payloads. A competing update or repeated contention can skip promotion. A late caller can receive its original answer but cannot install it over a newer write or invalidation.

## Shared admission

Use `MemoryStore::with_admission` to share byte and entry limits across
stores. Clone the same `Arc<TierBudget>` into each participating store.
Reserve room for a replacement while readers can still hold the previous
snapshot. A full budget returns `AdmittedMemoryError::Full` on a write and can skip a promotion. Existing
`MemoryStore::new` callers keep their per-bucket limits.

```rust
use meshmallow_cache::{admission::TierBudget, memory::MemoryStore};
use std::sync::Arc;
let budget = Arc::new(TierBudget::new(4 * 1024 * 1024, 256));
let images = MemoryStore::with_admission(16, 16, 256 * 1024, budget.clone())?;
let previews = MemoryStore::with_admission(16, 16, 256 * 1024, budget)?;
# Ok::<(), meshmallow_cache::memory::MemoryError>(())
```

## Filesystem store

Enable the optional `disk` feature for a single-writer filesystem store that
implements `Store`. Give it a dedicated parent directory and separate shared
budgets for stored records and queued or returned memory.

```rust
# #[cfg(feature = "disk")]
# mod example {
use meshmallow_cache::{
    admission::TierBudget,
    disk::{DiskStore, DiskStoreConfig},
    store::Store,
};
use std::{sync::Arc, time::Duration};

# async fn example(root: &str) -> Result<(), Box<dyn std::error::Error>> {
let disk_budget = Arc::new(TierBudget::new(64 * 1024 * 1024, 1024));
let memory_budget = Arc::new(TierBudget::new(16 * 1024 * 1024, 64));
let store = DiskStore::open(DiskStoreConfig::new(
    root,
    disk_budget,
    memory_budget,
)).await?;
store.put(b"image/3", b"thumbnail", Duration::from_secs(2)).await?;
let hit = store.get(b"image/3").await?;
assert_eq!(hit.unwrap().value, "thumbnail");
store.close().await?;
# Ok(())
# }
# }
```

Each key names one immutable value. Repeating the same bytes is idempotent,
while different bytes for a live key return `DiskError::Conflict`. The disk
budget charges each serialized record, including its header, key and value.
`TierBudget::disk_with_headroom` can also preserve a minimum free-space floor
using Unix `statvfs`. On restart, valid files charge byte and entry capacity
once without charging their already allocated space again as pending
headroom.

The pending_headroom_bytes and pending_headroom_reservations methods are
read-only diagnostic snapshots for a budget with a free-space probe. They
return Some(0) when no staged write is pending and None when headroom
accounting is not configured.

Writes use a private staging file beside the committed file, sync its contents,
and atomically rename it into a key-hash filename. A cancelled write removes
its staging file if it has not reached the rename. Cancellation can race after
the rename and leave a complete committed value with no reply. The worker queue
is bounded, filesystem work runs on a dedicated thread, and startup caps both
the number of files and total bytes inspected. Startup removes abandoned stage
files, expired records and records with invalid checksums.

`get_pinned` returns a public `PinnedEntry`. `Store::get` returns the same
owned `Bytes` representation. Memory admission and a file pin stay alive until
the last clone of the returned bytes is dropped. Eviction skips active pins.
Expired pinned files remain reserved until readers release them. SHA-256
detects accidental corruption. Keep the directory private because a writer
with access can replace a file and recompute its digest. Persistent TTLs use the system wall clock across
restarts and become local monotonic deadlines after a read.

## Checks

```sh
cargo test --locked -p meshmallow-cache --all-features
cargo test --locked -p meshmallow-cache --no-default-features
```

The [standalone meter](../mesh-cache-distributed/measure) exercises actual cache operations with a counting allocator. Its CPU mode uses process instruction counts on supported macOS hosts.
