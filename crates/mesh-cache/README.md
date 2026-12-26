# mesh-cache

A process-local byte cache and small components for services with their own storage. Rust 1.95 and newer. Use [mesh-cache-distributed](../mesh-cache-distributed) for a local front over a second store, peer reads and background placement.

```rust
use mesh_cache::{memory::MemoryStore, store::Store};
use std::time::Duration;

# async fn example() -> Result<(), mesh_cache::memory::MemoryError> {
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
| No default features | `budget`, `expiry` | Checked count or byte reservations and a conservative earliest-expiration hint. No dependencies. |
| `tables` | `front`, `flights` | A bounded-probe lookup front and best-effort coalescing by exact key. |
| `turn` | `turn::KeyTurn` | One active reader per joined flight. Waiters use Tokio's FIFO semaphore only on contention. |
| `pending` | `pending::Pending` | Bounded publication queue with separate item and byte limits. |
| `store` (default) | `memory::MemoryStore`, `store::{Store, Hit}` | Binary keys and values, TTLs and a store interface. Includes `tables`. |

Use `Capacity::try_charge` only where rejection is allowed. A capacity guard holds the charge through cancellation and releases it on drop. Use a bounded waiting primitive when the caller must wait. A flight table shares work when possible. A full probe window and a closing flight can lead to independent reads. Enforce a separate admission limit before starting I/O. Leave application-specific ordering, write durability and eviction policy with the owner.

A read through a slow backing store counts elapsed time against local age. Explicit puts and invalidations fence pending fills in the same bucket. Independent promotions can merge without copying existing payloads. A competing update or repeated contention can skip promotion. A late caller can receive its original answer but cannot install it over a newer write or invalidation.

## Checks

```sh
cargo test --locked -p mesh-cache --all-features
cargo test --locked -p mesh-cache --no-default-features
```

The [standalone meter](../mesh-cache-distributed/measure) exercises actual cache operations with a counting allocator. Its CPU mode uses process instruction counts on supported macOS hosts.
