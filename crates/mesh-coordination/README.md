# Meshmallow Coordination

Install with `cargo add meshmallow-coordination`.

`meshmallow-coordination` provides tenant-scoped renewable leases, fenced owner
mutations, cross-process singleflight for bounded byte results, and renewable
holder advertisements. The backend is pluggable; `InMemoryBackend` is intended
for tests and single-process use, while the optional `redis` feature supplies a
Redis-backed implementation.

## Key and lease rules

Create a `LeaseKey` with the tenant or other isolation boundary in its
namespace. Names and namespaces are non-empty ASCII segments, allow letters,
digits, `.`, `_`, `-`, and `/`, and are bounded to 512 and 128 bytes
respectively. The reserved internal namespace cannot be created by callers.

Every acquisition uses a UUID v4 token and a monotonically increasing fencing
generation. `renew`, `publish`, `complete`, and `release` compare both values
atomically. A stale lease returns `MutationOutcome::NotOwner`; it cannot change
a replacement owner's record. The `complete` operation writes a published
result and removes the matching holder in one atomic operation. Published
results have their own expiry and remain readable after release.

Accepted lease and publication TTLs range from 1 ms through 30 seconds.
Published success and failure values are opaque `Bytes` payloads up to 64 KiB.
Backend errors include an `OperationCertainty`: `NotApplied` means a write was
not applied, while `Unknown` means the request may have taken effect. Callers
should not replay an unknown write automatically.

## Singleflight

`Singleflight` first checks for a live publication, acquires the lease if it is
missing, then checks once more before starting the origin. The second check
covers the race where another process published and released between the first
read and this acquisition. Only one lease owner runs the origin; waiters poll
with a bounded interval and receive the same published bytes.

An origin is a `FnOnce` that returns `PublishedOutcome::Success(Bytes)` or
`PublishedOutcome::Failure(Bytes)`. Configure the lease TTL, renewal interval,
publication TTL, backend timeout, origin timeout, polling interval, and maximum
active origin count through `SingleflightConfig`. At most 256 origin tasks can
be active in one coordinator. Backend calls have a timeout shorter than the
lease TTL, and an origin is bounded to at most one hour.

When a caller cancels while its origin is pending, the bounded owner task drops
the origin future and conditionally releases its lease. If the origin has
already completed as cancellation arrives, the worker may finish the atomic
publication so a later caller does not repeat completed work. A process crash
leaves the holder advertisement until its TTL expires; another process can
then acquire a higher generation.

## Holder advertisements

`HolderAdvertisements` stores one expiring advertisement for each
`(object, holder)` pair, independently from a singleflight lease on the object.
The object and holder are encoded into a private, length-prefixed internal key.
Callers cannot select that namespace. `advertise` creates an advertisement or
returns its current owner, `renew` extends the exact token/generation,
`read` reports the remaining TTL, and `withdraw` conditionally removes only the
same advertisement. A stale withdrawal leaves a replacement untouched.

## Redis backend

With the `redis` feature enabled, `RedisBackend::new(shared)` keeps the existing
single-connection path with a caller-supplied `redis_transport::Shared`. Applications that want managed reconnects can pass an
existing `redis_transport::Owner` to `RedisBackend::with_managed_owner(owner)`.
The owner reruns the caller's `Verify` check on every new connection; that check
must pin the expected Redis authority if reconnects must preserve authority
continuity. Mutating scripts use the owner's no-replay path, so uncertain writes
remain `OperationCertainty::Unknown` and callers reconcile them through the
read methods. Prepared-script `NOSCRIPT` fallback remains on the same connection
and under the operation's original deadline.

The scripts require one Redis primary and are not a Redis Cluster multi-slot
implementation. A namespace-wide generation counter is persistent coordination
state: keep it non-expiring, never evict or delete it, and do not restore it
from a snapshot that can move it backwards. Lease holders and published
results expire independently, but restoring owner state without the matching
non-decreasing generation history can invalidate fencing assumptions.

Enable and check the adapter with:

```sh
cargo test --locked -p mesh-coordination --features redis
```

The independent public-interface reference model lives in
[`tests/mesh-coordination-model`](../../tests/mesh-coordination-model/README.md).
Run its bounded in-memory seed set with
`cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml`;
add `--features redis` to start a disposable loopback Redis and replay
representative expiry and fencing traces.

## In-memory backend

`InMemoryBackend::new(max_keys)` requires a running Tokio runtime and accepts a
capacity from 1 through 1,000,000 live records. It uses one actor with a
64-command bounded channel, prunes the addressed record on access and all
records only when a new key encounters capacity pressure, and uses one
actor-wide generation counter so removing an expired key does not recycle a
fence. It is not shared across processes and is not durable.

## Example

```rust,no_run
use std::sync::Arc;

use bytes::Bytes;
use meshmallow_coordination::{
    InMemoryBackend, LeaseKey, PublishedOutcome, Singleflight, SingleflightConfig,
};

async fn cached_value() -> Result<Bytes, Box<dyn std::error::Error>> {
    let backend = Arc::new(InMemoryBackend::new(1_024)?);
    let coordinator = Singleflight::new(backend, SingleflightConfig::default())?;
    let key = LeaseKey::new("tenant-42", "profile-summary")?;
    let result = coordinator
        .run(key, || async {
            PublishedOutcome::Success(Bytes::from_static(b"encoded result"))
        })
        .await?;
    Ok(result.outcome.payload().clone())
}
```
