# Shared mesh migration notes

## mesh-http 0.2.0 and mesh-transport 0.2.0

Upgrade requirements for both libraries from 0.1 to 0.2 together. Pin
the same Git revision for the libraries and the transport patches, then
regenerate each consumer lockfile. The HTTP/2 and HTTP/3 feature names
and the Rust 1.95 minimum stay the same.

Shared admission lets several connections charge a common byte limit.
As a result, `mesh_http::BodyBudget`, `BodyCharge`, `BodyDirection`,
`Chunk`, `ReceivedChunk` and `mesh_transport::flow::StreamLease` no
longer implement `UnwindSafe` or `RefUnwindSafe`. Code that catches
panics should keep the charged values and leases inside the closure
and pass owned inputs across that boundary. Drop the affected stream
on unwind. Retained chunks keep their charges until the last owner
drops them.

Exhaustive matches on `mesh_transport::http2::Error` need a
`BodyTooLarge { observed, maximum }` arm. The aggregate budget refused
this DATA chunk before enqueue and left the stream open. Wait for
capacity within the existing deadline or cancel the stream. A
`ChunkTooLarge` error instead requires a smaller chunk. A refusal
for one chunk gives no assurance about earlier writes or permission
to replay a request.

## redis-transport 0.2.0

Update direct `redis-transport` requirements from 0.1 to 0.2 and regenerate
consumer lockfiles. Use the matching shared mesh source revision for
`mesh-coordination` and `mesh-cache-distributed` when they use Redis.

`Stage` now includes `ReplicationHandshake`, `ReplicationSnapshot` and
`ReplicationStream` for caller-owned SYNC and PSYNC connections. Update
exhaustive matches on `Error::stage()` to handle the replication stages and
include a wildcard arm. The enum is non-exhaustive so future protocol modes
can add diagnostic stages. Ordinary request stages keep their meanings.

Decide whether a failed operation can be retried from `Error::sent()` and
the caller's operation semantics. The stage reports where the operation
stopped. Replication position and acknowledgements remain explicit.
