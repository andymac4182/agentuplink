# Shared mesh migration notes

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
