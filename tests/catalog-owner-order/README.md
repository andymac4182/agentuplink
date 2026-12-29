# Delayed owner claim after a cleanup miss

[AU-CATALOG-ORDER-01](../../docs/tasks.md#switchyard-connection-and-adapter-checks)
is a staged relay test against `79d507dc`. The [fixture](delayed_claim.rs)
controls delivery at the `Catalog` boundary. It has not run. Whether a
deployed Redis connection produces this order remains open.

## What changed through #325–333

The transport work added no ordering between these two calls.
[Connection setup](../../crates/tunnel-catalog/src/redis/connect.rs#L211)
opens separate redis-rs connections. [Transport selection](../../crates/tunnel-catalog/src/redis/connect.rs#L294)
changes only the maintenance and authorization lanes. The owner method
bodies, claim/read/release Lua and relay cleanup decision match `1da52f95`
across the catalog file split.

1. Both [direct](../../crates/tunnel-relay/src/actor.rs#L9346) and
   [forwarded](../../crates/tunnel-relay/src/actor.rs#L9527) registration
   arm a request before calling [`claim_owner`](../../crates/tunnel-catalog/src/redis/catalog_impl.rs#L173).
   [`claim_owner_op`](../../crates/tunnel-catalog/src/redis/leases.rs#L26)
   uses [`eval_owner_write`](../../crates/tunnel-catalog/src/redis.rs#L369)
   on the device's owner lane. A [claimed ticket](../../crates/tunnel-catalog/src/redis/batch.rs#L394)
   makes a [reply timeout](../../crates/tunnel-catalog/src/redis/lane.rs#L1571)
   uncertain. It provides no proof of Redis execution.
2. [`RelayAfterOwnerClaim`](../../crates/tunnel-relay/src/actor.rs#L9684)
   refuses admission. [Guard drop](../../crates/tunnel-relay/src/actor.rs#L1600)
   queues the request. [`release_claim_bounded`](../../crates/tunnel-relay/src/actor.rs#L3002)
   calls [`current_owner_op`](../../crates/tunnel-catalog/src/redis/leases.rs#L178)
   on the catalog connection. A completed empty read returns `true` at
   [line 3029](../../crates/tunnel-relay/src/actor.rs#L3029). No release is
   sent and [the worker](../../crates/tunnel-relay/src/actor.rs#L1628) retains nothing for that claim.
3. The [claim script](../../crates/tunnel-catalog/src/redis/scripts.rs#L672)
   checks Redis time when it executes. An otherwise valid claim can still
   publish before its original expiry. An expired request is stale. A live
   same-boot successor with a different session wins. The [release script](../../crates/tunnel-catalog/src/redis/scripts.rs#L732)
   compares the epoch and identity before deleting the scoped key.

## Controlled schedule

The [existing test](../../crates/tunnel-relay/src/actor_owner_write_tests.rs#L1780)
commits before losing the reply. Here a one-slot channel holds the first
request. The test returns `WriteOutcomeUnknown(ReplyTimeout)` only after
dispatch and waits for the worker's actual empty read before delivery.
Delivering directly to the inner memory catalog leaves relay submissions
countable. Paused Tokio time controls retries. Explicit UTC read instants
check the memory lease boundary independently of the scheduler.

| Case | Required observation | Source prediction at `79d507dc` |
|---|---|---|
| Clean join | One claim and zero owner readbacks | Same |
| Dispatch, timeout, empty read | Authorized echo stays offline, no session, no replay | Same |
| Late delivery before expiry | A fresh join can be busy. No renewal extends the original lease. | Same while the record is live |
| Successor wins first | Old claim is busy. Cleanup leaves the full successor token and lease intact. | Same |
| Another tenant closes | Its token releases before the next retry tick. | Same |
| Live relay after late delivery | Release the exact late token without another registration. | No pending guard to trigger this release |
| Shutdown before delivery | Bound shutdown and withhold clean departure evidence while publication is possible. | A miss can count as settled in [`close_all`](../../crates/tunnel-relay/src/actor.rs#L24737) |

The last two assertions are opt-in for review. The shutdown check tests
the release flag and [departure predicate](../../crates/tunnel-relay/src/actor.rs#L26152)
without sending a beacon. No test models network timing or a live Redis server.

## Proposed actor interface

If the schedule is confirmed, change the actor's internal
`try_release_cleanup_item(catalog, item)` result from a Boolean to
`Settled`, `AwaitPublication(PendingClaim)` or `Retry(OwnerCleanupItem)`.
Keep the original request and one monotonic deadline in `PendingClaim`.
Derive it when arming from the remaining original lease plus
[`MAX_CLUSTER_CLOCK_SKEW`](../../crates/tunnel-authority-core/src/clock.rs#L26),
capped at `MAX_OWNER_LEASE` plus that skew. Never reset it on retry.

- Watch only a possibly dispatched, unconfirmed claim. Preserve definite
  refusals and immediate promotion to a token on success. Never resubmit
  a claim or renew an unadmitted session.
- On absence or another identity, release nothing. The other owner could
  leave before publication. Rotate pending probes in the existing worker
  under the shared retry cap, at most one probe per item per retry interval
  and at most `RELEASED_TOGETHER` candidates per turn. Reserve outage
  backoff for authority failures. A plain `false` on absence would
  [queue unrelated releases](../../crates/tunnel-relay/src/actor.rs#L1724)
  behind a successful read.
- Match incarnation, tenant, device, node, boot and session. Pin the
  observed epoch and retry only that exact token if release fails.
  A cap, deadline or shutdown that leaves an item unresolved must withhold
  clean release evidence, including direct drains. Keep the existing
  shutdown budget and lease fallback. This cannot prevent a transient busy
  result between publication and the next probe.

## Review and rerun

The [test hook](relay-fixture.patch) is unapplied pending relay coordination.
It changes only `crates/tunnel-relay/src/actor_owner_write_tests.rs`.
The selector finds zero tests without it. From the repository root, after
approval to wire the hook and a build slot, require six cases including the
two opt-in checks. Run the existing owner tests separately.

```sh
git apply --check --whitespace=error-all tests/catalog-owner-order/relay-fixture.patch
git apply --whitespace=error-all tests/catalog-owner-order/relay-fixture.patch
selector='actor::owner_write_tests::delayed_claim::'
listed=$(cargo test --locked -p tunnel-relay --lib "$selector" -- --include-ignored --list) || exit 1
test "$(printf '%s\n' "$listed" | grep -c "^$selector.*: test$")" -eq 6 || exit 1
cargo test --locked -p tunnel-relay --lib "$selector" -- --include-ignored --test-threads=1
cargo test --locked -p tunnel-relay --lib actor::owner_write_tests:: -- --skip "$selector"
```
