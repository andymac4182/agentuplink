# Offline Redis demand check

[The checker](../scripts/shard_redis_demand.py) reads one normalized JSON
document on standard input. It opens no connections. Run the
[synthetic regressions](../scripts/test_shard_redis_demand.py) and inspect
the two-second example from the repository root.

```sh
python3 -B -I scripts/test_shard_redis_demand.py -v
python3 -B -I scripts/test_shard_redis_demand.py --example | python3 -B -I scripts/shard_redis_demand.py
```

The example has 64 simulated exits per relay and a fixture floor of one.
Each second has three verified calls. Over both seconds, four of six calls
cross relays. The expected HTTP cost is 16 scripts. The fixture independently
specifies zero renewal executions in idle and two under load. The load
counters are consistent with 64 lease rows, two ticket issues, two spends
and 49 total script executions including 17 background scripts. Sync counts
are unknown. These are hand-counted inputs for testing the arithmetic.

Exit 0 means the supplied evidence is consistent with this model. Exit 1
means a contradiction or a fixture shortfall. Exit 2 means missing, malformed
or insufficient evidence. Inspect `issues` and stderr. The checker always
leaves `physical_readiness` null. The release target requires three distinct
physical relay hosts on one shard sharing one Redis, each simultaneously
holding 20,000 live exits and completing at least 1,000 verified HTTP calls in
**every** full second, 60,000 exits and at least 3,000 calls/s in total.
No local result, extrapolation, final sample or average establishes that.

## Input contract

Use the example as a template. Keep only synthetic identifiers and counts.
All counts are nonnegative integers. Missing required values, nulls, booleans,
duplicate fields, conflicting epochs and decreasing counters invalidate the
input. Never fill a gap from a prediction.

The only `profile` is `fixed-ws-pinned-get-v1`. It describes one isolated
primary, the default clustered catalog and Redis tickets, three healthy
relays numbered 0–2, fixed WebSocket exits, and TLS HTTP/1.1 GETs with empty
bodies, pinned device and service UUIDs and a short unique path echoed back.
Each caller has exactly one indexed tenant membership. The ingress resolves
it automatically. The remote owner receives the selected tenant and repeats
the lookup. Group selection, named services, other catalog users and
authorization refusals have different command signatures.

For a short diagnostic use **20 full seconds** of idle control followed by
20 full seconds of load, with warm-up outside both. One possible small
profile has 64 exits per relay and 1,100 scheduled offers/s per ingress
spread over the exits. Count actual offers. A young cohort may see neither
rotations nor credential rechecks. Only attribute work observed in the
windows. The example accelerates nothing and supplies synthetic counts.

### Request and session evidence

- `seconds` is 1–60 for both windows. `fixture_floor` is the positive minimum
  completions per relay per second for this fixture. Both ingress and owner
  views are checked. `exits_per_relay` is the fixed positive population.
- `live_min` has one triple of minimum live owned sessions per full second,
  in relay order, from complete session histories. The sum is a lower bound
  on the simultaneous shard minimum. An ending gauge cannot supply it.
- `offers` rows are `[caller, sequence, ingress, exit_index, offer_us, attempts]`.
  Use an independent caller ledger and actual attempt counts. Key by caller
  and positive sequence together. In the [load generator](../crates/tunnel-test-harness/examples/relay_groups/load.rs)
  the path seed identifies the caller, separate from its shared OIDC user.
  The caller stays on one ingress. The fixed [placement](../crates/tunnel-test-harness/examples/relay_groups/exits.rs)
  assigns zero-based exit index `n` to relay `n % 3`.
- `replies` rows are `[caller, sequence, ingress, exit_index, end_us, outcome]`.
  Use `verified` for HTTP 200 with the exact expected reply, `rejected` for
  a refusal, `lost` for observed terminal loss and `invalid` for a bad result.
  An absent reply stays unresolved. `receipts` rows are
  `[caller, sequence, ingress, exit_index, observed_owner]`. Each verified
  call needs one independent receipt bound to the actual exit and owner.
  Never derive the observed owner from the expected placement.

Times are integer microseconds relative to the load start. Only fully
completed negative-time warm-ups are excluded cleanly. Every half-open
second includes offers by start, results by completion, and nearest-rank
p50/p95/p99 of verified latencies in microseconds, null for empty buckets.
The shard uses the individual calls once. For each view and second,
`in_flight_start + offered = verified + rejected + lost + invalid + in_flight_end`.
Late and unresolved counts describe offer cohorts still outstanding at the
window end. Drain outcomes never earn timed credit. An incomplete request
path leaves the HTTP/Redis comparison null.

The existing [relay_groups samples](../crates/tunnel-test-harness/examples/relay_groups/run.rs)
are emitted on completion and the shared origin witnesses a path. They alone
cannot establish all starts, attempts or which exit served it. A missing
ledger, unknown write outcome or uncertain timing needs better evidence.

### Matched Redis windows

`idle` and `load` each have cumulative `before` and `after` snapshots on
one monotonic microsecond clock (`at_us`). Use the same integer `epoch`
alias for one primary run without counter resets. Each pair brackets exactly
`seconds`. Capture only normalized fields from existing exports.

| Snapshot fields | Source |
|---|---|
| `eval evalsha get time hget hmget hset pexpireat sismember smembers zadd zrem zremrangebyscore zcard exists set expire` | Corresponding Redis commandstats calls including commands inside Lua. Require positive knowledge of zero for unused commands. |
| `failed_evalsha noscript errors` | EVALSHA failed calls, NOSCRIPT errors and total error replies. This profile accepts only [definite NOSCRIPT fallback](../crates/tunnel-catalog/src/redis/lane.rs). Each such failure has exactly one EVAL and no other errors. Count both attempts and one execution. |
| `other_writes` | All modifying commands outside the listed ones, including unclassified writes. A nonzero delta fails. |
| Optional `script_usec sync_calls aof_bytes` | Sum of EVAL and EVALSHA time only, observed sync calls and AOF size without rewrite. A missing endpoint leaves the delta null. An inactive [save counter](../scripts/relay-fleet.py) must supply null, even if its placeholder is zero. Sync calls can include other files and cannot be derived from write scripts. |

The following fields are independent **interval counts** in both windows.

- `renewal_executions` is the total number of nonempty, holder-specific
  renewal scripts that ran in that window. Supply an independent count
  from evidence that identifies the operation. The example supplies the
  group counts by hand. The relay's existing due counter counts rows.
  Count a successful NOSCRIPT fallback once. Require explicit zero when
  no renewals ran. Missing or null evidence gives exit 2, including for
  older exports. Neither Redis commandstats, due rows, disk saves nor the
  minimum possible batch count can supply this field. The checker cannot
  authenticate the source of a supplied count.
- `due` contains three [maintenance due dispatch deltas](../crates/tunnel-relay-engine/src/metrics.rs).
  They can include uncertain readbacks. Require zero `unknown_writes`
  (including tickets), `readbacks`, `renew_errors`, `retries` and
  `boundary_pending` (unresolved maintenance, partial tickets or other
  unattributed work crossing either boundary). The owner-write counter
  alone cannot exclude uncertain ticket writes. Exclude the paired
  NOSCRIPT fallback from retries.
- `identity_only` counts ordinary identity-only dispatches. `rotations`
  counts independently completed ticket-backed replacements and
  `remote_rotations` the subset with forwarded data attachment.
  `refreshes` counts additional successful stream permission challenges,
  zero in idle. Unanswered-renewal counters cannot supply a success count.

## What can be falsified

Every quantity below uses deltas. The two windows must have matching
coordination, device-change polls, standalone clock probes and observer
traffic, including at least one unchanged-device poll. Exclude owner scans
and unrelated commands. A mismatch can mean the calibration drifted.

- [Ticket scripts](../crates/tunnel-catalog/src/redis.rs) give issue and spend
  proxies `I = ZADD` and `J = ZREM`. Check both against rotations, including
  `EXISTS`, `ZCARD` and `ZREMRANGEBYSCORE`. [Renewed rows](../crates/tunnel-catalog/src/redis/renewals.rs)
  are `R = PEXPIREAT − 2I − J`. Check against clean due dispatches.
  `HSET − 2R − I − J` must fit matched directory publications.
- [Caller lookups](../crates/tunnel-catalog/src/redis/once.rs) give
  `A = SISMEMBER / 2` and ingress `Q = SMEMBERS`. Check `A − Q` against
  cross-relay requests. With `E = EVALSHA + EVAL − NOSCRIPT`, the load
  minus idle difference in `TIME − E`, divided by two, estimates challenge
  reads. Each [challenge](../crates/tunnel-relay-engine/src/actor_renewal_repeat.rs)
  uses three TIME calls. Compare to one per request plus refreshes.
- Check standalone owner reads against two per replacement plus one per
  forwarded attachment. Device reads include two per rotation, identity-only
  rechecks and at most one extra per renewed row. For each window subtract
  the modeled work from executions, TIME, GET, HGET and HMGET.
  For the independent renewal count `G`, require
  `sum(ceil(due[i] / 32)) ≤ G ≤ min(R, E)`. Each group contains 1–32 rows
  from a single holder. Subtract exactly `G` executions, `3G` GETs and
  `G` TIME calls. Both windows must then agree on the remaining background.
  The existing range fields retain equal endpoints for the supplied count,
  the modeled `G + I + J` core write scripts and the common background.

For example, an extra read-only script with one EVALSHA, three GETs and one
TIME in the load window has the same shared command counts as splitting one
renewal group. With independent evidence of two groups, those extra commands
leave unmatched background and the checker exits 1. Only evidence of a
third group can support seven core write scripts in that example.

These are consistency checks on aggregate command signatures. Compensating
errors can share a signature. Counters cannot establish a particular write,
prove delivery, identify a physical host or measure a disk stall.
