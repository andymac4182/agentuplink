# Check one healthy shard

The release target is **three distinct physical relay hosts sharing one Redis**.
Every host must hold at least **20,000 live exit sessions** and complete at least
**1,000 verified HTTP calls in every common full second**. That requires 60,000
sessions and 3,000 verified calls per second across the [shard](shards.md).
No faster host, later second or [single-relay trial](relay-capacity.md) can cover a miss.

## Check a saved trial offline

Use one opt-in `relay_groups` stdout JSONL file or `-` for stdin. Pin the duration,
profile and targets before inspecting results. The five-second control follows
the producer at `79d507dc` with nine exits, three exit-holder processes, fixed
WebSocket placement and **60 requested calls/s across the shard**. Each relay
must hold three exits and verify at least ten calls in each of those seconds.

```sh
python3 -I -B scripts/check-shard-capacity.py --control --seconds 5 --profile echo \
  --target-exits-per-host 3 --target-rps-per-host 10 small.jsonl
python3 -I -B scripts/check-shard-capacity.py --seconds 20 --profile echo trial.jsonl
python3 -I -B scripts/test_shard_capacity.py -v
```

Both examples use three seconds of warmup. Callers send bodyless HTTP/1.1
GETs to randomly selected exits. Verification requires status 200, an exact
path echo and a single origin receipt matching the registered device's Host.
The deadline runs from the offer and includes dialing. A verified call must
finish strictly before expiry. Count completions at the ingress relay and
sampled active data carriers at their owning relay. The 20-second example
uses the full release thresholds and still cannot verify physical placement.

| Exit | Meaning |
|---|---|
| 0 | `loopback_control` only. Explicit `--control` allows a successful local check and custom targets. |
| 1 | A relay missed a target, lost readiness, reported an error or failed to drain. Inspect `failures`. |
| 2 | Malformed or contradictory receipts, plan mismatch, unsupported scope or invalid invocation. |
| 3 | Incomplete evidence, including a missing measurement or healthy loopback without `--control`. |

## What the checker reconciles

Each trial needs one `shard_window` and one `shard_drain`, even when nothing
remains in flight. Each second needs three `shard_second` rows and one
`shard_aggregate`. The five-second control has **1 + 15 + 5 + 1** shard records.
Setup events may be present. Older schema 1 receipts missing handoff or join
evidence are incomplete. A final snapshot cannot fill a hole. Keep paths,
payloads, credentials and private identifiers out of receipts.

The trial clock includes setup and warmup. Like the producer's `Trial::begin`,
the checker requires `end_ms + (patience_seconds + 4) * 1000 + 1000 < 3600000`.
The drain reserve includes four seconds of overhead. The last second allows
for credential time rounding. With 15 seconds of patience, the last accepted
end time is 3,579,999 ms. At 3,580,000 ms the producer refuses the window.

* Every relay uses group 0 and the same contiguous half-open seconds. Both
  observations must land in their slots, 0–249 and 600–849 ms into each second.
  Aggregate times equal the latest observation in each slot. The minimum of
  two simultaneous sums can exceed the sum of the three host minima.
* In warmup, each measured second and drain, every additive aggregate counter
  must equal the three relay counts. Each offer is admitted or rejected at
  admission. Carry both pre-submission and in-flight counts across every
  boundary. Require `pending_start + offered = verified + failed + pending_end`
  and `in_flight_start + submitted = verified + failed_after_submit + in_flight_end`.
  A queued call may first reach HTTP submission in drain.
* Failures split into lost, rejected and invalid calls. A lost call can expire
  before submission. `uncertain` counts losses after submission. `late` counts
  calls finishing in a later bucket, including successes.
* Origin receipts are grouped by **offer**. Verified and failed calls are grouped
  by **completion**. Match completions against earlier and current offers. Start
  empty, admit no offers in drain and require joined callers, exits and origin
  handlers, zero accounting errors, no duplicate, mismatched or unverified
  receipts and zero final outstanding calls. Reject any observed session change.
  Check `targets_met` and `controls_ok` against the rows and drain.
  `including_warmup_and_drain` reconciles the whole trial. Only the measured
  `seconds` determine throughput.

### Fixed placement and two samples

For the opt-in shard recorder with `placement: fixed`, exit number `n` connects
to relay `n % 3` and reuses that endpoint on reconnect. Indices start at zero.
The [parent](../crates/tunnel-test-harness/examples/relay_groups/run.rs) rotates
each holder's relay list by the first exit index in its chunk. The
[holder](../crates/tunnel-test-harness/examples/relay_groups/hold.rs) uses the
local index, preserving the global order even for a short final chunk.
In-process exits use that order directly. Shares do not weight fixed placement.
The [other modes](../crates/tunnel-test-harness/examples/relay_groups/exits.rs)
choose by connection (`any`), sticky slot (`same`) or session (`direct`).
The checker applies no round-robin ceiling to those modes.

Ten fixed exits give relay ceilings of `[4,3,3]`. With minima `[3,3,3]` the
pooled minimum must be nine. With minima `[3,2,3]` it can be eight or nine,
depending on whether the dips coincide. Target checks still apply separately.

For each [pair of samples](../crates/tunnel-test-harness/examples/relay_groups/shard/observations.rs),
subtract each relay minimum from its ceiling and reject negative differences.
Sort the differences as `a ≥ b ≥ c`. Each dip occurs in at least one slot.
The highest possible pooled minimum puts the largest dip in one slot and
the other two together in the other slot. The inclusive range is
`sum(relay minima)` through `window.exits - max(a, b + c)`.
These checks establish consistency with the declared placement. The session
counts alone cannot identify the individual devices observed in each slot.

## Evidence limits

**Schema 1 always reports `production_pass: false`.** Changing a scope or adding
host labels cannot promote loopback. The checker rejects duplicate rows, stale
observations and mixed optional `trial_id` values. A consistent copy with all
times shifted inside the lifetime limit can still pass `--control`. Even a
matching trial ID cannot establish freshness, so `replay_excluded` stays
`null`. Never combine trials.

The report preserves the producer's pooled nearest-rank p50/p95/p99 in µs and
checks them against the relay ranks. Exact recomputation requires the distributions
(optional `latency_histogram_us` pairs of duration and count). The checker sets
`recomputed_sessions_min` only when the lower and upper bounds agree. Otherwise
the exact slot counts are unavailable and the field stays `null`.

At `79d507dc`, `caller_retries: 0` declares caller behavior. Independent
`retries` and `unaccounted_writes` counts remain unknown unless supplied.
When present they must reconcile and be zero. Two nonrotating samples per
second and no observed session changes still leave continuous occupancy
unproven. Production needs independent evidence of that occupancy, three
physical hosts, one Redis, trial freshness and zero silent retries or
unaccounted writes. The Python fixtures are synthetic.
