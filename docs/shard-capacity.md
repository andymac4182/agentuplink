# Check one healthy shard

The release target is **three distinct physical relay hosts sharing one Redis**.
Every host must hold at least **20,000 live exit sessions** and complete at least
**1,000 verified HTTP calls in every common full second**. That requires 60,000
sessions and 3,000 verified calls per second across the [shard](shards.md).
No faster host, later second or [single-relay trial](relay-capacity.md) can cover a miss.

## Check a saved trial offline

Use one opt-in `relay_groups` stdout JSONL file or `-` for stdin. Pin the duration,
profile and targets before inspecting results. The five-second control matches
the producer at `6e819d8e` with nine exits, three exit-holder processes, fixed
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
path echo and a single matching origin receipt. Calls count at the ingress
relay on completion. Sessions count at the owning relay. The 20-second example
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
Setup events may be present. A final snapshot cannot fill a hole. Keep paths,
payloads, credentials and private identifiers out of receipts.

* Every relay uses group 0 and the same contiguous half-open seconds. Both
  observations must land in their slots, 0–249 and 600–849 ms into each second.
  Aggregate times equal the latest observation in each slot. The minimum of
  two simultaneous sums can exceed the sum of the three host minima.
* In warmup, each measured second and drain, every additive aggregate counter
  must equal the three relay counts. Per relay, carry all pending calls across
  each boundary and require `pending_start + offered = verified + failed + pending_end`.
  Failures split into lost, rejected and invalid calls. `expired` is part of
  `lost`. `late` counts calls finishing in a later bucket, including successes.
* Origin receipts are grouped by **offer**. Verified and failed calls are grouped
  by **completion**. Match completions against earlier and current offers. Start
  empty, admit no offers in drain and require joined callers, zero accounting
  errors, no duplicate or unverified receipts and zero final outstanding calls.
  `including_warmup_and_drain` reconciles the whole trial. Only the measured
  `seconds` determine throughput.

## Evidence limits

**Schema 1 always reports `production_pass: false`.** Changing a scope or adding
host labels cannot promote loopback. The checker rejects duplicate rows, stale
observations and mixed optional `trial_id` values. An internally consistent replay
or relabelled copy needs independent trial and host evidence. Never combine trials.

The report preserves the producer's pooled nearest-rank p50/p95/p99 in µs and
checks them against the relay ranks. Exact recomputation requires the distributions
(optional `latency_histogram_us` pairs of duration and count). Without per-slot
session counts, independent recomputation of the pooled minimum is possible only
when the sum of host minima reaches the exit count. Unavailable values stay `null`.

At `6e819d8e` there is no retry or write audit. Optional `retries` and
`unaccounted_writes` must reconcile and be zero when reported. Missing values
stay unknown. Production still needs independent proof of three physical hosts,
one Redis, trial identity, continuous session occupancy and zero silent retries
or unaccounted writes. The Python fixtures are synthetic. No live run is implied.
