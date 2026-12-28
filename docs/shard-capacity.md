# Check one healthy shard

The release target is **three distinct physical relay hosts sharing one Redis**.
In every common full second, each must hold at least **20,000 live exit sessions**
and complete at least **1,000 verified HTTP calls**. That requires at least
60,000 sessions and 3,000 verified calls per second across the [shard](shards.md).
Extra traffic on one host cannot cover another's shortfall. The
[single-relay measurements](relay-capacity.md) do not establish this target.

## Offline use

Give the checker one opt-in `relay_groups` stdout JSONL trial, or use `-` for
stdin. Pin the observation duration and workload before inspecting results.
These examples use **20 full seconds of echo**. The caller sends an HTTP GET
to a synthetic exit and verifies both status 200 and the returned path. Calls
count at the ingress relay when verification finishes. This profile says
nothing about large bodies or writes.

```sh
python3 -I -B scripts/check-shard-capacity.py --seconds 20 --profile echo trial.jsonl
python3 -I -B scripts/check-shard-capacity.py --control --seconds 20 --profile echo \
  --target-exits-per-host 10 --target-rps-per-host 5 small.jsonl
python3 -I -B scripts/test_shard_capacity.py -v
```

| Exit | Meaning |
|---|---|
| 0 | `loopback_control` only, explicitly requested with `--control`. Only this mode allows custom targets. |
| 1 | A ready, session, throughput or outcome check failed. See `failures` for the relay and second. |
| 2 | Invalid invocation, malformed or contradictory receipts, plan mismatch or unsupported scope. |
| 3 | Incomplete evidence, including a missing or unknown required measurement or an otherwise healthy loopback trial without `--control`. |

**Schema 1 always reports `production_pass: false`.** Three processes on one
Mac, three labels or a changed `scope` cannot prove host placement. A release
decision still needs independent evidence tying the same trial and clock to
three physical hosts and one Redis, plus final call reconciliation and evidence
of zero silent retries and unaccounted writes.

## Reading the receipts

Use one `shard_window` with the actual `scope=loopback`, `relays=3`, `seconds`,
`profile`, `target_exits_per_host` and `target_rps_per_host`. Each `shard_second`
must identify group 0, relay 0–2 and a second from 0 through `seconds - 1`.
Both events carry `schema=1` under `facts`. All relays use identical contiguous
`[start_ms, end_ms)` intervals on the trial clock. Optional window boundaries
and a common `trial_id` are cross-checked if supplied. Never combine trials.

* Each relay needs `ready=true`, a positive count of in-window `samples` and
  `sessions_min` at or above target. Optional `first_sample_ms` and
  `last_sample_ms` must fall inside the interval. Without timestamps the checker
  relies on the producer's sample count. The sum of sampled minima cannot prove
  uninterrupted occupancy. An ending snapshot cannot fill a missing second.
* Each row must balance `pending_start + offered = verified + failed + pending_end`.
  Carry all pending calls forward on that relay, including warmup. A boundary
  count is in-flight work. It gives no terminal outcome. Every failure,
  including a rejection, counts in `failed`. Optional `lost`, `late` (past the
  deadline), `rejected`, `retries` and `unaccounted_writes` must be zero when
  known. Missing breakdowns remain `null` in the report.
* The JSON report shows every second by relay and in aggregate. Latencies are
  nearest-rank p50, p95 and p99 in microseconds over verified completions.
  Host percentiles bound the pooled value. Where they differ the exact value
  stays `null` unless each relay supplies an optional `latency_histogram_us`
  of distinct `[microseconds, count]` pairs matching its count and ranks.
  No paths, request bodies, credentials or private identifiers belong in receipts.
