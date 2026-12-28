# MPATH-09 · Forwarded 1 MiB replies on 2026-12-28

**Keep joined reads off by default.** All four pairs at 100 requests/s
passed the correctness and forwarding checks. The median p99 fell, but
both arms had a large outlier and the median relay CPU cost rose 2.67%.
At 220 requests/s every arm failed admission. The high-load gate stays open.

## Scope and provenance

The [one-job procedure](../testing.md#joined-http3-relay-reads-mpath-09)
compared baseline `d9e25628466ed971cf52cef4483a483111601c05` with candidate
`a36eafe523610207d541a0281036504e955a52f5` on an Apple M1 Pro with 10 cores,
16 GiB RAM, macOS 27.0 arm64, Rust 1.100.1 and Redis 8.10.3. Both relay
binaries reported the expected local commit. The locked release builds used
optimization level 3. Cargo's transport feature lists were empty and
`["joined-relay-reads"]` respectively. The runner and a separate check
using `shasum -a 256` verified the binaries.

| Input | SHA-256 |
| --- | --- |
| Baseline relay | `41e59b6bd1042c8c6ba6452e13802de61a9b896ec58049b83699364c1b70c86a` |
| Joined relay | `93f3eb1d18fd598605ad7712d7d7dadeab1423d068525b0f836523f8ad344e1d` |
| Shared baseline authority | `3b614ce957ce343ace6667dcab1a3527853c9837c7c2df834f209df84e567b39` |
| Shared candidate harness, default transport | `2d7942998446db1e4261d651d18dfedefaf0851dc24b1c1c89082b35c8e32ac2` |
| Shared Cargo.lock | `5df9381cb0b71caebea0f793bf60e68f4002160a625e387b6134b487b04d02bd` |

The harness sent requests to relay 0. All eight WebSocket exits belonged
to relay 1. The private relay hop used only HTTP/3, with body compression off.
Each success required the exact path and padding in a 1,048,576-byte reply.
Each arm had three seconds of warmup and ten seconds of load, with the first
five seconds after warmup used for comparison. The runner alternated the
first arm by seed. No call or failed arm was retried.

## 100 requests/s

Each run had 500 measured offers and 1,301 total. All 10,408 responses
passed byte validation. The request path sets matched in each measured pair.
All four snapshots in each run had zero local sessions at ingress and eight
at the owner. Neither side reconnected. Both hop counts advanced to 1,301
after drain and the reverse counts stayed zero.

The table uses scheduled tick through completion, including scheduling delay.
CPU columns give process seconds over each measurement interval in ingress
then owner order. Cost is their sum multiplied by 1,024 and divided by 500.

| Seed | First arm | Base p99 ms | Joined p99 ms | Base CPU s | Joined CPU s | Base CPU s/GiB | Joined CPU s/GiB |
| --- | --- | ---: | ---: | --- | --- | ---: | ---: |
| 5317 | Base | 52.569 | 39.582 | 6.59 + 7.52 | 6.75 + 7.48 | 28.897 | 29.143 |
| 5318 | Joined | 50.596 | 24.802 | 6.45 + 7.52 | 6.47 + 7.37 | 28.611 | 28.344 |
| 5319 | Base | 372.755 | 131.273 | 8.62 + 7.36 | 8.38 + 7.85 | 32.727 | 33.239 |
| 5320 | Joined | 62.366 | 62.929 | 7.15 + 7.99 | 7.83 + 7.97 | 31.007 | 32.358 |

| Metric | Baseline | Joined |
| --- | ---: | ---: |
| Successful measured offers | 2,000 / 2,000 | 2,000 / 2,000 |
| Median actual offer rate, requests/s | 100.00 | 100.00 |
| Successful completions inside the windows, MiB/s across all four runs | 99.85 | 99.80 |
| Median of per-run p50 / p95 / p99, ms | 13.199 / 44.190 / 57.468 | 12.589 / 33.178 / 51.256 |
| Median scheduling p99, ms | 1.591 | 1.667 |
| Median combined CPU ms per successful call | 29.25 | 30.03 |
| Median combined CPU s per successful GiB | 29.952 | 30.751 |
| Combined relay RSS range at window boundaries, MiB | 63.1–89.0 | 61.8–71.1 |

Throughput counts 1,997 completions in 20.001 s and 1,996 in 20.000 s.
Latency and correctness follow the offers through drain, including late
answers. RSS was sampled only at the endpoints. CPU covers both relays,
excluding Redis, the authority and the load generator.

The median p99 was 10.81% lower. Seed 5319 stays in the figures. During
its baseline run the one-minute system load rose from 4.78 to 14.61.
Subtracting each call's scheduling time still left a 368.915 ms baseline
p99 and 130.674 ms with joining for that seed. The samples cannot separate
host contention from relay work. Four short pairs do not establish a
repeatable tail improvement.

Joined reads used more CPU in three of four pairs. The largest difference
was seed 5320, where ingress used 0.68 s more and the owner used 0.02 s
less. The [adapter](../../vendor/h3-quinn/src/lib.rs) allocates a bounded
buffer before polling and copies available bytes, even when a poll returns
little data. Allocation and copy cost are plausible contributors. These
runs did not profile them or establish a cause.

## 220 requests/s — rejected

The measured request paths matched across arms for all four seeds. Each
arm offered 1,100 calls per seed. All rejections were HTTP 429
`ADMISSION_LIMIT not_dispatched`. The harness failed before emitting the
final hop, CPU and elapsed-time report. No successful-only latency or
CPU comparison is accepted.

| Seed | Base successes | Base 429 | Joined successes | Joined 429 |
| --- | ---: | ---: | ---: | ---: |
| 5317 | 522 | 578 | 532 | 568 |
| 5318 | 517 | 583 | 560 | 540 |
| 5319 | 523 | 577 | 527 | 573 |
| 5320 | 511 | 589 | 545 | 555 |
| Total | 2,073 | 2,327 | 2,164 | 2,236 |

Across the four nominal five-second offer windows these counts correspond
to 103.65 and 108.20 eventually successful offers per second. Actual
completion throughput cannot be verified at this rate. Including warmup
and the second half, the baseline had 6,036 successes and 5,414 refusals.
The candidate had 6,363 successes and 5,088 refusals.

**Likely refusal stage.** All 4,563 measured refusals took 1,000.374 to
1,046.694 ms after subtracting caller scheduling delay. Some warmup
refusals were immediate. The [ingress exit wait](../../crates/tunnel-relay/src/http/forward.rs)
has a one-second default. It can expire while waiting for the exit slot
(`timed_out`) or while [reacquiring a relay permit](../../crates/tunnel-relay/src/http/waiting.rs)
(`relay_full`). The initial [relay queue](../../crates/tunnel-relay/src/http/call_line.rs)
has a two-second timeout. The [admission logic](../../crates/tunnel-relay/src/http.rs)
can defer a call when an exit has more than eight open requests per
remaining free relay permit, even below the fixed 64-slot exit limit.
The standard relay has 128 permits and reserves 16 for new calls.

Client-side overlap peaked at 339–344 calls per arm and at most 59 on
any exit. These are upper estimates from offer and completion milliseconds,
counting simultaneous starts before ends, and do not measure permit use.
Owner session exhaustion maps to `STREAM_LIMIT`. The generator's 8,192
waiting limit would produce status 0. Neither occurred. The [sampler](../../crates/tunnel-test-harness/examples/relay_groups/load.rs)
kept the code and execution state but omitted the message distinguishing
the two ingress outcomes. The samples support ingress pressure, with the
exact permit unresolved.

### Why the one-second delay indicates saturation

The initial burst and steady state differed. The first request that would
be refused was offered 1.072–1.180 s into the load, with 192–197 requests
overlapping at the caller when counting starts before ends in the same
millisecond. The peak in any 100 requests/s run was 38. Of 1,452 warmup
refusals at 220 requests/s, 999 took less than 100 ms after scheduling.
In the measured windows, the median refusal took 1,001.392 ms after
scheduling. Even 4,105 of the 4,237 successes took over a second. This is
consistent with saturation triggering a fixed wait deadline. The admission
path bounds simultaneous work and queue length, with no 220 requests/s
rate rule.

The single tenant has at most 64 places on the exit wait list, twice the
[default 32 per exit](../../crates/tunnel-relay/src/config.rs). If each delayed
refusal spent a full second in that list, those waits would have to overlap
123–138 at their peaks across the eight runs. To reproduce this lower bound,
take each measured 429's offer and end milliseconds, floored by the sampler.
A one-second wait between them must cover the interval from end minus
999 ms through offer plus 1,000 ms. Count simultaneous intervals, processing
ends before starts within a millisecond. This rules out every refusal
spending the entire second on that one list. The deadline also covers
submission to the registry and a second wait for relay capacity after an
exit slot is assigned. The latter is a strong candidate, but neither
the response code nor the overlap identifies the exact split.

### Two proposed diagnostic controls

Use the same baseline, harness, seed 5317, ten seconds of load and
220 requests/s. Keep all admission settings, caller placement, exits,
compression, timeouts and transport unchanged. Run sequentially.

1. Repeat the 1 MiB case. During the live load, sample the two [relay
   metrics endpoints](../../crates/tunnel-test-harness/examples/relay_groups/group.rs)
   every 500 ms, starting at the exits-ready event. Keep counter deltas
   for each relay separately, including warmup and drain. Only retain
   aggregate counters and fixed outcome labels.
2. Repeat with only `--answer-bytes 65536` changed. Fewer refusals at the
   same offer rate, alongside fewer overlapping calls and shorter queues,
   would support service saturation. Persistent refusals with empty queues
   would require tracing a different admission path.

Check `tunnel_relay_call_wait_total` for initial ingress pressure. For
`tunnel_relay_exit_wait_total`, `timed_out` points to the scoped wait and
`relay_full` to reacquiring a share or relay permit. Separate immediate
queue-full outcomes. On the owner, check `tunnel_relay_streams`,
`tunnel_relay_device_sessions`, `tunnel_relay_http_open_refusals_total` and
the owner hop count against ingress. Inspect caller status 0, schedule
delay and client overlap separately. Missing observations at shutdown
cannot count as zero. Neither control has run. They are diagnostic only
and cannot replace any failed pair.

## Timing and reconstruction

The slot ran from 04:25:59 to 04:31:30 UTC. Before building, 39.31 GiB was
free and no other compiler was active. Before each rate, no competing build
or relay workload was observed. The host had 33.13 and 32.93 GiB free,
respectively. It already had about 10 GiB of swap in use. System-wide
swap-in / swap-out deltas were 388.22 / 0 MiB around 100 requests/s and
569.95 / 49.84 MiB around 220, including the pause between failed arms.
These counters cover the whole machine.

The outer logs were stamped at evidence checkpoint `034b3ede`. The
individual logs name the actual relay and harness commits. Run identifiers
were `rate100-20261228T042559Z-10646`, `rate220-20261228T042835Z-13276`
and `rate220-remaining-20261228T042937Z-14375`. The [runner](../../scripts/compare-joined-reads.py)
stopped on the first baseline failure at 220. To reproduce the remaining
diagnostics after that exact failure, keep the original baseline logs and
samples. Use the runner's `trial(args, arm, seed)` with the same build paths,
heads, seconds and rate in a fresh output directory. Check `verify_inputs(args)`
against the original `builds.json` before and after. Run joined 5317,
joined then base 5318, base then joined 5319, and joined then base 5320.
Record each failing exit and continue only for the same typed refusals.
The overall comparison remains failed.

For an independent check, verify matching nonce and head lines on each
log, count status at sample index 4 where index 7 is true, compare the
sets of request paths at index 6 and recompute nearest-rank percentiles
from microseconds at index 8. Index 9 is caller scheduling time. The
[testing guide](../testing.md#joined-http3-relay-reads-mpath-09) describes
the required forwarding and drain checks.
