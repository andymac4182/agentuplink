# Concurrent streaming echo

[PERF-ECHO-01](tasks.md#shared-mesh-and-performance) measures a complete request
and response over the authenticated public WebSocket, relay and exit node.
The starting tree was the local checkout based on `1b1c6975`, including the
existing allocation work. Both builds used the same release profile, lockfile
versions, platform and system allocator. The revised build used a copy of that
tree with the changes under test applied. A checkout of the commit alone does
not reproduce the starting tree.

The three echo fixes and the relay, exit, framing, and transport allocation
changes are on main in `21bbf2e86`. The figures below describe the measured
working tree before the port. The port passed 263 protocol tests and strict
workspace Clippy at `7acdc356e`. After incorporating the relay status socket,
strict all-target Clippy passed for the relay engine and exit node at
`1949fe7b1`. The final rebase kept the patch identical. Follow-up
`56a94252c` keeps the owned wire buffer in the exit event queue and decodes
it after the actor checks the carrier and rotation fence. This shrank the
rebased queue entry from 120 to 48 bytes. The locked library suites at
`ee56700f2` passed 2,820 tests across exit core, exit node, protocol and relay
engine, with one ignored. The [matched release comparison](#matched-release-comparison)
covers the core port and compact queue fix.

## Matched release comparison

The baseline was `c6d4cfada`, the core port's parent. The candidate was
`ee56700f2`, which adds the core port and compact queue fix to that
baseline. Both used the same macOS host, release options, loopback Redis
and synthetic echo fixture. Three alternating pairs yielded 72 checked
outcomes and 2,648,482 verified replies. The one-minute load averages at
sample time ranged from 4.43 to 9.80.

The timed runs used 64 independent streams. Each 64 KiB run lasted 15
seconds and each 1 KiB run lasted eight seconds after warm-up. The table
shows medians of the three matched pairs.

| Payload | Replies/s | p50 ms | p99 ms |
| --- | ---: | ---: | ---: |
| 64 KiB | 637 → 5,795 | 99.85 → 10.20 | 116.35 → 23.52 |
| 1 KiB | 40,859 → 40,576 | 1.37 → 1.36 | 5.15 → 5.12 |

The 64 KiB fixed-work runs exchanged 8,192 verified replies per build
per trial. Peak RSS and physical footprint came from the runs without
heap snapshots. Separate matched runs measured live heap. Retained
growth is live heap after drain minus live heap after opening streams,
calculated per trial before taking the median.

| Combined relay and exit | Baseline MiB | Candidate MiB | Baseline / candidate |
| --- | ---: | ---: | ---: |
| Peak RSS | 120.72 | 54.23 | 2.23× |
| Peak physical footprint | 93.72 | 24.17 | 3.88× |
| Drained live heap | 26.39 | 4.06 | 6.51× |
| Retained growth | 22.414 | 0.716 | 31.28× |

The candidate's median idle RSS during the heap runs was 39.55 MiB.
A tenfold reduction in the measured 120.72 MiB peak would require a peak
of 12.07 MiB.

With a 4 MiB queue, the baseline closed without a status in all six
trials at 32 and 64 streams. The candidate completed all six. At the
deliberately undersized 256 KiB queue, the candidate returned
`1013 RESOURCE_EXHAUSTED` in all three trials before dispatch. All
[72 outcomes](echo-published-samples.csv) are included.

## Flow control and refusal

Each request carries a four-byte length. With 131,072 bytes of cumulative
credit, a 65,536-byte body fits once. Without prompt feedback the next
request can wait for a 100 ms maintenance tick. The active exit now tries
to return released credit as soon as the remaining window falls below a
whole maximum record. It keeps smaller updates coalesced, retries a busy
writer, retries when an in-flight authorization refresh is confirmed and
preserves same-stream response order, authorization and rotation
fences. A cumulative window update does not acknowledge an application side
effect.

In the reverse direction the relay sends a transport ACK for each response
frame. It can wait to send a separate credit update while the remaining
grant covers the largest legal response, including the four-byte length
and up to 256 bytes of canary. That requires 65,796 bytes. After consuming
65,276 bytes of the initial grant, even a response split across two frames
can still finish. The relay keeps consumed bytes separate from the advertised
limit. A replacement carrier can repeat that limit without losing or double
counting those bytes. A closing writer, a frozen writer or a recovery
candidate takes the immediate credit path.

For bodies above 4 KiB the relay charges two fair, per-session windows
by byte count. A maximum record needs 65,540 bytes in replay and 65,668
encoded bytes in two writer slots. The first window permits up to half
the data budget in flight until reply or cancellation. That fits 15 such
records with a 4 MiB queue and 63 with 16 MiB. The limit ranges from
one to 64 maximum records so even an impossible request reaches the
actor for an explicit refusal.

The second window initially admits four maximum records at a time. A response
releases its burst capacity immediately. After 2 ms the next request
can use that capacity even if the response is still in flight. The
original request keeps its first permit and continues without being
submitted again. If the shortest control Ping round trip is at least
4 ms, use six records and 1 ms instead. Only the pacing weight changes.
The first window still charges every byte. A shorter sample restores the
local setting. Without a sample, the initial setting applies. Timer
resolution and scheduling can extend the interval.

Ingress keeps one bounded record per waiting stream and continues
observing cancellation and authorization expiry. Short messages bypass
both windows. While a record waits inside the actor, the queue charges the
whole owned WebSocket record including its prefix. An empty one still costs
four bytes. The actor releases this charge when it retries the record.
Replay and writer reservations apply before publication.

The owner reserves both writer slots and all bytes before committing the
sequence batch. A refused batch advances neither frame. A public consumer
sees close code 1013 with reason `RESOURCE_EXHAUSTED` for a confirmed
pre-dispatch budget refusal on either ingress. This covers replay exhaustion
and a live writer too small to hold the entire batch. A temporarily full
writer parks the record. A closed writer and invalid sequence state carry
no new overload signal. The relay preserves any
stronger OPEN or terminal reason. It does not infer a safe retry from an
interrupted or ambiguous write.

## Local release measurements

On 30 December 2026 the full [comparison](../scripts/echo-compare.py)
ran 199 fresh loopback stacks and produced [307 measurements](echo-samples.csv).
All 307 matched their expected outcomes. The 295 completed workloads
verified 4,822,224 replies in total. The other 12 trials were refusals.
Only successful, paired measurements contribute to the numerical comparisons.
The totals include extra queue tests for the revised build.

Both builds used Rust 1.100.1 on a shared 10-core Apple M1 Pro with 16 GiB
of memory running macOS 27.0. The one-minute load average at the start of
successful trials ranged from 19.8 to 81.4. Build order alternated. The
measurements show a consistent improvement for large messages and a more
variable result for small messages. These are local measurements under
heavy contention. They do not predict production throughput.

The starting snapshot included 55 changed build inputs relative to
`1b1c6975`. The revised snapshot changed 130 inputs relative to that
starting snapshot. The comparison excludes concurrent changes to Redis
connection storage, exit scheduling and startup. The two local patches,
in application order, had these SHA-256 digests.

| Snapshot | Patch digest |
| --- | --- |
| Starting | `40951687eea3dfb300c554155a5b4dd2cb72ad11dee49371bb0ab2b46566ed57` |
| Revised | `1ed4ee35570cb567706f6f995be4b2b633cfe5445a06ea6ff766e080f8d4b6ab` |

### Queue pressure and connection closures

All cases used 64 KiB requests. A received close with no status appears
as 1005 in the WebSocket client. The revised 256 KiB case reported 1013
with reason `RESOURCE_EXHAUSTED` before dispatch. The 4 MiB comparison
cannot yield a throughput ratio because the starting build closed.

| Queue | Streams | Starting build | Revised build |
| --- | ---: | --- | --- |
| 256 KiB | 1 | 3 of 3 closed without status | 3 of 3 explicit refusals |
| 4 MiB | 32 | 3 of 3 closed without status | 3 of 3 completed |
| 4 MiB | 64 | 3 of 3 closed without status | 3 of 3 completed |

The revised build also completed both 64-stream trials at each of 512 KiB,
1 MiB, 2 MiB and 4 MiB. Two longer 4 MiB trials completed at a median
2,593 replies/s, 19.14 ms p50 and 103.48 ms p99. Queue sizes include
control reservations. These results are specific to the fixture.

A subsequent release build containing the ownership and control encoder
changes repeated each pressure case once. It reproduced the 1013 refusal
at 256 KiB and completed 11,177 replies at 32 streams and 11,336 replies
at 64 streams with the 4 MiB queue. The starting build again closed
without a status in all three cases.

The M7 saturation fixtures deliberately hold every response while checking
control delivery. The first fixture originally expected all 59 of its
20,000-byte records to dispatch. The in-flight window could admit 50.
At 17,000 bytes the same 59 records fit, and the fixture measured 52
resident frames at peak with zero dispatches after revocation. The
separate 64-stream fixture used 15,800-byte records and verified 64
enqueues, 53 resident frames and 13 control enqueues during the blackhole.
Both fixtures passed individually and in the [full M7 rerun](#local-acceptance-on-the-measured-implementation).

## Concurrent throughput and latency

Each arrow goes from the starting working tree to the revised build. The
table gives the median of each measurement over the same successful
pairs. Ratios use unrounded values. The main matrix ran for three seconds
per cell, with a one-second warm-up. The queue was 16 MiB unless marked
otherwise. The longer runs below used fresh processes.

| Payload and streams | Pairs | Echoes/s | Ratio | MiB/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 KiB × 1 | 4 | 1,042 → 657 | 0.63× | 1.0 → 0.6 | 0.42 → 0.74 | 2.37 → 5.23 | 10.28 → 14.03 |
| 1 KiB × 8 | 4 | 4,455 → 4,893 | 1.10× | 4.4 → 4.8 | 0.75 → 0.60 | 5.83 → 4.65 | 24.81 → 18.60 |
| 1 KiB × 32 | 4 | 10,989 → 8,509 | 0.77× | 10.7 → 8.3 | 1.22 → 1.16 | 8.68 → 13.14 | 35.36 → 54.35 |
| 1 KiB × 64 | 4 | 10,665 → 6,514 | 0.61× | 10.4 → 6.4 | 1.96 → 1.88 | 24.21 → 48.97 | 78.30 → 136.53 |
| 16 KiB × 1 | 4 | 70 → 394 | 5.66× | 1.1 → 6.2 | 1.09 → 1.12 | 94.80 → 10.55 | 98.74 → 20.96 |
| 16 KiB × 8 | 4 | 552 → 3,896 | 7.06× | 8.6 → 60.9 | 1.97 → 1.05 | 89.79 → 5.86 | 100.90 → 21.14 |
| 16 KiB × 32 | 4 | 2,195 → 5,674 | 2.59× | 34.3 → 88.7 | 3.79 → 2.31 | 83.65 → 21.77 | 95.23 → 71.21 |
| 16 KiB × 64 | 4 | 4,360 → 4,253 | 0.98× | 68.1 → 66.4 | 4.86 → 4.43 | 75.46 → 78.08 | 99.59 → 152.39 |
| 64 KiB × 1 | 4 | 10 → 320 | 32.10× | 0.6 → 20.0 | 99.90 → 1.76 | 106.23 → 9.40 | 107.65 → 22.14 |
| 64 KiB × 8 | 4 | 78 → 1,901 | 24.46× | 4.9 → 118.8 | 100.05 → 2.39 | 118.79 → 11.22 | 127.21 → 32.29 |
| 64 KiB × 32 | 4 | 310 → 2,455 | 7.91× | 19.4 → 153.5 | 99.70 → 9.17 | 109.65 → 35.61 | 118.31 → 83.18 |
| 64 KiB × 64 | 4 | 620 → 2,016 | 3.25× | 38.8 → 126.0 | 100.00 → 22.66 | 122.48 → 94.26 | 133.35 → 144.79 |

### Sustained and delayed traffic

The 64-stream, 15-second runs improved throughput, p50 and p99 in all
three pairs. The three-second matrix also improved typical latency but
its 64-stream p99 increased. The delay fixture ran for six seconds per
cell. The largest scheduling overruns were 120 ms on the starting build
and 158 ms on the revised build. These rows exercise a delayed link under
contention. The requested delay alone cannot explain the tail latency.

| 64 KiB per echo | Pairs | Echoes/s | Ratio | MiB/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 stream, 15 s | 2 | 10 → 584 | 58.58× | 0.6 → 36.5 | 99.98 → 1.04 | 110.91 → 4.52 | 120.34 → 11.80 |
| 64 streams, 15 s | 3 | 624 → 2,803 | 4.49× | 39.0 → 175.2 | 99.72 → 17.77 | 123.19 → 55.45 | 213.78 → 120.04 |
| +5 ms, 64 streams | 3 | 636 → 1,639 | 2.58× | 39.8 → 102.4 | 99.83 → 28.86 | 126.81 → 101.47 | 148.55 → 155.56 |
| +20 ms, 64 streams | 3 | 619 → 1,270 | 2.05× | 38.7 → 79.4 | 100.47 → 39.16 | 123.59 → 120.64 | 194.05 → 196.42 |
| +50 ms, 64 streams | 3 | 602 → 866 | 1.44× | 37.7 → 54.1 | 101.66 → 66.72 | 148.97 → 116.74 | 180.59 → 148.69 |

### Small messages and frame boundaries

At 1 KiB the direction of the throughput change varied with duration and
queue size. At 64 streams, the eight-second comparison gained 7%, while
the three-second comparison lost 39% and the 4 MiB queue comparison
lost 28%. All three showed a higher p99. Check both sides of the 4,096-byte
pacing threshold and the 65,532-byte single-frame payload limit.

| 64 streams | Pairs | Echoes/s | Ratio | MiB/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 KiB, 8 s | 6 | 11,927 → 12,775 | 1.07× | 11.6 → 12.5 | 1.93 → 1.55 | 18.95 → 17.74 | 72.13 → 82.99 |
| 1 KiB, 4 MiB queue | 2 | 17,685 → 12,656 | 0.72× | 17.3 → 12.4 | 1.73 → 1.82 | 13.50 → 19.21 | 58.50 → 81.13 |
| 16 KiB, 4 MiB queue | 2 | 4,401 → 6,714 | 1.53× | 68.8 → 104.9 | 4.61 → 4.18 | 76.31 → 41.22 | 88.42 → 100.49 |
| 4,096 B | 2 | 10,016 → 10,406 | 1.04× | 39.1 → 40.6 | 2.31 → 2.17 | 25.18 → 25.87 | 89.13 → 77.02 |
| 4,097 B | 2 | 12,490 → 8,856 | 0.71× | 48.8 → 34.6 | 2.11 → 2.39 | 22.82 → 32.93 | 77.88 → 90.94 |
| 65,532 B | 2 | 1,238 → 2,457 | 1.99× | 77.4 → 153.6 | 36.74 → 23.06 | 103.04 → 47.98 | 119.16 → 86.91 |
| 65,533 B | 2 | 604 → 2,030 | 3.36× | 37.7 → 126.9 | 99.89 → 25.33 | 136.01 → 85.70 | 271.23 → 131.63 |
| 65,535 B | 2 | 620 → 2,446 | 3.94× | 38.8 → 152.9 | 99.88 → 21.47 | 127.98 → 60.00 | 315.97 → 104.25 |

An extra [four-pair CPU diagnostic](echo-cpu-samples.csv) ran 64 streams
at 1 KiB for nine seconds per build. The one-minute load averages were
21–29. Throughput rose from 13,506 to 16,523 echoes/s and p99 fell from
55.44 to 47.53 ms. Combined relay and exit instructions per reply fell in
all four pairs, from a median 279,829 to 229,939. In one pair throughput
still fell. The diagnostic reads macOS process counters near the start of
the timed interval and once all worker reports arrive. The CSV includes
the counter offsets in milliseconds. These samples include some scheduling
and reporting work. The results support less CPU work per small reply,
but the timing results across runs do not establish a consistent speedup.

### Mixed load

Sixteen streams sent 1 KiB requests. Another 48 sent 64 KiB requests.
With all streams busy, bulk throughput rose 4.93× and small-message
throughput fell 54%. With the bulk rate held to eight requests per stream
per second, both builds completed exactly 2,304 large echoes per trial.
Small-message p99 improved at that rate, while large-message p99 increased.

| 64 streams | Pairs | 1 KiB echoes/s | 1 KiB p99 ms | 64 KiB echoes/s | 64 KiB p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| All busy | 3 | 5,450 → 2,515 | 45.84 → 73.88 | 473 → 2,334 | 191.73 → 126.88 |
| Fixed bulk rate | 3 | 5,891 → 6,058 | 34.53 → 31.31 | 384 → 384 | 66.13 → 98.14 |

## Memory at fixed work

The first table uses 128 rounds on 64 streams. Each build delivered
512 MiB of request bodies plus all replies in each trial. Peak RSS and
physical footprint are medians of four pairs without heap snapshots.
The live-heap rows use three separate pairs. Growth is the difference
between drained and open in each run, then the median of those differences.
The process-specific peaks below can occur at different times.

**The 10× goal was met for retained growth only.** The observed median
idle RSS was 38.47 MiB at the start and 37.98 MiB after the changes.
A tenfold reduction in peak resident size would require the two processes
to peak at 8.90 MiB combined. The revised processes also used 10.86 MiB
of physical footprint at idle, above a 6.90 MiB target for that metric.
These idle costs include the runtime, executable pages and active services.

| 64 KiB, 8,192 echoes | Starting MiB | Revised MiB | Reduction | Starting / revised |
| --- | ---: | ---: | ---: | ---: |
| Peak resident size | 89.000 | 61.070 | 31.4% | 1.46× |
| Peak physical footprint | 68.962 | 35.048 | 49.2% | 1.97× |
| Live heap at idle | 2.204 | 2.134 | 3.1% | 1.03× |
| Live heap after open | 4.095 | 3.363 | 17.9% | 1.22× |
| Live heap after drain | 22.300 | 4.074 | 81.7% | 5.47× |
| Growth above open | 18.217 | 0.711 | 96.1% | 25.63× |
| Live heap after close | 3.001 | 2.738 | 8.7% | 1.10× |

| Process or payload | Peak RSS MiB | Peak physical MiB | Drained heap MiB | Growth above open MiB |
| --- | ---: | ---: | ---: | ---: |
| Relay, 64 KiB | 58.97 → 43.63 | 46.82 → 26.63 | 12.297 → 2.966 | 8.978 → 0.266 |
| Exit, 64 KiB | 30.69 → 18.30 | 22.70 → 9.14 | 10.003 → 1.108 | 9.247 → 0.443 |
| Both, 16 KiB | 58.14 → 46.14 | 31.48 → 20.33 | 8.623 → 3.912 | 4.653 → 0.586 |
| Both, 1 KiB | 43.62 → 41.61 | 18.06 → 14.92 | 6.240 → 3.908 | 2.232 → 0.536 |

| 64 KiB, lifetime peak through final echo | Pairs | Peak physical footprint MiB |
| --- | ---: | ---: |
| Relay | 4 | 46.821 → 26.626 |
| Exit | 4 | 22.696 → 9.141 |

At a common four rounds per second both builds completed all 128 rounds
on schedule. The reduction in retained growth also held through 320
rounds, with 20,480 echoes per run.

| 64 KiB payloads | Pairs | Drained heap MiB | Growth above open MiB |
| --- | ---: | ---: | ---: |
| 32 rounds | 3 | 21.442 → 3.880 | 17.433 → 0.530 |
| 128 rounds | 3 | 22.300 → 4.074 | 18.217 → 0.711 |
| 320 rounds | 2 | 22.366 → 4.181 | 18.361 → 0.826 |
| 128 rounds paced | 3 | 22.296 → 4.111 | 18.279 → 0.752 |

For each pause point, 64 clients sent the WebSocket header and the
indicated number of frame payload bytes. The relay waited for more data
before growing the buffer. All clients subsequently sent the remainder
and verified the complete reply.

| Bytes of frame sent | Pairs | Heap with frames paused MiB | Growth above open MiB |
| --- | ---: | ---: | ---: |
| 0 | 3 | 8.982 → 3.365 | 5.015 → 0.003 |
| 1 | 3 | 9.043 → 3.363 | 5.019 → 0.003 |
| 1,024 | 3 | 8.993 → 3.449 | 5.023 → 0.089 |
| 4,096 | 3 | 9.317 → 3.858 | 5.298 → 0.507 |

### Allocation traffic

Each allocation trace covered 16 streams and 24 rounds after warm-up.
The cumulative bytes requested include short-lived copies and replacement
allocations. They exceed the number of bytes resident at any one instant.
The summed process counters are calculated before taking the median.

| Payload | Pairs | Calls/echo | Bytes/echo | Relay bytes/echo | Exit bytes/echo |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 KiB | 3 | 84.3 → 32.7 | 56,154 → 22,107 | 47,156 → 16,204 | 9,200 → 5,903 |
| 16 KiB | 3 | 92.3 → 50.5 | 447,173 → 305,875 | 346,831 → 216,449 | 102,810 → 89,547 |
| 64 KiB | 3 | 225.0 → 92.4 | 1,498,624 → 947,024 | 1,090,622 → 638,404 | 409,094 → 305,700 |

### Where the remaining bytes went

A separate trace used eight streams, one warm-up round and 24 measured
rounds. With 64 KiB messages, the revised build requested 964,466 bytes
per completed echo. The nearest matching library in up to eight allocation
stack frames was rustls for 57.6% of bytes, tungstenite for 21.7% and
the tunnel protocol for 20.5%. One exchange traverses the public and
device connections in both directions. These percentages describe
allocation traffic. They cannot be applied to resident memory.

Three further pairs traced live allocations during 12 rounds on 64 streams.
The median peak of requested bytes still live in the relay fell from
19.59 to 8.74 MiB. The exit fell from 13.51 to 1.78 MiB. The two process
peaks can occur at different times. For an address allocated again before
the previous free appeared in the trace, the analysis counted the old block
as released first, then repeated the calculation retaining it until the
free. Both calculations gave the same peak in every trial. All recorded
frees matched allocations and no such overlaps remained at drain.

An independent run attributed each live block to the nearest matching
library in its allocation stack. It used 64 streams and 12 replies per
stream. This diagnostic allowed up to two seconds for the queue and replay
counters to drain before sampling, then verified them again. The regular
latency and throughput runs keep their original timing.

| Payload | Pairs | Relay peak live MiB | Exit peak live MiB |
| --- | ---: | ---: | ---: |
| 1 KiB | 2 | 3.65 → 2.76 | 1.12 → 0.73 |
| 16 KiB | 2 | 6.54 → 5.51 | 3.19 → 1.31 |
| 64 KiB | 3 | 19.65 → 9.61 | 13.51 → 4.15 |

At 64 KiB each original process retained 64 blocks of 128 KiB at its
peak. Those blocks disappeared. At the revised relay peak the largest
groups were WebSocket reads (3.56 MiB), protocol encoding (1.82 MiB)
and TLS reads (1.75 MiB). The revised exit held 3.00 MiB in protocol
decoding at its peak. The number of records in flight at a given instant
varies between runs. These are medians by group and process.

The allocator can still hold on to freed storage. In a separate 32-round
run, macOS `vmmap` reported 21.0 MiB resident in the revised relay's malloc
zones after draining. Those zones held about 2.83 MiB in live allocations.
The snapshot includes allocator overhead. Its fragmentation figure cannot
be subtracted directly from RSS to estimate possible savings.

## Unary HTTPS echo

These calls open and authorize a separate operation for every request.
The same 16 clients kept their HTTPS connections open. Timing excludes
the initial connection setup and one warm-up round.

| Request | Rounds | Pairs | Replies/s | p50 ms | p99 ms | Peak RSS MiB | Peak physical MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 KiB | 96 | 3 | 1,584 → 941 | 6.74 → 10.80 | 32.07 → 50.06 | 43.31 → 39.48 | 14.47 → 13.97 |
| 64 KiB | 96 | 3 | 778 → 832 | 13.11 → 12.62 | 51.68 → 53.38 | 56.95 → 53.58 | 29.80 → 28.67 |
| 1 KiB | 512 | 4 | 1,090 → 1,943 | 10.25 → 5.84 | 51.29 → 21.40 | 42.18 → 43.19 | 15.01 → 14.49 |
| 64 KiB | 512 | 4 | 1,398 → 1,574 | 8.74 → 8.22 | 36.74 → 32.66 | 59.92 → 56.84 | 31.93 → 29.31 |

At 1 KiB, throughput fell in all three [short comparisons](echo-unary-samples.csv)
and rose in all four [longer comparisons](echo-unary-long-samples.csv).
Run length and host load both changed. No single speedup describes both
sets. The longer diagnostic also sampled macOS counters immediately before
and after timing. Combined instructions per POST fell in every pair. The
medians at 1 KiB were 1.70 million and 1.58 million. At 64 KiB they were
3.82 million and 3.65 million.

| Request | Traced pairs | Calls/POST | Bytes requested/POST |
| --- | ---: | ---: | ---: |
| 1 KiB | 3 | 684.7 → 422.8 | 178,997 → 122,852 |
| 64 KiB | 3 | 727.6 → 466.5 | 1,698,714 → 1,159,062 |

The separate allocation traces used 16 rounds, or 256 POSTs per run.
The drop includes all changes since the starting tree. A second comparison
against the intermediate build just before the unary changes isolated
their effect. Median requested bytes for a 64 KiB POST fell from 1,495,844
to 1,167,666 in those three pairs.

### HTTP ownership and peer framing

A follow-up isolated three more sources of temporary storage. Handlers
now borrow the request headers during authentication or take the map
after the other extractors finish. A peer dispatch needs only the first
Authorization value that ingress validated. The selected owner is borrowed
for the final lease check so a remote stream can keep that same route.
The local echo can pass a unique input buffer to the actor. A slice of a
larger read buffer is trimmed so the queued body cannot pin that buffer.
A shared input still needs a copy.

For a remote owner, the ingress sends a four-byte length on the stack
and borrows two slices of the original body. The first peer chunk still
holds at most 65,532 body bytes. The bounded peer writer retains its
existing reservation and encoding. The response parser holds the length
in a four-byte array and returns the assembled body directly. A length
alone reserves no payload space. An entire first chunk can reserve the
validated remainder, at most 260 bytes including the canary.

The [component samples](echo-ownership-samples.csv) compare the revised
build's functions with this follow-up in five pairs. Each header sample
includes creating one input map. The input-only control with eight fields
also cost two allocations and 896 bytes. The local unique case includes
input creation. The shared case starts with an existing shared allocation.
The peer rows exclude network I/O, queue storage and the transport encoder.

| Operation | Calls | Requested bytes | Peak live bytes |
| --- | ---: | ---: | ---: |
| Extract eight headers | 4 → 2 | 1,792 → 896 | 1,792 → 896 |
| Dispatch a unique 64 KiB input | 2 → 1 | 131,072 → 65,536 | 131,072 → 65,536 |
| Dispatch a shared 64 KiB input | 1 → 1 | 65,536 → 65,536 | 65,536 → 65,536 |
| Frame a 64 KiB peer request | 1 → 0 | 65,540 → 0 | 65,540 → 0 |
| Assemble a 64 KiB peer response | 3 → 1 | 262,144 → 65,536 | 196,608 → 65,536 |
| Assemble with a 256-byte canary | 3 → 1 | 262,400 → 65,792 | 196,864 → 65,792 |
| Same canary, split prefix and 1 KiB pieces | 10 → 8 | 327,940 → 195,840 | 197,376 → 65,792 |

The isolated checks compared emitted bytes and chunk boundaries at all
65,537 supported request lengths. They also compared acceptance, errors
and returned bodies for 16,384 deterministic response cases, including
truncated lengths, excess bytes, empty fragments and oversized records.
These figures are separate from the earlier end-to-end measurements.

### HTTP ownership with real requests

The [local POST samples](echo-local-post-samples.csv) change only the
relay, from the previous revised build to the ownership changes. Both
arms use the same exit and fixture binaries. Sixteen concurrent clients
ran four alternating pairs at each length. Peak memory sums the relay
and exit. Each row shows the medians for that set of pairs.

| POST body | Rounds per client | POSTs/s | p50 ms | p99 ms | Peak physical MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 KiB | 96 | 1,278 → 1,120 | 8.31 → 8.64 | 47.29 → 49.18 | 13.98 → 13.75 |
| 64 KiB | 96 | 1,274 → 1,504 | 8.25 → 8.23 | 35.89 → 25.23 | 28.88 → 27.85 |
| 1 KiB | 512 | 2,542 → 2,365 | 4.79 → 5.31 | 14.29 → 13.74 | 14.34 → 14.19 |
| 64 KiB | 512 | 1,401 → 1,631 | 7.68 → 7.09 | 23.81 → 22.09 | 29.72 → 28.61 |

The long runs checked 131,072 replies. Large POSTs were faster in three
of four long pairs, small ones in two. The change in allocation traffic
was smaller than the unique-buffer microbenchmark suggests. In four
separate pairs of 256 large POSTs, median requested bytes per POST fell
from 1,168,113 to 1,163,335. Across two additional traces of 384 POSTs
per build, the original relay made 417 body-sized allocations during
collection and dispatch. The revised relay made 33 during collection
and 351 at dispatch. The ownership transfer saves a copy only for the
requests whose collected allocation can be reused as is.

One original 1 KiB allocation trace timed out. The CSV keeps both sides
of that pair and two further pairs. Across the five complete small pairs,
calls fell from 422.4 to 420.3 and requested bytes rose 0.17%.

## Four devices on one relay

A second experiment kept four independent exit processes connected to one
relay. Each device had its own synthetic user, service and response canary.
The tests kept the standard limit of 64 streams per device and a 16 MiB
queue. The fixture increased the relay's global pending-operation limit
from 128 to 512 for **both** builds. The original limit refused WebSocket
upgrades with HTTP 429 at the larger workload. That happened before any
echo data could be sent.

A single client event loop issued one request per stream, checked all
replies and only then began the next round. Each of the 128 rounds used
64 KiB requests. These synchronized rounds have a different pacing model
from the independent streams in the main timing matrix. The memory columns
sum the relay and all four exit processes. The peak columns use simultaneous
samples taken during the exchanges without running the heap tool.

| Total streams | Replies per build per trial | Replies/s | p50 ms | p99 ms | Peak RSS MiB | Peak physical MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 8,192 | 643 → 4,927 | 47.01 → 7.33 | 101.81 → 19.22 | 130.38 → 110.97 | 79.39 → 51.96 |
| 256 | 32,768 | 1,720 → 3,785 | 38.85 → 37.14 | 160.26 → 86.46 | 240.77 → 137.95 | 203.53 → 84.39 |

| Total streams | Open heap MiB | Drained heap MiB | Growth above open MiB | Growth reduction | Heap after close MiB |
| --- | ---: | ---: | ---: | ---: | ---: |
| 64 | 5.70 → 5.06 | 24.60 → 6.47 | 18.88 → 1.41 | 13.4× | 5.32 → 5.16 |
| 256 | 10.59 → 8.36 | 83.51 → 11.18 | 72.96 → 2.81 | 25.9× | 5.81 → 5.41 |

The relay alone had 43.51 MiB of live heap after draining 256 streams in
the starting build and 6.68 MiB in the revised build. Even its initial
5.73 MiB open heap exceeds the 4.35 MiB needed for a tenfold reduction in
that total.

Each row uses three successful pairs. The [samples](echo-device-samples.csv)
retain all 26 attempts, including an incomplete pair at 256 streams. The
initial revised heap trial failed its open checkpoint after 256 upgrades,
before the timed workload. The particular counter was not recorded. Pair
four repeated both builds. The matched trials verified 491,520 replies.
The remaining successful baseline delivered another 32,768 replies. The
one-minute load averages ranged from 8.4 to 18.2.

The [four-device driver](../scripts/echo-devices.py) checks stream count,
four sessions, eight device sockets and zero queued and replay bytes at
each checkpoint. It checks once before inspection and again afterwards,
and records the counters if they changed. Run it on macOS with the binary
directories described under [Reproduction](#reproduction). Use separate
output files for any additional pairs and match on mode, streams per
device and pair number.

```sh
python3 scripts/echo-devices.py --before "$BEFORE" --after "$AFTER" \
  --out "${TMPDIR:-/tmp}/echo-devices.csv"
python3 scripts/echo-devices.py --before "$BEFORE" --after "$AFTER" \
  --modes heap --per-device 64 --first 4 --pairs 1 \
  --out "${TMPDIR:-/tmp}/echo-devices-extra.csv"
```

## Alternatives measured and left out

The [experimental samples](echo-experiments.csv) compare variants within
each experiment. They used different intermediate builds and host loads.
Compare each variant only with its own control. All figures here are
medians. Times are milliseconds, memory fields are bytes and the requested
bytes in these samples are totals over the run. The memory tests use
64 streams of 64 KiB with a 16 MiB queue unless indicated.

- **Runtime worker count.** Two pairs at each setting delivered 4,096
  verified 64 KiB echoes per build with 64 streams. With one, two and
  four Tokio workers, median peak physical footprint on the revised
  working tree was 37.77, 34.83 and 35.73 MiB. The spread was under 3 MiB
  across these settings.

- **Allocator.** Three 128-round runs per allocator gave 55.72 MiB peak
  RSS with the system allocator (`tuned`), 76.97 with jemalloc and 75.98
  with mimalloc. Physical footprint also increased with both replacements.
- **Allocator settings.** A second test varied only the relay allocator
  and its settings across six rounds of nine configurations. All used
  the same exit and fixture binaries. Three of 54 fixed-work runs still
  had 462 queued bytes at the drain check, including one system control.
  Excluding incomplete pairs, disabling jemalloc’s thread cache with
  one arena and immediate purging lowered physical footprint in all five
  pairs (27.70 to 21.99 MiB). In all six seven-second comparisons it was
  slower. Median throughput fell from 4,948 to 4,045 replies/s and p99
  rose from 21.31 to 32.85 ms. With the cache enabled, immediate purging
  lowered footprint in only two of four complete pairs. The system
  allocator remains the default.
- **TLS record size.** Two [record and buffer trials](echo-policy-samples.csv)
  compared the same binaries with eight settings each. At 64 KiB, setting
  the rustls fragment limit to 4,079 bytes on both ends (`align4`) reduced
  requested bytes per reply from 950,668 to 874,532 across three pairs.
  Allocation calls rose from 81 to 145. Peak physical footprint went from
  24.86 to 27.52 MiB, throughput from 5,135 to 4,885 replies/s and p99
  from 19.08 to 27.20 ms. The four-pair follow-up again saved 9% of
  requested bytes, with nearly unchanged footprint (23.58 to 23.63 MiB).
  Limiting only the relay or only the exit also failed to lower footprint.
  Timing used eight seconds, peaks used 8,192 replies and allocation
  traces used 16 streams with 24 replies each. One trace at 8 KiB timed
  out. All four repeats passed. The two trials checked 1,457,223 replies
  across 135 of 136 runs. The TLS defaults remain in place.
- **Shared replay storage.** In four matched pairs at 64 streams and
  64 KiB, encoding on the relay writer instead of the actor saved
  0.3% of requested bytes. With 20 ms added to the device link it lowered
  peak physical footprint by 10%, while local bulk throughput fell
  13%. Storing encoded bytes for replay on the exit cut requested
  bytes by 8% across both processes. Peak physical footprint increased
  from 24.14 to 27.01 MiB and local bulk throughput fell from 6,268 to
  4,008 replies/s. Using this representation on both sides saved 7.5%
  of requested bytes, with 28.45 MiB peak physical footprint and
  5,016 replies/s. The trials covered 179 complete runs and 9,833,727
  verified replies. The delayed-encoding variant had one incomplete heap
  sample with 47 of 64 streams still open at drain. The existing replay
  representation remains in use. [Shared replay samples](echo-policy-samples.csv)
- **Preallocating unary DATA header space.** Reusing a large request
  allocation for its protocol header saved one frame-sized allocation
  when the HTTP chunk buffer already needed copying. At 16 simultaneous
  callers and 64 KiB per POST, requested bytes fell from 1,173,161 to
  1,108,486 per reply across four pairs. In six separate 8,192-reply
  pairs, peak physical footprint moved from 25.32 to 24.99 MiB,
  throughput from 3,152 to 3,103 replies/s and p99 from 5.40 to 5.50 ms.
  The saving in allocation traffic came with a small footprint change
  and more complex request capacity accounting. The prototype stays
  outside the shipped path. [Unary buffer samples](echo-unary-buffer-samples.csv)
- **Releasing HTTP body chunks during collection.** A bounded collector
  released each consumed network chunk while building the body.
  It agreed with the existing collector on 480 combinations of chunk
  boundaries, length hints, trailers and interrupted bodies. At 64 KiB,
  requested bytes per POST rose 0.5% and peak physical footprint went
  from 26.70 to 27.41 MiB. At 4 KiB, peak physical footprint fell from
  14.04 to 13.79 MiB, while throughput was 2,080 versus 1,425 replies/s.
  The bench used four pairs per payload and the host was busy. The
  measured savings did not justify changing body collection.
  [Unary buffer samples](echo-unary-buffer-samples.csv)
- **Writer storage.** Reserving 10 bytes for the WebSocket header
  (`wshdr`), reserving 80 bytes to include queued control data
  (`wsfused`) and extending thread scratch to 66 KiB (`wslong`) all
  reduced requested bytes. The largest saving at 64 KiB was 954,010 to
  889,427 bytes per reply with extended scratch. Across three pairs,
  peak RSS rose from 53.09 to 54.13 MiB during 96 rounds and retained
  growth rose from 0.73 to 1.33 MiB. At 16 KiB, throughput fell from
  22,308 to 19,695 replies/s. The control was `wsstock`.
- **Splitting the socket write.** A prototype (`split`) sent the frame
  header with the first 16 KiB of wire data from thread scratch and
  borrowed the remaining payload. At 64 KiB this cut requested bytes
  from 952,305 to 929,061 per reply over three pairs. In four paired
  five-second tests the prototype was slower every time, with medians
  of 6,036 versus 5,226 replies/s and p99 of 16.04 versus 23.20 ms.
  The 128-round peak RSS went from 54.74 to 56.75 MiB.
- **Taking a permit before reading.** Predicting the next record size from
  the previous large request (`ahead2`) lowered peak physical footprint
  from 40.34 to 28.80 MiB across three 96-round pairs against `ahead0`.
  In three further pairs with a 4 MiB queue, throughput fell from 1,095
  to 796 replies/s and p99 rose from 308 to 387 ms. Waiting before reading
  can delay a Ping or a short record. Assuming the first record is also
  large (`ahead1`) failed one of three drain checks.
- **Smaller bursts during mixed traffic.** Sixteen short streams ran
  beside 48 bulk streams for seven seconds. With a short request in
  flight, trials allowed two maximum records per 2 ms (`trial1`) or one
  per 1 ms (`trial9`), returning capacity sooner on reply. Five busy
  runs per variant gave 3,206 bulk replies/s with the revised control
  (`full`), 2,146 with two records and 1,419 with one. Small-message p99
  was 13.99, 16.07 and 13.98 ms respectively. With 20 ms added to the
  device link, the one-record cap improved small-message p99 from 82.83
  to 54.58 ms but cut bulk throughput from 1,425 to 477 replies/s across
  three pairs. It also timed out once at a fixed rate of eight large
  requests per stream per second. Neither cap is enabled.
- **Denser duplicate history.** A separate five-pair prototype reduced a
  128-frame history from 3,072 to 2,560 requested bytes by storing only
  12 ACK bits inline. With ACKs starting above 4,096 the extra storage
  instead raised the peak from 3,072 to 3,080 bytes and added a seventh
  allocation. A first large ACK took 600 bytes instead of 96. Both
  versions passed 52 isolated tests. A further 123,592 receives across
  2,048 cases agreed on outcomes, snapshots and delivery. The isolated
  comparison kept the 24-byte representation.

## Local acceptance on the measured implementation

The measured working tree passed formatting, strict workspace Clippy and
the locked workspace run with 6,712 tests passed and 417 ignored across
290 batches. The tracked input fingerprint for all three checks was
`40927c2f0668a26b506cc057220f2b3c8414a54084c9c9077cc42a28d2b578bc`.

The Redis catalog and M1 restart checks passed. M2 passed three
300-second rotations. M3 passed with a 16 MiB payload through a non-owner
relay, and the M4, M8 and M6 authority and restart checks passed. The
separate MASQUE build passed strict Clippy, socket fault coverage and
three 300-second rotations, and the M0 run passed all 25 gates and their
25 failure witnesses.

The full M7 rerun passed 91 of 92 gates, including both saturation fixtures
and signed authority recovery. The final OG-02 gate stopped when its
queue-saturation child received HTTP 503 while opening an authorized
stream. That run did not capture the refusal reason. A focused rerun with
the same compiled inputs passed all ten OG-02 cases. The full M7 invocation
remains open, and this evidence belongs to the measured working tree and
its fixture revisions.

## Qualification of the published changes

M7 was rerun at `7652b7417`, which updates its fixture to construct
relay configuration through the schema defaults. The online authority
case hit an offline-command deadline on the first run and passed its
isolated rerun in 115.10 seconds. The full retry passed its first 11
gates, including the Redis Cluster tests, restricted membership TLS
and the online authority case. On its twelfth gate, Cargo could not
write the Redis build artifact because the shared volume was full.
After disk space recovered, the same build passed the three-relay
saturation case and all ten OG-02 diagnostic cases using the prebuilt
harness. The continuation ran gates 12 through 92 on the same revision
and exited successfully at 2026-12-31T18:16:52+10:00. The logs match all
92 registered gates in order across the two runs. The continuation
passed the signed older-backup recovery drill, saturation through
non-owner ingress, all eight C11 diagnostics cases and all ten OG-02
correlation cases.

The same pinned revision passed workspace formatting, strict Clippy
for all workspace targets and the complete locked workspace test
run. The test run reported 7,257 passed and 478 ignored
across 308 batches, including doctests, and exited at 2026-12-31T18:54:30+10:00.

## Reproduction

Use the repository toolchain, a local Redis executable, OpenSSL and Python
3.11 or later with `websockets` 15 or later. The [benchmark](../scripts/echo-benchmark.py)
uses its asyncio client. The script starts a private loopback
Redis and uses synthetic credentials in a temporary directory. Build each
revision separately and keep the three release executables together for
each run. Use one Cargo target per worktree.

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node -p tunnel-mcp-fixture
```

For a paired comparison, set `BEFORE` and `AFTER` to the two binary directories.
Use a new output directory for each invocation. The [comparison runner](../scripts/echo-compare.py)
alternates build order and records a JSON Lines file per experiment. The first
command exercises the failure cases and a short timing matrix. The second runs
the full schedule on macOS, including heap snapshots and allocation tracing.

```sh
python3 scripts/echo-compare.py --before "$BEFORE" --after "$AFTER" \
  --suites pressure matrix --pairs 1 --out-dir "${TMPDIR:-/tmp}/echo-quick"
python3 scripts/echo-compare.py --before "$BEFORE" --after "$AFTER" \
  --all --out-dir "${TMPDIR:-/tmp}/echo-full"
python3 scripts/echo-summary.py "${TMPDIR:-/tmp}/echo-full/samples.csv" \
  > "${TMPDIR:-/tmp}/echo-full/paired.csv"
```

The runner checks every requested cell, response count for fixed work, timing
parameters and close result. It accepts the original build's known codeless
closures in the pressure test. Only the deliberately undersized queue may
refuse a request on the revised build. The runner reports unexpected results
and exits unsuccessfully after the remaining trials.

Each output directory also contains `samples.csv`. The `checked` column
records whether the trial met its expected outcome. A deliberate close can
pass this check. Use only `status=ok` rows from matching pairs for numeric
comparisons. Memory columns use bytes. The `retained` columns subtract each
run's open heap from its drained heap. A blank cell means the measurement was
unavailable. A zero means the run measured zero. The `both` peak columns
use simultaneous samples of the two processes.

The [summary script](../scripts/echo-summary.py) pairs each measurement by
workload and repetition. It reports the two medians, the percentage change
between them and the range and median of the individual revised-to-start
ratios. A metric missing on either side removes that pair for that metric.
Unsuccessful or unchecked trials never contribute. Unpaired trials, including
the revised-only queue sweep, remain available in the original samples.
Use one export at a time. The script rejects duplicate trials, unequal fixed
work and non-finite measurements.

The [unary diagnostic](../scripts/echo-unary.py) uses the same synthetic
device and a 16 MiB queue. Each round sends one authenticated POST on
each of 16 persistent HTTPS connections and waits for every reply. The
driver verifies the status, canary, client number, sequence and body.
After warm-up and after measurement it requires two device sockets, one
session and no streams, queued bytes or replay bytes. Each size and build
uses a fresh stack. The three pairs alternate order, with 96 timing rounds
and 16 allocation rounds measured separately. Times are in milliseconds.
RSS and physical footprint are combined peaks in bytes. Allocation counts
and requested bytes are per completed POST. Pair successful rows by mode,
client count, payload size, round count and pair number.

```sh
python3 scripts/echo-unary.py --before "$BEFORE" --after "$AFTER" \
  --out "${TMPDIR:-/tmp}/echo-unary.csv"
python3 scripts/echo-unary.py --before "$BEFORE" --after "$AFTER" \
  --modes timing --rounds 512 --pairs 4 --out "${TMPDIR:-/tmp}/echo-unary-long.csv"
```

To run individual cases directly, use the same driver for both builds.

```sh
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 1 8 32 64 --sizes 1024 16384 65536 --queue 16777216 \
  --seconds 3 --pair 1 --out /tmp/echo-timing.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --queue 16777216 --rounds 128 --heap \
  --pair 1 --out /tmp/echo-memory.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 16 --sizes 65536 --queue 16777216 --allocations 24 \
  --pair 1 --out /tmp/echo-allocations.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --small-streams 16 --queue 16777216 \
  --seconds 6 --pair 1 --out /tmp/echo-mixed.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --small-streams 16 --large-rate 8 --queue 16777216 \
  --seconds 6 --pair 1 --out /tmp/echo-paced.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --device-rtt-ms 20 --queue 16777216 \
  --seconds 6 --pair 1 --out /tmp/echo-delay.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --queue 16777216 --rounds 128 --round-rate 4 --heap \
  --pair 1 --out /tmp/echo-equal-rate.jsonl
python3 scripts/echo-benchmark.py --bin-dir target/release --version candidate \
  --streams 64 --sizes 65536 --queue 16777216 --rounds 1 --pause-after 1 --heap \
  --pair 1 --out /tmp/echo-paused.jsonl
```

Use the same benchmark script for both builds. Reverse their order in
alternating pairs. For the overload check, run one stream with
`--queue 262144` and a 65,536-byte payload. That case deliberately returns
a nonzero exit status and records its close code. Repeat with
`--queue 4194304` at 32 and 64 streams to check the normal queue. The
16 MiB comparison allows the starting relay to complete the same work.
A closed or stalled stream cannot improve a throughput or memory result.

- Timed runs use up to four client processes, one request outstanding per
  stream and a one-second warm-up. Each response must match its canary,
  stream, sequence and full body. The clock starts immediately before sending
  a request and stops when its full response arrives. Throughput includes
  drain time for requests started in the measured interval. MiB/s counts
  request bodies once. Percentiles use nearest rank within each run.
- `--device-rtt-ms` delays both directions of the encrypted device link
  using the [load harness](../scripts/http-load.py). The public connection
  stays local. Require exactly two device connections, traffic in both
  directions and no saturation of the delay buffer. Record the largest
  scheduling overrun separately. Added delay simulates latency alone.
- Fixed work uses a fresh stack and a barrier after each round. macOS samples
  resident size and physical footprint of the relay and exit every 5 ms
  during work. The combined peak is the largest simultaneous sum sampled.
  A short peak may fall between samples. The separate lifetime maximum
  physical footprint for each process includes startup and peaks between
  samples. These maxima can occur at different times. The client, Redis
  and fixture are excluded. Physical footprint and resident size are
  separate OS counters.
- `--round-rate 4` puts the 128 rounds on a common 32-second schedule.
  Each round waits for the previous replies. A delay of a full interval
  fails the run. The largest scheduling delay is reported in milliseconds.
- `--pause-after N` requires `--heap --rounds 1`. Each established TLS
  connection sends the header and the first N bytes of a single masked
  WebSocket frame. The client drains its transport, pauses for 450 ms and
  checks that the local write buffers are empty. After the extra heap
  checkpoint, every stream must finish its frame and verify the full
  reply. The four-byte record length counts towards N. Compare the paused
  and open heaps. Timing and peaks in this mode cover only the resumption.
- With `--heap`, macOS `heap` reports live malloc bytes across all zones at
  idle, after opening streams, after draining replies with streams open and
  after closing. Each checkpoint requires one device session, two device
  sockets, the expected stream count and zero queued and replay bytes.
  Subtract the open checkpoint from the drained checkpoint within each run
  to measure what processing the payloads left behind.
- Each mixed run puts 16 independent 1 KiB streams among 48 streams sending
  64 KiB. Both groups run for the same wall time. Separate per-group results
  prevent faster small messages from hiding stalls on the large ones.
  Adding `--large-rate 8` schedules eight maximum requests per second on
  each large stream. Six seconds requires exactly 2,304 large replies, so
  the small streams compete with the same volume of bulk work.
- `--allocations` runs a separate macOS experiment. It enables
  `MallocStackLoggingNoCompact` on the two servers, waits one warm-up round,
  and compares event histories before and after the fixed rounds. The
  starting allocation events must match the prefix of the ending snapshot.
  Count `ALLOC` events and sum their requested sizes, including replacements,
  then divide each total by the exact number of completed requests.
  Background work is included. Free operations and VM reservations are
  excluded. Tracing affects speed, so these runs only measure allocation
  traffic.
- Repeat `--rounds` without `--heap` for peak measurements independent
  of heap inspection. Run the counters and snapshot tools under an account
  that can inspect its own child processes. A fixed-work invocation accepts
  exactly one stream count and size. A failed check exits nonzero.

## Where memory changed

| Component | Change | Bound kept |
| --- | --- | --- |
| Ingress and response assembly | Transfer owned records with their length prefix. Complete any split response from the current frame before taking the next one. Visit short coalesced records by offset and keep only the incomplete suffix. | Validate each prefix and charge actual buffered bytes. A declared body length alone never grows record reassembly. |
| Stream admission | Claim the upgrade through the existing shared result handle. Allocate notification and deadline storage only when a reset needs it. | The separate close token still wakes cancelled tasks. Claim, refusal and terminal cause remain independent. All waiters share the original grace deadline. |
| Session identity | Share the immutable tenant, device, session ID and epoch between lookups, scheduling queues and deadline indexes. Borrow the ticket and carrier key during attachment. | Equality and ordering compare the full identity, including when two keys came from separate allocations. A replacement never inherits a predecessor's queued check. |
| Ownership checks | Move due renewals to the end of the current epoch in place. Keep their order through the partition, then apply the existing renewal priorities and sort rechecks by device. | An unknown write outcome still forces an authoritative read. Existing lease and backlog limits apply. |
| Held opens | Reserve one slot on the first hold. Remove expired, cancelled or revoked opens in place and reuse the queue for survivors. | Preserve order within each device, both admission counts and the original deadlines through a freeze. |
| Relay writer | Reserve the complete DATA batch or RESET before modifying replay. Share registration IDs while a write waits. | The original queue limit and control reserve apply. Two writer slots are required when a body plus prefix spans two frames. |
| Unary echo | Encode DATA from the borrowed body. Drop the request allocation when the writer accepts DATA and FIN. Move the first complete reply frame into the pending response. Transfer the original OPEN identifiers to the pending entry and the completion record. | Keep the request charge until dispatch. Reserve each reply fragment before accepting it. Reject omitted DATA and enforce the same cumulative length and sequence bounds. Wait for the terminal ACK before forgetting a completed exchange. |
| Sequence history | Append and remove contiguous replay and delivery entries in order. Shrink after bursts. Store each recent fingerprint in 24 bytes, allocating a 512-byte table for upper ACK words only if needed. | Keep 128 recent fingerprints, all digest and acknowledgement bits and a separate queue for gaps. Compile-time checks guard flags, payload size and validated limits. A FIN can advance only to a RESET. Recovery still validates the peer's explicit terminal positions against both cursors. |
| Exit | Move complete requests into response storage, reuse the first allocation for a deferred batch, keep one response inline and share carrier identity. Reuse status fields and skip intermediate event boxes. | The incomplete suffix includes the original length header. Fragmented and batched records keep their existing checks. Each published status still goes through the existing observer. |
| WebSocket codec | Parse the header in shared scratch, grow short prefixes only on progress, take a whole frame directly and reuse unique large payloads for transmission. | Apply the configured frame cap before allocating, keep coalesced bytes and honor buffered writes. See the [local patch](../vendor/tungstenite/UPSTREAM_PATCH.md). |
| Frame decoding | When a shared carrier frame already needs copying, leave limited space for a short response prefix or final fragment. | Below 1 KiB there is no extra space. Between 1 and 16 KiB the spare capacity stays within the next 64-byte boundary and 1/32 of the payload. At 16 KiB and above it is at most one 64-byte header. |
| Stream queues | Keep the first waiter or chunk inside the stream. A second entry activates a deque. Release backing storage above 128 slots when the queue empties and all storage on cancellation. | The existing operation and byte limits still apply. Put partially consumed data back at the head. A pipeline with more than 128 entries can allocate again after fully draining. |
| Out-of-order frames | Keep a single sorted deque per direction. Reserve one slot on the first gap and release its storage on promotion. Search by sequence and visit contiguous frames once in order. | The configured reorder limit plus two terminal slots bounds a middle insertion. Retries still pass duplicate identity and ACK validation, including when the data budget is full. |
| Recovery | Share immutable rosters, fences and connection history when staging transitions. Check each range directly against the frozen roster. Build only the required replay ranges and keep a single pending range inline. Reuse the exit recovery allocation for its completion record. | Bind readiness to the exact attempt, validate both directions before pruning and reject conflicting retries. Keep the two active sockets and bounded temporary replacement. |
| OPEN and control journals | Fingerprint canonical requests during encoding. Share each exact text reply with its writer and each OPEN message ID between indexes. Keep one ID inline per stream. | The OPEN journal still charges the full wire length. Replaying OPEN never repeats the independent authorization challenge. Only a matching stream and operation can release the entry. |
| Authorization and startup | Allocate the 1,024-slot index in pages of 32. Reuse an immutable set of operation names only after an exact comparison. Share Redis connection resources and namespace data. Write escaped keys into one string and size command buffers for the bound arguments. | Preserve token checks, expiry rules and replacement limits. Every lane still opens and verifies an independent connection to the same Redis deployment. |
| Initial authorization | Transfer admission identifiers to the stream after the writer accepts the response. Start HTTP or filesystem exchanges only after admission. | A blocked writer keeps the original deadline and challenge without creating a running exchange. Filesystem preparation can still reject before publication. |
| Stream grants | Share the permission digest and identifiers across equal reads. Compare the exact operation set before reuse. Keep a weak reference to equivalent constraints and store each expiry separately. | Read the catalog again for every challenge. Compare all four identifiers and the exact constraints. An empty object matches only an empty object. Cache eviction cannot change a live stream's expected proof. |
| Authorization refresh | Keep one validated challenge as encoded text while a control queue is blocked. Move its identifiers into the stream on successful admission. | Check expiry and operation state again on retry. Keep the original nonce, challenge ID and deadline. |
| HTTP forwarding | Use the record position for both parsing and diagnostics. Encode a rotation observation by reference before moving it into the stream history. | Retain partial framing through rotation. An invalid header still latches the first failure and preserves the previous position. |

### Storage inside the Rust types

These are inline bytes on macOS arm64, measured with the pinned compiler and
the same two-package dependency selection for the relay engine and exit core
on both snapshots. The sizes exclude allocations reached through
pointers. For example, the session key now points at one shared identity.
The relay allocates the HTTP state separately only for streams that need
it. Several rows are fields of other rows, so they cannot be added.

| Type | Starting bytes | Revised bytes |
| --- | ---: | ---: |
| Relay stream | 1,784 | 984 |
| Exit stream | 1,352 | 888 |
| Protocol stream | 536 | 488 |
| Grant held by a stream | 152 | 32 |
| Relay admission result | 112 | 64 |
| Relay session key | 64 | 8 |
| Relay registration | 136 | 80 |
| Held opening | 424 | 368 |
| Relay recovery state | 1,008 | 792 |
| Exit recovery state | 2,360 | 1,336 |
| Exit actor | 10,832 | 5,880 |
| Rotation state | 232 | 240 |

Dependency features affect these sizes. The full release build also
selects the relay, exit node and MCP fixture together. Its JSON library
preserves object order. With those dependencies the revised held opening
measures 408 bytes. The 368-byte value above is for the narrower build.
Using the full release dependencies on both sides of the unary change,
the relay's pending echo entry shrank from 480 to 296 bytes. The dispatch
request remained 304 bytes.

### Component measurements

Each row isolates one change. A local counting allocator measured three
runs of the old and new operations in a separate process. The table shows
medians from the [component samples](echo-allocation-samples.csv). Each
value is the peak extra live bytes requested from that allocator,
including the returned data structure. It excludes prebuilt inputs and
allocator overhead. These comparisons use the implementation immediately
before each change. They do not predict a process's resident size.

| Operation | Previous bytes | Revised bytes |
| --- | ---: | ---: |
| Buffer one out-of-order frame | 1,336 | 80 |
| Buffer 127 out-of-order frames in shuffled order | 24,336 | 10,240 |
| Close that gap and deliver all 128 frames | 25,432 | 13,312 |
| Register 256 stream admission results | 106,496 | 24,576 |
| Register and reserve the first request | 122,880 | 24,576 |
| Register and start all 256 grace deadlines | 106,496 | 40,960 |
| Keep 256 equivalent grants, one operation each | 131,921 | 9,578 |
| Keep 256 equivalent grants, 16 operations and a 256-byte rule each | 492,904 | 12,480 |
| Keep 256 distinct grants with the same shape | 801,784 | 262,832 |
| Compare a fresh 16-operation grant to an open stream | 1,768 | 0 |
| Copy 4,096 existing session keys to three destinations | 1,314,816 | 98,304 |
| Create 4,096 keys and keep three references to each | 1,400,832 | 688,128 |
| Queue, promote and pop 4,096 rechecks in a new backlog | 1,716,232 | 270,344 |
| Repeat with the same empty backlog | 528,384 | 0 |
| Arm, rearm and deliver 4,096 deadline wakes | 1,996,443 | 632,912 |
| Partition an existing epoch of 4,096 due renewals | 229,376 | 0 |
| Hold 256 unary admissions with the same 16 operations and 256-byte rule | 497,760 | 5,984 |
| Hold 256 distinct unary admissions with the same shape | 566,368 | 77,424 |
| Encode one pending 64 KiB unary request | 131,136 | 65,600 |
| Replace a dispatched 64 KiB request with one full reply frame | 196,608 | 65,536 |
| Append a 256-byte canary across that frame boundary | 196,864 | 66,048 |
| Prepend a 21-byte canary at the exit, unique 64 KiB DATA | 131,157 | 65,600 |
| Same operation with a shared wire allocation | 196,781 | 131,224 |

The gap probe uses empty DATA payloads to isolate queue and sequence
metadata. A complete, contiguous group can become the delivery queue when
there is no older output in front. The preflight checks terminal order for
the entire group. Each entry preserves the original carrier, sequence and
payload. The fingerprint supplies the kind and both halves of the ACK.
The pinned compiler reused the storage during collection. A different
compiler may allocate during this step without changing delivery. The
shuffled gap and delivery together used 13 allocation calls, down from 36.

For the grant probes the operation names are equal across grants, even when
the identities differ. The cache verifies that equality before sharing the
names. It does not share authorization across identities. The smaller
index costs extra allocations when a relay populates many pages. With 256
distinct grants of 16 operations, the paged index and shared names used
6,947 allocation calls, compared with 6,914 after digest sharing alone
and 11,778 before these changes.

The repeated recheck used to allocate 12,288 times per pass. The revised
backlog reuses its existing capacity. The renewal probe excludes the input
vector, which both versions require. The grant comparison excludes catalog
I/O and the freshly read grant. Refresh still requires that read.

The unary probes compare the two stages of this work directly. The earlier
stage already shared permission digests for streaming calls. A unary
request used to retain its whole admission snapshot until completion. It
now retains only the immutable proof needed to check the challenge.
The unary grant probes include creating each synthetic read, keeping
the pending entries and the cache. Every dispatch still needs fresh
authority. The encoding probe excludes the pending request. The reply
probe includes creating the request and the response fragments. Both
exclude sockets and TLS. Appending the canary required 197,120 bytes in
total allocation requests, down from 327,936. The peak counts only the
allocations live at the same time.

The exit probe includes the input wire buffer, validated frame decoding
and prefixing the reply. A unique allocation can recover the 64 bytes of
the frame header. Shared input requires a bounded copy when decoded, which
also leaves enough room for the 21-byte prefix at 64 KiB. If the prefix
does not fit, the exit still creates an exactly sized response. A 256-byte
prefix and an empty prefix cost the same as before, as does a shared
1 KiB input with no spare capacity. The probe stops before output splitting
and replay. An actor test checks the bytes held for replay, including an
exact fit with a multibyte prefix.

A batch of 128 late nine-byte replies required one allocation for the
input instead of 128 allocations including the copies. Delivering all 128
replies to active waiters costs one additional nine-byte allocation in the
revised parser. This keeps a short final reply from retaining the whole
batch. Both parsers peaked at 1,161 extra bytes in that delivery case.

### Control message buffers

The [encoder samples](echo-control-samples.csv) include validation, JSON
serialization and transfer into WebSocket bytes. OPENED also trims the
encoded string for retention. The old capacity started at 512 bytes.
An exact fit avoids both growing the payload and allocating separate
ownership metadata when converting a vector with unused capacity.
The new hint counts unescaped fields and decimal digits after validation.
JSON escaping can grow the buffer. The byte limit still checks the
completed serialization.

| Message | Requested bytes | Calls | ns/message |
| --- | ---: | ---: | ---: |
| PING | 536 → 144 | 2 → 1 | 244 → 219 |
| PONG | 536 → 190 | 2 → 1 | 287 → 278 |
| OPEN with three metadata entries | 536 → 480 | 2 → 1 | 585 → 573 |
| OPENED | 807 → 295 | 2 → 1 | 400 → 395 |
| Authorization challenge | 536 → 420 | 2 → 1 | 527 → 502 |
| Authorization confirmation | 536 → 440 | 2 → 1 | 572 → 552 |
| Long escaped confirmation | 3,608 → 2,268 | 4 → 3 | 1,769 → 1,668 |

Each row uses three paired allocation traces of 64 operations and ten
paired timings of 100,000 operations per variant. The isolated prototype
agreed with the existing encoder on 10,320 inputs, including 2,798 errors
and 3,511 encodings larger than 512 bytes. A separate stack-buffer
prototype also saved one allocation on short messages but increased
median encoding time by 7–17% on those cases and 42% on the long case.

### Redis catalog allocation changes

Catalog handles now share the connections, authority state and namespace
storage. Per-handle incarnation configuration still belongs to the handle.
Key construction reserves the final string once and writes its UUID and
escaped components into that string.

In the working-tree component comparison, a configured handle clone
requested four allocations and 119 bytes. The shared-handle variant
requested zero allocations across 100,000 clones per trial. This comparison
isolates cloning from command execution. The matched release benchmarks
above preceded the catalog commit.

The published catalog change is `b371f7084`. The tested patch at
`99b9a1750` passed strict catalog Clippy, 216 tests in the standard catalog
suite and 28 live Redis catalog tests. The live checks include a clone test
that verifies shared storage and independent incarnation configuration.

## Blocked writers and grant renewals

These follow-up changes came after the isolated release comparison. They
affect the work done while a stream is opening or its grant is being
renewed. The steady-state timing above excludes connection setup.

A large record needs two writer slots. If only one is available, the
[relay actor](../crates/tunnel-relay-engine/src/actor/dispatch/streams.rs)
can inspect the first waiting stream without copying the whole list of
stream IDs. It services owed acknowledgements first. If the head still
cannot write, it stays ahead of the remaining streams. The request keeps
its queue charge and consumes no sequence numbers.

A fresh mailbox command must match the session, stream and operation.
During a synchronous retry the actor already owns that exact stream.
The grant can expire between selecting a record and publishing it. In
that case the actor restores the charge and puts the record back at the
front. The [expiry test](../crates/tunnel-relay-engine/src/actor_clean_close_refresh_tests.rs)
crosses this boundary with two records waiting and checks both sequence
numbers after a fresh confirmation. When a grant
releases a batch, a later record must wait behind any earlier record
that blocked again. An HTTP write handed back to the pump still takes
the complete identity across the task boundary.

On the [exit](../crates/tunnel-exit-core/src/m2_runtime/streams.rs), an
ordinary echo OPEN requires both OPENED and an authorization challenge.
If the pair cannot enter the control queue, the actor keeps the original
IDs and deadline plus the two encoded lengths. A retry checks expiry
and possible rejection first. It can skip encoding while the pair still
cannot fit, subject to the current journal limit. A positive capacity
check always goes through the normal atomic reservation. A closed writer
takes the normal failure path. An HTTP opening that uses an existing
anchor sends one reply and bypasses the pair check.

The encoder takes ownership of the request strings temporarily and
restores them before returning, including on validation errors. A
confirmed grant releases its consumed nonce. The challenge ID stays
available for invalidation. Empty queues can release old burst storage
at renewal while a live pipeline keeps its entries.

### Allocation cost under backpressure

Four [paired actor tests](echo-retry-samples.csv) compared the code just
before and after the retry changes. Both used the same test profile.
Each blocked sample covered 256 retries after a warm-up. The macOS
allocation log retained immediate frees and the test verified the complete
event prefix at each snapshot. The figures exclude queue setup. Each test
then released the pressure and verified the frames and queue accounting.

| Operation | Calls per attempt | Requested bytes per attempt |
| --- | ---: | ---: |
| Relay retry, 1 stream waiting | 2 → 0 | 112 → 0 |
| Relay retry, 2 streams waiting | 1 → 0 | 16 → 0 |
| Relay retry, 64 streams waiting | 1 → 0 | 512 → 0 |
| Exit OPEN retry, one control slot free | 15 → 0 | 1,545 → 0 |
| Exit OPEN retry, no byte capacity | 15 → 0 | 1,545 → 0 |
| Immediate exit OPEN | 27 → 17 | 2,783 → 2,532 |
| Publish the deferred OPEN after capacity returns | 20 → 11 | 2,532 → 2,317 |

The old relay copied all waiting IDs into a vector. With only one
waiting stream it also discarded and recreated its set. The new relay
requested zero bytes while blocked in every trial. The exit's pending
authorization and pending OPEN still occupied 192 and 544 inline bytes
respectively on this host. The OPEN includes the authorization.

With a renewal pending and the writer full, confirming one queued record
took 23 → 22 calls and 1,492 → 1,456 bytes. A separate stress case
queued 64 records on **one stream** before confirmation. The confirmation
then used 91 → 27 calls and 9,712 → 7,408 bytes. Sending those records
after unblocking used 269 → 204 calls and 21,656 → 19,344 bytes.
The public echo driver waits for each reply before it sends the next
record on the same stream. The stress case exercises the actor directly.
