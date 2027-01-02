# Exit resource measurements

PERF-RESOURCE-01 tracks a 5–10× reduction in retired instructions, kernel
context switches, live heap and touched stack. Compare the same input,
concurrency, successful work and build settings. Report the four counters
separately. A reduction in receive calls, future size, RSS or reserved address
space does not establish the corresponding context switch or stack result.

The [raw samples](exit-resource-samples.csv) keep memory snapshots separate
from timed repetitions. Blank fields mean the counter was outside that
run. The direct variant removes the handoff task. The initial pooled streaming
variant also reuses empty buffers.

The [paired sampler](../scripts/exit_resource_profile.py) takes two builds
of the **same** example. Copy the example source into the baseline build
if that revision predates the probe. Use a separate release build for each
library revision with identical feature selection. It checks successful
exit before reporting per-run counters and the ratio of medians. For the
response probe it pairs `short` with the `paused` memory case. The capsule
probe reports stack span separately from the process memory snapshot.

```sh
python3 -IB scripts/exit_resource_profile.py --probe response /path/to/old/response_cost /path/to/new/response_cost --pairs 6
python3 -IB scripts/exit_resource_profile.py --probe capsule /path/to/old/capsule_cost /path/to/new/capsule_cost --pairs 6
```

## Current authenticated resource status

The [latest scored release](#published-axum-and-c240-release-versus-clean-baseline)
compares ordinary `200170694` against clean `1b1c6975b` on a physical Mac,
with one worker per server. Each workload uses 512 verified exchanges per
stream. The fivefold checker passes zero of eight criteria.

| Workload | Instructions | Context switches | Live open heap | Touched stack |
| --- | ---: | ---: | ---: | ---: |
| 32 streams × 16 KiB | 1.20× | 2.12× | 2.86× | 2.27× |
| 64 streams × 1 KiB | 1.19× | 1.12× | 2.33× | 2.27× |

The separate [hybrid experiment score](#run-the-four-metric-checker-on-the-hybrid-release)
measured 3.11× and 2.59× reductions in open heap and 2.62× in touched
stack against its clean control. Both scores use the same frozen workload
geometry and standard memory tools.

## CONNECT response reader

Local macOS arm64, Rust 1.100.1, working tree based on `1b1c6975`, shared
10-core host with concurrent builds. An optimized harness alternated the
original byte reader and the new reader in the same executable for five
pairs. A current-thread Tokio loop wrote each synthetic HTTP/1.1 200 head
plus one TLS sentinel to a loopback TCP socket, read the status and checked
the sentinel before the next write. Both paths included the same request
buffer. The loop reused the socket to isolate response handling. Counts
include startup and the writer, without connection setup per head, TLS,
authentication or forwarding.

| Work per process | Median counter from macOS time -l | Before | After | Before / after |
| --- | --- | ---: | ---: | ---: |
| 4,096 × 64 B | Retired instructions | 1,506,897,618 | 297,772,989 | 5.06× |
| 4,096 × 64 B | Involuntary switches | 7,221 | 5,953 | 1.21× |
| 128 × 4 KiB | Retired instructions | 2,621,159,233 | 47,837,565 | 54.79× |
| 128 × 4 KiB | Involuntary switches | 9,597 | 202 | 47.51× |

Median voluntary switches were zero throughout. Involuntary switches for
short heads ranged from 6,171–7,385 before and 4,886–6,194 after. The
overlap and host load make a small scheduler gain uncertain.

A separate snapshot held 128 responses one byte short of a 4 KiB head,
then supplied the last byte and required every reader to finish. macOS
`heap -s` reported 748,592 → 249,968 live bytes (2.99×) for the whole
process. The 128 additional 4 KiB allocations disappeared. The single
thread's dirty plus swapped stack in `vmmap -summary` was 32 KiB in both
runs. This measures touched pages at suspension, not exact maximum call
depth. Repeated small reads can still cost more when the peer fragments
every byte. The reader keeps the complete first line until CR for status
validation and bounds total input at 8 KiB.

## Response body adapter

Use the same response_cost example (`crates/tunnel-exit-core/examples/response_cost.rs`)
with the original and changed libraries. Compile in release mode with the lockfile.

```sh
cargo build --release --locked -p tunnel-exit-core --example response_cost
/usr/bin/time -l "$CARGO_TARGET_DIR/release/examples/response_cost" ready
/usr/bin/time -l "$CARGO_TARGET_DIR/release/examples/response_cost" tcp
"$CARGO_TARGET_DIR/release/examples/response_cost" idle
```

Set `CARGO_TARGET_DIR` to the worktree's target directory first. For `idle`
and `hold`, let the workers settle and run `heap -s PID` and
`vmmap -summary PID` in another terminal before pressing Enter. Compare
the all-zones live allocation total and the sum of dirty and swapped
stack pages. The two workers and the main thread count in both snapshots.

The initial local comparison compiled the example logic with the relevant
reader and adapter source in an isolated release harness. The reader and
writer share a process. The benchmark checks the byte count through EOF.
It omits TLS, relay authorization, replay and network latency.

| Case | Counter | Original | Direct polling | Direct polling with shared empty buffers |
| --- | --- | ---: | ---: | ---: |
| 1,024 paused bodies | Live heap (bytes) | 2,743,680 | 137,664 | 137,952 |
| 1,024 polled idle duplex readers | Live heap (bytes) | 36,609,152 | 34,052,544 | 498,400 |
| Both snapshots | Touched stack (KiB) | 64 | 64 | 64 |
| 64 MiB loopback TCP | Instructions | 172,515,661 | 157,825,738 | 162,032,700 |
| 64 MiB loopback TCP | Involuntary switches | 702 | 635 | 631.5 |
| 64 MiB loopback TCP | Median transfer time (ms) | 41.71 | 59.28 | 45.90 |

Each TCP column has six runs in rotating order. The new path ranged from
32.98 to 250.52 ms. The original ranged from 34.68 to 91.90 ms. These
shared-host results do not demonstrate a throughput gain. The adapter
alone with 65,536 ready 1 KiB frames, consumed from a worker in five
alternating pairs, used 189,554,502 → 23,299,632 instructions and 812 → 34
involuntary switches. The ready case never invokes the socket reader.
The median voluntary switch count was zero for both transfer cases.

The original adapter spawned a task and sent each frame through a bounded
queue. The new one polls only on downstream demand. In this first comparison a successful read
transfers the entire allocation to the frame. A read without data leaves
at most one empty 32 KiB allocation per polling thread. No reader holds
the thread-local slot while calling the underlying stream.

For a longer TCP run, set `COUNT` to 524,288 on both sides. Six runs per
variant at 512 MiB yielded median transfer times of 617.84, 615.88 and
505.82 ms respectively. Original to final throughput was 829 → 1,012 MiB/s.
Instructions fell from 1,233,797,785 to 1,073,947,104 and involuntary
switches from 6,164 to 4,910.5. These changes are well short of 5×.

During a separate 16 GiB transfer, two-second macOS `sample` captures
showed both variants most often in condition-variable waits, `kevent`,
`sendto` and `recvfrom`. These are wall-time stack samples. They include
the writer and idle threads and do not attribute retired instructions.

## Isolated TCP receiver and paused connections

The follow-up used the same isolated release build strategy with two Tokio
workers per process. Run `response_cost receive` under `/usr/bin/time -l`.
Pass its printed loopback port to `response_cost send PORT` in another
process, also under `/usr/bin/time -l`. Keep the original sender binary
for every variant. Each process pair transfers 64 MiB in 32 KiB writes
over one connection. The receiver checks total length through EOF. Time
starts after accept. Process counters include startup. The sender has its
own rows in the CSV. Ten repetitions reversed variant order each round.

For `response_cost paused`, sample memory as for `idle`. One snapshot holds
1,024 independent duplex readers, peers and their first 1 KiB frames.
The example checks all frame contents on release. The compact variant
copies reads up to 4 KiB into right-sized allocations so a stalled frame
doesn't pin 32 KiB. Larger reads still transfer the allocation.

| Median or snapshot | Original (orig) | Direct + shared scratch (pool) | Short frames copied (compact) |
| --- | ---: | ---: | ---: |
| Receiver instructions | 77,827,910 | 57,112,090 | 56,952,754 |
| Receiver switches | 897 | 407.5 | 398 |
| Transfer ms | 23.35 | 18.79 | 20.79 |
| Throughput MiB/s | 2,741 | 3,406 | 3,079 |
| Paused heap bytes | 71,335,280 | 35,109,744 | 2,603,888 |
| Paused stack KiB dirty + swapped | 64 | 64 | 64 |

The heap gain was 27.4× overall and 13.5× over pooling alone. The compact
variant took longer than pooling alone in this run. TCP instructions and
switches improved 1.37× and 2.25× against the original. Neither the
timing nor switch counts isolate the effect of the copy on short reads.

### Recycling short frames

The final variant keeps one extra 4 KiB buffer per polling thread. Each
short frame owns a disjoint slice. When space runs out, BytesMut can
reclaim the consumed prefix only if no frame still references it.
Otherwise a new bounded allocation replaces the scratch. The earlier
compact variant allocated separately for every short read.

Run `response_cost short` under the same timer. An always-ready AsyncRead
returns 65,536 individual 1 KiB reads on a worker thread. It exercises
the reader and the adapter without the kernel's TCP work. The first six
runs per variant (`short`) tested the separate allocation. The follow-up
(`short_repeat`) rotated the order of all three variants over six rounds.
The TCP and paused cases were repeated as above in the same follow-up.

| Follow-up | Original | Separate copies | Recycled (final) |
| --- | ---: | ---: | ---: |
| Short read instructions | 309,338,878 | 84,550,194 | 57,691,875 |
| Short read switches | 3,848.5 | 28 | 19 |
| Short read ms | 22.67 | 5.21 | 3.40 |
| TCP receiver instructions | 87,354,887 | 80,027,229 | 72,366,227 |
| TCP receiver switches | 1,284 | 931.5 | 722.5 |
| TCP transfer ms | 25.46 | 26.96 | 22.91 |
| Paused heap bytes | 71,335,280 | 2,603,888 | 2,616,240 |
| Paused stack KiB dirty + swapped | 64 | 64 | 64 |

Against the original, the ready short-read workload used 5.36× fewer
instructions and 203× fewer switches. Paused heap fell 27.3×. TCP
throughput rose from 2,514 to 2,793 MiB/s, while instructions and switches
improved only 1.21× and 1.78×. The two TCP series show substantial host
variation. Cross-series timing comparisons are unreliable.

## CONNECT-TCP capsule decoding

Build the [capsule example](../crates/tunnel-connector/examples/capsule_cost.rs)
with both implementations and identical flags. For the local comparison,
the optimized probe included the production capsule source directly and
linked the same release dependencies. Repeat in alternating order.

```sh
cargo build --release --locked -p tunnel-connector --example capsule_cost
/usr/bin/time -l "$CARGO_TARGET_DIR/release/examples/capsule_cost"
"$CARGO_TARGET_DIR/release/examples/capsule_cost" paused
```

The probe reads 65,536 DATA capsules of 1 KiB each from an in-memory source
into a reusable 16 KiB destination. It checks each length and the last
payload. Six pairs gave median retired instructions of 175,728,078 →
57,098,517 (3.08×) and total switches of 72 → 55 (1.31×). The scheduler
counts varied widely on this shared host. There is no socket or TLS in
this probe.

The span between live stack locals in main and the inner read callback
was 16,985 → 1,249 bytes (13.6×) across all pairs. The output capacity
passes through black_box so the optimizer must retain the small-read
fallback. The span depends on compiler frame layout and excludes deeper
calls. In a separate paused snapshot after one read per 1,024 decoders
sharing a synthetic source slice, live heap fell from 1,545,232 to 185,360
bytes (8.34×). Whole-process touched stack was 32 KiB on both sides.

The decoder uses the caller's unfilled space for large reads. When the
data fills the remainder of the input, it moves only the payload over
the header. Coalesced capsules, fragmented headers and datagrams still
use the incremental parser. Destinations below 512 bytes use a bounded
512-byte staging buffer and may need more underlying reads than before.

## Local commands

Use two release binaries built with matching dependencies and flags. Run
[the macOS sampler](../scripts/exit_resource_profile.py) from the repository.

```sh
python3 -IB scripts/exit_resource_profile.py /path/to/before /path/to/after --pairs 7 --snapshots 3
```

It compares standard output and requires successful exit on version, help
and a local check of the M1 example. Timed processes run to completion.
Separate processes wait on a full output pipe during memory sampling,
then finish and undergo the same output comparison. Stack figures count
dirty and swapped pages across the whole process at the output boundary.
Page rounding, runtime startup and dynamic loading matter for these short
commands.

Both entry points linked the same release dependencies on macOS arm64.
The original entry point was recompiled from the saved source with the
candidate's Rust compiler arguments and dependencies because the shared
protocol sources changed mid-build. Both builds reported a failed optional
debug-symbol stripping step. All seven timing pairs and three snapshot
pairs per command produced identical standard output.

| Command | Metric | Original median | New median | Before / after |
| --- | --- | ---: | ---: | ---: |
| version | instructions retired | 41,735,686 | 39,121,246 | 1.07× |
| version | switches | 62 | 22 | 2.82× |
| version | heap bytes | 214,528 | 84,816 | 2.53× |
| version | stack KiB dirty + swapped | 272.0 | 64.0 | 4.25× |
| help | instructions retired | 42,755,230 | 40,493,002 | 1.06× |
| help | switches | 79 | 36 | 2.19× |
| help | heap bytes | 222,720 | 93,008 | 2.39× |
| help | stack KiB dirty + swapped | 272.0 | 64.0 | 4.25× |
| config | instructions retired | 42,278,291 | 40,937,385 | 1.03× |
| config | switches | 48 | 17 | 2.82× |
| config | heap bytes | 215,392 | 85,680 | 2.51× |
| config | stack KiB dirty + swapped | 288.0 | 64.0 | 4.50× |

The synchronous commands no longer create worker threads or construct
unrelated async command futures. The process still pays for executable
startup, framework loading and the configured crypto provider. The
whole-process measurements remain below 5× on all four metrics.

## Authenticated traffic and validation

On 30 December 2026 the local Redis-backed M1 check passed with 5 clients,
22 echoes and 2 proxy connections. M2 passed the accelerated three rotations
(1,048 records), the fault sequence and three actual 300-second rotations
(109,242 records, equal sent and received counts). These gates used the
shared working tree while other changes were in progress. They are local
acceptance evidence, not an isolated performance comparison or hosted CI.

During the default gate, 809 process observations over 817.8 seconds
averaged 324.1 million retired instructions and 2,437 context switches
per second. Median RSS was 33,947,648 bytes. The process included both
ends of the debug harness and used 11–12 threads. The external Redis
process was excluded. Sampling started after startup and ended before
shutdown. The rates use deltas of Darwin's `ri_instructions` and
`pti_csw` counters divided by monotonic elapsed time. They cannot be
compared to the release component measurements above.

For a scheduling sensitivity check, run the same debug harness with an
isolated test Redis and `TOKIO_WORKER_THREADS=10` or `1`. Three alternating
pairs of `verify-m2` all passed. Median switches per record went from
24.90 to 14.31 with one worker, but median instructions per record rose
from 4.74 million to 5.00 million. Median records per run were 1,172 and
1,197 respectively. The timing includes harness setup and teardown.
This experiment did not justify a global worker-count change.

### Follow-up on the shared checkout

After the short-frame and capsule changes, the disposable Redis M1 run
passed (5 clients, 22 echoes, 2 proxy connections). The accelerated
M2 run passed 3 rotations with 951 records and the fault run passed all
7 injections. The first default-interval attempt ended when the consumer
stream closed at record 41,184. Its second heap snapshot completed in the
same second as the failure. External counters showed three consecutive
intervals of roughly one second with no instruction or switch progress
just before exit. A profiler pause is plausible. Causality is unproven.

That failed debug run had 2,501,088 and 2,527,072 live heap bytes, with
3,408 and 4,368 KiB of dirty plus swapped stack respectively. These
observations include the harness, the proxy and both endpoints. The
main thread alone touched 1,440 KiB in a separate early observation.
Disassembly of this unoptimized build shows large stack probes in the
harness (360 KiB in the M2 run future, 244 KiB in run_scenario) and
144 KiB in the exit's run_m2_session future. Stack probe sizes cannot
be added to infer a process peak or extrapolated to a release build.

Keep live memory inspection separate from acceptance. The paired script
now requests macOS forked snapshots for the paused probes. One smoke
pair reproduced the 71,335,280 and 2,616,240 byte totals and 64 KiB
stack on both sides.

Running the same debug binary directly with `verify-m2-default` against
fresh disposable Redis, without attaching inspection tools, passed all
three real 300-second rotations. The relay emitted and received 115,012
records with zero replayed frames. The process reported two records during
freeze and one during the held freeze. This result confirms the
uninstrumented behavior on that local binary. It does not resolve the
profiled failure or establish a performance ratio for authenticated M2.

Local verification used Rust 1.100.1. Formatting and strict workspace
Clippy passed. One workspace attempt caught a relay command-size
assertion updated concurrently from 160 to 152 bytes. Another timed out
on the Redis lane recovery ping. Both variants of that test passed in
isolation. The subsequent `cargo test --workspace --locked --no-fail-fast`
passed with 6,601 passed and 416 ignored, including the corrected relay
size check and the Redis tests. Ignored tests and hosted CI remain
outside this evidence.

**Remaining gap.** The 5× target for a 64 KiB stack snapshot would be
12.8 KiB, below one 16 KiB page on this host. The 32 KiB capsule
snapshot has the same constraint. Keep whole-process results distinct
from changes to stack depth. The next section measures both servers under authenticated
release traffic.

## Authenticated release comparison

The [macOS probe](../scripts/auth_resource_profile.py) uses the local
[echo fixture](echo-performance.md). It starts fresh relay and exit
processes, disposable loopback Redis, a TLS forwarder and synthetic
credentials. Use Python 3.11+ linked to OpenSSL 3.5+, the OpenSSL CLI,
Redis and websockets 15+. The local run used Python 3.13.15, websockets
16.1.1, macOS arm64 and the pinned Rust 1.100.1 on a shared 10-core host.

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node -p tunnel-mcp-fixture
python3 -IB scripts/auth_resource_profile.py "$CARGO_TARGET_DIR/release" --streams 32 --size 16384 --rounds 256
python3 -IB scripts/auth_resource_profile.py "$CARGO_TARGET_DIR/release" --streams 8 --size 1024 --rounds 2048 --timing-only
```

Run with `TOKIO_WORKER_THREADS` unset and with it set to `1` for both
servers. Keep the default 4 MiB queue. The [30 raw runs](auth-resource-samples.csv)
include three repetitions per setting, reversing order for the second
round and rotating it for the third. All responses had to match the
canary, stream, sequence and payload. Each round waits for one complete
reply on every stream. The probe checks for one session, two sockets,
the expected stream count and empty queue and replay counters before and
after the timed work and after closing.

The probe warms up for eight rounds. It differences Darwin
`ri_instructions` and `pti_csw` over just the measured rounds, excluding
startup, warm-up, client, Redis and forwarder. The memory run separately
samples live malloc bytes and dirty plus swapped stack pages via forked
snapshots after replies drain with all streams open. These snapshots
measure retained memory. They can miss transient peaks. The timing-only
run omits memory sampling. For each run, sum the two servers before
computing the median. Latencies measure individual exchanges in the
Python client. Throughput includes the barrier between rounds.

- **Head** used the clean `1b1c6975` sources.
- **Control** used the local Rust source and manifest changes captured on
  30 December 2026, including concurrent protocol, transport, allocation
  and echo changes and the earlier exit optimizations. Both source sets
  used their own locked manifests. Optional debug stripping failed on
  both because rust-objcopy could not load libLLVM.
- **Candidate** used the same control snapshot with only the two CLI
  entry points changed. Large command futures are constructed in a
  separate stack frame released before polling. The exit CLI uses the
  calling thread when explicitly configured with `TOKIO_WORKER_THREADS=1`,
  matching the relay. Automatic worker selection is unchanged.

### 32 streams, 16 KiB each, 8,192 verified exchanges

| Build | Workers | Instructions/exchange | Switches/exchange | Heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Head | auto | 859,432 | 5.315 | 6,333 | 2,048 | 2,305 | 2.51 | 77.97 |
| Control | auto | 773,040 | 4.933 | 3,410 | 1,696 | 11,992 | 1.39 | 3.04 |
| Candidate | auto | 765,532 | 4.749 | 3,399 | 1,552 | 11,279 | 1.35 | 5.16 |
| Control | 1 | 711,188 | 1.673 | 3,168 | 560 | 12,025 | 1.37 | 2.81 |
| Candidate | 1 | 704,065 | 1.137 | 3,182 | 352 | 12,299 | 1.33 | 2.92 |

With one worker on both sides, the CLI changes alone reduced stack use
1.59× and context switches 1.47×. Each server touched 176 KiB in the
candidate. Heap rose by 14 KiB and instructions fell about 1%. At automatic
sizing the candidate had lower throughput and higher p99 than the control.
The control p99 ranged from 2.97 to 18.82 ms. The candidate ranged from
3.52 to 8.37 ms. These local timings do not establish a stable latency
improvement. Head to single-worker candidate reduces stack 5.82×, but
includes changing worker count and the other work in the checkout.

### 8 streams, 1 KiB each, 16,384 verified exchanges

| Build | Workers | Instructions/exchange | Switches/exchange | Exchanges/s | p50 ms | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Head | auto | 371,829 | 5.781 | 10,154 | 0.315 | 0.896 |
| Control | auto | 323,109 | 5.443 | 12,890 | 0.312 | 1.053 |
| Candidate | auto | 334,996 | 5.769 | 15,109 | 0.286 | 0.636 |
| Control | 1 | 267,555 | 2.953 | 15,125 | 0.262 | 0.778 |
| Candidate | 1 | 264,238 | 2.680 | 15,887 | 0.246 | 0.970 |

The one-worker candidate increased p99 for small exchanges against the
same-worker control. Automatic sizing increased instructions and switches
for this case. Neither workload establishes a 5× reduction across all
four counters. Future trials should isolate per-record relay work and
per-stream retained allocations. In the 32-stream single-worker candidate,
the relay accounted for about 447,455 instructions per exchange and
2,327 KiB live heap, compared with 256,116 and 854 KiB at the exit.

### Release sampling and verification

A separate four-second macOS `sample` of the one-worker candidate relay
during a 32-stream, 16 KiB run found 1,755 samples in condition-variable
waits, 562 in kevent, 378 in writev, 202 in recvfrom and 142 in memmove.
The driver verified 24,640 exchanges over the entire run. These are
wall-time samples across threads, including idle threads. They guide
investigation of I/O and copies and cannot attribute instruction counts.

Formatting, strict workspace Clippy and both Python counter tests passed.
With `TOKIO_WORKER_THREADS=1`, Cargo ran 50 exit CLI and 16 reconnect
tests successfully. The new regression exercises small and large
commands across a yield. Disk space fell below 750 MiB during the full
workspace build, so the run stopped before all tests could start. The
subsequent binary-only build also needed recompilation and was stopped.
Running the completed workspace test executables directly with one
worker passed 20 relay CLI, 50 exit CLI, 7 signal shutdown and 16
reconnect tests. These overlap the focused Cargo runs.

After freeing build space, the first full run hit a prompt-credit
regression during concurrent edits. The retry also exposed a stale
reference to the removed recovery snapshot map. Recovery now uses
the already validated roster positions to apply acknowledgements only
after every stream passes validation. All 5,142 workspace library tests
passed, including prompt credit and the invalid-later-stream recovery
regression. The next full workspace run passed 6,617 tests with 416
ignored. These counts overlap. The checkout changed during validation,
so these are local runs and do not certify a single published revision.

Local Redis acceptance passed M1, three accelerated M2 rotations
(1,212 records), seven injected faults and three 300-second rotations
(114,999 records emitted and received, zero replay). After the full
workspace test, strict Clippy flagged fixed-width iteration in the new
resume encoder. Switched to eight-byte array chunks, preserving the
five-byte terminal suffix. Final formatting, strict workspace Clippy,
237 protocol library tests and three Python probe tests passed.

### Retained heap and kernel calls

For a second snapshot, pass `--after-close` to the authenticated probe.
It waits 650 ms after closing consumers and requires zero streams,
one session, two device sockets and no queue or replay debt before and
after sampling. The difference includes teardown and allocator effects.
It is not a peak measurement. The timing interval now records Unix
and Mach system calls independently of context switches. The original
30 runs predate these additional counters.

A diagnostic run used the unoptimized workspace binaries with debug
information disabled, one worker, 32 streams, 16 KiB bodies, 32 timed
rounds and a separate disposable Redis. Repeat with the debug binary
directory and `--redis-transport` set to each value below. Each row is
one successful run on a shared host. The last two add `--device-quiet-tls`.
An initial quiet run failed the pre-timing settled check and was excluded.
The probe now reports the individual gauges on failure. All five runs
recorded zero Mach calls in the timed window.

| Redis lanes on redis-transport | Quiet device TLS | Open heap KiB | Closed heap KiB | Unix calls/exchange | Instructions/exchange | Switches/exchange |
|---|---|---:|---:|---:|---:|---:|
| off | no | 3,107 | 2,434 | 11.91 | 3,590,797 | 2.43 |
| maintenance | no | 3,000 | 2,329 | 12.25 | 3,600,109 | 1.44 |
| authorization | no | 2,848 | 2,083 | 12.33 | 3,602,760 | 1.14 |
| authorization | yes | 2,775 | 2,075 | 12.21 | 4,308,362 | 0.60 |
| authorization | yes | 2,793 | 2,061 | 12.21 | 4,313,704 | 0.89 |

About 78% of the default heap remained after consumer closure. A separate
eight-stream allocation trace with `MallocStackLoggingNoCompact` and
`malloc_history -allBySize -forkCorpse` showed Redis connection setup
allocating TLS client caches and framed read/write buffers, and 32 KiB
for the Tokio event array in each process. Allocation stacks locate
candidates but do not establish how much remains live. Switching Redis
lanes alone was insufficient. The quiet device option also cost more
instructions here. No Redis or TLS defaults changed. Keep these debug
diagnostics separate from the release comparisons above.

### I/O and TLS record experiments

On 2026-12-30 the control used a frozen copy of the working tree based
on `1b1c6975`, including uncommitted changes since the earlier release
comparison. All three builds used Rust 1.100.1, the same lockfile,
release settings, a 4 MiB queue, one worker per server and the same
authenticated fixture on a shared arm64 Mac. The [60 runs](io-resource-samples.csv)
include the following temporary variants. Neither change was retained.

- **control** kept Tokio's 1,024-event batch and 4 KiB exit reads.
- **io** added `.max_io_events_per_tick(128)` to the current-thread
  runtime builders in the relay and exit CLIs. The multi-worker builders
  were unchanged.
- **read** added a 16 KiB WebSocket read size for the exit's data
  subprotocol to **io**, keeping 4 KiB for control.

With 32 streams, 16 KiB bodies and 256 rounds, use `--after-close`.
These are medians of three runs, rotating build order. Memory columns
sum both processes before taking the median. Instructions, switches
and Unix calls are per verified exchange.

| Build | Instructions | Switches | Unix calls | Open heap KiB | Closed heap KiB | Touched stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| control | 715,679 | 1.191 | 14.52 | 3,161 | 2,396 | 352 | 10,808 | 1.45 | 2.87 |
| io | 708,595 | 1.341 | 14.23 | 3,097 | 2,340 | 352 | 9,788 | 1.72 | 2.61 |
| read | 715,756 | 1.505 | 14.25 | 3,133 | 2,370 | 352 | 7,762 | 2.17 | 4.06 |

The event array saved about 65 KiB with streams open. Four longer
8-stream, 1 KiB runs of 8,192 rounds each measured 16,518 versus 15,175
exchanges/s and 0.621 versus 0.800 ms p99 for control versus io.
At 64 streams with 16 KiB bodies and 128 rounds, four runs measured
8,651 versus 11,851 exchanges/s and 13.11 versus 6.10 ms p99.
These are timing-only runs. The host was busy, variance was large
and the direction depended on concurrency. Retain the current defaults.
The 160-stream attempts on both builds received HTTP 429 at admission
and are excluded. The default device cap stays at 64. A separate check
on the experimental runtime queued one datagram on each of 193 loopback
sockets before awaiting reads in reverse order. All arrived within the
five-second deadline. This tests readiness across polls only.

#### How much work scales with bytes?

The rows tagged `curve` in the same CSV use the control only. Keep 32
streams and 128 rounds for every body size and use `--timing-only`.
Compare the medians with a separate in-memory record probe (`crates/tunnel-transport/examples/record_cost.rs`)
using the workspace's consumer server configuration, an ephemeral
certificate and rustls TLS 1.3 with AWS-LC. The probe sends three bodies
between two in-memory endpoints per iteration. That gives three TLS
writes and three corresponding reads at the application level, covering
the aggregate plaintext volume processed by the relay and exit. It
checks the sequence, direction and bytes of every transfer. Handshake
and 16 warm-up iterations finish before the parent starts measuring.

```sh
cargo build --release --locked -p tunnel-transport --example record_cost
python3 -IB scripts/record_cost.py "$CARGO_TARGET_DIR/release/examples/record_cost"
for bytes in 12 1024 4096 16384 32768 65536; do
  TOKIO_WORKER_THREADS=1 python3 -IB scripts/auth_resource_profile.py \
    "$CARGO_TARGET_DIR/release" --streams 32 --size "$bytes" --rounds 128 --timing-only
done
```

Build the server binaries as above. Repeat the network loop in reverse
order, then in order 4096, 16384, 12, 32768, 1024, 65536. The record
probe runs three repetitions itself. [Raw record samples](tls-record-samples.csv)
include the negotiated suite. Each cell below is retired instructions
per iteration, with 4,096 verified iterations per sample.

| Body bytes | Authenticated exchange | In-memory TLS comparison | 5× budget from exchange |
|---:|---:|---:|---:|
| 12 | 183,120 | 14,397 | 36,624 |
| 1,024 | 203,020 | 34,737 | 40,604 |
| 4,096 | 292,929 | 102,193 | 58,586 |
| 16,384 | 709,242 | 384,607 | 141,848 |
| 32,768 | 1,178,180 | 730,697 | 235,636 |
| 65,536 | 2,204,488 | 1,422,922 | 440,898 |

This comparison includes vector I/O, rustls buffering and byte checks.
It omits the consumer process, WebSocket and tunnel framing, canary,
acknowledgements, real sockets and runtime scheduling. It uses a single
connection and record boundaries can differ. The ratio cannot attribute
an exact share of production instructions to TLS or establish a lower
bound. At 16 KiB the comparison alone uses 2.71 times the 5× budget.
Prioritize reducing repeated copies and record processing on bulk data
alongside dispatch and wakeups on small messages. Preserve the existing
authentication, encryption, replay and flow control contracts.

Formatting, strict workspace Clippy and the three counter tests passed
for this experiment. The debug probe verified 64 iterations each at
12 and 65,536 bytes and rejected 65,537 bytes. A fresh workspace test
build stopped at 859 MiB free during compilation. The earlier full
pass predates this probe. No production runtime tuning from these
experiments was applied.

### Credit-blocked output selection

The exit now counts consecutive DATA entries for the first stream in
its pending output queue. Credit and replay room are per stream. When
the first DATA cannot leave, one check covers that whole prefix and
the first blocked ID needs no tree allocation. The search still examines
other streams and all terminals. FIN stays behind its DATA. RESET can
still cancel unsent bytes once peer credit runs out. No payload, permit
or ACK moves during selection.

The count is a conservative hint. Enqueuing a different stream or a
terminal ends the run. A failed reservation restores the original
position, as does an unsent suffix. Removing the head can expose a new
run. The queue recomputes the count when the previous run ends.
`blocked_run_preserves_order_across_refusal_partial_credit_and_a_new_head`
checks the emitted frames, the retained charge, sibling eligibility and
both terminal kinds across these transitions.

#### Reproduce the scheduler measurement

Use two release test binaries from the same snapshot with the same
`credit_blocked_output_cost` test. The baseline uses the old linear
`next_pending_output` loop with a temporary `BTreeSet` and the original
deque. The candidate includes the queue changes in `m2_runtime/mod.rs`,
`data_io.rs` and `streams.rs`. Only the candidate needs the regression
that refers to the new count. The measured snapshot was the local
checkout based on `1b1c6975` on 2026-12-30. For each build use the
executable path printed by Cargo. Preserve the first executable before
rebuilding in the same target directory.

```sh
cargo test --release --locked -p tunnel-exit-core --lib --no-run
python3 -IB scripts/output_queue_profile.py "$BASELINE_BINARY" "$CANDIDATE_BINARY"
```

The [sampler](../scripts/output_queue_profile.py) runs five pairs in
alternating order on macOS. Each process runs a single Tokio test.
It exhausts the first stream's send credit with an actual frame and
then seeds 127 deferred 1 KiB DATA entries. The first phase calls the
writer progress function 100,000 times, asserting that it stays idle
without draining or increasing the backlog. The second phase appends a
ready 1 KiB sibling, selects it 100,000 times without consuming it, then
checks that only its expected frame leaves. The timed phases include
their pipe barriers and assertions. The first three pairs also measure
retained memory after the first phase, outside both timing intervals.
Normal test runs perform the checks once without the profiling barriers.

| Median of five runs | Baseline | Candidate | Reduction |
|---|---:|---:|---:|
| Instructions per idle check | 4,501.8 | 371.4 | 12.12× |
| Instructions per sibling selection | 4,414.6 | 268.0 | 16.48× |
| Time for 100,000 idle checks | 22.09 ms | 1.78 ms | 12.42× |
| Time for 100,000 sibling selections | 21.76 ms | 1.26 ms | 17.32× |

The [paired samples](blocked-output-samples.csv) recorded one median
context switch per 100,000 checks in both phases on both builds. The
whole test processes each retained 286,608 heap bytes and 80 KiB of
dirty plus swapped stack. Snapshots cannot measure short-lived
allocations during the scan. The instruction result applies to the
blocked backlog only. It does not establish a 5× reduction in any
whole-server metric or in a queue of interleaved streams.

#### Verification and rotation storage

A concurrent change to share commit proofs exposed a large variant in
the protocol handover enum. The scheduled attempt now stores its phase
inline and allocates the pair of side fences only when quiescing. It
releases the pair when both proofs have moved to the commit. The
candidate readiness, per-direction fence checks and commit decision
remain unchanged. The blocked-queue benchmark predates this separate
storage change.

Local release tests passed 604 exit-core cases. A subsequent debug run
passed 604 exit-core, 248 protocol and 1,565 relay-engine tests. The
counts overlap. Formatting and strict workspace Clippy passed. M1,
three accelerated rotations with 1,248 records and seven injected faults
passed against disposable Redis. The default M2 run passed three
300-second rotations with 114,799 records emitted and received and
zero replay. These runs cover their respective builds. Other edits to
rotation and the session loop continued while the gates ran.

The full workspace build first encountered a concurrent API change and
then stopped under disk pressure. The latest workspace-wide library
retry stopped during compilation with 863 MiB free. This leaves the
complete workspace rerun outstanding. The local toolchain also reported
that rust-objcopy failed to strip some binaries. The executables still
ran. No hosted CI result was collected.

### Local echo stream storage

The local upgrade now shares the registration before creating the
callback. The read loop borrows the WebSocket and cleanup guard. The
relay pins one mailbox write and passes a reference through pacing.
The local loop drops that future before sending the response. Admission
is still claimed inside the callback after checking peer readiness.
Both ingress paths keep the same timeout, cancellation and flight limits.

The control was a 30 December working snapshot over `1b1c6975`.
The candidate changed only `actor/handle.rs` and `http/consumer.rs`
in tunnel-relay-engine as described above. Build each source set with
the pinned toolchain and save the three executables in separate
directories. On macOS with Python 3.13 and websockets 16.1.1, run
the following for each size in order, switching which build goes first
in the second of three pairs. Use a fresh fixture per invocation.

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node -p tunnel-mcp-fixture
TOKIO_WORKER_THREADS=1 python3 -IB scripts/auth_resource_profile.py "$bin_dir" \
  --streams 64 --size 1024 --rounds 256 --after-close
TOKIO_WORKER_THREADS=1 python3 -IB scripts/auth_resource_profile.py "$bin_dir" \
  --streams 32 --size 16384 --rounds 256 --after-close
```

[All twelve runs](stream-resource-samples.csv) verified 147,456 exchanges.
Each column is the median of three runs. Sum relay and exit counters
within each run before normalizing. Stack measures dirty plus swapped
stack pages. Open and closed heap are live snapshots after traffic
settles and after the consumers disconnect, respectively.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Closed heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 × 1,024 | Control | 205,676 | 1.058 | 4,071 | 2,378 | 368 | 15,677 | 2.243 | 2.868 |
| 64 × 1,024 | Candidate | 193,406 | 0.997 | 3,873 | 2,383 | 352 | 19,119 | 1.661 | 2.692 |
| 32 × 16,384 | Control | 712,164 | 1.148 | 3,137 | 2,381 | 368 | 9,704 | 1.716 | 2.858 |
| 32 × 16,384 | Candidate | 714,500 | 1.094 | 3,050 | 2,385 | 352 | 9,777 | 1.718 | 2.605 |

A separate release allocation trace used eight streams, 1,024 bytes,
16 rounds and one worker. Enable `MallocStackLoggingNoCompact=1` for
the fixture and run `malloc_history "$relay_pid" -q -allBySize -forkCorpse`
while the streams are open. The eight Tokio task allocations for
`echo_stream_with_place` fell from 48,128 to 23,552 bytes in total,
saving 3,072 bytes per stream. Closed heap changed by less than 6 KiB.
The 64-stream candidate had one run with almost no open heap saving.
Bulk throughput ranged from 6,054 to 14,486 exchanges/s on the shared
host and median instructions increased 0.33%. Timing and switches
remain noisy. None of the four whole-server metrics reached 5×.

Formatting, strict workspace Clippy and all 1,567 relay-engine library
tests passed locally, including the burst timeout and cancellation
test. Redis acceptance passed M1, three accelerated rotations with
1,213 records, seven injected faults and three 300-second rotations
with 119,555 records sent and received. Both continuous runs reported
zero replay. Concurrent changes triggered rebuilds between gates.
These checks cover the local builds used for each gate. The separate
workspace test retry stopped during compilation with 737 MiB free.
No workspace test result was available from that retry.

### Redis lane queue storage

A trace of the local relay showed eleven Redis batch queues. Tokio
reserves a block of message slots even for a quiet lane. Each slot
now holds a pointer. The producer allocates the request only after
reserving capacity. A lone request stays in that allocation while its
reply is pending. Additional commands share one Redis pipeline. An
explicit caller pipeline still runs alone. The 256-entry queue,
64-command limit, deadline checks, ticket claims, silence handling
and two outstanding batches are unchanged. The cost is an allocation
per queued request and potentially higher heap when all slots are full.

Using the same eight-stream allocation trace as above, count the initial
Tokio channel and block allocations under `redis::batch` for `Waiting`
(control) and `Box<Pending>` (candidate). The block went from 4,640
to 288 bytes and the channel stayed at 640. Combined initial queue
storage fell **5.69×**, from 58,080 to 10,208 bytes across eleven lanes.
This excludes queued work, driver tasks, Redis buffers and TLS.

Repeat the [local stream procedure](#local-echo-stream-storage) with
the same release options, three pairs, one worker per process, a 4 MiB
queue and the default Redis client. This control captured the working
sources over `1b1c6975` at 04:58 on 30 December 2026 AEST. For this
comparison only `crates/tunnel-catalog/src/redis/batch.rs` differed,
with the control file from `1b1c6975`. Other working tree changes make
earlier tables unsuitable as direct controls.

[All twelve server samples](redis-batch-resource-samples.csv) verified
147,456 timed authenticated exchanges. The medians use the same units
and aggregation as the local stream comparison.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Closed heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 × 1,024 | Control | 186,354 | 1.465 | 3,783 | 2,374 | 352 | 22,132 | 1.642 | 3.472 |
| 64 × 1,024 | Candidate | 181,257 | 1.085 | 3,706 | 2,295 | 352 | 24,221 | 1.527 | 2.397 |
| 32 × 16,384 | Control | 683,606 | 1.255 | 3,006 | 2,389 | 352 | 13,355 | 1.193 | 2.684 |
| 32 × 16,384 | Candidate | 683,818 | 0.906 | 2,925 | 2,308 | 352 | 14,470 | 1.067 | 2.354 |

Most of the heap difference persisted after closure. Admission happens
before timing and steady traffic need not query the catalog per echo.
Scheduling and load varied on the shared host. These switch and latency
differences cannot be attributed reliably to the queue change.

#### Direct Redis lane measurements

[Lane samples](redis-lane-resource-samples.csv) use the catalog tests'
duplex Redis fixture and paused Tokio time. This includes the test
process, mock server, its history of batch lengths and the runtime's
timer work. Compare only within a concurrency level. After 64 warm-up
batches each process verifies 32,768 timed ECHO replies. The script
samples process counters across the timed interval and live memory
before teardown. Three sets of three pairs each used control first,
candidate first, then control first. Medians of the nine runs per
build and concurrency level follow.

| Concurrent | Build | Instructions/command | Switches/command | Heap KiB | Stack KiB | Commands/s |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 1 | Control | 75,674 | 3.072 | 693.25 | 96 | 18,650 |
| 1 | Candidate | 74,366 | 3.106 | 683.67 | 96 | 16,183 |
| 4 | Control | 27,118 | 0.752 | 309.39 | 96 | 86,330 |
| 4 | Candidate | 27,018 | 0.751 | 299.81 | 96 | 88,668 |

The single-command path used fewer instructions in seven pairs and
was slower in five. Median paired throughput fell 5.3%. The first
three pairs ran much faster than the six repeats, where medians were
13,851 and 13,852 commands/s. At four concurrent commands, median
paired throughput rose 0.9%. Neither case establishes a consistent
speedup. Both saved 9,808 live bytes. Stack stayed flat. Whole-server
targets remain open.

To repeat on macOS, in each disposable source copy insert the contents
of the Rust probe (`scripts/redis_lane_profile.rs`) just inside the
closing brace of the `tests` module in `batch.rs`. Build with
`cargo test --release --locked --lib -p tunnel-catalog --no-run`.
Save each test executable before rebuilding. Run the command below
three times with the two saved paths in order. The driver starts
each test with its own input and output pipes and checks teardown.

```sh
python3 -IB scripts/redis_lane_profile.py "$control_test" "$candidate_test"
```

#### Redis queue verification

Formatting and strict workspace Clippy passed locally. The release
catalog library passed 190 tests with five ignored. The five suites
`redis_lane_reconnect`, `redis_authority_lost_reply`,
`redis_connection_stage`, `redis_catalog` and `redis_maintenance_queue`
passed 42 tests with `--include-ignored --test-threads=2` against
disposable loopback Redis. A concurrent catalog refactor left the
fleet fixture using a removed namespace field. It now uses the same
accessor as the rest of the catalog.

After disk pressure stopped the initial acceptance build, a separate
`cargo build --locked --release --workspace --bins` succeeded. With
`TEST_REDIS_URL` set to a new disposable primary, the release
`tunnel-test-harness` passed `verify`, `verify-m2` (1,356 records),
`verify-m2-faults` (seven faults) and `verify-m2-default` (128,200
records over three 300-second rotations). Both traffic runs received
every record with zero replay. The default run logged four proxy
connection resets. The summary and exit status passed. No cause was
established for the resets. Other edits continued in the checkout.
The full workspace test rerun remains outstanding due to disk limits.

### Stack use by thread and phase

Use the optional breakdown to distinguish stack pages already touched
by startup from changes after serving consumers. Repeat for both builds
with the same flags. The extra pre-client snapshot can change how long
idle worker threads remain alive. Keep these runs separate from earlier
timings.

```sh
TOKIO_WORKER_THREADS=1 python3 -IB scripts/auth_resource_profile.py "$bin_dir" \
  --streams 32 --size 16384 --rounds 256 --stack-details --after-close
python3 -IB scripts/test_auth_resource_profile.py
```

For each server, `before_open` samples the ready fixture with no
benchmark clients. The main entry samples open streams after traffic
settles. `after_close` requires zero streams again. The profiler checks
for one device session, two device sockets and zero queued or replay
bytes. No memory probes run inside the timed exchange interval.

Each `stack_kib_by_thread` entry sums dirty and swapped pages for a
vmmap thread index within one snapshot. Indices can change across
snapshots. Regions without a thread label appear under `unattributed`.
The profiler reads the VM page size from the same report, excludes
guards and rejects any mismatch with the overall stack page count.
This reports pages touched and still dirty or swapped at sampling
time. It cannot identify the deepest call chain, capture departed
threads or measure exact live bytes in a frame.

On arm64 macOS with 16 KiB pages, a release Rust process waiting for
stdin reported 32 KiB. A second process parked two additional threads
at a barrier, keeping 128 KiB and 256 KiB local arrays live across
the wait via `std::hint::black_box`. The three thread regions measured
32, 144 and 272 KiB. The previous summary method independently reported
448 KiB. Both probes agreed on two runs and five Python tests passed.
These are calibration runs. Neither establishes a server improvement.

### Handshake and session stack use

After disk space became available, both builds used the same working
tree snapshot based on `1b1c6975` from 30 December 2026 at 07:36 AEST.
It includes concurrent edits and predates moving StreamQueue to
tunnel-protocol. The control already included the CLI changes above.
The candidate builds the relay startup and exit connection futures in
separate functions and pins each on the heap. It also pins the exit
upgrade inside the original absolute deadline and pins the session
before spawning it. Cancellation still polls the same connection
attempt during bounded unwind. These changes add temporary allocations
that a ready-state heap snapshot can miss.

Build both releases as in the authenticated comparison. Run the
following for each build, alternating which build runs first by pair.
Keep one worker per server and the default queue size.

```sh
for workload in '64 1024' '32 16384'; do
  set -- $workload
  TOKIO_WORKER_THREADS=1 python3 -IB scripts/auth_resource_profile.py "$build" \
    --streams "$1" --size "$2" --rounds 256 --stack-details --after-close
done
```

[Raw samples](handshake-resource-samples.csv) record separate relay and
exit measurements before opening streams, after exchanging verified
messages and after closing the streams. Each aggregate is the median
of per-run totals across both servers. The shared host was heavily
loaded. Two initial attempts at the third pair failed before measurement
during a heap probe and client connection setup. The local probe timeout
was extended from 30 to 120 seconds for retries.

Three pairs per workload completed, reversing build order in pair 2.
Each 32-stream run checked 8,192 exchanges of 16 KiB and each
64-stream run checked 16,384 exchanges of 1 KiB.

| Streams | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 32 | Control | 714,304 | 2.818 | 2,957 | 352 | 1,403 | 3.52 | 158.59 |
| 32 | Candidate | 698,959 | 2.224 | 2,951 | 336 | 4,521 | 2.95 | 21.07 |
| 64 | Control | 198,245 | 1.820 | 3,722 | 352 | 3,512 | 3.31 | 152.35 |
| 64 | Candidate | 201,588 | 1.350 | 3,704 | 336 | 1,472 | 6.41 | 203.33 |

The relay stayed at 176 KiB and the exit dropped from 176 to 160 KiB
in every phase of every pair. This saves one 16 KiB page, or 4.5% of
the combined touched stack. Ready heap fell by about 22 KiB in both
workloads. After close, median heap fell from 2,336 to 2,332 KiB at
32 streams and from 2,373 to 2,304 KiB at 64 streams.

At 64 streams instructions increased in all three pairs, and switches
increased in two pairs despite the lower overall median. Throughput
ranged from 1,287 to 13,596 exchanges/s for that candidate alone.
Startup is outside the timed interval. These runs do not establish
a steady-state CPU, scheduling or latency gain. At 32 streams the
candidate's ready heap alone (1,994 KiB) exceeds the entire 591 KiB
open-heap budget for a 5× reduction against this control. Shrinking
only per-stream storage cannot meet that target. The relay accounts
for over 70% of open heap in all six candidate runs.

### Renewal queue storage

A separate ready-state relay trace using `MallocStackLoggingNoCompact`
and `malloc_history -forkCorpse -allBySize` showed a 10,528-byte Tokio
block for renewal requests and a 10,496-byte gather allocation. The
trace also identified per-connection redis-rs TLS caches and framed
buffers. The latter are outside this change.

Each renewal used to inline twelve strings in each queue slot. Keep
them together in a box allocated after the semaphore grants admission.
Start gathering with an empty vector. Pass a single holder's batch
directly to dispatch, moving its common arguments once. Mixed holders
still split by full identity. The queue and permit limit remain 256,
each group still admits at most 32, and the original gathering window,
lease checks, Redis script and ambiguous write handling are unchanged.

For the isolated arm64 macOS measurement, compile the request types and
`gather` from both versions of `tunnel-catalog/src/redis/renewals.rs`
with `rustc -O --edition=2024` against the same locked release Tokio.
Use a oneshot carrying `Result<bool, ()>` since no reply is sent.
Keep the sender for each 256-entry channel, pin an async block that
owns the receiver and awaits gather, and poll it once with
`Waker::noop()`. Require Pending. Hold all pairs across a stdin wait
and sample with `memory_counters` from the exit probe. Repeat three
times, reversing order on the second pair.

With zero queues both programs used 20,336 live bytes. With 128 idle
queues they used 3,282,992 and 366,640 bytes respectively on every
run. After subtracting the empty process this is 25,489.5 versus
2,705.5 bytes per queue, a 9.42× reduction including the harness's
storage. Request size fell from 328 to 48 bytes. Touched stack was
32 KiB throughout. This measures a queue component in isolation.
The authenticated handshake comparison predates this change.

A second probe held 32 queues. After the first poll, enqueue the
specified number of requests per queue with empty strings, one owned
permit per request, and retain the reply receivers without polling
the gather task again. These are whole-probe live bytes, including the
receiver vectors. All three repetitions agreed and stack remained
32 KiB. Each admitted request incurs an extra allocation. The benefit
shrinks as the queue fills. This probe excludes dispatch and Redis I/O.

| Queued per channel | Original bytes | Compact bytes | Reduction factor |
|---:|---:|---:|---:|
| 0 | 836,912 | 107,824 | 7.76× |
| 1 | 842,032 | 123,184 | 6.84× |
| 32 | 912,688 | 511,280 | 1.79× |
| 256 | 4,181,296 | 3,722,544 | 1.12× |

#### Local acceptance after renewal changes

The locked debug workspace binaries passed M1 on disposable loopback
Redis (five clients, 22 echoes, four authorization rejections and
17 ms revocation). The accelerated M2 run completed three rotations
with 679 records. The fault sequence injected seven faults, recovered
four sessions and ended three. The default run completed three real
300-second rotations with 80,405 records. Both traffic runs had matching
relay sent and received counts and zero replayed frames. The combined
accelerated and fault log included four proxy connection resets and
the default log included three. Neither run had a memory profiler
attached. These checks cover the shared checkout at build time.

### CPU sampling after the handshake comparison

Use the one-worker handshake candidate with 32 streams, `--timing-only`
and the usual eight warm-up rounds. At the first counter read, launch
`sample "$pid" 6 2 -file "$output"` for each server. The 1 KiB run
completed 1,536 rounds and the 16 KiB run completed 3,072 rounds.
An earlier 3,072-round small run lost a consumer and was excluded.
Sampling covers the first six seconds only. It can distort scheduling.
These are selected leaf counts from the call trees, including blocked
threads. They do not measure instructions or numbers of system calls.

| Body | Process | kevent | writev | recvfrom | memmove |
|---|---|---:|---:|---:|---:|
| 1 KiB | Relay | 1,659 | 93 | 92 | 6 |
| 1 KiB | Exit | 1,991 | 38 | 15 | 1 |
| 16 KiB | Relay | 1,085 | 237 | 176 | 75 |
| 16 KiB | Exit | 1,605 | 105 | 64 | 47 |

At 16 KiB, 17 relay memory move samples appeared under WebSocket input
and 17 under frame formatting. Eight exit memory moves appeared under
echo parsing. The two vendored WebSocket frame files matched the
candidate at the time of inspection. The application framing code
has since changed. Rebaseline before attributing performance to those
changes. Small-message samples provide little evidence that optimizing
copies alone will solve the small-message CPU gap.

### WebSocket scratch size experiment

The immediate unmasked write path requires the full wire frame to fit
in the read scratch buffer. The 16 KiB response plus length, synthetic
canary and WebSocket header exceeds the 16 KiB setting. Test whether
allowing a little extra room pays for itself. Starting from the
handshake candidate, change only `CONSUMER_WS_READ_BYTES` in
`crates/tunnel-relay-engine/src/http.rs` from `16 * 1024` to
`16 * 1024 + 256`. The exit binaries compared byte for byte equal.
Repeat the handshake protocol, running the 32-stream group first and
reversing build order in the second of three pairs. The
[12 samples](ws-room-resource-samples.csv) use `candidate` for the
unchanged handshake build and `headroom` for the temporary variant.

| Streams | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 32 | Candidate | 709,861 | 2.051 | 2,933 | 336 | 3,432 | 3.69 | 35.81 |
| 32 | Headroom | 703,468 | 1.881 | 2,920 | 336 | 3,462 | 3.47 | 25.16 |
| 64 | Candidate | 173,714 | 1.035 | 3,692 | 336 | 7,017 | 3.27 | 36.73 |
| 64 | Headroom | 170,351 | 1.047 | 3,696 | 336 | 7,791 | 3.42 | 18.03 |

One of the three pairs at each size used more instructions with the
larger buffer. The small exchange used more switches in two pairs.
Bulk Unix calls per exchange fell by 1.15 and 0.92 in the first two
pairs and rose by 0.68 in the third. The small, inconsistent differences
do not justify increasing scratch size. Discarded the variant.

### Redis client storage

The [experimental redis-rs patch](evidence/redis-1.8.6-compact.patch) keeps the
existing number of independently verified connections. A fresh
rustls client configuration is created for every Tokio TLS dial, so
another dial cannot reuse its cached tickets. Disable that cache for
this one-shot configuration. Start the multiplexed client's empty
read and write buffers at 1 KiB each. They can still grow. Initial
allocation size and the Tokio codec's backpressure threshold are
independent here. The code retains both the default threshold and any
explicit application override. No change to the Redis transport setting,
authority, verification or lane admission was required.

#### Authenticated comparison

Repeat the WebSocket experiment's build and run order, keeping the
original 16 KiB WebSocket setting for both. In the [12 release runs](redis-memory-resource-samples.csv)
`candidate` means the handshake build with registry redis 1.8.6,
and `lean` means the same source with only the Redis patch. Both
used the same exit binary. These runs predate the later shared checkout
edits, including the renewal queue change. The two changes' savings
cannot be added without another measurement.

| Streams × bytes | Redis | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Closed heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | Stock | 717,554 | 2.727 | 1,995 | 2,925 | 2,314 | 336 | 3,041 | 4.02 | 29.91 |
| 32 × 16,384 | Compact | 720,672 | 2.628 | 1,542 | 2,514 | 1,878 | 336 | 2,760 | 4.47 | 47.32 |
| 64 × 1,024 | Stock | 183,592 | 1.378 | 1,990 | 3,684 | 2,289 | 336 | 4,360 | 5.09 | 37.87 |
| 64 × 1,024 | Compact | 175,368 | 1.304 | 1,541 | 3,255 | 1,860 | 336 | 7,217 | 3.12 | 22.36 |

All six pairs saved heap at every sampled phase. Ready savings ranged
from 443 to 457 KiB, open savings from 241 to 451 KiB. Open-heap ratios
of medians were 1.16× and 1.13×. Stack was unchanged. The 32-stream
median throughput fell 9.2% and p99 rose 58%. At 64 streams two of
three pairs used more instructions despite the lower median. The
busy shared host and calls outside the timing interval limit attribution.
The retained change targets memory. There is no reliable speedup here.

#### Direct Redis TLS comparison

Use the same toolchain, Python environment, OpenSSL and disposable
loopback Redis as the authenticated profile. Build the client (`crates/tunnel-catalog/examples/redis_io_profile.rs`)
twice. For stock, in a disposable source copy remove only the
`redis` patch entry under `[patch.crates-io]` and restore the
redis 1.8.6 registry source and checksum in Cargo.lock from the
pre-patch lockfile. For compact, apply the experimental patch to the Redis 1.8.6 crates.io
archive (SHA-256 `6643a5433313aed133ba2ef16d3511b4c28b6f2ba10441cd3099d3ff014d29d1`).
In the disposable source copy, point Cargo's Redis patch to that extracted
crate. The matching lockfile changes only the Redis entry to path provenance,
removing its registry source and checksum. Use the mbx Cargo shim on macOS.
Keep the two executables separately. The original measurements linked
the release Redis, rustls and Tokio libraries from the server builds
with rustc -O. A standalone Cargo build can resolve different features.

```sh
cargo build --release --locked -p tunnel-catalog --example redis_io_profile
python3 -IB scripts/redis_io_profile.py "$stock" "$compact"
```

The [direct samples](redis-direct-resource-samples.csv) include
86,016 checked replies after 64 warm-up batches per process. Each
client uses one multiplexed connection via the same TLS forwarder.
The fixture checks the complete ordered bytes of every response.
Counters cover the client alone, including reply checks and latency
collection. Memory is sampled at the end with the connection open.
Three pairs per setting use stock first, compact first, stock first.
Latency is per batch, throughput per command.

| Commands × bytes per batch | Redis | Instructions/command | Switches/command | Heap KiB | Stack KiB | Commands/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 1 × 64 | Stock | 115,814 | 3.728 | 434.4 | 112 | 1,074 | 0.44 | 9.72 |
| 1 × 64 | Compact | 116,175 | 3.714 | 391.4 | 112 | 997 | 0.47 | 9.93 |
| 4 × 1,024 | Stock | 42,708 | 1.114 | 411.5 | 112 | 2,316 | 1.01 | 12.02 |
| 4 × 1,024 | Compact | 42,093 | 0.977 | 373.5 | 112 | 2,263 | 0.79 | 14.55 |
| 4 × 16,384 | Stock | 207,357 | 1.739 | 614.5 | 112 | 1,618 | 1.53 | 19.32 |
| 4 × 16,384 | Compact | 209,385 | 1.897 | 585.5 | 112 | 2,576 | 1.13 | 11.36 |

The saving fell from 43 to 29 KiB as the buffers grew. Median
single-command throughput fell 7.2%. Large pipelines completed faster
at the median but used more instructions and switches. These short
local observations leave sustained fleet throughput unverified.

The [repeat with the final probe](redis-direct-resource-repeat.csv)
verified a further 86,016 responses while other builds were active.
Median paired savings were 44,016, 38,896 and 29,680 bytes respectively
in both series. One large-pipeline pair in the repeat saved 30,320 bytes. Median throughput changed direction in all three groups.
Do not extrapolate either timing series to production.

#### Verification of the Redis patch

The release experiment used a private copy of the published archive
with the two runtime changes. For the workspace checks the same changes
were placed under `vendor/redis` with the non-runtime omissions documented
in its patch notes. Validation used the 13:12 AEST checkout snapshot
with the cleanup test correction, the Redis patch and its profiling
example added for the workspace checks. Cargo metadata resolved offline
with the lockfile. The five-crate provenance check and its 15 negative
controls passed. The repository scanner reported no matches in the
new vendored source.

The five catalog test targets redis_authority_lost_reply, redis_catalog,
redis_connection_stage, redis_lane_reconnect and redis_maintenance_queue
passed 42 tests with the ignored integration cases enabled against a
disposable local Redis. M1 passed five clients and 22 echoes. M2 passed
three accelerated rotations with 816 records and three default
300-second rotations with 91,364 records. Both runs had matching sent
and received totals and zero replayed frames. Seven injected faults
recovered four sessions and ended three. Five proxy resets appeared in
the combined accelerated and fault log and two in the default log.

Formatting, strict workspace Clippy and the locked workspace test suite
passed on the snapshot (6,689 passed and 417 ignored). Two later
exit-core files changed the unary echo buffer path and added its test.
All 611 exit-core library tests and formatting passed after those files
were refreshed. The earlier full suite and rotations exclude that last
change. Locked offline Cargo metadata and the offline dependency and
licence checks passed in the working tree. No advisory or hosted CI
check is claimed.

### WebSocket upgrade stack use

These two comparisons extend the compact Redis release experiment on
the same fixed source snapshot. Both use its `lean` binaries for control.
Use the same one-worker authenticated commands with eight warmup rounds,
256 timed rounds, `--stack-details --after-close` and three pairs per
size. Run the control first except in pair two. Run 32 streams before
64 in each [combined pair](startup-frame-resource-samples.csv), then
reverse the workload order in the [exit-only pairs](exit-stream-resource-samples.csv).
The exit-only comparison retried the first 32-stream candidate after
disk exhaustion. Only complete runs count. Each series verified 147,456
exchanges. Memory columns sum both servers in KiB. Stack counts dirty
plus swapped pages. Entries are medians of totals per run.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap | Stack | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | lean | 714,860 | 2.387 | 2,492 | 336 | 2,454 | 4.24 | 49.70 |
| 32 × 16,384 | slim | 711,552 | 2.177 | 2,469 | 320 | 3,661 | 3.59 | 39.03 |
| 64 × 1,024 | lean | 175,369 | 1.253 | 3,252 | 336 | 8,623 | 2.92 | 23.66 |
| 64 × 1,024 | slim | 187,444 | 1.637 | 3,238 | 320 | 6,308 | 3.36 | 37.54 |
| 32 × 16,384 | lean | 701,459 | 2.048 | 2,491 | 336 | 2,072 | 4.65 | 57.66 |
| 32 × 16,384 | exitpin | 704,160 | 2.507 | 2,491 | 320 | 2,703 | 4.61 | 34.34 |
| 64 × 1,024 | lean | 179,275 | 1.284 | 3,268 | 336 | 7,795 | 2.30 | 39.41 |
| 64 × 1,024 | exitpin | 179,113 | 1.542 | 3,268 | 320 | 5,847 | 3.84 | 30.32 |

The exit passes a boxed TLS stream into the WebSocket upgrade. The
combined prototype also boxed the relay listener future before spawning
and separated non-serving CLI futures from the server. The exit-only
run used the identical control relay. In every pair and phase the exit
went from 160 to 144 KiB and the relay stayed at 176 KiB. Ready heap
fell by about 4 KiB with only the exit change. Median switches increased
20–22% in the exit-only comparisons. The host was shared and even the
control throughput varied widely.

To locate the frames, start each release fixture separately with
`MallocStackLoggingNoCompact=1` on the two servers. At readiness collect
`malloc_history PID -forkCorpse -allBySize`. Match stack symbols to
`nm -n` and inspect arm64 stack-pointer decrements in the prologues.
Summing identified frames of at least 1,024 bytes along each allocation
trace gave largest estimates of 83,392 to 44,784 bytes for the exit and
95,168 to 77,872 for the relay in the combined prototype. Such estimates
miss small frames, unsymbolized calls and paths without allocations.
Only the measured 16 KiB page saving counts toward the stack goal.

#### Longer exit-only comparison

The [repeat](exit-stream-resource-repeat.csv) used the same binaries,
512 rounds, `--timing-only` and six pairs per workload, with 64 streams
first and the candidate first in even pairs. The free-space monitor
interrupted the fifth 64-stream candidate, which was rerun. The 24
completed runs verified another 589,824 exchanges.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|
| 32 × 16,384 | lean | 726,902 | 2.808 | 2,390 | 4.88 | 46.56 |
| 32 × 16,384 | exitpin | 715,799 | 2.310 | 2,090 | 5.06 | 52.25 |
| 64 × 1,024 | lean | 188,799 | 1.561 | 4,055 | 4.30 | 68.48 |
| 64 × 1,024 | exitpin | 183,116 | 1.406 | 4,446 | 4.37 | 55.34 |

At 32 streams the candidate used more switches in four of six pairs
despite the lower median. Median throughput dropped 12.5% here and
rose 9.6% at 64 streams. The repeat reversed both earlier throughput
directions. Retain only the exit change for the reproducible stack
reduction (1.05× combined). No reliable scheduling or speed gain is
established. The tested source for correctness also preserves the
MASQUE error mapping in the raw WebSocket test helper and moves
generic bounds into a where clause. Those edits postdate the release
samples. Both exit-core library suites passed on the refreshed snapshot
(611 default and 617 with MASQUE).

#### Verification of the exit stream change

The fixed validation snapshot with the unary echo updates and the two
exit stream files passed formatting, strict workspace Clippy and locked
workspace tests (6,690 passed, 417 ignored). The two changed files
matched the shared checkout at verification. The five catalog targets
passed all 42 tests with ignored cases enabled on local Redis. M1 passed
five clients, 22 echoes and four authorization rejections. Three
accelerated rotations delivered all 948 records. Seven faults recovered
four sessions and ended three. Three 300-second rotations delivered all
91,826 records. Both traffic runs reported zero replayed frames. The
proxy logged two resets across the accelerated and fault tests and
four during default rotations. These are local snapshot results.

### Relay TLS handoff experiment

[Six more pairs](relay-handoff-resource-samples.csv) repeated the
combined prototype protocol above with `slim` as control and the
identical exit binary. Build all three release packages together to
keep feature unification constant. In `httpbox` pin the macOS loopback
accept future and box the accepted TLS stream at each of the three
calls to `serve_authenticated_io` in `serve_connection`. The HTTP/2
device callback still receives the original concrete stream. These
runs verified 147,456 exchanges.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | slim | 706,091 | 2.038 | 2,470 | 320 | 2,963 | 3.86 | 27.36 |
| 32 × 16,384 | httpbox | 701,680 | 2.234 | 2,471 | 320 | 2,553 | 4.14 | 33.06 |
| 64 × 1,024 | slim | 176,819 | 1.108 | 3,229 | 320 | 14,766 | 2.00 | 6.23 |
| 64 × 1,024 | httpbox | 181,474 | 1.413 | 3,244 | 320 | 4,806 | 3.17 | 94.32 |

The largest estimated relay allocation path fell from 77,872 to 73,104
bytes and moved to actor startup. No run saved a stack page at any
phase. Open heap and median switches increased at both sizes. The
large timing swings warrant caution on this shared host. Discarded
the experiment without changing the working transport.

### Cumulative authenticated comparison

[Matched runs](cumulative-resource-samples.csv) compare a fresh archive
of `1b1c6975b` (`base`) with the local exit-stream validation snapshot
(`joint`, including concurrent changes). This measures the cumulative
difference between the two source trees. It cannot isolate individual
patches. Build both with the same three-package release command and
their respective lockfiles. Use the current profiler for both with
`TOKIO_WORKER_THREADS=1`, default queue, default Redis transport and
ordinary device TLS. With that setting the baseline exit uses a separate
worker and the candidate uses the calling thread. The CPU counters
include all threads of each server. The per-thread stack numbers include
unattributed stack regions. Process stacks reserved but untouched are
excluded.

Run 32 × 16,384 then 64 × 1,024 with eight warmups, `--rounds 256
--stack-details --after-close` and reverse the build order in pair two
of three. The local profiler allowed 120 seconds for each external
memory command. The disk guard interrupted the second 64-stream
candidate and it was rerun. All 147,456 counted exchanges were verified.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | base | 765,637 | 2.133 | 5,929 | 544 | 2,136 | 4.87 | 64.63 |
| 32 × 16,384 | joint | 716,978 | 2.525 | 2,358 | 320 | 2,799 | 4.28 | 25.06 |
| 64 × 1,024 | base | 215,617 | 1.447 | 6,003 | 544 | 9,897 | 2.43 | 23.75 |
| 64 × 1,024 | joint | 173,845 | 0.972 | 3,036 | 320 | 8,732 | 2.94 | 16.11 |

Recompute ratios of medians, pair counts and median relay shares
with the command below. It checks the declared workload matrix and
uses the sum of the servers within each sample. Instructions and
switches are per exchange. The memory values are simultaneous-workload
snapshots of each process, taken sequentially after traffic drains.

```sh
python3 -IB scripts/compare_auth_resources.py docs/cumulative-resource-samples.csv base joint \
  --pairs 3 --workers 1 --case 32 16384 256 --case 64 1024 256
```

At 32 and 64 streams respectively the reductions were 1.07× and 1.24×
for instructions, 0.84× and 1.49× for switches, 2.51× and 1.98× for
live heap, and 1.70× for touched stack. The 32-stream median switch
count worsened despite improvement in two of three pairs. Instructions,
heap and stack improved in all six pairs. The relay accounted for
65–69% of instructions, 55–64% of switches, 69–72% of heap and
55% of stack on the candidate. Both processes need further work.
The 5× open heap budgets are 1,186 and 1,201 KiB. Even before opening
consumers the candidate used about 1,500 KiB. The 5× stack budget
is 108.8 KiB combined. The exit alone used 144 KiB.

#### Cumulative timing repeat and allocation traces

The [timing repeat](cumulative-resource-repeat.csv) verified 589,824
more exchanges. Run 64 streams first and reverse build order in even
pairs, with six pairs, 512 rounds and `--timing-only`.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|
| 32 × 16,384 | base | 763,293 | 1.943 | 2,022 | 6.47 | 76.57 |
| 32 × 16,384 | joint | 707,004 | 2.077 | 3,197 | 4.40 | 35.67 |
| 64 × 1,024 | base | 214,739 | 1.259 | 7,757 | 3.29 | 25.34 |
| 64 × 1,024 | joint | 176,805 | 1.043 | 5,047 | 4.44 | 42.23 |

Instructions fell in all twelve pairs. Switches increased in four
of six large-message pairs and one small-message pair. At 64 streams
the median throughput dropped by 35% while individual pairs split
three each way. On this busy host the timings do not isolate a cause.

For attribution only, start `joint` with `MallocStackLogging=1` on
the two servers. Take `malloc_history PID -forkCorpse -allBySize`
at readiness and after 12 rounds with streams still open. The relay
showed 64 allocations of 3,072 bytes in the upgraded local stream task
at 64 streams, halving to 32 allocations at 32. Rustls deframer read
allocations grew by about 325 and 170 KiB respectively. Each process
showed another 992 bytes per stream at `DirectionState::accept_contiguous`.
These are allocation site estimates under instrumentation. All ratios
above use separate uninstrumented server runs with the standard
counter and memory probes.

### Local consumer WebSocket task

The compiler's type layout for the relay engine showed a 2,080-byte
upgrade callback future containing a 1,232-byte stream handler. The
handler held two 48-byte message slots across the write. The callback
stored both the captured permits and an 88-byte tuple of moved permits.
The local write also used the forwarded-stream wait helper with a
permanently pending peer event. It now selects closure, expiry and
the write directly in the same priority order. Match the read result
directly and keep the permits captured until the task ends. Forwarded
writes still service their peer event.

[Six pairs](consumer-task-resource-samples.csv) repeated the cumulative
memory protocol, this time using `joint` versus `localtask`. Both used
the exact same exit and fixture binaries and the same validated source
snapshot for the relay except for the local handler. A separate rebuild
of the exit differed in binary contents and was excluded in favor of
the common exit. Optional debug stripping again failed on the local
toolchain. All 147,456 exchanges passed.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | joint | 701,460 | 1.536 | 2,357 | 320 | 8,627 | 1.86 | 4.06 |
| 32 × 16,384 | localtask | 701,316 | 1.437 | 2,340 | 320 | 9,352 | 1.60 | 8.16 |
| 64 × 1,024 | joint | 186,649 | 1.503 | 3,048 | 320 | 9,072 | 3.00 | 20.54 |
| 64 × 1,024 | localtask | 176,835 | 1.274 | 3,000 | 320 | 15,064 | 2.06 | 5.08 |

All six pairs saved open heap and switches. One pair increased
instructions and the 32-stream median p99 doubled. Timing remains
variable on the shared host. Repeating the allocation trace at 64
streams showed the upgraded task allocation drop from 196,608 to
163,840 bytes in total, saving 512 bytes per stream. The isolated
gain is 1.20× on that allocation and only 1.01–1.02× on whole open
heap. The two series used different runs of `joint`. Do not multiply
their ratios.

#### Rechecking local write task storage

The current callback at `1449afb7b` retains the separate local and
forwarded upgrade branches. Its local handler still calls the generic
write wait with a permanently pending peer event. Apply the
[direct local write selection patch](experiments/local-consumer-direct-select.patch)
to this revision to isolate the local write change. The biased
selection polls stream closure, the existing expiry timer and finally
the actor write in that order. Forwarded writes keep the peer event.
Read and write admission, permit lifetimes and terminal diagnostics
follow the same paths as the control.

The earlier 512-byte-per-connection allocation difference included
multiple callback changes. This isolated patch passes workspace
formatting and compiles on arm64 macOS. Five focused wait tests
passed in the patched tree. They cover the existing close, expiry,
completed write and peer-event rules in the shared helper. The
local WebSocket handler still needs real-socket verification.

The pinned compiler's development-profile layout reports the following
sizes for the same base revision, with only the patch varied.

| Type | Control, bytes | Candidate, bytes |
| --- | ---: | ---: |
| Local handler future | 1,584 | 1,112 |
| Local upgrade task cell | 2,944 | 2,432 |
| Forwarded upgrade task cell | 7,680 | 7,680 |

The cell sizes are the compiler's `tokio::runtime::task::core::Cell`
for each Axum upgrade on the current-thread scheduler. To reproduce,
run `RUSTC_BOOTSTRAP=tunnel_relay_engine CARGO_PROFILE_DEV_DEBUG=0
cargo rustc -p tunnel-relay-engine --lib --locked --offline --
-Zprint-type-sizes` with and without the patch. The compiler sizes
imply 16 KiB less task storage at 32 streams and 32 KiB at 64 streams
before allocator rounding. Verify actual allocation classes, whole
open heap and latency in the matched release comparison before
considering retention.

The [hosted macOS comparison](https://github.com/andymac4182/agentuplink/actions/runs/53011034506)
builds control `dac6de249` and the patched relay on the same runner.
It shares one exit and fixture binary between arms, records their
hashes and started the authenticated control workload. Both
builds succeeded, but the virtual Mac's retired-instruction counter
did not advance. The profiler rejected the first control trial
and the uploaded CSV has no rows. This leaves the candidate's
release effect unmeasured. An
[earlier release screen](#direct-local-consumer-write-selection)
at `dfcb42dcb` measured higher whole open heap and p99 with the
same local write change. The new run retests those measurements on
the release that includes the Redis resumption storage change.
A retained candidate still requires the clean `1b1c6975b`
comparison and the applicable correctness gates.

#### Verification of local consumer tasks

The first two new tests waited for a DATA frame when the fixture
deliberately withheld authorization. Both timed out. The corrected
tests observe five bytes queued and zero emitted sequence before
triggering stream closure or advancing the authorization deadline.
Each checks the recorded cause and ordering before unregister. Both
passed independently and in the full rerun. Formatting, strict Clippy
and locked workspace tests passed on the validation snapshot (6,692
passed, 417 ignored). The handler and test file matched the working
tree. Nine Python profiler tests passed.

All 42 local Redis catalog tests passed. M1 verified five clients,
22 echoes and four rejections. Three accelerated rotations delivered
1,019 records and three 300-second rotations delivered 108,777. Both
had matching totals and zero replayed frames. Seven faults recovered
four sessions and ended three. Proxy resets numbered four across the
accelerated and fault tests and five during the default test. Only test
code changed after these network runs.

### Supervisor configuration lifetime

The ready exit's allocation trace showed two copies of the export
map, each with a 12,288-byte allocation. The supervisor now borrows
the configuration it already owns and has pinned. It also passes a
borrow to the handshake on every attempt. Handler construction,
validation, credential pinning, per-session cancellation and the public
owned options API are unchanged. The second removed clone was transient.

[Six matched pairs](config-borrow-resource-samples.csv) repeated the
cumulative protocol with `localtask` as control and `configref` as
candidate. The two builds used identical relay and fixture executables.
All 147,456 exchanges passed. In all six pairs exit heap at readiness
fell from 476,912 to 464,016 bytes. The total ready heap fell from
about 1,500 to 1,488 KiB. The savings were smaller than the run-to-run
variation in open heap for the smaller messages.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | localtask | 710,519 | 2.021 | 2,342 | 320 | 8,451 | 1.58 | 9.13 |
| 32 × 16,384 | configref | 700,643 | 1.092 | 2,312 | 320 | 12,369 | 1.24 | 3.14 |
| 64 × 1,024 | localtask | 190,232 | 1.340 | 2,988 | 320 | 18,688 | 1.78 | 4.76 |
| 64 × 1,024 | configref | 187,441 | 1.332 | 2,989 | 320 | 21,107 | 1.68 | 4.13 |

The clones occurred before timed traffic. Attribute only the consistent
ready heap saving to this change. Large differences in switch counts
and timings on this shared host need separate confirmation.

The published exit still clones `ConnectConfig` in `run_supervised`,
even though its caller owns the pinned configuration throughout that
await. The [current port](experiments/supervisor-config-borrow.patch)
removes the retained clone and passes the caller's borrow to the
ordinary session and retry paths. The separate host credential
provider still creates its own copy when it needs to install a
fresh credential snapshot. The patch leaves the public options and
the transient session setup copy in place. It passed source
formatting and patch checks. A release build and matched ready-state
and open-state measurements are pending.

#### Stack before serving traffic

[Command snapshots](command-stack-resource-samples.csv) used the
`measured` and `snapshot` functions of `scripts/exit_resource_profile.py`
with `--version` and per-thread memory counters. Run both servers'
commands separately under `TOKIO_WORKER_THREADS=1`, three pairs with
reversed order in the middle pair. Compare each blocked command's
output with the same binary's normal output. The baseline relay and
exit touched 80 and 128 KiB. The updated executables each touched
64 KiB, entirely on their main threads, in all three repetitions.
The combined 128 KiB exceeds the authenticated 5× target of 108.8 KiB
even before accounting for live sessions. With 16 KiB pages the live
target allows at most six touched pages across both servers. This
command measurement includes stdout formatting and differs from the
server startup path. It is not a lower bound on achievable stack use.

#### Combined release versus clean baseline

[Four alternating pairs per workload](combined-config-resource-samples.csv)
compare clean `1b1c6975b` with the combined changes through `configref`.
Use fresh authenticated TLS/Redis fixtures, the default 4 MiB queues,
one session on two sockets and eight warm-up rounds. Set
`TOKIO_WORKER_THREADS=1` for both builds. The baseline exit still uses
a separate worker. Run 32 streams then 64 per pair, candidate first
on even pairs. Two interrupted baseline samples at 32 streams were
restarted after the disk guard stopped them. All 393,216 timed
exchanges in the completed samples returned the expected replies
and the backlog drained.

```sh
# For each build directory in the order above
TOKIO_WORKER_THREADS=1 python3 scripts/auth_resource_profile.py "$build" \
  --streams "$streams" --size "$size" --rounds 512 --stack-details --after-close
python3 -IB scripts/compare_auth_resources.py docs/combined-config-resource-samples.csv \
  base configref --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

Medians sum relay and exit per sample before comparing builds. Heap
is live at the open snapshot and stack counts touched pages. Neither
is a reservation or a peak over all possible requests.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | base | 793,808 | 1.908 | 5,888 | 544 | 2,260 | 1.96 | 82.40 |
| 32 × 16,384 | configref | 692,539 | 1.180 | 2,323 | 320 | 12,072 | 1.30 | 3.20 |
| 64 × 1,024 | base | 217,220 | 1.183 | 5,998 | 544 | 23,540 | 1.52 | 2.38 |
| 64 × 1,024 | configref | 183,037 | 1.008 | 2,976 | 320 | 25,174 | 1.48 | 2.38 |

All four counters fell in all eight pairs. The reductions in table
order were 1.15×, 1.62×, 2.53× and 1.70× for 32 streams and 1.19×,
1.17×, 2.02× and 1.70× for 64. The 5.34× throughput gain for large
messages is specific to this series on a shared host. It does not
count towards the four targets. To meet 5× the corresponding limits
are about 158,762 instructions, 0.382 switches and 1,178 KiB open heap
for large messages, 43,444 instructions, 0.237 switches and 1,200 KiB
for small messages, and 108.8 KiB of stack in both cases.

The isolated configref snapshot passed formatting, strict workspace
Clippy, 42 Redis integration tests and M1 (five clients, 22 echoes,
four authorization rejections, 2 ms revocation). Accelerated M2
completed three rotations and 1,208 records. Seven injected faults
produced four recoveries and three ended sessions. Three 300-second
rotations delivered 110,729 records. Both rotation runs had matching
counts and zero replay. The harness logged one accelerated and four
default proxy resets. The disk guard interrupted two workspace test
attempts before completion.
The subsequent full workspace retry on that snapshot passed with
6,692 tests and 417 ignored. The live exit supervisor and library
sources still matched the snapshot at the end of the run.

### Compact receive history

Each receive direction keeps the last 128 frame fingerprints. For
fixed-length DATA with a constant low ACK offset from the sequence,
the ring now stores 16 bytes per slot instead of 24. It retains all
128 payload hashes. The upper ACK table and duplicate conflict checks
are unchanged. The first different length, low offset or frame kind
expands the ring once to explicit entries. At most 127 previous
entries are reconstructed. During conversion both allocations can
coexist briefly, up to 2,048 + 3,072 bytes of element storage. Mixed
traffic and closed streams should not be assumed to save memory.

[Four alternating pairs](history-resource-samples.csv) repeat the
combined release procedure with the control rebuilt from the same
snapshot as the prototype, differing only in
`crates/tunnel-protocol/src/sequence.rs`. Both builds use the pinned
toolchain through mbx and `cargo build --release --locked -p tunnel-relay
-p tunnel-exit-node -p tunnel-mcp-fixture`. Use `mbx reserve --cpus 2 --`
to run the profiling loop. Reproduce the summary with

```sh
python3 -IB scripts/compare_auth_resources.py docs/history-resource-samples.csv \
  mbxref history --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | mbxref | 709,832 | 1.788 | 2,350 | 320 | 6,136 | 2.14 | 10.65 |
| 32 × 16,384 | history | 703,674 | 1.543 | 2,264 | 320 | 8,810 | 1.76 | 8.21 |
| 64 × 1,024 | mbxref | 183,087 | 1.395 | 2,996 | 320 | 12,890 | 2.28 | 10.28 |
| 64 × 1,024 | history | 182,653 | 1.330 | 2,868 | 320 | 15,926 | 2.11 | 7.05 |

Open heap fell in every pair over 393,216 verified exchanges. The
expected element saving is 1 KiB per full regular receive ring, or
64 and 128 KiB for one receive direction at each endpoint per stream.
The larger measured difference at 32 streams also includes other
live allocations. Instructions differed by under 1% and stack was
unchanged. Other compiler processes were active and observed one-minute
load averages ranged from 24 to 72. Treat timings and switches as
descriptive only. Do not compound these ratios with earlier series.
The protocol library passed 263 tests, including checks against
explicit entries through wrap, cloning, ACK rollover and expansion.

The isolated history snapshot passed formatting, strict workspace
Clippy and the locked workspace suite (6,694 passed, 417 ignored).
It also passed 42 Redis tests and M1 with five clients, 22 echoes,
four authorization rejections and 2 ms revocation. Three accelerated
rotations delivered 1,179 records. Seven injected faults produced
four recovered and three ended sessions. Three 300-second rotations
delivered 101,601 records and logged three proxy resets. Both rotation
runs had equal emitted and received counts and zero replayed frames.
The protocol sequence and two exit configuration source files in the
working tree matched this snapshot after the tests. These results
cover the local snapshot only.

#### Combined comparison through compact history

[Direct samples](combined-history-resource-samples.csv) compare the
prebuilt clean `1b1c6975b` release with the tested history release.
The clean binary predates adoption of the existing target by mbx.
Both builds use the pinned compiler and locked release profile. Repeat
the four alternating pairs above under `mbx reserve --cpus 2 --`.
No active rustc processes were seen at the start. The two workloads
verified 393,216 timed exchanges in total.

```sh
python3 -IB scripts/compare_auth_resources.py docs/combined-history-resource-samples.csv \
  base history --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | base | 802,755 | 2.056 | 5,887 | 544 | 2,261 | 2.014 | 81.191 |
| 32 × 16,384 | history | 698,643 | 0.849 | 2,257 | 320 | 14,443 | 1.109 | 2.092 |
| 64 × 1,024 | base | 217,849 | 1.138 | 5,992 | 544 | 24,685 | 1.451 | 2.375 |
| 64 × 1,024 | history | 189,591 | 1.269 | 2,856 | 320 | 25,568 | 1.452 | 2.382 |

Instructions, open heap and stack fell in all eight pairs. The 32-stream
workload improved 1.15×, 2.42×, 2.61× and 1.70× on the four respective
metrics. Its 6.39× throughput improvement is separate. At 64 streams
instructions improved 1.15×, heap 2.10× and stack 1.70×. Switches
**increased** in three of four pairs, about 11.5% by median.
Relay switches rose from 0.547 to 0.739 while exit switches fell from
0.592 to 0.528. Per-process medians need not sum to the combined median.

[Eight more alternating pairs](history-switch-repeat.csv) used
`--streams 64 --size 1024 --rounds 1024 --timing-only` with the same
worker count and releases. All 1,048,576 exchanges were verified.
Instructions fell from 216,205 to 184,520 and combined switches from
1.050 to 0.919 in the medians. Both fell in all eight pairs. Relay
switches still rose in seven pairs (median 0.492 to 0.559), while
exit switches fell in eight (0.559 to 0.365). Throughput rose from
26,266 to 28,479 exchanges/s, p50 fell from 1.385 to 1.300 ms and p99
rose from 2.056 to 2.107 ms. Both round count and memory sampling
changed, so this repeat cannot establish the cause of the difference.

All four targets remain open. For 64 streams a 5× result requires
about 43,570 instructions and 0.228 switches per exchange, 1,198 KiB
open heap and 108.8 KiB stack. The relay alone exceeds each budget.
The next switch investigation should separate relay reads, writes
and task wakeups at fixed round count, varying only memory sampling.

### Separating relay, exit and sampling effects

[Eight complete blocks](auth-resource-matrix.csv) cross the clean
`1b1c6975b` and compact history releases independently for each server.
The third factor switches just the pre-client heap and stack probe on or
off. The two surrounding gauge checks and 450 ms wait remain in both
cases. Time spent running the probe itself is extra startup time. Both
cases still measure open and post-close memory outside timed traffic.
Every combination occupies each position once. Consecutive block pairs
reverse order. Keep the baseline MCP fixture fixed and start a fresh
Redis, TLS endpoints and clients for every trial. Other builds were
active on this shared Mac.

```sh
# Python with the echo workload dependencies on macOS
mbx reserve --cpus 2 -- python3 -IB scripts/auth_resource_matrix.py \
  "$base" "$history" --rounds 512 --blocks 8 > matrix.csv
python3 -IB -m unittest discover -s scripts -p 'test_*auth_resource*.py'
```

The driver checks each run for one worker, 64 streams, 1,024 bytes
per request, default transports, matching stack totals and 32,768
completed exchanges. The standard fixture checks every reply, session
and socket counts and empty replay and queue gauges. The 64 runs
verified 2,097,152 timed exchanges. Flags in the CSV are 0 for the
baseline or absent probe and 1 for the candidate or present probe.

| Relay | Exit | Ready probe | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| base | base | off | 222,204 | 1.469 | 5,999 | 544 | 17,698 | 1.88 | 4.79 |
| base | base | on | 220,767 | 1.473 | 6,004 | 544 | 16,202 | 1.90 | 6.12 |
| base | history | off | 206,086 | 1.242 | 4,935 | 384 | 18,692 | 1.79 | 4.47 |
| base | history | on | 205,827 | 1.228 | 4,937 | 384 | 18,418 | 1.86 | 5.10 |
| history | base | off | 198,918 | 1.615 | 3,937 | 480 | 17,590 | 1.85 | 5.22 |
| history | base | on | 195,488 | 1.586 | 3,931 | 480 | 16,301 | 1.92 | 6.00 |
| history | history | off | 185,422 | 1.342 | 2,865 | 320 | 19,527 | 1.75 | 4.19 |
| history | history | on | 183,890 | 1.316 | 2,867 | 320 | 17,868 | 1.87 | 5.01 |

For each factor, hold the other two and the block fixed. Take the
median of the 32 individual differences (1 minus 0), summing servers
before normalization. These are paired differences, so they need not
equal differences between the table medians.

- Enabling the ready probe changed switches by −0.010 per exchange,
  with 17 decreases. Relay switches fell in 16 comparisons. The probe
  alone does not explain the earlier increase.
- Updating the exit reduced combined switches by 0.256 per exchange
  (30 decreases) and exit switches by 0.219 (32 decreases).
  Open heap fell by 1,067 KiB and stack by 160 KiB.
- Updating the relay saved 22,719 instructions per exchange, 2,069 KiB
  live heap and 64 KiB stack. All three fell in every comparison. But
  combined switches rose by 0.115 per exchange and the relay made
  0.265 more Unix calls per exchange, with more calls in 30 comparisons.
  These process counters do not identify the calls or distinguish
  voluntary and involuntary switches. Check the relay I/O scheduling
  policy separately before attributing the change to a particular edit.

#### How often the relay polls for I/O

[First screen](relay-poll-resource-samples.csv) uses a temporary relay
build with a configurable event interval on the current-thread path.
In the isolated history snapshot replace the single-worker return in
`crates/tunnel-relay/src/threads.rs` with this probe, leaving the other
runtime builder untouched.

```rust
let mut builder = Builder::new_current_thread();
if let Ok(interval) = env::var("PROFILE_EVENT_INTERVAL") {
    builder.event_interval(interval.parse().unwrap());
}
return builder.enable_all().build();
```

Use the same locked release build command as for compact history,
keeping that exit and fixture unchanged. Run the same relay binary
under `mbx reserve --cpus 2 --` for all settings, including the pinned
Tokio 1.55.1 current-thread default of 61. In four blocks set
`PROFILE_EVENT_INTERVAL` in order (61, 15, 255, 127), (127, 255, 15, 61),
(15, 127, 61, 255), (255, 61, 127, 15). In each block run all settings
with 64 streams first, then 32. Use `TOKIO_WORKER_THREADS=1` and
`scripts/auth_resource_profile.py` with `--timing-only`, 1,024 rounds
at 1 KiB and 512 rounds at 16 KiB. This verified 1,310,720 exchanges.

| Streams | Polls | Instructions/exchange | Switches/exchange | Unix calls/exchange | Exchanges/s | p50 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | 61 | 183,507 | 1.335 | 5.014 | 17,375 | 1.88 | 4.46 |
| 64 | 15 | 185,561 | 1.340 | 5.189 | 19,608 | 1.78 | 4.31 |
| 64 | 127 | 183,515 | 1.301 | 5.161 | 20,871 | 1.73 | 3.39 |
| 64 | 255 | 183,355 | 1.322 | 5.096 | 20,535 | 1.76 | 3.13 |
| 32 | 61 | 702,195 | 1.399 | 14.203 | 9,505 | 1.48 | 6.10 |
| 32 | 15 | 702,310 | 1.064 | 14.418 | 11,529 | 1.39 | 2.96 |
| 32 | 127 | 701,475 | 0.971 | 14.343 | 12,505 | 1.30 | 2.92 |
| 32 | 255 | 700,670 | 1.200 | 14.145 | 9,742 | 1.48 | 4.30 |

At 127, total switches fell versus 61 in all four large-message
comparisons and three of four small-message comparisons. Neither
instruction counts nor Unix calls showed a comparable reduction.
The variable exists only in the experimental binary.

[Repeat with eight pairs](relay-poll-resource-repeat.csv) alternated
61 and 127, with 127 first on even pairs. Use the same binary and
timing-only method. Start with 32 × 16,384 and 64 × 1,024 at 1,024
rounds each, followed by 1 × 1,024 at 4,096 rounds. Move the first
workload to the end after each pair. A separate integration suite
was active on the host. All 1,638,400 timed exchanges were checked.

| Streams | Polls | Instructions/exchange | Switches/exchange | Unix calls/exchange | Exchanges/s | p50 ms | p99 ms |
|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | 61 | 182,865 | 1.287 | 5.046 | 19,277 | 1.770 | 3.906 |
| 64 | 127 | 181,728 | 1.326 | 4.967 | 18,309 | 1.817 | 5.033 |
| 32 | 61 | 700,192 | 1.387 | 13.942 | 10,366 | 1.566 | 3.898 |
| 32 | 127 | 700,660 | 1.572 | 13.803 | 9,379 | 1.578 | 5.571 |
| 1 | 61 | 464,535 | 9.188 | 17.094 | 3,722 | 0.169 | 0.533 |
| 1 | 127 | 469,906 | 9.306 | 17.034 | 2,747 | 0.268 | 1.007 |

The switch gain did not repeat. At 127, 64-stream throughput fell
and p99 rose in all eight pairs despite fewer Unix calls in seven.
Large-message switches fell in just two of eight pairs. Keep the
existing Tokio default. The experiment was removed from the isolated
source. No change to production scheduling was made.

#### Small-message stack samples after compact history

Repeat the earlier CPU sampling method, using the clean and compact
history binaries with 64 streams, 1,024 bytes, 4,096 rounds and
`--timing-only`. At the first counter read start
`sample PID 6 2 -file OUTPUT` for each process. Both runs lasted over
12 seconds and verified a combined 524,288 timed exchanges. Selected
leaf counts from the first six seconds, including blocked threads,
are below. Scheduling differs across runs, so these are for locating
hot functions and cannot measure syscall or instruction reductions.

| Build | Server | kevent | writev | recvfrom | memmove | LiveStreams::totals |
|---|---|---:|---:|---:|---:|---:|
| base | relay | 1,031 | 264 | 146 | 26 | — |
| history | relay | 982 | 258 | 233 | 24 | — |
| base | exit | 1,372 | 48 | 33 | 20 | 15 |
| history | exit | 1,605 | 58 | 33 | 11 | 7 |

The exit repeatedly asks for aggregate capacity and status in
`m2_runtime/data_io.rs` and `session_loop.rs`. Each query reads up
to four recently modified streams from the map, even if the actor
has only changed one since the last query.

### Exit stream accounting

`LiveStreams` now keeps the last inserted or mutably borrowed stream
out of the settled totals. Asking for another mutable stream ends the
previous borrow, so it is safe to add the previous stream back then.
Queries only look up that one stream. The old four-ID vector and one
extra map lookup on a change of stream are gone. Debug builds still
check every answer against a complete recount. The isolated exit-core
library suite passed 612 tests, including an absent lookup followed by
replacement and removal.

[First comparison](stream-totals-resource-samples.csv) uses the compact
history relay and MCP fixture throughout. Change only the exit binary.
Use the same locked release build, the standard one-worker
`--timing-only` protocol and the eight-pair workload rotation from the
polling repeat, with the old exit first in odd pairs.
[Second comparison](stream-totals-resource-repeat.csv) starts with the
new exit, rotates workloads starting with one stream then 64 then 32,
uses six pairs, and increases the single-stream run to 16,384 rounds.
Together they verified 3,014,656 timed exchanges.

| Series | Streams | Exit | Exit instructions/exchange | Combined instructions/exchange | Combined switches/exchange | Exchanges/s | p50 ms | p99 ms |
|---|---:|---|---:|---:|---:|---:|---:|---:|
| First | 64 | history | 60,173 | 183,615 | 1.368 | 16,641 | 1.92 | 5.72 |
| First | 64 | one-stream | 57,581 | 180,112 | 1.355 | 20,030 | 1.75 | 3.48 |
| First | 32 | history | 250,092 | 699,304 | 1.326 | 10,775 | 1.42 | 4.32 |
| First | 32 | one-stream | 245,858 | 694,388 | 1.193 | 10,877 | 1.33 | 4.66 |
| First | 1 | history | 208,964 | 462,542 | 9.066 | 4,016 | 0.16 | 0.46 |
| First | 1 | one-stream | 211,049 | 465,951 | 9.419 | 3,529 | 0.18 | 0.60 |
| Repeat | 64 | history | 60,639 | 185,836 | 1.408 | 19,989 | 1.77 | 3.88 |
| Repeat | 64 | one-stream | 55,376 | 180,427 | 1.389 | 17,999 | 1.82 | 5.53 |
| Repeat | 32 | history | 248,340 | 702,869 | 1.631 | 9,945 | 1.57 | 4.50 |
| Repeat | 32 | one-stream | 244,347 | 699,480 | 1.639 | 9,190 | 1.60 | 5.01 |
| Repeat | 1 | history | 212,323 | 469,836 | 9.445 | 3,086 | 0.18 | 0.86 |
| Repeat | 1 | one-stream | 211,718 | 468,661 | 9.407 | 3,333 | 0.18 | 0.73 |

Exit instructions fell in 27 of 28 concurrent pairs and combined
instructions in 25. The first single-stream slowdown did not repeat.
The 64-stream repeat lost about 10% median throughput after the first
series gained about 20%. These shared-host timings do not establish a
latency, throughput or switch improvement. Retain the change for lower
instruction counts on concurrent traffic.

The isolated snapshot with the accounting change passed formatting,
strict workspace Clippy and all 6,695 non-ignored workspace tests
(417 ignored). The 42 Redis tests also passed. M1 exercised five
clients, 22 echoes, four authorization rejections and 2 ms revocation.
Accelerated M2 delivered 1,240 records. Seven faults produced four
recoveries and three ended sessions. The three 300-second rotations
delivered 113,626 records. Both rotation tests had matching counts
and zero replayed frames. The harness logged one accelerated and four
default proxy resets. The working copies of the three stream accounting
and test files, the protocol sequence file and the exit library and
supervisor matched the snapshot after verification.

#### Direct comparison through exit stream accounting

[Four alternating pairs per workload](combined-totals-resource-samples.csv)
repeat the combined compact history procedure with the clean
`1b1c6975b` release and `totals` (history relay, updated exit). This
series verified 393,216 timed exchanges. Compare the matched samples
with

```sh
python3 -IB scripts/compare_auth_resources.py docs/combined-totals-resource-samples.csv \
  base totals --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Stack KiB | Exchanges/s | p50 ms | p99 ms |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| 32 × 16,384 | base | 787,687 | 2.034 | 5,888 | 544 | 2,261 | 1.909 | 81.460 |
| 32 × 16,384 | totals | 674,304 | 0.872 | 2,258 | 320 | 14,660 | 1.087 | 1.908 |
| 64 × 1,024 | base | 214,330 | 1.145 | 5,992 | 544 | 24,496 | 1.471 | 2.323 |
| 64 × 1,024 | totals | 178,927 | 1.206 | 2,861 | 320 | 24,114 | 1.529 | 2.546 |

Instructions, open heap and stack fell in all eight pairs. Reductions
were 1.17×, 2.61× and 1.70× for 32 streams and 1.20×, 2.09× and
1.70× for 64. Switches fell 2.33× at 32 streams but **increased by
5.3%** at 64, with every small-message pair worse. Relay switches per
small exchange rose from 0.552 to 0.709 while exit switches fell from
0.593 to 0.497. Large-message throughput rose 6.48×, but small-message
throughput fell 1.6%. The four resource targets remain open.
Prioritize measuring how many frames each carrier write handles and
how often a relay read waits for more bytes. The interval experiment
did not establish a safe tuning shortcut.

### Carrier flushes and pending reads

The [54 timing runs](carrier-batch-resource-samples.csv) checked
1,548,288 exchanges with the totals exit and a temporary instrumented
copy of its relay. Each run used a fresh authenticated fixture, one
worker, eight warm-up rounds and `--timing-only`. Rotate the workloads
left by one each block, starting with 64 × 1 KiB × 1,024 rounds,
32 × 16 KiB × 512 and 1 × 1 KiB × 4,096. The six blocks use all six
permutations of the three modes. See the position column for order.

To repeat the probe, count frames fed and successful flushes in the
WebSocket branch of `write_batch` with relaxed atomics, along with
singleton and below-16-KiB batches. Count ready and pending polls in
`DeviceSocket::poll_next` and the consumer stream's socket read.
Count `ready_frame` lookahead separately as a subset of device polls.
Expose the counters as temporary metric gauges. Subtract the readings
at the two settled stream checks around traffic, including the final
settling delay. Require exactly one ready consumer read per checked
exchange. A pending poll can resume without a kernel switch. A flush
can write multiple records or share a system call.

On the first empty queue read below the byte threshold, **now** flushes
immediately. **single** yields once if only one frame has been fed.
**empty** yields once regardless of frame count. After a yield retry
the queue, counting additional frames in that batch as extra. Keep
all existing charge, barrier and close checks. Use the same instrumented
release for all modes. Values below are medians except the last column,
which sums counts across the six runs of each mode.

| Streams | Mode | Frames/flush | Device pending/exchange | Switches/exchange | Exchanges/s | p50 ms | p99 ms | Extra frames / yields |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 64 | now | 5.50 | 1.06 | 1.212 | 16,295 | 1.91 | 7.06 | — |
| 64 | single | 5.14 | 1.11 | 1.320 | 20,394 | 1.68 | 3.90 | 0 / 42,806 |
| 64 | empty | 5.08 | 0.95 | 1.242 | 16,358 | 1.91 | 7.51 | 5 / 152,781 |
| 32 | now | 1.96 | 1.86 | 1.716 | 6,284 | 2.13 | 12.10 | — |
| 32 | single | 1.98 | 1.81 | 1.495 | 7,299 | 1.87 | 11.07 | 271 / 2,593 |
| 32 | empty | 2.04 | 1.70 | 1.729 | 7,469 | 2.13 | 9.26 | 4,335 / 14,478 |
| 1 | now | 1.01 | 5.68 | 8.930 | 4,390 | 0.14 | 0.52 | — |
| 1 | single | 1.01 | 5.68 | 11.978 | 2,056 | 0.32 | 1.92 | 0 / 48,762 |
| 1 | empty | 1.01 | 5.68 | 11.561 | 2,630 | 0.23 | 1.10 | 0 / 49,152 |

At 64 streams each mode sent 792,576 frames for 393,216 exchanges.
At 32 streams each sent 221,184 for 98,304. These totals fit one DATA,
one ACK and one credit update per 64 KiB of delivered bytes, counting
DATA and ACK per exchange. The probe did not distinguish frame kinds.
The consumer read returned pending almost exactly once per exchange.
Neither yield reliably improved both workloads and both hurt lone
streams. Keep immediate flushes. No counters or yields were retained
in the servers.

#### Measuring which ready ACKs can be coalesced

The earlier flush probe could not distinguish ACKs from other frames.
The [carrier occupancy experiment](experiments/carrier-ack-occupancy.patch)
counts batches, nonempty queues behind ACK heads, prefetched items,
decoded ACK candidates and ACKs actually superseded. It tries
adjacent cumulative ACKs in the same stream, epoch, generation and
queue budget. Other frames and rotation barriers preserve FIFO order.
The byte bound counts discarded ACKs so a producer cannot extend the
lookahead by refilling the queue. The instrumented build at
`146843b7a` passed all 12 focused batch tests on arm64 macOS. The
three-ACK fixture observed one batch with an ACK head and a nonempty
queue, two prefetched ACK candidates and two superseded ACKs. It also
verified that the remaining frame stayed charged until the write
was dropped. These counters establish which frames the probe
discarded. Measure kernel switches separately.

Apply the diagnostic patch to `146843b7a` and build only the relay
through MBX. Use the pinned exit and MCP fixture from the same release.
Use the [occupancy runner](experiments/carrier-ack-occupancy.py) with
the patched fixture scripts and the three pinned binaries:

```sh
python3 -IB docs/experiments/carrier-ack-occupancy.py PATCHED_SCRIPTS PINNED_BINARIES
```

Each fresh fixture runs one worker per server, 512 rounds and its
own Redis instance. The runner verifies every response and checks the
stream, device socket and empty queue gauges. It captures only tagged
counters after the relay closes and rejects missing, duplicate or
inconsistent reports. The parser passed 11 standalone cases. The
instrumented release also built at `2e0aef37d`, where all 12 focused
batch tests passed again. The [binary hashes and host details](evidence/mesh/carrier-ack-occupancy/host.txt)
pin the executable set for the [two live samples](evidence/mesh/carrier-ack-occupancy/samples.jsonl).

| Streams × payload | Verified exchanges | Data writer batches | ACK heads with a queued item | ACK candidates | Superseded |
| --- | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 16,384 | 17,924 | 3,521 | 2,248 | 1 |
| 64 × 1 KiB | 32,768 | 12,602 | 2,161 | 1,740 | 1 |

The probe superseded one ACK per 16,384 and 32,768 exchanges. ACK heads with a queued item accounted for 19.6% and 17.1% of all
data writer batches. The counters
include startup and teardown. The observed removals do not justify
adding an ACK lookahead to the production writer. This probe collected
no instructions, switch or time samples.

### Live allocation sites after stream accounting

Repeat the totals comparison once for each workload with 512 rounds.
For attribution only set `MallocStackLogging=1` on both servers and
run `malloc_history PID -forkCorpse -noContent -ignoreThreads -callTree`
immediately before each ready and open memory snapshot. Inspect leaf
allocations with the listed callers, grouping split stacks at the same
site. Exclude VM regions and avoid adding inclusive parent sizes.
The two runs verified 49,152 exchanges. Selected approximate open
sizes in KiB follow.

| Site | 32 × 16 KiB | 64 × 1 KiB |
|---|---:|---:|
| Relay rustls deframer, one read buffer per consumer | 160 | 320 |
| Relay receive history | 80 | 160 |
| Exit receive history | 80 | 160 |
| Exit live stream inserts | 32 | 64 |
| Exit open responses | 20 | 40 |
| Tokio event arrays, both processes | 96 | 96 |

Each history allocation occupied about 2.5 KiB including allocator
rounding. Some allocations lacked stacks. Logging also changed the
observed heap totals. Use only the separate uninstrumented comparisons
for progress against the four targets.

### Size-optimized release and touched stack

The [size optimization comparison](opts-resource-samples.csv) used
four alternating pairs per workload, one worker per server and 512
rounds. The control used the stream accounting release binaries. The
experimental build optimized the four relay and exit crates for size.
Both builds verified 393,216 exchanges in total.

All 16 runs reported 176 KiB of touched stack on the relay and 144 KiB
on the exit. Both values were already present before the consumer
streams opened and stayed flat after they closed. The relay's main
thread alone accounted for 160 KiB. Size optimization gained zero
pages against the combined 108.8 KiB target. Median instructions rose
0.35% on the 32-stream case and 0.55% on the 64-stream case, with
instructions falling in one of four pairs in each case. Switches fell
in only two of four pairs per case. The release profile was kept.

### Relay and exit worker crossover

Use the stream accounting release throughout. For each server, wrap
its executable with a shell script that sets `TOKIO_WORKER_THREADS`
and then `exec`s the real binary with the original arguments. Leave
the MCP fixture and profiling client unchanged. A value of 1 selects
Tokio's current-thread runtime in both servers. A value of 2 selects
the multi-thread runtime with two workers.

Run 64 × 1,024 and 32 × 16,384 with 512 rounds, alternating which
workload goes first. Use `--stack-details --after-close` and the
standard fixture and drain checks. The four block orders are
`11 21 22 12`, `21 12 11 22`, `12 22 21 11` and `22 11 12 21`.
The first digit in each setting is the relay's worker count.

The [32 trials](worker-resource-samples.csv) verified 786,432 exchanges.
These medians sum the two servers in each run before aggregation.
Other builds were active on the Mac during part of the crossover.

| Streams | Relay workers | Exit workers | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---:|---:|---:|---:|---:|---:|---:|
| 32 | 1 | 1 | 695,988 | 1.274 | 2,267 | 320 |
| 32 | 2 | 1 | 718,104 | 2.698 | 2,287 | 592 |
| 32 | 1 | 2 | 715,222 | 2.865 | 2,279 | 384 |
| 32 | 2 | 2 | 740,202 | 3.888 | 2,296 | 656 |
| 64 | 1 | 1 | 175,575 | 1.427 | 2,872 | 320 |
| 64 | 2 | 1 | 198,569 | 1.776 | 2,890 | 592 |
| 64 | 1 | 2 | 183,326 | 1.849 | 2,876 | 384 |
| 64 | 2 | 2 | 212,369 | 2.453 | 2,894 | 656 |

Against one worker on each server, increasing either setting or both
increased switches in all 24 comparisons within a workload and block.
Instructions increased in 23 of 24. Two relay workers added 272 KiB of
touched stack, and two exit workers added 64 KiB. The original switch
regression was measured with one worker on both builds, so this
crossover does not account for it. Keep the one-worker baseline for
the fivefold check. Keep the CLI defaults.

### Relay startup before device connection

Start three fresh fixtures per release with one worker configured on
both sides. On the relay, take the first heap and stack snapshot after
the listening marker and a metrics scrape reporting zero device
sessions and sockets. Start the device only after that snapshot.
After the first authenticated canary succeeds and its stream closes,
check for two device sockets, no consumer streams and empty queues
and replay buffers. Then sample the relay and exit.

| Build | Relay listening stack KiB | Relay with device stack KiB | Exit ready stack KiB | Relay listening heap KiB | Combined ready heap KiB |
|---|---:|---:|---:|---:|---:|
| Clean 1b1c6975b | 176 | 224 | 304 | 1,404 | 2,026 |
| Stream accounting release | 128 | 176 | 144 | 898 | 1,488 |

Every stack snapshot agreed within its build and phase. Both relays
touched another 48 KiB on the main thread between the listening and
device-ready snapshots. The observations bracket the device handshake
and first canary, so they leave the split between those operations
unresolved. The updated relay by itself already exceeds the 108.8 KiB
combined stack target at the listening marker. Combined ready heap also
exceeds both live-heap budgets before benchmark streams open. Consumer
stream allocation changes alone cannot close either gap.

#### Split startup at the first Redis TLS handshake

Use a fresh disposable fixture for each repetition. After
provisioning, stop only the fixture's Redis TLS forwarder with
`SIGSTOP`. Start the relay without waiting for listener readiness
and require an established TCP connection from the relay to the
forwarder's port. Sample dirty and swapped stack pages with
`vmmap -wide -pages -forkCorpse PID` while the forwarder cannot
complete the handshake. Resume it with `SIGCONT` even on error.
Repeat the sample at the listening marker and after the first
authenticated canary and stream drain. Use one configured worker
per server and three fresh fixtures per build. This is a stack
attribution probe separate from timing.

| Relay release | Redis TLS pending | Listening, no device | Authenticated readiness |
|---|---:|---:|---:|
| Clean 1b1c6975b | 144 KiB | 176 KiB | 224 KiB |
| Stream accounting release | 96 KiB | 128 KiB | 176 KiB |

All three repeats agreed within each build and phase. From the
blocked handshake to listening, each build touched another two
16 KiB pages. From listening to authenticated readiness, each
touched another three. The first snapshot includes setup before
the Redis connection, along with outbound TLS initialization.
It does not isolate which call first touched those pages.

#### Split startup before configuration parsing

After provisioning the disposable fixture, temporarily replace
its relay configuration with a private FIFO. Start the relay
and wait until a nonblocking open of the FIFO for writing
succeeds. Hold the writer open without sending bytes, then take
the first `vmmap` snapshot. Send the original configuration,
close the writer and restore the original file. Snapshot again
at the listening marker and after the authenticated canary drains.
Use three fresh fixtures per release with one configured worker.

| Relay release | Waiting on configuration read | Listening, no device | Authenticated readiness |
|---|---:|---:|---:|
| Clean 1b1c6975b | 96 KiB | 176 KiB | 224 KiB |
| Stream accounting release | 64 KiB | 128 KiB | 176 KiB |

The three repetitions for each release agreed at every stage.
In the separate Redis probe the updated relay touched 96 KiB
before its first handshake could finish. Together these probes
place four touched pages on the main thread before configuration
parsing and another two by the pending Redis handshake.

### Live allocations during relay startup

Repeat the stream accounting release's listening and authenticated
readiness snapshots with allocator stack logging enabled. Capture
`malloc_history -forkCorpse -noContent -ignoreThreads -callTree` at
each point. Inspect individual allocation leaves and their callers.
The traces identify a 32 KiB Tokio event allocation in each process,
a 32 KiB tracing registry allocation and a 20 KiB main future allocation
in the listening relay, and Redis TLS read buffers of 24 and 32 KiB.
The dependency's process-wide entropy initialization accounted for a
144 KiB allocation in each process. The allocator did not report stacks
for all blocks. These instrumented traces are for attribution.

Four alternating pairs used the same release with the relay's
`RUST_LOG` set to `warn` or `off`, one worker per server, and no
allocator stack logging. Only the relay's filter was varied. The
listening heap difference ranged from −128 to +64 bytes and the
authenticated ready heap difference ranged from −64 to +128 bytes
for `off` relative to `warn`. Touched stack was identical at each
phase in all pairs. Filtering events alone leaves the startup memory
cost essentially unchanged.

### Separating the relay's serving command

Two locked release builds used the same isolated source snapshot
and one worker per server. The experimental relay selected
`serve --config PATH` before constructing the future for administrative
commands. Both builds kept the same exit and MCP fixture binaries.
The two relays returned identical exit statuses, stdout and stderr
for nine CLI cases covering help placement, missing configuration,
an unknown command and version output.

The [12 runs](relay-startup-resource-samples.csv) verified 294,912
exchanges. Use three alternating pairs per workload, 512 rounds and
the usual ready, open and closed snapshots. Also take a relay snapshot
after the listening marker and before the device starts. The estimated
`main_task` machine-code frame shrank from 17,424 to 10,992 bytes.
Listening heap fell by 7.9–8.1 KiB in all six pairs. At the listening
snapshot the relay still touched 128 KiB of stack. At readiness,
under load and after close it still touched 176 KiB.

| Workload | Combined instructions/exchange | Combined switches/exchange | Combined open heap | Combined touched stack |
|---|---:|---:|---:|---:|
| 32 streams, 16 KiB | 695,067 → 700,102 | 1.122 → 1.926 | 2,263 → 2,254 KiB | 320 → 320 KiB |
| 64 streams, 1 KiB | 184,441 → 186,351 | 1.432 → 1.615 | 2,867 → 2,847 KiB | 320 → 320 KiB |

Instructions and switches increased in five of six pairs. Other
builds were active during part of the comparison, and the trials do
not isolate the cause of the switch difference. The relay command
split was discarded. There is no change to the fivefold baseline.

### Bounded client windows

Use the stream accounting release and one worker on each server.
[The probe](../scripts/auth_resource_window.py) runs group sizes 1,
2, 4 and 8 with separate send and receive tasks on each stream.
Each group drains before the next begins. A streaming receiver
checks complete records and rejects extra, missing or reordered
bytes. The 32 timing trials verified 786,432 exchanges. The
[samples](auth-window-resource-samples.csv) exclude warm-up and
memory probes from timing. To repeat, set `TOKIO_WORKER_THREADS=1`
and run the probe with the binary directory and each pair number
from 1 through 4.

| Streams × bytes | Client window | Instructions/exchange | Switches/exchange | Unix calls/exchange |
|---|---:|---:|---:|---:|
| 32 × 16,384 | 1 | 732,264 | 1.986 | 17.824 |
| 32 × 16,384 | 2 | 650,921 | 0.748 | 12.041 |
| 32 × 16,384 | 4 | 633,046 | 0.701 | 10.423 |
| 32 × 16,384 | 8 | 627,349 | 0.865 | 9.664 |
| 64 × 1,024 | 1 | 217,102 | 1.911 | 7.186 |
| 64 × 1,024 | 2 | 174,561 | 1.016 | 4.957 |
| 64 × 1,024 | 4 | 161,617 | 0.708 | 4.443 |
| 64 × 1,024 | 8 | 155,236 | 0.667 | 4.132 |

A wider client window reduced switches up to 2.84× at 32 streams
and 2.86× at 64. Instructions fell up to 1.17× and 1.40×
respectively. This is sensitivity to offered load on the same binaries.
The one-outstanding-request benchmark below remains the acceptance
workload. The probe does not measure heap or stack.

### Measuring idle exit replay

The relay's settled queue and replay counters do not cover the exit's
replay store. [The idle replay probe](../scripts/auth_resource_idle_replay.py)
queries the exit supervisor separately
with `tunnel-exit-node status --config PATH --json` and extract
`result.session.replay_frames`, `replay_bytes` and `queue_bytes`.
On a fresh fixture for each workload, sample readiness, open the
authenticated streams and verify one reply per stream. Sample after
450 ms, again after a further two seconds of client inactivity, and
again after verifying another reply per stream. Close all consumers
and confirm the fixture drains. Keep these status queries out of
performance trials because they wake the exit.

The stream accounting release reported zero queued bytes and zero
exit replay at all five points on both workloads. The isolated ACK
candidate will be compared against a fresh control using the same
probe. It can retain the last reply until a subsequent frame
acknowledges it, so open heap alone cannot distinguish that cost
from changes to buffering or allocation overhead.

The prototype is a performance experiment. Before retaining any form
of ACK deferral, verify that an idle stream releases replay without
another request and that a pending cumulative ACK can still be sent
at a rotation or recovery boundary. A guard on new deferrals during
rotation does not discharge an ACK withheld before rotation began.

The first prototype required the rotation runtime to be absent.
Steady M2 sessions retain it even with no active rotation attempt.
Both builds reported zero exit replay at all five checkpoints,
including after two seconds idle. Those 393,216 verified exchanges
are excluded from the ACK optimization comparison because the new
path was not exercised. The corrected guard checks the active phase
and excludes pending recovery, active recovery and rotation attempts.
Measure idle replay before timing to establish that the path is live.

The [corrected prototype's exit counters](ack-idle-replay-samples.csv)
showed 525,088 replay bytes at 32 streams and 67,136 at 64 after
the first responses settled. The same counts persisted through
two seconds of client inactivity and after the next completed
request on every stream. Both runs returned to zero after close.
The matched control reported zero at those checkpoints. The
standalone ACK replacement must address this idle cost before
it can be retained.

Four alternating pairs per workload verified 393,216 responses on
the [corrected build](ack-piggyback-resource-samples.csv). Only the
relay changed. The exit, fixture, one-worker settings, payload sizes,
warm-up and 512 timed rounds were identical. Use `--stack-details
--after-close` for the measurements.

| Streams × bytes | Build | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---|---:|---:|---:|---:|
| 32 × 16,384 | Control | 681,512 | 0.885 | 2,260 | 320 |
| 32 × 16,384 | Piggyback | 670,758 | 0.788 | 2,896 | 320 |
| 64 × 1,024 | Control | 178,304 | 1.243 | 2,865 | 320 |
| 64 × 1,024 | Piggyback | 170,598 | 1.149 | 2,932 | 320 |

Instructions fell in all eight pairs. Switches fell in all four
large-message pairs and two of four small-message pairs. Median
open heap rose 28.1% and 2.4% respectively, and stack stayed flat.
The prototype was discarded. A bounded retry schedule could reduce
idle retention, but these results only establish the tradeoff with
indefinite deferral between records.

### CPU sampling after the ACK comparison

Sample the matched control in two fresh authenticated fixtures. Start
`sample PID 4 2 -file OUTPUT` for both servers at the first counter
read after eight warm-up rounds. Use 4,096 rounds for 64 streams
with 1 KiB and 3,072 for 32 streams with 16 KiB. Both streams of
samples finished within their workload's timed interval. The runs
verified 360,448 exchanges. Sampling can affect scheduling, so
use these runs for call-path attribution.

| Workload | Process | Event wait | Write leaves | Read leaves | Copy leaves |
|---|---|---:|---:|---:|---:|
| 32 × 16,384 | Relay | 354 | 281 | 180 | 138 |
| 32 × 16,384 | Exit | 828 | 133 | 70 | 42 |
| 64 × 1,024 | Relay | 501 | 257 | 205 | 22 |
| 64 × 1,024 | Exit | 1,054 | 56 | 33 | 8 |

The collapsed stack summary omits leaves with fewer than five
samples. The full large-message relay tree attributes 21 copy leaves
to WebSocket frame formatting and eight to appending inbound bytes.
The large-message exit recorded three copy leaves directly under
echo record parsing. Sample counts identify paths worth testing.
They cannot estimate retired instructions saved by removing a copy.

To locate stack work in the same runs, join symbols from the sampled
call trees to fixed arm64 frame estimates from the exact executables.
The largest matched frames on the actor paths were 6,608 bytes in
the relay command dispatcher and 8,080 in the exit session loop.
The largest observed partial chains summed to 14,336 and 19,504
bytes respectively. The latter included 1,456 bytes in status
publication and 2,768 in the status watch update. The scan omits
small and dynamically allocated frames. These sums describe observed
hot-path frames and cannot explain the startup page counts by
themselves.

### Exit echo response allocation

The isolated exit variant writes the header, canary and body directly
into a new allocation when the received record lacks spare capacity.
The control may first move the input during reallocation and then
shift the body. Both reuse the allocation when there is enough space.
The variant passed 56 focused parser and stream tests, including
the case where a maximum canary needs a new allocation.

Four alternating pairs per workload verified 393,216 responses.
The relay and fixture stayed fixed. The [raw trials](exit-copy-resource-samples.csv)
use one worker, 512 rounds and `--stack-details --after-close`.

| Workload | Combined instructions/exchange | Combined switches/exchange | Combined open heap KiB | Combined stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 681,123 → 680,833 | 0.842 → 0.880 | 2,253 → 2,258 | 320 → 320 |
| 64 × 1 KiB | 180,509 → 178,749 | 1.153 → 1.075 | 2,857 → 2,852 | 320 → 320 |

Exit instructions fell in two of four large-message pairs and three
of four small-message pairs. Combined switches increased in three
large-message pairs. The direct allocation variant was discarded.

### Consumer TLS buffer experiment

The existing device-side unbuffered adapter uses the same rustls
TLS state machine and releases its I/O buffers when they empty.
An isolated consumer-side experiment selects that adapter at
`serve_with_http2_window`. It keeps the consumer's TLS configuration,
HTTP/2 receive window and router. It changes only the relay binary.
Measure both heap and touched stack because the adapter can read
into stack scratch instead of holding a heap buffer per socket.

After timing, use separate allocation-instrumented fixtures to
count retained rustls deframer blocks. Capture the relay's live
allocation tree at readiness and after 32 verified exchanges on
each of 64 open 1 KiB streams. Attribute the change within a
build to the open-stream phase before comparing the two builds.
Exclude these traces from the resource timing results.

The [16 matched runs](consumer-buffer-resource-samples.csv) verified
393,216 authenticated exchanges with one worker per server. The
variant reduced median open heap by 130 KiB at 32 streams and by
254 KiB at 64. Touched stack rose from 320 to 336 KiB on both
workloads. At 32 streams, instructions fell 4.4% and switches fell
4.6%. At 64 streams, instructions rose 0.3% and switches rose 6.6%.

Separate allocation traces verified another 4,096 exchanges. At
64 streams, buffered rustls deframer allocations grew by 264 KiB
between readiness and open streams. With the unbuffered consumer
adapter they fell by 4 KiB over the same phase. This attributes
most of the observed heap reduction to deframer storage. The
allocation tracing runs are excluded from the performance comparison.

The adapter can deliver a complete authenticated record that
precedes a malformed record in the same socket read. The buffered
adapter can report the error before delivering that prefix. Verify
consumer authorization, terminal/error behavior and HTTP/2 alongside
the echo workload before retaining any consumer-side change.

The original consumer variant remains experimental. The follow-up
keeps one read scratch buffer per worker and borrows it only for
a synchronous poll. Nested reads get a separate buffer.

The [16 worker-local scratch trials](consumer-scratch-resource-samples.csv)
verified 393,216 exchanges. The matched control uses the buffered
consumer adapter. Median combined measurements follow.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 680,101 → 650,195 | 0.888 → 0.916 | 2,256 → 2,154 | 320 → 320 |
| 64 × 1 KiB | 179,313 → 179,659 | 1.192 → 1.335 | 2,855 → 2,626 | 320 → 320 |

The worker-local buffer removed the extra stack page and every pair
still saved heap. Relay Unix calls fell in all four large-message pairs
with a 40.9% median reduction, but combined switches rose at both
median workloads. At 64 streams, switches rose in three of four pairs.
The worker-local variant stays out of production pending a way to
preserve its heap savings without increasing switches.

#### Adaptive buffered reads on 146843b7a

This [rustls 0.23.49 patch](experiments/rustls-0.23.49-adaptive-deframer.patch)
preserves buffered record processing. It starts steady-state reads at
1,536 bytes, grows the buffer using the existing record-header parser
when it needs more capacity, and releases excess empty storage on
`WouldBlock`. Handshake reads and record size limits are unchanged.
The patched rustls library passed 263 tests.

The [16 authenticated release runs](buffered-tls-resource-samples.csv)
vary only the relay binary. The control is `146843b7a`. The candidate
uses that same checkout with the local rustls override, and uses the
control's exit and MCP fixture binaries. Four alternating pairs on
each workload verified all 393,216 exchanges, with one worker per
server and an MBX reservation of two CPUs. The one-minute host load
fell from 37.75 to 3.22 during the comparison.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 666,360 → 646,914 | 0.782 → 0.778 | 2,538 → 2,381 | 240 → 240 | 16,840 → 17,206 | 1.95 → 2.07 |
| 64 × 1 KiB | 177,479 → 176,912 | 0.969 → 0.973 | 3,144 → 2,900 | 240 → 240 | 29,008 → 28,615 | 2.16 → 2.26 |

Open heap fell in every pair, with median savings of 6.2% at 32 streams
and 7.8% at 64. Instructions fell in all four 32-stream pairs, with a
2.9% median reduction. Switches were within 0.5% in both workloads, and
the touched stack was 240 KiB in every run. Median p99 latency rose on
both workloads. The patch remains experimental pending a repeat on a
quiet host and full workspace and transport acceptance.

To reproduce, apply the patch to the unpacked rustls 0.23.49 package.
Use `146843b7a` for both relay builds. In the candidate worktree, set
`patch.crates-io.rustls.path` to the patched package directory, update
the candidate lockfile for the local source, and build through MBX.
Use the same pinned exit and MCP fixture for both arms and run
`scripts/auth_resource_pair.py CONTROL CANDIDATE --pairs 4`. The
same [resource checker](#checking-the-fivefold-goal) checks the complete
matrix against either a local control or the clean goal baseline.

#### Quiet-host repeat of adaptive TLS reads

The [16 repeat samples](buffered-tls-resource-repeat.csv) use the
same pinned control and candidate executables. Four alternating
pairs at each workload verified 393,216 exchanges. The
[host and hashes](buffered-tls-resource-repeat-host.txt) record the
physical Mac and load, from 2.64 to 3.38 during the two-CPU
reservation.

| Workload | Instructions/exchange | Kernel switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 668,783 → 646,193 | 0.811 → 0.784 | 2,536 → 2,383 | 240 → 240 | 16,027 → 17,216 | 2.17 → 1.89 |
| 64 × 1 KiB | 176,381 → 176,181 | 0.962 → 0.954 | 3,131 → 2,903 | 240 → 240 | 28,907 → 28,875 | 2.10 → 2.28 |

Open heap fell in every pair again. At 32 streams, instructions
fell in all four pairs and p99 improved in three. At 64 streams,
median p99 again rose, with increases in three pairs. The median
paired difference in Unix calls was −2.51 per exchange at 32
streams and +0.20 at 64. These counters do not identify socket
reads. A larger compact-read floor could fit more than one small
TLS record before another read. Compare it against both the
1,536-byte prototype and the published control before retention.
The full correctness and transport gates remain open.

#### Compare two compact TLS read floors

The [3 KiB variant](experiments/rustls-0.23.49-adaptive-deframer-3k.patch)
uses the same record-length validation, adaptive growth, and idle
shrink behavior. A new unit test reads two complete 1,105-byte
records in one call. All 264 rustls library tests passed using the
matching upstream fixtures.

Build the 3 KiB variant using the same steps as the 1,536-byte patch.
Use the same pinned exit and fixture executables in all three arms.
The [comparison runner](experiments/compare-tls-read-floors.py)
runs each release in each position twice at both workloads, with
one worker per server and 512 rounds.

```sh
PYTHONPATH=scripts python3 -B docs/experiments/compare-tls-read-floors.py \
  STOCK COMPACT_1536 COMPACT_3072 > tls-read-floors.csv
```

Filter the CSV to `stock` and either candidate before running
`scripts/compare_auth_resources.py` for that pair of builds. Use
`--pairs 6 --workers 1 --case 32 16384 512 --case 64 1024 512`.
The [36 physical Mac release runs](tls-read-floor-samples.csv)
verified all 884,736 exchanges. The [host record and binary
hashes](tls-read-floor-host.txt) identify the three pinned arms.
The two-CPU reservation used a host load of 4.65 at the start and
2.17 at the end.

| Workload | Read floor | Instructions/exchange | Kernel switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Stock | 666,815 | 0.784 | 2,542 | 240 | 16,705 | 2.03 |
| 32 × 16 KiB | 1.5 KiB | 645,094 | 0.766 | 2,384 | 240 | 17,413 | 1.69 |
| 32 × 16 KiB | 3 KiB | 647,123 | 0.773 | 2,450 | 240 | 17,263 | 1.70 |
| 64 × 1 KiB | Stock | 177,537 | 0.963 | 3,134 | 240 | 29,046 | 2.07 |
| 64 × 1 KiB | 1.5 KiB | 176,328 | 0.947 | 2,904 | 240 | 28,966 | 2.05 |
| 64 × 1 KiB | 3 KiB | 177,576 | 0.951 | 3,078 | 240 | 29,223 | 2.04 |

The 1.5 KiB floor lowered open heap in all six blocks at each
workload, by median reductions of 6.2% and 7.3%. At 32 streams
it also lowered instructions in all six blocks, by 3.3% at the
median. At 64 streams its p99 was lower than stock in four of
six blocks. Earlier comparisons saw higher median p99 with this
floor. At each workload the 3 KiB floor had a lower p99 than the
1.5 KiB floor in three of six blocks. Carry the 1.5 KiB floor
forward for correctness and dedicated latency qualification.
All three arms measured 240 KiB of touched stack. This comparison
uses stock `146843b7a` as its control. The clean-baseline gate
requires a separate matched comparison.

The relay accounts for the open-heap change. The medians below
come from the same runs and report each process separately. With
1.5 KiB the relay saves 76.6 KiB before consumer streams open and
160.0 or 233.2 KiB while they are open. Exit heap changes stay
within 3.8 KiB at every phase in this comparison.

| Workload | Read floor | Relay ready KiB | Relay open KiB | Relay drained KiB |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Stock | 1,262.5 | 1,832.2 | 1,498.7 |
| 32 × 16 KiB | 1.5 KiB | 1,185.9 | 1,672.2 | 1,421.5 |
| 32 × 16 KiB | 3 KiB | 1,205.4 | 1,741.2 | 1,439.5 |
| 64 × 1 KiB | Stock | 1,262.5 | 2,326.6 | 1,508.4 |
| 64 × 1 KiB | 1.5 KiB | 1,185.9 | 2,093.4 | 1,435.3 |
| 64 × 1 KiB | 3 KiB | 1,205.3 | 2,270.8 | 1,452.7 |

#### Workspace checks for the 1.5 KiB floor

The published 1.5 KiB patch applies to the checksum-pinned rustls
0.23.49 archive. A local source override on `64cbe0d48` passed
workspace formatting, strict locked Clippy across all targets, and
the locked workspace test suite on arm64 macOS. The suite reported
7,279 passed, zero failed, and 479 ignored across 308 test groups.
The isolated worktree changes only Cargo's local source override
and its lockfile source entry. M1 authenticated echo and Redis AOF
restart passed. Accelerated M2 passed all three rotations and all
seven fault cases. Default M2 passed three 300-second rotations
with 97,515 records emitted and received and zero replayed
frames. M7 passed the first 11 gates through online authority
publication. During the next Redis restart gate, Docker's container
launch and read-only engine requests stopped responding. The run
was stopped, and Docker Desktop was recovered with a forced stop
and restart after its graceful restart timed out. The pinned Redis
image ran successfully after recovery. The rerun passed the Redis
restart gate and the signed C243 recovery drill across three configured
relays. It passed the first 41 registered gates and stopped at the
transport gate. The restored UDP path opened an HTTP/3 request, whose
send half reported an application reset with code zero while finishing.
Two unrelated builds were active. Quinn's receive half sends stop
code zero when dropped before it observes stream completion. The
fixture drops that half after responding without reading request
completion, so the reset can race the client's FIN. This case uses
rustls's QUIC handshake API. The buffer patch applies to the separate
buffered TLS read path. The fixture now reads the empty request to
completion before replying. With that change, three runs of the
same pinned harness passed transport acceptance, including exact
response verification after restoring the UDP path. The continuation
then passed all 51 gates from transport through diagnostics. The
two runs cover all 92 registered M7 gates on the tested worktree
with the fixture correction. The vendored integration has its
own validation at its exact revision.

#### Matched 1.5 KiB release versus clean baseline

The [16 release runs](tls-compact-clean-baseline-samples.csv) compare
clean `1b1c6975b` with the 1.5 KiB rustls override on `64cbe0d48`
in both server binaries. The [host and binary record](tls-compact-clean-baseline-host.txt)
identifies the exact builds and fixture. The physical arm64 Mac used
one worker per server and a two-CPU MBX reservation. Host load moved
from 1.73 to 1.91. Four alternating pairs at each workload verified
all 393,216 exchanges.

| Workload | Metric | Clean baseline | Candidate | Reduction |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Retired instructions per exchange | 765,087 | 642,193 | 1.19× |
| 32 × 16 KiB | Kernel switches per exchange | 1.516 | 0.751 | 2.02× |
| 32 × 16 KiB | Live open heap KiB | 5,889 | 2,372 | 2.48× |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× |
| 64 × 1 KiB | Retired instructions per exchange | 211,096 | 178,141 | 1.18× |
| 64 × 1 KiB | Kernel switches per exchange | 1.055 | 0.944 | 1.12× |
| 64 × 1 KiB | Live open heap KiB | 5,993 | 2,896 | 2.07× |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× |

| Workload | Exchanges/s, clean → candidate | p99 ms, clean → candidate |
| --- | ---: | ---: |
| 32 × 16 KiB | 2,261 → 17,594 | 80.84 → 1.73 |
| 64 × 1 KiB | 26,556 → 29,299 | 2.05 → 2.05 |

All four paired candidate totals were lower for each metric at
each workload. The existing checker exited 1 with `--require-ratio 5`.
All eight comparisons still fall short of that threshold. The combined
instruction count needs a further 76% reduction in both workloads.
The local-source candidate passed split M7 acceptance. The
[vendored integration checks](#hosted-vendored-candidate-checks)
record the separate workspace, packaging, and hosted evidence.

#### Hosted vendored candidate checks

The [hosted CI run at `72154f695`](https://github.com/andymac4182/agentuplink/actions/runs/53046423182)
passed Linux M7, macOS and Windows Rust workspace checks, and the
dependency, licence, and secret gate. The Ubuntu Rust job failed
the crypto-provider check because the vendored archive included
rustls's separate development lockfile. That standalone graph
selects Ring when all features are enabled. The corrected
integration omits the auxiliary lockfile and retains the application
workspace lock. On the physical Mac, corrected commit
`da180a50c` passed the provider check, formatting, strict
Clippy, and the locked workspace suite with 7,296 passed and
479 ignored. Local dependency, provenance, and packaging
checks also passed. The rebased code at `12cfe9c47` repeated
formatting, provider validation, and strict Clippy and passed
16 focused managed-relay tests and 6 focused CUA harness
tests for the intervening changes. The 107 vendored rustls runtime
source files match the locally qualified override byte for byte.
The 5× check remains open.

### Shared exit writer and replay storage

The rebased prototype gives the exit carrier queue and sequence
replay an immutable handle to the same encoded streaming-echo DATA
allocation. Unary echo keeps its existing payload reuse.
It keeps both existing admission charges. Recovery writes a fresh
carrier epoch and generation over the retained logical frame.
The receive-side owned payload API stays in place.

Sharing the allocation changes what can happen downstream. The
vendored WebSocket encoder can reuse a unique large payload
allocation as its output buffer. Once replay holds a second
reference, that fast path cannot reuse the writer's allocation.
The WebSocket encoder can still copy the payload into its own
buffer. A shared pointer at queue admission establishes the local
ownership change. Use the matched end-to-end comparison to determine
whether it removes net work on the actual transport.

The corrected isolated candidate passed 612 exit-core and 271
protocol tests. The passing tests include shared storage surviving
writer release or replay pruning, replacement-carrier header
rewriting, and the existing unary payload reuse check. These are
focused library results.

The [16 matched trials](shared-replay-resource-samples.csv) verified
393,216 exchanges with only the exit binary varied. They used one
worker per server and 512 rounds with ready, open and closed snapshots.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 691,586 → 691,766 | 0.898 → 0.945 | 2,251 → 2,263 | 320 → 320 |
| 64 × 1 KiB | 183,980 → 180,562 | 1.226 → 1.121 | 2,857 → 2,867 | 320 → 320 |

The shared allocation improved the small-message median instructions
and switches. Open heap rose for both workloads and switches rose
for large messages. The prototype was discarded.

### Startup runtime handoff

The isolated handoff candidate starts each CLI's existing runtime
on a one-shot thread and joins it before the long-lived loop runs
on the main thread. The relay returns the prepared listeners and
signal streams. The exit returns the same pinned supervisor future
after its first authenticated ready event. Neither changes the
configured Tokio worker count or allocates a second runtime.

The bootstrap thread requests a 2 MiB stack reservation. The
measurements below count touched pages. The candidate matched the
control's stdout, stderr and exit status in 14 help and error cases.

The [16 paired release runs](startup-handoff-resource-samples.csv)
verified 393,216 authenticated exchanges. Use one configured worker
per server, four alternating pairs per workload, 512 rounds, and
`--stack-details --after-close`. Compare the pre-handoff control
with the two startup threads enabled together.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 682,415 → 681,661 | 1.010 → 1.077 | 2,263 → 2,242 | 320 → 288 |
| 64 × 1 KiB | 181,216 → 181,499 | 1.345 → 1.279 | 2,855 → 2,833 | 320 → 288 |

The [six startup phase trials](startup-handoff-stack-phases.jsonl)
used separate fixtures with configuration FIFOs. Take the pending
snapshot after opening the writer and before sending any config bytes.
Restore the configuration and measure again after the authenticated
canary and drain check. Every repetition agreed with its build and phase.

| Server | Control config pending | Handoff config pending | Control authenticated ready | Handoff authenticated ready |
|---|---:|---:|---:|---:|
| Relay | 64 KiB | 112 KiB | 176 KiB | 224 KiB |
| Exit | 64 KiB | 96 KiB | 144 KiB | 64 KiB |

At the FIFO the main thread still held 64 KiB in each candidate
process. The helper added 48 KiB in the relay and 32 KiB in the exit.
The helper thread disappeared by authenticated readiness. The exit's
remaining stack fell by 80 KiB. The relay's main-thread snapshot rose
by 48 KiB, and combined switches rose at 32 streams. These snapshots
do not capture transient peaks. The first variant stays out of the
servers.

#### Build the relay's serving future on the bootstrap thread

The next variant constructs the pinned serving future on the helper
thread and transfers its handle to the main thread. The stop receiver
uses its existing static error message across the transfer. In the
[six phase trials](startup-boxed-stack-phases.jsonl) the relay touched
112 KiB with the configuration FIFO pending and returned to 176 KiB
at readiness. The exit matched the first candidate in both phases.
All 14 CLI comparisons matched again.

The [16 paired trials](startup-boxed-resource-samples.csv) used the
same method and verified another 393,216 authenticated exchanges.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 683,204 → 679,101 | 1.036 → 0.934 | 2,266 → 2,249 | 320 → 240 |
| 64 × 1 KiB | 181,732 → 182,829 | 1.317 → 1.390 | 2,857 → 2,847 | 320 → 240 |

Combined steady stack fell by 25% in every pair. The relay contributed
none of the stack saving and had higher sampled startup stack than the
control. Small-message switches increased by 5.5%. An exit-only
comparison holds the relay binary fixed. Startup interruption,
shutdown, and reconnect checks are still required before retaining
a handoff.

#### Exit handoff with the control relay

The [exit-only comparison](startup-exit-resource-samples.csv) held the
relay and fixture binaries fixed and repeated the same four alternating
pairs per workload. All 393,216 exchanges passed. The
[three phase pairs](startup-exit-stack-phases.jsonl) agreed with the
exit part of the first comparison, including 32 KiB of additional
touched stack on the pending configuration read and 80 KiB less after
readiness.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 678,545 → 682,336 | 0.900 → 0.929 | 2,258 → 2,253 | 320 → 240 |
| 64 × 1 KiB | 179,556 → 181,003 | 1.354 → 1.349 | 2,858 → 2,857 | 320 → 240 |

Exit stack fell by 80 KiB in every pair. Instructions rose 0.6–0.8%
and large-message switches rose 3.2%.

#### Exit handoff after the standard parser

The retained candidate uses the standard CLI parser once and moves
the parsed connect command to the helper. The experiment uses the
same control relay and four paired runs of each workload. The
[16 trials](startup-exit-command-resource-samples.csv) verified
393,216 authenticated exchanges.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 695,725 → 695,886 | 1.172 → 1.086 | 2,264 → 2,259 | 320 → 240 |
| 64 × 1 KiB | 184,316 → 182,319 | 1.536 → 1.517 | 2,859 → 2,862 | 320 → 240 |

Stack fell by 80 KiB in every pair. Median switches fell 7.3% and 1.3%.
Median large-message instructions rose 0.02% and small-message heap
rose 0.08%. Three repeats of the configuration FIFO and readiness
probes matched the previous exit-only phase values. The helper added
32 KiB during the sampled startup phase and had joined at readiness.

The locked release build and all 14 CLI output comparisons passed.
On the same binaries, one- and two-worker fixtures each reconnected
through a relay restart without replacing the exit process, delivered
a fresh authenticated echo, and stopped cleanly on SIGTERM. A
second start against a disposable listener that withheld its TLS
handshake exited 130 with the expected `CANCELLED` diagnostic on
SIGTERM. The control passed both lifecycle scenarios as well.
Formatting passed on the candidate snapshot. Strict locked workspace
Clippy also passed on the profiling checkout after applying the
measured exit source. The integration based on `759d456ec` passed
formatting, strict exit-package Clippy, and 322 focused library,
CLI, reconnect and signal tests, with one ignored. A certificate
validity-window case failed once after its fixture was already valid.
Both the isolated retry and the full reconnect rerun passed.
Workspace tests and Redis acceptance on the integrated code remain
pending.

### TLS records with caller-owned buffers

The isolated record probe compared the existing rustls buffered API
with its public unbuffered API in the same release executable. Both
modes used the same certificate validation, TLS 1.3 configuration,
AWS-LC provider, ALPN and negotiated AES-256-GCM suite. Each iteration
sent three bodies, checked the sequence, direction and complete
payload, and copied plaintext into the same size reply buffer.

To repeat, adapt the in-memory record probe to create
`UnbufferedClientConnection` and `UnbufferedServerConnection` with the
same configs. Give each direction a reusable 128 KiB ciphertext slice.
Drive the documented connection states through the handshake first.
Use `WriteTraffic::encrypt` to write to the receiving endpoint's
slice and `ReadTraffic::next_record` to copy each decrypted chunk to
the reply. Advance the input by the reported discard counts. Require
complete input and output at each transfer. Keep the existing warm-up
and counter barriers in both modes.

The [48 timed samples](tls-record-buffer-samples.csv) verified
196,608 exchanges in memory. Each pair used 4,096 iterations in each
mode for all six sizes, alternating which mode ran first. Sizes ran
in ascending, descending, ascending rotated left by two, and ascending
rotated left by four order. A separate 512-iteration smoke trial at
every size is excluded. Medians are retired instructions per verified
iteration.

| Payload bytes | Buffered | Caller-owned buffer | Reduction |
|---:|---:|---:|---:|
| 12 | 14,399 | 13,387 | 7.0% |
| 1,024 | 34,938 | 33,413 | 4.4% |
| 4,096 | 102,272 | 94,012 | 8.1% |
| 16,384 | 384,668 | 336,496 | 12.5% |
| 32,768 | 730,924 | 670,975 | 8.2% |
| 65,536 | 1,423,182 | 1,340,063 | 5.8% |

Instructions fell in all 24 paired comparisons. The 16 KiB median
still exceeds twice the end-to-end fivefold budget of approximately
153,328 instructions per exchange in the fresh clean-baseline series.
This probe omits sockets,
WebSocket framing, replay, and scheduling. It measures the two
record APIs under the same in-memory workload. No server uses the
experimental path.

In separate attribution runs each mode verified 200,000 iterations at
16 KiB. A three-second `sample PID 3 2` taken inside each timed interval
recorded 1,089 buffered and 1,155 caller-owned samples on the main thread.
The combined AWS-LC AES-GCM seal and open leaves accounted for 510 and 790
samples, respectively. The `memmove` leaf accounted for 328 and 192.
The counters above establish the instruction reduction. These elapsed-time
samples identify remaining work in record processing and copying.

#### Instruction count of the observed bulk TLS kernel

The 16 KiB in-memory record sample reached the AWS-LC 0.48.0 arm64
AES-256-GCM eight-block seal and open routines. The record probe and
both pinned release binaries at `146843b7a` have the same bulk-loop
instruction count. Run the commands below on each retained executable.

```sh
xcrun llvm-objdump \
  --disassemble-symbols=_aws_lc_0_48_0_aesv8_gcm_8x_enc_256 /path/to/binary
xcrun llvm-objdump \
  --disassemble-symbols=_aws_lc_0_48_0_aesv8_gcm_8x_dec_256 /path/to/binary
```

Each loop has 340 instructions from the backward branch's target through
the branch itself. Four 32-byte output stores advance the pointer
128 bytes per iteration. At 126 bulk iterations for each of three seals
and three opens in the echo, these loops account for an estimated
257,040 instructions. That exceeds the 156,511-instruction target for
the published 32-stream workload. The estimate describes the compiled
kernel with that iteration count. It excludes setup, tails, framing and
copies. The matched authenticated run measures the end-to-end result.

#### Verifying borrowed plaintext and comparing two enabled suites

The next isolated release probe compared copying each decrypted chunk
to a reply buffer with verifying the same bytes from the borrowed
record. Both modes used the unbuffered rustls API, the same certificate
validation and TLS 1.3 suite, and exact payload verification on all
three transfers. The suite comparison kept the borrowed path and the
same AWS-LC provider and server configuration. Only the suite offered
by the test client varied between two suites the server already
enabled.

The [receive comparison](tls-record-borrowed-samples.csv) and the
[suite comparison](tls-record-suite-samples.csv) each verified 65,536
iterations across four alternating pairs per workload. Each iteration
performed three seals and three opens. These are medians of retired
instructions per iteration in the in-memory probe.

| Payload | AES-256-GCM, copy | AES-256-GCM, borrowed | ChaCha20-Poly1305, borrowed |
| --- | ---: | ---: | ---: |
| 1 KiB | 33,506.5 | 32,829.5 | 62,893.3 |
| 16 KiB | 336,411.0 | 327,196.6 | 751,023.6 |

Borrowed verification saved 2.0% at 1 KiB and 2.7% at 16 KiB, with
lower instruction counts in every pair. The paired suite control
used 32,859.9 instructions at 1 KiB and 327,136.9 at 16 KiB.
ChaCha20-Poly1305 used more instructions in every suite pair.
Both experiments leave the production suite preferences unchanged.

To reproduce the two tables, apply the
[tooling patch](experiments/tls-record-probes.patch) to a detached
worktree at `dffe5fabe`. The example generates a disposable test
identity at runtime. Build and run through MBX on arm64 macOS with
Python 3.13. Use the release binaries and run the two comparisons
without other timed workloads.

```sh
export PATH="$HOME/Library/Application Support/mbx/bin:$HOME/.local/bin:$PATH"
test "$(command -v cargo)" = "$HOME/Library/Application Support/mbx/bin/cargo"
cargo build --release --locked -p tunnel-transport \
  --example record_cost --example record_cost_receive_modes
record_bin="$PWD/target/release/examples/record_cost_receive_modes"
record_results=$(mktemp -d "${TMPDIR:-/tmp}/uplink-record-results.XXXXXXXX")
mbx reserve --cpus 2 -- python3 -IB scripts/record-cost-probes/compare.py \
  "$PWD" "$record_bin" > "$record_results/receive-modes.csv"
mbx reserve --cpus 2 -- python3 -IB scripts/record-cost-probes/compare-existing-suites.py \
  "$PWD" "$record_bin" > "$record_results/existing-suites.csv"
python3 -IB scripts/record-cost-probes/summarize.py "$record_results"
```

#### Comparing AES-256-GCM implementations at the same suite

The [backend attribution patch](experiments/tls-record-backend.patch)
uses the two existing rustls backends for TLS 1.3 record protection.
Apply it after the [record tooling patch](experiments/tls-record-probes.patch)
on `dffe5fabe`. Both arms negotiate `TLS13_AES_256_GCM_SHA384`, use
the same AWS-LC handshake, trust and HKDF implementation, and use
the same published key-use limit. Only the existing TLS record AEAD
implementation varies. The patch is scoped to the test example, with
ring enabled only for dev targets. The locked offline example check
passed on arm64 macOS with the existing ring version.

Build `record_cost_receive_modes` through MBX in the isolated worktree
and run the [paired backend driver](experiments/compare-tls-record-backends.py)
under a two-CPU MBX reservation. The driver first verifies payloads
when only the client or only the server changes record backend. Then
it measures four alternating pairs per workload with both endpoints
on each backend. The same in-memory fixture verifies every payload.
This is an implementation-cost screen. An authenticated relay and exit
comparison, plus the repository's normal checks, would be required
before retaining any provider change.

The measured binary uses the identical probe source in a
[lightweight example](experiments/tls-record-backend-lightweight.patch).
Apply the tooling patch and the lightweight patch to `dffe5fabe`,
then build `-p tunnel-rush --example record_cost_backends` through
MBX. Run the paired backend driver with that example. Eight untimed
smoke runs verified 128 iterations across both payload sizes and
the plain and mixed backend configurations.

The [16 optimized record samples](tls-record-backend-samples.csv)
used arm64 macOS 27.0 and one process. The shared host also ran M3.
All 65,536 measured iterations checked the bytes from three seals
and three opens. The table reports median retired instructions per
iteration.

| Payload | AWS-LC instructions | ring instructions | Increase | Higher pairs |
| --- | ---: | ---: | ---: | ---: |
| 1 KiB | 32,612.8 | 36,129.2 | 10.78% | 4/4 |
| 16 KiB | 327,154.4 | 389,607.2 | 19.09% | 4/4 |

Ring used more instructions in every pair on this code path.
The result supports leaving the production AWS-LC backend in
place. The measurements apply to this host and in-memory workload.

#### OpenSSL memory BIO record check

The [OpenSSL fixture](experiments/openssl-record-cost/openssl-record-cost.c)
uses stock OpenSSL 3.6.4 with verified synthetic peers and the same
TLS 1.3 AES-256-GCM suite. A fixed in-memory BIO pair transports the
records. Each iteration verifies the payload after three seals and
three opens. The [driver](experiments/openssl-record-cost/compare.py)
uses identical parent-process counter reads for this C fixture and
the pinned optimized AWS-LC borrowed-plaintext fixture. It excludes
the handshake and warm-up, then alternates order for four pairs at
each size. The [16 samples](openssl-tls-record-samples.csv) verified
8,192 iterations on arm64 macOS.

| Payload | AWS-LC instructions | OpenSSL instructions | OpenSSL lower pairs |
| --- | ---: | ---: | ---: |
| 1 KiB | 32,845.5 | 50,496.8 | 0/4 |
| 16 KiB | 327,177.8 | 358,621.4 | 0/4 |

These figures include each fixture's TLS and buffering API. The
OpenSSL read copies into a reusable caller buffer and the Rust
fixture verifies borrowed plaintext. The result does not isolate the
cryptographic primitive. It does not justify an OpenSSL provider
change, and the production TLS configuration is unchanged.

From the repository root, set `openssl_prefix` to the tested OpenSSL
installation and `aws_lc_example` to the pinned `record_cost_backends`
binary described above. Generate a fresh identity and run:

```sh
fixture_dir="$(mktemp -d)"
fixture_source="$PWD/docs/experiments/openssl-record-cost"
(
  cd "$fixture_dir"
  umask 077
  "$openssl_prefix/bin/openssl" req -x509 -newkey ec \
    -pkeyopt ec_paramgen_curve:P-256 -noenc -days 1 \
    -subj '/CN=localhost' -addext 'subjectAltName=DNS:localhost' \
    -keyout key.pem -out cert.pem
  clang -std=c11 -O3 -Wall -Wextra -Werror -I"$openssl_prefix/include" \
    "$fixture_source/openssl-record-cost.c" -L"$openssl_prefix/lib" \
    -Wl,-rpath,"$openssl_prefix/lib" -lssl -lcrypto -o openssl-record-cost
)
PYTHONPATH="$PWD/scripts" python3 -B "$fixture_source/compare.py" \
  "$aws_lc_example" "$fixture_dir/openssl-record-cost" \
  "$fixture_dir/cert.pem" "$fixture_dir/key.pem"
```

#### Native CryptoKit AES-GCM API cost

The [Swift fixtures](experiments/cryptokit-record-cost) call the
public CryptoKit AES-256-GCM APIs with disposable keys. Each
verified iteration seals and opens the payload three times,
authenticates additional data, and checks every recovered byte.
The allocated arm uses the `SealedBox` API. The in-place arm
uses the scoped-span API available on macOS 27 and reuses the
same payload storage. Both native arms check recovered bytes
using the platform memory comparison. The AWS-LC arm uses the
existing borrowed-plaintext fixture with verified TLS 1.3.
[Apple CryptoKit AES.GCM](https://developer.apple.com/documentation/cryptokit/aes/gcm)

The first in-place screen used Swift Array equality, which made
full-byte verification expensive for large payloads. The
[repeated screen](cryptokit-record-cost-samples.csv) uses the
same byte comparison in both native arms. All 24 samples verified
12,288 iterations on the [physical arm64 Mac](cryptokit-record-cost-host.txt).
The table reports median retired instructions per iteration.
The native arms use the AES-GCM API directly. The AWS-LC arm
also includes TLS record processing.

| Payload | AWS-LC TLS | CryptoKit allocated | CryptoKit in-place |
| --- | ---: | ---: | ---: |
| 1 KiB | 32,877.2 | 94,415.2 | 36,986.5 |
| 16 KiB | 327,045.4 | 427,851.5 | 352,711.8 |

Both native APIs used more instructions at both sizes. The
result leaves AWS-LC in the production TLS path.

Build the two Swift fixtures and give the driver the pinned
`record_cost_receive_modes` binary from the borrowed plaintext
experiment. The driver alternates workload and implementation
order and uses the same libproc counter reads for all binaries.

```sh
out="$(mktemp -d)"
probe=docs/experiments/cryptokit-record-cost
xcrun swiftc -O -target arm64-apple-macosx27.0 "$probe/allocated.swift" -o "$out/native"
xcrun swiftc -O -target arm64-apple-macosx27.0 "$probe/in-place.swift" -o "$out/in-place"
mbx reserve --cpus 2 -- python3 -IB "$probe/compare.py" \
  "$PWD" "$out/native" PINNED_RECORD_COST_RECEIVE_MODES --in-place "$out/in-place"
```

#### Record packing and instruction cost

The [packed record screen](tls-packed-record-samples.csv) uses the
same optimized AWS-LC probe, verified TLS 1.3 suite and
borrowed-plaintext path. It groups consecutive bytes into a larger
buffer and checks all bytes after all three seals and opens. Each
case processes the same total bytes per run for that logical payload
size. The 24 samples cover four pairs per group size. They verified
28,672 grouped iterations, totaling 61,440 logical payloads. The
following counts divide by logical payloads rather than verified
groups.

| Logical payload | Payloads grouped | Instructions per logical payload | Reduction |
| --- | ---: | ---: | ---: |
| 1 KiB | 1 | 32,623.4 | 0.00% |
| 1 KiB | 4 | 22,930.8 | 29.71% |
| 1 KiB | 16 | 20,452.5 | 37.31% |
| 16 KiB | 1 | 327,188.1 | 0.00% |
| 16 KiB | 2 | 326,262.6 | 0.28% |
| 16 KiB | 4 | 325,809.2 | 0.42% |

The reduction is concentrated in 1 KiB payloads. At 16 KiB, each
logical payload already fills a TLS record, so combining buffers
saves less than 0.5%. This in-memory test groups bytes on all three
legs. The relay can only group messages that share a connection.
For the fixed echo workload that makes the shared device carrier
the relevant place to test, with consumer connections continuing to
carry their own TLS records. A useful prototype would group only
already-ready frames and respect flush deadlines, byte charges and
rotation barriers. The in-memory figures do not establish such a
prototype's end-to-end savings.

Run the [packing driver](experiments/compare-packed-records.py)
with the same fixture checkout and optimized binary used for the
backend screen. The driver captures instruction counts only in its
CSV.

#### Fit a relay WebSocket batch within the TLS plaintext limit

The current relay writer batches ready device frames to approximately
16 KiB. It counts protocol bytes and can feed the next frame before
noticing that the batch crossed that size. The WebSocket header bytes
are added below this layer. For example, 15 unmasked frames of 1,092
payload bytes fit under the payload-only budget, but their WebSocket
encoding occupies 16,440 bytes. That exceeds one 16 KiB TLS plaintext
record.

The [record budget experiment](experiments/websocket-tls-record-budget.patch)
counts the existing WebSocket headers and stops before accepting a
frame that would cross the limit. The unfed frame keeps its own
queue charge and becomes the first item after the flush. The first
frame always sends immediately, including when it needs multiple
TLS records. Cancellation, barriers and MASQUE still use their
existing paths. This isolates avoidable TLS fragments on the relay
WebSocket path. Fewer fragments may come with more flushes, which
both workload measurements must check.

The patch applies to `4f96e8f75` and passes formatting and source diff
checks. All six locked `tunnel-relay-engine` batch tests passed on the
arm64 Mac. The focused tests cover the prefetched frame's order and
charge, oversized first frames, cancellation and rotation barriers.
The matched release comparison and the live transport and rotation
gates remain pending.

The [in-memory emission example](experiments/websocket-tls-emission.patch)
exercises the actual vendored relay WebSocket codec through rustls
and counts every encrypted TLS record. It negotiates the production
AES-256-GCM suite with a synthetic verified identity and verifies
each received WebSocket payload and its order. This is a synchronous
in-memory fixture with no socket or timing sample.

| 1,092-byte frames | Flushes, payload → wire | TLS records, payload → wire |
| ---: | ---: | ---: |
| 5 | 1 → 1 | 1 → 1 |
| 14 | 1 → 1 | 1 → 1 |
| 15 | 1 → 2 | 2 → 2 |
| 16 | 1 → 2 | 3 → 2 |
| 30 | 2 → 3 | 4 → 3 |
| 32 | 2 → 3 | 6 → 3 |
| 64 | 4 → 5 | 12 → 5 |

The [32 emission samples](websocket-tls-emission-samples.csv) show
the largest reductions for ready bursts of 32 and 64 small frames.
The 16,452-byte frames still each use two records under either
rule. The earlier real-socket 64-stream flush probe had a median of
1.2% of batches at or above 16 KiB by its payload counter.
It did not count WebSocket headers, so it cannot identify all
batches close enough to overflow. The mixed change in record and
flush counts still needs the paired authenticated measurement.

Apply the emission patch to `d6aa76c04` in an isolated worktree.
Run `cargo run --locked -p tunnel-rush --example websocket_tls_emission`
through MBX. All 32 cases verified all payloads on the arm64 Mac.

#### Count the exit writer's masked WebSocket headers

The [exit writer patch](experiments/exit-websocket-record-budget.patch)
counts 6, 8 or 14 header bytes per binary frame, including the client
mask. The socket selects the accounting when it splits the active
carrier, so a MASQUE data carrier retains its payload-based batch
limit. A refused addition keeps its reservation and goes first in
the next batch. The first frame still sends immediately even if it
requires more than one TLS record.

Apply the patch to `8033e5afa`. Formatting passed and each of the
default and MASQUE-enabled builds passed six focused writer tests
through MBX. The tests cover masked headers at the batch boundary,
FIFO order around barriers, queue charges while flush is blocked,
and the existing payload limit for message carriers. These are
in-memory tests. Compare both authenticated workloads on a quiet
Mac to check the trade-off between TLS records, flushes and observed
switches. Real-socket and rotation checks remain pending.

The [masked emission example](experiments/masked-websocket-tls-emission.patch)
uses the exit's locked tungstenite 0.30 codec in client mode. It
counts TLS records from both batching rules and verifies every
received WebSocket payload at the peer in order. The fixture uses
synthetic credentials and in-memory TLS. It measures record and
flush counts, without timing or kernel observations.

| Ready 1,092-byte frames | Flushes, payload → wire | TLS records, payload → wire |
| ---: | ---: | ---: |
| 14 | 1 → 1 | 1 → 1 |
| 15 | 1 → 2 | 2 → 2 |
| 16 | 1 → 2 | 3 → 2 |
| 32 | 2 → 3 | 6 → 3 |
| 64 | 4 → 5 | 12 → 5 |

Every 16,452-byte frame still used two records. The
[32 samples](masked-websocket-tls-emission-samples.csv) confirmed
the same record counts as the unmasked relay example for these
bursts. They demonstrate the effect under ready bursts. The
frequency of such bursts at the exit and the end-to-end effect of
the additional flushes remain unmeasured.

Apply the example patch to a detached worktree at `8033e5afa` and
run `cargo run -p tunnel-exit-core --example masked_websocket_tls_emission
--locked --offline` through MBX.

#### Matched comparison of both device writers

The relay and exit record-budget patches apply together to clean
`146843b7a`. Formatting and patch checks passed on that combined
tree. The lockfile and vendored sources match the control.

The [16 release measurements](device-record-budget-resource-samples.csv)
use the published `146843b7a` relay and exit as control and the same
MCP fixture executable in both arms. Four alternating pairs per
workload verified all 393,216 exchanges using one worker per
server. The [host and binary hashes](device-record-budget-resource-host.txt)
record the physical arm64 Mac and counter preflight.

| Workload | Instructions/exchange | Kernel switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 666,758 → 672,558 | 0.788 → 0.729 | 2,541.4 → 2,523.5 | 240 → 240 | 16,730 → 17,217 | 2.07 → 1.88 |
| 64 × 1 KiB | 177,324 → 176,775 | 0.960 → 0.952 | 3,137.4 → 3,141.3 | 240 → 240 | 28,539 → 29,078 | 2.08 → 2.11 |

At 32 streams the candidate had fewer switches and lower open
heap in every pair, and instructions rose in every pair. The
median of paired switch differences was −0.054 on the exit and
−0.008 on the relay per exchange. Both binaries varied, so this
does not establish an independent change from either patch.
Compare the pinned candidate exit with the original relay in
both arms to isolate the exit-side effect. Retention still
requires live transport and rotation checks and the clean
`1b1c6975b` comparison.

#### Matched comparison of the exit writer alone

The [16 exit-only trials](exit-record-budget-resource-samples.csv)
share the published `146843b7a` relay and MCP fixture in both arms.
The candidate exit is the same pinned executable from the combined
writer comparison. Four alternating pairs per workload verified
all 393,216 exchanges. The
[host record and hashes](exit-record-budget-resource-host.txt)
pin the physical Mac and confirm matching relay and fixture binaries.

| Workload | Instructions/exchange | Kernel switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 678,435 → 683,746 | 0.758 → 0.722 | 2,541.3 → 2,509.4 | 240 → 240 | 16,626 → 16,496 | 1.84 → 1.93 |
| 64 × 1 KiB | 181,344 → 180,251 | 0.962 → 0.955 | 3,137.9 → 3,137.2 | 240 → 240 | 28,220 → 28,228 | 2.14 → 2.18 |

The exit-only change lowered bulk open heap in all four pairs and
switches in three. Bulk instructions rose in every pair and the
median bulk p99 no longer improved. The open-heap reduction was
31.9 KiB in the bulk median, with little difference at 64 streams.
The patch remains experimental. Any retained version still needs
the live transport and rotation checks and a matched clean-baseline
comparison.

### Retained startup change versus clean baseline

The [16 fresh paired samples](combined-startup-resource-samples.csv)
compare the clean `1b1c6975b` release with the measured snapshot
through the exit startup handoff. Use four alternating pairs per
workload, 512 rounds, one configured worker per server, and the
existing TLS/Redis echo fixtures. All 393,216 exchanges passed.
The Mac also ran other Cargo builds. The comparison reserved two
CPUs through mbx, with one-minute host load at 22.99 before the
reservation and 15.78 after it. Switch counts reflect these conditions.

Medians below sum the two servers within each trial. Ratios divide the
clean median by the candidate median.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 766,641 → 692,511 (1.11×) | 1.978 → 1.783 (1.11×) | 5,905 → 2,267 (2.61×) | 544 → 240 (2.27×) |
| 64 × 1 KiB | 224,462 → 175,867 (1.28×) | 1.764 → 1.388 (1.27×) | 6,001 → 2,868 (2.09×) | 544 → 240 (2.27×) |

All four metrics fell in every pair at 64 streams. Large-message
switches fell in three of four pairs, and the other large-message
metrics fell in all four. The stack target requires another 54.7%
reduction from 240 KiB. Instructions and switches need roughly
74–78% further reductions in this series. The open heap gap ranges
from 47.9% to 58.2%.

### Connector and response-reader integration

The main-branch port adds direct reads for a single CONNECT-TCP DATA
capsule, demand-driven polling of forwarded response bodies, and reusable
read and short-frame scratch buffers. The direct capsule path uses the
existing varint helper. The earlier component ratios describe a variant
that also changed the helper. The exact main-branch port needs a new
paired measurement. Its standalone capsule probe built and ran.

Formatting, strict Clippy for both packages and 641 locked connector
and exit-core library tests passed on the port based on `93d49b39`.
The tests covered split and coalesced capsules, truncated payloads,
held short frames, EOF cleanup, and reader cancellation. Workspace
and Redis acceptance remain open.

### Receive history, stream accounting and relay startup on main

The compact history port keeps the existing payload fingerprint and exact
header and ACK comparisons. It packs the repeated metadata for regular
DATA into one set of fields and keeps irregular data in a bounded ring.
The exit recounts at most one mutable stream when a caller asks for
totals. The relay constructs its two boxed startup futures in separate
frames while retaining the current listener and shutdown paths.

The main integration based on `9e64b7c04` passed 218 protocol library
tests, 46 focused stream-accounting and replay tests, and three relay
CLI tests. Workspace formatting and strict locked all-targets Clippy
passed on the same integration. The production ports still need a
fresh matched comparison, workspace tests and Redis acceptance. The earlier isolated profiling results
cover different source snapshots.

### Workspace verification on the published revision

On `03b40ac9`, `cargo test --workspace --locked` finished compiling
in 49 minutes and 42 seconds. Six test groups passed before the disk
guard interrupted the run with less than 1 GiB free. A retry stopped
at the same floor while rebuilding reclaimed artifacts. These were
storage interruptions. The full workspace test command has no passing
result on this revision yet.

A smaller, locked harness build without debug symbols was made from
the same `03b40ac9` sources. M1 passed with five clients, 22 echoes
and four authorization rejections. The exit CLI stopped cleanly on
SIGTERM in 13 ms. The pinned Redis container passed the AOF restart
gate. Accelerated M2 verified three rotations and 1,353 records,
with matching relay counts and zero replayed frames. The M2 fault
suite passed all seven injected faults with four recoveries and
three ended sessions. The default M2 run passed three actual 300-second
rotations. The relay emitted and received 114,196 records, with no
replayed frames. The no-symbol workspace retry found the peer lease script inventory
test failure addressed in `694bc8192`. A newer run exposed the harness
configuration compilation error addressed in `7652b7417`. On
`dfcb42dcb`, workspace formatting and the locked harness check passed.
The release build on that revision produced the exit binary, then
stopped below 1 GiB free before the relay binary linked. The guarded release retry completed in 15 minutes and 5 seconds.
Strict workspace Clippy and the full locked workspace suite passed on
`dfcb42dcb`. The suite ran with debug symbols disabled and reported
7,259 passes and 478 ignored. Split local M7 validation passed 91 of
92 gates, including the signed older-backup recovery drill using the
pinned executables from `976828979`. The stalled-consumer case initially
failed its queue or replay observation on two runs. A test-only device
route hold made the same-stream observation deterministic and was
released before checking the physical writer timeout. The corrected
gate passed twice, completing all 92 gates across the split validation.

### Matched Mac release at dfcb42dcb

The [16 release runs](published-resource-samples-dfcb42dc.csv) compare
the clean `1b1c6975b` release with the published `dfcb42dcb` release.
Both builds used one configured worker per server, the same MCP fixture
executable, the same TLS and Redis fixture procedure, and 512 rounds
per stream. The runner alternated the build and workload order across
four pairs and verified 393,216 authenticated exchanges.

The runs used arm64 macOS 27.0, Python 3.13.15 with OpenSSL 3.5.8 and
websockets 16.1.1, and OpenSSL 3.6.4 on `PATH` for the fixture CLI.
The `mbx` reservation held two CPU cores from 07:40:53 to 07:45:25 UTC
on 2026-12-31. One-minute host load was 3.04 at the start and 4.56 at
the end. The CSV records the relay and exit counts and memory separately
before the checker aggregates them.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 823,101 → 695,130 (1.18×) | 2.511 → 0.929 (2.70×) | 5,889 → 2,854 (2.06×) | 544 → 240 (2.27×) |
| 64 × 1 KiB | 217,929 → 181,420 (1.20×) | 1.183 → 1.201 (0.99×) | 5,990 → 3,452 (1.74×) | 544 → 240 (2.27×) |

Instructions, open heap and touched stack fell in every pair. Switches
fell in all four 16 KiB pairs and two of four 1 KiB pairs. Median
throughput at 16 KiB rose from 2,260 to 14,052 exchanges per second and
p99 fell from 80.47 to 2.34 ms. At 1 KiB, throughput rose from 24,450
to 25,157 per second and p99 rose from 2.32 to 2.54 ms.

The published relay accounted for 176 KiB of the 240 KiB touched stack.
Combined ready heap was 2,077 KiB before opening benchmark streams,
above the approximately 1,178 and 1,198 KiB open-heap targets. The
checker exits 1 because every resource ratio is below 5×.

#### Live allocations at dfcb42dcb

Run one separate 64-stream fixture per build with 16 rounds at 1 KiB
and `MallocStackLogging=1` on the two server processes. Capture
`malloc_history PID -forkCorpse -allBySize` at the authenticated ready
and open memory snapshots. These traces verified another 2,048
echoes and are excluded from the timed comparison.

The grouped stacks containing the relay's rustls deframer grew from
120.2 to 450.2 KiB in both builds. The published exit's receive-history
allocation stacks occupied 46 KiB while streams were open, down from
256 KiB in the clean exit. The corresponding relay stacks fell from
64 to 46 KiB. At ready, both relays showed 184.5 KiB in stacks that
included the rustls client resumption store and 48 KiB in the Tokio
runtime's Mio event allocation. Each process also showed 144.6 KiB in
AWS-LC entropy allocation stacks. These are independently selected
stack groups. Instrumentation changes the live heap totals.

The published relay's ready and open traces each attribute 173,184
bytes to 11 separate redis-rs configurations built by
`create_rustls_config`, and 15,744 bytes to the separate
redis-transport configuration built by `Connector::transport`.
For each configuration the `Resumption` stacks contain three
allocations of 14,336, 1,280, and 128 bytes. The totals describe
live allocation groups in the instrumented release. See the earlier
[compact Redis experiment](#redis-client-storage) for a comparison
that also varied the codec's initial buffers.

#### Idle relay stack mappings

Take [three additional ready-state samples](published-relay-idle-stack-dfcb42dc.csv)
on the `dfcb42dcb` release with the same authenticated fixture and
one configured worker per server. Keep zero consumer streams and check
for one device session, two device sockets and empty queues and replay
storage. Read the live thread count and touched stack at one, 13 and
22 seconds after the fixture returns ready.

All three fixtures showed two relay threads at one second and one at
13 and 22 seconds. The main thread held 160 KiB throughout. The other
16 KiB remained in an unattributed stack mapping after the second
thread exited. The relay total stayed at 176 KiB and the exit stayed at
64 KiB. These idle probes are separate from the matched workload runs.

#### Reproducing startup and steady stack measurements

On macOS, use the same release exit and MCP fixture executables in both
directories and vary the relay executable. The
[startup stack probe](../scripts/auth_resource_startup_stacks.py) samples
relay stack mappings after the metrics endpoint responds and before starting a
device. It then measures both servers after an authenticated device is ready,
with echo streams open, and after the streams drain. `--extra-idle` repeats
the authenticated-ready sample after another 12 seconds to expose transient
thread stacks. Use the same Python, TLS, and Redis fixture environment as
the matched release comparison.

```sh
python3 -IB scripts/auth_resource_startup_stacks.py   /path/to/control /path/to/candidate --streams 64 --pairs 3 --extra-idle   > startup-stack-phases.jsonl
```

The probe verifies the payloads in 16 rounds per stream and emits stack
measurements and verified exchange counts. Use the
[matched resource runner](#checking-the-fivefold-goal) for timed comparisons.
A harness smoke run used the same stock `a3d01b6fc` binaries in both arms
and verified 2,048 exchanges. The relay used 144 KiB when listening after the
metrics scrape and 176 KiB at authenticated readiness in both arms.

#### Relay startup polling on a temporary thread

The candidate polls the relay's startup future through the existing
Tokio handle on a temporary OS thread. The main thread still drives
I/O and spawned runtime tasks. The candidate joins the temporary
thread and returns the serving handles to the main thread. It
preserves startup error sources and routes a stop that races completed
startup through the normal serving shutdown path.

The [six release screens](published-relay-startup-poller-screen.csv)
vary only the relay binary relative to `dfcb42dcb`. Use three alternating
pairs at 64 × 1 KiB with one worker and 16 rounds, collecting
`--stack-details --after-close`. All 6,144 authenticated exchanges
passed. Every run measured 176 KiB on the relay and 64 KiB on the exit
in all three phases. The relay had 160 KiB on its main thread and
16 KiB on its second thread. The candidate was discarded after the
stack screen. Its focused CLI and startup tests passed 16 cases
and the four longer shutdown cases were ignored.

#### Moving the relay runtime after listener startup

The isolated candidate starts the single-worker relay runtime on a
temporary thread. After the configured listeners are serving, the
bootstrap thread hands the current-thread runtime and its pinned
command future to the process thread. Both arms use `a3d01b6fc` as
the source base and keep the same exit and fixture binaries.

The [phase snapshots](relay-runtime-handoff-stack-samples.csv) cover
three alternating pairs for each workload, with 16 timed rounds per
stream inside the attribution fixture. All 9,216 exchanges were
verified. The table reports median dirty plus swapped stack in KiB.
The listening snapshot is relay only. Subsequent rows sum both servers.

| Phase | Control | Runtime handoff |
| --- | ---: | ---: |
| Relay listening | 144 | 80 |
| After the first authenticated canary | 240 | 240 |
| After 12 seconds idle | 240 | 240 |
| After consumer upgrades, before workload traffic | 240 | 240 |
| After exchanges with streams still open | 240 | 240 |
| After all consumer streams close | 240 | 240 |

The same counts appeared in every arm of both workloads. The handoff
saved 64 KiB at listening, and the gain was gone by the first
authenticated canary. A separate pair at 64 streams verified another 2,048 exchanges and
sampled once the device had two authenticated sockets, before opening
a consumer. Both relays already touched 176 KiB at that point. The
open-stack score stayed at 240 KiB, so the startup-only handoff was
set aside.

A follow-up pair sampled after a verified device mTLS handshake, before
sending any HTTP request. The TLS 1.3 client used the fixture's device
identity and verified the relay certificate and loopback IP. The relay
already touched 176 KiB in both arms at this point, with 160 KiB on its
process thread. Sending the first HTTP request and attaching the regular
exit produced the same relay stack counts. The follow-up verified 2,048
exchanges at 64 streams × 1 KiB. The phase snapshots localize the stack
growth to the device handshake. To repeat the two TLS snapshots, add
`--device-tls` to the startup stack probe and put an OpenSSL build with
X25519MLKEM768 support on `PATH`. The probe takes a snapshot after client
verification and a short settling interval, then sends its first HTTP
request and samples again.

A separate startup-only pair reversed the order. A public consumer
TLS 1.3 connection verified the relay certificate for `localhost`
before any device connected. Both relays reached 176 KiB immediately
after this handshake, before any public HTTP request. Both listener
paths can therefore reach the same relay stack size independently.
Use `--consumer-tls` to repeat this public handshake before attaching
the device. Run the device-only and consumer-first orders in fresh
fixtures to separate the paths.

#### Combine runtime handoff with the TLS helper

The earlier runtime handoff saved 64 KiB at listening but reached
the control's stack size at the first TLS handshake. The enabled
TLS helper lowered steady authenticated stack in the later hosted
screen. The measurements came from different runs and the savings
cannot be added.

The [combined job](https://github.com/andymac4182/agentuplink/actions/runs/53017267165)
pins the [experiment source](https://github.com/andymac4182/agentuplink/commit/256f48634bc422c559c3c2160b9fd3526476cd15).
Both arms use one relay executable and enable the TLS helper. Only
the candidate launcher sets `AGENTUPLINK_PROFILE_RELAY_BOOTSTRAP=1`
to hand the one-worker runtime and its pinned serving future back
to the process thread after listeners start. The job samples
listening, verified device and public TLS, authenticated readiness,
and open and drained streams at both workload sizes. The build
and measurements passed. The [eight phase samples](hosted-combined-relay-stack-phases.jsonl)
verified 6,144 exchanges. The [host record](hosted-combined-relay-stack-host.txt)
pins the binaries and the arm64 macOS 26.7.3 virtual runner.

| Phase | TLS helper only KiB | TLS helper and handoff KiB |
| --- | ---: | ---: |
| Relay listening | 144 | 80 |
| Relay, verified consumer TLS | 256 | 224 |
| Relay, first HTTP response after verified device TLS | 144 | 128 |
| Combined authenticated ready | 208 | 192 |
| Combined streams open | 224 | 224 |
| Combined streams drained | 224 | 224 |

One candidate device TLS-only snapshot included an extra 112 KiB
stack mapping that was absent by the first HTTP response. In all
four candidate fixtures the relay's process-thread stack rose from
64 KiB at listening to 112 KiB at authenticated readiness and
144 KiB with streams open. The handoff reduces startup stack and
does not add an open-stack saving to the TLS helper. The combined
handoff remains experimental.

#### Touched stack after a helper thread exits

A [synthetic Darwin probe](experiments/transient-stack/measure.py) uses
the same `vmmap` stack reader as the relay startup probe. A native
thread with a 2 MiB stack goes through nested C callbacks, then waits
until its stack has been sampled. The main thread joins it and takes
another snapshot. The probe uses Python 3.13, opens no sockets and runs
no Agent Uplink binaries.

```sh
python3 -IB docs/experiments/transient-stack/measure.py scripts
```

All three [phase samples](experiments/transient-stack/samples.jsonl)
show 64 KiB on the process thread. The helper touched 224 KiB while
alive, and its mapping was gone after join. This supports testing
a short-lived worker for the device and public TLS handshakes. The
measurements establish Darwin stack behavior for this synthetic
process. The relay's Rust worker and session path still need a live
comparison.

A relay experiment should test both listeners independently and
keep the existing handshake admission and deadlines. The handoff
should return the verified TLS stream to the existing connection
task, with the helper stack measured after the short-lived worker
exits. The overload case must also show that admitted handshakes
and established requests make progress together. Earlier separate
handshake runtimes starved later connection work under load. Measure
the unchanged two-socket steady state, bounded rotation and the
standard authenticated resource pair before making a retention decision.

The [isolated handoff patch](experiments/transient-tls-worker.patch)
adds an opt-in probe for admitted TCP handshakes on the public
and device listeners. Set `AGENTUPLINK_PROFILE_TLS_HELPER=1` in the relay
only. One handshake at a time can poll on a short-lived helper thread
using the listener runtime's I/O driver. The listener deadline includes
the wait for the helper. If the listener cancels or times out, the
closed reply cancels the helper future. A successful handshake returns
the stream to the original listener, which still performs its existing
identity and request admission checks. No production defaults change.

The patch preserves the roaming or shutting-down listener's existing
outer cancellation and leaves over-capacity refusal handling on its
current path. This gives the first comparison a narrow question:
whether ordinary admitted TLS can release its transient stack without
moving steady-state traffic to another runtime. The prototype includes
a focused test that aborts the waiting task, observes the helper's
future drop, and starts a following handshake. At `c88c88fed`, the
focused cancellation test passed. Locked offline checks compiled
`tunnel-public` and `tunnel-transport` on arm64 macOS, and workspace
formatting passed. The authenticated stack samples and overload and
rotation acceptance remain pending.

Hosted validation at `c88c88fed` also passed the
[macOS real-socket M1 job](https://github.com/andymac4182/agentuplink/actions/runs/53002299222/job/164111244446),
including the Redis catalog, verified relay and exit paths, and
partition and primary failover checks. The
[Windows Rust job](https://github.com/andymac4182/agentuplink/actions/runs/53002299222/job/164111244600)
passed format, lint, tests and example validation on that commit.
These jobs used the default helper-off configuration of the original
prototype. Two Linux jobs failed at the same revision. The
[M7 job](https://github.com/andymac4182/agentuplink/actions/runs/53002299222/job/164111244497)
passed the committed-write and Redis-restart cases. C243 then exited
101 in `actual-recovery-drill` after reporting `actual-cli-recovery`.
The [workspace test job](https://github.com/andymac4182/agentuplink/actions/runs/53002299222/job/164111244553)
failed `tunnel-sealed-app --test phone` because
`another_key_in_the_machines_place_stops_the_app` received an open
response. The cause of each failure remains undetermined.
The [dedicated hosted Mac run](https://github.com/andymac4182/agentuplink/actions/runs/53004597859)
at `57374140e` passed the helper unit tests and release build. The
first control fixture reached authenticated traffic on a
`VirtualMac2,1` running macOS 26.7.3. The resource profiler rejected
its sample because the retired-instruction counter did not advance.
The uploaded artifact has an empty stage report and no matched
resource rows. The failure occurred before the enabled arm ran.

The startup probe now collects verified workload, ready, open and
closed stack phases independently of the timed process counters.
The full resource profiler still rejects a non-advancing instruction
sample. The [follow-up hosted job](https://github.com/andymac4182/agentuplink/actions/runs/53012511750)
uses the same helper code and runs both startup attribution probes
at each stream count. The normal release gate still needs both
workloads on a Mac where the process instruction counter advances.

#### Hosted stack result with the multiplexed helper enabled

The [follow-up job](https://github.com/andymac4182/agentuplink/actions/runs/53012511750)
at `79835633d` completed successfully. The
[eight stack samples](hosted-tls-helper-stack-phases.jsonl)
used the same three binaries in each arm. Only the candidate relay
enabled the helper. For each probe at 32 and 64 streams the job ran
one fresh control and one candidate, in that order. All 6,144
exchanges verified. The [host and binary hashes](hosted-tls-helper-stack-host.txt)
record the arm64 macOS 26.7.3 virtual runner.

| Phase | Relay control KiB | Relay helper KiB | Combined control KiB | Combined helper KiB |
| --- | ---: | ---: | ---: | ---: |
| Listening before the first device | 144 | 144 | | |
| Verified standalone consumer TLS | 192 | 256 | | |
| Verified standalone device TLS | 208 | 144 | | |
| Authenticated ready | 208 | 144 | 272 | 208 |
| Streams open | 208 | 160 | 272 | 224 |
| Streams closed | 208 | 160 | 272 | 224 |

The values match at both stream counts. The device TLS-only row
uses the device probe, and the consumer TLS-only row uses the
consumer probe. During the standalone consumer handshake the
helper arm counted an extra 112 KiB stack mapping. That mapping
was absent at authenticated readiness. The steady open relay
saved 48 KiB and the exit held at 64 KiB, reducing combined open
stack 17.6% against the same binary with the helper off.

#### Physical Mac release comparison of the TLS helper

The [16 matched release trials](physical-tls-helper-resource-samples.csv)
used relay source `79835633d` and the published `146843b7a` exit
and fixture. The candidate launcher enables the helper before
executing the same relay binary used by the control. The
[host record and hashes](physical-tls-helper-resource-host.txt)
include the positive process-counter preflight. Four alternating
pairs at each workload verified all 393,216 exchanges on the
physical arm64 macOS 27.0 host at one worker per server.

| Workload | Instructions/exchange | Kernel switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 665,031 → 667,876 | 0.764 → 0.780 | 2,553.1 → 2,538.7 | 272 → 224 | 17,062 → 16,707 | 1.69 → 2.04 |
| 64 × 1 KiB | 176,775 → 177,147 | 0.997 → 0.973 | 3,140.1 → 3,146.8 | 272 → 224 | 27,958 → 28,622 | 2.42 → 2.14 |

The helper saved 48 KiB of open stack in every pair, confirming the
hosted screen. Median authenticated-ready stack fell from 272 KiB
to 208 KiB in both workloads. Bulk instructions rose in all four
pairs, and median throughput fell while p99 rose. Investigate
that cost before retaining the helper. The overload, rotation and
recovery gates on the enabled path and the matched `1b1c6975b`
fivefold comparison remain open.

The [multiplexed helper follow-up](experiments/multiplexed-tls-stack.patch)
removes the single-handshake wait. Apply it after the isolated
handoff patch or on `c88c88fed`. It uses one stack helper for the
single-thread runtime, caps the helper at 64 active and 64 queued
futures, and ends the helper when it has been idle for 250 ms.
Pending TLS I/O can coexist with another handshake. The caller's
existing timeout still includes its wait to submit, and a closed
reply cancels that caller's handoff. Multi-worker runtimes keep the
ordinary handshake path.

All eleven locked `tunnel-rush` tests passed on the arm64 Mac.
Strict locked Clippy passed for all targets of that crate. One test
holds a future pending while another completes on the same native
helper, then cancels the first and observes its future drop. Another
exchanges bytes through an in-memory duplex stream, waits for the
idle job queue to close, and verifies that the next handshake runs
on a new helper thread. A rustls integration test over a duplex
stream then verifies mutual TLS 1.3, passes the authenticated server
stream back to the caller for a payload read, and confirms rejection
of a client without a certificate. The stack effect and fairness
with real authenticated sockets, including connection turnover,
remain to be measured.

For isolated same-binary attribution, use the same pinned release
relay, exit, and fixture in both directories. In the candidate
directory, wrap only the relay with a launcher that exports
`AGENTUPLINK_PROFILE_TLS_HELPER=1` and then uses `exec` to launch
the pinned binary. Run the startup probe in fresh fixtures with
`--device-tls` and `--consumer-tls` separately. The authenticated
readiness snapshot occurs after attachment. The open and closed
snapshots still require every timed echo to verify.

#### Direct local consumer write selection

On `dfcb42dcb`, the experiment polls closure, deadline and actor write
directly in the local consumer handler with the existing biased order.
The forwarded path still handles peer reads through its shared helper.
Only the relay binary varies in the [16 release samples](published-local-write-selection-samples.csv).
Four alternating pairs per workload verified 393,216 exchanges with
one worker per server and the same exit and fixture binaries.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 664,656 → 665,057 | 0.723 → 0.734 | 2,858 → 2,870 | 240 → 240 | 1.85 → 1.92 |
| 64 × 1 KiB | 177,929 → 176,704 | 0.968 → 0.977 | 3,450 → 3,454 | 240 → 240 | 2.07 → 2.17 |

Instruction counts fell in three of four 1 KiB pairs, with a 0.7%
median reduction. Switches and p99 rose on both workloads. The
candidate was discarded after the paired measurements.

#### Device WebSocket write buffer reuse

The relay's Axum sockets use the patched tungstenite 0.29.0. The
0.30.0 codec serves the exit's device client and the explicit peer
WebSocket adapter. The experiment reuses unique owned payload storage
for messages of at least 16 KiB, retaining the client mask and the
existing write limits. This first variant releases a buffer of at least
16 KiB after writing all bytes. Only the 0.30.0 dependency source changes
in the locked graph relative to the published `dfcb42dcb` build.

The [32 paired samples](published-device-websocket-write-samples.csv)
verified 786,432 exchanges with one worker per server and the same
fixture executable. Each series uses four alternating pairs per
workload. The table gives control-to-candidate medians.

| Series | Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| First | 32 × 16 KiB | 680,262 → 673,810 | 0.821 → 0.819 | 2,855 → 2,811 | 240 → 240 |
| Repeat | 32 × 16 KiB | 676,907 → 672,780 | 0.855 → 0.834 | 2,857 → 2,810 | 240 → 240 |
| First | 64 × 1 KiB | 182,059 → 179,928 | 1.270 → 1.109 | 3,457 → 3,445 | 240 → 240 |
| Repeat | 64 × 1 KiB | 176,492 → 178,579 | 0.993 → 1.086 | 3,458 → 3,441 | 240 → 240 |

Open heap fell in every pair. Instructions fell in six of eight
16 KiB pairs. The first series' small-message switch reduction
reversed on repeat, and small-message throughput dropped by 7.0%
on repeat. Median bulk throughput rose in both series, while bulk
p99 rose from 1.93 to 1.98 ms and from 1.90 to 2.06 ms respectively.
The 51 standalone codec tests passed, including exact masked wire
format and partial writes. Keep the first variant out of the product.

#### CPU samples on the published build

Run the `dfcb42dcb` relay and exit with the two target workloads at
4,096 rounds and one worker per server. At the first counter read,
start `sample PID 5 2 -file OUTPUT` for each server. The instrumented
fixtures verified 393,216 exchanges. The build host was active during
the run. These elapsed-time leaf samples include blocked calls and
serve to locate paths for separate controlled comparisons.

| Workload | Server | kevent | writev | recvfrom | memmove |
| --- | --- | ---: | ---: | ---: | ---: |
| 64 × 1 KiB | Relay | 893 | 266 | 215 | 17 |
| 64 × 1 KiB | Exit | 1,376 | 39 | 44 | 14 |
| 32 × 16 KiB | Relay | 535 | 341 | 234 | 119 |
| 32 × 16 KiB | Exit | 1,055 | 161 | 72 | 84 |

The 1 KiB relay writes split between 155 samples on the public
consumer TLS path and 111 on the device TLS path. Most relay
`recvfrom` samples were under the consumer TLS deframer. The 16 KiB
run also sampled the AWS-LC GCM data path frequently. The table
reports observed stack leaves, including time spent waiting within I/O.

A second variant releases only storage adopted from a single owned
large frame, keeping the normal output allocation for batches of
smaller frames. All 52 standalone codec tests passed, including the
specific small-frame batch capacity check. The [16 follow-up trials](published-device-websocket-owned-buffer-samples.csv) verified 393,216
exchanges with the same setup.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 664,479 → 666,159 | 0.705 → 0.760 | 2,855 → 2,821 | 240 → 240 |
| 64 × 1 KiB | 176,641 → 176,536 | 0.948 → 0.951 | 3,455 → 3,461 | 240 → 240 |

The large-message heap fell by 33.4 KiB and instructions and
switches rose in every pair. Median p99 rose from 1.74 to 1.86 ms.
Small-message instructions and switches changed by less than 0.5%.
Median p99 fell from 2.15 to 2.04 ms. The second variant was also
discarded.

#### Single-buffer socket writes

The candidate dispatches an exactly one-element vectored write through
the ordinary write path in the relay loopback and shared TCP startup
wrappers. This changes both shipped binaries. Each keeps the existing
pacing, accounting and error handling, including vectored dispatch for
empty and multi-element lists. The focused package suites passed
121 tests.

The [16 paired release samples](published-single-buffer-write-samples.csv)
verified 393,216 exchanges relative to `dfcb42dcb`. They used the same
fixture executable, one worker per server and the standard four pairs
per workload. Median instructions and switches changed by less than
0.5% on both workloads. Open heap at 1 KiB fell by 6.5 KiB in the
median, with a reduction in all four pairs. Both cases touched 240 KiB
of stack on both builds. Throughput fell by about 0.6% on each workload
and p99 rose slightly. The candidate was discarded.

### Compact Redis storage at a3d01b6fc

The [16 matched release runs](redis-compact-resource-a3d01b6fc.csv)
compare two builds of `a3d01b6fc`. The stock build uses registry Redis
1.8.6. The experimental build uses the two changes in the
[compact Redis patch](evidence/redis-1.8.6-compact.patch) via a temporary
Cargo path override and matching lockfile entry. The exit and MCP
fixture executables matched by SHA-256. Only the relay executable varied.
Both builds used the same Redis TLS fixture, one worker per server,
four alternating pairs per workload and 512 rounds per stream.
All 393,216 authenticated exchanges passed.

The run used arm64 macOS 27.0, Redis 8.10.3, fixture OpenSSL 3.6.4,
and Python 3.13 with OpenSSL 3.5.8 and websockets 16.1.1. The two-CPU
mbx reservation covered the comparison from 11:53:56 to 11:58:02 UTC
on 2026-12-31. One-minute host load was 3.36 at the start and 4.41 at
the end. Memory sums both processes within each sample.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 680,630 → 677,646 | 0.943 → 0.933 | 2,078 → 1,630 | 2,854 → 2,428 | 240 → 240 | 13,833 → 14,222 | 1.92 → 2.22 |
| 64 × 1 KiB | 176,349 → 177,961 | 1.078 → 1.204 | 2,078 → 1,630 | 3,453 → 3,022 | 240 → 240 | 26,031 → 24,009 | 2.16 → 2.42 |

The compact build saved 448 KiB at ready and 426–430 KiB with streams
open in the medians, with lower heap in every pair. At 1 KiB it used
0.9% more instructions and 11.7% more switches at the median, and
throughput fell 7.8%. Stack was flat on both workloads. This screen
compares against the contemporary stock build. The combined patch
remains experimental pending a comparison that isolates removing the
unused single-dial resumption store from changing the codec buffers.

#### Resumption-only allocation attribution

A follow-up modifies only Redis 1.8.6's Tokio TLS dial to disable
resumption storage for its single-use rustls configuration. It keeps
the registry codec's initial buffer sizes. Both release builds use
`a3d01b6fc`, with the registry Redis build as control. Run a separate
fixture for each build with 64 × 1 KiB and 16 rounds. Enable
`MallocStackLogging=1` on the servers and take
`malloc_history PID -forkCorpse -noContent -allBySize` snapshots when
authenticated and idle and when all consumer streams are open. The
two fixtures verified 2,048 exchanges.

| Relay allocation stack group | Ready stock, bytes | Ready resumption-only, bytes | Open stock, bytes | Open resumption-only, bytes |
| --- | ---: | ---: | ---: | ---: |
| `10Resumption` and `create_rustls_config` | 173,184 | 0 | 173,184 | 0 |
| `handle_new_ticket` | 138,336 | 0 | 138,336 | 0 |
| `10Resumption` and `9Connector9transport` | 15,744 | 15,744 | 15,744 | 15,744 |
| `8deframer` | 123,040 | 123,040 | 460,960 | 460,960 |

Sum the byte totals of matching allocation stack lines. The first two
groups have no shared lines and account for 304.2 KiB of retained
allocations. The alternate transport's reused configuration keeps its
cache. These instrumented runs attribute allocations and are excluded
from throughput and resource timing comparisons.

#### Where open-stream allocations grew

In the resumption-only allocation trace, one relay and one exit verified
1,024 authenticated exchanges at 64 streams and 1 KiB with one worker
each. The ready snapshot had no consumer streams. The open snapshot held
all 64 after both relay queues had drained. Group each heap allocation
row by its closest named allocation site, skipping generic allocator
wrappers and virtual-memory mappings. Count each row once. For the
WebSocket task group, match the Axum upgrade callback for
`echo_stream_with_place` and the Tokio task cell allocation.

| Allocation site | Ready bytes | Open bytes | Increase bytes |
| --- | ---: | ---: | ---: |
| Relay server-side rustls deframer | 10,240 | 343,040 | 332,800 |
| Relay local echo WebSocket upgrade task | 0 | 196,608 | 196,608 |
| Relay Hyper HTTP/1 upgradeable connection | 3,072 | 101,376 | 98,304 |
| Relay actor consumer-stream admission | 0 | 74,240 | 74,240 |
| Relay receive history | 0 | 40,960 | 40,960 |
| Exit live-stream insertion | 224 | 67,872 | 67,648 |
| Exit receive history | 0 | 40,960 | 40,960 |

All 64 local echo tasks had an allocation of 3,072 bytes each. The
Hyper connection group grew by a separate 1,536 bytes per open stream.
These are observations from one instrumented fixture. The paired
uninstrumented runs below measure whole-process live heap.

#### Matched resumption-only release comparison

The [16 matched runs](redis-resumption-resource-a3d01b6fc.csv) use
`a3d01b6fc` built twice in the same worktree. The candidate applies
only the `src/aio/tokio.rs` hunk of the
[compact Redis patch](evidence/redis-1.8.6-compact.patch) using the
temporary path override. It keeps the stock multiplexed codec buffers.
The runner uses the control exit and MCP fixture executables in both
arms. Both workloads use one configured worker per server, four
alternating pairs and 512 rounds per stream. All 393,216 authenticated
exchanges passed.

The two-CPU mbx reservation covered 12:17:35–12:21:33 UTC on
2026-12-31. One-minute host load was 5.09 at the start and 3.15 at the
end. The Redis and OpenSSL versions and macOS settings match the
combined patch screen above. Memory sums both processes within each
sample before taking the median.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 674,647 → 673,695 | 0.888 → 0.893 | 2,078 → 1,759 | 2,855 → 2,541 | 240 → 240 | 13,935 → 13,514 | 2.05 → 2.01 |
| 64 × 1 KiB | 175,484 → 176,469 | 1.187 → 0.973 | 2,078 → 1,759 | 3,445 → 3,133 | 240 → 240 | 24,468 → 28,387 | 2.69 → 2.15 |

Open heap fell in all eight pairs. Switches at 1 KiB fell in all four
pairs, with an 18.1% median reduction. Instructions changed by less than
0.6% at either median. The comparison uses the contemporary stock
release as its control.

#### Production dependency validation

The production patch vendors pinned Redis 1.8.6. Compared with the
checksum-pinned crate archive, the 74 vendored Rust source paths differ
only in the Tokio connector. Each new TLS config is used for one dial,
so it disables resumption storage for that config. The separate
`redis-transport` connector reuses its config across dials and retains
its cache. Both paths keep the existing TLS verification settings.

Local validation used the dependency patch on `3c9e03ba7de9` in Git tree
`e2c2aa730890a68459de57793d55c66436747c58`. Workspace formatting and
strict Clippy passed. The locked workspace suite reported 7,269 passed,
0 failed and 479 ignored. Dependency, provenance, packaging and secret
checks passed. Live acceptance passed M1 authenticated echo and Redis
AOF restart, all seven M2 fault cases, accelerated M2, and three default
300-second rotations. The default run matched all 116,640 records with
zero replay. All 92 M7 gates passed, including Redis TLS, the signed
recovery drill across three relays and both diagnostics gates.

The dependency patch applies byte-for-byte to the publication base.
The local acceptance counts describe the tested tree above. The
[published release comparison](#matched-mac-release-at-146843b7a)
measures the clean-baseline gap separately.

### Matched Mac release at 146843b7a

The [16 paired release samples](published-146843b7a-resource-samples.csv)
compare `146843b7a` with clean `1b1c6975b`. Both builds used the
same MCP fixture and one configured worker per server. Four alternating
pairs per workload verified all 393,216 authenticated exchanges.

The two-CPU MBX reservation used arm64 macOS 27.0, Redis 8.10.3 and
the fixture with OpenSSL 3.6.4. The captured UTC timestamps run from
15:16:52 to 15:21:18 on 2026-12-31. The one-minute host
load was 4.73 at the start and 3.49 at the end. Other builds were
active at the beginning of the reservation.

| Workload | Metric | Clean baseline | Published release | Reduction | Lower pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Retired instructions per exchange | 782,554 | 675,979 | 1.16× | 4/4 |
| 32 × 16 KiB | Kernel context switches per exchange | 1.870 | 0.886 | 2.11× | 4/4 |
| 32 × 16 KiB | Open heap KiB | 5,887 | 2,537 | 2.32× | 4/4 |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |
| 64 × 1 KiB | Retired instructions per exchange | 214,252 | 176,580 | 1.21× | 4/4 |
| 64 × 1 KiB | Kernel context switches per exchange | 1.146 | 0.987 | 1.16× | 4/4 |
| 64 × 1 KiB | Open heap KiB | 5,992 | 3,143 | 1.91× | 4/4 |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |

| Workload | Exchanges/s, clean → published | p99 ms, clean → published |
| --- | ---: | ---: |
| 32 × 16 KiB | 2,261 → 15,604 | 82.92 → 2.15 |
| 64 × 1 KiB | 25,352 → 25,945 | 2.20 → 2.62 |

The 32-stream context-switch reduction ranged from 1.81× to 2.76×
across pairs. Every pair was lower. The switch-count spread remains open
for quiet-host verification. At 64 streams, median throughput rose 2.3%
while p99 rose from 2.20 to 2.62 ms.

The published release met zero of eight fivefold checks. The checker
uses the unrounded ratio of medians of the combined relay and exit totals.

### Relay and exit budgets

Use the [clean-baseline comparison](published-146843b7a-resource-samples.csv)
to derive each combined limit from the clean median, then report the
published relay and exit medians separately. The gate still sums both
processes within each run before taking its median.

| Workload | Metric | Combined 5× limit | Published relay | Published exit |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Instructions/exchange | 156,511 | 434,097 | 241,786 |
| 32 × 16 KiB | Switches/exchange | 0.374 | 0.316 | 0.570 |
| 32 × 16 KiB | Open heap KiB | 1,177.5 | 1,828.2 | 709.2 |
| 32 × 16 KiB | Touched stack KiB | 108.8 | 176.0 | 64.0 |
| 64 × 1 KiB | Instructions/exchange | 42,850 | 116,051 | 60,651 |
| 64 × 1 KiB | Switches/exchange | 0.229 | 0.581 | 0.410 |
| 64 × 1 KiB | Open heap KiB | 1,198.4 | 2,326.6 | 816.0 |
| 64 × 1 KiB | Touched stack KiB | 108.8 | 176.0 | 64.0 |

On both workloads, each process alone exceeds the combined instruction
budget. At 64 streams the same holds for switches. Changes confined to
one process therefore cannot meet those targets if the other process
retains its measured cost. For stack, the 108.8 KiB combined limit fits
six 16 KiB pages. If the exit stays at 64 KiB, the relay can touch at
most 32 KiB. This makes ordinary one-page stack savings insufficient
on their own.

### The heap budget before consumer streams open

The same [16 paired release samples](published-146843b7a-resource-samples.csv)
also contain ready-state heap. The runner checks for zero consumer
streams, one authenticated device session, two device sockets and empty
relay queues and replay before and after this snapshot.

| Workload | Published ready heap KiB | Published open heap KiB | 5× open heap limit KiB | Excess at ready KiB |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 1,759.8 | 2,537.4 | 1,177.5 | 582.3 |
| 64 × 1 KiB | 1,759.8 | 3,142.5 | 1,198.4 | 561.4 |

Even if stream handling added zero heap, the measured ready state would
exceed each workload's open-heap limit by 561–582 KiB. The goal needs
reductions in both the authenticated ready state and allocations that
grow with consumer connections.

The earlier resumption-only allocation trace can be grouped further
by the nearest named allocation site and its Redis caller. The groups
below are disjoint. They describe the instrumented relay before any
consumer opens, so their byte totals should not be subtracted from the
uninstrumented release medians.

| Redis allocation site | Ready bytes |
| --- | ---: |
| Multiplexed codec read buffers | 112,640 |
| Multiplexed codec write buffers | 112,640 |
| Rustls receive storage under redis-rs Tokio TLS dial | 112,640 |
| Owned certificates under redis-rs Tokio TLS dial | 67,584 |
| Catalog batch task queues | 64,768 |
| Catalog authority lane actor queues | 25,344 |
| Catalog renewal request queue | 13,056 |

The three buffer groups together account for 330 KiB. The catalog starts
one general connection, four authorization lanes, two maintenance lanes
and four owner lanes. The existing transport option can move six
lanes without changing this topology or their authority rules. To
measure the effect on the retained release, use the same pinned binaries
in both arms and compare the existing settings:

```sh
python3 -IB scripts/auth_resource_pair.py PINNED_BINARIES PINNED_BINARIES \
  --pairs 4 --redis-transports off authorization
```

The runner records the selected transport in the CSV and verifies it
through the fixture. The existing [transport qualification](redis-transport-switch.md#the-judge)
still applies to any proposed change to the production default.

#### Untimed Redis lane heap snapshot

The [two snapshots](redis-lane-heap-snapshot.jsonl) reused pinned
`146843b7a` binaries and ran one fixture per setting on an arm64 Mac.
The ready snapshot has an authenticated device and no consumers.
The open snapshot follows one verified 1 KiB echo on each of 64
consumer streams, with the streams still open. In both phases the
runner checked the session, socket, stream and empty queue gauges
before and after measuring live heap. Another acceptance suite ran
on the host, and the probe did not time the exchanges.

| Redis transport | Ready heap KiB | Open heap KiB |
| --- | ---: | ---: |
| `off` | 1,763.4 | 2,888.8 |
| `authorization` | 1,631.1 | 2,892.8 |

The alternate transport used 132.3 KiB less ready heap in these
two fixtures. Open heap was 4.0 KiB higher in its fixture. This
single pair shows where to look for savings. The paired release
screen is still needed to establish a repeatable open-heap effect.

```sh
python3 -IB docs/experiments/redis-lane-heap-snapshot.py scripts PINNED_BINARIES
```

#### Matched release comparison of Redis lane transports

The [16 matched runs](published-redis-lane-resource-samples.csv)
reused all three `146843b7a` release executables on physical arm64
macOS 27.0. Only the selected Redis transport changed, from `off`
to `authorization`. The fixture verified that the selected
transport was active. There were four alternating pairs of 512
rounds per workload, one worker per server, and 393,216 verified
exchanges. The two-CPU reservation covered 19:10:04–19:13:48 UTC
on 2026-12-31. The host's one-minute load averaged 1.69 before the
run and 1.70 at the end.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 666,091 → 666,396 | 0.771 → 0.779 | 1,763.8 → 1,631.6 | 2,543.4 → 2,551.3 | 240 → 240 | 1.94 → 2.03 |
| 64 × 1 KiB | 177,674 → 178,155 | 0.960 → 1.005 | 1,763.8 → 1,631.5 | 3,138.1 → 3,148.3 | 240 → 240 | 2.14 → 2.30 |

The authorization transport saved about 132 KiB before clients
connected in both workloads, consistent with the untimed snapshot.
Once clients were open, median heap was about 8 and 10 KiB higher.
Median throughput fell from 16,894 to 16,827 exchanges/s at 32 streams
and from 28,854 to 28,198 at 64. This comparison provides no basis
for changing the default Redis transport to improve open heap.

For heap attribution, subtract the control value from the
authorization value for each process within each pair, then take
the median. Negative values mean the authorization arm used less
heap. These differences are separate from the combined medians above.

| Workload | Process | Ready difference KiB | Open difference KiB | After-close difference KiB |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Relay | −132.1 | +7.8 | −134.6 |
| 32 × 16 KiB | Exit | 0.0 | −2.0 | −2.8 |
| 64 × 1 KiB | Relay | −132.2 | +7.9 | −131.2 |
| 64 × 1 KiB | Exit | 0.0 | +0.4 | +0.9 |

The ready-state savings return after the clients close. The loss
of those savings while clients are open comes mainly from the
relay. To find the associated allocation sites, compare ready,
open and after-close relay traces in fresh fixtures for both
transports using the existing no-content malloc history probe.
Keep those instrumented traces separate from release timing.

#### Compact Redis batch queue slots

The [isolated patch](experiments/redis-compact-batch-queue.patch)
allocates a queue item after the caller reserves a slot. The actor
takes the item out of its box before checking its deadline or
gathering it into a batch. Queue capacity, ticket transitions,
FIFO order, deadlines and Redis commands use their existing rules.

At `deb58ec05` on arm64 macOS, a temporary layout check in the
patched crate reported 144 bytes for the inline item and eight bytes
for the pointer-sized slot. A 32-slot block therefore has 4,352
fewer bytes of slot storage, or 46.75 KiB across eleven lanes if
each retains one block. This estimate excludes allocator rounding.
Pending commands now have a separate allocation until the actor
consumes them. Measure admission throughput and latency during
concurrent opens as well as ready and open heap. A full queue may
cost more than the inline representation.

Workspace formatting and 33 Redis batch behavior tests passed with
the patch, in addition to the layout check. The tests use in-memory
connections and cover cancellation before dispatch, FIFO order,
deadline handoff, transaction replies and Redis silence. Matched
release measurements and live authority restart and recovery
checks remain pending.

#### Smaller initial buffers for owner lanes

The [owner-lane experiment](experiments/redis-owner-buffers.patch) is
separate from the alternate transport. On standalone Redis it sets
only the four owner lanes' initial codec read and write allocations
to 1 KiB. Those lanes still have independent connections and apply
the same command, write-backpressure, deadline and run-ID checks.
The authorization, maintenance and general lanes keep their initial
buffer sizing. Redis Cluster keeps its existing connector. This
isolates a maximum of 56 KiB of nominal initial capacity before any
buffer grows, based on two 8 KiB buffers per owner lane.

Apply the patch to `c78d25842`. A one-job locked offline MBX check of
`tunnel-catalog --lib` passed. For a same-binary comparison, set
`AGENTUPLINK_PROFILE_REDIS_OWNER_BUFFERS=1` only in the candidate
relay. Use the standard resource runner and check owner claim, release,
reconnect and Redis restart before considering retention. No release
resource or recovery runs have been made with this patch.

#### Current-thread I/O event capacity

The resumption-only allocation trace attributed 49,152 bytes to
Mio's event collection in each process. The
[current-thread I/O event patch](experiments/current-thread-io-events.patch)
adds an experiment setting on the one-worker path in the relay and
exit. The control uses the Tokio 1.55.1 default of 1,024 events.
The candidate sets a capacity of 256. The
[earlier 128-event screen](#io-and-tls-record-experiments) saved open
heap and increased switches on the large workload.

The [16 physical Mac release trials](io-event-capacity-resource-samples.csv)
use one patched `4ca6adbb9` relay and exit and one pinned MCP fixture
across both arms. Four alternating pairs at each workload verified
393,216 exchanges. The [host record](io-event-capacity-resource-host.txt)
contains the positive counter preflight, build inputs and executable
hashes. The one-minute host load went from 4.95 to 3.64 during the
two-CPU reservation.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 649,580 → 646,920 | 0.903 → 0.845 | 2,373.9 → 2,325.8 | 240 → 240 | 15,701 → 15,756 | 2.06 → 1.93 |
| 64 × 1 KiB | 178,330 → 178,797 | 1.033 → 1.041 | 2,901.8 → 2,839.5 | 240 → 240 | 26,430 → 26,644 | 2.45 → 2.30 |

Open heap fell in all four pairs for each workload, by 48.1 and
62.2 KiB at the median. Ready heap fell by about 48 KiB in both
workloads. Large-message switches and p99 fell in three of four pairs.
Small-message instructions were lower in one of four pairs and
switches were lower in two of four. Both medians rose slightly.
Touched stack was identical in every pair. The capacity change
remains an experiment. The control here measures the incremental
effect on the compact TLS revision. The fivefold gate uses the
separate clean `1b1c6975b` control.

Apply the patch at `4ca6adbb9` in an isolated worktree and build
release `tunnel-relay` and `tunnel-exit-node` with MBX and
`--locked`. Put them and the pinned fixture in one binary directory.
Run the comparison on a physical Mac with the Python dependencies of
the authenticated profiler available:

```sh
python3 -IB scripts/auth_resource_profile.py --check-counters
PYTHONPATH=scripts mbx reserve --cpus 2 -- python3 -B \
  docs/experiments/compare-io-event-capacities.py /path/to/pinned-binaries > paired.csv
python3 -IB scripts/compare_auth_resources.py paired.csv base candidate \
  --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

### Fresh clean-baseline comparison after Redis consolidation

The [16 paired release trials](post-redis-clean-baseline-samples.csv)
compare clean `1b1c6975b` with `76865805e`, which includes compact
TLS receive buffers and Redis consolidation. Both arms use the
same MCP fixture and one worker per server. Four alternating pairs
at each workload verified 393,216 exchanges. The physical macOS
arm64 [host record](post-redis-clean-baseline-host.txt) includes the
counter preflight, source revisions and executable digests. The
reported one-minute load moved from 5.20 to 4.21 during the
two-CPU reservation.

| Workload | Metric | Clean | Candidate | Reduction | Further cut for 5× |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Retired instructions per exchange | 763,129 | 653,735 | 1.17× | 76.65% |
| 32 × 16 KiB | Kernel switches per exchange | 1.562 | 1.069 | 1.46× | 70.77% |
| 32 × 16 KiB | Open heap KiB | 5,892.0 | 2,225.2 | 2.65× | 47.04% |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× | 54.67% |
| 64 × 1 KiB | Retired instructions per exchange | 211,386 | 177,786 | 1.19× | 76.22% |
| 64 × 1 KiB | Kernel switches per exchange | 1.169 | 1.084 | 1.08× | 78.42% |
| 64 × 1 KiB | Open heap KiB | 5,993.8 | 2,742.1 | 2.19× | 56.28% |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× | 54.67% |

Seven metric rows were lower in every pair. Small-message switches
were lower in three of four. The checker passed zero of eight
fivefold criteria. Large-message median throughput rose from 2,260
to 13,739 verified exchanges/s and p99 fell from 80.52 to 3.03 ms.
Small-message throughput moved from 23,314 to 23,591 exchanges/s
and p99 from 3.83 to 3.20 ms.

The post-consolidation median heap before consumer streams open was
about 1,409 KiB in both workloads. It exceeds the open heap limits of
1,178.4 and 1,198.8 KiB, respectively. Reducing per-stream allocations
alone cannot meet the open heap target.

An instrumented follow-up reused the same candidate binaries and
verified a further 1,536 exchanges in separate 16-round fixtures.
Take ready and open snapshots with `MallocStackLogging=1` on the
servers and `malloc_history PID -forkCorpse -noContent -allBySize`.
Use one worker per server and the authenticated profiler's
`--stack-details` flag. At 64 × 1 KiB, the relay's largest growing
allocation sites were the WebSocket upgrade task (192 KiB), the
Redis shared driver's poll (181 KiB net), server-side rustls
deframer (114 KiB) and the HTTP/1 upgradeable connection (96 KiB).
Four zeroed allocations from one shared driver poll site accounted
for 192 KiB of its open live heap and were absent at ready and at
32 × 16 KiB. The site's growth is consistent with the driver
promoting its reusable read scratch on four connections. The
instrumented fixtures are excluded from the paired measurements.

Run the existing [fivefold checker](#checking-the-fivefold-goal)
on the saved CSV. Check whether reclaiming promoted read scratch
after the driver drains preserves RESP framing, pipelined replies
and burst performance. Compare it with the same post-consolidation
revision before considering a default change.

#### Release promoted Redis scratch at a drained pipeline

The [candidate patch](experiments/redis-promoted-input.patch) releases
the shared driver's promoted input scratch after its current work
drains. A driver keeps the promoted scratch while it owes a reply,
has a parcel waiting, or still holds outbound bytes. Its next ordinary
read starts with the existing small scratch. RESP parsing, lease and
authorization rules, deadlines and reply budgets are unchanged.

The regression test fills the small scratch with the first fragment
of a bulk reply. It verifies the full payload, checks that the
connection keeps promoted scratch while a second reply is due, then
checks the second reply and releases the scratch. The final assertion
failed on the control. The candidate passed all 181 Redis transport
library tests, workspace formatting and strict Clippy for the crate's
targets.

The [16 paired trials](redis-promoted-input-resource-samples.csv)
vary only the optimized relay at source `76865805e`. Both arms use the
same pinned exit and fixture and one worker per server on the
[physical Mac](redis-promoted-input-resource-host.txt). They verified
393,216 exchanges.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 647,313 → 647,710 | 0.887 → 0.888 | 1,409.4 → 1,409.3 | 2,225.9 → 2,104.9 | 240 → 240 | 2.17 → 2.10 |
| 64 × 1 KiB | 179,123 → 178,737 | 1.022 → 1.002 | 1,408.8 → 1,409.3 | 2,743.0 → 2,620.9 | 240 → 240 | 3.13 → 2.29 |

Open heap fell in every pair, by 121.0 and 122.2 KiB at the
median. Steady-state instructions changed by less than 0.3%.
Median throughput rose from 15,564 to 15,616 exchanges/s at 32
streams and from 26,387 to 26,841 exchanges/s at 64. The stack was
identical in all arms. The ready heap still exceeds the fivefold
open-heap limit on both workloads.

The [admission follow-up](redis-promoted-input-admission-samples.csv)
uses four alternating fresh-fixture pairs. Each fixture admits and
verifies a first echo on three consecutive bursts of 64 authenticated
streams at 1 KiB, closing all streams and waiting for zero before the
next burst. This verifies 1,536 opens. Measure until all first echoes
are verified, excluding the close and settle interval. The following
medians aggregate both servers per burst and take the median of the
two reopening bursts per fixture before summarizing reopening pairs.

| Burst | Elapsed ms | Instructions per verified open | Switches per verified open |
| --- | ---: | ---: | ---: |
| First | 89.82 → 83.44 | 4,292,073 → 4,167,218 | 13.82 → 13.15 |
| Reopened | 92.62 → 92.64 | 4,233,010 → 4,206,662 | 14.85 → 13.89 |

For reproduction, build stock and patched release relays through
MBX at `76865805e`, with `--locked`. Give the standard paired
profiler the two pinned binary directories. Use the same exit and
MCP fixture in each. Run repeated admission separately under its
own two-CPU MBX reservation:

```sh
PYTHONPATH=scripts mbx reserve --cpus 2 -- python3 -B \
  docs/experiments/compare-authenticated-admission.py BASE_BINARIES CANDIDATE_BINARIES
```

The integration at `6bd0046dff` passed workspace formatting,
strict locked Clippy, and 7,242 workspace tests across 306 suites
with 479 ignored. The same revision passed all 92 registered M7
gates on the physical Mac, including Redis Cluster, Redis restart,
signed recovery, and the diagnostics captures. M1 authenticated
echo and AOF restart passed on the same revision. M2 passed the
accelerated rotation and fault cases, then three actual 300-second
rotations with 114,865 verified records and zero replay. The
Docker container and image inventories matched before and after
the live suite. The measured driver change is integrated as
`c4c1f5a55b`.

### Published scratch reclamation versus clean baseline

The [16 physical Mac release trials](redis-scratch-clean-baseline-samples.csv)
compare clean `1b1c6975b` with the published `2e0aef37d` release.
Both arms use the same MCP fixture, one worker per server, and
four alternating pairs of 512 rounds per workload. The
[host record](redis-scratch-clean-baseline-host.txt) contains the
counter preflight, source revisions and executable digests. The
one-minute load moved from 2.72 to 4.42 during the two-CPU
reservation. All 393,216 exchanges were verified.

| Workload | Metric | Clean | Published | Reduction | Further cut for 5× |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Retired instructions per exchange | 772,471 | 643,671 | 1.20× | 76.00% |
| 32 × 16 KiB | Kernel switches per exchange | 1.685 | 0.761 | 2.21× | 55.72% |
| 32 × 16 KiB | Open heap KiB | 5,886.8 | 2,095.5 | 2.81× | 43.81% |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× | 54.67% |
| 64 × 1 KiB | Retired instructions per exchange | 213,078 | 179,386 | 1.19× | 76.24% |
| 64 × 1 KiB | Kernel switches per exchange | 1.159 | 0.976 | 1.19× | 76.26% |
| 64 × 1 KiB | Open heap KiB | 5,988.1 | 2,617.4 | 2.29× | 54.24% |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× | 54.67% |

The published release was lower in all four pairs for each metric.
The fivefold checker passed zero of eight criteria. Ready heap
fell from about 2,027 KiB to 1,410 KiB in both workloads and still
exceeds the open-heap targets of about 1,177 and 1,198 KiB. At
32 streams, median throughput rose from 2,261 to 17,291 verified
exchanges/s and p99 fell from 80.92 to 2.03 ms. At 64 streams,
throughput rose from 25,755 to 28,359 exchanges/s and p99 moved
from 2.13 to 2.12 ms. The [separate relay-only comparison](#release-promoted-redis-scratch-at-a-drained-pipeline)
isolates the scratch change from the earlier production changes.

### 64 KiB ready carrier batches

The [experimental patch](experiments/carrier-ready-batches-64k.patch)
raises the ready-frame batch target from 16 to 64 KiB. It leaves
the control WebSocket buffer, queue byte bounds, and reader limits
at their existing values. The write takes only frames already
queued and returns a barrier, close, or separately charged frame
to the caller in order. The candidate passed six relay and four
exit batching tests, including queue accounting and barrier order.

The [16 paired release trials](carrier-ready-batches-64k-samples.csv)
use `2e0aef37d` as both arms' source and the same fixture executable.
The [host record](carrier-ready-batches-64k-host.txt) pins the
patch, binaries and positive instruction-counter preflight.
Four alternating pairs per workload on physical arm64 macOS
verified 393,216 exchanges at one worker per server. The one-minute
load moved from 1.71 to 2.47 over the two-CPU reservation.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,603 → 613,581 | 0.774 → 0.792 | 2,095.0 → 2,203.2 | 240 → 240 | 17,251 → 17,538 | 2.05 → 1.79 |
| 64 × 1 KiB | 179,454 → 178,693 | 0.943 → 0.950 | 2,616.1 → 2,677.9 | 240 → 240 | 28,937 → 28,891 | 2.14 → 2.12 |

Instructions fell in every pair. For large messages, the combined
median fell by 4.81% while median switches rose by 2.33%. Large
switches and open heap were higher in every pair. Heap also rose
in every small-message pair. In the marginal process medians,
relay instructions fell from 413,037 to 399,593 per large exchange
and exit instructions from 231,472 to 214,187. Large-message exit
heap rose from 701 to 798 KiB, and small-message exit heap from
798 to 858 KiB. A relay-only comparison follows.

Build the control and patched releases through MBX with `--locked`
from the named source, pin the same fixture in both directories,
and run the standard [paired profiler](../scripts/auth_resource_pair.py).
To isolate the relay, hold the published exit binary fixed and
vary only the relay.

#### Relay-only 64 KiB batch target

The [16 paired relay-only trials](carrier-ready-batches-64k-relay-samples.csv)
keep the `2e0aef37d` exit and fixture identical in both arms. The
candidate uses the previously measured 64 KiB relay without a
rebuild. Its [host record](carrier-ready-batches-64k-relay-host.txt)
pins both relay digests and the shared exit and fixture. Four pairs
per workload verified 393,216 exchanges on the physical Mac at one
worker per process.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,712 → 629,462 | 0.762 → 0.772 | 2,095.0 → 2,099.7 | 240 → 240 | 17,262 → 17,461 | 2.02 → 1.99 |
| 64 × 1 KiB | 179,856 → 177,946 | 0.991 → 0.943 | 2,617.2 → 2,627.8 | 240 → 240 | 28,639 → 28,847 | 2.16 → 2.31 |

Instructions fell in all four pairs for both workloads. Switches
fell in two of four pairs on each workload. Median open heap rose
about 5 KiB and 11 KiB at 32 and 64 streams. The small-message
p99 rose 7.0% and was higher in three of four pairs. The relay-only
candidate remains experimental, and the production batch target
stays at 16 KiB.

### Where the relay and exit block

Four targeted Xcode System Trace 27.3 recordings of published
`2e0aef37d` on the physical arm64 Mac captured a four-second
interval while issuing continuous authenticated requests. Each
fixture warms both endpoints, verifies exchanges for about five
seconds and captures one process. The two endpoint captures for
each workload are separate runs. All 425,376 exchanges verified.
The [sample counts](auth-scheduler-samples.csv) select only
the profiled fixture process by PID. The reported one-minute host
load increased from 2.66 to 17.84 across recording and trace
processing.

| Workload | Process | Blocked stacks | Blocked in `kevent` | Runnable stacks |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Relay | 11,995 | 11,912 | 3,736 |
| 32 × 16 KiB | Exit | 27,110 | 27,083 | 2,811 |
| 64 × 1 KiB | Relay | 53,833 | 53,786 | 4,437 |
| 64 × 1 KiB | Exit | 33,012 | 33,002 | 3,852 |

At least 99.3% of sampled blocked stacks have `kevent` at the leaf
in each recording. Those stacks proceed through Mio's poll and
Tokio's I/O driver. Socket calls including `writev` and
`recvfrom` also appear in runnable samples. The 64-stream relay
had the greatest number of sampled blocked waits. This localizes
the observed blocking to the runtime's I/O park, which also
services timer and task wake notifications. The trace does not
identify whether a socket wakes repeatedly for a partial TLS
record or receives a newly produced record. The fivefold
comparison uses separate uninstrumented process counters.

Run the [targeted recorder](experiments/capture-auth-scheduler.py)
with the authenticated profiler's Python dependencies and the
published binary directory. It writes one private trace per
workload and endpoint. The [summary script](experiments/summarize-auth-scheduler.py)
reports counts for the PID recorded in each fixture's `profile.json`.

```sh
PYTHONPATH=scripts mbx reserve --cpus 2 -- python3 -B \
  docs/experiments/capture-auth-scheduler.py PINNED_BINARIES /tmp/auth-scheduler
capture=/tmp/auth-scheduler/64x1024-relay
for schema in context-switch thread-state context-switch-sample; do
  xcrun xctrace export --input "$capture/profile.trace" \
    --xpath "/trace-toc/run[@number='1']/data/table[@schema='$schema']" \
    --output "$capture/$schema.xml"
done
pid=$(python3 -Bc 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$capture/profile.json")
python3 -B docs/experiments/summarize-auth-scheduler.py "$capture" "$pid"
```

#### Scheduler driver call sites on the 16 KiB workload

The 32-stream exit's four-second syscall capture recorded 46,948
`kevent` calls. Group the exit PID's syscall stacks by the
image-relative call instruction inside Tokio's single-thread
scheduler `Context::park_internal`. All `kevent` calls in this
sample have one of the following call sites.

| Exit call offset | Driver path in the pinned release | Calls |
| --- | --- | ---: |
| `0xcb0dac` | `Driver::park_timeout` from the scheduler's nonblocking driver poll | 27,515 |
| `0xcb0f18` | Timer-managed wait through `Context::park` | 19,433 |

The compiler inlines the timeout driver in the recorded stack,
so the normalized address distinguishes these paths. The pinned
Tokio source passes zero duration from `park_yield` and calls the
driver after the configured task-poll interval. Runnable work
that appears before an idle park can also trigger a nonblocking
poll. These are syscall counts, independent of the kernel context
switch counts. The 27,515 calls give an upper bound on the number
eligible for a longer interval between event checks.

Reuse the syscall XML from the 32-stream exit capture below and
the published `2e0aef37d` exit with SHA-256
`9ed68528a188c67f1ed0ef6a0d8497b2ffb8e3633e9b817f3927c1524f332098`.
The [call-site parser](experiments/summarize-auth-kevent-sites.py)
removes the trace image's load address. The two linked addresses
in this binary disassemble to the driver calls above.

```sh
python3 -B docs/experiments/summarize-auth-kevent-sites.py \
  "$capture/syscall.xml" "$pid" tunnel-exit-node
xcrun llvm-objdump -d --start-address=0x100cb0dac --stop-address=0x100cb0db0 PINNED_EXIT
xcrun llvm-objdump -d --start-address=0x100cb0f18 --stop-address=0x100cb0f1c PINNED_EXIT
```

#### Relay and exit event polling across both workloads

The same four scheduler recordings contain syscall tables for both
workloads and roles. Use the call-site parser above on each
capture, passing `tunnel-relay` for the relay recordings. The
`2e0aef37d` relay with SHA-256
`9209b92f0f969329404117dc6b990e02ce4ec7825024e881cd3f666553971693`
uses offset `0x1d5626c` for the nonblocking poll and `0x1d563d8`
for the wait path. The exit offsets match the earlier exit
recording. The counts below select one process per capture.

| Workload | Endpoint | Nonblocking driver polls | Timer-managed waits |
| --- | --- | ---: | ---: |
| 32 × 16 KiB | Relay | 4 | 28,455 |
| 32 × 16 KiB | Exit | 27,515 | 19,433 |
| 64 × 1 KiB | Relay | 6 | 87,580 |
| 64 × 1 KiB | Exit | 39,594 | 22,362 |

The relay's wait path accounts for more than 99.98% of its
`kevent` calls in both captures. The exit's nonblocking driver
path accounts for 58.6% and 63.9% of its calls respectively.
This motivates varying the exit's scheduler interval with the
relay binary held fixed. Measure retired instructions and kernel
context switches with the matched release runner.

#### Split exit reads on the 16 KiB workload

The syscall table from the same 32-stream exit recording contains
117,928 exit `recvfrom` calls during the four-second capture. On one
socket, all 22,221 successful reads that requested and received 14,870
bytes immediately followed a successful 1,536-byte read on that same
thread and socket. Those reads total 16,406 bytes per pair, the wire
length of a full 16 KiB TLS 1.3 application record with the observed
overhead. The syscall trace records lengths and order. Each pair
used two consecutive syscalls.
The release comparison will measure the system-wide effect of giving
only the exit's authenticated device data connection a larger
steady-state read buffer, including its open-heap cost.

```sh
capture=/tmp/auth-scheduler/32x16384-exit
xcrun xctrace export --input "$capture/profile.trace" \
  --xpath "/trace-toc/run[@number='1']/data/table[@schema='syscall']" \
  --output "$capture/syscall.xml"
pid=$(python3 -Bc 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$capture/profile.json")
python3 -B docs/experiments/summarize-auth-record-reads.py "$capture/syscall.xml" "$pid"
```

#### Matched comparison of larger exit reads

The [experiment](experiments/exit-full-record-read.patch) uses the
existing maximum wire-record capacity for steady-state reads on the
exit's authenticated WebSocket data connection. The preference is set
after TLS completes. It applies to the normal data socket and a
rotation candidate. The control socket, relay and fixture use the
published behavior. Record parsing and size limits are unchanged.

The [16 paired samples](exit-full-record-read-samples.csv) compare
against published `2e0aef37d` with the same relay and fixture binaries
and one configured worker per server. All 393,216 exchanges verified.
The [host record](exit-full-record-read-host.txt) contains the
counter preflight, records host load at the start and end of the
reservation and pins the executables by SHA-256.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 663,377 → 656,746 | 0.925 → 0.898 | 2,094.2 → 2,117.3 | 240 → 240 | 13,447 → 14,397 | 2.11 → 2.15 |
| 64 × 1 KiB | 180,957 → 184,576 | 0.995 → 1.080 | 2,614.5 → 2,640.3 | 240 → 240 | 25,900 → 23,685 | 2.12 → 2.69 |

The 16 KiB workload used fewer instructions in three of four pairs,
with a 1.0% median reduction. Its switch count fell in two pairs.
The 1 KiB workload's median switch count rose 8.6% and p99 rose
26.5%. Ready heap rose in all eight pairs, by about 18 KiB in seven
and 57 KiB in one. Keep the compact device read buffer in production.

Apply the patch to `2e0aef37d` in a separate worktree and build with
`cargo build --locked --release -p tunnel-exit-node --bin tunnel-exit-node`
through MBX. Place that exit beside the pinned published relay and MCP
fixture. Use the matched runner for four pairs, with the pinned
published binary directory as the control.

### Running-stack attribution

Time Profiler records running threads and their call stacks. The
summary reports sample weights in nanoseconds for the selected
fixture process. The combined relay and exit retired-instruction
totals still come from the separate uninstrumented paired gate.
[Apple’s Instruments profiling guidance](https://developer.apple.com/videos/play/wwdc2025/308/)

On the physical M1 Pro, the synthetic CPU control produced 3,429
running Time Profiler stacks, all mapped to its known hot function.
The same recording configured CPU Counters to sample after every
one million retired instructions with `INST_ALL`. The selected
process had 10,981 hardware counter samples with no exported stacks.
The Time Profiler capture therefore reports running-stack time
weights independently of the retired-instruction count.

Four [published-binary recordings](evidence/mesh/auth-running-stacks-2e0aef37.json) verified 429,504 exchanges. Each recording sampled one fixture process for four seconds. Only running samples from that PID contribute to the table. The table omits the other leaf sites.

| Workload | Process | Running samples | `writev` | `recvfrom` | `memmove` | AWS-LC GCM | `kevent` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | relay | 3,159 | 729 | 486 | 442 | 677 | 53 |
| 32 × 16 KiB | exit | 1,879 | 444 | 179 | 237 | 337 | 55 |
| 64 × 1 KiB | relay | 2,110 | 567 | 479 | 41 | 90 | 159 |
| 64 × 1 KiB | exit | 1,147 | 188 | 150 | 41 | 49 | 71 |

In the 64-stream relay capture, `writev` and `recvfrom` account for 49.6% of running samples. They account for 29.5% on the exit. The 16 KiB captures also spend substantial running time in copying and AWS-LC GCM. The sampled socket read and write stacks pass through rustls. These counts describe running-time samples, while each hardware metric for acceptance is evaluated separately.

Run the existing authenticated fixture with the Time Profiler
template. Each workload records the relay and exit separately while
verifying the same application exchanges. Export and summarize only
the PID recorded by that fixture.

```sh
PATH="/opt/homebrew/opt/openssl@3/bin:$PATH" PYTHONPATH=scripts mbx reserve --cpus 2 -- python3 -B \
  docs/experiments/capture-auth-scheduler.py PINNED_BINARIES /tmp/auth-running \
  --template 'Time Profiler'
capture=/tmp/auth-running/64x1024-relay
xcrun xctrace export --input "$capture/profile.trace" \
  --xpath "/trace-toc/run[@number='1']/data/table[@schema='time-profile']" \
  --output "$capture/time-profile.xml"
pid=$(python3 -Bc 'import json,sys; print(json.load(open(sys.argv[1]))["pid"])' "$capture/profile.json")
python3 -B docs/experiments/summarize-auth-scheduler.py "$capture" "$pid" --time-profile
```

### ThinLTO release comparison

The control and candidate both use the published `2e0aef37d` source
and locked dependencies. The candidate relay and exit are rebuilt
with `CARGO_PROFILE_RELEASE_LTO=thin`. The MCP fixture is the original
pinned executable in both arms. Four alternating pairs per workload
verified all 393,216 exchanges at one configured worker per server.
The [16 samples](release-thin-lto-samples.csv) and
[host and binary manifest](release-thin-lto-host.txt) record the
comparison.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 646,561 → 640,579 | 0.784 → 0.812 | 2,099.3 → 2,100.4 | 240 → 240 | 16,784 → 17,032 | 2.07 → 2.08 |
| 64 × 1 KiB | 178,876 → 177,954 | 0.937 → 1.015 | 2,614.9 → 2,617.5 | 240 → 240 | 27,288 → 28,378 | 2.13 → 2.14 |

ThinLTO reduced instructions in seven of eight pairs. Median switch
counts rose 3.5% and 8.4%, with an increase in three of four pairs
per workload. Open heap changed by at most 0.1% in the medians and
the touched-stack totals matched in all trials. Keep the existing
release profile for production.

Build the candidate from the clean pinned source through MBX with:

```sh
CARGO_PROFILE_RELEASE_LTO=thin cargo build --locked --release \
  -p tunnel-relay --bin tunnel-relay -p tunnel-exit-node --bin tunnel-exit-node
```

Use the same fixture binary and invoke the authenticated paired runner
with four pairs, passing the pinned published release as the control.

### Longer single-thread exit scheduler interval

The [experiment patch](experiments/scheduler-event-interval.patch)
sets the Tokio event interval to 127 task polls for a one-worker
runtime, from the default of 61 at `2e0aef37d`. The paired
comparison uses only the rebuilt exit. Both arms use the pinned
published relay and MCP fixture. The multi-worker exit keeps the
ordinary runtime settings.

The first attempt reached the 32-stream candidate warm-up with
461 bytes still present in the relay queue gauge. The settled
stream assertion stopped that attempt. A fresh run used the same
binaries and the same warm-up and settled checks. Its
[16 samples](exit-scheduler-event-interval-samples.csv) verified
393,216 exchanges. The [host record](exit-scheduler-event-interval-host.txt)
includes the counter preflight and binary checksums.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,303 → 649,335 | 0.774 → 0.812 | 2,098.8 → 2,098.8 | 240 → 240 | 17,193 → 16,590 | 1.87 → 2.04 |
| 64 × 1 KiB | 180,433 → 179,098 | 0.9614 → 0.9616 | 2,620.5 → 2,626.6 | 240 → 240 | 28,533 → 28,252 | 2.16 → 2.35 |

Exit Unix calls per exchange moved from 3.402 to 3.603 at 16 KiB
and from 1.694 to 1.653 at 1 KiB. Combined median switches rose
4.95% on the larger messages and held within 0.02% on the smaller
messages. Median p99 rose 9.4% and 8.9%. Keep the default Tokio
event interval in production.

Apply the patch in a detached `2e0aef37d` worktree. Build the
exit through MBX using
`cargo build --locked --release -p tunnel-exit-node --bin tunnel-exit-node`.
Create the candidate binary directory with that exit and the two
pinned executables. Run the authenticated four-pair comparison.

### Reuse one grown exit TLS buffer

The [one-poll reuse experiment](experiments/exit-tls-one-idle-reuse.patch)
enables reuse after the exit’s authenticated data WebSocket opens.
The compact reader arms one allowance only when growing for a record
with a structurally valid header and an on-wire size of at least
8 KiB. An empty `WouldBlock` can spend that allowance once when the
actual allocation capacity fits the existing record bound. The next
empty poll shrinks the buffer unless another such growth arms it.

A retained allocation may live until the next eligible read poll or
socket drop. There is no timer associated with the allowance. A
small logical exchange can be carried in a larger TLS record, so
the threshold applies to wire-record size rather than exchange
payload size.

The [focused checks](evidence/mesh/exit-tls-one-idle-reuse-checks.json)
passed all 268 Rustls library tests and strict exit-core Clippy with
MASQUE enabled. The controls include reading a second full record
in one call, the subsequent shrink, an oversized allocation and
coalesced small records.

Two authenticated comparisons stopped at the same warm-up assertion
on the published exit, in the 32-stream, 16 KiB arm. Eight warm-up
batches had finished and the 450 ms settle interval had elapsed.
Both samples showed 32 streams, one device session, two sockets,
1,383 queued bytes and zero replay bytes. The original attempt
completed 10 arms and the retry completed 13. All 573,440 exchanges
in the completed arms passed byte verification. The publisher's
relay and fixture binaries were identical in both arms. The
[run receipt](evidence/mesh/exit-tls-one-idle-reuse-checks.json)
records both stop points and the hashes for the
[partial samples](evidence/mesh/exit-tls-one-idle-reuse-partial-samples.csv).

Among complete pairs in the partial samples, the candidate used fewer
exit instructions in four of five 16 KiB pairs and four of six 1 KiB
pairs. Combined relay and exit switches rose in all six 1 KiB pairs
with a 4.33% higher median. Median touched stack was 240 KiB in both
arms on both workloads. Median 1 KiB p99 was 1.90% higher. Neither
attempt completed the required matrix, and the interrupted runs do
not establish why bytes remained queued. Keep the published exit.


### Exit status snapshot construction

The [experiment](experiments/exit-status-projection.patch) builds
the status snapshot while publishing it. The status update holds
the prepared cursor report, retained-byte total and provider
counters. The watch still publishes one snapshot and reuses the
strings and lists. Formatting and the focused test for buffer reuse,
latest counters and journal contents passed.

The two optimized exit binaries reserve the following fixed arm64
stack sizes in their prologues. These reservations describe the
selected call path. The open-stack measurements below capture
touched pages across each process.

| Function | Published bytes | Candidate bytes |
| --- | ---: | ---: |
| Prepare status update | 3,808 | 1,984 |
| Publish status | 2,576 | 1,984 |
| Watch update | 5,008 | 2,800 |

The [16 alternating matched trials](exit-status-projection-samples.csv)
verified 393,216 exchanges. Both arms use the published
`2e0aef37d` relay and fixture binaries, with one configured worker
per server. The [host and binary record](exit-status-projection-host.txt)
includes the counter preflight.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,710 → 643,442 | 0.778 → 0.766 | 2,105.3 → 2,099.5 | 240 → 240 | 17,234 → 17,289 | 1.83 → 1.91 |
| 64 × 1 KiB | 179,958 → 178,730 | 0.937 → 0.954 | 2,619.6 → 2,615.6 | 240 → 240 | 28,947 → 28,814 | 2.09 → 2.17 |

Measured open stack remained 240 KiB with the smaller fixed
reservations. Small-message instructions fell in all four pairs,
with a 0.68% median reduction. Small-message switches rose in
all four pairs, and median p99 rose on both workloads. Keep the
published status construction.

Apply the patch to `2e0aef37d` in a separate worktree and build
the exit through MBX with
`cargo build --locked --release -p tunnel-exit-node --bin tunnel-exit-node`.
Use the published relay and MCP fixture for both arms of the
paired resource runner.

### Published control queue during warm-up

Both attempts to compare the bounded exit TLS reuse candidate
stopped at the published 32-stream control. After eight verified
warm-up rounds and the 450 ms wait, the relay reported 32 streams,
one device session, two device sockets, 1,383 queued bytes and
zero replay bytes. The failed phases are recorded in the
[comparison receipt](https://github.com/andymac4182/agentuplink/commit/eaea78871).

A [warm-up diagnostic](experiments/auth-warmup-queues.py) repeats
those eight rounds with the pinned `2e0aef37d` executables and the
existing ready memory snapshot. It records the first open-stream
gauge sample. If the queue is nonempty it takes further samples
for up to two seconds, and optionally asks the same-user relay
status socket for the per-session budget and channel depths.
The diagnostic stops at the warm-up boundary. The matched
resource runner still requires a settled queue.

All [12 warm-ups](auth-warmup-queue-samples.jsonl) verified 3,072
authenticated exchanges. Each first sample recorded zero queued
and replay bytes. The run used the local status option with
low-priority builds active. The intermittent baseline condition
remains open.

```sh
TOKIO_WORKER_THREADS=1 python3 -IB docs/experiments/auth-warmup-queues.py \
  scripts/auth_resource_profile.py PINNED_BINARIES --local-status --trials 12
```

A later [full-sequence diagnostic](auth-warmup-queue-drain.json) with
the local status listener enabled completed ten arms on the physical
Mac. The eleventh arm, the published 32 × 16 KiB control, failed the
same 450 ms warm-up assertion with 461 queued bytes and no replay.
Status reported zero session budget and zero control and active data
queue depths 20.54 ms after the failure. The metrics scrape at
21.93 ms confirmed zero queue and replay with the expected topology.
The post-failure snapshot leaves the original charge owner unresolved.
The partial diagnostic exits with a failure and has no comparative score.

### Compact TLS receive scratch reuse on the relay

The [scratch-pool experiment](experiments/tls-compact-scratch-pool.patch)
moves an empty 1,536-byte read allocation to a one-buffer slot on
the current thread, after a steady-state read reports WouldBlock.
It clears the bytes before another connection can take the buffer.
A connection keeps partial records and follows the existing
growth and shrink rules for larger storage. The standalone Rustls
0.23.49 library suite passed 264 tests, including a regression that
verifies clearing and reuse across two connections.

One [heap and stack screen](tls-compact-scratch-pool-heap-screen.jsonl)
ran the published `2e0aef37d` control and the rebuilt relay with
the same pinned exit and fixture. The physical arm64 Mac had a
separate workspace check active. One pair per workload verified
3,072 exchanges in total, using 16 rounds per stream.

| Workload | Combined ready heap KiB | Combined open heap KiB | Combined drained heap KiB | Touched open stack KiB |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 1,370.34 → 1,358.53 | 1,977.86 → 1,981.61 | 1,693.59 → 1,661.47 | 240 → 240 |
| 64 × 1 KiB | 1,409.16 → 1,382.06 | 2,418.03 → 2,310.16 | 1,681.81 → 1,661.06 | 240 → 240 |

The candidate's open heap was about 108 KiB lower at 64 streams
in this screen. The 32-stream open heap rose by 3.75 KiB.
The full quiet comparison with instructions, context switches
and both open-memory metrics remains pending.

Apply the patch to a detached `2e0aef37d` worktree and build the
relay with `cargo build --locked --release -p tunnel-relay --bin tunnel-relay`
through MBX. Place it beside the pinned exit and MCP fixture. Run
the [screen](experiments/auth-resource-heap-screen.py) with the
original binary directory and the candidate directory:

```sh
python3 -IB docs/experiments/auth-resource-heap-screen.py \
  scripts/auth_resource_profile.py PINNED_CONTROL PINNED_CANDIDATE
```

#### Matched scratch-pool performance comparison

The first standard-runner attempt stopped at arm 11 after the
published 32 × 16 KiB control still held 461 queued bytes at the
450 ms warm-up check. Replay was zero. The follow-up
[status diagnostic](auth-warmup-queue-drain.json) reproduced that
failure and observed zero queued bytes 21.93 ms later.

The [fresh comparison](compact-tls-scratch-pool-samples.csv) used the
same release binaries as the heap screen and a separate
[bounded readiness variant](experiments/auth-resource-bounded-warmup.patch)
of the profiler in both arms. After the existing 450 ms wait, it
allows one 50 ms recheck if the first observation has the exact
expected topology, zero replay and positive queue bytes. The
rescrape must show zero queue and replay before any counters or
timing start. Post-run assertions use the original checks. All
18 resource-harness tests passed. The [per-arm receipt](compact-tls-scratch-pool-rechecks.jsonl)
shows zero rechecks in both arms. The settled snapshots and timed
windows in this comparison therefore used the same assertions and
waits as the standard runner. The original failed attempt stays
separate from these results.

There were four alternating pairs at each workload, one worker per
server and 393,216 verified exchanges. The [host and binary record](compact-tls-scratch-pool-host.txt)
pins the counter preflight and the physical arm64 run from 06:43:11
to 06:46:57 UTC. Both arms used the same pinned exit and fixture.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,660 → 644,028 | 0.753 → 0.760 | 2,162.1 → 2,075.9 | 240 → 240 | 17,391 → 17,495 | 1.946 → 2.034 |
| 64 × 1 KiB | 179,598 → 180,255 | 0.948 → 0.958 | 2,615.1 → 2,494.8 | 240 → 240 | 28,814 → 28,796 | 2.214 → 2.142 |

Open heap fell in all eight pairs. Instructions and switches each
rose in six pairs. The 16 KiB p99 also rose. The scratch-pool change
remains experimental. This comparison uses the current release as
its control. The most recent direct comparison against clean
`1b1c6975b` still passes zero of eight fivefold criteria.

Apply the exact scratch-pool and readiness patches on a detached
`2e0aef37d` worktree. Build the relay through MBX, pair it with the
pinned exit and fixture, then run the two workload sizes in a
two-CPU reservation.

```sh
mbx reserve --cpus 2 -- python3 -IB scripts/auth_resource_pair.py \
  PINNED_CONTROL SCRATCH_POOL_CANDIDATE --pairs 4 > scratch-pair.csv
python3 -IB scripts/compare_auth_resources.py scratch-pair.csv base candidate \
  --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

### Running CPU stacks by runtime path

The [inclusive groups](auth-running-stack-groups.jsonl) reuse the
four [published Time Profiler captures](evidence/mesh/auth-running-stacks-2e0aef37.json)
of the `2e0aef37d` release. The [parser](experiments/auth-running-stack-groups.py)
counts the time weight of each running sample once per group
when any stack frame matches that group. A sample can belong
to multiple groups. The table gives percent of the selected
process's running sample weight.

| Workload | Endpoint | TLS | Actor | Exit frame handling | Exit status projection |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Relay | 76.51% | 4.43% | | |
| 32 × 16 KiB | Exit | 65.83% | 14.64% | 8.57% | 0.69% |
| 64 × 1 KiB | Relay | 62.46% | 8.67% | | |
| 64 × 1 KiB | Exit | 43.16% | 25.81% | 17.96% | 2.35% |

The small-message exit actor includes receive sequence checks
and echo dispatch. The next exit source experiment uses the
record length already present in a complete single-record DATA
input to answer the canary growth preflight. Replay, capacity
and partial-record processing still use their existing paths.

### Complete-record echo growth preflight

The [exit patch](experiments/exit-echo-growth.patch) reads a
contiguous four-byte record header in the common case where DATA
contains exactly one record and no prefix is retained. It checks
the same body and response batch limits, returning the canary width
as growth and the full input length only when that growth fits the
current progress limit. The existing loop handles fragmented,
coalesced and malformed records. All 24 C240 queue boundary tests
passed, including complete and partial records around the progress
limit. Workspace formatting passed.

The [matched samples](exit-echo-growth-samples.csv) use one pinned
relay and fixture in both arms. Only the exit changes from
`2e0aef37d`. Four alternating pairs at every workload verified
393,216 exchanges with one worker per server. The
[host record](exit-echo-growth-host.txt) pins the positive counter
preflight, source and binary hashes for 06:47:53–06:51:39 UTC on
the physical arm64 Mac. Both arms used the same bounded readiness
variant. The [16 arm receipts](exit-echo-growth-rechecks.jsonl)
record zero rechecks.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,754 → 644,558 | 0.758 → 0.770 | 2,102.2 → 2,098.0 | 240 → 240 | 17,426 → 17,241 | 1.955 → 2.222 |
| 64 × 1 KiB | 178,738 → 178,859 | 0.940 → 0.949 | 2,622.4 → 2,625.4 | 240 → 240 | 28,749 → 28,850 | 2.112 → 2.110 |

The shortcut increased both instruction medians and both switch
medians. The large-message p99 rose about 13.7%. The exit keeps
its published growth preflight. The standard clean-baseline
fivefold result is still zero of eight criteria.

To reproduce, apply the exit patch at `2e0aef37d` and build
`cargo build --locked --release -p tunnel-exit-node --bin tunnel-exit-node`
through MBX. Pair the control and candidate exits with the same
relay and fixture under a two-CPU reservation using the
[bounded readiness variant](experiments/auth-resource-bounded-warmup.patch).

### Defer the exit's partial-progress projection

The [isolated exit patch](experiments/defer-exit-echo-progress.patch)
first tests whether the canary expansion fits the ordinary reserve.
If the ordinary reserve refuses growth, it calculates per-stream
response room. It finds the exact complete-record prefix only when
progress can start. Replay reserve, admission bounds and payload
parsing use their existing checks. Workspace formatting and all 23 C240 queue-boundary
tests passed.

The [matched samples](evidence/mesh/exit-echo-pressure/paired.csv)
used one pinned relay and fixture in both arms, varying only the
exit from `2e0aef37d`. Four alternating pairs per workload verified
393,216 exchanges with one configured worker per server. The
[host record](evidence/mesh/exit-echo-pressure/host.txt) pins the
physical arm64 run and both sets of binary hashes. Both arms used
the bounded readiness variant, with
[zero rechecks](evidence/mesh/exit-echo-pressure/rechecks.jsonl).

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,245 → 645,074 | 0.763 → 0.782 | 2,097.4 → 2,099.9 | 240 → 240 | 17,323 → 17,142 | 1.992 → 2.023 |
| 64 × 1 KiB | 179,272 → 179,032 | 0.943 → 0.941 | 2,622.8 → 2,611.8 | 240 → 240 | 28,979 → 29,115 | 2.166 → 2.133 |

Large-message instructions and switches rose. The 1 KiB instruction
median fell 0.13% with two lower pairs. The exit keeps the existing
preflight order. Reproduce by applying the patch on a detached
`2e0aef37d` checkout, building the exit through locked MBX and using
the authenticated pair runner with the same relay and fixture in
both arms.

### Live allocation sites on the published release

Two separate fixtures used the pinned `2e0aef37d` release on the
physical arm64 Mac. Together they verified 49,152 exchanges across
both standard workloads with 512 rounds each. The
[full workload receipt](evidence/mesh/auth-live-allocations-2e0aef37/verified-workloads.jsonl)
records both ready and open snapshots. Both processes used one worker.
The allocation logs record stacks without allocation contents. These
diagnostic fixtures collected no timed counters or latency samples.

Group each live allocation row once by its nearest named allocation
site. The table gives changes from ready to open in the
[16 KiB](evidence/mesh/auth-live-allocations-2e0aef37/32x16384.txt)
and [1 KiB](evidence/mesh/auth-live-allocations-2e0aef37/64x1024.txt)
traces. These sizes are instrumented allocator observations and are
separate from the uninstrumented heap medians.

| Site | 32 × 16 KiB, KiB | 64 × 1 KiB, KiB |
| --- | ---: | ---: |
| Relay consumer upgrade task cells | 96.0 | 192.0 |
| Relay receive fingerprint history | 80.0 | 160.0 |
| Exit receive fingerprint history | 80.0 | 160.0 |
| Relay server TLS receive storage | 57.8 | 113.8 |
| Relay HTTP/1 upgradeable connections | 48.0 | 96.0 |
| Relay consumer-stream admission | 36.3 | 72.5 |
| Exit live stream insertion | 33.0 | 66.1 |
| Exit WebSocket writer buffer | 45.5 | 17.5 |

In the 64-stream trace each history row covers 64 allocations of
2,560 bytes per endpoint. The relay stack shows the deque of
16-byte fingerprints. Its 128 entries request 2,048 bytes. A
[synthetic allocator check](experiments/macos-allocation-classes/check.c)
on the same Mac verified the contents of 128 grown allocations
with and without stack logging. Both `realloc` and a fresh copy
reported 2,048 bytes per block normally and 2,544 bytes with
`MallocStackLogging=1`. The [allocator receipt](experiments/macos-allocation-classes/arm64-macos-27.0.txt)
explains why these instrumented allocation classes can exceed
the requested sizes. The history horizon and exact fingerprints
remain in use.

```sh
out="$(mktemp -d)"
clang -O2 -std=c11 -Wall -Wextra -Werror \
  docs/experiments/macos-allocation-classes/check.c -o "$out/check"
"$out/check" realloc
"$out/check" copy
MallocStackLogging=1 "$out/check" realloc
MallocStackLogging=1 "$out/check" copy
```

In both ready snapshots the relay and exit each held a 48 KiB Mio
event array. The relay held a 48 KiB tracing slab and a further
46.1 KiB attributed to Redis shared driver polling. The consumer
upgrade task is the largest open-stream growth group on the
64-stream relay. The next task layout experiment reuses one
cancellation future across the existing read and write waits.

Use the existing authenticated profile and pinned release binaries
with the [capture tool](experiments/capture-auth-live-allocations.py)
and its [summary](experiments/summarize-auth-live-allocations.py).

```sh
out="$(mktemp -d)"
mbx reserve --cpus 2 -- python3 -IB docs/experiments/capture-auth-live-allocations.py \
  scripts/auth_resource_profile.py PINNED_BINARIES "$out"
python3 -IB docs/experiments/summarize-auth-live-allocations.py "$out/64x1024" --limit 30
```

### Share the verified certificate chain across TLS resumption

The [pinned relay ready allocation trace](evidence/mesh/auth-live-allocations-2e0aef37/64x1024-ready.txt)
attributes 61,760 bytes across 20 allocations to Rustls'
`ExpectEncryptedExtensions`. The matching live stacks allocate
owned certificate chains. In this branch, Rustls clones the
previously verified server chain from the resumed session into the
client connection. Saving another ticket can copy the same chain
again.

The [isolated patch](experiments/share-resumed-peer-certificates.patch)
shares a reference to the same immutable chain between the verified
client connection and its tickets, including after resumption. It
uses the chain associated with the session that the existing
verifier and client-credential compatibility checks selected.
The certificate bytes returned by the public API and the server
ticket's serialized certificate chain use the same data as before.
A fresh full handshake adds one reference-counted allocation, so
the release comparison will include the ready state and fresh
consumer connections.

On `2e0aef37d`, the regression test completes a full TLS 1.3
handshake and two resumptions using one ticket per connection.
The published implementation returned identical certificate
bytes with a different allocation. The patched implementation
returned the same allocation on both resumed connections.
All 87 default transport library tests passed with the patch.

The initial standalone compile found a TLS 1.2 branch still
converting the owned certificate chain. After reusing the stored
chain there as well, Rustls 0.23.49 passed 263 default-feature unit
tests and a locked no-std library check with `ring,tls12`.
All 149 transport library tests with HTTP/3 enabled also passed,
including QUIC credit and peer lifecycle tests.

The [standalone resumption fixture](experiments/resumed_peer_chain.rs)
passed both its TLS 1.2 and TLS 1.3 cases with the vendor source from
`e60a78b6d`. In each case a compatible resumption reused the certificate
slice, and an independent verifier sharing the same session store caused
a full handshake and a fresh, byte-identical certificate slice.

In an isolated copy of the patched Rustls 0.23.49 crate with the
upstream test fixtures and lockfile restored, save the fixture as
`tests/resumed_peer_chain.rs`. Register it in `Cargo.toml` with
`[[test]]`, `name = "resumed_peer_chain"` and
`path = "tests/resumed_peer_chain.rs"`, since this manifest disables test
autodiscovery. Run `cargo +1.100.1 test --locked --offline --test
resumed_peer_chain` through MBX.

#### First matched release comparison

The [16 matched arms](evidence/mesh/shared-tls-peer-certificates/paired.csv)
verified 393,216 exchanges. Both arms used the same exit and fixture
with one configured worker per server. The relay differed only in
the verified certificate-chain storage. The
[host record](evidence/mesh/shared-tls-peer-certificates/host.txt)
pins the physical arm64 host, counter preflight and binaries.
The [readiness receipt](evidence/mesh/shared-tls-peer-certificates/rechecks.jsonl)
records one 461-byte warm-up recheck in the first large-message
candidate arm. The successful recheck confirmed zero queue and
replay before counters started.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,948 → 643,663 | 0.756 → 0.769 | 1,409.7 → 1,337.1 | 2,099.7 → 2,026.9 | 240 → 240 | 17,392 → 17,300 | 2.020 → 1.983 |
| 64 × 1 KiB | 178,263 → 179,386 | 0.978 → 0.964 | 1,409.7 → 1,337.1 | 2,624.3 → 2,551.0 | 240 → 240 | 26,904 → 28,372 | 2.255 → 2.228 |

Ready heap fell about 72.6 KiB on both workloads. Open heap was
lower in three of four large-message pairs and all four
small-message pairs. The instruction and switch effects were mixed.
#### Repeat with the same pinned binaries

The [repeat](evidence/mesh/shared-tls-peer-certificates/repeat-paired.csv)
verified another 393,216 exchanges with the
[same executable hashes](evidence/mesh/shared-tls-peer-certificates/repeat-host.txt)
and [zero warm-up rechecks](evidence/mesh/shared-tls-peer-certificates/repeat-rechecks.jsonl).

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,987 → 642,691 | 0.776 → 0.765 | 1,409.7 → 1,337.1 | 2,100.0 → 2,031.2 | 240 → 240 | 17,100 → 17,494 | 2.096 → 2.102 |
| 64 × 1 KiB | 178,671 → 178,759 | 0.942 → 0.977 | 1,409.7 → 1,337.0 | 2,624.3 → 2,546.8 | 240 → 240 | 28,735 → 27,062 | 2.123 → 2.454 |

Open heap fell in every repeat pair. The 1 KiB p99 rose about
15.6%, while p99 fell slightly in the first series. Across both
series, the 1 KiB p99 medians were 2.166 and 2.228 ms and open
heap fell in all eight 1 KiB pairs. The certificate patch is
still experimental. The follow-up uses two identical control arms
to measure fixture variation at 64 streams.

#### Balanced three-arm latency follow-up

Both control labels use the same published release binaries. The
candidate uses the pinned certificate-sharing relay, with the same
exit and fixture as both controls. Each experiment runs all six
orders of those three arms at 64 × 1 KiB and 512 rounds, with one
worker per server. All 18 arms per experiment passed, totaling
589,824 verified exchanges in each. Both experiments used the
bounded readiness check and recorded zero rechecks. The
[host record](evidence/mesh/shared-tls-peer-certificates/latency-host.txt)
identifies the arm configurations.

| Sampling | Stock A p99 ms | Stock B p99 ms | Candidate p99 ms | Within-block stock p99 spread |
| --- | ---: | ---: | ---: | ---: |
| [Timing only](evidence/mesh/shared-tls-peer-certificates/timing-only-latency.csv) | 2.186 | 2.254 | 2.215 | 3.2–29.5% |
| [Ready, open and drained memory](evidence/mesh/shared-tls-peer-certificates/memory-sampled-latency.csv) | 2.119 | 2.132 | 2.048 | 0.6–7.2% |

In the normal-sampling run, candidate p99 was below both controls
in three blocks, between them in one, and above them in two.
The highest candidate p99 was 2.712 ms in the first block, when
the controls were 2.210 and 2.126 ms. Median open heap was
2,620.5 and 2,616.4 KiB on the controls and 2,545.5 KiB on the
candidate. It was lower than both controls in all six blocks.
The earlier repeat with a 15.6% p99 increase remains part of the
release evidence. The balanced follow-up supports starting
workspace and live qualification for the heap improvement.
These single-workload runs do not enter the two-workload fivefold
comparison.

Use the [three-arm driver](experiments/compare-authenticated-latency-controls.py)
with the current profiler and the two pinned binary directories.
Pass `--sample-memory` for the standard ready, open and drained
sampling.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/compare-authenticated-latency-controls.py \
  --sample-memory scripts/auth_resource_profile.py PINNED_CONTROL PINNED_CANDIDATE
```

#### Confirm the removed allocation site

The [instrumented candidate fixtures](evidence/mesh/shared-tls-peer-certificates/candidate-allocation-workloads.jsonl)
verified another 49,152 exchanges with the same workload counts
used for the published allocation trace. The arm64 Mac collected
only stacks and allocation sizes. The
[candidate ready snapshot](evidence/mesh/shared-tls-peer-certificates/candidate-64x1024-ready-allocation-sites.txt)
has zero live allocations under `ExpectEncryptedExtensions`.
The pinned control showed 20 allocations totaling 61,760 bytes
at that site. This attributes the removal of the resumed-chain
copies. The measured combined open-heap savings come from the
separate release comparisons.

#### Qualified certificate release against clean baseline

The [16 physical Mac trials](evidence/mesh/shared-tls-peer-certificates/qualified-clean-paired.csv)
compare clean `1b1c6975b` with the qualified certificate snapshot `8eb5d1dd0`.
Four alternating pairs per workload used the same fixture and verified all 393,216
exchanges. Both servers used one configured worker.
The [host and binary hashes](evidence/mesh/shared-tls-peer-certificates/qualified-clean-host.txt) pin the builds.
This snapshot precedes the embedded peer-tunnel change on main.

| Workload | Metric | Clean baseline | Qualified snapshot | Reduction | Lower pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Retired instructions per exchange | 766,552 | 644,358 | 1.19× | 4/4 |
| 32 × 16 KiB | Kernel context switches per exchange | 1.589 | 0.722 | 2.20× | 4/4 |
| 32 × 16 KiB | Open heap KiB | 5,886.4 | 2,025.5 | 2.91× | 4/4 |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |
| 64 × 1 KiB | Retired instructions per exchange | 210,883 | 179,371 | 1.18× | 4/4 |
| 64 × 1 KiB | Kernel context switches per exchange | 1.057 | 0.949 | 1.11× | 4/4 |
| 64 × 1 KiB | Open heap KiB | 5,993.3 | 2,546.6 | 2.35× | 4/4 |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |

| Workload | Exchanges/s, clean → snapshot | p99 ms, clean → snapshot |
| --- | ---: | ---: |
| 32 × 16 KiB | 2,261 → 17,204 | 80.43 → 2.11 |
| 64 × 1 KiB | 26,760 → 28,979 | 2.06 → 2.13 |

The fivefold checker passed 0 of its eight independent metric comparisons.
The same [checker command](#checking-the-fivefold-goal) reproduces the result.

The [qualification receipt](evidence/mesh/shared-tls-peer-certificates/qualified-acceptance.txt)
records all 92 M7 gates, M1 authentication and AOF restart, the seven M2
faults, and three actual 300-second rotations. The default rotation run
verified 109,111 records, with matching send and receive counts and no
replay. Both Docker inventories matched after fixture cleanup. On the
newer embedded peer-tunnel integration, formatting, strict workspace
Clippy, 27 focused TLS tests and three HTTP/2 integration tests passed.

At `160b3cc27`, Mac formatting, strict workspace Clippy and 7,291
locked workspace tests passed, with 479 ignored. All 24 hosted jobs
passed at the same revision, including both M1 platforms, M2 rotation
and recovery, and the Linux Redis M7 suite.
[Exact hosted qualification](https://github.com/andymac4182/agentuplink/actions/runs/53137398992).

The certificate change is on `origin/main` at `153c96ff1`. The
published source and registered test inputs match the qualified
revision.

#### Published certificate release versus clean baseline

The [physical Mac release samples](evidence/mesh/shared-tls-peer-certificates/published-clean-paired.csv)
compare published `153c96ff1` with clean `1b1c6975b`. Four alternating
pairs per workload with one worker per server verified all 393,216
exchanges with zero warm-up rechecks. Both builds used the same MCP
fixture. The
[host and binary record](evidence/mesh/shared-tls-peer-certificates/published-clean-host.txt)
includes the positive process-counter preflight.

| Workload | Resource | Clean | Published | Reduction | Lower pairs |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Instructions/exchange | 763,054 | 643,566 | 1.19× | 4/4 |
| 32 × 16 KiB | Kernel switches/exchange | 1.504 | 0.728 | 2.07× | 4/4 |
| 32 × 16 KiB | Open heap KiB | 5,887.3 | 2,005.2 | 2.94× | 4/4 |
| 32 × 16 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |
| 64 × 1 KiB | Instructions/exchange | 210,968 | 178,288 | 1.18× | 4/4 |
| 64 × 1 KiB | Kernel switches/exchange | 1.057 | 0.941 | 1.12× | 4/4 |
| 64 × 1 KiB | Open heap KiB | 5,986.5 | 2,523.3 | 2.37× | 4/4 |
| 64 × 1 KiB | Touched stack KiB | 544 | 240 | 2.27× | 4/4 |

Median throughput rose from 2,261 to 17,297 exchanges/s at 32 streams
and from 26,584 to 29,002 at 64 streams. Median p99 fell from 80.77
to 1.98 ms and from 2.21 to 2.08 ms, respectively.
The [fivefold checker](evidence/mesh/shared-tls-peer-certificates/published-clean-fivefold.txt)
passed zero of eight criteria. Further reductions required from the
published measurements are about 76% in instructions, 59–78% in
switches, 41–53% in open heap and 55% in touched stack.

### Reuse the local consumer cancellation future

The [isolated relay patch](experiments/local-consumer-close-future.patch)
uses one pinned cancellation future across the local consumer
read and write waits. The local write still checks stream closure
first, then the same absolute authorization deadline, then the
write. The same task retains the admission permits and performs
terminal cleanup. Forwarded streams keep their current waits.

The [compiler layout](evidence/mesh/local-consumer-cancellation-layout.jsonl)
compares `2e0aef37d` with the patch under Rust 1.100.1 on arm64
macOS. It measures the developer-profile types before allocator
rounding. The 512-byte local task difference implies 16 KiB at 32
open streams and 32 KiB at 64 if the corresponding release
allocation changes by the same amount.

| Type | Control bytes | Candidate bytes |
| --- | ---: | ---: |
| Local handler future | 1,584 | 1,136 |
| Current-thread local upgrade task cell | 2,944 | 2,432 |
| Current-thread forwarded upgrade task cell | 7,680 | 7,680 |

The smaller handler's largest suspension is its ordinary write
select at 1,135 bytes. Close, Pong and task cleanup suspend with
1,007 bytes. Folding the close path alone would leave the current
largest variant in place. Both layouts and workspace formatting
passed. The 19 focused task-closure tests passed, including local
stream closure and authorization expiry with a parked write.

Generate the compiler logs with the same command before and after
applying the patch, then run the
[layout extractor](experiments/summarize-consumer-task-layout.py).

```sh
RUSTC_BOOTSTRAP=tunnel_relay_engine CARGO_PROFILE_DEV_DEBUG=0 \
  cargo rustc --locked --offline -p tunnel-relay-engine --lib -- -Zprint-type-sizes
python3 -IB docs/experiments/summarize-consumer-task-layout.py control.log candidate.log
```

#### Matched relay cancellation comparison

The [16 release arms](evidence/mesh/local-consumer-close-future/paired.csv)
verified 393,216 exchanges on the physical arm64 Mac. Both arms
used a pinned exit and fixture. The relay varied from `2e0aef37d`
to the cancellation-future patch. The
[host record](evidence/mesh/local-consumer-close-future/host.txt)
includes the counter preflight and binary digests.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,990 → 643,791 | 0.775 → 0.769 | 2,100.3 → 2,080.4 | 240 → 240 | 17,128 → 17,379 | 2.163 → 2.180 |
| 64 × 1 KiB | 179,063 → 179,498 | 0.946 → 0.971 | 2,614.6 → 2,585.5 | 240 → 240 | 28,952 → 28,251 | 2.083 → 2.175 |

Combined open heap fell by about 20 and 29 KiB. The small-message
heap was lower in all four pairs. Small-message instructions rose
in all four pairs, median switches rose 2.6% and median p99 rose
4.4%. The runtime patch remains experimental.

The [warm-up receipt](evidence/mesh/local-consumer-close-future/rechecks.jsonl)
shows one recheck. In the fourth large-message candidate arm the
first sample showed 922 queued bytes, zero replay and the exact
expected topology. The single recheck confirmed zero queue and
replay with the same topology before the run started collecting
counters. Both arms used the same readiness check. This verifies
the bounded recheck on a live transient. The earlier diagnostic
and interrupted comparisons remain recorded separately.

### Defer certificate subject formatting

The published relay allocation trace attributes 24,576 ready bytes
before consumer opens to the OID registry. The
[subject formatting patch](experiments/lazy-certificate-subject.patch)
keeps the parsed subject name's DER and renders the same string when a
caller asks for it. The focused regression checks that the text matches
x509-parser and that two identities still compare equally when only one
has rendered the name. Apply to `e60a78b6d`. All 18 locked identity
library tests and focused strict Clippy passed.

Two [instrumented live fixtures](evidence/mesh/lazy-certificate-subject/verified-workloads.jsonl)
verified 49,152 exchanges with one worker per server. The
[binary hashes](evidence/mesh/lazy-certificate-subject/host.txt) pin the
candidate relay at `8eb5d1dd0` plus the subject patch, and the published
`2e0aef37d` exit and fixture. Neither ready nor open relay stacks showed
any allocation under `OidRegistry::with_x509`. The ready snapshots are
summarized for [32 × 16 KiB](evidence/mesh/lazy-certificate-subject/32x16384.ready.txt)
and [64 × 1 KiB](evidence/mesh/lazy-certificate-subject/64x1024.ready.txt).
This was a candidate-only allocation attribution run. The uninstrumented
heap difference, instruction count, switches and timing still need a
matched comparison.

#### Matched release comparison of certificate subject storage

The [16 paired runs](evidence/mesh/lazy-certificate-subject/paired.csv)
compare `8eb5d1dd0` with the same relay plus lazy subject formatting.
Both arms used the same exit and fixture. Four alternating pairs per
workload verified 393,216 exchanges. The [host and hashes](evidence/mesh/lazy-certificate-subject/pair-host.txt)
pin the runs. The [checker output](evidence/mesh/lazy-certificate-subject/summary.txt)
reports the incremental effect against the qualified certificate control.

| Workload | Instructions/exchange | Switches/exchange | Ready heap KiB | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,518 → 643,175 | 0.715 → 0.721 | 1,337.3 → 1,312.4 | 2,030.2 → 2,001.9 | 240 → 240 | 17,433 → 17,336 | 2.02 → 1.96 |
| 64 × 1 KiB | 178,495 → 179,510 | 0.949 → 0.946 | 1,337.3 → 1,312.4 | 2,555.6 → 2,525.0 | 240 → 240 | 28,496 → 28,882 | 2.21 → 2.14 |

Open heap fell in all eight pairs. The 1 KiB workload used more
instructions in all four pairs, a median increase of 0.57%. Stack
was unchanged. The change remains experimental.

### Short TLS write vectors

The [TLS write vector patch](experiments/compact-tls-write-vectors.patch)
uses two stack slots for one or two queued chunks and keeps the original
64-slot limit for longer batches. Both branches issue the same vectored
write with the same slices as stock. The focused writer checks partial
chunks, byte order, retained suffixes and an overreported result at the
64-chunk boundary. All four Rustls buffer tests passed at `e60a78b6d`
with the matching upstream test-CA and fuzz fixtures. The test run first
failed loading test fixtures from the parent directory. Restoring their
expected paths allowed the unchanged patch to compile and pass. Apply to
`e60a78b6d` and run `cargo +1.100.1 test --locked --offline --lib vecbuf`
through MBX in an isolated standalone Rustls worktree.

The [matched release runs](evidence/mesh/compact-tls-write-vectors/paired.csv)
compare the qualified `8eb5d1dd0` control with the write-vector patch
applied to both servers. They share the pinned fixture. Four alternating
pairs per workload verified all 393,216 exchanges, with one worker per
server and zero warm-up rechecks. The
[host and binary record](evidence/mesh/compact-tls-write-vectors/pair-host.txt)
includes the positive process-counter preflight. The
[checker output](evidence/mesh/compact-tls-write-vectors/summary.txt)
reports the effect relative to the qualified control.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 666,504 → 665,958 | 1.035 → 1.094 | 2,025.8 → 2,023.8 | 240 → 240 | 12,647 → 11,957 | 2.68 → 3.03 |
| 64 × 1 KiB | 182,639 → 177,522 | 1.449 → 1.415 | 2,545.3 → 2,550.2 | 240 → 240 | 21,541 → 20,385 | 3.11 → 3.72 |

Touched stack was identical in every arm. Median throughput fell
about 5% on each workload and p99 rose. Small-message instructions fell
2.8% at the median and fell in two of four pairs. The physical Mac
reported elevated load at the counter preflight and lower load at
completion. This screen leaves the existing write path in production.

### Local consumer upgrade handoff

The [relay patch](experiments/local-upgrade-spawn-handoff.patch) moves
the upgraded local WebSocket, registration, cleanup guard, and admission
permits into a stream task. The Axum upgrade callback can return once it
hands off the socket. The stream task still claims admission, uses the
original authorization expiry and owns terminal cleanup. Formatting
and all 19 focused
task-closure tests passed, including closure and expiry with a parked
consumer write.

The [16 matched release runs](evidence/mesh/local-upgrade-spawn-handoff/paired.csv)
compare `8eb5d1dd0` with the relay patch. They use the same pinned exit
and MCP fixture. Four alternating pairs per workload with one worker per
server verified all 393,216 exchanges with zero warm-up rechecks. The
[host and binary record](evidence/mesh/local-upgrade-spawn-handoff/pair-host.txt)
includes the positive process-counter preflight. The
[checker output](evidence/mesh/local-upgrade-spawn-handoff/summary.txt)
reports each pair against the qualified certificate control.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,111 → 644,048 | 0.728 → 0.758 | 2,027.9 → 2,013.5 | 240 → 240 | 16,950 → 16,928 | 2.091 → 2.064 |
| 64 × 1 KiB | 179,190 → 179,277 | 0.993 → 0.969 | 2,547.4 → 2,522.0 | 240 → 240 | 28,053 → 28,236 | 2.205 → 2.129 |

Open heap fell in every pair, by 14.4 and 25.4 KiB at the median.
Median instructions changed by less than 0.1% and touched stack held
at 240 KiB in every arm. Bulk switches rose in three of four pairs.
The patch remains experimental pending a decision on that tradeoff
and live rotation and recovery qualification.

### Inline binary carrier queue items

The [inline carrier patch](experiments/inline-carrier-binary.patch)
replaces the separate allocation for a queued binary item's charge and
payload handle with inline fields. This makes queue slots wider even
when empty. The charge still follows the frame until the writer releases
it, and borrowed replay retains its existing separate charge.

At `8eb5d1dd0`, formatting, all six carrier batch tests and the focused
borrowed replay charge test passed. The
[16 matched release runs](evidence/mesh/inline-carrier-binary/paired.csv)
change the relay only and use the same exit and fixture. Four alternating
pairs per workload with one worker per server verified all 393,216
exchanges with zero warm-up rechecks. The
[host and binary record](evidence/mesh/inline-carrier-binary/pair-host.txt)
includes the positive process-counter preflight. The
[checker output](evidence/mesh/inline-carrier-binary/summary.txt)
reports the effect relative to the qualified certificate control.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,007 → 642,202 | 0.723 → 0.707 | 2,030.1 → 2,028.9 | 240 → 240 | 17,370 → 17,466 | 1.996 → 1.961 |
| 64 × 1 KiB | 179,138 → 177,911 | 0.947 → 0.949 | 2,549.0 → 2,550.3 | 240 → 240 | 28,957 → 28,960 | 2.094 → 2.080 |

Instructions fell in all eight pairs, by 0.28% and 0.69% at the
median. The open heap difference was within 2 KiB on each workload.
Small-message switches rose slightly and touched stack was identical
in every arm. The patch remains experimental.

The [allocation traffic trace](evidence/mesh/inline-carrier-binary/allocations.jsonl)
uses the same pinned binaries, two alternating pairs per workload
and 16 verified rounds per arm. The eight instrumented fixtures
verified 6,144 exchanges. The existing echo benchmark compares
full malloc event histories around the exchanges with stack logging
enabled. It rejects a changed event prefix. The
[trace receipt](evidence/mesh/inline-carrier-binary/allocation-host.txt)
pins the benchmark script and run interval.

| Workload | Relay calls/exchange | Relay requested bytes/exchange | Exit calls/exchange |
| --- | ---: | ---: | ---: |
| 32 × 16 KiB | 29.95 → 27.76 | 167,459 → 168,077 | 10.66 → 10.66 |
| 64 × 1 KiB | 20.10 → 18.43 | 14,711 → 14,493 | 5.97 → 5.97 |

Relay allocation calls fell in all four instrumented pairs, by 7.3%
and 8.3% at the respective medians. Requested bytes include
replacement allocations and background work. Replay and queue limits
remain part of release qualification.

Use one worker per server, the same pinned build directories, and
`scripts/echo-benchmark.py --allocations 16` with the corresponding
`--streams` and `--sizes` for each fresh fixture.

The [repeat release comparison](evidence/mesh/inline-carrier-binary/current-paired.csv)
uses `9e832629c` as control and `5cc601ab3` as candidate, sharing the
pinned exit and MCP fixture. Four alternating pairs per workload with
one worker per process verified all 393,216 exchanges with zero
warm-up rechecks. The [host record](evidence/mesh/inline-carrier-binary/current-host.txt)
pins the source and executable hashes. The exact integration passed
Mac formatting, strict workspace Clippy and 7,291 locked tests.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,495 → 642,919 | 0.761 → 0.774 | 2,006.6 → 2,008.6 | 240 → 240 | 17,474 → 17,349 | 1.710 → 1.829 |
| 64 × 1 KiB | 178,615 → 177,364 | 0.961 → 0.967 | 2,525.2 → 2,526.0 | 240 → 240 | 28,915 → 28,788 | 2.099 → 2.076 |

Small-message instructions fell in all four pairs and by 0.70% at
the median. Bulk instructions and switches rose at the median.
The [matched summaries](evidence/mesh/inline-carrier-binary/current-summary.txt)
support keeping the inline variant as an experiment.


### Confirmed exit stream lookup

The [exit change](../crates/tunnel-exit-core/src/m2_runtime/data_io.rs)
uses the same stream lookup to pop and classify a confirmed ready frame.
It preserves credit accounting and finishes the borrow before dispatch.
Twenty-three in-memory queue-boundary tests and strict exit-core Clippy
passed before publication at `6d085e5ce`.

The [exit-only screen](evidence/mesh/exit-ready-lookup/receipt.json)
compared the qualified `8eb5d1dd0` snapshot with `a742fb987` using identical
relay and MCP fixture binaries. Four alternating small-message pairs
verified 262,144 exchanges. The [paired values](evidence/mesh/exit-ready-lookup/paired.csv)
show combined instructions around 179,000 per exchange in both arms,
switches moving from 0.968 to 0.954, open heap falling by 14.7 KiB and
both arms touching 240 KiB of stack. Exit instruction medians were
61,257 and 61,386 per exchange. The lookup cleanup is published, and
the full resource target remains open.

### Box the macOS loopback TLS accept future

The [patch](experiments/loopback-tls-accept-box.patch) applies the existing
boxed TLS acceptance pattern to the direct macOS loopback consumer branch.
It polls the same accept operation with the same timeout and cancellation.
Formatting and the four focused loopback tests passed on `153c96ff1`.

The [ARM64 prologue estimates](evidence/mesh/loopback-tls-accept-box/serve-connection-frame.csv)
show the direct `serve_connection` frame shrinking from 16,480 to 11,392
bytes. These estimates cover individual compiler frames. The candidate
also has a separate 9,024-byte boxed acceptance poll frame. Use the
release snapshots below for touched stack.

The [16 matched runs](evidence/mesh/loopback-tls-accept-box/paired.csv)
use `153c96ff1` as the control and vary only the relay. Both arms use
the same exit and fixture, one worker per process, and four alternating
pairs per workload. All 393,216 exchanges verified with zero warm-up
rechecks. The [host and binaries](evidence/mesh/loopback-tls-accept-box/pair-host.txt)
record the positive process-counter check. The
[checker output](evidence/mesh/loopback-tls-accept-box/summary.txt)
shows the paired resource measurements.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,828 → 643,201 | 0.721 → 0.728 | 2,002.7 → 2,006.4 | 240 → 240 | 17,151 → 17,156 | 1.698 → 1.881 |
| 64 × 1 KiB | 178,863 → 178,974 | 0.962 → 0.946 | 2,523.6 → 2,517.8 | 240 → 240 | 28,983 → 28,891 | 2.050 → 2.135 |

Combined touched stack was 240 KiB in every arm. Instructions were within
0.1% at the medians. Median p99 rose at both workloads. Keep this patch
as an experiment.

### Steady echo allocation sites in the published release

The [allocation site probe](experiments/capture-auth-allocation-sites.py)
reuses the standard authenticated echo fixture. It compares the
malloc event prefix before and after the fixed exchanges, then
groups each new allocation by its nearest identified owner. It
retains counts and requested bytes with symbol names. The
[site totals](evidence/mesh/auth-steady-allocation-sites/sites.jsonl)
cover published `153c96ff1` with one worker per process and 16 rounds
per workload. Both fixtures verified 1,536 exchanges in total.
The [host and binary record](evidence/mesh/auth-steady-allocation-sites/host.txt)
pins the release. Stack logging and concurrent host activity affect
this diagnostic. It includes background allocations in the server
processes and measures requested bytes during the exchange window.

In the 16 KiB relay sample, TLS record handling and deframing
accounted for 11.48 allocation calls/exchange across their three
largest sites. The WebSocket frame input and output paths accounted
for 4.04 calls/exchange. The tunnel frame encoder accounted for
2.25 calls/exchange in the relay and 1.62 calls/exchange in the exit.
At 1 KiB the same encoder accounted for 2.00 and 1.25 calls/exchange.
The [ranked report](evidence/mesh/auth-steady-allocation-sites/summary.txt)
also records the calls that resolved to Redis and authorization
work in the sampled interval.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/capture-auth-allocation-sites.py \
  PUBLISHED_SOURCE PINNED_BINARIES --rounds 16
```

### Borrow Redis catalog script inputs

The catalog passes borrowed keys and arguments to the Redis command encoder.
The selected authority run still replaces the reserved marker, and the
cluster incarnation and run fence keep their original order. The compiled
candidate passed formatting, strict catalog Clippy, the in-memory cluster
binding test, and four loopback cases covering the device challenge and
`EVALSHA` fallback, refusal and deadline behavior.

In the [16 matched samples](evidence/mesh/borrowed-redis-script-inputs/paired.csv),
only the relay varied. The two arms shared the exact exit and fixture
executables. All 393,216 exchanges verified, and fixture cleanup confirmed
all 16 Redis namespaces were removed. The [run receipt](evidence/mesh/borrowed-redis-script-inputs/receipt.json)
pins both binaries and the positive instruction-counter check.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,852 → 643,468 | 0.781 → 0.772 | 2,049,792 → 2,048,224 | 240 → 240 | 1.937 → 1.713 |
| 64 × 1 KiB | 179,223 → 179,473 | 0.953 → 0.957 | 2,576,272 → 2,575,488 | 240 → 240 | 2.106 → 2.141 |

The [paired checker](evidence/mesh/borrowed-redis-script-inputs/summary.txt)
shows median instruction changes below 0.15% in either direction and
unchanged touched stack. The cleanup removes copies of script inputs.
The measured resource targets remain open. All 24 jobs in the [hosted
workflow at the published revision](https://github.com/andymac4182/agentuplink/actions/runs/53156126245/attempts/2)
passed, including the macOS M1 and Redis Cluster retry.

### Borrow the exit configuration through session setup

The supervisor passes its pinned profile by reference through the private
connection setup and keeps the fresh provider-backed credential snapshot
owned by its attempt. Both public connect options still take an owned
profile. Formatting, strict exit-node Clippy and six socketless supervisor
tests passed on the same exit source.

Only the exit changed in the [16 matched samples](evidence/mesh/borrowed-exit-config/paired.csv).
The older control's exit build graph excludes the catalog implementation
and fixture tests changed between the two source revisions. All 393,216
exchanges verified with identical relay and fixture binaries. The
[receipt](evidence/mesh/borrowed-exit-config/receipt.json) records the build
and binary pins and positive instruction-counter check.

| Workload | Combined open heap bytes | Instructions/exchange | Switches/exchange | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 2,051,008 → 2,039,712 | 642,129 → 643,968 | 0.750 → 0.791 | 240 → 240 | 17,494 → 16,538 | 1.849 → 2.089 |
| 64 × 1 KiB | 2,582,448 → 2,571,520 | 178,555 → 178,887 | 0.953 → 0.955 | 240 → 240 | 28,902 → 29,175 | 2.122 → 2.083 |

Combined open heap decreased in all eight pairs. Median exit ready heap
fell by 13,120 bytes on both workloads. Large-message throughput decreased
in all four initial pairs. The larger two throughput losses, about 11%
each, occurred when the candidate ran first. The [large-only repeat](evidence/mesh/borrowed-exit-config/large-repeat-paired.csv)
verified 131,072 further exchanges with the same binaries and alternating
order. Median throughput was 16,963 → 16,928 exchanges/s and p99 was
1.993 → 1.982 ms. Both candidate-first pairs were faster and both
control-first pairs were slower. The repeat did not reproduce the initial
median throughput loss. See the [initial comparison](evidence/mesh/borrowed-exit-config/summary.txt)
and [repeat comparison](evidence/mesh/borrowed-exit-config/large-repeat-summary.txt)
for the other resource metrics. The fivefold goal remains open.

### Checking the fivefold goal

Before building or reserving a runner for the full comparison, verify
that its process-level retired-instruction count advances for a separate
child process. This preflight uses the same libproc reads as the workload
profiler. It takes no socket or heap measurements.

```sh
python3 -IB scripts/auth_resource_profile.py --check-counters
```

The preflight passed on the physical arm64 Mac after the hosted control
sample failure. Keep the runtime checks for non-advancing counters in
both server processes during the actual run.

Use the same MCP fixture executable in both release binary directories.
The directories each contain `tunnel-relay`, `tunnel-exit-node` and
`tunnel-mcp-fixture`. The runner alternates build and workload order,
uses one configured worker per server, and captures the ready, open
and drained memory measurements.

After eight warm-up rounds, the runner waits 450 ms before checking
that the topology matches and both queue and replay bytes are zero.
If only the queue is nonzero, it logs the first queue size and allows
one recheck after 50 ms. A topology or replay mismatch fails
immediately. The recheck must meet the same zero-byte condition
before timing and counters start. Post-run checks are strict and
take no retry. The warm-up diagnostic accepts the same optional
recheck argument. Its follow-up on the published binaries verified
all 256 warm-up exchanges and observed zero queue and replay
bytes. The workload, exchange count and fivefold thresholds
are unchanged.

```sh
python3 -IB scripts/auth_resource_pair.py /path/to/clean /path/to/candidate \
  > paired-resources.csv
python3 -IB scripts/compare_auth_resources.py paired-resources.csv base candidate \
  --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512 --require-ratio 5
```

For the saved startup measurements below, the build labels are
`base` and `startup`.

Run the comparison with an explicit target to report the limit and
further reduction needed from the current candidate in each row.

```sh
python3 -IB scripts/compare_auth_resources.py \
  docs/combined-startup-resource-samples.csv base startup --pairs 4 --workers 1 \
  --case 32 16384 512 --case 64 1024 512 --require-ratio 5
```

This command exits 1 on the recorded comparison. All eight ratios
remain below 5×. The comparison uses the unrounded ratio of medians
of combined server totals. The lower-pairs column reports
consistency separately. Without `--require-ratio` a valid comparison
remains informational. Throughput does not count toward this check.

### Attribute live heap after sharing verified peer certificates

On the physical arm64 Mac, the exact published release
`153c96ff1dc623e4d67ebd041325bf0f2b71876e` completed 16 rounds at
32 × 16 KiB and at 64 × 1 KiB with one fixture worker. The capture
verified all 1,536 exchanges. The [host and binary record](evidence/mesh/auth-live-allocations-153c96ff/host.txt)
identifies the pinned release pair and fixture.

| Workload | Relay ready bytes | Relay open bytes | Exit ready bytes | Exit open bytes |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 864,880 | 1,364,416 | 489,696 | 647,616 |
| 64 × 1 KiB | 864,880 | 1,782,896 | 489,696 | 717,856 |

These totals count tracked live allocations under `MallocStackLogging`.
Heap acceptance uses the separate uninstrumented matched comparison.
The ready and growth reports are available for
[32 streams](evidence/mesh/auth-live-allocations-153c96ff/32x16384-ready-summary.txt)
and [64 streams](evidence/mesh/auth-live-allocations-153c96ff/64x1024-ready-summary.txt),
with open-stream growth ranked for
[32 streams](evidence/mesh/auth-live-allocations-153c96ff/32x16384-growth-summary.txt)
and [64 streams](evidence/mesh/auth-live-allocations-153c96ff/64x1024-growth-summary.txt).

At 64 streams, relay growth includes 196,608 bytes in Axum upgrade
tasks, 116,480 in server TLS deframers, 98,304 in Hyper HTTP/1 upgrade
connections, and 74,240 in stream admission. Exit stream insertion
accounts for 67,648 bytes of growth. Receive sequence fingerprints
account for 40,960 bytes in each process. Redis request argument
encoding accounts for 38,400 bytes across 15 allocations at both
workloads, so the two snapshots do not establish growth per stream
for that group.

```sh
out="$(mktemp -d)"
mbx reserve --cpus 2 -- python3 -IB docs/experiments/capture-auth-live-allocations.py \
  scripts/auth_resource_profile.py PINNED_BINARIES "$out" --rounds 16
for workload in 32x16384 64x1024; do
  python3 -IB docs/experiments/summarize-auth-live-allocations.py "$out/$workload" --limit 18
  python3 -IB docs/experiments/summarize-auth-live-allocations.py "$out/$workload" --limit 18 --ready
done
```

### Allocate sequence reordering storage on the first gap

On the published 64-stream fixture, each endpoint had 64 allocations
in the 1,024-byte class at its stream insertion site. Both stream
objects contain two `DirectionState` values. Each direction holds a
reorder deque and its byte counter even if every frame arrives in order.

The [experiment](experiments/lazy-sequence-reorder.patch) groups the
deque and byte count behind one optional allocation. The candidate
allocates it only after validation accepts a gap, releases it once the
gap closes, and moves the deque into the existing direct delivery path
when the full buffer becomes contiguous. It adds one metadata allocation
per gap episode. Sequence counters, admission bounds and the duplicate
fingerprint window keep their existing behavior.

The local exact candidate `7f957308d` applies the patch to published
`153c96ff1`. Formatting, strict protocol crate Clippy and all 263
protocol tests passed.

The [matched release comparison](evidence/mesh/lazy-sequence-reorder/paired.csv)
used the physical arm64 Mac, one worker per server, default TLS and
the same pinned MCP fixture. Four alternating pairs per workload
verified 393,216 exchanges. The [host record](evidence/mesh/lazy-sequence-reorder/host.txt)
pins both builds and the process counter preflight.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,191 → 643,126 | 0.738 → 0.769 | 2,006.7 → 2,002.6 | 240 → 240 | 16,629 → 17,382 | 1.902 → 1.749 |
| 64 × 1 KiB | 178,483 → 178,855 | 0.952 → 0.959 | 2,515.4 → 2,510.4 | 240 → 240 | 28,553 → 28,937 | 2.147 → 2.065 |

Median open heap fell 4.1 and 5.0 KiB, with seven of eight pairs
lower. Both median p99s fell. Median switches increased at both
workloads, and touched stack remained 240 KiB in every arm.
The patch stays experimental.

The original stock arm in the final 64-stream pair reported 1,384
queued bytes at the strict post-run settled check, with zero replay
bytes and the expected two device sockets. The
[original attempt](evidence/mesh/lazy-sequence-reorder/initial-incomplete.csv)
contains 15 complete arms. Both arms of the incomplete pair were
excluded, and the
[balanced retry](evidence/mesh/lazy-sequence-reorder/retry.csv)
repeated candidate then stock with identical binaries and checks.
The comparison uses the complete pairs from the first attempt and
the two arms from the retry.

Apply the patch to a detached `153c96ff1` checkout and build both
release binaries through MBX. Use the same fixture executable for
both binary directories. The [comparison output](evidence/mesh/lazy-sequence-reorder/comparison.txt)
is reproduced from the published CSV by the existing checker.

```sh
mbx reserve --cpus 2 -- python3 -IB scripts/auth_resource_pair.py \
  PINNED_CONTROL PATCHED_RELEASE --pairs 4 > paired.csv
python3 -IB scripts/compare_auth_resources.py paired.csv base candidate \
  --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

### Profile-guided release build experiment

The release source is `fb2fc37fbfa0dfc06ee04a564ad1cbd61d3a9b5d`.
Rust 1.100.1 compiled the instrumented relay and exit with
`-Cprofile-generate`. A small release smoke verified that the
matching LLVM 23.1.5 tool could merge execution profiles and
that the compiler could consume the result with `-Cprofile-use`.

The physical arm64 Mac completed four authenticated training
fixtures, with one instance of each server per fixture and
39,936 verified exchanges in all. Workloads were 8 × 32 KiB,
16 × 4 KiB, 24 × 2 KiB and 48 × 8 KiB. All eight server process
profiles merged successfully. The [training receipt](evidence/mesh/profile-guided-release/training.jsonl)
lists the round and verified counts. The [host record](evidence/mesh/profile-guided-release/training-host.txt)
pins both instrumented builds, the fixture, and the merged profile.

Build both server packages from the pinned source together through
MBX with the locked release profile. Set
`RUSTFLAGS="-Cprofile-generate=$out/build-profiles"` for the
instrumented build. Add the matching Rust toolchain's `llvm-tools`
component and use its `llvm-profdata` for the merge. With the two
instrumented executables beside the pinned MCP fixture, run the
[training driver](experiments/profile-guided-release-train.py) and the
[merge helper](experiments/profile-guided-release-merge.py).

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/profile-guided-release-train.py \
  scripts/auth_resource_profile.py PINNED_INSTRUMENTED "$out/training-raw" > "$out/training.jsonl"
python3 -IB docs/experiments/profile-guided-release-merge.py \
  PINNED_LLVM_PROFDATA "$out/training-raw" "$out/training.jsonl" "$out/training.profdata"
```

Build the two servers again with
`RUSTFLAGS="-Cprofile-use=$out/training.profdata"` and compare those
executables against the ordinary release from the same source. Both
scored releases have no LLVM profile counter section.

The [matched Mac comparison](evidence/mesh/profile-guided-release/paired.csv)
verified 393,216 exchanges across four alternating pairs per
workload. Both releases used the same pinned MCP fixture. The
[host record](evidence/mesh/profile-guided-release/comparison-host.txt)
pins the four scored executables and reports their sizes.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,335 → 629,877 | 0.724 → 0.801 | 1,988.4 → 1,993.4 | 240 → 240 | 17,456 → 17,925 | 1.829 → 1.686 |
| 64 × 1 KiB | 178,738 → 193,144 | 0.950 → 1.123 | 2,504.6 → 2,508.8 | 240 → 240 | 29,119 → 28,822 | 2.072 → 2.130 |

The [checker output](evidence/mesh/profile-guided-release/comparison.txt)
shows 1.94% fewer median instructions on 16 KiB and 8.06% more on
1 KiB. Switches rose in all eight pairs. This profile-guided build
remains experimental.

### Production-source release versus clean baseline

The [fresh physical Mac comparison](evidence/mesh/current-production-resource/paired.csv)
used the ordinary release compiled from `fb2fc37fb` and clean
`1b1c6975b`. Both arms used default TLS, one worker per server and
the same pinned MCP fixture. All 16 arms completed and verified
393,216 exchanges. The [host record](evidence/mesh/current-production-resource/host.txt)
pins the binaries and the positive hardware-counter preflight.
The measured source matched `ccb4c6b21` on the Rust crates, vendored
dependencies, workspace manifest and lockfile at publication.
The [hosted CI run](https://github.com/andymac4182/agentuplink/actions/runs/53158353109)
passed all 24 jobs on `73aa8a632`. That revision differs from the
measured `fb2fc37fb` only in documentation.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 765,482 → 642,992 | 1.549 → 0.743 | 5,891.3 → 1,990.0 | 544 → 240 | 2,260 → 17,112 | 81.462 → 2.025 |
| 64 × 1 KiB | 211,365 → 177,613 | 1.070 → 0.933 | 6,000.4 → 2,507.5 | 544 → 240 | 26,356 → 28,954 | 2.164 → 2.113 |

Every resource was lower in all eight pairs. The
[fivefold checker](evidence/mesh/current-production-resource/fivefold.txt)
passed zero of eight criteria. From this measured release, instructions
still require a 76% reduction at either size, switches require 58–77%,
open heap requires 41–52%, and touched stack requires 55%. Run the
[existing comparison](#checking-the-fivefold-goal) with the two pinned
binary sets to reproduce the score.

### Staged versus vectored TLS writes in memory

The [probe](experiments/segmented-tls-write.patch) compares a WebSocket
header and an immutable payload copied into reusable contiguous storage
with the same byte slices passed directly to Rustls's buffered vectored
writer. Both modes use a verified synthetic server identity and the
same negotiated TLS 1.3 suite. Each transfer verifies the header and
every byte of the received payload. The
[probe run](evidence/mesh/segmented-tls-write/paired.csv) verified all
65,536 one-way transfers. Each workload produced the same encrypted
length in both modes.

| Payload | Staged instructions | Vectored instructions | Change | Lower pairs |
| --- | ---: | ---: | ---: | ---: |
| 1 KiB | 11,938.72 | 12,265.50 | +2.74% | 0/4 |
| 16 KiB | 122,695.79 | 120,206.30 | −2.03% | 4/4 |

The [binary and counter receipt](evidence/mesh/segmented-tls-write/host.txt)
pins the exact example. This result motivates a large-frame-only
WebSocket candidate. The probe omits the live adapter, socket
scheduling and tunnel replay.

Apply the patch to detached `fb2fc37fb` and build
`cargo build --locked --offline --release -p tunnel-transport --example record_cost_segments`
through MBX. Run the [paired driver](experiments/compare-segmented-tls-write.py)
via `mbx reserve --cpus 2 -- python3 -IB` with the repository path and
the pinned example binary.

### Large unmasked WebSocket writes on the live relay

The experiment writes a large unmasked WebSocket frame as a header
slice and a borrowed payload slice when the async transport supports
vectored writes. The WebSocket codec checks its existing hard limit
first and uses the new path only with an empty output buffer, a payload
of at least 16 KiB and a frame above the configured batching threshold.
After a partial write or `WouldBlock`, it retains the exact unsent
suffix in the existing bounded buffer. The local candidate
`b7d67272` passed all 59 Tungstenite library tests, both Tokio
adapter tests, workspace formatting and strict Clippy for both vendor
crates.

The [matched release comparison](evidence/mesh/large-unmasked-write/paired.csv)
uses the ordinary `fb2fc37fb` release as control and changes
only the relay executable in the candidate arm. The exit and MCP
fixture are identical across the 16 arms. Four alternating pairs per
workload verified 393,216 exchanges on the physical arm64 Mac with
one worker per server, default TLS and the original queue assertions.
The [host record](evidence/mesh/large-unmasked-write/host.txt) pins
the exact executables and includes the positive counter preflight.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 641,817 → 637,191 | 0.722 → 0.729 | 1,992.3 → 1,996.5 | 240 → 240 | 17,464 → 17,439 | 1.847 → 1.921 |
| 64 × 1 KiB | 177,344 → 177,980 | 0.941 → 0.950 | 2,507.9 → 2,514.8 | 240 → 240 | 29,057 → 28,995 | 2.090 → 2.077 |

The [checker output](evidence/mesh/large-unmasked-write/comparison.txt)
shows 0.72% fewer median instructions at 16 KiB, with all four pairs
lower. Small-message instructions rose in all four pairs. Both median
switch rates and open-heap totals rose. The candidate stays
experimental.

To reproduce the source, start from detached `fb2fc37fb`. Verify the
published `tokio-tungstenite` 0.29.0 registry archive against
SHA-256 `8f72a05e828585856dacd553fba484c242c46e391fb0e58917c942ee9202915c`.
Extract its `.cargo_vcs_info.json`, `Cargo.toml`, `LICENSE`, and
`src/` under `vendor/tokio-tungstenite`. Apply the
[Tokio adapter delta](experiments/tokio-tungstenite-0.29-vectored.patch)
and [codec and workspace delta](experiments/large-unmasked-codec.patch)
from the worktree root. Build the relay and exit together through
MBX with `cargo build --locked --offline --release -p tunnel-relay -p tunnel-exit-node`.
Pair the rebuilt relay with the pinned stock exit and MCP fixture, then
run the existing four-pair authenticated profiler.

### Release idle consumer TLS receive storage

The [patch](experiments/idle-consumer-tls-read.patch) applies to
`fb2fc37fb`. It uses the existing buffered Rustls path on the direct
consumer listener. A 100 ms activity period keeps a read buffer
available across short gaps. After one complete period without a
successful read, the adapter can release the allocation if Rustls
has no partial TLS record or handshake fragment. The timer is removed
after trimming and the next read uses Rustls's normal allocation path.
The timer belongs to the connection and no other connection can
reuse its storage.

Workspace formatting and strict focused transport Clippy passed. A
paused-clock test used real TLS 1.3 over a Tokio duplex pair to
confirm that recent activity retains the receive buffer, an idle
connection can release it and read again, and an incomplete record
survives the idle period and completes with the expected plaintext.

In the current production
measurements, combined authenticated-ready heap is about 1.33 MB at
both workloads. The 5× open-heap limits are 1.21 MB and 1.23 MB.
Reclaiming per-stream storage alone cannot reach either limit while
the ready footprint stays at its current level.

The [16 matched release runs](evidence/mesh/idle-consumer-tls-read/paired.csv)
vary only the relay and reuse the pinned exit and MCP fixture. All
393,216 exchanges verified with four alternating pairs per workload
and one worker per process. One 32-stream warm-up saw 461 queued bytes
and met the existing zero-queue recheck before counters began. The
[host record](evidence/mesh/idle-consumer-tls-read/host.txt) includes
the positive counter preflight. One-minute host load ranged from 5.96
at the start to 5.71 at the end of the reservation.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,300 → 648,030 | 0.766 → 0.806 | 1,993.3 → 1,941.7 | 240 → 240 | 16,309 → 16,005 | 2.193 → 2.050 |
| 64 × 1 KiB | 178,936 → 179,527 | 0.983 → 1.009 | 2,506.8 → 2,415.7 | 240 → 240 | 28,466 → 27,815 | 2.188 → 2.242 |

The [checker output](evidence/mesh/idle-consumer-tls-read/comparison.txt)
shows lower heap in all eight pairs, with median savings of 51.6 KiB
and 91.1 KiB. Median instructions rose by 0.58% and 0.33%, and median
switches rose by 5.24% and 2.60%. Touched stack held at 240 KiB. The
patch remains experimental pending a lower-cost reclamation path.

Apply the patch on detached `fb2fc37fb`, build the relay with
`cargo build --release --locked --offline -p tunnel-relay` through MBX,
and pair the two relays with the same pinned exit and fixture under the
[standard matched runner](#checking-the-fivefold-goal).

### Measure storage for the consumer close path

The [layout-only probe](experiments/consumer-layout-probe.patch) reports
the Rust future size for the same consumer stream loop used by the
local authenticated WebSocket handler. On `fb2fc37fb`, arm64 macOS
and the locked test profile, the original future used 1,584 bytes.
After [moving close handling into a cold boxed future](experiments/consumer-cold-terminal.patch),
it used 1,576 bytes. The probe passed in both arms. The eight-byte
difference does not establish a change in the allocation size class.
The variant remains experimental given the additional allocation on
socket close. No live resource score was taken.

Apply the probe patch on detached `fb2fc37fb` and run the same locked
unit test through MBX before and after applying the cold terminal
patch.

```sh
cargo test -p tunnel-relay-engine --lib --locked --offline \
  consumer_future_storage_probe -- --nocapture
```

### Allocate tracing shard slots in blocks

The [sparse shard experiment](experiments/lazy-tracing-shard-blocks.patch)
addresses the 48 KiB tracing allocation observed before opening
consumer streams. The relay's tracing subscriber uses a
`sharded-slab` pool. The pool normally reserves shard-pointer slots for
all 4,096 possible thread indices when it starts. The candidate keeps
the thread index bound and per-thread shard operations, and allocates
each group of up to 64 slots on first use. A lookup of an unused group
returns no shard without allocating it. Threads sharing a group can
wait for its one-time initialization. Retaining the change would
require addressing that difference from the upstream progress
guarantee.

The locked standalone library suite passed 60 tests, including the
concurrent initialization test, with two doctests ignored. The locked
relay dependency graph resolves the candidate through
`tracing-subscriber` 0.3.24.

To reproduce, start at detached `fb2fc37fb`. Verify the published
`sharded-slab` 0.1.7 registry archive against SHA-256
`f40ca3c46823713e0d4209592e8d6e826aa57e928f09752619fc696c499637f6`.
Extract `.cargo_vcs_info.json`, `Cargo.toml`, `LICENSE` and `src/`
under `vendor/sharded-slab`, then apply the patch. Build the relay
through MBX with `cargo build --release --locked --offline -p tunnel-relay`.

The [publication follow-up](experiments/lazy-tracing-shard-publish.patch)
uses the already-locked `once_cell::race::OnceBox` 1.21.4. A concurrent
initializer can construct its own empty group and publish it with a
compare-and-exchange. All callers receive the installed group, and an
unused candidate group is dropped. This preserves the lookup and
allocation bounds and removes the wait for a peer thread to finish
initializing a group. The standalone suite passed the same 60 tests.
Apply the follow-up after the sparse shard patch for the matched relay
release build.

The [matched Mac comparison](evidence/mesh/lazy-tracing-shards/paired.csv)
uses the non-waiting follow-up at `3b7e34163` and the ordinary
`fb2fc37fb` control. Both use the same pinned exit and MCP fixture.
All 16 arms verified 393,216 exchanges with zero warm-up rechecks.
The [host record](evidence/mesh/lazy-tracing-shards/host.txt) includes
the exact digests and positive instruction-counter preflight.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,187 → 642,559 | 0.734 → 0.729 | 1,995.0 → 1,961.4 | 240 → 240 | 17,465 → 17,386 | 1.866 → 1.963 |
| 64 × 1 KiB | 177,987 → 178,234 | 0.945 → 0.956 | 2,517.1 → 2,470.9 | 240 → 240 | 29,033 → 28,944 | 2.142 → 2.059 |

Median authenticated-ready heap fell about 31.6 KiB in both
workloads. Open heap fell in all eight pairs, with median savings
of 33.6 and 46.2 KiB. The [checker output](evidence/mesh/lazy-tracing-shards/comparison.txt)
shows instructions within 0.15% and small-message switches 1.20%
higher. Large-message p99 rose 5.2%. Touched stack held at 240 KiB.
The dependency patch remains experimental.

### Vary the relay I/O event capacity independently

The [relay-only patch](experiments/relay-only-io-events.patch) exposes
the existing current-thread event capacity to the experiment runner.
The [16 paired release arms](evidence/mesh/relay-io-capacity/paired.csv)
use the same `659195877` relay executable, pinned exit and MCP fixture
for both arms. The control uses 1,024 events. The candidate uses 256
for the relay and the same default for the exit. All 393,216 exchanges
verified with zero warm-up rechecks. The
[host record](evidence/mesh/relay-io-capacity/host.txt) includes the
binary hashes and the positive process-counter preflight.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,522 → 643,333 | 0.757 → 0.722 | 1,992.2 → 1,965.9 | 240 → 240 | 16,765 → 17,163 | 2.146 → 1.854 |
| 64 × 1 KiB | 178,457 → 178,876 | 0.946 → 0.986 | 2,509.6 → 2,484.5 | 240 → 240 | 29,134 → 28,322 | 2.063 → 2.132 |

Median authenticated-ready heap fell 24 KiB at both sizes. Median
open heap fell 26.3 and 25.2 KiB. The
[checker output](evidence/mesh/relay-io-capacity/comparison.txt)
shows 4.59% fewer bulk switches and 4.18% more small-message switches.
Small-message throughput fell 2.79% and touched stack held at
240 KiB. The 256-event relay setting remains experimental.

Apply the relay-only patch at detached `fb2fc37fb` and build the
relay through MBX. Pass a directory containing that relay and the
pinned exit and fixture to the
[current-thread event runner](experiments/compare-io-event-capacities.py).
Only the patched relay reads the experiment setting.

The [512-event follow-up](evidence/mesh/relay-io-capacity-512/paired.csv)
uses the same pinned relay, exit and fixture, with 1,024 as the control.
All 16 arms verified 393,216 exchanges. One 32-stream warm-up saw 461
queued bytes and passed its zero-queue recheck before counters began.
The [host and binary record](evidence/mesh/relay-io-capacity-512/host.txt)
pins the binaries and positive instruction-counter check.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 641,548 → 642,716 | 0.720 → 0.723 | 1,991.6 → 1,978.8 | 240 → 240 | 17,411 → 17,369 | 1.797 → 1.818 |
| 64 × 1 KiB | 179,359 → 178,414 | 0.960 → 0.947 | 2,505.6 → 2,493.0 | 240 → 240 | 28,947 → 29,192 | 2.126 → 2.048 |

Median ready heap fell 16 KiB in both workloads. Median open heap
fell about 13 KiB. The [checker](evidence/mesh/relay-io-capacity-512/comparison.txt)
reports 0.53% fewer instructions and 1.40% fewer switches on the
small workload. Bulk instructions and switches rose by 0.18% and
0.45%, with all four pairs higher on both counters. Touched stack
held at 240 KiB. The 512-event setting remains experimental. To
repeat this comparison, pass `--capacity 512` to the event runner.

### Give local consumer upgrades the buffered TLS stream directly

The [candidate](experiments/direct-buffered-consumer.patch) passes
the concrete buffered TLS stream to Hyper after the existing macOS
loopback consumer accept and identity check. The quiet TLS variant
continues through the existing selectable stream. The arm64 layout
probe measured 1,304 bytes for the selectable stream and 1,216 bytes
for the buffered stream it contains. This 88-byte difference describes
the Rust layout before allocator size classes and does not establish
a change in open heap or touched stack.

Workspace formatting, strict transport Clippy and all four socketless
loopback tests passed at `ae712f18c`.

Apply the patch on detached `fb2fc37fb`. The
`direct_consumer_tls_layout_probe` transport library test prints the
three sizes on macOS. Build a release through MBX with
`cargo build --release --locked --offline -p tunnel-relay` and pair
the relay with the unchanged pinned exit and fixture.

### First TLS handshake on the published resource release

Three [untimed phase probes](evidence/mesh/current-production-resource/startup-stack-phases.json)
used the exact published-source relay, exit and fixture from the
fivefold comparison at `fb2fc37fb`. Each used a fresh relay, one worker
per server and 64 streams with 16 verified 1 KiB echoes per stream.
All 3,072 exchanges verified. The extra TLS probes used separate
fixtures so either listener could complete the first handshake.

| Relay phase | Ordinary startup | Public TLS first | Device mTLS first |
| --- | ---: | ---: | ---: |
| Listening after metrics scrape | 144 KiB | 144 KiB | 144 KiB |
| Verified TLS before any HTTP on that connection | — | 176 KiB | 176 KiB |
| First HTTP response on the TLS probe | — | — | 176 KiB |
| Authenticated ready, streams open, and after drain | 176 KiB | 176 KiB | 176 KiB |

The main thread accounts for the full 32 KiB increase. Either first
handshake reaches the authenticated-ready stack footprint before
device enrollment or consumer upgrades. The exit stays at 64 KiB in
all its snapshots. These figures count dirty and swapped VM stack
pages at each snapshot. With the exit at 64 KiB, the original combined
108.8 KiB ceiling allows the relay two 16 KiB pages. The relay already
uses nine pages at listening, so lowering handshake stack alone cannot
clear the threshold.

The [startup stack probe](../scripts/auth_resource_startup_stacks.py)
provides the same phase gates with `--streams 64`. Use separate fresh
fixtures for ordinary startup, `--consumer-tls`, and `--device-tls`.

The [matched release comparison](evidence/mesh/direct-buffered-consumer/paired.csv)
uses the ordinary `fb2fc37fb` relay as control and `ae712f18c` as
candidate. Both arms use the same pinned exit and MCP fixture. All
393,216 exchanges verified in 16 arms with zero warm-up rechecks.
The [host record](evidence/mesh/direct-buffered-consumer/host.txt)
includes executable hashes and the positive instruction-counter check.

| Workload | Instructions/exchange | Switches/exchange | Open heap KiB | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,577 → 643,618 | 0.730 → 0.722 | 1,993.7 → 1,996.4 | 240 → 240 | 17,342 → 17,235 | 1.958 → 2.150 |
| 64 × 1 KiB | 177,830 → 178,543 | 0.962 → 0.964 | 2,559.9 → 2,493.5 | 240 → 240 | 28,411 → 28,846 | 2.162 → 2.084 |

The [checker](evidence/mesh/direct-buffered-consumer/comparison.txt)
shows a 66.5 KiB median heap saving on the small workload, with
three of four pairs lower. Bulk open heap rose 2.8 KiB. Median
instructions rose 0.16% and 0.40%, and bulk p99 rose 9.8%.
Touched stack held at 240 KiB in all arms. The separate
[production startup phases](evidence/mesh/current-production-resource/startup-stack-phases.json)
place the relay's stack increase at either verified TLS handshake
before HTTP serving. The direct upgrade patch remains experimental.

#### Before configuration parsing

At a private empty configuration FIFO, the same pinned relay had four
resident pages, four dirtied pages and zero swapped-out pages in its
stack-tagged regions. Each 16 KiB page count agreed in three original
runs and three standalone reproductions. Each child rejected a
deliberately malformed configuration before opening listeners or
connecting to Redis. The [records](evidence/mesh/current-production-resource/preconfig-regions.json)
supplement the later VM snapshots with Darwin region counters at an
earlier boundary. The fivefold comparison still uses its original
snapshot method and limits. The debugger and VM snapshot attempts at
the FIFO did not return a sample.

Run the [socketless startup diagnostic](experiments/relay-preconfig-regions.py)
with the pinned `tunnel-relay` executable and its `--sha256` value.

### Retest the transient TLS helper on current production sources

The [current-source port](experiments/current-transient-tls-handshake.patch)
applies to `fb2fc37fb`. The relay can poll TCP handshakes on a
temporary worker when `AGENTUPLINK_PROFILE_TLS_HELPER=1` on the
one-worker runtime. The listener still owns admission, the handshake
deadline, cancellation and verified identity. The helper admits at
most 64 active and 64 queued handshakes and exits after 250 ms idle.
The ordinary control uses the same relay binary with the flag unset.

All 11 locked helper tests, workspace formatting and strict Clippy
on the two affected libraries passed. The test suite includes a
pending handshake alongside another job, cancellation, worker idle
exit and verified TLS over an in-memory stream. The current
[production phase snapshots](evidence/mesh/current-production-resource/startup-stack-phases.json)
show that either listener independently reaches 176 KiB on the relay
during TLS alone.

The standard `vmmap` phase collector timed out in the pinned
production control before device attach, first at six seconds and
again at 30 seconds. The setup and cleanup completed in each failed
arm. Both detailed and summary `vmmap` also timed out on an owned
disposable Python process. The official matched resource checker and
its stack measurement remain unchanged.

The [independent phase runner](experiments/current-tls-helper-region-phases.py)
reused the same fixtures with Darwin `proc_pidinfo`. It sums dirtied
and swapped pages of stack-tagged regions as an unscored attribution.
These counts have no per-thread attribution and have not been
cross-calibrated with `vmmap` on the helper workload. The
[nine captures](evidence/mesh/current-tls-helper/region-phases.jsonl)
verified 9,216 exchanges across the ordinary, verified public-first
and verified device-first orders.

| Phase | Production KiB | Helper compiled, flag off KiB | Helper on KiB |
| --- | ---: | ---: | ---: |
| Listening, relay only | 144 | 144 | 144 |
| Verified public TLS, relay only | 176 | 192 | 256 |
| Verified device TLS, relay only | 176 | 208 | 256 |
| Authenticated ready, combined | 240 | 272 | 208 |
| Streams open, combined | 240 | 272 | 224 |
| Streams closed, combined | 240 | 272 | 224 |

The [summary](evidence/mesh/current-tls-helper/region-stack-summary.csv)
shows the helper-on relay at 160 KiB with streams open, with the
exit at 64 KiB. Enabled versus disabled in the same binary saved
48 KiB. Enabled versus the production binary saved 16 KiB.
The standalone TLS snapshots include the transient worker and reached
256 KiB for the relay. The [host and pins](evidence/mesh/current-tls-helper/host.txt)
identify the release source and executable digests. This diagnostic
does not supply a fivefold score.

Build the patched relay through MBX and pair it with the original
exit and fixture. Run the unscored phase comparison with both binary
directories.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/current-tls-helper-region-phases.py \
  "$PWD" PINNED_PRODUCTION PINNED_HELPER
```

#### Steady-state counters with the transient helper

Two more paired arm64 Mac screens each verified 393,216 exchanges
across the two fixed workloads, four pairs per workload. Both pinned
the exit and MCP fixture and varied only the relay build or flag.
The same-binary screen had one queue recheck that settled before
measurement. The production comparison had none.

| Relay control | Streams × bytes | Instructions per exchange | Switches per exchange | Exchanges/s | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| Helper compiled, flag off | 32 × 16,384 | 644,205 → 643,991 | 0.7443 → 0.7426 | 16,881 → 16,983 | 2.156 → 2.010 |
| Helper compiled, flag off | 64 × 1,024 | 177,705 → 177,581 | 0.9406 → 0.9365 | 28,919 → 29,309 | 2.064 → 2.119 |
| Production | 32 × 16,384 | 641,890 → 641,956 | 0.7171 → 0.7063 | 17,365 → 17,611 | 1.952 → 2.101 |
| Production | 64 × 1,024 | 178,517 → 177,647 | 0.9608 → 0.9358 | 28,904 → 29,280 | 2.103 → 2.058 |

The table uses per-arm medians. Against production on 64 streams,
the helper decreased instructions by 0.49% and switches by 2.61%,
both in all four pairs. Bulk p99 increased 7.64% at the median.
These runs measured counters only because the Mac memory inspection
commands timed out on disposable fixtures. The production path remains
as before and the scored baseline comparison is still open.
[Same-binary CSV](evidence/mesh/current-tls-helper/timing-same-binary.csv)
[Production CSV](evidence/mesh/current-tls-helper/timing-production.csv)
[Host and executable pins](evidence/mesh/current-tls-helper/timing-host-and-pins.txt)

Run the [comparison driver](experiments/current-tls-helper-timing.py)
with the helper binary directory and omit the optional stock argument
for the same-binary control.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/current-tls-helper-timing.py \
  "$PWD" PINNED_HELPER --stock PINNED_PRODUCTION
```

### Construct boxed startup futures directly in their allocations

The [in-place startup patch](experiments/in-place-main-future.patch)
uses safe `Box::write` and `Box::into_pin` for the relay main future
and the exit supervisor command. Both still use one pinned heap
allocation each and retain the existing command and runtime behavior.

The [arm64 release disassembly](evidence/mesh/startup-future-allocation/prologues.txt)
compares `fb2fc37fb` with `ee10640cd`. The control constructors touch
their large stack temporaries in a page-probing loop before moving the
futures. The candidate initializes the coroutine state in its heap
allocation. The exit still copies the captured arguments directly
into that allocation.

| Constructor | Control stack reservation bytes | Candidate stack reservation bytes |
| --- | ---: | ---: |
| Relay main future | 27,824 | 16 |
| Exit connect supervisor future | 26,992 | 32 |

These are local stack reservations in named functions, including
their saved registers. They do not establish the persistent stack
pages touched by each process. The release build and workspace
formatting passed. The [pin record](evidence/mesh/startup-future-allocation/pins.txt)
identifies both releases.

Apply the patch to detached `fb2fc37fb`, build the relay and exit
through MBX, and run
`python3 -IB docs/experiments/startup-future-prologues.py PINNED_CONTROL PINNED_CANDIDATE`.

The [six phase fixtures](evidence/mesh/startup-future-allocation/region-phases.jsonl)
verified 6,144 exchanges. They used the same independently labeled
Darwin region method as the transient helper diagnostic. The regions
were identical between arms at every recorded phase. The relay
measured 144 KiB at listening and 176 KiB through verified TLS,
authenticated readiness and traffic. The exit measured 64 KiB at
readiness and with streams open. The [six socketless config-barrier
observations](evidence/mesh/startup-future-allocation/preconfig-regions.jsonl)
also matched at 64 KiB. The compiler eliminated the large constructor
frames. The observed stack-page totals stayed at the same levels.

The [phase runner](experiments/startup-future-region-phases.py)
reproduces the independent observations using the two pinned binary
directories. These observations are unscored.

### Construct TLS accept futures in their allocations

The [relay-only patch](experiments/in-place-tls-accept-future.patch)
boxes and directly initializes the accept future on the dedicated Mac
loopback path. The general listener already boxes the future and now
initializes it directly. Both changes use safe `Box::write` and
`Box::into_pin`. Formatting, strict library Clippy, and all four
focused loopback tests passed at `002fa27e4`.

Both release connection-poll symbols shrink from 16,480 to 10,928 bytes
of stack reservation, including saved registers. All six authenticated
phase fixtures passed, verifying 6,144 exchanges. All phases matched
the production control. The relay measured 144 KiB at listening and
176 KiB during verified TLS. With streams open the relay and exit
measured 240 KiB combined. These independent Darwin region counts
are unscored.
[Disassembly](evidence/mesh/tls-accept-future-allocation/prologues.txt)
[Phase records](evidence/mesh/tls-accept-future-allocation/region-phases.jsonl)
[Host and executable pins](evidence/mesh/tls-accept-future-allocation/host-and-pins.txt)

Apply the patch at `fb2fc37fb`, build the relay via MBX, and use the
original exit and fixture. Run the
[prologue reader](experiments/in-place-tls-accept-prologues.py) and
[phase runner](experiments/startup-future-region-phases.py) with both
pinned binary directories.

#### Combine in-place TLS accept with the transient handshake helper

The combined release at `bd165e3f9` applies the in-place accept patch
on top of the helper release at `97ea15fea`. Both experimental arms
enable the helper. All three arms use the original exit and MCP fixture.
The four loopback tests, eleven helper tests, formatting and strict
focused Clippy passed.

The 18 independent phase fixtures verified 13,824 exchanges across
both payload sizes and all three TLS arrival orders. Every matched
phase agreed across workload sizes and every available arrival order.

| Phase | Production KiB | Helper only KiB | Helper and in-place accept KiB |
| --- | ---: | ---: | ---: |
| Listening, relay only | 144 | 144 | 144 |
| Verified public or device TLS, relay only | 176 | 256 | 256 |
| Authenticated ready, combined | 240 | 208 | 208 |
| Streams open, combined | 240 | 224 | 208 |
| Streams closed, combined | 240 | 224 | 208 |

With streams open, the relay used 144 KiB in the combined candidate
and 160 KiB with the helper alone. The exit stayed at 64 KiB. The
combined candidate saved one further 16 KiB page in all six
configurations. The startup snapshots still include the helper's
transient stack. These Darwin region measurements provide stack
attribution. The deployment configuration and four-metric gate have
yet to be verified for the candidate.
[Phase records](evidence/mesh/combined-tls-accept-helper/region-phases.jsonl)
[Host and executable pins](evidence/mesh/combined-tls-accept-helper/host-and-pins.txt)

Apply the [helper patch](experiments/current-transient-tls-handshake.patch)
at `fb2fc37fb`, then the [in-place accept patch](experiments/in-place-tls-accept-future.patch)
to reproduce the combined source. Build both relay releases through MBX.
The [driver](experiments/combined-tls-accept-helper-phases.py) takes the
source directory and the three pinned binary directories.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/combined-tls-accept-helper-phases.py \
  "$PWD" PINNED_PRODUCTION PINNED_HELPER PINNED_COMBINED
```

##### Measure the live heap of the combined TLS stack candidate

The [instrumented comparison](evidence/mesh/combined-relay-stack-heap/paired.jsonl)
reused the published `fb2fc37fb` relay and the combined `bd165e3f9`
relay with the helper enabled. The exit and MCP fixture binaries were
identical. Sixteen fixtures verified 393,216 exchanges with zero
warm-up rechecks.

| Workload | Phase | Published live bytes | Helper live bytes | Lower pairs |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Ready | 1,328,432 | 1,329,872 | 0/4 |
| 32 × 16 KiB | Open | 2,039,760 | 2,041,232 | 0/4 |
| 64 × 1 KiB | Ready | 1,328,432 | 1,329,872 | 0/4 |
| 64 × 1 KiB | Open | 2,566,992 | 2,565,200 | 2/4 |

The helper raised median ready heap by 1,440 bytes on each workload.
Median open heap moved less than 0.1% at both sizes. Reproduce with the
[process-local heap driver](experiments/process-local-heap/compare-auth-heap.py)
and `--enable-tls-helper`. These allocations are independent of the
previous stack region captures and remain outside the official score.
[Host and reporter pin](evidence/mesh/combined-relay-stack-heap/host.txt)
[Summary](evidence/mesh/combined-relay-stack-heap/summary.csv)

### Reduce stack reservations in relay command dispatch

The [compact command patch](experiments/compact-relay-command-stack.patch)
separates the normal `serve --config` path from administrative commands
and initializes both the main and configuration-startup futures in their
pinned allocations. The administrative path keeps the original argument
arms and has its own allocation when selected. Formatting, strict
relay binary Clippy and the optimized release build passed at
`dd9eebd90`, on top of `bd165e3f9`.

| Function | Combined TLS candidate, bytes | Compact command candidate, bytes |
| --- | ---: | ---: |
| Main future constructor stack reservation | 27,824 | 16 |
| Main future allocation requested | 27,792 | 12,480 |
| Configuration-startup constructor stack reservation | 27,392 | 32 |
| Configuration-startup allocation requested | 27,360 | 27,360 |
| Serving poll stack reservation | 10,592 | 10,592 |

The original standalone command poll reserved 14,640 bytes. The compact
binary has no separate poll symbol for its foreground dispatcher, and
the separately allocated administrative branch has a 14,656-byte poll
frame. These are release-code observations. The authenticated region
fixtures and matching CLI checks are pending.
[Prologues](evidence/mesh/compact-relay-command-stack/prologues.txt)
[Host and executable pins](evidence/mesh/compact-relay-command-stack/host-and-pins.txt)

Build the [compact command patch](experiments/compact-relay-command-stack.patch)
on the combined TLS candidate through MBX. The
[prologue reader](experiments/compact-relay-command-prologues.py)
accepts the two pinned binary directories.

The pinned release passed 17 CLI parity cases against production,
including the status-socket form, help precedence and malformed
configuration. The nine empty configuration FIFO snapshots showed
64 KiB in all arms. The 18 authenticated phase fixtures verified
13,824 exchanges in both workloads and all three listener orders.

| Phase | Production KiB | Combined TLS KiB | Compact command KiB |
| --- | ---: | ---: | ---: |
| Listening, relay only | 144 | 144 | 128 |
| Verified public or device TLS, relay only | 176 | 256 | 240 |
| Authenticated ready, combined | 240 | 208 | 192 |
| Streams open or closed, combined | 240 | 208 | 208 |

The command change saved 16 KiB from listening through readiness
relative to the combined TLS control. With streams open, both
experimental arms measured 144 KiB on the relay and 64 KiB on the
exit. The [CLI driver](experiments/compact-relay-command-cli.py)
compares exact outputs after accounting for each binary's version
line. The [phase driver](experiments/compact-relay-command-phases.py)
takes the source directory, a production binary directory, the
combined TLS binary directory and the compact binary directory.
These independent region samples carry no fivefold score.
[CLI results](evidence/mesh/compact-relay-command-stack/cli-parity.txt)
[Config barrier records](evidence/mesh/compact-relay-command-stack/preconfig-regions.jsonl)
[Authenticated phases](evidence/mesh/compact-relay-command-stack/region-phases.jsonl)

A separate four-pair screen compared the compact command candidate with
production `fb2fc37fb`. Both used the same exit and fixture executables,
one worker per process and 512 rounds. All 393,216 exchanges verified
and no warm-up retries were needed. Standard `vmmap` and `heap` again
timed out when asked to inspect a disposable sleeper, so this screen
collected only steady-state counters.

| Workload | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 641,966 → 642,977 | 0.7139 → 0.7146 | 17,453 → 17,339 | 1.634 → 1.913 |
| 64 × 1 KiB | 178,004 → 177,647 | 0.9380 → 0.9363 | 29,253 → 29,258 | 2.013 → 2.052 |

Bulk instruction counts rose in all four pairs. The median rose 0.16%,
and bulk p99 rose 17.1%. Neither workload showed a consistent switch
reduction. The compact command chain remains experimental. Reproduce
these counters with the [helper timing driver](experiments/current-tls-helper-timing.py)
and the compact binary directory with `--stock PINNED_PRODUCTION`.
[Paired measurements](evidence/mesh/compact-relay-command-stack/timing-production.csv)
[Host and executable pins](evidence/mesh/compact-relay-command-stack/timing-production-host.txt)

#### Stack regions after relay worker idle

Three pinned Mac fixtures used the production, combined TLS and
compact command releases. All three authenticated, remained idle
for 12 seconds with zero consumers, and then verified 1,024 exchanges
each. The relay went from two live threads to one in all three arms.
A 2.03 MiB stack-tagged region with one dirty page was present at
readiness. After idle, an additional stack-tagged region still had
one dirty 16 KiB page even though it mapped only 32 KiB. The aggregate
relay totals remained 176 KiB on production, 144 KiB on combined TLS
and 128 KiB on compact command across the idle interval. The snapshots
do not identify what retained the smaller region. Waiting for worker
exit alone provided no measured stack saving.
[Phase records](evidence/mesh/relay-idle-stack/phases.jsonl)
[Host and revisions](evidence/mesh/relay-idle-stack/host.txt)
[Reproducer](experiments/relay-idle-stack-phases.py)

#### Construct the local WebSocket upgrade callback in place

The [local relay patch](experiments/local-upgrade-in-place.patch)
initializes the callback in a pinned heap allocation inside Axum's
existing task. The task still owns the same readiness check, claim,
cleanup guard and permits. The remote callback is unchanged.
Formatting, strict focused Clippy and all 19 task-closure tests
passed on `8cabd49ef`, based on the compact relay `dd9eebd90`.

The local Axum poll prologue reserves 4,128 bytes in the control
and 1,984 bytes in the candidate. The remote poll reserves 2,928
bytes in both. Across 12 phase fixtures and 9,216 verified exchanges,
the arms matched in all phases. Both measured 192 KiB at ready and
208 KiB with streams open. The separate callback allocation provides
no observed touched-stack saving when used with the compact relay.
The current-thread Tokio task cell requests 2,944 bytes in the control.
The candidate task cell requests 896 bytes and its separate callback
requests 2,352 bytes. Together they request 3,248 bytes, an increase
of 304 bytes per live local upgrade before allocator size classes.
These sizes come from the linked allocation and deallocation sites.
[Allocation layouts](evidence/mesh/local-upgrade-in-place/allocations.txt)
[Layout reader](experiments/local-upgrade-in-place-allocation-layout.py)
[Disassembly](evidence/mesh/local-upgrade-in-place/prologues.txt)
[Phase records](evidence/mesh/local-upgrade-in-place/region-phases.jsonl)
[Host and executable pins](evidence/mesh/local-upgrade-in-place/host-and-pins.txt)

The [phase driver](experiments/local-upgrade-in-place-phases.py)
takes the repository and two pinned binary directories. Use the
[prologue reader](experiments/local-upgrade-in-place-prologues.py)
to read the named Axum task frames from those directories.

#### Attribute the extra startup stack mapping to Redis address lookup

The standard fixture configures a Redis TLS endpoint at `localhost`.
The Redis transport uses a blocking Tokio lookup for the hostname and
constructs the socket address directly for a literal IP. A diagnostic
paired both forms against the same pinned production relay and
identical exit and MCP binaries. It changed only the disposable
fixture's Redis hostname. The fixture certificate includes both SANs,
and each arm verified its configured TLS identity.

All six fixtures verified 6,144 exchanges. At listening the hostname
arms had two relay threads and 144 KiB in dirtied stack-tagged pages.
The IP arms had one relay thread and 128 KiB. The hostname arms had
an additional 2.03 MiB stack-tagged mapping with one dirtied 16 KiB
page. That mapping was absent in all IP arms. The combined open stack
was 240 KiB for the hostname and 224 KiB for the IP. This independently
attributes the extra stack page to the hostname path in this fixture.
The standard scored workload still uses its original hostname.
[Phase records](evidence/mesh/relay-redis-address-stack/phases.jsonl)
[Host and executable pins](evidence/mesh/relay-redis-address-stack/host-and-pins.txt)
[Reproducer](experiments/relay-redis-address-stack.py)

### Independent live heap diagnostics while external tools time out

The [test-only reporter](experiments/process-local-heap/zone-reporter.c)
reads Darwin's aggregate `malloc_zone_statistics(NULL, &stats)` in
the profiled process. It starts one additional thread, waits on inherited
private pipes, and reports live bytes and allocator block counts only at
the fixture's existing ready, open and closed barriers. It runs in
explicitly selected owned binaries. The standard resource comparison
continues to use its external heap and stack tools. The extra thread and
library affect the process, and these figures describe the instrumented
arms.

The [synthetic proof](evidence/mesh/process-local-heap/calibration.jsonl)
held 32 known 64 KiB allocations, checked their data and freed them.
All four cycles measured exactly 2,097,152 additional live bytes
while allocated and returned to the original 26,464 live bytes
after freeing. Reserved bytes remained above their starting value.

The [authenticated driver](experiments/process-local-heap/compare-auth-heap.py)
uses the normal relay and exit fixture and performs no counter timing.
In [four smoke trials](evidence/mesh/process-local-heap/authenticated-smoke.jsonl)
it verified 3,072 exchanges. The same reporter was used in both arms.
The 32-stream sample measured 1,955,472 versus 1,942,704 live bytes
with the local upgrade callback boxed. The 64-stream sample measured
2,383,280 versus 2,417,680. These single samples validate the path
and do not establish a direction of change at both workload sizes.
[Host and executable pins](evidence/mesh/process-local-heap/authenticated-smoke-host.txt)

From the repo root, compile the reporter into disposable storage.
Use the existing MBX reservation and the pinned release binaries.

```sh
probe_dir=$(mktemp -d)
probe_src="$PWD/docs/experiments/process-local-heap"
xcrun clang -std=c11 -O2 -Wall -Wextra -Werror -dynamiclib \
  "$probe_src/zone-reporter.c" -o "$probe_dir/zone-reporter.dylib"
mbx reserve --cpus 2 -- python3 -IB "$probe_src/compare-auth-heap.py" \
  "$PWD" "$probe_dir/zone-reporter.dylib" PINNED_CONTROL PINNED_CANDIDATE \
  --pairs 1 --rounds 16 --enable-tls-helper
```

#### Matched instrumented heap against the clean release

The same process-local reporter then ran four alternating pairs in each
workload on the physical arm64 Mac. The clean binaries were
`1b1c6975b`, and the published production binaries were `fb2fc37fb`.
The two arms used identical MCP fixture binaries, one Tokio worker per
process, and 512 rounds per stream. All 393,216 exchanges verified and
no warm-up queue rechecks were needed.

| Workload | Phase | Clean live bytes | Published live bytes | Reduction |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Ready | 2,077,888 | 1,328,432 | 1.56× |
| 32 × 16 KiB | Open | 6,031,712 | 2,041,552 | 2.95× |
| 32 × 16 KiB | Closed | 2,383,568 | 1,639,808 | 1.45× |
| 64 × 1 KiB | Ready | 2,077,952 | 1,328,432 | 1.56× |
| 64 × 1 KiB | Open | 6,137,104 | 2,562,048 | 2.40× |
| 64 × 1 KiB | Closed | 2,371,888 | 1,616,576 | 1.47× |

The published release was lower in all four pairs for each phase and
workload. Its open medians were within 0.25% of the earlier external
heap measurements on this host. That comparison uses separate runs.
The instrumented reporter does not satisfy the official memory gate.
[Paired samples](evidence/mesh/process-local-heap/published-paired.jsonl)
[Summary](evidence/mesh/process-local-heap/published-summary.csv)
[Host and driver pins](evidence/mesh/process-local-heap/published-host.txt)
[Release executable pins](evidence/mesh/current-production-resource/host.txt)

Run the same driver with `--pairs 4 --rounds 512` and leave the helper
option off to reproduce this comparison. For the synthetic control,
build `known-allocations.c` and pass its executable along with the
reporter dylib to [calibrate.py](experiments/process-local-heap/calibrate.py).

### Keep narrow echo write inputs while awaiting mailbox capacity

The [mailbox patch](experiments/compact-echo-mailbox-wait.patch)
keeps each caller's input shape until the actor mailbox grants a slot.
It only builds the target and body enums after the existing reservation
succeeds. Pacing, closure, expiry, the command delivered to the actor, and
the response semantics are preserved. Formatting, strict focused
Clippy, six pacing tests and 19 task-closure tests passed at
`b36d29e2e`. The optimized release task cell requests 2,816 bytes,
down from 2,944 bytes in production.
[Linked task sizes](evidence/mesh/compact-echo-mailbox/task-allocation.txt)

All 16 independent heap fixtures verified 393,216 exchanges. The
same pinned exit and MCP fixture ran in both arms with the same
process-local reporter. Median open heap rose from 2,038,992 to
2,042,736 bytes at 32 streams and from 2,561,216 to 2,566,512 at
64 streams. The lower-heap count was zero of four and two of four,
respectively. There were no warm-up retries.
[Paired samples](evidence/mesh/compact-echo-mailbox/paired.jsonl)
[Summary](evidence/mesh/compact-echo-mailbox/summary.csv)
[Host and pins](evidence/mesh/compact-echo-mailbox/host-and-pins.txt)

A [synthetic allocator probe](experiments/compact-mailbox-aligned-allocations.c)
requested 128 live allocations at each tested size with 128-byte
alignment, matching the linked task layout. On this Mac, a 2,944-byte
request and a 2,816-byte request both had a 3,072-byte `malloc_size`.
The next smaller class in this probe is 2,560 bytes. This explains
why the nominal reduction need not reduce the per-task live heap
charge. Whole-process heap did not improve in the instrumented screen.
[Allocator results](evidence/mesh/compact-echo-mailbox/aligned-allocation-sizes.csv)

### Construct the served connection in its allocation

The [connection patch](experiments/relay-connection-in-place.patch)
initializes the future in a pinned heap allocation. The same task
awaits it directly or polls it in the existing biased standing select.
Cancellation drops the future with its connection permit. Formatting,
strict transport Clippy and all four in-memory loopback tests passed
at `67216c0bc` on the combined TLS candidate.

| Release poll symbol | Combined TLS reservation bytes | In-place connection reservation bytes |
| --- | ---: | ---: |
| Listener | 15,520 | 13,152 |
| Serve with standing | 6,320 | 656 |
| Serve connection | 10,928 in both copies | 21,680 in one copy |

The larger downstream frame accompanies smaller upstream frames in
this build. All 12 authenticated phase fixtures verified 9,216
exchanges and the regions matched at every phase. Both arms
measured 144 KiB at listening and 208 KiB combined at ready and
with streams open. The patch adds a connection allocation without
an observed open-stack saving and remains experimental.
[Release disassembly](evidence/mesh/relay-connection-in-place/prologues.txt)
[Phase records](evidence/mesh/relay-connection-in-place/phases.jsonl)
[Host and executable pins](evidence/mesh/relay-connection-in-place/host-and-pins.txt)
[Phase driver](experiments/relay-connection-in-place-phases.py)

### Separate the relay's idle and busy I/O event limits

The [relay-only capacity patch](experiments/relay-split-io-capacity.patch)
uses the two event limits already exposed by the locked Tokio 1.55.1.
The idle limit applies when the runtime can wait. The optional busy
limit applies to a nonblocking poll. Existing readiness remains
queued for later kernel polls when a batch fills. Formatting, strict
relay Clippy, the two runtime tests and optimized release build
passed at `cbe96c6ea`.

The same pinned relay, exit and fixture binaries served all 36 arms.
The experiment used six blocks per workload and each arm ordering
once. All 884,736 exchanges verified with no warm-up rechecks.
This screen measured counters without heap or stack inspection.

| Workload | Setting | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Default | 641,385 | 0.7089 | 17,605 | 1.806 |
| 32 × 16 KiB | Flat 256 | 641,567 | 0.7102 | 17,661 | 1.940 |
| 32 × 16 KiB | Idle 256, busy 32 | 641,844 | 0.7109 | 17,614 | 1.922 |
| 64 × 1 KiB | Default | 179,106 | 0.9503 | 28,943 | 2.127 |
| 64 × 1 KiB | Flat 256 | 179,622 | 0.9540 | 29,031 | 2.099 |
| 64 × 1 KiB | Idle 256, busy 32 | 178,532 | 0.9391 | 29,316 | 2.044 |

At 64 streams, the split cap used 0.61% fewer instructions than flat
256 and was lower in all six blocks. Relative to default it used
0.32% fewer instructions and 1.18% fewer switches at the median.
Bulk p99 rose 6.47% from default. The [runner](experiments/relay-split-io-counters.py)
takes the repository and the experimental binary directory. Build by
applying this patch after the original [flat capacity patch](experiments/relay-only-io-events.patch)
at `fb2fc37fb`. The experiment remains outside the four-metric gate.
[Paired counters](evidence/mesh/relay-split-io-capacity/paired.csv)
[Summary](evidence/mesh/relay-split-io-capacity/summary.csv)
[Host and executable pins](evidence/mesh/relay-split-io-capacity/host.txt)

The independent heap comparison used the same release in both arms,
with the default against idle 256 and busy 32. All 16 fixtures verified
393,216 exchanges, with zero warm-up rechecks. The reporter and fixture
settings were otherwise identical.

| Workload | Phase | Default live bytes | Split live bytes |
| --- | --- | ---: | ---: |
| 32 × 16 KiB | Ready | 1,328,336 | 1,304,784 |
| 32 × 16 KiB | Open | 2,047,600 | 2,018,672 |
| 64 × 1 KiB | Ready | 1,328,336 | 1,304,784 |
| 64 × 1 KiB | Open | 2,569,968 | 2,540,144 |

Every matched pair had lower instrumented open heap. At the medians,
open heap fell by 28.3 and 29.1 KiB, respectively. Reproduce with the
[process-local heap driver](experiments/process-local-heap/compare-auth-heap.py),
the same experimental binary directory for both arms and
`--candidate-relay-io-events 256 32`. The process-local reporter adds
one thread and does not provide an official memory score.
[Paired samples](evidence/mesh/relay-split-io-capacity/heap-paired.jsonl)
[Summary](evidence/mesh/relay-split-io-capacity/heap-summary.csv)
[Host and reporter pin](evidence/mesh/relay-split-io-capacity/heap-host.txt)

### Widen the relay's idle I/O event limit

A second counter screen used the same pinned experimental binaries for all
arms and kept the split busy limit at 32. It compared the default runtime
with 256 and 512 idle events. Six counterbalanced blocks per workload
verified 884,736 exchanges across 36 arms with no warm-up rechecks.

| Workload | Default switches per exchange | 256/32 | 512/32 | Default p99 (ms) | 256/32 p99 (ms) | 512/32 p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 0.7369 | 0.7361 | 0.7243 | 1.888 | 2.015 | 1.947 |
| 64 × 1 KiB | 0.9573 | 0.9667 | 0.9528 | 2.141 | 2.174 | 2.094 |

The wider limit had fewer switches than the narrower split in four of six
blocks for each workload. Against default, wide bulk throughput increased
3.61% at the median while p99 increased 3.13%. Small-exchange throughput
decreased 1.01% and p99 decreased 2.20%. Retired instructions decreased
0.21% for bulk and were effectively flat for small exchanges.

Both system memory tools timed out in the independent preflight. This
screen measured counters and latency. The wider limit remains experimental.

[Driver](experiments/compare-wide-split-io.py)
[Summarizer](experiments/summarize-wide-split-io.py)
[Paired samples](evidence/mesh/relay-split-io-capacity/wide-paired.csv)
[Summary](evidence/mesh/relay-split-io-capacity/wide-summary.csv)
[Host](evidence/mesh/relay-split-io-capacity/wide-host.txt)
[Memory preflight](evidence/mesh/relay-split-io-capacity/wide-memory-preflight.txt)

The [independent heap rerun](evidence/mesh/relay-split-io-capacity/wide-heap-paired.jsonl)
held the binary and reporter fixed and verified 393,216 exchanges in 16
arms. The first attempt stopped in a 64-stream default arm with 1,848
bytes still queued at the required settled check. The complete rerun
used the same queue assertion and workload.

| Workload | Phase | Default live bytes | 512/32 live bytes | Lower pairs |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Ready | 1,327,824 | 1,312,432 | 4/4 |
| 32 × 16 KiB | Open | 2,041,200 | 2,024,560 | 3/4 |
| 64 × 1 KiB | Ready | 1,327,824 | 1,312,464 | 4/4 |
| 64 × 1 KiB | Open | 2,564,016 | 2,548,016 | 4/4 |

The wider capacity reduced median instrumented open heap by 16.3 KiB
and 15.6 KiB. Use the
[process-local heap driver](experiments/process-local-heap/compare-auth-heap.py)
with the same pinned binary directory for both arms and
`--candidate-relay-io-events 512 32`. The reporter adds a thread, and
these figures remain outside the official memory score.
[Summary](evidence/mesh/relay-split-io-capacity/wide-heap-summary.csv)
[First attempt](evidence/mesh/relay-split-io-capacity/wide-heap-first-attempt.txt)
[Host and reporter pin](evidence/mesh/relay-split-io-capacity/wide-heap-host.txt)

### Vary the exit's I/O event limit at a fixed relay limit

The [exit-only patch](experiments/exit-event-capacity.patch) applies
to `cbe96c6ea`. It exposes independent idle and busy event limits
on the exit's existing one-worker Tokio runtime. Format, strict
locked exit-binary Clippy, and the locked release build passed.
The positive CLI check produced the same local diagnostic as the
default. Both options rejected four invalid values apiece.

The [authenticated counter screen](evidence/mesh/exit-split-io-capacity/paired.csv)
used exit `81e9c805e` and the pinned `cbe96c6ea` relay at 512 idle
and 32 busy events. The same three binaries ran in every arm. The
exit used the default limit, a 64/8 split, or 64 events in both
modes. The 36 arms verified 884,736 exchanges with zero warm-up
rechecks.

| Workload | Exit limit | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | Default | 644,141 | 0.7673 | 16,750 | 2.030 |
| 32 × 16 KiB | 64/8 | 643,147 | 0.7298 | 17,319 | 2.086 |
| 32 × 16 KiB | 64/64 | 645,370 | 0.7630 | 16,335 | 2.257 |
| 64 × 1 KiB | Default | 178,685 | 0.9547 | 28,919 | 2.104 |
| 64 × 1 KiB | 64/8 | 179,284 | 0.9552 | 29,015 | 2.135 |
| 64 × 1 KiB | 64/64 | 178,741 | 0.9480 | 29,067 | 2.086 |

The split exit setting reduced median bulk switches by 4.88% and
increased median bulk throughput by 3.40%. Bulk p99 increased
2.76%. On the small workload, the split changed median switches
by less than 0.1% and p99 increased 1.46%. The flat setting lowered
small-workload p99 by 0.87% and raised bulk p99 by 11.22%. Both
remain experimental. This comparison collected counters and latency.

[Driver](experiments/compare-exit-event-capacity.py)
[Summarizer](experiments/summarize-exit-event-capacity.py)
[Host and binary checks](evidence/mesh/exit-split-io-capacity/host.txt)
[CLI checks](evidence/mesh/exit-split-io-capacity/cli-checks.txt)
[Summary](evidence/mesh/exit-split-io-capacity/summary.csv)

The [independent heap comparison](evidence/mesh/exit-split-io-capacity/heap-paired.jsonl)
held the relay at 512/32 events and used the same pinned binaries
and reporter in both arms. All 16 fixtures verified 393,216
exchanges with zero warm-up rechecks.

| Workload | Phase | Default exit limit live bytes | Exit 64/8 live bytes |
| --- | --- | ---: | ---: |
| 32 × 16 KiB | Ready | 1,312,336 | 1,281,840 |
| 32 × 16 KiB | Open | 2,024,944 | 1,992,432 |
| 64 × 1 KiB | Ready | 1,312,336 | 1,281,872 |
| 64 × 1 KiB | Open | 2,553,504 | 2,525,232 |

Every matched pair had lower open heap with the split exit limit.
Median open heap fell 31.8 KiB and 27.6 KiB. With the
[process-local driver](experiments/process-local-heap/compare-auth-heap.py),
pass the same pinned binaries for both arms and
`--common-relay-io-events 512 32 --candidate-exit-io-events 64 8`.
The reporter adds a thread and these samples remain outside the
official memory score.
[Host and reporter pin](evidence/mesh/exit-split-io-capacity/heap-host.txt)
[Summary](evidence/mesh/exit-split-io-capacity/heap-summary.csv)

#### Compare both split limits with both defaults

The [composition run](evidence/mesh/exit-split-io-capacity/composition-paired.csv)
used the same pinned relay and exit as the exit-only screen. It
compared both runtime defaults with relay 512/32 and exit 64/8.
Four alternating pairs per workload verified all 393,216 exchanges
across 16 arms with zero warm-up rechecks. Run the same counter
driver and summarizer with `--composition` to reproduce the layout.

| Workload | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 644,018 → 643,987 | 0.7576 → 0.7282 | 17,107 → 17,045 | 2.159 → 2.146 |
| 64 × 1 KiB | 178,481 → 179,275 | 0.9607 → 0.9651 | 28,206 → 28,955 | 2.245 → 2.139 |

Each metric was lower in two of four pairs for each workload.
Median bulk switches fell 3.88% and throughput fell 0.36%.
Median small-workload switches rose 0.46% while throughput rose
2.66%. The composition remains experimental.
[Host and binary checks](evidence/mesh/exit-split-io-capacity/composition-host.txt)
[Summary](evidence/mesh/exit-split-io-capacity/composition-summary.csv)

The [instrumented heap comparison](evidence/mesh/exit-split-io-capacity/composition-heap-paired.jsonl)
used these same configurations in 16 separate fixtures. They
verified all 393,216 exchanges with zero warm-up rechecks. The
split settings lowered ready and open heap in every pair.

| Workload | Phase | Both defaults live bytes | Both split live bytes |
| --- | --- | ---: | ---: |
| 32 × 16 KiB | Ready | 1,327,696 | 1,281,872 |
| 32 × 16 KiB | Open | 2,040,560 | 1,994,480 |
| 64 × 1 KiB | Ready | 1,327,696 | 1,281,872 |
| 64 × 1 KiB | Open | 2,568,752 | 2,518,816 |

Median open heap fell 45.0 and 48.8 KiB. Reproduce with the
process-local heap driver and `--candidate-relay-io-events 512 32
--candidate-exit-io-events 64 8`. These figures remain outside the
official memory score.
[Host and reporter pin](evidence/mesh/exit-split-io-capacity/composition-heap-host.txt)
[Summary](evidence/mesh/exit-split-io-capacity/composition-heap-summary.csv)

### Combine the scheduler, TLS stack and allocation experiments

Release `e414b846d` composes the transient TLS helper and in-place
accept with independent relay and exit event limits, the compact TLS
scratch pool, and sparse tracing shard slots. The candidate uses relay
512/32 and exit 64/8 idle/busy event limits. Workspace formatting,
strict focused Clippy and the locked release build passed. The
vendored tracing dependency emitted its own upstream compiler warnings.

The control was the ordinary published `fb2fc37fb` release. Both arms
used one worker per server and the same pinned MCP fixture. Three
independent 16-arm screens verified 393,216 exchanges apiece with
zero warm-up rechecks. The counter phase used ordinary processes,
the heap phase added the process-local reporter, and the stack phase
sampled dirtied and swapped Darwin stack-region pages.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Open stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,719 → 643,429 | 0.7498 → 0.7584 | 2,040,272 → 1,942,064 | 240 → 208 | 16,749 → 17,671 | 2.081 → 1.834 |
| 64 × 1 KiB | 178,360 → 179,745 | 0.9445 → 0.9575 | 2,567,280 → 2,370,320 | 240 → 208 | 28,949 → 28,053 | 2.113 → 2.745 |

Open heap and stack fell in every pair. Median ready heap fell from
1,328,432 to 1,232,592 bytes on both workloads. Small-workload
instructions increased in all four pairs. Median small-workload p99
increased 29.93% and throughput fell 3.09%. The standard heap and
stack tools both timed out on the owned disposable preflight process.
The combined build remains experimental and the four-metric score
still uses the ordinary published release.

Starting at `fb2fc37fb`, apply the
[transient TLS patch](experiments/current-transient-tls-handshake.patch),
[in-place accept patch](experiments/in-place-tls-accept-future.patch),
[initial relay limit patch](experiments/relay-only-io-events.patch),
[split relay limit patch](experiments/relay-split-io-capacity.patch),
[exit limit patch](experiments/exit-event-capacity.patch), and
[compact scratch pool patch](experiments/tls-compact-scratch-pool.patch)
in that order. Verify and extract the sharded-slab archive as described
in [the tracing experiment](#allocate-tracing-shard-slots-in-blocks).
Then apply its sparse shard and non-waiting publication patches in order.
Build the relay and exit release binaries through MBX with `--locked`.

Run the [counter driver](experiments/compare-combined-resources.py)
and [stack driver](experiments/compare-combined-stack.py) separately,
each with the repository and both pinned binary directories. Use the
[heap driver](experiments/process-local-heap/compare-auth-heap.py) with
`--enable-tls-helper --candidate-relay-io-events 512 32
--candidate-exit-io-events 64 8`.

[Counter pairs](evidence/mesh/combined-resource-experiment/counters.csv)
[Counter summary](evidence/mesh/combined-resource-experiment/counters-summary.csv)
[Heap pairs](evidence/mesh/combined-resource-experiment/heap.jsonl)
[Heap summary](evidence/mesh/combined-resource-experiment/heap-summary.csv)
[Stack pairs](evidence/mesh/combined-resource-experiment/stack-observations.jsonl)
[Stack summary](evidence/mesh/combined-resource-experiment/stack-summary.csv)
[Stack summarizer](experiments/summarize-combined-stack.py)
[Host and binary pins](evidence/mesh/combined-resource-experiment/host.txt)
[Standard-tool preflight](evidence/mesh/combined-resource-experiment/memory-preflight.txt)

#### Repeat the combined counter comparison in all run orders

The [balanced rerun](evidence/mesh/combined-resource-experiment/balanced-counters.csv)
used the same binary pins and settings as the first screen. It ran
each of the four workload-order and arm-order combinations twice.
All 32 arms verified 786,432 exchanges with zero warm-up rechecks.
Use `--factorial` on the same counter driver and
`--composition --factorial` on the event-capacity summarizer.

| Workload | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 643,711 → 644,497 | 0.7580 → 0.7796 | 16,806 → 17,194 | 2.079 → 2.038 |
| 64 × 1 KiB | 178,094 → 179,900 | 0.9650 → 0.9507 | 28,848 → 28,980 | 2.206 → 2.131 |

The first screen’s increase in median small-workload p99 did not
recur. In the order cell where the 64-stream workload ran first
and the candidate followed its control, the two paired p99 changes
were +0.227 and −0.173 ms. Small-workload instructions increased
in all eight pairs. Bulk median switches increased 2.85% and
small-workload median switches decreased 1.48%. The separate
non-corpse probes of the standard memory tools also timed out on
an owned disposable child. No new official score was obtained.

[Summary](evidence/mesh/combined-resource-experiment/balanced-summary.csv)
[Order summary](evidence/mesh/combined-resource-experiment/balanced-order-summary.csv)
[Order summarizer](experiments/summarize-balanced-order.py)
[Host and binary pins](evidence/mesh/combined-resource-experiment/balanced-host.txt)
[Non-corpse preflight](evidence/mesh/combined-resource-experiment/non-corpse-preflight.txt)

The [disposable-process preflight](experiments/check-resource-memory-tools.py)
checks both standard tools without starting Redis or the transport.
Run it as `python3 -IB docs/experiments/check-resource-memory-tools.py`.
Add `--without-corpse` to diagnose the live inspection mode separately.
Each tool has six seconds and only the tool exit or output size is
recorded.

Per-process medians identify where the combined heap savings
appeared and where the balanced counter rerun spent more work.

| Workload | Server | Open heap bytes | Instructions/exchange | Switches/exchange |
| --- | --- | ---: | ---: | ---: |
| 32 × 16 KiB | Relay | 1,334,096 → 1,264,144 | 412,179 → 412,247 | 0.3051 → 0.3016 |
| 32 × 16 KiB | Exit | 707,328 → 673,824 | 231,532 → 232,114 | 0.4549 → 0.4781 |
| 64 × 1 KiB | Relay | 1,764,208 → 1,593,744 | 117,098 → 118,211 | 0.5773 → 0.5705 |
| 64 × 1 KiB | Exit | 803,376 → 776,576 | 60,981 → 61,689 | 0.3881 → 0.3826 |

The heap and counter columns come from separate matched runs. An
exit-only attribution comparison can hold the combined relay and MCP
fixture fixed and swap exit `e414b846d` for exit `81e9c805e`.
Use `--fixed-profile --factorial` with the combined counter driver
and include `--composition --fixed-profile --factorial` with the
summarizer. The driver supplies the same event and helper settings
to both arms.

On a [native allocation fixture](evidence/mesh/combined-resource-experiment/native-heap-preflight.txt)
holding a known 2 MiB allocation, `heap` returned a report and
`vmmap` timed out. The [fixture check](experiments/check-heap-fixture.py)
uses the existing `known-allocations` binary and the standard tool
flags. The native heap calibration measures that same process before
allocation, after allocation and after release. It reuses the
standard all-zones parser through
[the calibration driver](experiments/calibrate-native-heap.py).

The [native heap calibration](evidence/mesh/combined-resource-experiment/native-calibration.json)
reported 26,464 bytes before allocation, 2,123,616 while the fixture
held its buffers, and 26,464 after release. The external tool measured
the expected 2,097,152-byte change in both directions. The
[heap-only authenticated driver](experiments/compare-native-live-heap.py)
uses the same external parser and no additional server thread. Its
first real relay and exit comparison remains pending. The allocator
calibration does not supply a stack result.

#### Swap the exit with both runtime profiles fixed

The relay and MCP fixture were byte-identical across the
[32-arm exit swap](evidence/mesh/combined-resource-experiment/fixed-profile-exit-counters.csv).
Both runtime configurations used the combined experiment's settings.
The exit varied between the combined `e414b846d` and the independent
event limit build `81e9c805e`. The initial attempt stopped after a
concurrent compiler started. The complete restart verified 786,432
exchanges with zero warm-up rechecks.

| Workload | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 647,936 → 646,001 | 0.8463 → 0.8089 | 16,262 → 16,206 | 1.998 → 2.103 |
| 64 × 1 KiB | 179,419 → 179,363 | 1.1342 → 1.0529 | 24,954 → 25,984 | 2.415 → 2.625 |

The event-only exit lowered bulk switches in all eight pairs and
small-workload switches in five of eight. The medians fell 4.41%
and 7.17%. Median p99 increased 5.24% and 8.69%. The exit swap
varies the allocation patches in its linked dependencies together.
It leaves the measured relay and event settings fixed.
[Host and binary pins](evidence/mesh/combined-resource-experiment/fixed-profile-exit-host.txt)
[Summary](evidence/mesh/combined-resource-experiment/fixed-profile-exit-summary.csv)

#### Recheck standard memory tools on authenticated servers

Both unmodified memory commands returned usable reports on a
[single pinned startup fixture](evidence/mesh/combined-resource-experiment/auth-memory.json)
at `fb2fc37fb`. The relay reported 835,728 live heap bytes and
176 KiB of touched stack, with 160 and 16 KiB attributed to its
threads. The exit reported 491,072 live heap bytes and 64 KiB of
touched stack. The fixture remained authenticated with zero
consumer streams, queued bytes and replay before and after the
snapshots. The ready result supports a new open-stream pairing.

[Startup driver](experiments/check-auth-memory-tools.py)
[Host and binary pins](evidence/mesh/combined-resource-experiment/auth-memory-host.txt)

The [candidate score driver](experiments/compare-hybrid-fivefold.py)
runs the existing pair pipeline for clean `1b1c6975b` and the
hybrid release. It supplies the same fixed relay 512/32, exit
64/8 and TLS helper settings used in the exit attribution to the
candidate arm. The base arm uses default runtime settings.
Both use the same MCP fixture. Pass the resulting CSV to the
existing four-metric fivefold checker with both 512-round
workloads. The candidate score remains separate from the
published-release score.

#### Run the four-metric checker on the hybrid release

The paired release score compares the exact clean `1b1c6975b`
control against the `e414b846d` relay and `81e9c805e` exit.
Both had one worker and used the same checksum-pinned MCP
fixture. The candidate enabled relay 512/32 and exit 64/8 event
limits and the transient TLS helper. All 16 arms verified
393,216 exchanges with zero warm-up rechecks. The sampler used
the standard external heap and per-thread stack tools.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 770,363 → 645,722 | 1.682 → 0.801 | 6,027,640 → 1,940,064 | 544 → 208 |
| 64 × 1 KiB | 210,902 → 179,079 | 1.052 → 0.968 | 6,135,424 → 2,370,896 | 544 → 208 |

Every metric fell in all eight pairs. The
[fivefold checker](evidence/mesh/combined-resource-experiment/fivefold.txt)
passed zero of eight criteria. The heap improvements were 3.11× and
2.59× and the stack improvement was 2.62× on both workloads. The
checker reports that instructions still need a further 76% reduction,
switches 58–78%, open heap 38–48%, and touched stack 48%.

Median throughput rose from 2,261 to 16,540 exchanges/s on the
32-stream workload and from 26,885 to 28,058 on the 64-stream
workload. Median p99 moved from 81.05 to 2.15 ms and from 2.05 to
2.31 ms, respectively. The candidate remains an experiment. The
published main branch has also advanced through the TCP context
and Redis changes, and needs a separate ordinary release score.

Recompute the retained score from the repository root.

```sh
python3 -IB scripts/compare_auth_resources.py \
  docs/evidence/mesh/combined-resource-experiment/fivefold-paired.csv \
  base candidate --pairs 4 --workers 1 --case 32 16384 512 \
  --case 64 1024 512 --require-ratio 5
```

The checker returns status 1 for the retained hybrid result because
the measurements fall short of the fivefold requirement.

[Paired samples](evidence/mesh/combined-resource-experiment/fivefold-paired.csv)
[Host and binary pins](evidence/mesh/combined-resource-experiment/fivefold-host.txt)

### Published TCP and Redis release versus clean baseline

The [paired Mac release](evidence/mesh/published-resource-0e7cb2e70/paired.csv)
uses clean `1b1c6975b` and ordinary `0e7cb2e70`, with identical pinned
MCP fixture binaries and default TLS and runtime settings. The
candidate includes the published TCP peer request context, bounded
additive peer joins, prepared Redis scripts, and read-scratch
recycling. Its crate sources, vendor tree and workspace manifests
matched the head of `origin/main` at publication. All 16 arms
verified 393,216 exchanges with zero warm-up rechecks.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 783,079 → 643,457 | 2.124 → 0.747 | 6,033,312 → 2,105,664 | 544 → 240 | 2,260 → 16,629 | 82.280 → 2.718 |
| 64 × 1 KiB | 210,781 → 178,468 | 1.057 → 1.003 | 6,143,272 → 2,629,776 | 544 → 240 | 26,597 → 26,310 | 2.185 → 2.383 |

Instructions, heap and stack fell in all four pairs at each size.
Switches fell in three of four pairs per size. Median ready heap
was 1,355,120 bytes at both sizes in the published arm. The
[fivefold checker](evidence/mesh/published-resource-0e7cb2e70/fivefold.txt)
passed zero of eight criteria. Its remaining reductions are about
76% in instructions, 43–79% in switches, 43–53% in open heap and
55% in touched stack. Reproduce using the standard four-pair runner
and both pinned binary sets.
[Host and executable pins](evidence/mesh/published-resource-0e7cb2e70/host.txt)

### Compare the current relay’s stack and allocation changes

The [matched Mac release pair](evidence/mesh/relay-only-current-resource/paired.csv)
compares ordinary `0e7cb2e70` to relay candidate `b797a74d6` with the
same exit and MCP fixture binaries. All 16 arms verified 393,216
exchanges with zero warm-up rechecks. The standard sampler collected
live heap and touched stack in each arm.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,768 → 649,012 | 0.748 → 0.836 | 2,106,000 → 2,070,256 | 240 → 208 | 17,032 → 15,155 | 1.796 → 2.458 |
| 64 × 1 KiB | 179,428 → 178,635 | 0.983 → 1.010 | 2,639,344 → 2,498,448 | 240 → 208 | 28,341 → 28,080 | 2.120 → 2.177 |

Both memory measures fell in all eight pairs. Bulk instructions
and switches rose in all four pairs. Bulk p99 rose 37% and throughput
fell 11% by median. The combined changes remain experimental while
the runtime settings are measured independently.

To rebuild, apply the following patches from `docs/experiments/` in
order to ordinary `0e7cb2e70`, then rebuild only `tunnel-relay` in
the experimental checkout using the locked release profile.

1. `current-transient-tls-handshake.patch`
2. `in-place-tls-accept-future.patch`
3. `relay-only-io-events.patch`
4. `relay-split-io-capacity.patch`
5. `tls-compact-scratch-pool.patch`

Keep the ordinary exit and MCP fixture executables in both binary
directories. Run the checked-in wrapper from the repository root
with one worker per server. The wrapper enables the TLS helper and
the relay's 512 idle and 32 busy event limits only for the candidate.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/evidence/mesh/relay-only-current-resource/compare-relay-only.py \
  . /path/to/ordinary/bin /path/to/candidate/bin > paired.csv
```

[Metric summary](evidence/mesh/relay-only-current-resource/comparison.txt)
[Host and executable pin verification](evidence/mesh/relay-only-current-resource/host.txt)
[Executable SHA-256 hashes](evidence/mesh/relay-only-current-resource/binaries.sha256)

### Exit stack before parsing configuration

A private FIFO held each exit at its configuration read. Three
runs per command and binary sampled Darwin stack-tagged regions on
the physical arm64 Mac. Each child then rejected malformed synthetic
TOML with the typed `CONFIG_ERROR` result and exited with status 2.
The fixture stops before opening a network connection.

| Exit command | Clean main dirtied pages | Published main dirtied pages | Clean secondary dirtied pages | Published secondary dirtied pages |
| --- | ---: | ---: | ---: | ---: |
| `config check` | 5–7 | 4 | 1 | 0 |
| `connect` | 6 | 4 | 1 | 2 |

The 16 KiB pages in the large main-thread mapping were dirty before
either command received the first configuration byte. The published
`connect` command also had two dirty pages in its bootstrap mapping.
The matched published release measures 64 KiB of exit stack after
authentication, when the bootstrap thread has exited. To reduce the
exit's steady contribution, investigate the common early CLI path
and subsequent polling on the main thread. These untimed region
snapshots supplement the standard authenticated stack score.

```sh
mbx reserve --cpus 1 -- python3 -IB docs/experiments/exit-preconfig.py \
  docs/experiments/relay-preconfig-regions.py PINNED_EXIT --sha256 EXPECTED_SHA256
```

[Clean snapshots](evidence/mesh/exit-preconfig-stack/clean.jsonl)
[Published snapshots](evidence/mesh/exit-preconfig-stack/published.jsonl)
[Host and executable pins](evidence/mesh/exit-preconfig-stack/host.txt)

A follow-up held each binary's `--version` output on a full pipe
and drained the pipe after sampling. All six commands printed the
expected version and exited successfully. The published binary
again had four dirty main-stack pages in all three observations.
The clean binary had five or six dirty main-stack pages and one
dirty secondary page. The published Rust `main` prologue reserves
2,304 bytes, including the saved registers. The region totals
include the rest of process startup and do not attribute the four
pages to that frame.

```sh
mbx reserve --cpus 1 -- python3 -IB docs/experiments/version-output-stack.py \
  docs/experiments/relay-preconfig-regions.py PINNED_EXIT --sha256 EXPECTED_SHA256
```

[Clean version snapshots](evidence/mesh/exit-preconfig-stack/clean-version.jsonl)
[Published version snapshots](evidence/mesh/exit-preconfig-stack/published-version.jsonl)

### Relay stack during version output

The same blocked-output probe verified three successful version
commands on each pinned relay. Clean `1b1c6975b` had five dirty
16 KiB pages in its main stack every time. Published `0e7cb2e70`
had four. The separate [phase measurements](#first-tls-handshake-on-the-published-resource-release)
on `fb2fc37fb` found four pages at the pre-config barrier, nine
at listening, and eleven at the first regular TLS handshake. The
`0e7cb2e70` authenticated score also measured eleven relay pages
with streams open. The version probe opens no listeners.

[Clean snapshots](evidence/mesh/relay-version-stack/clean.jsonl)
[Published snapshots](evidence/mesh/relay-version-stack/published.jsonl)
[Host and executable pins](evidence/mesh/relay-version-stack/host.txt)

Three more observations per published executable launched the same
version probe through `env -i MallocNanoZone=0`. The probe still sets
one worker and warning-only logging in the child. Both executables
again touched four main-stack pages in each observation.

[Relay minimal-environment snapshots](evidence/mesh/relay-version-stack/minimal-environment-version.jsonl)
[Exit minimal-environment snapshots](evidence/mesh/exit-preconfig-stack/minimal-environment-version.jsonl)

### Separate the relay helper and I/O event limits

The [bulk attribution screen](evidence/mesh/relay-runtime-profiles/samples.csv)
keeps the relay executable at experimental `b797a74d6` and compares four
runtime settings. Both the exit and MCP fixture also stay fixed. Every
setting uses the compiled scratch pool and default authenticated TLS.
The 32 × 16 KiB workload verified 524,288 exchanges across 32 arms.
Eight four-arm blocks balanced position and within-block predecessor.

| Relay settings | Instructions/exchange | Switches/exchange | Relay switches/exchange | Exit switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Defaults | 658,881 | 0.938 | 0.337 | 0.602 | 14,363 | 1.957 |
| TLS helper | 657,352 | 0.901 | 0.334 | 0.567 | 14,992 | 1.941 |
| 512 idle and 32 busy events | 657,633 | 0.892 | 0.331 | 0.564 | 14,846 | 1.943 |
| Both | 653,823 | 0.873 | 0.334 | 0.536 | 15,102 | 1.975 |

Switches were below the matching default arm in six of eight blocks
for either setting alone and five of eight with both settings.
With both enabled, the median within-block difference was
−0.027 switches per exchange and +0.061 ms p99. The bulk switch
increase from the earlier binary comparison did not recur as a
setting effect. The earlier binary comparison also changes compiled
scratch allocation and serving code. An ordinary-versus-experimental
binary pair with both settings held at default can separate those
compiled changes from the runtime settings. This screen measures
timed resource counters on the bulk workload.

Run the [driver](experiments/relay-runtime-profiles.py) on a quiet Mac
using the pinned experimental relay, exit and MCP fixture together.
The driver creates the sample and fixture log files in an existing
empty output directory.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/relay-runtime-profiles.py \
  scripts/auth_resource_profile.py PINNED_BINARIES EMPTY_OUTPUT_DIRECTORY
```

[Per-profile and within-block summary](evidence/mesh/relay-runtime-profiles/comparison.txt)
[Host and executable pin verification](evidence/mesh/relay-runtime-profiles/host.txt)

### Route singleton socket writes through the scalar path

The [experimental patch](experiments/singleton-socket-write.patch)
on ordinary `0e7cb2e70` changes `poll_write_vectored` in the
loopback and TCP-start adapters. One slice goes through
`poll_write` inside the same loopback retry or TCP byte-accounting
wrapper. Empty slice lists and lists with multiple slices use the
existing vectored method.

Formatting, strict focused Clippy, five loopback tests, and 34
TCP-start tests passed on `9d5b9718c`. The tests cover an empty
slice, the platform result for an empty slice list, multiple
slices, byte accounting, and cancelled scalar and singleton
writes. The initial test assumed the empty slice list would
return zero on macOS. It now checks against the same native TCP
socket call.

The [matched release](evidence/mesh/singleton-socket-write/paired.csv)
compares `0e7cb2e70` and `9d5b9718c` with one worker per server and
the same pinned MCP fixture. All 16 arms verified 393,216 exchanges
with zero warm-up rechecks and removed their Redis namespaces.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 642,966 → 642,836 | 0.722 → 0.772 | 2,105,856 → 2,108,384 | 240 → 240 | 17,275 → 17,346 | 1.896 → 1.992 |
| 64 × 1 KiB | 177,925 → 178,378 | 0.970 → 0.978 | 2,632,928 → 2,639,448 | 240 → 240 | 28,530 → 28,649 | 2.155 → 2.093 |

Small-workload heap rose in all four pairs. Bulk switches rose in
three of four pairs, with a median increase of about 7%. The patch
remains experimental. Reproduce with the locked release binaries
in the standard four-pair runner.

[Metric summary](evidence/mesh/singleton-socket-write/comparison.txt)
[Host record](evidence/mesh/singleton-socket-write/host.txt)
[Executable SHA-256 hashes](evidence/mesh/singleton-socket-write/binaries.sha256)

### Compare the relay binaries with settings controlled

The [three-way bulk comparison](evidence/mesh/relay-binary-effects/samples.csv)
used the same exit and fixture in all arms. It compared the ordinary
`0e7cb2e70` relay with `b797a74d6` at defaults and with both the TLS
helper and 512 idle and 32 busy event limits enabled. Six blocks
used each order once, and all 18 arms verified 294,912 exchanges
with zero warm-up rechecks and completed Redis namespace cleanup.

| Relay configuration | Instructions/exchange | Switches/exchange | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: |
| Ordinary, default settings | 644,308 | 0.751 | 16,686 | 2.029 |
| Experimental, default settings | 644,576 | 0.780 | 16,566 | 2.097 |
| Experimental, both settings enabled | 643,687 | 0.737 | 17,185 | 1.921 |

Changing only the binary increased median within-block switches by
0.021 per exchange. Enabling both settings on that binary reduced
them by 0.031, with five of six blocks lower. Combined versus ordinary
switches were lower in three of six blocks. The prior switch increase
with both settings enabled did not recur in this timing-only screen.
The effects were small and the memory comparison remains separate.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/relay-binary-effects.py   . PINNED_ORDINARY PINNED_EXPERIMENTAL EMPTY_OUTPUT_DIRECTORY
```

[Within-block summary](evidence/mesh/relay-binary-effects/comparison.txt)
[Host and executable pin verification](evidence/mesh/relay-binary-effects/host.txt)

### Published Axum and C240 release versus clean baseline

The [full resource comparison](evidence/mesh/published-resource-200170694/paired.csv)
uses the physical arm64 Mac, `1b1c6975b` clean release and ordinary
`200170694` release. The newer revision contains the published Axum
feature ownership and C240 placeholder accounting changes. Both arms
use the same MCP fixture executable, one worker per server, and the
default TLS and Redis settings. All 16 arms verified 393,216 exchanges
with zero warm-up rechecks and removed their Redis namespaces.

| Workload | Instructions/exchange | Switches/exchange | Open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 770,062 → 643,877 | 1.649 → 0.780 | 6,026,656 → 2,110,304 | 544 → 240 | 2,262 → 17,217 | 81.177 → 1.783 |
| 64 × 1 KiB | 211,316 → 178,265 | 1.068 → 0.949 | 6,139,512 → 2,632,944 | 544 → 240 | 25,879 → 28,925 | 2.165 → 2.113 |

Every resource measure fell in all four pairs per workload. The
[checker](evidence/mesh/published-resource-200170694/fivefold.txt) still
passes zero of eight criteria. To reach the fivefold limits, the
published release needs about 76% fewer instructions at each size,
58% and 78% fewer context switches, 43% and 53% less live open heap,
and 55% less touched stack at each size. Its median ready heap was
1,355,280 bytes in both cases.

```sh
python3 -IB scripts/compare_auth_resources.py   docs/evidence/mesh/published-resource-200170694/paired.csv base candidate   --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512 --require-ratio 5
```

[Host and executable pin verification](evidence/mesh/published-resource-200170694/host.txt)
[Executable SHA-256 hashes](evidence/mesh/published-resource-200170694/binaries.sha256)

Separate untimed version probes on these two executable files enabled
`DYLD_PRINT_LIBRARIES=1` and `DYLD_PRINT_INITIALIZERS=1`. Both loaded
CryptoKit, Security, Foundation, and the Swift runtime before any key
was opened. The exit links the macOS hardware-key bridge directly.
The relay loads these frameworks through linked dependencies. The
[loader records](evidence/mesh/published-resource-200170694/version-loader-libraries.txt)
do not assign dirty stack pages or retained bytes to a framework.

The optional transient relay TLS helper still needs lifecycle
qualification. Its worker is detached from relay shutdown in the
measured candidate, and cancelling an outer handshake can return its
admission permit before the worker drops the socket. The follow-up
needs to keep the permit with the handshake and close and join the
helper within the relay's shutdown boundary before production use.

#### Keep transient TLS helper ownership through cancellation

The [ownership follow-up](experiments/transient-tls-helper-ownership.patch)
applies to experimental `b797a74d6`. It carries each admission
permit with the socket from the queued handshake through the
accepted stream. The relay requests worker shutdown and joins it
while the Tokio runtime still drives I/O. Helper shutdown and
runtime shutdown share the existing five-second budget.

The exact scratch source was `2fa17eb8b33bbed264952fbe9b3ce8a960856724`.
Formatting and strict focused Clippy passed across the three
affected crates, with an additional strict transport check under
`tls-refusal-diagnostics`. Five helper tests passed, including
queued cancellation, idle restart, active shutdown and verified
device TLS. A separate real loopback TLS test passed with the
helper enabled and the diagnostics feature selected. It verified
that the accepted stream retains the admission permit through
handoff. With default transport features the test is excluded.

```sh
AGENTUPLINK_PROFILE_TLS_HELPER=1 cargo test -p tunnel-transport \
  --lib --locked --features tls-refusal-diagnostics \
  server::refusals::tests::accepted_tls_keeps_its_admission_permit_with_the_stream -- --exact
```

#### Measure the owned helper in matched release runs

The Mac comparison held the helper and the relay's 512 idle and 32 busy
I/O event limits enabled in both arms. It used relay builds
`b797a74d6` and `2fa17eb8b`, with byte-identical exit and MCP fixture
binaries and one worker per process. Four alternating pairs per
workload verified 393,216 exchanges. All 16 disposable Redis namespaces
were removed, with zero warm-up queue rechecks.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 647,586 → 644,258 | 0.840 → 0.749 | 2,075,216 → 2,069,872 | 208 → 224 | 15,844 → 16,639 | 1.787 → 1.885 |
| 64 × 1 KiB | 179,393 → 181,089 | 1.103 → 1.120 | 2,499,248 → 2,502,960 | 208 → 224 | 26,989 → 27,480 | 2.237 → 2.219 |

Bulk switches fell in three of four pairs. Small-workload instructions
rose in every pair. The relay gained one 16 KiB touched stack page in
each arm comparison, reaching 160 KiB. The exit measured 64 KiB
throughout. The ownership patch remains experimental pending the
remaining stack and transport acceptance work.

[Raw samples](evidence/mesh/relay-helper-ownership/paired.csv)
[Matched summary](evidence/mesh/relay-helper-ownership/comparison.txt)
[Host and counter preflight](evidence/mesh/relay-helper-ownership/host.txt)
[Binary hashes](evidence/mesh/relay-helper-ownership/binaries.sha256)

Use the five patches and control binary recipe from the
[earlier relay experiment](#compare-the-current-relays-stack-and-allocation-changes).
Apply the [ownership patch](experiments/transient-tls-helper-ownership.patch)
after those patches for the candidate and rebuild the relay. From
the repository root, run the same authenticated sampler with both
sets of binaries.

```sh
mbx reserve --cpus 2 -- python3 -IB docs/experiments/compare-helper-ownership.py \
  . /path/to/control/bin /path/to/candidate/bin > paired.csv
python3 -IB scripts/compare_auth_resources.py paired.csv base candidate \
  --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512
```

The helper-enabled CLI passed [17 command parity cases](evidence/mesh/relay-helper-ownership/cli-parity.txt).
The [rotation smoke](experiments/cli-rotation-smoke.py) then ran the
exact same candidate build with disposable Redis and a real exit.
Four consumers verified 496 echo exchanges across three scheduled
rotations on one authenticated device session, with a 10-second
interval, 2-second handshake window and 4-second overlap budget.
The sampled device socket count was at most two. No device recovery
or restart was observed, and the settled resource checks passed after
the consumers closed. Full M2 and fault-recovery acceptance for the
helper-enabled CLI remain open.
[Rotation result](evidence/mesh/relay-helper-ownership/cli-rotation.json)

```sh
TOKIO_WORKER_THREADS=1 AGENTUPLINK_PROFILE_TLS_HELPER=1 \
  AGENTUPLINK_PROFILE_IO_EVENTS=512 AGENTUPLINK_PROFILE_BUSY_IO_EVENTS=32 \
  mbx reserve --cpus 2 -- python3 -IB docs/experiments/cli-rotation-smoke.py \
  . /path/to/candidate/bin
```

### Use UTC without platform timezone discovery in the relay

The normal macOS relay graph reached CoreFoundation through
Chrono’s platform timezone feature and `iana-time-zone`. The
[experiment](experiments/relay-chrono-utc-clock.patch) shares Chrono 0.4.46 with
defaults disabled and retains UTC time, WASM time support and each
existing Serde feature. Apply with `git apply --unidiff-zero` at
`f9320a65a`. The runtime sources and lock at that base match the
ordinary `200170694` resource control.

The candidate `c2bf43110` passed formatting, a locked optimized relay
build and all 15 independent graph checks on each of the macOS arm64
and Linux x86_64 targets. Its normal macOS relay graph resolved neither
`iana-time-zone` nor `core-foundation-sys`. The built relay directly
imports libiconv and libSystem. Its version loader trace contains no
CoreFoundation, CryptoKit, Security, Foundation or Swift Core.

The [executable pins](evidence/mesh/relay-chrono-utc-startup/pins.json)
identify the ordinary control and candidate. Three socket-free
version commands per binary used the same minimal environment. The
[control](evidence/mesh/relay-chrono-utc-startup/control-version-stacks.jsonl)
dirtied four 16 KiB main-stack pages each time. The
[candidate](evidence/mesh/relay-chrono-utc-startup/candidate-version-stacks.jsonl)
dirtied two each time. The version command was blocked while emitting
its output.

The [preconfiguration control](evidence/mesh/relay-chrono-utc-startup/control-preconfig.jsonl)
and [candidate](evidence/mesh/relay-chrono-utc-startup/candidate-preconfig.jsonl)
each sampled three cold relay processes before config loading. Both
pinned binaries touched 64 KiB of main stack in every repeat.

The [authenticated phase capture](evidence/mesh/relay-chrono-utc-startup/authenticated-phases.jsonl)
alternated the relay binaries across three pairs, with the same exit
and fixture binaries, one runtime worker and 64 consumers. All
6,144 echo exchanges verified. Both arms touched 144 KiB of relay stack
while listening and 176 KiB after consumer TLS, when authenticated,
with streams open and after they closed. The exit touched 64 KiB
throughout authenticated operation. The first launch used a Python
environment missing WebSocket support and yielded no complete pair.
The completed run used the fixture’s WebSocket-enabled environment.
The UTC-only build had the same observed live stack as the control.
The four-metric resource gate remains open.

The UTC-only dependency change shipped at `27ec5682c`. The exact
candidate passed the locked macOS workspace suite with 7,312 active
tests. All 24 jobs passed on the merged revision, including the Linux
M7 Redis acceptance job. The separate packaging and external-consumer
smoke workflows passed as well.
[Hosted CI](https://github.com/andymac4182/agentuplink/actions/runs/53244275766)

#### Move the helper shutdown frame after the relay command

Arm64 disassembly of the matched helper releases shows the relay's
`main` stack reservation growing from 224 to 448 bytes after the
ownership change. The separate main future constructor has the same
reservation in both builds. The larger main frame is one candidate
explanation for the additional touched page. The live phase samples
are needed to locate when the page first becomes dirty.

The [shutdown patch](experiments/transient-tls-helper-shutdown-stack.patch)
puts the existing helper join and runtime teardown in a separate
non-inlined call, entered after the relay command returns. It applies to
`2fa17eb8b` and retains the shared five-second shutdown deadline.
Formatting, strict focused Clippy and the locked optimized build passed
on scratch `3f4e0d358aad8759998ba162689a41e105196a2b`.

The [release prologue](evidence/mesh/relay-helper-shutdown-stack/shutdown-main-prologues.txt)
returns to a 224-byte `main` stack reservation. The
[untimed phase samples](evidence/mesh/relay-helper-shutdown-stack/phases.jsonl)
verified 6,144 exchanges in eight fixtures, with two pairs per frozen
workload size and 16 rounds per stream. Both builds measured 144 KiB
on the relay at listening and 160 KiB from authenticated readiness
through stream closure. The relay's main stack measured 128 KiB in
both arms, and the exit measured 64 KiB once attached. These observations
used per-thread stack snapshots during ordinary concurrent validation.
They did not find a reduction in touched stack from this split.

The candidate passed [17 CLI parity checks](evidence/mesh/relay-helper-shutdown-stack/cli-parity.txt),
verified 496 echoes across [three scheduled rotations](evidence/mesh/relay-helper-shutdown-stack/cli-rotation.json)
on one authenticated session, and exited cleanly when the fixture shut
it down. The wrapper's final check looked for all nine Redis cleanup
receipts in the phase log. Eight were in that log and the rotation
receipt was in the CLI output. The corrected checks verified
[all nine cleanups](evidence/mesh/relay-helper-shutdown-stack/cleanup.txt).
The helper and the shutdown split remain experimental.

Run the existing [startup phase sampler](../scripts/auth_resource_startup_stacks.py)
for each workload with `--pairs 2 --streams 32` or `--pairs 2 --streams 64`
and both arms' three helper profile flags from the previous section.
Add `--require-clean-shutdown` to the CLI rotation smoke command.
[Binaries and host pins](evidence/mesh/relay-helper-shutdown-stack/host.txt)
[SHA-256 manifest](evidence/mesh/relay-helper-shutdown-stack/binaries.sha256)

```sh
python3 -IB docs/experiments/relay-helper-shutdown-prologues.py \
  PINNED_CONTROL/tunnel-relay PINNED_CANDIDATE/tunnel-relay '12tunnel_relay4main$'
```

### Keep uninstalled carrier sockets in their existing allocation

The exit already owns a candidate socket in a box before activation.
Its failure and timeout paths move the socket value out of that box
before awaiting close. The [candidate close patch](experiments/exit-boxed-candidate-close.patch)
passes the box through the close helpers. That leaves only its pointer
in the close futures while preserving the same socket owner and
deadline. The change applies to `200170694`. The scratch revision is
`87d177ed8`. Formatting, strict locked Clippy for default WebSocket
and MASQUE, and the standalone optimized exit build passed. The earlier
published control was built jointly with the relay, which selects
additional features in shared dependencies. The matched standalone
rebuild held package selection and the locked normal dependency graph
equal. Both arm64 executables request 22,984 bytes for the boxed M2
session future. The 23,024-byte request in the jointly built control
came from a different feature graph. This patch did not reduce the
matched session allocation. It stays experimental without a live
performance claim.

Rebuild both arms independently using the MBX Cargo shim, the exact
control revision or the patch, and matching package selection.

```sh
cargo build --release --locked -p tunnel-exit-node --bin tunnel-exit-node
python3 -IB docs/experiments/inspect-exit-actor-allocation.py PINNED_BINARY
```

[Control disassembly](evidence/mesh/exit-boxed-candidate-close/control-actor-allocation.json)
[Candidate disassembly](evidence/mesh/exit-boxed-candidate-close/candidate-actor-allocation.json)
[Matched normal graph](evidence/mesh/exit-boxed-candidate-close/standalone-release-graph.txt)
[Executable hashes](evidence/mesh/exit-boxed-candidate-close/binaries.sha256)

### Attribute live allocations in the exact published resource release

The [allocation capture](evidence/mesh/auth-live-allocations-200170694/capture.json)
used the exact `200170694` relay, exit and fixture binaries from the
[paired resource score](#published-axum-and-c240-release-versus-clean-baseline).
It used one worker and 512 rounds per stream and verified 49,152
exchanges. This untimed capture ran during ordinary workspace checks.
The values count instrumented live allocations at the ready and open
barriers. The uninstrumented comparison remains the resource score.

| Workload | Relay ready bytes | Relay open bytes | Exit ready bytes | Exit open bytes |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 893,296 | 1,522,400 | 476,768 | 715,104 |
| 64 × 1 KiB | 893,296 | 1,992,944 | 476,768 | 836,144 |

At 64 streams the largest individual growth sites were 196,608 bytes
for relay upgrade tasks and 163,840 bytes in each process for receive
sequence history. The relay also retained 116,480 additional bytes
in TLS receive buffers and 98,304 in HTTP/1 upgrade connections.
The Redis recycle read scratch added 56,896 relay bytes at that
barrier. At 32 streams it added 59,456 bytes. In both open snapshots
one allocation was 49,152 bytes and accounted for most of this increase.
The smaller rows and queue initialization account for the remainder.
These snapshots identify allocation sites and sizes. They leave the
current owner of that block and its growth per stream unresolved.

[32-stream ready allocations](evidence/mesh/auth-live-allocations-200170694/32x16384-ready-summary.txt)
and [open growth](evidence/mesh/auth-live-allocations-200170694/32x16384-growth-summary.txt)

[64-stream ready allocations](evidence/mesh/auth-live-allocations-200170694/64x1024-ready-summary.txt)
and [open growth](evidence/mesh/auth-live-allocations-200170694/64x1024-growth-summary.txt)

### Test whether returned Redis scratch accounts for live heap

The [exact-pin capture](#attribute-live-allocations-in-the-exact-published-resource-release)
found one 49,152-byte instrumented allocation from the Redis read
scratch path at the open barrier of each workload. This corresponds
to the driver's 32 KiB promoted input. An allocation backtrace
attributes where the buffer was allocated. The current owner can be
the driver or the global pool.

The [experimental patch](experiments/redis-busy-input-no-pool.patch)
releases promoted scratch when its driver returns it. The 2 KiB
initial scratch pool keeps its four-buffer limit. Drivers still hold
promoted scratch while they have pending work. The patch applies to
`200170694`, at scratch revision
`a6e38b1e2afcdfa63e60a0dc7c7b51d70e5894eb`. Source patch application
was checked. Workspace formatting, strict locked Redis Clippy, and
four focused tests passed. The pipeline test kept the promoted
scratch across a fragmented reply and another owed reply, then
observed its release at drain. The identical locked joint release
build and executable checksum verification passed.
[Build and test receipt](evidence/mesh/redis-busy-scratch/build-and-focused-tests.txt)
[Binary hashes](evidence/mesh/redis-busy-scratch/binaries.sha256)

Four alternating pairs per workload on the physical arm64 Mac
verified 393,216 exchanges with one worker per server and 512
exchanges per stream. The relay alone varied. All 16 disposable
Redis namespaces were removed and no warm-up rechecks were needed.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 646,147 → 644,298 | 0.856 → 0.811 | 2,107,072 → 2,075,120 | 240 → 240 | 16,125 → 16,556 | 2.001 → 1.908 |
| 64 × 1 KiB | 178,090 → 178,580 | 1.015 → 0.990 | 2,643,776 → 2,601,840 | 240 → 240 | 27,330 → 27,962 | 2.110 → 2.145 |

Switches fell in all eight matched pairs. Open heap fell in seven
pairs, with median reductions of 31,952 and 41,936 bytes. Combined
ready heap measured 1,355,280 bytes in both arms at each workload
size. Small-message instructions rose in three of four pairs.
Small-message median p99 rose 1.6%. The Redis scratch change was retained after
the exact source port passed workspace and live acceptance.

Rebuild the pinned source pair with the lockfile, selecting both
`tunnel-relay` and `tunnel-exit-node` release packages. Keep the exact
control exit and MCP fixture alongside the patched relay. Run the
[standard paired sampler](../scripts/auth_resource_pair.py) under
`mbx reserve --cpus 2` with `--pairs 4`, then use the same checker
as the other resource screens.
[All 16 samples](evidence/mesh/redis-busy-scratch/paired.csv)
[Matched summary](evidence/mesh/redis-busy-scratch/comparison.txt)
[Host and preflight](evidence/mesh/redis-busy-scratch/pair-host.txt)

The source port onto `d17bd9d44` passed formatting, all 217 locked
Redis library tests and strict locked workspace all-target Clippy at
`31c356c90a01b4ffaa1d2c5c661ef488b85291ce`. The full locked workspace
suite passed 7,319 tests across 307 suite summaries. The live suite also
passed M1, AOF restart, accelerated M2 and default M2. Default M2 ran
three 300-second rotations and verified 110,652 records. All 92 registered
M7 gates passed. Publication used a tree matching the qualified source
outside docs.
[Static checks](evidence/mesh/redis-busy-scratch/integration-static.txt)
[Workspace test receipt](evidence/mesh/redis-busy-scratch/integration-workspace.txt)
[Live acceptance receipt](evidence/mesh/redis-busy-scratch/integration-live.txt)
All 24 jobs in the [published CI run](https://github.com/andymac4182/agentuplink/actions/runs/53268293958)
passed at `e3ebfcbde`, including Linux M7 and Redis acceptance.

The same pinned binaries also completed a matched repeated-admission
comparison on the physical Mac. Each arm opened 64 authenticated streams
and verified a 1 KiB first echo on each for three bursts. Between bursts
it closed every stream and confirmed the queues and replay were empty.
All four alternating pairs verified 1,536 exchanges with eight namespace
cleanups.

| Burst | Median time per 64 admissions | Combined instructions per exchange | Combined switches per exchange |
|---|---:|---:|---:|
| First | 90.129 → 84.202 ms | 3,560,997 → 3,456,136 | 14.227 → 14.320 |
| Repeated | 95.118 → 93.281 ms | 3,491,394 → 3,526,322 | 14.875 → 14.664 |

The first burst used fewer instructions in all pairs. Repeated bursts used
more instructions in three pairs, with a 1.0% rise in the median. For each
repeated arm the comparison uses the median of bursts two and three before
summarizing the four pairs.

Use the [admission sampler](experiments/compare-authenticated-admission.py)
from the checkout root with the same pinned binary directories under
`mbx reserve --cpus 2`. The run used Python with `-IB` and a launcher
that added the checkout's `scripts` directory to `sys.path` and invoked
the sampler via `runpy.run_path(..., run_name="__main__")`.

[All 24 bursts](evidence/mesh/redis-busy-scratch/admission-paired.csv)
[Paired summary](evidence/mesh/redis-busy-scratch/admission-comparison.txt)
[Host and preflight](evidence/mesh/redis-busy-scratch/admission-host.txt)

### Prepare a separate header for the relay's DATA frame writer

The complete local WebSocket record path transfers the existing
`[length prefix | body]` buffer through the consumer assembler. The
pointer-preservation test in
[consumer_framing.rs](../crates/tunnel-relay-engine/src/http/consumer_framing.rs)
covers this path. The relay then encodes the fixed tunnel header and
the full body into a fresh contiguous allocation before enqueueing
the DATA frame. That full encode copy also remains when replay and
the writer share a contiguous encoded allocation after encoding.

The [header patch](experiments/split-tunnel-frame-header.patch) at
`03e9d5ae28297005702aa9cd1573307f9d2c2236` factors the canonical
64-byte tunnel header into a separate value. Contiguous encoding
continues through the same validation and header generation. A
focused test covers the carrier substitution, borrowed payload and
validation error order. The patch applies to `200170694`. Workspace
formatting, strict protocol Clippy and all 14 frame-codec tests
passed on the exact scratch revision.

The follow-on [shared replay patch](experiments/shared-data-batch.patch)
stages atomic admission of one or two `Arc<Frame>` DATA frames.
Normal replay readers still borrow `&Frame`, and recovery still
materializes owned frames at the existing copy boundary. The patch
uses the existing projection and byte budgets and adds focused
shared ownership, ACK release and invalid-second-frame checks.
The extra reference-counted allocation and larger replay entry
need measurement in the complete relay path. The patch applies to the
header candidate. In the combined scratch revision `d7b44fafce2d89ab54935745eef95a94cf13a38f`,
all 266 locked protocol library tests and strict protocol Clippy passed.
The rerun formatted the new assertions and updated four existing test
field reads to use the borrowed frame view.

The relay writer still needs to accept the original immutable
record and its header under the same queue charge. The unmasked
WebSocket path must consume both slices in order under its existing
output bound. Fallback transports can use the contiguous encoding.
Carrier replacement, partial writes and close barriers need live
coverage before a paired resource comparison.

The [borrowed WebSocket write patch](experiments/websocket-binary-parts.patch)
on the shared replay candidate implements the next boundary in vendored
Tungstenite at `d7b44fafce2d89ab54935745eef95a94cf13a38f`.
It checks the queued prefix and complete frame size before appending the
WebSocket header and both slices. It uses the existing write threshold and
pending control-frame handling. Once appended, an I/O error can leave an
unsent suffix in the codec. A capacity rejection leaves the slices eligible
for retry. Client writes continue to use the masking path.

The immediate-write path uses available thread scratch when the same
conditions as the ordinary unmasked writer hold. Partial writes retain
only the unsent suffix, including after the scratch has been returned.
All 59 locked vendored library tests passed, including canonical output,
queue bounds, short and zero writes, automatic Pong and write rejection
after Close. Workspace formatting passed. The authenticated relay tests
remain pending.
[Focused test receipt](evidence/mesh/websocket-binary-parts/focused.txt)

#### Build the experimental WebSocket adapters

Use the tested header, shared replay and borrowed codec patches before
extracting the two registry archives in the table. Their SHA-256 values
match the original workspace lockfile.

| Package | Destination | Archive SHA-256 |
|---|---|---|
| Axum 0.8.9 | `vendor/axum` | `31b698c5f9a010f6573133b09e0de5408834d0c82f8d7475a89fc1867a71cd90` |
| Tokio-Tungstenite 0.29.0 | `vendor/tokio-tungstenite` | `8f72a05e828585856dacd553fba484c242c46e391fb0e58917c942ee9202915c` |

Apply the [Axum patch](experiments/axum-binary-parts.patch) and
[Tokio-Tungstenite patch](experiments/tokio-tungstenite-binary-parts.patch)
from their respective package directories. From the checkout root apply
the [bindings patch](experiments/websocket-binary-parts-bindings.patch),
which also stages the loopback message and Close test.

Locked Mac dependency metadata resolved the two local packages with
Axum's WebSocket feature enabled. `cargo check --locked --offline -p axum`
passed on the isolated branch `2d79f7170` through MBX at 06:18:06 UTC.
Run the staged `segmented_websocket_writes_arrive_as_ordered_binary_messages`
test through `cargo test -p tunnel-relay-engine --lib --locked`.
Apply the [relay queue patch](experiments/relay-echo-segmented-queue.patch)
after the bindings patch. It shares each validated local echo frame with
replay, uses the same writer charge and batch ordering, and lets other
carriers encode the canonical contiguous bytes when needed. The shared
frame and lazy contiguous fallback add metadata to the boxed queue
item. The paired comparison will measure that cost alongside the removed
encode copy.

Formatting, strict relay-engine all-target Clippy and unit test compilation
passed. The pinned test binary passed eight queue batch tests, one real
WebSocket binary message and Close test and 153 actor and framing tests.
The locked optimized release `61ab1222b4995f386635f7b4a91871898b85c3da` verified 24
authenticated echoes at 1 KiB, 16 KiB and 64 KiB, including a maximum
record that spans two tunnel frames. The fixture checked settled queues
and replay, two device sockets and Redis namespace cleanup. Reproduce
with `TOKIO_WORKER_THREADS=1 python3 -IB docs/experiments/verify-segmented-echo.py PINNED_CANDIDATE`. Full relay acceptance remains pending. The matched resource results are below.
[Relay-focused receipt](evidence/mesh/websocket-binary-parts/relay-focused.txt)
[Authenticated smoke](evidence/mesh/websocket-binary-parts/authenticated-smoke.txt)
[Release hashes](evidence/mesh/websocket-binary-parts/release-binaries.sha256)

### Borrow static Redis script bodies in prepared descriptors

The ready allocation trace of `200170694` attributes 18,320 bytes across
18 allocations to prepared scripts at each workload size. That total
combines source and identifier allocations, including dynamic scripts.

The [source-borrowing patch](experiments/borrow-prepared-script-source.patch)
lets the catalog's static standalone descriptors borrow their immutable
Lua body. Dynamic descriptors, including fenced cluster scripts, own
their source. The existing owned identifier keeps the same lookup and
validation path. The test checks that the static and owned constructors
produce equal prepared descriptors and a valid source-identifier pair.

Workspace formatting, the two focused script tests and strict locked
Redis and catalog library Clippy passed on `a5df80c3208c5cc8561ac99f64313ba65547a782`.
[Focused receipt](evidence/mesh/redis-prepared-script/focused.txt)

#### Compare segmented relay output on both authenticated workloads

The [paired sample](evidence/mesh/websocket-binary-parts/paired.csv)
compares the ordinary `200170694` release with `61ab1222b` and the
same exit and MCP fixture. All 16 accepted arms verified 393,216
exchanges on the physical arm64 Mac with one worker per server.
The sampler used the standard 512 rounds and queue assertions.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| 32 × 16 KiB | 642,577 → 639,589 | 0.775 → 0.768 | 2,107,360 → 2,105,824 | 240 → 240 | 17,378 → 17,431 | 1.898 → 2.009 |
| 64 × 1 KiB | 178,235 → 178,401 | 0.944 → 0.944 | 2,635,376 → 2,645,032 | 240 → 240 | 28,973 → 29,054 | 2.077 → 2.107 |

All four large pairs used fewer instructions and less open heap.
All four small pairs used more open heap. The large median p99
rose 5.8%. The segmented path remains experimental.

The first candidate arm in the final small pair left 2,309 queued
bytes at the post-exchange measurement barrier. That arm was rejected.
The repeat ran both arms in their original candidate-then-control order
under the same settled assertion. All 17 started fixture namespaces
were deleted, including the rejected arm.

[First-run completed arms](evidence/mesh/websocket-binary-parts/first-run-completed.csv)
[Matched checker output](evidence/mesh/websocket-binary-parts/comparison.txt)
[Host, checks and repeat](evidence/mesh/websocket-binary-parts/pair-host.txt)

The [initial paired screen](evidence/mesh/redis-prepared-script/initial-paired.csv)
verified 393,216 exchanges on both sizes. The control was `200170694`
and the candidate was `a5df80c32`, with a shared exit and MCP fixture.
Ready heap measured 1,355,248 → 1,277,520 bytes. Open heap fell
80,224 bytes for the large workload and 72,752 bytes for the small
workload. Large instructions rose 0.76%.

The candidate and control also differ in workspace feature selections
and unrelated source. The observed heap difference cannot be attributed
to borrowing Lua bodies. The follow-up applies only the two script-source
files to the exact published release for an isolated comparison.
[Initial checker output](evidence/mesh/redis-prepared-script/initial-comparison.txt)
[Host and checks](evidence/mesh/redis-prepared-script/initial-host.txt)

#### Isolate static script borrowing on the published release

The corrected control is the exact published `e3ebfcbde` arm64 Mac
release. Candidate `141eb2fcf` applies only the two script files from
the [source-borrowing patch](experiments/borrow-prepared-script-source.patch).
The lockfile and workspace features match. Both arms used byte-identical
exit and fixture executables, one worker per server and 512 exchanges per
stream. Four alternating pairs at each size verified 393,216 exchanges.
All 16 Redis namespaces were deleted and all 32 before/after process
checks were clear. There were zero warm-up queue rechecks.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| 32 × 16 KiB | 641,964 → 641,916 | 0.763 → 0.754 | 2,013,984 → 1,996,416 | 240 → 240 | 17,623 → 17,660 | 1.595 → 1.660 |
| 64 × 1 KiB | 177,770 → 177,735 | 0.945 → 0.931 | 2,540,272 → 2,520,176 | 240 → 240 | 29,218 → 29,385 | 2.034 → 2.133 |

Combined ready heap fell from 1,295,424 to 1,277,536 bytes at both
sizes. Open heap fell by 17,568 and 20,096 bytes, with lower heap
in all four pairs per size. Median instructions moved by less than
0.02%, and median p99 rose by 4.1% and 4.9%. The patch remains
experimental.

To reproduce, build the relay from the exact control and from that
checkout with the source-borrowing patch applied, using
`cargo build --release --locked --offline -p tunnel-relay` through
MBX. Use the same pinned exit and fixture for both arms. Run
`scripts/auth_resource_pair.py BASE_BINS CANDIDATE_BINS --pairs 4`
under a two-CPU MBX reservation. Replay the paired checker with
`--pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512`.

[Paired samples](evidence/mesh/redis-prepared-script/paired.csv)
[Checker output](evidence/mesh/redis-prepared-script/comparison.txt)
[Host and process checks](evidence/mesh/redis-prepared-script/host.txt)
[Binary hashes](evidence/mesh/redis-prepared-script/binaries.sha256)

### Published Redis scratch release versus clean baseline

The ordinary physical Mac release at `e3ebfcbde` was compared with the
pinned clean `1b1c6975b` release. Four alternating pairs for each size
verified 393,216 exchanges at one worker and 512 exchanges per stream.
Both arms used the same MCP fixture and default TLS and Redis settings.
All 16 disposable Redis namespaces were deleted, all 32 process boundary
checks were clear, and there were zero warm-up queue rechecks.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| 32 × 16 KiB | 765,454 → 641,775 | 1.543 → 0.755 | 6,027,232 → 2,013,536 | 544 → 240 | 2,262 → 17,558 | 80.190 → 1.649 |
| 64 × 1 KiB | 210,948 → 178,030 | 1.055 → 0.957 | 6,136,864 → 2,545,824 | 544 → 240 | 26,821 → 29,199 | 2.102 → 2.124 |

All four resource measures fell in every pair. The checker cleared zero
of eight fivefold criteria. The remaining cuts from the tested release
are 76.15% and 76.30% for instructions, 59.11% and 77.96% for switches,
40.13% and 51.79% for open heap, and 54.67% for touched stack on both.
Ready heap was 1,295,424 bytes at each size.

Build the exact revisions as locked releases under MBX and pair their
pinned binary folders with `scripts/auth_resource_pair.py --pairs 4`
under a two-CPU MBX reservation. The unchanged checker reproduces the
recorded verdict.

```sh
python3 -IB scripts/compare_auth_resources.py   docs/evidence/mesh/published-resource-e3ebfcbde/paired.csv base candidate   --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512 --require-ratio 5
```

[All 16 samples](evidence/mesh/published-resource-e3ebfcbde/paired.csv)
[Fivefold checker](evidence/mesh/published-resource-e3ebfcbde/fivefold.txt)
[Host and process checks](evidence/mesh/published-resource-e3ebfcbde/host.txt)
[Binary hashes](evidence/mesh/published-resource-e3ebfcbde/binaries.sha256)

#### Endpoint limits in the published fivefold score

Individual medians from the same 16 runs show how the remaining
instruction gap is split. Each endpoint on its own already exceeds
the combined fivefold instruction limit at both sizes. Even if all
traffic-path instructions disappeared in one endpoint, a reduction
in the other would still be necessary.

| Workload | Relay instructions/exchange | Exit instructions/exchange | Combined instruction limit | Ready heap above the combined open-heap limit |
| --- | ---: | ---: | ---: | ---: |
| 32 × 16 KiB | 410,967 | 230,809 | 153,091 | 89,978 |
| 64 × 1 KiB | 116,747 | 61,283 | 42,190 | 68,051 |

Ready heap also exceeds the corresponding open-heap target before
any consumer streams open. The two endpoints have already touched
240 KiB of stack at the ready barrier in each tested case, against
a combined target of 108.8 KiB. Stream-only changes therefore leave
both memory targets out of reach on this release. Candidate work
needs to account for allocation and stack use during startup and
readiness as well as the per-connection and per-stream owners.
[Published score samples](evidence/mesh/published-resource-e3ebfcbde/paired.csv)

#### Confirm the bulk TLS loop on the two published executables

The checksum-pinned relay and exit at `e3ebfcbde` both retain the
340-instruction AWS-LC bulk loop in the AES-256-GCM seal and open
routines. The [bulk loop procedure](#instruction-count-of-the-observed-bulk-tls-kernel)
reproduces all four counts. The earlier record shape estimated
257,040 instructions in those loops per 16 KiB echo, using three
seals and three opens. The current checked fivefold limit for that
workload is 153,091 instructions per verified exchange. The loop
estimate uses the earlier record shape and covers only the bulk
portion of those six operations.

#### Attribute live allocations on the published Redis scratch release

The [allocation capture](evidence/mesh/auth-live-allocations-e3ebfcbde/capture.json)
used the same pinned `e3ebfcbde` release executables as the ordinary
score. Two instrumented fixtures used one worker per server and 512
exchanges per stream. They verified 49,152 exchanges and deleted both
disposable Redis namespaces. This untimed capture ran during ordinary
compilation. Its totals describe allocations tracked by the instrumented
process. The ordinary release comparison supplies the scored memory values.

| Workload | Relay ready bytes | Relay open bytes | Exit ready bytes | Exit open bytes |
|---|---:|---:|---:|---:|
| 32 × 16 KiB | 866,240 | 1,424,288 | 476,768 | 714,240 |
| 64 × 1 KiB | 866,240 | 1,916,144 | 476,768 | 828,768 |

Returned Redis read scratch accounted for 7,680 bytes of open growth at
each size. The older `200170694` attribution captured 59,456 and 56,896
bytes at those sites. A separate Redis request encoding site still
accounted for 38,400 open bytes across 15 allocations at each size. Every
stack in that group passed through `BatchedConnection::prepared_script`.
The allocation stacks identify the allocator and caller. The live buffer
owner needs separate source attribution.

At 64 streams the largest relay growth sites were upgrade task cells at
196,608 bytes, receive history at 163,840, server TLS receive buffers at
116,480, and HTTP/1 upgrade connection tasks at 98,304. Exit receive
history added 163,840 bytes. The entropy collector accounts for 148,064
bytes in each process at both barriers across both sizes. Touched stack
remained 176 KiB on the relay and 64 KiB on the exit.

```sh
out="$(mktemp -d)"
mbx reserve --cpus 2 -- python3 -IB docs/experiments/capture-auth-live-allocations.py \
  scripts/auth_resource_profile.py PINNED_BINARIES "$out" --rounds 512
for workload in 32x16384 64x1024; do
  python3 -IB docs/experiments/summarize-auth-live-allocations.py "$out/$workload" --limit 24
  python3 -IB docs/experiments/summarize-auth-live-allocations.py "$out/$workload" --limit 24 --ready
done
```

[32-stream ready](evidence/mesh/auth-live-allocations-e3ebfcbde/32x16384-ready-summary.txt)
[32-stream growth](evidence/mesh/auth-live-allocations-e3ebfcbde/32x16384-growth-summary.txt)
[64-stream ready](evidence/mesh/auth-live-allocations-e3ebfcbde/64x1024-ready-summary.txt)
[64-stream growth](evidence/mesh/auth-live-allocations-e3ebfcbde/64x1024-growth-summary.txt)

### Size the shared Redis EVALSHA parcel before encoding

A successful prepared catalog call decodes the returned Redis reply
and drops it. Its parcel has traveled through the driver's one-slot
return path. Reply drop clears the bytes and returns the parcel to the
thread-local caller cache, which can keep the buffer capacity for future
commands. The process-wide large reply pool accepts capacities above
8 KiB. It cannot retain the 2,560-byte allocations in the exact-release
trace. The trace alone does not count how many of them are in the
thread-local cache at the barrier.

The [isolated encoder patch](experiments/size-shared-redis-evalsha-parcel.patch)
uses the supplied key and argument lengths to reserve the capacity for
one shared `EVALSHA` request before staging the fields. The existing
encoder still writes the request in the same wire order. The pre-sizing
keeps caller retention bounds, shared admission, deadline, and the
`NOSCRIPT` fallback. A byte-for-byte test covers empty arguments,
binary and long fields, and a two-digit command count.

Workspace formatting, strict focused Clippy, all 218 Redis library
tests and a locked relay release passed on `85cd3ea72`.
The new wire equality test passed.
[Focused receipt](evidence/mesh/redis-evalsha-parcel-fit/focused.txt)

The instrumented comparison used `e3ebfcbde` and `85cd3ea72` with
byte-identical exit and fixture executables. Four independent fixtures
verified 98,304 exchanges and deleted all four disposable Redis
namespaces. Each used one worker per server and 512 rounds per stream.
The fixtures collected live allocations during ordinary host work.

| Workload | Selected relay parcels | Selected parcel bytes | Relay live open bytes |
|---|---:|---:|---:|
| 32 × 16 KiB | 15 → 15 | 38,400 → 23,040 | 1,432,912 → 1,418,096 |
| 64 × 1 KiB | 15 → 15 | 38,400 → 23,040 | 1,911,024 → 1,894,992 |

The selected group covers allocations in Rust Vec growth beneath the
prepared-script encoder. Both arms selected 15 live allocations at
the open barrier and zero at readiness. The candidate saves 1,024
tracked bytes per selected allocation. Allocation stacks for caller and
return-slot objects are outside this group. The standard comparison
below measures the same executables without allocation instrumentation.

Apply the patch to `e3ebfcbde` and build the locked relay release via
MBX. Use the commands in the preceding attribution section twice to
produce `base` and `candidate` capture folders under one output folder,
then run the parcel summary.

```sh
python3 -IB docs/experiments/summarize-redis-evalsha-parcels.py \
  docs/experiments/summarize-auth-live-allocations.py CAPTURE_ROOT
```

[Parcel results](evidence/mesh/redis-evalsha-parcel-fit/parcel-summary.jsonl)
[Host and binaries](evidence/mesh/redis-evalsha-parcel-fit/host.txt)

### Construct the relay actor future in its pinned heap allocation

The [isolated patch](experiments/relay-actor-future-in-place.patch)
constructs the relay actor's existing future with `Box::write` before
pinning it for the existing supervisor. The actor and shutdown order
are the same. Workspace formatting, strict relay-engine library
Clippy and the locked optimized relay build passed at `44317532b`.

The [exact release prologues](evidence/mesh/relay-actor-in-place/prologues.txt)
show the local reservation in `spawn_with_node_fence` falling from
20,272 to 8,608 bytes, including saved registers. The exact control is
`e3ebfcbde`. The exit and fixture were byte-identical.

Six untimed phase fixtures verified 6,144 exchanges and cleaned up all
six Redis namespaces. They covered ordinary startup, the public TLS
listener first, and the device mTLS listener first. On both arms, the
relay touched 144 KiB at listening and 176 KiB at authenticated readiness,
with streams open and after close. A first handshake on either listener
already reached 176 KiB. The exit touched 64 KiB at readiness, open and
closed. The smaller constructor did not move any observed stack total.
The patch remains experimental.

Apply the patch to `e3ebfcbde` and build the locked relay via MBX.
Compare the pinned executables with
`python3 -IB docs/experiments/relay-actor-prologue.py CONTROL_RELAY CANDIDATE_RELAY`.
Use `docs/experiments/startup-future-region-phases.py` with the repository
root and the same pinned binary directories under a two-CPU MBX reservation.

[Phase samples](evidence/mesh/relay-actor-in-place/phases.jsonl)
[Host and binary pins](evidence/mesh/relay-actor-in-place/host.txt)

### Score the shared Redis EVALSHA parcel on the physical Mac

The [standard paired score](evidence/mesh/redis-evalsha-parcel-fit/paired.csv)
compares `85cd3ea72` with exact published `e3ebfcbde` on both
authenticated workloads. The same exit and MCP fixture executables
ran in every arm. Four alternating pairs per size verified 393,216
exchanges, with one worker per server and 512 exchanges per stream.
All 16 disposable Redis namespaces were deleted. The 32 boundary
process checks were clear and no arm needed a warm-up queue recheck.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| 32 × 16 KiB | 641,784 → 641,603 | 0.764 → 0.754 | 2,015,072 → 1,992,816 | 240 → 240 | 17,580 → 17,542 | 1.911 → 2.020 |
| 64 × 1 KiB | 177,444 → 178,576 | 0.933 → 0.942 | 2,538,608 → 2,530,944 | 240 → 240 | 29,370 → 29,278 | 2.111 → 2.110 |

Live open heap was lower in every pair, with median savings of
22,256 and 7,664 bytes. Ready heap fell by 240 bytes at both sizes.
Small-message instructions rose in all four pairs, by 0.64% at the
median. Large-message median p99 rose 5.7%. The candidate remains
experimental.

Use the exact scored binaries and run
`scripts/auth_resource_pair.py BASE_BINS CANDIDATE_BINS --pairs 4`
under a two-CPU MBX reservation. Reproduce the recorded summary with
`scripts/compare_auth_resources.py`, the paired CSV, and
`base candidate --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512`.

[Checker output](evidence/mesh/redis-evalsha-parcel-fit/comparison.txt)
[Host and process checks](evidence/mesh/redis-evalsha-parcel-fit/score-host.txt)

#### Early stack on the exact published Redis scratch release

The exact relay and exit binaries used in the fivefold score
also ran the socketless version and configuration probes. All
six blocked-output version commands printed the expected version
and exited successfully. The nine configuration commands reached the
private FIFO and rejected synthetic invalid TOML after sampling.
Each row reports three observations of the same command on a
physical arm64 Mac with 16 KiB pages.

| Process and barrier | Dirty main-stack pages | Dirty secondary pages |
|---|---:|---:|
| Relay, version output | 3 | 0 |
| Exit, version output | 4 | 0 |
| Relay, first configuration read | 4 | 0 |
| Exit, configuration check | 4 | 0 |
| Exit, connect configuration read | 4 | 2 |

The aggregate is 112 KiB at the separate version barriers and
128 KiB across the main stacks at the configuration read barriers.
Both exceed the 108.8 KiB combined open-stack target. These are
socketless observations of the tested executables, alongside the
ordinary authenticated score. They locate early page use and do
not establish a lower bound for a different implementation.

Use `docs/experiments/version-output-stack.py` and
`docs/experiments/exit-preconfig.py` with the pinned binary and
`docs/experiments/relay-preconfig-regions.py` as the region reader.
Invoke the region reader directly for the relay configuration probe.
Each accepts the expected executable SHA-256.

[Relay version](evidence/mesh/e3ebfcbde-early-stack/tunnel-relay.jsonl)
[Exit version](evidence/mesh/e3ebfcbde-early-stack/tunnel-exit-node.jsonl)
[Relay configuration](evidence/mesh/e3ebfcbde-early-stack/relay-preconfig.jsonl)
[Exit configuration](evidence/mesh/e3ebfcbde-early-stack/exit-preconfig.jsonl)
[Host and binary hashes](evidence/mesh/e3ebfcbde-early-stack/host.txt)

A separate `DYLD_PRINT_LIBRARIES=1` version invocation verified both
outputs and recorded the loader's library names. The pinned exit
loaded CryptoKit, Security, Foundation and Swift Core. None of those
libraries appeared in the pinned relay's trace. This identifies a
current difference in startup dependencies. It does not attribute a
particular touched page to any framework or change hardware key
policy. [Loader receipt](evidence/mesh/e3ebfcbde-early-stack/version-loader.json)

#### Isolate framework loading in a minimal process

Three socketless control executables used identical C source. Each
blocked on its version output while the existing Darwin region reader
sampled dirty stack pages. All nine invocations then printed the
expected version and exited successfully. The only build difference was
which frameworks the linker marked as required at process startup.

| Direct framework dependencies | Dirty main-stack pages | Dirty secondary pages |
|---|---:|---:|
| None | 2 | 0 |
| Foundation | 4 | 0 |
| Foundation, Security, CryptoKit | 4 | 0 |

Each row shows the same result across three invocations on arm64 macOS
with 16 KiB pages. Loading Foundation was sufficient to reproduce a
32 KiB increase in this control. The result does not assign the same
difference to the exit executable or prove what stack it would touch
after authenticating. The pinned product still uses its existing
hardware-key adapter.

To reproduce, build [version.c](evidence/mesh/framework-startup-stack/version.c)
as `probe` in three folders with `xcrun clang -O2 -Wall -Wextra -Werror`.
The Foundation arm adds `-Wl,-needed_framework,Foundation`. The third
arm adds that flag and the equivalent flags for Security and CryptoKit.
Check the imports with `otool -L`, compute each executable's SHA-256 and
pass it to `docs/experiments/version-output-stack.py` with
`docs/experiments/relay-preconfig-regions.py` as the region reader.

[Base regions](evidence/mesh/framework-startup-stack/base-stacks.jsonl)
[Foundation regions](evidence/mesh/framework-startup-stack/foundation-stacks.jsonl)
[All three frameworks](evidence/mesh/framework-startup-stack/key_frameworks-stacks.jsonl)
[Host and compiler](evidence/mesh/framework-startup-stack/host.txt)

The single-import controls repeated the base command and added
exactly one of CoreFoundation, Foundation, Security and CryptoKit at
link time. Each import loaded all four frameworks before version
output on the tested Mac. The five controls each ran three times.
The base again touched two main-stack pages. Each framework arm
touched four, with no dirty secondary pages. This rules out removing
only the explicit Foundation link as a way to avoid this startup
dependency set on the tested system. It does not identify which
initializer dirtied either page.

Reproduce with the same C source and version probe above. For each
single-import arm, link with one
`-Wl,-needed_framework,FRAMEWORK_NAME` flag and verify the direct
imports using `otool -L`. Repeat the version command separately with
`DYLD_PRINT_LIBRARIES=1` to observe the transitive loads.

[Loaded frameworks](evidence/mesh/framework-startup-stack/single-import/loader.json)
[Host and compiler](evidence/mesh/framework-startup-stack/single-import/host.txt)

#### Measure deferred framework loading on a short-lived worker

An isolated [C control](evidence/mesh/framework-startup-stack/deferred-load/probe.c)
used one executable across four modes. Its only direct dynamic
dependency was libSystem. The two loading modes opened the same
absolute system Foundation path and resolved a version symbol. The
worker modes joined their thread before writing the version. The
process retained a successfully opened library until exit.

| Work before version output | Foundation loaded in separate loader trace | Main stack dirty pages | Secondary dirty pages at sample |
|---|---|---:|---:|
| No worker or Foundation load | No | 2 | 0 |
| Empty worker, joined | No | 2 | 0 |
| Load on main thread | Yes | 4 | 0 |
| Load on worker, joined | Yes | 2 | 0 |

Twelve blocked-output stack probes on physical arm64 macOS gave the
same count across all three repetitions per mode. Each invocation
printed the expected version and exited successfully. The 16 KiB
pages imply a 32 KiB difference between the two loading modes after
the worker exited. The control does not measure later framework API
calls or the worker's peak stack. It leaves the product's Secure
Enclave bridge, persisted credentials and signing policy intact.
Applying this result to the exit requires a separately qualified
loading and lifecycle design.

Compile the control with `xcrun clang -O2 -Wall -Wextra -Werror` as
`probe`. Run `docs/experiments/version-output-stack.py` with the
same verified executable hash and the Darwin region reader. Set
`UPLINK_FRAMEWORK_PROBE` in turn to `none`, `empty-worker`,
`main` and `worker`. Run each mode separately with
`DYLD_PRINT_LIBRARIES=1` for its loader trace.

[Main-thread load](evidence/mesh/framework-startup-stack/deferred-load/main.jsonl)
[Joined worker load](evidence/mesh/framework-startup-stack/deferred-load/worker.jsonl)
[Loader result](evidence/mesh/framework-startup-stack/deferred-load/loader.json)
[Host and compiler](evidence/mesh/framework-startup-stack/deferred-load/host.txt)

#### Verify the deferred-load result with the existing Swift bridge

The follow-up uses the unmodified macOS hardware-key bridge source
from `e3ebfcbde`, built as a disposable, ad hoc signed dylib. The
[control executable](evidence/mesh/framework-startup-stack/deferred-key-bridge/probe.c)
opens the artifact at its compile-time absolute path and resolves
all three exported entry points. It calls none of them and performs
no key creation, lookup or signing. The same executable and dylib
hashes were used in all modes.

| Work before version output | Bridge loaded in separate trace | Dirty main-stack pages | Dirty secondary pages at sample |
|---|---|---:|---:|
| No worker or bridge load | No | 2 | 0 |
| Empty worker, joined | No | 2 | 0 |
| Load and resolve exports on main | Yes | 4 | 0 |
| Load and resolve exports on worker, joined | Yes | 2 | 0 |

Twelve probes verified output across three repetitions per mode. The
existing bridge showed the same 32 KiB main-stack difference as the
Foundation control after the worker joined. This is a loader-only
result in a minimal process. It leaves the actual exit's startup
stack, release signature validation, artifact layout and hardware-key
operation qualification open.

To reproduce, extract `crates/tunnel-device-key/macos.swift` from
`e3ebfcbde` and use `xcrun swiftc -target arm64-apple-macosx10.15
-parse-as-library -module-name TunnelDeviceKeyProbe -emit-library` to
build `libTunnelDeviceKeyProbe.dylib`. Use the local SDK and a private
module cache. Compile `probe.c` as `probe` with
`xcrun clang -O2 -Wall -Wextra -Werror` and define `PROBE_BRIDGE_PATH`
as the absolute path string to that test artifact. The fixture verifies
the ad hoc signature with `codesign --verify --strict`. Run the same
pinned version-output stack probe with `UPLINK_BRIDGE_PROBE` set to
`none`, `empty-worker`, `main`, and `worker`, and collect loader names in
a separate invocation with `DYLD_PRINT_LIBRARIES=1`.

[Main-thread load](evidence/mesh/framework-startup-stack/deferred-key-bridge/main.jsonl)
[Joined worker load](evidence/mesh/framework-startup-stack/deferred-key-bridge/worker.jsonl)
[Loader result](evidence/mesh/framework-startup-stack/deferred-key-bridge/loader.json)
[Host and executable pins](evidence/mesh/framework-startup-stack/deferred-key-bridge/host.txt)

#### Observe the bridge loader before and after worker join

A [two-barrier control](evidence/mesh/framework-startup-stack/deferred-key-bridge/barriers/probe.c)
samples stack regions after the worker resolves the existing bridge
exports, and again after the main thread joins it. The empty-worker
arm parks and joins at identical barriers. Both use the same
executable and the previously pinned disposable bridge. All six
processes exited successfully and supplied both snapshots.

| Control and barrier | Main stack dirty pages | Worker stack dirty pages | Combined dirty stack KiB |
|---|---:|---:|---:|
| Empty worker parked | 2 | 1 | 48 |
| Bridge worker parked | 2 | 4 | 96 |
| Empty worker joined | 2 | 0 | 32 |
| Bridge worker joined | 2 | 0 | 32 |

All three repetitions agreed. The loading worker still has 64 KiB
of dirty stack after resolving the exports. Joining the worker
removes its mapping. These are observations after the load call
returned and after join. Peak use during the call and subsequent
hardware-key operations were outside the measurement.

Use the same pinned dylib as the preceding section. Compile the
two-barrier C source with the same Clang flags and absolute test
path definition, then run its
[barrier driver](evidence/mesh/framework-startup-stack/deferred-key-bridge/barriers/probe.py)
with the region reader, pinned executable and SHA-256.

A shipped sidecar would also change the release layout. The macOS
signing loop covers the programs enumerated by
`package_release.binaries_for`, and the archive verifier requires the
declared binary set exactly. The tested dylib was an isolated
artifact. A production change would need an explicit sidecar
inventory, signature and portability coverage, and hardware-key
lifecycle verification.

[Barrier samples](evidence/mesh/framework-startup-stack/deferred-key-bridge/barriers/barriers.jsonl)
[Host and binary pins](evidence/mesh/framework-startup-stack/deferred-key-bridge/barriers/host.txt)

#### Test deferred loading in the real exit executable

Build the [disposable exit patch](experiments/exit-deferred-device-key.patch)
on the exact published control revision `e3ebfcbde` with
`git apply --unidiff-zero`. The patch adds an
opt-in build setting, `TUNNEL_DEVICE_KEY_DEFERRED_EXPERIMENT`, for the
absolute path of the unchanged Swift bridge prepared above. The C shim
resolves the same three ABI entry points on a joined loader worker
before forwarding calls. A failed load or symbol lookup reports
`Unavailable`. The bridge file and its ad hoc signature were checked
on the host, and the file stayed in a private fixture directory. The
shim relies on that fixture boundary for artifact identity.

The package's strict focused Clippy and seven socketless device-key
tests passed. The physical hardware-key test remained ignored. The
paired command samples used the same prebuilt control exit on the
same Apple silicon host, with three alternating repetitions per
command. The probes verified successful version output and the
expected `CONFIG_ERROR` from both commands reading intentionally
invalid configuration. No sockets or keys were exercised. The first attempt stopped when the
region reader could not identify a unique main-stack mapping at the
first candidate version sample. The full paired sequence was repeated
with the original pins and all 18 samples validated.

| Command | Control main pages | Candidate main pages | Control total pages | Candidate total pages |
|---|---:|---:|---:|---:|
| `--version` | 4 | 2 | 4 | 2 |
| `config check` | 4 | 2 | 4 | 2 |
| `connect` | 4 | 2 | 6 | 4 |

The exit's main stack touched 32 KiB less in every measured phase.
The connect command retained the same additional runtime stack. A
separate version trace loaded all four selected system frameworks
in the control and none in the candidate.

The authenticated comparison follows below. A production design
would require signed artifact
identity at load time, release and installation integration, and
hardware-key lifecycle coverage.

[Matched stack samples](evidence/mesh/exit-deferred-device-key/cli.jsonl)
[Build, binary and loader evidence](evidence/mesh/exit-deferred-device-key/pins.json)

#### Measure the deferred bridge exit under authenticated load

The [standard matched comparison](evidence/mesh/exit-deferred-device-key/paired.csv)
pairs the exact published `e3ebfcbde` release with experimental exit
`cfc913727` and the same relay and MCP fixture binaries. Both arms
used disposable software credentials, the original TLS and Redis
settings, one worker per process and 512 verified exchanges per
stream. A first attempt stopped because the 64-stream control had
3,692 queued bytes at the settled check with zero replay. It
accepted no sample and deleted that Redis namespace. The full
retry preserved the same resource sampler and assertions. It
verified 393,216 exchanges, deleted all 16 disposable namespaces,
and cleared all 32 process boundary checks.

| Workload | Instructions/exchange | Switches/exchange | Live open heap bytes | Touched stack KiB | Exchanges/s | p99 ms |
|---|---:|---:|---:|---:|---:|---:|
| 32 × 16 KiB | 641,646 → 642,284 | 0.758 → 0.764 | 2,013,536 → 1,942,416 | 240 → 240 | 17,484 → 17,552 | 1.732 → 1.995 |
| 64 × 1 KiB | 177,382 → 177,950 | 0.942 → 0.942 | 2,546,096 → 2,468,416 | 240 → 240 | 29,155 → 29,279 | 2.086 → 2.033 |

Combined live open heap fell in all eight pairs, by 71,120 and
77,680 bytes at the medians. Combined ready heap fell from
1,295,424 to 1,223,152 bytes at both sizes. Median instructions rose
0.10% and 0.32%. Median large-workload p99 rose 15.2%.

Both exits touched 64 KiB at authenticated readiness and with
streams open. The relay held at 176 KiB. The earlier private
configuration FIFO runs before the connect bootstrap handoff.
After authentication, the exit joins its bootstrap thread and
polls the serving task on the main thread. The snapshots show
the same ready and open totals and do not identify when the
candidate touched the additional early stack pages. The candidate
remains experimental.

Reproduce with the [exit CLI build and receipt](evidence/mesh/exit-deferred-device-key/pins.json)
and the pinned binaries below. Run `scripts/auth_resource_pair.py
BASE_BINS CANDIDATE_BINS --pairs 4` under a two-CPU MBX reservation.
Replay `scripts/compare_auth_resources.py` with the paired CSV and
`base candidate --pairs 4 --workers 1 --case 32 16384 512 --case 64 1024 512`.

[Checker output](evidence/mesh/exit-deferred-device-key/comparison.txt)
[Host and aborted first-arm receipt](evidence/mesh/exit-deferred-device-key/paired-host.txt)
[Matched executable and bridge hashes](evidence/mesh/exit-deferred-device-key/paired-binaries.sha256)

#### Check the exit stack before the first TLS response

The [paired startup probe](evidence/mesh/exit-deferred-device-key/pre-tls/exit-pre-tls-stacks.py)
uses the exact authenticated comparison binaries. It stops its own
disposable relay after the listener comes up, starts the exit, and
waits for the exit's established TCP connection to that listener.
The stopped relay cannot respond to the handshake at this barrier.
The fixture resumes the relay in its cleanup scope and follows the
same exit through authenticated readiness and the consumer workload.
The TCP endpoint, credentials, and protection settings are the
ones used by the ordinary local fixture.

All six untimed fixtures verified 6,144 exchanges in total and
deleted their six Redis namespaces. They used 64 streams, 1 KiB
bodies and 16 verified exchanges per stream.

| Exit stack observation | Published | Deferred bridge |
|---|---:|---:|
| Before TLS response, main stack | 64 KiB | 32 KiB |
| Before TLS response, bootstrap stack | 112 KiB | 112 KiB |
| Authenticated ready, total | 64 KiB | 64 KiB |
| Streams open or closed, total | 64 KiB | 64 KiB |

Each pair showed the same values. The deferred exit keeps the
32 KiB main-stack saving through configuration and the first device
TCP connection. The saving is gone at authenticated readiness. The
measurement brackets the transition after the first connection and
before the authenticated-ready sample. It does not isolate the
operation responsible for the additional pages or measure transient
peak use.

With the binary directories pinned as above, invoke the probe with
the repository root, the control directory and the candidate
directory under a two-CPU MBX reservation. Use the standard matched
checker for the four-metric score.

[Phase samples](evidence/mesh/exit-deferred-device-key/pre-tls/rows.jsonl)
[Host and run window](evidence/mesh/exit-deferred-device-key/pre-tls/host.txt)

#### Locate the exit stack increase across the bootstrap handoff

The [handoff probe](evidence/mesh/exit-deferred-device-key/handoff/exit-auth-handoff.py)
holds the exact exit's synthetic ready output in a full pipe after
the relay reports one authenticated device session and both expected
device sockets, with zero consumer streams. The main and bootstrap
stack mappings are both present at the held-output sample. Draining
the pipe validates the complete first ready JSON record. The same
exit then reaches readiness and serves the original authenticated
echo fixture. The CLI sets the ready flag inside the callback before
printing the JSON, while the bootstrap checks that flag after the
poll returns.

| Exit stack observation | Published | Deferred bridge |
|---|---:|---:|
| Authenticated ready output held, main stack | 64 KiB | 32 KiB |
| Authenticated ready output held, bootstrap stack | 192 KiB | 192 KiB |
| Authenticated ready output drained, at ready | 64 KiB | 64 KiB |
| Streams open and after close | 64 KiB | 64 KiB |

The same results appeared in all three pairs. Six untimed fixtures
verified 6,144 exchanges at 64 streams, 1 KiB and 16 exchanges per
stream, then deleted six disposable namespaces. The candidate's
main-stack increase occurs after the held authenticated callback
and by the ready sample on the main runtime. The measurements
do not attribute the additional pages to a particular function.

The [four exit function prologues](evidence/mesh/exit-deferred-device-key/handoff/prologues.txt)
also match in reserved stack size across the two builds. The
connect dispatch reserves 480 bytes, the connect profile poll
reserves 1,184, the supervisor poll reserves 2,672 and its future
constructor reserves 6,512. These are local function reservations
including saved registers. They do not measure cumulative runtime
call depth. The constructor runs during bootstrap already.

To reproduce, invoke the handoff probe with the repository root
and the same pinned control and candidate binary directories under
a two-CPU MBX reservation. The
[prologue extractor](evidence/mesh/exit-deferred-device-key/handoff/extract.py)
takes the two pinned exit executable paths.

[Phase samples](evidence/mesh/exit-deferred-device-key/handoff/rows.jsonl)
[Host and run window](evidence/mesh/exit-deferred-device-key/handoff/host.txt)

### Redesign boundaries for the original fivefold goal

The owner approved transport and startup redesign on January 2, 2027.
The clean `1b1c6975b` Mac control, two existing workloads, verified
payloads and all four checker criteria define acceptance. Both
endpoints retain authorized TLS and tenant and device isolation.
Queue bounds, replay, two steady device sockets and the bounded
rotation overlap still apply.

The first startup target is the exit's steady poll path after the
bootstrap join. The exact handoff sample keeps the candidate's
32 KiB main-stack advantage through the authenticated ready
callback, then loses it on the serving runtime. The disposable
bridge build also shows lower live open heap, independently of its
flat ready and open stack. A follow-up must show a smaller
authenticated stack footprint under the same ordinary scorer,
then qualify both startup and recovery.

The documented macOS release signs and notarizes its enumerated
executables. A shipped bridge would need explicit archive and
installer coverage for a stable artifact, its architecture and its
identity. Apple's hardened runtime validates dynamically loaded
libraries against Apple or the executable's signing team. A
same-team bridge keeps that protection enabled. [Apple library validation documentation](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.disable-library-validation).

The supported unsigned release and source installation also
need a defined trusted artifact path and failure behavior before
a bridge can ship. Candidate qualification must preserve hardware
key policy, signature and key-reference compatibility, existing
credentials, offline startup and recovery. A copy with a valid
ad hoc signature in a private fixture has only loader-test
provenance. Moving the bridge into a signed release changes the
artifact inventory, verification and installation workflows.
[Apple code-signing guide](https://developer.apple.com/library/archive/technotes/tn2206/_index.html).

The transport design must reduce work on the measured relay and
exit while carrying the same authenticated traffic and delivering
the same verified exchanges. The existing protected path's measured
bulk cost motivates a redesign before further tuning small
application allocations. Compare any new path with the pinned
release and the clean baseline using the unchanged checker. Retain
only changes with matched correctness and the applicable workspace
and live acceptance evidence.

#### Compare transport redesign options with the protected path

The current deployment terminates consumer WSS at the relay and
independently authenticates the device data socket with mTLS. A
request and its echo traverse both legs. The measured relay and exit
perform three record opens and three record seals across that
exchange. The relay also enforces the active grant, service identity,
ownership epoch and per-direction rotation fences. A forwarding path
that passes through the protected payload would change the gateway
trust boundary described in the [architecture](architecture.md).
It would need its own protocol and key-distribution design.

The release already selects the macOS arm64 AWS-LC assembly path.
The exact linked bulk loops account for an estimated 257,040
instructions per 16 KiB echo under the observed record shape. The
checked budget is 153,091 for all relay and exit work. Removing a
copy or batching an actor command leaves those record operations in
place. The segmented WebSocket comparison cut large-workload
instructions by 0.47% and increased p99 by 5.8%, with flat stack.
The budget comparison applies to the linked implementation and
record shape.

The provider review found no measured candidate for switching. The
published M2 raw AES-256-GCM results for Graviola 0.4.4 and
aws-lc-rs 1.18.2 favor AWS-LC at 2, 8 and 16 KiB. A raw primitive
benchmark does not establish authenticated relay performance.
Rustls SymCrypt lists Windows and Linux support and leaves QUIC
unsupported. The Verified Garbage provider targets a rustls
development release, while the product pins rustls 0.23.49 and
also uses AWS-LC directly for identity operations.
[Graviola M2 results](https://jbp.io/graviola/)
[Rustls SymCrypt support](https://github.com/microsoft/rustls-symcrypt)
[Verified Garbage provider dependencies](https://docs.rs/rustls-verified-garbage/latest/rustls_verified_garbage/)

The relay actor accepts one command per select turn, while the exit
writer already drains queued frames up to a TLS-record-sized target.
A bounded actor batch of already-ready commands could reduce
scheduler work. It would still need to account for each permit,
sequence assignment and completion at the existing fairness and
rotation boundary. Any such improvement would be evaluated
independently against the checked CPU, switch, heap and stack limits.

#### Separate the handoff from the first serving poll

An [opt-in probe](evidence/mesh/exit-deferred-device-key/handoff-markers/handoff-phase-probe.patch)
pauses just after the bootstrap join and again immediately before the
first main-thread poll of the connected task. The gate uses a private
directory and a bounded release wait. Both builds use the same probe,
the published relay and MCP fixture, and one worker per server. Only
the exit's previously tested deferred bridge differs between arms.

| Exit stack phase | Static bridge | Deferred bridge |
|---|---:|---:|
| After bootstrap join | 64 KiB | 32 KiB |
| Before the first main-thread task poll | 64 KiB | 32 KiB |
| Authenticated ready | 64 KiB | 64 KiB |
| Streams open and after close | 64 KiB | 64 KiB |

All three alternating pairs agreed. Before the first main-thread task
poll, only one stack mapping had dirtied or swapped pages. The ready sample follows the first successful HTTP warm-up request and one
second without consumers. The matching relay
touched 144 KiB at listener startup and 176 KiB in the subsequent
samples. All six runs at 64 streams and 1 KiB verified 6,144 exchanges
and deleted their disposable Redis namespaces.

The deferred exit retains both saved pages through the join and
through entry to the main runtime. The increase occurs between
the first task poll and the ready sample. That interval includes
the supervisor's poll and other runnable Tokio tasks. The markers
themselves use filesystem calls and poll wrapper frames, so these
snapshots supplement the unmodified-binary phase comparisons.

Rebuild the published source at `e3ebfcbde` with the marker patch.
For the second build, apply the deferred bridge patch first and set
the same pinned sidecar build variable described above. Use a locked
release build under MBX with
`-p tunnel-relay -p tunnel-exit-node --bin tunnel-relay --bin tunnel-exit-node --features tunnel-exit-node/handoff-phase-probe`.
Pair each instrumented exit with the same published relay and MCP
fixture. Run the probe with the repository root and those two pinned
binary directories under a two-CPU MBX reservation. The checker score
continues to use the ordinary releases.

[Fixture driver](evidence/mesh/exit-deferred-device-key/handoff-markers/handoff-markers.py)
[Raw samples](evidence/mesh/exit-deferred-device-key/handoff-markers/rows.jsonl)
[Summary](evidence/mesh/exit-deferred-device-key/handoff-markers/summary.csv)
[Build and run pins](evidence/mesh/exit-deferred-device-key/handoff-markers/pins.json)

#### Separate idle runtime startup from the first echo

The [extended marker](evidence/mesh/exit-deferred-device-key/first-poll/handoff-phase-probe-v2.patch)
pauses immediately after the inner connected task returns from its
first main-thread poll. It samples before the wrapper returns to
Tokio's current-thread scheduler. A second observation waits one
second after releasing that marker, verifies that the relay has one
device session, two sockets and zero consumer streams or buffered
bytes, then samples before the first warm-up echo.

| Deferred exit stack phase | Touched stack |
|---|---:|
| After bootstrap join and before the first task poll | 32 KiB |
| Immediately after the first task poll | 48 KiB |
| One second idle, before the warm-up echo | 48 KiB |
| After the warm-up echo, with streams open or closed | 64 KiB |

Three repeated fixtures verified 3,072 exchanges and deleted three
dedicated Redis namespaces. The first page becomes visible during
the connected task's first poll. The second appears after the
pre-warm-up sample and by the ready sample after the HTTP warm-up request.
The paired probes include their own marker frames and the ordinary
release score remains a separate result.

Build the same deferred exit as in the preceding comparison with the
extended marker in place of the original patch. Use the same pinned
relay and MCP fixture. Run the new fixture with the repository and
deferred binary directory under a two-CPU MBX reservation.

[Fixture driver](evidence/mesh/exit-deferred-device-key/first-poll/first-poll.py)
[Raw samples](evidence/mesh/exit-deferred-device-key/first-poll/rows.jsonl)
[Summary](evidence/mesh/exit-deferred-device-key/first-poll/summary.csv)
[Build and run pins](evidence/mesh/exit-deferred-device-key/first-poll/pins.json)

#### Check exit actor placement during the first echo

The [actor trial](evidence/mesh/exit-deferred-device-key/actor-placement/actor-placement.patch)
uses `Box::write` for the exit's session actor state inside the
already boxed Tokio task. The release compiler reserves 17,376
bytes in its linked session poll, up from 12,400 bytes in the pinned
deferred control. The totals include saved registers and the
stack-probe decrements in the [linked prologues](evidence/mesh/exit-deferred-device-key/actor-placement/prologues.txt).

Each of the three reconstructed fixtures matched the deferred
control's phase counts. The exit touched 32 KiB at first poll
entry, 48 KiB after the first poll and during authenticated idle,
and 64 KiB after the warm-up echo, with streams open and after close.
All 3,072 exchanges verified and the three Redis namespaces were
deleted. The trial remains experimental.

Apply the actor placement patch on top of the exact deferred exit
and extended marker used above. Keep the relay and MCP fixture
unchanged. Use the previous fixture driver for the three repeats
and pass both pinned exit executable paths to
[the prologue extractor](evidence/mesh/exit-deferred-device-key/actor-placement/actor-frame.py).

[Raw samples](evidence/mesh/exit-deferred-device-key/actor-placement/rows.jsonl)
[Summary](evidence/mesh/exit-deferred-device-key/actor-placement/summary.csv)
[Build and run pins](evidence/mesh/exit-deferred-device-key/actor-placement/pins.json)

#### Observe stack growth before WebSocket payload traffic

The [warm-up attribution](evidence/mesh/exit-deferred-device-key/warmup-attribution/warmup-attribution.py)
uses the same instrumented deferred exit, relay, TLS authentication
and echo workload in both arms. The diagnostic WebSocket-only arm
verifies the idle topology and skips the HTTP readiness request.
Both arms sample after the WebSocket upgrades and before the first
WebSocket application payload.

| Exit stack phase | HTTP warm-up arm | WebSocket-only arm |
|---|---:|---:|
| Authenticated idle | 48 KiB | 48 KiB |
| After the HTTP warm-up | 64 KiB | |
| After WebSocket upgrades | 64 KiB | 64 KiB |
| Streams open and after close | 64 KiB | 64 KiB |

All three alternating pairs agreed. All 6,144 application exchanges
verified and all six Redis namespaces were deleted. WebSocket
upgrades alone were sufficient to touch the additional page.
The standard benchmark keeps its original HTTP warm-up.

Run the attribution driver with the repository and the pinned
deferred binary directory from the first-poll probe under a two-CPU
MBX reservation.

[Raw samples](evidence/mesh/exit-deferred-device-key/warmup-attribution/rows.jsonl)
[Summary](evidence/mesh/exit-deferred-device-key/warmup-attribution/summary.csv)
[Run pins](evidence/mesh/exit-deferred-device-key/warmup-attribution/pins.json)

#### Test the exit supervisor's completed connect future lifetime

The [supervisor trial](evidence/mesh/exit-deferred-device-key/supervisor-placement/supervisor-placement.patch)
constructs the attempt in a separate non-inlined function, pins it
in a box, and drops it once connect succeeds before awaiting the
persistent session watch. The successful, interrupted and bounded
unwind branches keep their existing order.

Three probes verified 3,072 exchanges and deleted three namespaces.
The variant touched 32 KiB on both sides of the first serving poll,
48 KiB before the warm-up request, and 64 KiB at ready, open and
closed. The [deferred control](#separate-idle-runtime-startup-from-the-first-echo)
already touched 48 KiB when the first poll returned. Both return to
the same 48 KiB before warm-up. The trial changes where the first
page is observed and leaves the later footprint unchanged.

The linked session supervisor poll reserves 6,272 bytes in the
trial and 5,392 in the control. The
[linked prologues](evidence/mesh/exit-deferred-device-key/supervisor-placement/prologues.txt)
include the saved registers and stack-probe decrements. The trial
remains experimental.

Apply the supervisor patch over the same deferred exit and extended
marker, and repeat the first-poll fixture with identical relay and
MCP fixture pins. Pass both pinned exit executables to the
[prologue extractor](evidence/mesh/exit-deferred-device-key/supervisor-placement/supervisor-frame.py).

[Raw samples](evidence/mesh/exit-deferred-device-key/supervisor-placement/rows.jsonl)
[Summary](evidence/mesh/exit-deferred-device-key/supervisor-placement/summary.csv)
[Build and run pins](evidence/mesh/exit-deferred-device-key/supervisor-placement/pins.json)

#### Poll relay TLS handshakes in their own runtime task

The [relay trial](evidence/mesh/relay-tls-task-stack/relay-tls-task-stack.patch)
moves the admitted socket and its permit into a Tokio child task
during TLS. The parent regains the still-held permit with the
authenticated stream. Cancellation and timeout abort and join
the child. The one-worker runtime runs the handshake on the same
thread after the connection handler's parent poll unwinds.

| Relay stack phase | Published release | TLS task trial |
|---|---:|---:|
| Listening | 144 KiB | 144 KiB |
| Verified public TLS before the exit attaches | 176 KiB | 144 KiB |
| Verified device TLS before the exit attaches | 176 KiB | 144 KiB |
| Authenticated ready, open and closed | 176 KiB | 144 KiB |

The six fixtures exercised the ordinary listener order and each
isolated TLS listener before an exit attached. They verified 6,144
exchanges, returned to zero streams, and deleted six Redis
namespaces. The pinned exit stayed at 64 KiB throughout the
authenticated phases, giving a combined 208 KiB after the trial's
handshake. These phase probes ran outside a scored interval.

The [focused qualification](evidence/mesh/relay-tls-task-stack/focused-qualification.txt)
passed formatting and seven refusal and permit tests, including
successful transfer and release after cancellation and timeout.
The [test patch](evidence/mesh/relay-tls-task-stack/relay-tls-task-stack-with-tests.patch)
includes those checks. The existing paired scorer and full
workspace and live gates are pending.

Apply the trial to exact `e3ebfcbde`, build the locked relay and exit
release packages, and use the original pinned exit and MCP fixture
on both arms. Run
[the phase driver](evidence/mesh/relay-tls-task-stack/relay-tls-phases.py)
with the repository, published binary directory and candidate
directory under a two-CPU MBX reservation.

[Raw samples](evidence/mesh/relay-tls-task-stack/rows.jsonl)
[Summary](evidence/mesh/relay-tls-task-stack/summary.csv)
[Build and run pins](evidence/mesh/relay-tls-task-stack/pins.json)
