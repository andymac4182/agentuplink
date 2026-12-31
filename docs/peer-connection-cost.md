# HTTP/3 peer connection cost

In the [two Linux trials of the revised header decoder](benchmarks/peer-headers-20261230/README.md#restoring-ordinary-request-growth),
20,000 live connections delivered at least **11,825 verified 1 KiB
echoes per second** across twelve 60-second windows. Each trial ran
all six orders of three builds. At 12,000 offers/s the revised build
used 111.70–116.77 µs of CPU per reply and about 120 KiB idle or
134 KiB active RSS per pair, including both ends. Median p99 latency
was 2.707 ms on one runner and 3.067 ms on the other. The uncapped
comparison explains why the decoder keeps ordinary request vector
growth. For the authenticated exit workload, see
[relay capacity](relay-capacity.md#five-minutes-at-40000-offers-per-second).

Use the ignored `connection_cost` test to measure an authenticated client and
server together on one host. Both share a two-worker Tokio runtime. Each side
uses one UDP endpoint. A different synthetic DNS name per link prevents pool
reuse across links. The test checks the server connection count before and
after idle and after the last response. Each link completes a warmup and
then runs one request at a time, validating every byte of a 1 KiB echo.

For the cost of decoding cluster records above HTTP/3, see the
[allocation and timing trials](benchmarks/peer-receive-20261230/README.md).
The raw peer echo test in this document bypasses the cluster decoder.

The [pooled link probes](benchmarks/pool-20261230/README.md) measure
checkout, retirement and idle eviction separately. Holding 20,000 leases
saved 8.09 MiB of requested heap and removed 320,000 periodic checks over
four simulated minutes. The final release wakes the eviction tasks, so
dropping all leases at once took more time. In the separate
[20,000-link Linux trial](benchmarks/pool-20261230/README.md#http3-traffic-at-20000-links),
the updated build delivered at least 11,400 verified replies in every
second. CPU per echo at 12,000 offers/s fell by 3.39% and active RSS by
0.24% using median changes within each of six orders.

## Reproduce on macOS

Build the same test fixture on both revisions. Keep the resulting executables
under distinct names outside the build tree. Cargo reports their paths in its
JSON output.

```sh
cargo build --release --locked -p tunnel-transport --features http3 --test peer_stalls \
  --message-format=json | python3 -c '
import json, sys
for item in map(json.loads, sys.stdin):
    if item.get("executable") and item["target"]["name"] == "peer_stalls":
        print(item["executable"])'
python3 scripts/peer-connection-cost.py /path/to/before /path/to/after > runs.jsonl
```

Each repetition reverses binary order. Each process warms either one link
or 128, idles for 12 seconds, then runs at least 10,000 total exchanges and
at least 500 per link. The sampler reads Darwin's `proc_pid_rusage`
every 50 ms. For each phase subtract the median one-link footprint from the
median 128-link footprint in the same repetition and divide by 127. This
estimates incremental physical footprint in KiB per pair, including both ends
and allocator retention. It excludes kernel socket buffers. The sampler
also records RSS, which varies with page residency under memory pressure. Active RSS includes the workload tasks and their input buffers.

CPU cores are the change in process CPU seconds divided by sampled wall
seconds. CPU per echo uses that rate and the test's measured throughput.
CPU time includes user and system ticks converted with the Mach timebase. Use longer idle periods for timer studies. The active
phase includes task creation and completion. Handshakes are outside both
phases. Do not extrapolate these results to a relay fleet, WAN, a mounted
filesystem or a full exit session.

## Paired comparisons on Linux

Use the same release fixtures, alternating order and one-link controls
as on macOS. This also works with the mount-rs 9P
`protocol_integration` executable. Keep the workload identical across
both binaries. The 9P fixture requests the root attributes and the peer
fixture echoes 1 KiB. Each uses two Tokio workers.

```sh
python3 -IB scripts/peer-connection-cost.py --links 128 --rounds 2000 --repeats 4 \
  /path/to/before /path/to/after > paired.jsonl
python3 -IB scripts/peer_cost_summary.py < paired.jsonl
```

Linux uses process ticks and resident pages from `/proc/<pid>/stat`.
The report labels the incremental memory values as RSS. Small or idle
CPU deltas can fall below tick resolution. Compare within one OS and
one host. The reporter rejects a mixture of RSS and physical footprint,
failed runs, mismatched workload sizes and changes in the worker setting
or idle interval. It still accepts the original macOS footprint files.
For each metric the paired percentage summarizes changes within each
repetition, so it can differ from a ratio of the two medians. Capacity
runs measure the whole process, with no one-link subtraction.

## Local results on 29 December 2026

Compared the transport at `3da05ece` with the code in `a2f68f41` on
macOS arm64, Rust 1.100.1. Both used the same fixture. Two intervening
commits changed other packages and documentation. The measured runs
used `--rounds 200 --idle 12 --repeats 3`, giving 25,600 responses at
128 links. The [samples](peer-connection-cost.csv) are in execution order.

| Metric | Before | After |
| --- | ---: | ---: |
| Idle KiB per pair | 204.47 | 178.02 |
| Active KiB per pair | 262.80 | 194.90 |
| Idle CPU µs per second per pair | 69.44 | 76.74 |
| CPU µs per echo at 128 links | 102.34 | 94.61 |
| Echoes per second at 128 links | 4,671 | 4,214 |

Each row shows the median of three runs. Idle CPU divides total process
CPU by 128 and includes the runtime. Other builds shared the machine.
Physical footprint fell in all three comparisons, by 13% at idle and
26% under load at the median. Idle CPU ranges overlapped and throughput
varied from 2,008 to 4,735 echoes/s before and 4,104 to 5,171 afterwards.
These runs do not establish a throughput or idle CPU improvement.

The new Quinn maps grow on remote stream use, including gaps implied by
higher IDs. They can retain capacity after bursts. H3 stores only the
two QPACK receive halves after setup and avoids a boxed waiter on a
ready stream open. The client takes the driver and pin watcher together
at shutdown, adapting mount-rs's ownership model so no queue or supervisor
task is needed while serving. The first shutdown starts a join that
survives cancellation. Later calls return immediately.

A [second series](peer-active.csv) alternated six pairs of 128-link
processes with 250 echoes per link and one second idle. Each variant
won three throughput comparisons. Median paired throughput change was
−6.7% and paired CPU time per echo changed by +0.8%. The control ranged
from 2,636 to 24,470 echoes/s. Repeat on a dedicated host before using
these figures for a capacity decision.

## Local verification

On macOS arm64 with Rust 1.100.1 and a private Cargo target, the peer
changes at `a2f68f41` passed `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings` and
`cargo test --workspace --locked` (6,510 passed and 416 ignored).
Clippy started with the proof changes through `0b7920a0`. The test run
included the later mesh manifest and documentation updates through
`6220cb94`. Test and development builds used `CARGO_PROFILE_DEV_DEBUG=0`
and the workspace run disabled incremental compilation.

The standalone Quinn tests passed 349 cases with four ignored. The H3
library suite passed 271, including the Quinn adapter credit test. Mount-rs
tested the same pinned Agent Uplink sources with its 0.11.18 Quinn port.
Its focused HTTP/3, 9P, cluster, remote, service and cache run passed 612
cases with 49 ignored. These counts exclude hosted checks and later changes
to main. Linux fleet, cross-host and dedicated throughput runs remain open.

## Throughput follow-up on 29 December 2026

H3 now keeps the first receive chunk inline, reuses parsed URI parts,
skips regular header storage for status-only responses and counts senders
inside the shared state. The [six rounds](peer-throughput.csv) used Rust
1.100.1 and the same release fixture on macOS arm64. Each round used a
different order of three processes, one at a time. The two projects
alternated which ran its round first.

| Variant | Source | Median echoes/s | Median CPU µs/echo |
| --- | --- | ---: | ---: |
| pre | `bae41616` with the earlier transport sources below | 6,787 | 91.36 |
| old | `bae41616` including the memory changes | 9,583 | 81.79 |
| new | `e03a7b3d` | 24,330 | 63.24 |

For the pre-memory control, start at `bae41616` and replace just the Rust
files changed by `a2f68f41` under `vendor` and `crates/tunnel-transport/src`
with their versions from its parent `ecf7a4ba`. Keep the fixture, manifests
and lockfile fixed. Rebuild each variant and retain separate executables.

```sh
python3 scripts/peer-connection-cost.py --three-way --links 128 \
  --rounds 250 --idle 1 /path/to/pre /path/to/old /path/to/new
```

Each process completed 32,000 checked 1 KiB echoes. Compared with `old`,
`new` won all six rounds for throughput and CPU. The medians of the
within-round changes were +47.4% throughput and −11.8% CPU per echo.
Against `pre`, it won five rounds for both metrics. Median paired
process footprint fell 12.7% idle and 25.2% active against `pre`.
These samples report total KiB for 128 links without subtracting a
single-link control. The one-second idle window excludes long timer cycles.

The control with the memory changes ranged from 3,813 to 28,386 echoes/s
on this busy host. Its fastest run beat five of the six new runs. The
paired results justify keeping the changes for this workload, but the
size of any throughput gain needs confirmation on a dedicated host.

### Follow-up verification

The standalone H3 library suite passed 273 tests with the lockfile at
`e03a7b3d`. Formatting and strict locked workspace Clippy passed at
`1d2474d8`. The first workspace test run timed out in the full-connection
carrier test. The same executable passed that test in isolation.

After integrating the dependency refresh, `cargo test --workspace --locked
--no-fail-fast` with three test threads at `219b42ef` passed 6,526 tests
including the full-connection case, ignored 416 and failed one sealed app
welcome check. The complete sealed library test executable passed all 78
tests on a serial rerun with unchanged timeouts. These results cover
local macOS tests. The full suite did not pass in one uninterrupted run.

At `4b85e642` the peer liveness suite passed 16 with three ignored.
The carrier suite passed 42 of 43 with two test threads. The HTTP/1 case
of `a_request_given_up_while_it_waits_never_runs` saw one handler invocation
instead of zero. The same binary passed all 43 serially. The cause of the
intermittent cancellation failure remains open. No deadlines changed.

### Stabilizing the follow-up tests

The checks in `c4256d02` now distinguish progress from total runtime.
The full-connection test gives each exchange ten seconds and verifies
all 1,600 echoed bodies per carrier. The cancellation test sends an echo
on the live sibling before releasing the held slot and waits for terminal
stream counters before asserting zero handler calls. This replaces two
fixed sleeps. It exercises cancellation on a working link and makes no
guarantee about delivery of a reset across network loss.

For the two idle welcome checks a test-only barrier separates invite
processing from the three-second client wakeup deadline. The transport
and sealed app changes are confined to test builds. With four test
threads the 43 carrier tests, 118 transport unit tests and 78 sealed
unit tests passed. After the mutual TLS merge at `4c0bbfc4`, all 80
sealed unit tests passed. Both carrier cases and both idle wakeup cases
also passed six more paired runs each on macOS. Strict all-target Clippy passed for both crates.

## Static HTTP 200 response on 30 December 2026

A bare 200 response has a three-byte static field section. Commit
`7812c36e` reuses it instead of allocating a 256-byte encoding buffer and
building a vector of decoded fields. Other blocks use the regular codec.
Both ends check the 42-byte decoded size. The standalone H3 suite passed
274 tests, including a comparison with the general encoder and decoder
at the size limit and one byte below.

[Four alternating pairs](peer-static-response.csv) compare the H3 code
at `c5eb7539` and `7812c36e` with the same peer test fixture and Rust
1.100.1 on a shared Apple Silicon Mac. Run the sampler with
`--repeats 4 --idle 3 --links 128 --rounds 250`. Each binary ran one
and 128 connections in fresh processes. Subtract each one-link footprint
from the corresponding 128-link measurement and divide by 127. These
numbers include both peers. Three idle seconds cannot measure keepalives.

| Median | Before | After |
| --- | ---: | ---: |
| Idle KiB per pair | 169.95 | 172.38 |
| Active KiB per pair | 194.87 | 195.21 |
| CPU µs per echo at 128 links | 65.00 | 66.31 |
| Echoes/s at 128 links | 20,780 | 19,776 |

The median within-pair rate change was +11.2%, while the median CPU
change was +1.9%. Host scheduling varied widely. The lower after median
rate and higher paired change illustrate why these runs cannot establish
an end-to-end speedup. The direct benefit is avoiding temporary storage
on the status-only path. Later HTTP/2 integration was outside this sample.

The locked workspace suite at `1d56d113` passed 6,553 tests with 417
ignored. This included the HTTP/2 integration, the progress-based stall
watchdog, and the real-time measurement test. The later merge retained
the equivalent upstream provisioning fixture from `e387a08d`.

## Isolating the static response on 30 December 2026

The [codec probe](peer-codec-probe.rs) models only the server and client
header work at `248b7024`. It uses the vendored H3 header and QPACK APIs
for the control and mirrors the three-byte shortcut for the candidate.
It consumes the encoded bytes across an optimization barrier. This does
not exercise QUIC, a socket, or the stream state machines.

To reproduce, copy the probe to `src/bin/peer_codec.rs` in a standalone
copy of `vendor/h3`. Add the following target to its Cargo.toml.

```toml
[[bin]]
name = "peer_codec"
path = "src/bin/peer_codec.rs"
```

Build with `cargo build --locked --release --bin peer_codec --features
i-implement-a-third-party-backend-and-opt-into-breaking-changes`. Run the
binary directly with argument `control` or `static`. Alternate
the order across eight pairs. Divide each child process's user plus system
CPU time by five million responses. The [measurements](peer-codec-cpu.csv)
used rustc 1.100.1 with `-O` linked against the locked release library.
Median CPU cost was 166.83 ns for the control and 12.16 ns with static
headers. A difference of 0.155 µs is small relative to the cost of a
full echo. This test alone cannot predict throughput.

### Authenticated connection comparison

Build the two release test binaries as above at `248b7024`. For the
control only, revert the changes from `7812c36e` under `vendor/h3/src`.
Leave the rest of the source, the fixture and the lockfile identical.
Use the two-binary mode of the macOS sampler.

```sh
python3 scripts/peer-connection-cost.py --idle 12 --links 128 --rounds 500 \
  --repeats 6 /path/to/control /path/to/static > paired.jsonl
python3 scripts/peer_cost_summary.py < paired.jsonl
```

The summary treats the first binary as the control and checks the order,
link counts and operation counts in each four-process pair. It subtracts
the matching one-link process for footprint and idle CPU before dividing
by 127. Negative idle differences can arise from noise and are retained.
Relative changes are omitted for metrics with nonpositive observations.
The last three counts compare the candidate value with the control in
each pair. Lower is better for cost, higher for throughput.

[Six alternating pairs](peer-static-paired.jsonl) on the shared Apple
Silicon Mac used 10,000 echoes at one link and 64,000 at 128. Twelve
idle seconds span two default five-second keepalive intervals. Both
binaries used the same Rust 1.100.1 toolchain. To reproduce the table,
feed the linked JSON lines directly into the summary script.

| Metric | Control median | Static median | Median paired change |
| --- | ---: | ---: | ---: |
| Idle KiB/link | 171.91 | 172.98 | −0.25% |
| Active KiB/link | 191.69 | 192.19 | +0.13% |
| Idle CPU µs/s/link | 36.32 | 36.84 | +10.11% |
| Active CPU µs/echo | 55.19 | 54.12 | −0.89% |
| Echoes/s | 32,256 | 32,700 | −3.24% |

The shortcut won three of six throughput pairs. The median of paired
ratios and the ratio of medians point in different directions. The idle
CPU samples also varied, even though no responses were sent during idle.

[Eight more alternating pairs](peer-static-active.csv) used only 128 links,
one second idle and 1,000 echoes per link. Call the sampler's `measure`
function with `(binary, 128, 1000, 1)` for each process. Median throughput
was 37,021 and 39,085 echoes/s respectively. The median paired change was
−2.46%, with four wins each. CPU per echo was 50.43 and 50.65 µs, with a
paired change of +2.60%. Neither run resolves an end-to-end throughput
difference on this host. The isolated codec savings do not justify a
fleet capacity change.

## Sustained 20,000-connection transport test

The [Linux repeat at `38e7b9882`](https://github.com/andymac4182/agentuplink/actions/runs/52972974080)
verified 719,980 responses over 60 seconds. All 20,000 links replied,
and the slowest second recorded 11,847 verified responses. There were
zero errors, three unsent offers and 17 replies after the window.
Scheduled-to-response p50 was 1.137 ms and p99 was 4.158 ms. Process
RSS per pair was 120.12 KiB idle and 133.66 KiB active. CPU per pair
per second was 15.14 µs idle and 54.68 µs active. Active CPU cost was
91.13 µs per verified reply. Both endpoints and the load driver ran
on the same host.

The [Linux repeat at `6c7c4d410`](https://github.com/andymac4182/agentuplink/actions/runs/52980140586)
verified 719,994 responses over 60 seconds with all 20,000 links
replying. The average was 11,999.90 verified responses per second and
the slowest second reached 11,835. Six offers were unsent. The run
recorded zero errors and zero replies after the window. Scheduled-to-response
latency was 1.107 ms at p50 and 2.834 ms at p99.

| Per-pair cost | Idle | Active |
| --- | ---: | ---: |
| Process RSS (KiB) | 120.14 | 133.65 |
| Process CPU (µs per second) | 13.82 | 50.15 |

The active process used 83.58 µs of CPU per verified reply. These are
single-run values from the hosted Linux runner using four Tokio workers,
with both endpoints and the load driver on the same host. The
[archived per-second counts and costs](benchmarks/peer-capacity-6c7c4d410.jsonl)
were verified against the hosted test log and cost artifact. The peer-fleet
workflow now verifies these fields and includes them in its JSONL report.

The [hosted repeat at `e7bd03447`](https://github.com/andymac4182/agentuplink/actions/runs/52992585128)
produced the [verified JSONL record](benchmarks/peer-capacity-e7bd03447.jsonl).
All 20,000 peers replied. The 60-second window counted 719,985 verified replies,
with a minimum of 11,981 in one second. There were 15 unsent offers, zero errors
and zero replies after the window. Scheduled-to-response p50 was 1.103 ms and
p99 was 2.872 ms. Idle and active RSS were 120.14 and 133.71 KiB per pair.
Idle and active CPU were 14.18 and 50.71 µs per pair per second, and active
CPU cost was 84.52 µs per verified reply.

The ignored `sustained_peer_capacity` test keeps one authenticated
HTTP/3 connection per destination and rotates 1 KiB echoes through all
of them. The client and server share the process. This isolates the
transport from the [full relay workload](relay-capacity.md#single-host-20000-exit-and-10000-rps-test).
The server must keep the same population with no replacements. All
links must return a verified echo during the measurement. Each of 60
whole seconds must reach at least 10,000 successful responses.

```sh
TOKIO_WORKER_THREADS=4 cargo test --release --locked -p tunnel-transport --features http3 \
  --test peer_stalls -- --exact sustained_peer_capacity --ignored --nocapture
```

Defaults are 20,000 links, 8 concurrent dials, 12 idle seconds, 5 warmup
seconds, 11,000 offers/s and up to 256 outstanding calls. For a short
functional rehearsal set `PEER_LINKS=64 PEER_RPS=1200 PEER_MIN_RPS=1000
PEER_SECONDS=3 PEER_WARMUP_SECONDS=1 PEER_IDLE_SECONDS=1`. Use the full
defaults for a capacity result. The latency clock starts at each
scheduled offer. The report separates unsent requests and responses
that finished after the measurement.

On Linux and macOS the executable path printed by Cargo's `--no-run` can instead
be passed to `python3 -I -B scripts/peer-connection-cost.py --capacity
peer /path/to/peer_stalls`. The sampler excludes setup, warmup and drain.
It reports process-wide costs including both endpoints. At a fixed
population, per-pair numbers divide those totals by the link count.
The `--capacity 9p` variant runs the corresponding mount-rs
`protocol_integration` executable.

The manual **HTTP load test** workflow also provides a `peer-fleet`
suite. It offers 12,000 requests/s with four Tokio workers. Check the
per-second completion log and the `peer-fleet.jsonl` artifact together.
The threshold remains 10,000 verified responses in every full second.

### Compare peer admission at 20,000 links

Select `peer-revisions` in the **HTTP load test** workflow. It builds two
baselines and the selected commit before starting any measurements.
With `peer_baseline=initial` or `partitioned`, the first build is the
original transport (`a2f0d530c`). The second is the initial admission
implementation (`2a40311b3`) or the partitioned version (`a786da414`).
With `peer_baseline=certificates`, the first two builds are the transport
before (`976316506`) and after (`b889d36aa`) shortening the certificate
chain sent by each peer.
To run locally, pass the first two clean checkout paths from the third
checkout on a Linux host with enough RAM for both endpoints.

```sh
python3 -IB scripts/peer_event_cost.py --revisions "$BEFORE" "$ADMISSION" > peer.jsonl
python3 -IB scripts/peer_cost_summary.py --revisions < peer.jsonl
```

The driver checks that all three use the same compiler pin and load
generator. Each of the six possible orders gets three fresh processes.
Each process dials eight connections at a time, checks every link,
observes 12 idle seconds, warms up for five seconds and offers 12,000
requests/s for 60 seconds. The setup time includes the initial echo
on each link. Compare revisions within each order to limit time drift.

Choose `headers` to compare the previous HTTP/3 decoder at `795c86c7c`,
the smaller regular-header maps at `f61f48108` and the current decoder
including the QPACK allocation changes. The requests and replies are
the same in all three revisions.

The `certificates`, `pool` and `headers` comparisons also pass
`--saturation peer-saturation.jsonl` to the driver. After the capacity
test passes, the driver reuses the three executables for all six orders
of the uncapped `connection_cost` test. Each fresh process uses two
workers, 256 links, six idle seconds and 500 echoes per link. The
separate file records the revision, executable hash, position, memory
and CPU costs, and uncapped rate. This measures throughput changes that
the fixed offer can hide. Only the 20,000-link runs qualify a host.
Use the two files together so the report can match the executable names,
digests and revisions in all 18 positions before printing either table.
Memory here is process RSS for both endpoints, including fixed costs.

```sh
python3 -IB scripts/peer_cost_summary.py --revisions peer-saturation.jsonl < peer-fleet.jsonl
```

The standalone `--saturation` mode can read an older uncapped file by itself.
It cannot establish that the same binaries handled a separate fixed-rate run.

A setup timeout can leave no request samples. The driver records an
`incomplete` row with its position, revision, sampler exit code and last
reported connection count if available. It finishes the remaining
positions and exits unsuccessfully. A complete comparison requires 18
passing rows, all 20,000 links answering in each window and at least
10,000 replies in every second. Keep all failed attempts in the record.

#### Admission results on 30 December 2026 UTC

The [first attempt](https://github.com/andymac4182/agentuplink/actions/runs/52692887677/job/163073644700)
completed the original control. Setup of the first admission version
then timed out after the 15,000-link progress marker. The candidate
had not run. The [fresh comparison](https://github.com/andymac4182/agentuplink/actions/runs/52692887677/job/163078671988)
completed every order on one Linux runner with four Tokio workers.
[All 18 samples](benchmarks/peer-revisions-20261230.jsonl) include the
executable hashes and one-second reply counts.

| Revision | Verified in 360 s | Slowest second | Unsent | After cutoff | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original, `a2f0d530c` | 4,319,940 | 11,699 | 51 | 9 | 0 |
| Initial admission, `2a40311b3` | 4,319,908 | 11,977 | 59 | 33 | 0 |
| Partitioned directory, `a786da414` | 4,319,921 | 11,972 | 22 | 57 | 0 |

The first three columns show medians across six runs. The last two
show the median of the six percentage changes between the partitioned
directory and each control in the same group. CPU and RSS cover
both endpoints in one process. Each endpoint uses one test identity.

| Metric | Original | Initial | Partitioned | vs original | vs initial |
| --- | ---: | ---: | ---: | ---: | ---: |
| All 20,000 links ready (s) | 14.236 | 39.552 | 14.430 | +1.18% | −63.44% |
| Idle RSS per pair (KiB) | 144.45 | 153.45 | 145.07 | +0.44% | −5.47% |
| Active RSS per pair (KiB) | 154.67 | 155.39 | 155.20 | +0.35% | −0.13% |
| Idle CPU per pair per second (µs) | 17.76 | 15.10 | 18.03 | +1.63% | +19.42% |
| Active CPU per pair per second (µs) | 64.34 | 67.24 | 66.34 | +3.35% | −1.09% |
| CPU per verified reply (µs) | 107.23 | 112.07 | 110.57 | +3.35% | −1.10% |
| Scheduled latency p50 (µs) | 1,203.5 | 1,242 | 1,219.5 | +1.59% | −1.14% |
| Scheduled latency p99 (µs) | 2,552.5 | 2,629.5 | 2,589 | +3.10% | −1.01% |

The initial directory copied every key at each insertion. The new
index copies one bucket and shares the others while enforcing one
limit across all keys. Setup improved in all six groups. Idle CPU rose
in all six versus initial admission. The short idle sample follows a
different elapsed setup time for each revision. It does not establish
a steady-state change in keepalive cost. The first [separate candidate
run](https://github.com/andymac4182/agentuplink/actions/runs/52694431309/job/163078730117)
also met the floor with a minimum of 11,975 replies/s.

To check the archive or isolate registration from network setup, run

```sh
python3 -IB scripts/peer_cost_summary.py --revisions < docs/benchmarks/peer-revisions-20261230.jsonl
cargo test --release --locked -p mesh-transport --lib measure_twenty_thousand_live_peer_scopes \
  -- --ignored --nocapture --test-threads=1
```

#### Waiting and stream ownership on Apple silicon

The counter now creates its wait list on the first blocked reservation.
After registering for notifications it rechecks capacity with a zero
add on the same atomic counter. That orders registration against a
concurrent release. Once a resource has had a waiter it retains the list
and broadcasts on subsequent releases. Inline peer state fell from 296
to 200 bytes before any of the four resources needed a wait list.
This size excludes heap allocations.

The stream's two body directions already agree on which finishes last.
That direction now returns the peer and global active-stream charge and
the local slot. The sender and receiver no longer need a separate
`Arc<AdmissionReservation>`. A retained chunk still holds its byte
charge after the stream ends. Each lease remains 24 bytes here.

The [raw pairs](benchmarks/peer-admission-20261230.csv) used release
builds with Rust 1.100.1 on macOS arm64. Each process cycled ten times
over 20,000 live peer scopes. The table gives median milliseconds for
200,000 operations, excluding setup. Order alternated in successive
pairs. The change is the median within-pair percentage difference.

| Operation | Before (ms) | After (ms) | Change | Faster pairs |
| --- | ---: | ---: | ---: | ---: |
| Stream reservation and shared byte handle | 9.079 | 4.087 | −54.32% | 16/16 |
| Charge and release 1 KiB | 8.058 | 3.613 | −55.34% | 16/16 |
| Open and drop both stream directions | 25.156 | 20.292 | −19.40% | 23/24 |
| Same with one 1 KiB received chunk | 47.784 | 40.536 | −15.26% | 23/24 |

The `charges` rows compare `26a04a978` (with an explicit drop of the
benchmark token) to `cfb031f56`. The `lease` rows compare `3b154464d` to
the implementation in `9da616f05`. In each pair, `old_us` and `new_us`
time the first operation, and the body columns time the second.
The SHA-256 columns identify the local test executables. These
measurements exclude sockets, TLS, the relay and the catalog.

```sh
cargo test --release --locked -p mesh-transport --lib measure_admitted_stream_pairs \
  -- --ignored --nocapture --test-threads=1
```

#### Waiting and stream ownership on Linux

The [second comparison](https://github.com/andymac4182/agentuplink/actions/runs/52702950902/job/163106515742)
used `peer_baseline=partitioned` and four workers. All
[18 windows](benchmarks/peer-optimized-20261230.jsonl) passed. Each
held 20,000 authenticated HTTP/3 links, with one TLS identity on each
side. The counts exclude late replies. These are loopback 1 KiB echoes
and measure both endpoints in the same process.

| Revision | Verified in 360 s | Slowest second | Unsent | After cutoff | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Original, `a2f0d530c` | 4,319,922 | 11,923 | 37 | 41 | 0 |
| Partitioned, `a786da414` | 4,319,929 | 11,749 | 41 | 30 | 0 |
| Lazy wait lists and shared stream lifetime, `15a9b1ae7` | 4,319,907 | 11,743 | 19 | 74 | 0 |

The first three columns are medians of six measurements. The last two
are medians of the percentage changes within each order. Each control
was rebuilt and measured again on this runner.

| Metric | Original | Partitioned | `15a9b1ae7` | vs original | vs partitioned |
| --- | ---: | ---: | ---: | ---: | ---: |
| All 20,000 links ready (s) | 13.902 | 14.219 | 13.896 | +0.38% | −1.14% |
| Idle RSS per pair (KiB) | 144.17 | 144.85 | 144.65 | +0.36% | −0.08% |
| Active RSS per pair (KiB) | 154.68 | 155.14 | 155.08 | +0.27% | −0.03% |
| Idle CPU per pair per second (µs) | 17.12 | 16.68 | 17.30 | +0.32% | +3.52% |
| Active CPU per pair per second (µs) | 64.57 | 66.51 | 65.99 | +2.05% | −0.14% |
| CPU per verified reply (µs) | 107.61 | 110.85 | 109.99 | +2.05% | −0.15% |
| Scheduled latency p50 (µs) | 1,203 | 1,211.5 | 1,228.5 | +1.92% | +1.25% |
| Scheduled latency p99 (µs) | 2,508 | 2,527.5 | 2,559 | +2.25% | +1.17% |

Idle RSS fell in all six pairs against the partitioned version. CPU
per reply fell in three pairs and rose in three. The isolated savings
above had little effect on end-to-end CPU at this rate. The original
transport lacked shared admission limits and used less CPU in every
pair. The timings also include other changes between the listed commits.

```sh
python3 -IB scripts/peer_cost_summary.py --revisions < docs/benchmarks/peer-optimized-20261230.jsonl
```

#### Peer certificates and waiting for a stream, 30 December 2026 UTC

The direct and rotating peer configurations now omit a certificate after
the leaf if its own key verifies its signature. A matching issuer name
alone is insufficient. Configuration still validates the input, and the
trust store, peer role, pin checks and rollover rules are unchanged.
This reduces the chain transmitted and retained at each end. Results
depend on which issuers the configured chain includes.

The [first Linux run](https://github.com/andymac4182/agentuplink/actions/runs/52715450285/job/163147804397)
built three releases on one four-vCPU runner. `976316506` supplied the
original chain. `b889d36aa` omitted the redundant roots. `10f00a415`
also skipped registering stop listeners on an immediate shared stream
grant. Blocked grants still observe HTTP/2 and HTTP/3 GOAWAY. Other
changes between the last two builds include planned shutdown handling.

The [20,000-link samples](benchmarks/peer-chain-linux-20261230.jsonl)
cover all six build orders, with fresh processes, four Tokio workers,
eight dials at a time, 12 idle seconds and five warmup seconds. Each
60-second window offered 12,000 1 KiB echoes/s across 256 request slots.
Memory and CPU cover both ends of a connection. Values are medians.
The last column uses the median of the six matched changes, so it can
differ from the change between column medians.

| Per run or connection pair | Original | Shorter chain | `10f00a415` | Paired change vs original |
| --- | ---: | ---: | ---: | ---: |
| All links ready (s) | 10.193 | 9.502 | 9.471 | −7.24% |
| Idle RSS (KiB/pair) | 143.66 | 120.22 | 120.35 | −16.22% |
| Active RSS (KiB/pair) | 155.12 | 133.74 | 133.89 | −13.69% |
| Idle CPU (µs/pair/s) | 14.11 | 12.90 | 13.04 | −5.75% |
| Active CPU (µs/pair/s) | 46.86 | 47.20 | 46.93 | −0.10% |
| CPU per verified reply (µs) | 78.10 | 78.67 | 78.22 | −0.10% |
| Scheduled latency p50 (µs) | 1,030 | 1,037 | 1,029 | +0.83% |
| Scheduled latency p99 (µs) | 2,173 | 2,529 | 2,439.5 | +13.18% |

All 18 windows passed every second with zero errors. On `10f00a415`,
4,319,928 echoes completed in the six windows. The slowest second
delivered 11,968. The count excludes 51 unsent offers and 21 replies
after the window. RSS fell in all six matched sets and p99 latency
rose in all six. The worst p99 for that build was 2,695 µs.

The [uncapped samples](benchmarks/peer-chain-saturation-20261230.jsonl)
used the same three executable hashes and all six orders with two
workers, 256 links, six idle seconds and 500 consecutive 1 KiB echoes
per link. Each process verified 128,000 replies. The median rates
were 78,154, 78,659 and 78,468/s respectively. The paired changes from
the original to `10f00a415` were +0.12% in rate and −0.28% in CPU per
reply. These rates describe a smaller, continuously busy population.

The [independent Linux repeat](https://github.com/andymac4182/agentuplink/actions/runs/52721695983/job/163168840579)
used a fresh runner, the same two controls and `d2d612322`, which
includes fixes to local link retirement. The [20,000-link samples](benchmarks/peer-chain-repeat-20261230.jsonl)
passed every second in all 18 windows. Rates and latency differed between
runners even for the controls. Compare each build with its controls on
the same runner.

| Per run or connection pair | Original | Shorter chain | `d2d612322` | Paired change vs original |
| --- | ---: | ---: | ---: | ---: |
| All links ready (s) | 15.222 | 14.221 | 14.217 | −6.52% |
| Idle RSS (KiB/pair) | 145.21 | 120.24 | 120.37 | −17.10% |
| Active RSS (KiB/pair) | 155.15 | 133.73 | 133.87 | −13.70% |
| Idle CPU (µs/pair/s) | 18.72 | 17.35 | 17.40 | −7.12% |
| CPU per echo (µs) | 116.18 | 117.44 | 117.08 | +0.30% |
| Scheduled latency p50 (µs) | 1,249.5 | 1,264.5 | 1,261 | +1.46% |
| Scheduled latency p99 (µs) | 2,630 | 2,751.5 | 2,733.5 | +4.02% |

The six windows on `d2d612322` completed 4,319,903 verified echoes
inside the windows. The minimum was 11,724 in a single second with
zero errors. Another 40 replies arrived late and 57 offers went unsent.
The worst p99 for this build was 2,796 µs. Memory fell and p99 rose in
all six orders relative to the original. The measurements include delays
in scheduling work on the same host as the clients and server.

The [matching uncapped trials](benchmarks/peer-chain-repeat-saturation-20261230.jsonl)
delivered median rates of 57,891, 57,646 and 57,716/s respectively.
Relative to the original, the final build's paired rate change was
−0.25% and its CPU per echo rose 0.25%. The two runs disagree on the
sign of this small rate difference. Neither provides evidence of a
sustained throughput gain from shortening chains.

On a busy Apple silicon development host the
[earlier six pairs](benchmarks/peer-chain-macos-20261230.jsonl)
compared only the first two builds. Each process used two workers and
24,576 echoes. The sampler subtracted a one-link control from 256 links
to estimate incremental physical footprint. It fell 17.51% idle and
13.73% active. Throughput fell 20.57% and CPU per reply rose 8.53% in
that run. The Linux saturation run did not reproduce a loss that large.
The operating system, competing builds, sample sizes and memory
counters differ. Compare builds within each run.

```sh
python3 -IB scripts/peer_cost_summary.py --revisions < docs/benchmarks/peer-chain-linux-20261230.jsonl
python3 -IB scripts/peer_cost_summary.py --saturation < docs/benchmarks/peer-chain-saturation-20261230.jsonl
python3 -IB scripts/peer_cost_summary.py --revisions < docs/benchmarks/peer-chain-repeat-20261230.jsonl
python3 -IB scripts/peer_cost_summary.py --saturation < docs/benchmarks/peer-chain-repeat-saturation-20261230.jsonl
python3 -IB scripts/peer_cost_summary.py < docs/benchmarks/peer-chain-macos-20261230.jsonl
```

### Compare QUIC queue layouts

With the `peer-fleet` suite, enable `compare_peer_events` to run four
pairs on one runner. To repeat locally on a dedicated Linux host, run
`python3 -IB scripts/peer_event_cost.py` at the workspace root with the
pinned toolchain. Both release builds select the same packages. Only
`tunnel-masque/compact-quic-events` changes. The script compares the
Cargo artifact features, checks the resulting Quinn layout flag and
requires distinct test executables. It runs fresh processes in alternating
order after both builds finish. Each holds 20,000 connections with the
standard peer TLS and keepalive settings and offers 12,000 echoes/s.
Each second still needs 10,000 verified replies. The JSON lines contain
the order, executable hashes, counts, latency and process samples.

The workflow then pins two workers to two CPUs and measures uncapped
throughput on the same executables. For each of the four pairs it runs a
one-link control with 50,000 echoes and 256 links with 500 echoes each.
It uses six idle seconds and alternates the first layout. Compare the
loaded rates and CPU per echo alongside the fixed-rate results. Run from
the repository root on Linux with the pinned toolchain.

```sh
set -o pipefail
dir=$(mktemp -d)
python3 -IB scripts/peer_event_cost.py --event-throughput "$dir/uncapped.jsonl" \
  | tee "$dir/windows.jsonl"
python3 -IB scripts/peer_cost_summary.py --events "$dir/uncapped.jsonl" < "$dir/windows.jsonl"
```

The report matches the executable and digest of each uncapped process
to its fixed-rate window. It checks the recorded CPU pair, workers, idle
duration, operation counts, throughput and CPU cost before printing either
table. To inspect only the fixed-rate windows, omit the uncapped filename.
The older results below predate the required setup timing.

This experiment measures both ends of a private HTTP/3 connection. It
leaves the release default unchanged. The [device relay
comparison](testing.md#compact-quic-events) measures a different workload.

#### Results on 30 December 2026 UTC

The [Linux run at a2f0d530c](https://github.com/andymac4182/agentuplink/actions/runs/52668772937/job/162994654965)
used four Tokio workers, eight parallel dials, 12 idle seconds, five
seconds of warmup and 256 outstanding calls at most. Both executables
used the same ML-DSA-65 certificate profile, five-second keepalives and
1 KiB echoes. Each fresh process completed a full 60 seconds with all
20,000 links. Across [all eight windows](benchmarks/peer-events-20261230.jsonl),
5,759,892 replies passed verification inside the window. Of 5,760,000
scheduled offers, 61 were unsent at cutoff and 47 completed in drain.
No request failed. The slowest second delivered 11,667 replies in the
default runs and 11,951 with compact queues.

| Metric | Default median | Compact median | Median paired change |
| --- | ---: | ---: | ---: |
| Idle RSS per pair | 143.10 KiB | 136.78 KiB | −4.4% |
| Active RSS per pair | 154.61 KiB | 142.70 KiB | −7.7% |
| Idle CPU per pair per second | 13.94 µs | 15.22 µs | +9.2% |
| CPU per verified reply | 77.96 µs | 78.34 µs | −1.2% |
| Scheduled offer to response, p99 | 2.137 ms | 2.147 ms | −0.6% |

The last column takes the median of four within-pair percentage
changes. It can differ from the change between column medians.
At 20,000 connections the difference in median RSS is about 124 MiB
idle and 233 MiB active, including both endpoints. Memory fell in
every pair. Idle CPU rose in three pairs. CPU per echo and p99 each
favoured compact queues in two pairs. Keep the layout opt-in.
This first experiment used a fixed load.

[Two subsequent Linux trials](benchmarks/peer-events-20261230/README.md)
measured sustained and uncapped traffic using the same binary digests
on both hosts. At 20,000 links the compact layout saved 4.95% idle RSS
in both trials and 8.90% and 8.94% active RSS. All 960 seconds exceeded
10,000 verified replies. Uncapped throughput fell 2.24% and 0.90% on
two pinned CPUs. Compare layouts within each host, since CPU time per
request differed substantially between runners.

### HTTP/3 capacity on Linux, 29 December 2026 UTC

At `a20660cc`, the [peer-fleet run](https://github.com/andymac4182/agentuplink/actions/runs/52633370047/job/162877015067)
opened and verified 20,000 connections in 13.40 seconds. With four Tokio
workers, 12 seconds idle and five seconds of warmup, the two endpoints
completed 719,991 verified 1 KiB echoes over the next 60 seconds.
The mean was 11,999.85/s and the lowest full second was 11,978/s.
Nine scheduled offers remained unsent at cutoff. All issued requests
completed inside the window. All 20,000 links answered, with 20,000
accepted handshakes, 20,000 open connections at the end and zero failed
streams. Scheduled-to-response latency was 1.16 ms at p50 and 2.40 ms
at p99. See the [60 counts and process samples](peer-capacity-20261229.json).

| Whole process divided by live links | Idle | Active |
| --- | ---: | ---: |
| Median RSS per connected pair | 143.88 KiB | 154.59 KiB |
| CPU per pair per second | 15.15 µs | 61.75 µs |
| CPU cores for all 20,000 pairs | 0.303 | 1.235 |

The active process used 102.92 µs of CPU per verified echo, including
the client, server, measurement and keepalives. The test runs both
endpoints on one Ubuntu runner and excludes kernel buffers. The endpoints
use a shared test identity per side and distinct destinations. Device
authorization, Redis and WebSocket forwarding are measured separately
by the [relay workload](relay-capacity.md#single-host-20000-exit-and-10000-rps-test).

### Paired Linux costs on Graviton, 30 December 2026 UTC

The [mount-rs comparison](https://github.com/andymac4182/mount-rs/blob/0d33ad6c64ff5cc87f90b7b1209bf638dc250f92/docs/connection-cost.md#paired-linux-connection-costs-30-december-2026-utc)
uses the Agent Uplink sampler with release binaries from mount-rs
`3be227f4` and `65887acf`. Each process used two Graviton cores, 3 s
idle and either one or 128 connections. The one-link control ran 50,000
operations so even a fast control had enough RSS and CPU observations.
Use `--minimum-operations 50000` to repeat that floor in paired mode.
The default remains 10,000 operations. The sampler rounds up to a whole
number of rounds and keeps the requested `--rounds` if already larger.

In six 9P pairs incremental idle RSS fell from 18.14 to 8.06 KiB per
connection and active RSS from 24.19 to 8.06 KiB. Median CPU per GETATTR
fell from 14.76 to 11.83 µs. The four HTTP/3 comparisons split evenly
on throughput and CPU. The data show no consistent per-echo speedup.
Both processes in each comparison include the client and server. The
Linux RSS measurements exclude kernel socket memory and are separate
from the macOS physical footprint measurements.
