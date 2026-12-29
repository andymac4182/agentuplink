# HTTP/3 peer connection cost

Use the ignored `connection_cost` test to measure an authenticated client and
server together on one host. Both share a two-worker Tokio runtime. Each side
uses one UDP endpoint. A different synthetic DNS name per link prevents pool
reuse across links. The test checks the server connection count before and
after idle and after the last response. Each link completes a warmup and
then runs one request at a time, validating every byte of a 1 KiB echo.

## Reproduce on macOS

Build the same test fixture on both revisions. Keep the resulting executables
under distinct names outside the build tree. Cargo reports their paths in its
JSON output.

```sh
cargo build --release --locked -p tunnel-transport --test peer_stalls \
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
