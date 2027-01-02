# Small RPCs beside bulk relay traffic

## Same-binary holdout

On 2027-01-01, the baseline and isolated candidate used the same
`2c4eee0a9` executable on macOS. Each used one connection with an
eight-stream limit. Isolation reserved one slot for RPC and seven for bulk.
The host held eight MBX scheduler slots throughout calibration, holdout
and the control. An earlier attempt stopped when a concurrent build
started, before it produced any calibration rows.

The holdout offered eight concurrent bulk operations per bulk workload
(`--bulk-k 8`) and used two Tokio runtime threads per process
(`--workers 2`). In the archived report, `bulk_segments` records the
offered bulk concurrency for peer measurements and `bulk_workers`
records the runtime thread count.

Four counterbalanced pairs per carrier and profile provided 112 validated
calibration windows and 112 fresh holdout windows. The
[reviewed policy](evidence/mesh-mixed/same-binary-2c4eee0a9.limits.json)
was fixed before the holdout began. The
[holdout report](evidence/mesh-mixed/same-binary-2c4eee0a9.report.json) and
[sanitized trials](evidence/mesh-mixed/same-binary-2c4eee0a9.trials.jsonl.gz)
record **19 of 48 bulk throughput floors missed** and **zero of 32 RPC
latency limits missed**. RPC p99 was lower with isolation in all 24 mixed
workload pairs. Both classes progressed in all 48 mixed windows.
The runs verified 1,006,253 RPCs and 2,925,184 bulk operations without
errors, refusals or timeouts.

Eight misses came from paused bulk-only downloads. The other misses
were seven unpaused HTTP/2 bulk windows and four paused mixed HTTP/3
downloads. The [paired control](evidence/mesh-mixed/same-binary-2c4eee0a9.control.json)
repeated the paused bulk-only profile with seven offered workers on both
sides. The ratios below are the minimum and maximum isolated throughput
relative to its paired shared-pool run.

| Carrier | Eight-worker holdout | Seven-worker control |
| --- | ---: | ---: |
| HTTP/2 | 86.25–88.13% | 99.29–100.72% |
| HTTP/3 | 86.27–88.76% | 99.29–101.35% |

The [follow-up controls](evidence/mesh-mixed/same-binary-2c4eee0a9.remaining-controls.json)
used the same binary and MBX reservation for bulk uploads, bulk downloads,
and paused mixed downloads. Four pairs per carrier and workload added 48
validated windows. The three profiles with remaining misses all cleared the
original 95% throughput ratio when both sides offered seven bulk workers.

| Carrier and workload | Eight-worker holdout | Seven-worker control |
| --- | ---: | ---: |
| HTTP/2 bulk upload | 90.31–93.76% | 98.97–102.30% |
| HTTP/2 bulk download | 91.66–95.10% | 98.48–102.36% |
| HTTP/3 paused mixed download | 94.28–94.95% | 100.00–100.00% |

In the paused HTTP/3 mixed profile, seven offered bulk workers left a slot
available to the single RPC worker even with the shared pool. The large RPC
p99 benefit measured with eight offered bulk workers shrank to a difference
between −9.60% and +1.96% in the seven-worker pairs. Together, the controls
show how the reserved slot changes bulk capacity and RPC contention under
the original offered load. The eight-worker qualification still misses
19 bulk floors under its frozen policy. Isolation remains opt-in.

The paused bulk-only profile uses a 25 ms reader pause and 32 KiB per
exchange. Dividing admitted slots times exchange bytes by the median
verified throughput gives an effective cycle of 28.57 ms for both HTTP/2
arms. The HTTP/3 cycles are 28.75 ms on the shared pool and 28.59 ms
with isolation. At seven bulk slots, reaching the original 95% floor
against the measured baseline medians would require cycles of at most
26.32 ms for HTTP/2 and 26.48 ms for HTTP/3. These cycle estimates
come from completed bytes in four-second windows.

The [recorded open and exchange samples](evidence/mesh-mixed/same-binary-2c4eee0a9.paused-open-attribution.json) separate admission
delay from completed exchange time. In the four isolated windows per
carrier, the median of the mean submission-to-open interval was 4.13 ms
on HTTP/2 and 4.21 ms on HTTP/3. The shared pool spent 0.03 ms and
0.04 ms in that interval. Subtracting the means within each window
leaves approximately 28.4–28.6 ms after opening in both arms. The sample
cohort includes requests submitted inside the window and verified
during drain. Throughput still credits only in-window completions.

For a separate diagnostic run, add `--post-open-diagnostic 1` to the
`mesh_bench client` invocation with `--measure 1 --peer-measure 1`.
It reports the time from open through response head and finished upload,
the actual reader pause, and body drain with byte verification. The
phase sums cover verified operations submitted in the measurement
window, including those that finish while draining. Throughput keeps
using in-window completions. Benchmark runs leave the option off.

The [paused-download phase probe](evidence/mesh-mixed/post-open-paused-phases.json)
used the original eight workers and four-second windows on one Mac with
an eight-CPU reservation. It verified 16,321 in-window downloads across
16 windows. Each carrier had two isolated/shared pairs with diagnostics
off and two with diagnostics on. The table averages the two window means
per measured arm. Durations are in milliseconds.

| Carrier and arm | Open to head and finished upload | Actual reader pause | Drain and verify |
| --- | ---: | ---: | ---: |
| HTTP/2 shared | 1.99 | 28.42 | 0.38 |
| HTTP/2 isolated | 2.46 | 28.31 | 0.45 |
| HTTP/3 shared | 1.03 | 26.03 | 0.36 |
| HTTP/3 isolated | 1.04 | 26.02 | 0.39 |

With diagnostics off, the isolated/shared completion ratios were
86.81–88.18% on HTTP/2 and 87.50% on HTTP/3. With diagnostics on, they
were 85.45–86.43% and 86.90–87.07%, respectively. The measured reader
pause dominates both arms, and the seven-slot bulk lane still misses
the frozen 95% floor. This probe covers one workload. The full frozen
holdout remains the acceptance gate.

### Bounded bulk prefetch screen

A [separate 12-window screen](evidence/mesh-mixed/paused-bulk-prefetch-screen.json)
compared shared admission, the seven-slot bulk partition, and the same
partition with the private bounded-prefetch prototype. Each arm sent
eight workers through the same executable, connection, stream and byte
limits. The application retained its 25 ms reader pause. The prefetch
worker read only after response headers and request FIN, then returned the
wire slots at clean EOF while the queued bytes remained charged.

| Carrier | Partition alone, relative to shared | Partition with prefetch, relative to shared |
| --- | ---: | ---: |
| HTTP/2 | 86.17–88.17% | 96.97–97.40% |
| HTTP/3 | 86.28–88.58% | 100.70–102.88% |

The probe verified 12,484 in-window downloads with zero errors, refusals
or timeouts. The prefetch arm peaked at seven active bulk streams, eight
queued-work charges, and 660,476 charged bytes against the same 8 MiB
limit. The extra charged bytes reflect transport-owned response data
waiting for the paused application. All four prefetch pairs cleared
the 95% paused-download floor. Bulk uploads, unpaused downloads, mixed
work and the original full holdout remain to be tested on this candidate.

### Bounded prefetch against the full frozen workload

The [full holdout](evidence/mesh-mixed/bounded-prefetch-holdout.json)
reapplied all 14 frozen per-profile limits to a single pinned release
binary on the shared Mac. The shared arm and the isolated arm used the
same offered workload, connection limits and runtime thread count.
Only the isolated arm enabled the 32-chunk prefetch queue. All 112
windows validated, with 993,522 verified RPCs and 2,900,695 verified
bulk operations during their measurement windows.

| Workload | Throughput floors missed | RPC p99 limits missed |
| --- | ---: | ---: |
| H2 bulk upload | 4 | — |
| H2 bulk download | 4 | — |
| H2 mixed download | 1 | 1 |
| H3 mixed download | 1 | 0 |
| H3 RPC-only | — | 2 |
| All other profiles | 0 | 0 |

Both carriers met each paused download floor. Bulk-only paused downloads
reached 98.59–100% of the paired baseline on H2 and 98.60–100% on H3.
Paused mixed downloads reached 108.51–110.87% on H2 and 106.99–109.48%
on H3. For plain H2 transfers, the corresponding ranges were only
88.92–92.55% for upload and 90.73–92.59% for download.

Peak charged body bytes were 262,144 in the shared arm and 690,528 in
the isolated arm under the same 8 MiB ceiling. Every window drained
its body charges, queued work and active streams. The focused H2 and
H3 checks also verified that request FIN precedes prefetch reads and
that a queued response can keep its byte charge after releasing the
stream slot. The frozen gate still failed 10 of 48 throughput checks
and 3 of 32 RPC p99 checks. Keep isolation opt-in.


### Unpaused comparison with and without prefetch

A [27-window diagnostic](evidence/mesh-mixed/bounded-prefetch-unpaused-attribution.json)
ran shared admission, isolation alone, and isolation with prefetch on
the same release binary. The comparison rotated arm order in each of
three rounds. It reused the original H2 bulk upload, H2 bulk download,
and H3 RPC-only phases.

| Profile | Isolation / shared | Prefetch / shared | Prefetch / isolation |
| --- | ---: | ---: | ---: |
| H2 bulk upload | 91.27–93.08% | 91.58–92.87% | 99.39–100.35% |
| H2 bulk download | 92.13–92.54% | 90.00–91.99% | 97.69–99.46% |

Both isolated H2 arms missed the 95% floor in every repeat. The gap
already occurs with prefetch off and seven bulk slots. H3 RPC-only never
started a prefetch worker because it opened no bulk streams. One round
still missed the RPC p99 limit in the arm configured for prefetch.

The [experiment patch](experiments/bounded-bulk-prefetch.patch) applies
to `8516c48e2`. Applying it reproduced the
tracked tree of the pinned benchmark revision. This preserves the
candidate for reproduction while the frozen gate stays open.


### Semaphore-backed class handoff

The [fixed-cap screen](evidence/mesh-mixed/peer-class-semaphore-screen.json)
compared the prior isolated implementation with one Tokio semaphore
permit per live class slot. The candidate used the prior wide-cap
path for limits too large for the semaphore. The trial also measured
shared admission from the candidate binary. All arms used eight
offered bulk workers, the same physical limits and prefetch disabled.

| Profile | Semaphore / shared | Semaphore / prior isolation |
| --- | ---: | ---: |
| H2 bulk upload | 92.25–93.89% | 100.62–101.01% |
| H2 bulk download | 91.39–94.08% | 99.89–101.38% |

All 27 windows validated and the 20 focused queue tests passed.
Every semaphore-backed H2 repeat missed the original 95% floor.
One of the three H3 RPC-only repeats also missed its p99 limit.
The [prototype patch](experiments/peer-class-semaphore.patch) applies
on top of the pinned [prefetch experiment](experiments/bounded-bulk-prefetch.patch).
This handoff change is an experiment.


### Unpaused H2 exchange phases

The [24-window phase probe](evidence/mesh-mixed/h2-unpaused-phases.json)
repeated the plain bulk workloads with prefetch off. The same binary
ran both admission settings with phase instrumentation on and off.
Each entry below is the median of three per-window means in
microseconds. Phase means include verified operations that finished
during drain. Throughput still counts only in-window completions.

| Profile and arm | Submit to open | Open through head and finished upload | Response drain and verification |
| --- | ---: | ---: | ---: |
| H2 upload, shared | 4.61 | 173.75 | 232.43 |
| H2 upload, isolated | 67.94 | 162.01 | 212.67 |
| H2 download, shared | 4.77 | 177.45 | 223.89 |
| H2 download, isolated | 65.16 | 164.50 | 208.67 |

The isolated arm had shorter post-open spans in both profiles and a
longer submit-to-open interval. Its measured bulk peak stayed at seven
active class slots against eight shared slots. The admission counter
contributes 62.42 µs per submitted upload and 59.85 µs per
download when amortized over the same verified cohort. The remaining
mean open time was 5.33 µs and 5.31 µs, respectively.
The admission counter includes both class and shared stream waiting.
The probe leaves the full frozen holdout verdict open.



### Lazy H2 capacity deadline

The [experiment](experiments/lazy-h2-capacity-deadline.patch) creates the
send deadline timer only when H2 capacity returns `Pending`. Ready capacity
retains the existing priority over the deadline. The nine socket tests passed,
including a stalled write that timed out, reset its stream and left a sibling
usable. Four in-memory queue tests and strict Clippy also passed.
Apply the patch with `git apply --unidiff-zero` at `6d5fdd80d`.

The [matched screen](evidence/mesh-mixed/lazy-h2-capacity-deadline.json) ran
32 windows on a physical arm64 Mac with eight CPUs reserved. It compared
shared and isolated admission independently on each binary with prefetch off,
eight offered bulk workers, and the same one RPC slot and seven bulk slots.
Every window validated. Ratios use isolated throughput divided by shared
throughput from the same binary within each block.

| H2 workload | Prior median ratio | Lazy timer median ratio | Original floor |
| --- | ---: | ---: | ---: |
| Bulk upload | 92.6% | 95.2% | 95% |
| Bulk download | 93.7% | 95.6% | 95% |

The prior binary cleared two of eight floors and the candidate cleared four.
The timer change stays experimental. The RPC latency limits and full holdout
remain open.


### Immediate H2 header and FIN sends

The [follow-up patch](experiments/immediate-h2-send-deadline.patch) removes the
timers around synchronous H2 header and FIN sends. Those calls always resolved
on their first poll. The deadline overflow check and stream cancellation paths
remain in place. Apply the patch with `git apply --unidiff-zero` at `552df6041`.
Nine socket tests, four in-memory queue tests and strict Clippy passed.

The [follow-up screen](evidence/mesh-mixed/immediate-h2-send-deadline.json)
verified 32 windows with the same workload and original floors. It used the
lazy-capacity binary as its control. The measured control ratios were lower
than in the previous screen, so compare each candidate with its same-round
control.

| H2 workload | Lazy capacity median ratio | Immediate sends median ratio | Original floor |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.2% | 94.6% | 95% |
| Bulk download | 92.9% | 92.7% | 95% |

The candidate cleared two upload floors and missed all four download floors.
The control missed all eight floors. The full holdout remains open.


### Lazy H2 receive deadline

The [receive deadline experiment](experiments/lazy-h2-receive-deadline.patch)
uses the same lazy timer for raw H2 receive and send-capacity polls. Its
paused-clock control confirmed that ready data wins at the deadline and a
pending read times out. The outer peer deadlines and flow-control accounting
stay in use. Nine socket tests, eight in-memory tests and strict Clippy passed.
Apply with `git apply --unidiff-zero` at `eec4a57cb`.

The [32-window matched screen](evidence/mesh-mixed/lazy-h2-receive-deadline.json)
used the immediate-send candidate as control and verified every window. The
workloads, class limits and 95% throughput floors were unchanged.

| H2 workload | Immediate-send median ratio | Lazy receive median ratio | Original floor |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.1% | 92.3% | 95% |
| Bulk download | 97.6% | 93.1% | 95% |

Each binary cleared two of eight floors. The receive change stays
experimental and the complete holdout remains open.

### Ready H2 send queue permits

The [ready permit experiment](experiments/h2-ready-send-queue.patch) tries
the private per-stream queue permit immediately. When permits are exhausted,
the original deadline-bound acquisition still applies. The shared byte
charge remains attached until the transport drops the queued data. Apply
the patch with `git apply --unidiff-zero` at `9732adb07`.

The [matched screen](evidence/mesh-mixed/h2-ready-send-queue.json) validated
all 32 windows at the frozen offer, class limits and throughput floors.
Formatting, strict Clippy, ten in-memory tests and nine H2 socket tests passed.

| H2 workload | Lazy receive median ratio | Ready queue median ratio | Original floor |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.2% | 93.8% | 95% |
| Bulk download | 90.9% | 92.1% | 95% |

Both builds cleared one of eight floors. The patch remains experimental,
and the frozen holdout stays open.

### Unpaused H2 terminal phases

The [terminal phase diagnostic](experiments/h2-terminal-phases.patch)
extends the existing opt-in benchmark output. It measures the final
chunk's verification, clean body EOF, and dropping the exchange at the
existing permit return point. Apply with `git apply --unidiff-zero` at
`0298dfd9d`.

The [24-window probe](evidence/mesh-mixed/h2-terminal-phases.json) alternated
diagnostics on and off for the same two admission arms and verified
1,847,286 in-window operations. Each row below is the median of three
per-window means, in microseconds. Uploads have an empty response body
for this workload. The empty drain includes time before the wire EOF.

| Profile and arm | Final chunk verification | Verified to body EOF | Empty drain to body EOF | EOF to drop start | Drop |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload shared | — | — | 229.15 | 0.06 | 1.78 |
| Upload isolated | — | — | 206.60 | 0.06 | 1.81 |
| Download shared | 7.05 | 9.95 | — | 0.06 | 1.97 |
| Download isolated | 7.05 | 8.29 | — | 0.06 | 2.35 |

The isolated download spans about 18 µs from the last payload chunk
through exchange teardown. That span includes time before the client
observes body EOF. An earlier release can reclaim only the part after
both wire directions have ended. For the upload, teardown is about 2 µs.
The probe leaves the frozen holdout open.

### Native H2 end readiness at final DATA

The [native readiness observation](experiments/h2-last-data-eos.patch)
counts the H2 receive side's end indication at the final delivered DATA
when the adapter has no buffered remainder. The indication is a snapshot
of native receive state. The probe makes no change to how either stream
direction handles termination or releases reservations. Apply with
`git apply --unidiff-zero` at `9c533d687`.

In the [24-window probe](evidence/mesh-mixed/h2-last-data-eos.json), none
of the 240,380 shared or 223,113 isolated measured download responses
were end-ready at final DATA. Upload responses contained no DATA.
All 1,854,963 in-window bulk operations verified. Returning a slot on
the observed end-ready indication would therefore leave these downloads
on their original release path. The results motivate testing whether
ending the final DATA write removes the separate body-end wait.

### End the final DATA write on native H2

The [synthetic final-DATA control](experiments/h2-native-final-data.patch)
lets the authenticated H2 peer benchmark set `END_STREAM` on the final
nonempty DATA fragment of a known-length response. The experiment uses
the peer server's normal byte budget and send queue. The flag is off by
default. Apply with `git apply --unidiff-zero` at `ccb4c6b21`.

The [32-window comparison](evidence/mesh-mixed/h2-native-final-data.json)
alternated the flag on and off in one binary with the same workload and
slot limits. It verified 2,499,187 in-window operations. The first raw-H2
prototype stopped before completing a pair because the authenticated
fixture used the native peer adapter. Its partial result is excluded.

| H2 workload | Separate end median isolated/shared | Final DATA median isolated/shared | Original floor |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.3% | 93.1% | 95% |
| Bulk download | 92.8% | 92.6% | 95% |

With final DATA enabled, median download throughput rose 3.0% in the
shared arm and 3.6% in the isolated arm. The paired ratio remained
below the floor in every download pair. The upload has no response DATA
and serves as a control. The ordinary wire ending cleared one of eight
floors. The final-DATA arm cleared zero. The product finish path and
its separate peer admission check remain in use.

### Return the H2 exchange before final payload verification

The [overlap diagnostic](experiments/h2-drop-before-verify.patch) holds
the last received chunk and its byte charge, waits for clean body EOF,
checks the exact response length, then drops the exchange before
verifying the chunk. All prior chunks follow the ordinary path. An
operation counts after its payload has been verified. The fixture reads
the request through FIN before responding, so this control does not
require a new product guarantee about simultaneous upload and download.
Apply the patch with `git apply --unidiff-zero` at `94acd5048` after
restoring the native final-DATA experiment.

The [16 matched windows](evidence/mesh-mixed/h2-drop-before-verify.json)
keep final DATA enabled in both arms. They verified 1,280,731 in-window
downloads and 128 drained completions. The early-release counter matched
all 640,071 verified submissions in that arm, including drain.
Median isolated/shared throughput was 93.09% with ordinary teardown
and 92.96% with early release. Both arms missed all four 95% floors.
Median isolated throughput fell from 633.3 to 630.2 MB/s while
shared throughput stayed near 682.7 MB/s. The observed result does not
support moving final verification out of the exchange as an isolation
fix. It applies to this single unpaused download profile.

### H2 admission wait and occupied slots

The [occupancy diagnostic](experiments/h2-open-occupancy.patch)
records reservation entry, completion of local and shared checkout,
sender dispatch, and the returned stream. Its per-worker samples bracket
exchange drop and add the intervals that fall inside the measurement
window. Apply the patch with `git apply --unidiff-zero` at `e92df449e`.
Run the native peer client with `--post-open-diagnostic 1` to enable it.

The [32-window comparison](evidence/mesh-mixed/h2-open-occupancy.json)
verified 2,464,707 in-window operations and 256 in drain. The same release
binary, one connection and eight offered workers ran both arms,
with seven bulk slots and one RPC slot in the isolated arm. Each complete
window accounted for all offered worker time and drained every admission
and byte charge. The initial attempt stopped on a server bind collision
after 18 windows. The [runner fix](https://github.com/andymac4182/agentuplink/commit/4affc756dcc0972c9580b18ffded3b88fce1f24b)
allows a fresh port only for that pre-client startup failure. The rerun
completed without a bind retry, and the 18 partial windows are excluded.
[Hosted CI](https://github.com/andymac4182/agentuplink/actions/runs/53179599762/attempts/2)
passed all 24 jobs on the runner fix at `4affc756d`. The second attempt
completed the three macOS jobs canceled before their first steps in the
initial attempt.

| H2 profile | Mean held slots, isolated / shared | Reservation wait µs, isolated / shared | Dispatch through open return µs, isolated / shared | Isolated/shared with diagnostic | Isolated/shared without diagnostic |
| --- | ---: | ---: | ---: | ---: | ---: |
| Bulk upload | 6.86 / 7.93 | 58.15 / 0.33 | 2.71 / 2.86 | 92.61% | 92.99% |
| Bulk download | 6.86 / 7.92 | 57.56 / 0.36 | 2.90 / 3.03 | 92.32% | 93.32% |

Each row reports medians of four window summaries. Held slots are a
lower bound from completed checkout through the start of exchange drop.
They exclude time while the slot may already be held before that
timestamp. Sender dispatch took about 3 µs in either admission arm.
Isolation was below its seven-slot limit for at most about 2% of slot
time in the median diagnostic window.

For an optimistic estimate, fill all of that uncovered slot time while
keeping the measured hold time and shared throughput fixed. The median
isolated/shared ratios would reach 94.45% for upload and 94.28% for
download, clearing one of four pairs in each profile. This estimate
isolates the potential contribution of idle capacity under those
conditions. The instrumentation shifted the ratios slightly, so its
estimates apply to the instrumented pairs. The uninstrumented arm
cleared one of eight floors. The frozen gate stays open.

At the measured occupancy and shared rate, reaching 95% would require
about 7–11 µs less measured hold time per upload and 7–12 µs per
download across the four instrumented pairs. This follows by scaling
each window's mean isolated hold time by its ratio divided by 0.95.
Even the full-occupancy estimate still needs up to 3.4 µs less hold time
for upload and 4.6 µs for download. These are fixed-rate estimates
from the recorded occupancy, with no credit toward acceptance.

### End the final request DATA write on native H2

The [upload experiment](experiments/h2-upload-final-data.patch) asks the
native peer sender to put `END_STREAM` on the final nonempty request DATA
fragment. The measurement waits for the same early response head and
uses the existing send queue, byte budget, timeout and cancellation
path. The server still verifies the complete request. Set
`--h2-upload-final-data 1` for the unpaused native H2 bulk upload and
leave the server final-DATA option off. Apply with
`git apply --unidiff-zero` at `94acd5048`.

The [16 matched windows](evidence/mesh-mixed/h2-upload-final-data.json)
verified 1,253,155 in-window uploads and 128 drain completions. The
terminal-DATA counter matched all 635,055 verified submissions in the
enabled arm, including drain. The first attempt was excluded after
the benchmark's route check left the enabled arm inactive. The
rerun checked the corrected route with a focused regression and
kept the original workload and floor.

| Client request ending | Median shared MB/s | Median isolated MB/s | Median isolated/shared | Pairs at or above 95% |
| --- | ---: | ---: | ---: | ---: |
| Separate FIN | 660.7 | 607.9 | 92.38% | 0 of 4 |
| Final request DATA | 675.7 | 630.6 | 93.24% | 1 of 4 |

Both admission arms gained throughput in all four matched
comparisons. Median throughput rose 2.3% shared and 3.7% isolated.
The isolated/shared ratio still fell below the floor in three of
four pairs. The feature remains experimental and the frozen gate
stays open.

### Combine terminal DATA with lazy H2 capacity deadlines

The [combined experiment](experiments/h2-terminal-capacity.patch)
applies the existing lazy send-capacity deadline to the native
terminal-DATA fixture at `7ef695a9c`. Use
`git apply --unidiff-zero` after restoring the source of the
[final request DATA screen](#end-the-final-request-data-write-on-native-h2).
The same timer implementation runs in both arms. The enabled arm puts
FIN on the last request DATA fragment for uploads and on the last
response DATA fragment for downloads. The control keeps separate FIN
writes.

Nine socket tests passed, including the stalled write deadline,
stream reset and continued sibling progress. The
[32 controlled windows](evidence/mesh-mixed/h2-terminal-capacity.json)
verified 2,540,984 in-window operations and 256 in drain. The eight
terminal upload windows confirmed 640,307 completed terminal-DATA
submissions including drain. The run used one connection, the original
eight offered workers and the original 95% throughput floor.

| Profile | Separate FIN median ratio | Terminal DATA median ratio | Terminal DATA median throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.07% | 93.08% | +2.8% / +2.7% |
| Bulk download | 93.03% | 92.91% | +3.2% / +3.1% |

Both endings missed all eight floors. Terminal DATA raised throughput in
both admission arms, with little change in the relative rate. The
experiment stays separate from the frozen holdout.

### Time the native H2 server handler

The [server timing patch](experiments/h2-server-phases.patch) applies to
`fb58ba90a` with `git apply --unidiff-zero`. The optional
`--h2-server-phase-out PATH` samples every 64th admitted `/call` handler.
It tracks local response head, DATA and finish acceptance, request EOF,
and time spent verifying request bytes. The harness requests a report
from its own server after the verified client has exited. It then reaps
the server normally. Local sender acceptance does not establish when a
frame was flushed or read by the client.

The [32 matched windows](evidence/mesh-mixed/h2-server-phases.json) used one
authenticated native H2 connection, eight offered bulk workers and the
existing one-RPC/seven-bulk partition. Both arms used the original 32 KiB
requests or responses and four-second windows. The same binary ran with
the server and existing client probes both off or both on. All windows
verified 2,481,487 in-window operations and 255 in drain. All 19,380
selected server handlers completed, and each enabled window's total
server completions matched the verified client cohort including drain.

| Profile | Probe off median isolated/shared throughput | Probe on median isolated/shared throughput | Probe on median throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.72% | 93.28% | +0.60% / −0.16% |
| Bulk download | 92.99% | 92.66% | −0.01% / −0.68% |

All eight measured pairs missed the original 95% floor with the probe
off, and all eight missed it with the probe on. Server phase medians
below are medians of the per-window sample means.

| Profile and stage | Shared | Isolated |
| --- | ---: | ---: |
| Upload, head acceptance to request EOF | 227.10 µs | 209.36 µs |
| Upload, request byte verification | 16.42 µs | 16.46 µs |
| Upload, request EOF to response finish acceptance | 1.04 µs | 0.92 µs |
| Download, head acceptance to request EOF | 165.26 µs | 152.75 µs |
| Download, request byte verification | 0.63 µs | 0.63 µs |
| Download, request EOF to first response DATA acceptance | 1.71 µs | 1.62 µs |
| Download, request EOF to response finish acceptance | 2.18 µs | 2.15 µs |

Handler entry to head acceptance took 1.12–1.32 µs across the four
groups. Request verification is included in the interval ending at
request EOF. Server request verification and response production show
no material isolated-arm penalty. The largest server interval includes
waiting for the client request and the H2 receive path. Client-side
drain remained about 203–226 µs, including response wait and
verification. Those intervals can overlap. The next unresolved split
is between waiting for transport readiness and time from wake to poll
on the server and client. The probe is diagnostic and supplies no
acceptance credit.

### Split H2 receive waiting at the task wake

The [wake probe patch](experiments/h2-receive-wake.patch) applies after
the [server timing patch](experiments/h2-server-phases.patch). The
client and server accept `--h2-receive-wake-diagnostic 1` for this
native H2 measurement. The client uses one measured load and the
server uses its existing report path. Each endpoint samples every
64th operation independently. For a pending receive, it measures
the interval ending at the first observed wake and the interval
from that wake to the next poll. The wake can include delivery and
scheduling elsewhere in the transport. It does not identify wire
arrival. The probe counts polls without an observed wake separately.

All [32 matched windows](evidence/mesh-mixed/h2-receive-wake.json) kept
the existing phase probes enabled. Only wake instrumentation changed.
The workload kept one connection, eight offered bulk workers, two
runtime workers per endpoint and the one-RPC/seven-bulk partition.
Windows verified 2,482,139 in-window operations and 256 in drain.
The client and server each timed 19,400 sampled operations. Eight of
47,827 pending polls across the two endpoints had no observed wake
in the measured interval.

| Profile and receive direction | Pending to wake, shared / isolated | Wake to poll, shared / isolated |
| --- | ---: | ---: |
| Upload, server request receive | 160.0 / 147.0 µs | 42.2 / 35.7 µs |
| Upload, client response receive | 210.2 / 193.9 µs | 14.3 / 12.0 µs |
| Download, server request receive | 136.2 / 124.9 µs | 23.7 / 20.8 µs |
| Download, client response receive | 170.9 / 158.2 µs | 31.1 / 27.9 µs |

Times are median window totals per sampled operation. An operation may
include several receives, and the two endpoints' waits may overlap.
In both directions, sampled waiting before the observed wake took
longer than wake-to-poll time. Both intervals were shorter under
class isolation. The measurements give no evidence of an
isolated-arm receive scheduling penalty.

| Profile | Wake probe off median isolated/shared rate | Wake probe on median isolated/shared rate | Probe on median throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.14% | 93.63% | −0.27% / +0.26% |
| Bulk download | 92.77% | 93.33% | +0.17% / +0.53% |

Both probe settings missed all eight original 95% floors. These
diagnostic windows leave the frozen holdout open.

### Attribute the H3 RPC-only latency tail

Two H3 RPC-only pairs in the older prefetch holdout missed the original
20% p99 regression limit. The
[latency tail patch](experiments/h3-rpc-latency-tail.patch) uses existing
operation timestamps after the workload finishes. It computes the same
verified-operation p99 as the native report, including calls that finish
in drain. Among calls at or above that boundary, it sums time from
submission through stream open and time from open through verified
response. It adds no per-operation clocks or scheduling hooks. Apply it
at `4432437b4` and pass `--rpc-tail-diagnostic 1` to the peer client.

The [16 native H3 windows](evidence/mesh-mixed/h3-rpc-latency-tail.json)
used one connection and one RPC caller with the original stream limits.
They verified 525,014 operations during measurement and 16 in drain.
All eight current pairs met the original 20% p99 limit. The isolated-arm
change ranged from −16.36% to +9.41%.

| Admission | Median RPC p99 | Tail operations | Mean before open, median window | Mean after open, median window |
| --- | ---: | ---: | ---: | ---: |
| Shared | 157.60 µs | 2,634 | 4.05 µs | 191.31 µs |
| Isolated | 157.54 µs | 2,627 | 3.89 µs | 185.62 µs |

Most observed tail time followed stream open. The earlier regressions
did not recur, so the data cannot assign their cause. The separate
mixed-download misses and the full frozen holdout remain open.

### Compare 16 KiB native H2 frames

The [frame limit patch](experiments/h2-16-kib-frame.patch) caps the
advertised native H2 frame size at 16 KiB in both directions. The
existing application chunk limits, flow-control windows, send buffer
budget and stream partition remain in effect. Apply the patch after
restoring the [receive wake experiment](experiments/h2-receive-wake.patch).
It tests whether smaller frames reduce the wait for a complete
transport frame to become available to the application.

All [32 paired windows](evidence/mesh-mixed/h2-16-kib-frame.json)
verified 2,399,948 operations in-window and 256 in drain. Both binaries
ran with the existing receive wake probes enabled. Eight authenticated
H2 integration tests and two focused stream charge and GOAWAY tests
passed on the candidate.

| Profile | Stock frame median isolated/shared rate | 16 KiB frame median isolated/shared rate | Smaller-frame throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.25% | 93.99% | −7.31% / −6.51% |
| Bulk download | 93.16% | 93.88% | −5.29% / −5.03% |

Smaller frames added one receive call per sampled upload at the server
and per sampled download at the client. In the isolated arm,
wake-to-poll time per sampled operation rose from 36.24 to 47.61 µs
for server upload receives and from 27.81 to 39.38 µs for client
download receives. Pending-to-wake time changed by about 1–3 µs
in those same groups. The candidate passed one of eight throughput
floors while absolute throughput fell in both admission arms.
The frame cap remains experimental.

### Recheck unpaused mixed downloads with prefetch on and off

The [mixed-download diagnostic patch](experiments/mixed-prefetch-rpc-tail.patch)
starts from the original prefetch source `6d5fdd80d`. It includes the
loopback startup retry and the post-run RPC tail calculation. The
[36-window comparison](evidence/mesh-mixed/mixed-prefetch-rpc-tail.json)
ran shared admission, isolated admission and isolated admission with
32 prefetch chunks. Each carrier ran the six permutations of that
order. The offered workload and limits were unchanged.

All windows verified 227,514 RPCs and 1,580,083 bulk operations during
measurement, with 36 RPCs and 288 bulk operations in drain. Every
isolated comparison met the original 95% bulk throughput and 10% RPC
p99 limits. The earlier mixed-download misses did not recur.

| Profile | Isolated median rate relative to shared | Prefetch median rate relative to shared | RPC p99 change, isolated / prefetch |
| --- | ---: | ---: | ---: |
| Native H2 mixed download | 97.96% | 97.96% | −13.98% / −10.82% |
| Native H3 mixed download | 98.63% | 97.44% | −10.74% / −8.10% |

At or above each window's RPC p99, the median H2 time from submission
through stream open fell from 162.40 µs with shared admission to
5.93 µs with isolation and 5.23 µs with prefetch. H3 fell from
1,302.51 µs to 907.58 and 990.80 µs. Time after stream open was
higher in the isolated arms on both carriers. Prefetch raised peak
charged bytes from 72,736 to 525,488 on H2 and from 2,844 to
492,772 on H3. Every case drained its admission and byte charges.
These unpaused profiles show no consistent throughput gain from
prefetch. The paused results and the frozen full holdout are recorded
separately.

### Compare slice-based payload validation in native H2

The [validation patch](experiments/h2-slice-validation.patch) checks
the same synthetic request and response bytes with slice equality.
A rejected request still reports the first mismatched byte. The patch
applies after restoring the [receive wake experiment](experiments/h2-receive-wake.patch).
It tests whether the measured cost of verifying synthetic data limits
either admission arm.

All [32 matched windows](evidence/mesh-mixed/h2-slice-validation.json)
verified 2,538,076 in-window operations and 256 in drain. Both builds
used the same phase and wake probes. Formatting, strict focused Clippy
and 26 example tests passed, including checks at the envelope boundary
and after the first full validation slice.

| Profile | Stock validation median isolated/shared rate | Slice validation median isolated/shared rate | Throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.25% | 92.88% | +6.42% / +5.87% |
| Bulk download | 93.30% | 93.13% | +3.06% / +2.88% |

Server verification of an upload fell from about 16.5 to 1.1 µs in
both arms. Absolute throughput rose on both profiles with full payload
verification. Both builds missed every original throughput floor in
this comparison. The patch remains a fixture experiment.

### Poll the Tokio I/O driver more frequently on native H2

The [event interval patch](experiments/h2-tokio-event-interval.patch)
adds an optional `--h2-event-interval` for the benchmark's native H2
client and server. Apply it after restoring the
[receive wake experiment](experiments/h2-receive-wake.patch). The
candidate uses 15 instead of the locked Tokio default of 61 on both
endpoints. Both settings use the two-worker runtime and the existing
stream and byte budgets.

All [32 matched windows](evidence/mesh-mixed/h2-tokio-event-interval.json)
verified 2,475,911 in-window operations and 256 in drain. The same
binary and receive diagnostics ran in both arms. Formatting, strict
focused Clippy, 25 example tests and three socketless CLI rejection
checks passed.

| Profile | Default interval median isolated/shared rate | Interval 15 median isolated/shared rate | Throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.08% | 93.16% | −0.08% / +0.39% |
| Bulk download | 92.85% | 92.53% | +0.22% / −0.28% |

Both settings missed all eight original throughput floors. Median
aggregate receive waiting before wake changed by at most 2.5 µs
per sampled operation across the endpoint, profile and admission
groups. Wake-to-poll time changed by at most 1.3 µs. This interval
gave no consistent throughput improvement.

### Combine complete slice validation with terminal H2 DATA

The [composition patch](experiments/h2-terminal-slice-validation.patch)
applies the slice verifier to `e62c32a92`, the
[terminal DATA and lazy capacity deadline source](#combine-terminal-data-with-lazy-h2-capacity-deadlines).
Both builds end uploads on the final request DATA fragment and downloads
on the final response DATA fragment. Both preserve the same capacity
deadline. The comparison changes only how the synthetic bytes are checked.

All [32 matched windows](evidence/mesh-mixed/h2-terminal-slice-validation.json)
verified 2,616,524 in-window operations and 256 in drain. The terminal
upload counter matched 1,308,633 complete uploads including drain.
Formatting, strict focused Clippy and 28 socketless example tests passed.

| Profile | Stock validation median isolated/shared rate | Slice validation median isolated/shared rate | Throughput change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 92.32% | 93.30% | +6.53% / +7.15% |
| Bulk download | 93.99% | 92.28% | +4.65% / +2.73% |

The absolute throughput gains persisted with terminal DATA. Both
builds still missed all eight original throughput floors. The
composition remains a diagnostic experiment.

### Time the first poll of the native H2 request task

The [request dispatch patch](experiments/h2-handler-dispatch.patch)
applies after restoring the [server phase probe](experiments/h2-server-phases.patch).
With `--h2-dispatch-diagnostic 1`, the server samples every 64th
request scheduled on its existing task set after the initial stream
or queue reservation. A sample starts before the task is assembled
and ends at its first poll, before any wait for a queued admission.
The benchmark includes the aggregate in the existing server phase
report.

All [32 matched windows](evidence/mesh-mixed/h2-handler-dispatch.json)
verified 2,466,987 in-window operations and 256 in drain. All 19,239
sampled tasks reached their first poll. Both arms retained the phase
probes and used the same binary. Formatting, strict focused Clippy,
25 socketless tests and three CLI rejection checks passed.

| Profile | Dispatch to first poll, shared / isolated | Probe off median isolated/shared rate | Probe on median isolated/shared rate |
| --- | ---: | ---: | ---: |
| Bulk upload | 12.94 / 11.59 µs | 92.73% | 94.05% |
| Bulk download | 10.75 / 9.18 µs | 92.32% | 93.01% |

Each time is the median of the four window means. The first poll
arrived sooner in the isolated arm on both profiles, so this stage
does not show a selective isolated-arm penalty. One of eight floors
passed with the probe off and two with it on. These receipts leave
the frozen holdout open.

### Share the TCP peer request context

The [context patch](experiments/h2-request-context.patch) applies
after restoring the [request dispatch probe](experiments/h2-handler-dispatch.patch).
A TCP connection owns one immutable context for policy, handler, peer pins,
limits, diagnostics and byte accounting. Each request task clones one
context handle. Cancellation, queued and active charges, the pending
request and the admission permit stay with that request.

The [32 matched windows](evidence/mesh-mixed/h2-request-context.json)
used the same workloads, fixed slot and byte limits, and two runtime
workers per process. Both releases enabled the same phase and dispatch
probes. They verified 2,478,234 in-window operations and 256 in drain,
with 38,711 sampled first polls. Formatting, focused strict Clippy,
25 socketless example tests, three mutual-TLS and caller-tunnel tests,
and two native drain and byte-accounting tests passed.

| Profile | First poll in µs, shared and isolated (control → context) | Median rate change, shared / isolated | Median isolated/shared rate, control → context |
| --- | ---: | ---: | ---: |
| Bulk upload | 12.54 → 11.35 and 11.35 → 11.05 | +0.23% / +0.21% | 93.41% → 93.91% |
| Bulk download | 10.65 → 9.83 and 9.21 → 8.56 | +0.97% / +0.33% | 93.14% → 92.43% |

The poll column reports medians of the four per-window means.
The rate-change column reports medians of the four matched changes.
Neither release passed a 95% floor in these eight pairs. The isolation
holdout stays open.

The production-only context change at `b7008263d` passed workspace
formatting, strict Clippy across all targets, and 7,291 active locked
tests on arm64 macOS. The run had zero failures and 479 ignored tests.
The production checks included native H2 byte accounting and GOAWAY
handling, mutual TLS, and both caller-tunnel cases.
All 24 jobs in [hosted CI](https://github.com/andymac4182/agentuplink/actions/runs/53209381490)
passed on `a6863e760` after retrying the macOS Electron job, which
the first attempt had canceled before any steps ran.

### Recheck lazy H2 capacity deadlines with the TCP context

The [same lazy send-capacity patch](experiments/lazy-h2-capacity-deadline.patch)
applies to the qualified TCP context revision `b7008263d` with
`git apply --unidiff-zero`. The candidate changes when the outbound
H2 capacity wait creates its timer. The control and candidate used
the same offer, limits and binary settings, with prefetch and phase
probes off. Each profile ran four matched four-second windows per
binary and admission mode. The pins predate the subsequent Wave 4
pool and pin lookup changes.

All [32 windows](evidence/mesh-mixed/h2-lazy-capacity-recheck.json)
verified 2,393,579 operations in-window and 256 in drain. Formatting,
focused strict Clippy and nine authenticated H2 socket tests passed,
including the case where a stalled write times out and a sibling
stream remains usable.

| Profile | Median isolated/shared rate, stock → lazy | Floors passed, stock → lazy | Median absolute rate change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 100.67% → 100.18% | 3/4 → 2/4 | +0.99% / +2.36% |
| Bulk download | 92.66% → 96.93% | 0/4 → 2/4 | +0.08% / +2.94% |

Upload results varied across the four matched blocks. Stock shared
upload throughput ranged from 507.2 to 631.2 MB/s and stock upload
ratios ranged from 92.54% to 116.45%. Lazy download ratios ranged
from 94.38% to 101.82%, with two below the original 95% floor.
Four of eight floors passed on the candidate overall. The frozen
holdout requires every pair to pass.

### Reject capped native throughput windows

A [six-second Wave 4 diagnostic](evidence/mesh-mixed/h2-wave4-capped-windows.json)
verified 3,183,631 operations in-window and 16 in drain. All nine
authenticated HTTP/2 socket tests passed. The closed-loop recorder
has a 100,000-operation limit per load, and 30 of the 32 windows
reached it. Every shared arm reached the limit. Dividing capped
completions by the full window length produced the same apparent
546.1 MB/s throughput in those arms. This run supplies no eligible
throughput pair.

The native runner now rejects a window when the verified cohort,
including drain, reaches its recorded operation limit. The regression
test covers both native classes. Replaying these records rejected all
30 capped windows and accepted both uncapped windows. Use a shorter
window when the load approaches the limit.

### Recheck Wave 4 H2 with uncapped four-second windows

The [corrected Wave 4 screen](evidence/mesh-mixed/h2-wave4-lazy-capacity.json)
reused the checksum-pinned stock `53a243efd` and lazy-capacity
`d8c454321` releases. It used four-second windows, zero warm-up, one
connection and eight offered workers with the original class limits.
The runner at `167b3f296` enforced the recorder limit. The largest
cohort used 81,223 of 100,000 records.

All 32 windows verified 2,478,371 in-window operations and 256 in
drain. Nine authenticated H2 tests passed. Neither release cleared
a 95% floor in any of the eight matched pairs.

| Profile | Median isolated/shared rate, stock → lazy | Median absolute rate change, shared / isolated |
| --- | ---: | ---: |
| Bulk upload | 91.37% → 93.17% | +0.18% / +2.02% |
| Bulk download | 92.69% → 93.02% | −0.20% / −0.18% |

The lazy upload ratios ranged from 92.59% to 93.97%, and the lazy
download ratios from 91.96% to 94.22%. The timer remains
experimental and the original holdout stays open.


### Compose immediate sends and ready queue permits on Wave 4

The [composition patch](experiments/h2-wave4-send-composition.patch)
applies with `git apply --unidiff-zero` to the pinned Wave 4 lazy-capacity
source `d8c454321`.
It adds immediate header and FIN writes and an immediate attempt to
acquire the private send queue permit. Pending capacity and queue
waits still use their deadlines. The receive path is unchanged.

The [paired comparison](evidence/mesh-mixed/h2-wave4-send-composition.json)
used the checksum-verified lazy-capacity release and candidate
`a99910203` for 32 matched four-second windows. Both used one
authenticated H2 connection, eight workers, one RPC slot and seven
bulk slots with the original byte and operation limits. Formatting,
focused strict Clippy, six queue tests and nine authenticated H2
socket tests passed. All windows verified 2,425,695 in-window
operations and 256 in drain. The largest cohort used 81,011 of
100,000 records.

| Profile | Median isolated/shared rate, control → composition | Floors passed, control → composition | Median absolute rate change, shared / isolated |
| --- | ---: | ---: | ---: |
| Bulk upload | 93.23% → 92.10% | 1/4 → 0/4 | +0.38% / −0.31% |
| Bulk download | 92.02% → 97.52% | 1/4 → 2/4 | −4.35% / +1.08% |

Both builds cleared two of eight floors. The higher download ratio
coincided with lower shared download throughput. The composition
remains experimental and the frozen holdout stays open.


## Eight-stream holdout

The split pool missed **1 of 32 latency limits** and
**8 of 48 throughput floors**. Every pair must pass.
All 48 mixed windows made progress on both classes. The 112 holdout
windows verified 396,942 RPCs and 1,073,232 bulk operations without
errors, timeouts or refusals. Each window used one connection. The highest
reported class queue depth was 7 and the largest class charge was
274,224 bytes. The [full report](evidence/mesh-mixed/eight-855c7bd2b.report.json)
includes per-class queue delays, process memory, verified byte counts
and the individual misses.

Each row shows the median of four window p99 values or useful rates.
The shared pool at `0d360c80f` is on the left and the split pool at
`855c7bd2b` is on the right. A dash means the workload omitted that
class. Counts compare each pair against its own limit before any
aggregation. Lower p99 and higher useful throughput are better.

| Carrier | Workload | RPC p99 (ms) | Useful bulk (MiB/s) | p99 / rate misses |
| --- | --- | ---: | ---: | ---: |
| H2 | `rpc-only` | 0.57 / 0.55 | — | 0 / 0 |
| H2 | `bulk-up` | — | 124.98 / 120.31 | 0 / 0 |
| H2 | `bulk-down` | — | 127.57 / 129.02 | 0 / 0 |
| H2 | `bulk-down-paused` | — | 8.36 / 7.58 | 0 / 4 |
| H2 | `mixed-up` | 8.18 / 4.67 | 107.20 / 106.99 | 0 / 0 |
| H2 | `mixed-down` | 3.98 / 4.87 | 120.92 / 111.33 | 1 / 0 |
| H2 | `mixed-down-paused` | 33.49 / 31.16 | 7.56 / 7.58 | 0 / 0 |
| H3 | `rpc-only` | 0.85 / 0.99 | — | 0 / 0 |
| H3 | `bulk-up` | — | 43.08 / 44.24 | 0 / 0 |
| H3 | `bulk-down` | — | 51.43 / 49.42 | 0 / 0 |
| H3 | `bulk-down-paused` | — | 8.81 / 7.75 | 0 / 4 |
| H3 | `mixed-up` | 8.42 / 7.56 | 45.99 / 45.58 | 0 / 0 |
| H3 | `mixed-down` | 7.46 / 7.43 | 51.30 / 50.86 | 0 / 0 |
| H3 | `mixed-down-paused` | 1.52 / 1.53 | 8.39 / 8.39 | 0 / 0 |

All eight throughput misses came from paused bulk-only downloads. In
that control no RPC can use the reserved slot. Seven of eight available
slots is 87.5% of the original stream count, below the 95% HTTP/2 and
90% HTTP/3 throughput floors. The measured ratios ranged from 0.843
to 0.915. In mixed uploads median RPC p99 fell on both carriers, but
the second HTTP/2 mixed download took 9.115 ms against a 6.454 ms limit.

These are two different source revisions. The change in pool policy
is one of several differences. Another build used the host during part
of the holdout. Keep isolation opt-in and repeat at a single revision
on an idle host before attributing the differences to the pool policy.
The [release decision](evidence/mesh/performance-855c7bd2b/README.md)
continues to use its own limits.

### Repeat the comparison

Both unoptimized `mesh_bench` builds used Rust 1.100.1 on a ten-core
M1 Pro over loopback. The [published records](evidence/mesh-mixed/eight-855c7bd2b.trials.jsonl.gz)
include all 112 calibration windows and all 112 subsequent holdout
windows. The [policy](evidence/mesh-mixed/eight-855c7bd2b.limits.json) came
from the unpartitioned calibration windows and was fixed before the
holdout. Its SHA-256 is `7cfc3d7f03bdda109e9770cf17024572fd0bdb16b225625a7b66af258fa3ad06`.

Run the public replay from the repository root. It checks the paired
records and regenerates the calibration limits, byte totals, summaries,
threshold failures and per-profile decisions. Validating each raw
latency sample separately requires the original local inputs.

```sh
python3 -I -B scripts/test_mesh_mixed_report.py PublishedMixedLoadTests
```

For a fresh measurement use the [six-stream procedure](#reproduce-the-six-stream-run)
with each revision's dev build of the same example and these
settings. Change the two revision and executable arguments separately.
Use a fresh calibration and reserve the second run for the holdout.

```sh
--streams 8 --rpc-slots 1 --bulk-slots 7 --workers 2 \
--call-c 1 --call-in 256 --call-out 1024 --bulk-k 8 --bulk-bytes 32768 \
--pause-ms 25 --warm-ms 750 --duration-s 6 --min-samples 100 --rounds 4 --seed 741
```

## Eight streams under contention

Reserving a stream for short calls kept them moving in all four heavy
paused-reader trials. Two of the four unpartitioned trials completed **zero
calls**. The smaller transfers also exposed a trade-off. With isolation,
HTTP/2 mixed uploads lost useful throughput and HTTP/3 mixed downloads had
higher RPC p99. Isolation stays opt-in. This exploration used two repeats on
a shared host. It has no frozen limits or holdout and leaves the six-stream
result below unchanged.

### One caller and eight bulk workers

Each side used one connection with eight streams. The shared pool let
either class use all eight. The partition reserved one for RPC and seven for
bulk. Each bulk operation transferred 32 KiB. The paused reader waited
25 ms. The table gives the median of two window p99 values and the median
useful throughput, counting only verified bytes in the measured interval.
A dash means the profile did not offer that class.

| Carrier | Profile | Shared p99 (ms) | Split p99 (ms) | Shared MiB/s | Split MiB/s |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/2 | `bulk-down` | — | — | 115.56 | 84.34 |
| HTTP/2 | `bulk-down-paused` | — | — | 8.37 | 7.28 |
| HTTP/2 | `bulk-up` | — | — | 91.28 | 104.73 |
| HTTP/2 | `mixed-down` | 16.20 | 6.65 | 75.81 | 92.38 |
| HTTP/2 | `mixed-down-paused` | 42.19 | 32.85 | 7.34 | 7.42 |
| HTTP/2 | `mixed-up` | 22.58 | 24.19 | 66.92 | 55.02 |
| HTTP/2 | `rpc-only` | 0.76 | 0.62 | — | — |
| HTTP/3 | `bulk-down` | — | — | 36.87 | 33.88 |
| HTTP/3 | `bulk-down-paused` | — | — | 8.35 | 7.57 |
| HTTP/3 | `bulk-up` | — | — | 31.66 | 35.67 |
| HTTP/3 | `mixed-down` | 13.12 | 19.03 | 40.27 | 39.14 |
| HTTP/3 | `mixed-down-paused` | 3.60 | 2.72 | 8.19 | 8.18 |
| HTTP/3 | `mixed-up` | 28.94 | 19.01 | 31.89 | 34.28 |
| HTTP/3 | `rpc-only` | 2.62 | 1.73 | — | — |

All 56 windows passed native validation. The shared pool completed 77,638
calls and 200,637 bulk operations. The partition completed 86,890 calls
and 195,799 bulk operations. Neither side reported errors, refusals or
timeouts. Each mixed window recorded at least 283 overlapping operations
with shared capacity and 287 with partitioned capacity. Both peaked at
eight active streams and 274,224 charged bytes. The maximum queue depth
rose from two to seven. The longest observed RPC queue delay fell from
480.08 ms to 0.69 ms.

### Larger paused downloads

Both follow-ups used 128 KiB downloads with a 125 ms pause and a one
second warmup. The order alternated within each HTTP version. Each cell
shows the first and second repeat in that order.

| Offered calls + bulk | Carrier | Shared calls completed | Split calls completed | Shared p99 (ms) | Split p99 (ms) |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 + 12 | HTTP/2 | 66, 0 | 97, 104 | 1,899.07, unavailable | 165.22, 134.57 |
| 1 + 12 | HTTP/3 | 0, 171 | 3,026, 2,872 | unavailable, 2,347.21 | 14.13, 15.81 |
| 2 + 7 | HTTP/2 | 131, 308 | 300, 312 | 147.45, 131.06 | 136.79, 143.38 |
| 2 + 7 | HTTP/3 | 6,155, 6,929 | 6,072, 8,840 | 7.66, 7.26 | 16.60, 10.81 |

With one caller and twelve transfers, the shared HTTP/2 second window
and HTTP/3 first window had no latency samples or overlap. They failed
validation even though bulk work continued. Neither is assigned a latency.
With two callers and seven transfers, all eight windows passed. Reserving
two streams for calls and six for bulk increased HTTP/3 p99 in both
repeats. Useful HTTP/3 throughput fell from 6.77 and 6.75 MiB/s to
5.69 and 5.62 MiB/s.

### Reproduce the eight-stream probes

The [72 sanitized records](evidence/mesh-mixed/eight-stream-probes.jsonl.gz)
retain the window settings, ordering, revisions, binary digest, native
counters, per-class latency and validation results. The two failed records
carry a reason and null latency. They are excluded from any claim of
successful validation. The driver recorded its original pre-rebase revision
`d659fb52b`. The benchmark driver, workload validator and report script
are byte-identical at the published `0b2935fe2`. The same Rust 1.100.1
binary ran both sides on macOS arm64, Apple M1 Pro, with two runtime
workers and a 256-byte request and 1,024-byte reply.

The probes used Cargo's **unoptimized dev profile**. At the binary
revision below, build with `CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
cargo +1.100.1 build --locked -p tunnel-transport --features http3 --example mesh_bench`.
Set `BINARY` to the absolute path of `debug/examples/mesh_bench` under
that target directory. The measured binary had SHA-256
`68fe785a6aedc2c1512050809d6700a606e601dfe0ae849e64bf5773c777b6ed`. Use fresh output
files for each run.

```sh
revision=c8fcc9ccccb6a0243714c5a55b861aa1163423d4
out=$(mktemp -d)
python3 -I -B scripts/mesh-mixed-load.py \
  --link loopback --mode h2 --mode h3 --toolchain rustc-1.100.1 \
  --baseline-revision "$revision" --candidate-revision "$revision" \
  --baseline-binary "$BINARY" --candidate-binary "$BINARY" \
  --baseline-out "$out/baseline.jsonl" --candidate-out "$out/candidate.jsonl" \
  --rounds 2 --streams 8 --rpc-slots 1 --bulk-slots 7 --workers 2 \
  --call-c 1 --call-in 256 --call-out 1024 --bulk-k 8 --bulk-bytes 32768 \
  --pause-ms 25 --warm-ms 750 --duration-s 6 --min-samples 100 \
  --seed 741 --calibration-only
```

For the larger downloads, select `--profile mixed-down-paused` and set
`--bulk-bytes 131072 --pause-ms 125 --warm-ms 1000`. The one-caller run
used `--bulk-k 12 --min-samples 32`. The two-caller run used
`--call-c 2 --bulk-k 7 --rpc-slots 2 --bulk-slots 6 --duration-s 8`
and retained the 100-sample minimum.

## Six streams with FIFO handoff

**This holdout missed 21 checks.** Twelve were RPC p99 limits and nine
were throughput floors. All 535,554 operations returned the expected bytes
(365,480 calls and 170,074 bulk segments). No holdout run reported an error,
refusal or timeout. Each mixed run used one connection and showed both
kinds of traffic in flight together. The minimum overlap was 472 operations.

The same binary at `40f8da48b008c4d8ee2e28caefbf1e852d1e9d66` ran both
settings on shared macOS arm64 with Rust 1.100.1. The baseline used a
shared six-stream pool. The candidate reserved two slots for calls and four
for bulk transfers. The offered load was two calls and four bulk segments.
A call sent 256 bytes and received 1,024 bytes. A segment held 131,072 bytes.
The paused reader waited 125 ms. Each loopback trial used two workers, a
1.5 s warmup, a 14 s measurement window, seed 741 and at least 100 samples.
Four counterbalanced repeats produced 56 pairs for calibration and 56
fresh pairs for the holdout.

The [frozen policy](evidence/mesh-mixed/fifo-six-calibration.limits.json)
records the calibration medians and median absolute deviations. Three
relative deviations rounded up to five percentage points set each budget,
bounded to 10–25% for p99 growth and 5–20% for throughput loss. The
pre-run policy SHA-256 was
`bb440bb435bcc62a0c4afce60538564301b24262a18fe564f095317ba2440618`.
The [report](evidence/mesh-mixed/fifo-six-report.json) and
[224 trial records](evidence/mesh-mixed/fifo-six-trials.jsonl.gz) retain
both campaigns, queue peaks, charged bytes, resident memory and the
individual misses. The runner checkout changed between campaigns.
Both used the same `scripts/mesh-mixed-load.py` Git blob
`2d8e77f605f0d31b5b80c7098b33e2e25cef75d4` and executable SHA-256
`21c0799811c1d64bfae3de2239713955260562f895aa61b487f2c651301db979`.

Values show the median of four measurements for each setting, shared
pool → partitioned. Every pair must satisfy its own limits.

| Transport and profile | RPC p50 / p95 / p99 (ms) | Useful bulk MiB/s | Allowed p99 growth / minimum throughput ratio | p99 / throughput misses |
| --- | --- | --- | --- | --- |
| H2 `rpc-only` | 1.38 / 7.52 / 19.30 → 0.78 / 3.75 / 9.40 | — | +25% / — | 1 / 0 |
| H2 `bulk-up` | — | 22.72 → 28.25 | — / 0.80 | 0 / 0 |
| H2 `bulk-down` | — | 26.21 → 25.68 | — / 0.80 | 0 / 1 |
| H2 `bulk-down-paused` | — | 3.42 → 3.54 | — / 0.85 | 0 / 0 |
| H2 `mixed-up` | 6.04 / 25.35 / 60.34 → 7.29 / 35.78 / 78.22 | 21.39 → 15.70 | +25% / 0.80 | 2 / 3 |
| H2 `mixed-down` | 4.05 / 16.70 / 38.68 → 4.26 / 14.19 / 24.53 | 33.26 → 32.93 | +25% / 0.80 | 1 / 1 |
| H2 `mixed-down-paused` | 5.49 / 132.41 / 139.14 → 4.41 / 131.97 / 139.66 | 3.43 → 3.37 | +15% / 0.90 | 0 / 0 |
| H3 `rpc-only` | 2.04 / 8.47 / 18.46 → 2.09 / 10.78 / 24.11 | — | +25% / — | 3 / 0 |
| H3 `bulk-up` | — | 16.22 → 19.12 | — / 0.80 | 0 / 0 |
| H3 `bulk-down` | — | 14.58 → 16.92 | — / 0.80 | 0 / 0 |
| H3 `bulk-down-paused` | — | 3.76 → 3.71 | — / 0.95 | 0 / 1 |
| H3 `mixed-up` | 20.11 / 66.69 / 105.70 → 19.83 / 62.58 / 107.53 | 14.00 → 15.33 | +25% / 0.80 | 2 / 1 |
| H3 `mixed-down` | 16.57 / 51.19 / 96.76 → 17.99 / 67.05 / 110.34 | 19.85 → 15.46 | +25% / 0.80 | 1 / 2 |
| H3 `mixed-down-paused` | 2.25 / 11.90 / 25.56 → 2.48 / 13.81 / 29.08 | 3.71 → 3.67 | +25% / 0.95 | 2 / 0 |

HTTP/2 mixed downloads had a lower median p99 with the partition, but
one repeat missed both limits. Four p99 misses occurred without any bulk
traffic, and two throughput misses occurred without any calls. The host
was shared with builds. These runs establish concurrent progress and
correct responses, and leave the cause of the timing differences open.
The earlier five-stream experiment used a different binary and slot
count. It cannot isolate the effect of FIFO handoff. Keep isolation opt-in.

### Reproduce the six-stream run

Use a clean checkout of the executable revision above. Run the scripts from
a clean checkout containing the calibration helper. Keep both output
directories outside the checkout. The runner binds the configuration to
the actual executable digests and host. A local rebuild may require a new
calibration even at the same revision.

```sh
# In the executable checkout
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
rev=40f8da48b008c4d8ee2e28caefbf1e852d1e9d66
test "$(git rev-parse HEAD)" = "$rev" || exit 1
cargo +1.100.1 build --locked -p tunnel-transport --features http3 --example mesh_bench || exit 1
binary="$(cd "${CARGO_TARGET_DIR:-target}/debug/examples" && pwd)/mesh_bench"

# In the scripts checkout, in the same shell
out="$(mktemp -d)"
run_six_streams() {
  stage="$1"
  shift
  mkdir "$out/$stage" || return 1
  printf '%s\n' "$out/$stage" > "$out/$stage.outpath"
  python3.14 -I -B scripts/mesh-mixed-load.py --link loopback \
    --baseline-revision "$rev" --candidate-revision "$rev" \
    --baseline-binary "$binary" --candidate-binary "$binary" \
    --baseline-out "$out/$stage/baseline.jsonl" \
    --candidate-out "$out/$stage/candidate.jsonl" \
    --toolchain rustc-1.100.1 --streams 6 --rpc-slots 2 --bulk-slots 4 \
    --call-c 2 --bulk-k 4 --pause-ms 125 --bulk-bytes 131072 \
    --rounds 4 --warm-ms 1500 --duration-s 14 --min-samples 100 \
    "$@" > "$out/$stage.log"
}
run_six_streams calibration --calibration-only || exit 1
python3.14 -I -B scripts/mesh-mixed-calibration.py \
  --calibration "$out/calibration.outpath" --draft "$out/draft.json"
```

The draft uses only baseline samples and has no approval. Check each
median, deviation and limit. Save the approved copy as `$out/reviewed.json`
with `status` set to `reviewed`, a named `reviewed_by` and an ISO 8601
`reviewed_at` timestamp with offset. Freeze its digest before running
fresh pairs. A missed limit returns a nonzero status. Keep the log and
generate the report even when that happens.

```sh
digest="$(shasum -a 256 "$out/reviewed.json" | cut -d' ' -f1)"
status=0
run_six_streams holdout --threshold-policy "$out/reviewed.json" || status=$?
python3.14 -I -B scripts/mesh-mixed-report.py \
  --calibration "$out/calibration.outpath" --holdout "$out/holdout.outpath" \
  --policy "$out/reviewed.json" --expected-policy-sha256 "$digest" \
  --report-json "$out/report.json" --sanitized-evidence "$out/trials.jsonl.gz" || exit 1
test "$status" -eq 0
```

## Five streams before FIFO handoff

**The five-slot partition missed 27 performance checks.** Eight misses
concerned RPC p99 latency and 19 concerned useful bulk throughput. The
[RPC isolation and mixed-load trials](github-issue-acceptance.md#peer-transport)
verified the response bytes and observed concurrent RPC and bulk work in
every mixed holdout run. These local results leave performance acceptance open.

## Five-stream experiment design

The comparison uses two transports, seven profiles, four counterbalanced
repeats and two runtime settings. Each campaign includes 56 pairs, or 112
measurements. The same binary ran with `isolation=0` for the baseline and
`isolation=1` for the candidate. Both campaigns predate FIFO handoff.

| Setting | Value |
| --- | --- |
| Binary source revision | `6f607d5ecfc482344cdd5b4e80449d9aab465a07` |
| Binary SHA-256, both variants | `1324b317338761724a0dacaf9ab47f72c03b952b7eff52026f061eaa6bae4d29` |
| Transport and link | HTTP/2 and HTTP/3 over local loopback |
| Per-run window | 1.5 s warmup, 14 s measurement |
| Connection and streams | one connection, five streams with two RPC slots and three bulk slots |
| RPC load | concurrency 2, 256-byte request, 1,024-byte reply |
| Bulk load | two workers, four 128 KiB segments |
| Stalled-reader load | 125 ms pause on download profiles |
| Rounds | four counterbalanced repeats per transport/profile |
| Threshold policy | frozen SHA-256 `f9584388104d239d05b4661bea26be2b4f8a20d24fafc50ce628415da6de89ad` |

The binary predates the FIFO fix, so these measurements do not describe the
fixed implementation. The run records also name different runner commits for
calibration (`0ac809decb7770cf754e9b79dc37c065a61e8f98`) and holdout
(`21530c02a2728e1e5b92c77206cb378703348a4e`). Their mixed-load script blobs
differ only in loading the loopback helper once at startup; the holdout blob
matches the current pinned validator source. The reporter independently
revalidates both campaigns with that pinned source.

## Frozen per-profile limits

The holdout compares each candidate repeat with its matched baseline repeat.
The RPC limit caps candidate p99 growth; the bulk floor applies to the ratio
of verified useful bytes per second.

| Transport / profile | Maximum RPC p99 regression | Minimum useful bulk throughput ratio |
| --- | ---: | ---: |
| H2 `rpc-only` | 25% | — |
| H2 `bulk-up` | — | 0.80 |
| H2 `bulk-down` | — | 0.80 |
| H2 `bulk-down-paused` | — | 0.95 |
| H2 `mixed-up` | 25% | 0.80 |
| H2 `mixed-down` | 25% | 0.80 |
| H2 `mixed-down-paused` | 10% | 0.85 |
| H3 `rpc-only` | 25% | — |
| H3 `bulk-up` | — | 0.80 |
| H3 `bulk-down` | — | 0.80 |
| H3 `bulk-down-paused` | — | 0.95 |
| H3 `mixed-up` | 15% | 0.80 |
| H3 `mixed-down` | 25% | 0.80 |
| H3 `mixed-down-paused` | 25% | 0.90 |

## Holdout performance

Latency values are medians of the four per-run percentiles, in p50/p95/p99
order. Throughput is useful verified MiB/s, also the median of four runs. A
ratio above 1.00 means the isolated variant moved more useful bulk bytes. The
policy evaluates each matched pair, so an aggregate median can improve while
individual pairs still miss a limit.

| Transport / profile | RPC p50/p95/p99 ms, base → isolated | Useful bulk MiB/s, base → isolated (ratio) | Misses, p99 / throughput | Per-profile reading |
| --- | --- | --- | --- | --- |
| H2 `rpc-only` | 2.16/12.71/32.79 → 1.85/10.78/27.08 | — | 0 / — | RPC-only control; all four p99 checks met. |
| H2 `bulk-up` | — | 18.12 → 28.31 (1.56) | — / 1 | Upload-only; one isolated run missed its throughput floor. |
| H2 `bulk-down` | — | 27.27 → 34.89 (1.28) | — / 0 | Download-only; all throughput checks met. |
| H2 `bulk-down-paused` | — | 3.22 → 2.65 (0.82) | — / 4 | Paused reader; all four isolated runs missed the 0.95 floor. |
| H2 `mixed-up` | 6.39/39.60/89.54 → 4.86/21.50/45.28 | 15.25 → 21.92 (1.44) | 0 / 0 | RPCs beside uploads; all checks met. |
| H2 `mixed-down` | 5.52/25.81/64.47 → 3.65/18.51/40.10 | 21.18 → 29.46 (1.39) | 1 / 1 | RPCs beside downloads; one p99 and one throughput check missed. |
| H2 `mixed-down-paused` | 13.68/142.71/156.44 → 11.78/141.14/151.76 | 2.54 → 2.55 (1.01) | 0 / 0 | RPCs beside a paused download; all checks met. |
| H3 `rpc-only` | 3.47/18.87/41.91 → 3.62/23.86/51.88 | — | 2 / — | RPC-only control; two p99 checks missed despite the median staying within 25%. |
| H3 `bulk-up` | — | 14.93 → 10.60 (0.71) | — / 2 | Upload-only; two throughput checks missed. |
| H3 `bulk-down` | — | 15.79 → 23.35 (1.48) | — / 1 | Download-only; one throughput check missed. |
| H3 `bulk-down-paused` | — | 3.66 → 2.83 (0.77) | — / 4 | Paused reader; all four isolated runs missed the 0.95 floor. |
| H3 `mixed-up` | 17.57/65.15/106.93 → 10.98/47.72/86.17 | 12.29 → 16.38 (1.33) | 1 / 1 | RPCs beside uploads; one p99 and one throughput check missed. |
| H3 `mixed-down` | 20.78/84.74/152.82 → 14.00/53.82/95.82 | 10.61 → 15.97 (1.50) | 1 / 1 | RPCs beside downloads; one p99 and one throughput check missed. |
| H3 `mixed-down-paused` | 1.68/11.47/29.45 → 2.30/16.08/36.77 | 3.52 → 2.71 (0.77) | 3 / 4 | Paused reader; three p99 checks and all four throughput checks missed. |

## Byte and resource checks

The native validator accepted all 112 holdout rows. Each row had exactly one
peer dial. All 48 mixed rows reported positive RPC/bulk overlap. The validator
rechecked request and reply counts and exact byte totals before crediting useful
work.

| Holdout load class | Load rows | Verified operations | Request bytes | Reply bytes | Useful bytes | Errors / timeouts / refusals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RPC | 64 | 254,329 | 65,108,224 | 260,432,896 | 325,541,120 | 0 / 0 / 0 |
| Bulk | 96 | 162,978 | 8,996,651,008 | 12,365,201,408 | 21,361,852,416 | 0 / 0 / 0 |

The following resource figures are for the isolated holdout variant. Queue and
user-charged bytes are maxima across the four repeats. RSS is the maximum
`wait4` peak for each process. CPU is the median `wait4` CPU seconds across the
four repeats. Client and server peaks remain separate.

| Transport / profile | Peak queue / charged bytes | Wait4 peak RSS MiB, client / server | Wait4 CPU seconds, client / server |
| --- | --- | --- | --- |
| H2 `rpc-only` | 0 / 4,960 | 11.33 / 11.33 | 2.91 / 3.23 |
| H2 `bulk-up` | 2 / 529,088 | 11.86 / 11.91 | 5.09 / 6.60 |
| H2 `bulk-down` | 2 / 529,088 | 11.69 / 11.52 | 3.73 / 3.58 |
| H2 `bulk-down-paused` | 2 / 396,816 | 11.45 / 11.45 | 0.44 / 0.37 |
| H2 `mixed-up` | 2 / 534,048 | 12.03 / 11.97 | 4.57 / 6.58 |
| H2 `mixed-down` | 2 / 534,048 | 11.61 / 11.64 | 3.39 / 4.67 |
| H2 `mixed-down-paused` | 2 / 401,776 | 11.56 / 11.56 | 0.49 / 0.50 |
| H3 `rpc-only` | 0 / 4,960 | 12.84 / 12.83 | 3.49 / 3.44 |
| H3 `bulk-up` | 2 / 529,088 | 13.45 / 13.17 | 7.16 / 5.56 |
| H3 `bulk-down` | 2 / 396,816 | 14.31 / 13.98 | 6.62 / 8.19 |
| H3 `bulk-down-paused` | 1 / 396,816 | 14.22 / 13.72 | 1.70 / 1.38 |
| H3 `mixed-up` | 2 / 401,776 | 13.31 / 13.56 | 6.55 / 8.58 |
| H3 `mixed-down` | 2 / 534,048 | 13.69 / 14.11 | 5.01 / 6.77 |
| H3 `mixed-down-paused` | 1 / 534,048 | 13.77 / 13.73 | 4.93 / 5.09 |

## Sanitized evidence and regeneration

[`report.json`](evidence/mesh-mixed/report.json) contains policy limits,
calibration and holdout summaries, per-profile interpretations, and SHA-256
digests of the original JSONL and log bytes. The deterministic gzip
[`trials.jsonl.gz`](evidence/mesh-mixed/trials.jsonl.gz) contains 224 selected
per-row measurements (27,840 compressed bytes). It excludes input paths, host
details, credentials, and raw request or reply payloads. The policy file and
source measurements were read without modification.

To report another matched campaign, provide its two `.outpath` files and the
reviewed policy's expected digest. The output paths must be new files.

```sh
python3.14 -I -B scripts/mesh-mixed-report.py \
  --calibration <calibration.outpath> \
  --holdout <paired-holdout.outpath> \
  --policy <reviewed-policy.json> \
  --expected-policy-sha256 <reviewed-policy-sha256> \
  --report-json <new-report.json> \
  --sanitized-evidence <new-trials.jsonl.gz>
```

The reporter runs the bundled `scripts/mesh-mixed-load.py` and records
its SHA-256. The recorded five-slot run used
`7d0ac0311a82a370ac75f4f862804704504782839c58a445fc2919fad9590595`.
No Git history is needed. A successful run reproduces the native validation,
summaries and threshold failures in the runner log. Check
`holdout.log_verdict` and `holdout.threshold_misses_by_kind` for the
performance result.

### Return H2 receive credit in the DATA poll

Both binaries used the same private `h2 0.4.21` source and locked graph.
The [dependency patch](experiments/h2-wave4-receive-credit-dependency.patch)
adds a receive operation that returns the frame's credit under the same lock
that dequeues it. The [Meshmallow patch](experiments/h2-wave4-receive-credit-mesh.patch)
uses it in the body reader. The control returns the same frame credit in a
separate call. Apply the patches with `git apply --unidiff-zero` to their
respective source trees. The base Agent Uplink revision is `d8c454321`.

Strict focused Clippy and nine authenticated socket tests passed. The matched
physical Mac run verified 2,377,219 operations in 32 four-second windows and
256 during drain. Each profile had four matched windows for each binary and
each topology. The largest cohort was 80,194 verified operations, below the
guard. Positive throughput changes below mean the candidate was faster.

| Direction | Control median isolated/shared | Candidate median isolated/shared | Pairs at 95%, control to candidate | Paired isolated change | Paired shared change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 93.92% | 91.28% | 1 to 0 of 4 | +0.52% | +4.32% |
| Download | 99.29% | 93.00% | 3 to 1 of 4 | −4.26% | +1.00% |

The candidate remains experimental. The original 95% floor and full holdout
remain open. [Pinned binaries and paired results](evidence/mesh-mixed/h2-wave4-receive-credit.json)

### Observe GOAWAY in the native H2 driver

The [h2 dependency patch](experiments/h2-wave4-goaway-driver-dependency.patch)
exposes whether the connection driver has accepted a remote GOAWAY.
The [Agent Uplink patch](experiments/h2-wave4-goaway-driver-agentuplink.patch)
uses that driver-owned state after a pending driver poll when a stream
checkout is waiting. This avoids taking the sender lock to inspect
GOAWAY on those polls. Checkout registration, a late waiter’s direct
sender check, local retirement, and terminal driver outcomes keep their
existing behavior. Apply each patch with `git apply --unidiff-zero`.
The Agent Uplink base is `d8c454321`, and both arms used the same local
`h2 0.4.21` dependency with only the accessor added.

Formatting, strict focused Clippy, the duplex waiter-order test and
four authenticated TCP tests passed. The TCP tests include a live
GOAWAY while stream checkouts are blocked. Two 32-window batches
verified 4,760,898 in-window operations and 511 during drain. One
Cargo invocation overlapped each batch. Both owners reported their
compilers were waiting on the MBX reservation. The batches are
diagnostic and count for no acceptance floors.

| Batch and workload | Control median isolated/shared | Driver median isolated/shared | Pairs at 95%, control to driver |
| --- | ---: | ---: | ---: |
| First, upload | 93.15% | 92.98% | 0 to 1 of 4 |
| First, download | 92.09% | 96.63% | 1 to 3 of 4 |
| Second, upload | 92.83% | 88.06% | 1 to 1 of 4 |
| Second, download | 93.21% | 91.99% | 0 to 1 of 4 |

The first batch’s isolated download throughput rose 2.19% by paired
median. The second batch’s isolated download throughput fell 0.10%
and isolated upload fell 4.38%. The prototype remains experimental.
[Binary pins, overlap observations and paired results](evidence/mesh-mixed/h2-wave4-goaway-driver-diagnostic.json)

#### Repeat without competing build processes

The pinned binaries ran another 32 matched windows. All 64 process
checks immediately before and after each window found no competing
Cargo, compiler or Xcode process. The repeat verified 2,404,741
in-window operations and 256 during drain. The largest verified cohort
was 79,492, below the recorder cap.

| Workload | Control median isolated/shared | Driver median isolated/shared | Pairs at 95%, control to driver | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 92.84% | 92.45% | 0 to 1 of 4 | −1.27% | −1.25% |
| Download | 92.99% | 93.33% | 0 to 0 of 4 | +1.74% | +0.62% |

The driver prototype cleared one of the eight frozen throughput
floors. The full 14-profile holdout remains open.
[Quiet repeat](evidence/mesh-mixed/h2-wave4-goaway-driver.json)

#### Preserve accepted GOAWAY after terminal completion

A connection with no live H2 stream can accept a graceful GOAWAY and
return from the driver’s terminal poll before local checkout sees it.
h2 consumes the received frame while producing the terminal result.
In the follow-up, the
[dependency patch](experiments/h2-wave4-goaway-latch-dependency.patch)
retains a bit after accepting the remote frame. The
[Agent Uplink patch](experiments/h2-wave4-goaway-latch-agentuplink.patch)
publishes the event from the driver on both pending and terminal
polls, including while driving the initial PING. Blocked checkouts
observe the existing notification. The waiter counter and its
synchronous sender probe can be removed. Direct pool and retirement
probes remain available.

Apply these follow-up patches with `git apply --unidiff-zero` after
the two driver patches above. Both binaries use the dependency
latch. The conditional control still only publishes a pending
GOAWAY for registered H2 waiters. The unconditional candidate also
publishes an accepted terminal GOAWAY.

Formatting, strict focused Clippy, five GOAWAY library tests and
four authenticated TCP tests passed. The library regression covers
a held local permit with no active H2 stream, a live stream that can
finish, early and late waiters, and retirement. Both optimized
binaries are [checksum-pinned](evidence/mesh-mixed/h2-wave4-goaway-latch-pins.json).

The [matched comparison](evidence/mesh-mixed/h2-wave4-goaway-latch.json)
validated all 32 windows, with 2,368,307 in-window operations and 256
during drain. The largest cohort had 78,231 verified operations.
All 64 process checks before and after windows found no competing
build process.

| Workload | Conditional median isolated/shared | Unconditional median isolated/shared | Pairs at 95%, conditional to unconditional | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 93.42% | 92.18% | 0 to 0 of 4 | −2.45% | −1.22% |
| Download | 93.74% | 93.43% | 1 to 0 of 4 | +0.91% | +0.61% |

The unconditional candidate remains experimental. The eight targeted
floors and the full 14-profile holdout remain open.

### Poll H2 requests from the connection owner

The [connection-owned request patch](experiments/h2-wave4-connection-owned-requests.patch)
replaces the native H2 server’s per-request Tokio tasks with a bounded
set of request futures polled beside the connection. Stream admission,
queue charges, body budgets and per-stream cancellation stay on their
existing paths. The prototype contains handler poll and destructor
panics to the connection and preserves the task error on the normal
panic path. Apply with `git apply --unidiff-zero` at `d8c454321`.
Both binaries use the same private h2 source from the
[receive-credit screen](#return-h2-receive-credit-in-the-data-poll).

Formatting, strict focused Clippy, three library tests for panic
containment and six authenticated peer tests passed. The peer tests
cover listener survival after a handler panic, planned drain, refusal
on a full connection, GOAWAY, loss of the connection and credit return.
The [matched comparison](evidence/mesh-mixed/h2-wave4-connection-owned-requests.json)
verified 2,419,285 operations in 32 windows and 256 during drain.
The largest verified cohort was 83,154. All 64 process checks were
clear.

| Workload | Spawned median isolated/shared | Inline median isolated/shared | Pairs at 95%, spawned to inline | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 93.32% | 94.11% | 1 to 0 of 4 | −4.05% | −3.24% |
| Download | 92.70% | 92.78% | 0 to 0 of 4 | +2.48% | +2.27% |

The prototype cleared zero of eight frozen floors. Inline polling
also puts synchronous handler work on the H2 driver’s task, so a
blocking handler can delay other requests on its connection in this
design. The shipped implementation retains separately scheduled
request tasks.

### Queue H2 DATA under the capacity poll lock

The [h2 0.4.21 patch](experiments/h2-send-capacity-dependency.patch)
queues a bounded slice of an already charged DATA chunk under the
same lock that observes its send grant. A pending or closed window
leaves the input bytes untouched. The [Meshmallow patch](experiments/h2-send-capacity-mesh.patch)
uses the new operation with the existing reservation size, timeout
and reset classification. End-of-stream remains a separate operation.

Apply the dependency patch to a local copy of h2 0.4.21 and point
Cargo at that copy with a local `[patch.crates-io]` entry. Apply the
Meshmallow patch on `d26d074c8` with `git apply --unidiff-zero`. For
the control use `--include=Cargo.lock` so both binaries resolve the
same local h2 source. The control is `ba61748d4` and the candidate
is `b0121f1bf` in the experiment checkout.

Workspace formatting, strict focused Clippy and all eight authenticated
socket tests passed. The checks cover multiplexing and backpressure,
GOAWAY and refusal, independent TLS configs, deadline extension,
partial-write cancellation and progress on sibling streams.

The [matched comparison](evidence/mesh-mixed/h2-send-capacity.json)
verified 2,491,486 operations in 32 four-second windows and 256
during drain. The largest cohort was 81,397 verified operations.
All 64 process checks were clear. Each profile ran four shared and
four isolated windows per binary with the same frozen policy.

| Workload | Separate median isolated/shared | Fused median isolated/shared | Pairs at 95%, separate to fused | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 92.97% | 93.37% | 0 to 0 of 4 | +0.08% | −0.34% |
| Download | 92.74% | 92.62% | 0 to 0 of 4 | −0.46% | −0.33% |

Both releases cleared zero of eight frozen throughput floors. The
shipped carrier keeps its separate capacity polling and DATA queueing.
The full isolation holdout remains open.

### Batch small H2 DATA frames in the encoder

The [h2 0.4.21 patch](experiments/h2-small-data-dependency.patch)
lets the native carrier retain DATA payloads smaller than 2 KiB in
the existing 16 KiB encoder buffer. This lets small DATA and
adjacent headers share a lower-level write while the existing
flush calls, frame order and flow-control accounting still apply.
Large payloads keep the existing chained write path, with a
larger copied prefix when the encoder has less than 2 KiB staged.
The advertised HTTP/2 frame size and the peer’s stream and byte
limits are unchanged.

Apply the dependency patch to a local copy of h2 0.4.21 and select it
with a local `[patch.crates-io]` entry. Apply the
[carrier patch](experiments/h2-small-data-mesh.patch) on `11b241dbb`
using `git apply --unidiff-zero`. For the control use
`--include=Cargo.lock` so both binaries resolve the same dependency
source. The detached source pins are `e9650e7c1` and `2b8c773cf`.

Workspace formatting, strict focused Clippy and all eight authenticated
socket tests passed. The [matched comparison](evidence/mesh-mixed/h2-small-data.json)
verified 2,489,037 operations in 32 four-second windows and 256
during drain. The largest cohort was 81,790 verified operations
and all 64 process checks were clear.

| Workload | Control median isolated/shared | Batching median isolated/shared | Pairs at 95%, control to batching | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: |
| Upload | 93.39% | 92.54% | 0 to 0 of 4 | +0.50% | +1.51% |
| Download | 93.21% | 92.77% | 0 to 0 of 4 | +0.61% | +1.01% |

Absolute throughput rose modestly, with larger gains on the shared
pool. Both releases missed all eight frozen throughput floors.
The batching patch remains experimental.

### Keep queued H2 DATA credit in the outbound buffer

The [experiment](experiments/h2-inline-data-mesh.patch) carries the
body charge and the sender permit in h2's outbound `Buf` when the
whole application chunk fits the send grant. If the grant requires
an application-level split, both pieces share the original credit.
The final owner releases body counters before returning the sender
permit. h2's own frame splitting moves the buffer through its
existing cursor. The receive path and the configured wire and byte
limits follow the existing implementation.

Apply with `git apply --unidiff-zero` at `1b2888a0f`. The candidate
is `4429f68e0`. The experiment changes the exposed client driver's
generic buffer type. A production integration would need a
compatibility boundary for explicitly typed callers.

Workspace formatting, strict focused Clippy, five queue tests and
eight authenticated socket tests passed. The partial-write regression
holds a full chunk charge while the request is stalled, cancels the
write, verifies that both counters return to zero, and completes a
sibling request. Both locked release binaries passed checksum and
frozen-policy preflight.
[Build and binary checksums](evidence/mesh-mixed/h2-inline-data-build.json)

The [matched run](evidence/mesh-mixed/h2-inline-data.json) verified
2,504,431 operations in 32 four-second windows and 256 during drain.
The largest cohort was 83,141 verified operations. All 64 process
checks were clear.

| Workload | Control median isolated/shared | Inline median isolated/shared | Pairs at 95%, control to inline | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: |
| Upload | 93.05% | 93.48% | 0 to 1 of 4 | +0.73% | +0.23% |
| Download | 92.87% | 92.64% | 0 to 0 of 4 | +0.22% | +0.45% |

Inline ownership cleared one of eight frozen floors. Both
download arms missed all four floors. The native H2 charge change
remains experimental, and the full isolation holdout stays open.

### Track H2 queued DATA with a single-writer counter

The [patch](experiments/h2-single-writer-mesh.patch) keeps per-sender
byte capacity in an atomic counter. Only the mutable sender subtracts
from it. DATA owners can return credit concurrently after returning
the body charges, with one notification slot for the waiting sender.
The original cooperative budget, deadline and weighted capacity still
apply. The carrier continues to send `Bytes` and retains credit until
the final owner drops. Apply with `git apply --unidiff-zero` at
`ab6b3ffd3`. The candidate source is `749cc700e`.

Workspace formatting, strict focused Clippy, four queue unit tests and
eight authenticated socket tests passed. The budgeted partial-write
test checks the held charge, release after reset and progress on a
sibling stream. The [matched run](evidence/mesh-mixed/h2-single-writer.json)
verified 2,494,278 operations in 32 four-second windows and 256 during
drain. The largest verified cohort was 81,693, and all 64 process
checks were clear.

| Workload | Control median isolated/shared | Single writer median isolated/shared | Pairs at 95%, control to candidate | Paired isolated rate change | Paired shared rate change |
| --- | ---: | ---: | ---: | ---: | ---: |
| Upload | 93.19% | 93.58% | 0 to 0 of 4 | +0.37% | +0.20% |
| Download | 93.03% | 92.64% | 0 to 0 of 4 | +0.29% | +0.89% |

Both binaries missed all eight frozen floors. The counter remains
experimental and the original holdout remains open.

### Use one deadline for each native H2 peer body read

The [patch](experiments/h2-single-receive-deadline-mesh.patch) uses the
native H2 receiver's existing absolute deadline in the peer adapter.
Previously both layers wrapped the same deadline. If the native timer
returned a typed timeout first, the outer wrapper saw an ordinary
completed future and skipped its receive-side cleanup. The patch
clears the receive half on the typed timeout and retains the existing
body accounting and receive-side cancellation policy. Apply with
`git apply --unidiff-zero` at `de7b392b2`. The candidate source is
`249bc5cb0`.

Workspace qualification on the integrated candidate
`0499f3f49c587974130332551e6293b643437a15` completed at
2027-01-02T21:04:40+10:00. Formatting and strict workspace Clippy passed.
The locked workspace test command passed 7,320 tests with 480 ignored
across 307 test result summaries. The registered live gates are pending
for this candidate.

The regression failed on the old client receive path. After an initial
timeout, a second receive still reached the open H2 body. The fixed
test holds the response pending and checks that a second receive
reports the ended half. It also holds an upload pending and checks
the same transition on the server while the response still completes.
All six authenticated peer admission and refusal tests passed, as did
workspace formatting and strict focused Clippy.

The [matched comparison](evidence/mesh-mixed/h2-single-receive-deadline.json)
used the same eight offered bulk workers, seven bulk slots and original
95% throughput floors. It verified 2,489,961 operations in 32
measurement windows and 256 during drain. All 64 writer
checks were clear.

| Workload | Nested median isolated/shared | Single median isolated/shared | Pairs at 95%, nested to single | Paired isolated rate change | Paired shared rate change |
|---|---:|---:|---:|---:|---:|
| Upload | 93.30% | 93.11% | 0 to 0 of 4 | +0.45% | +0.84% |
| Download | 93.31% | 92.95% | 0 to 0 of 4 | +0.57% | +0.86% |

Both builds missed all eight floors. The single deadline fixed the
receive-half cleanup in the focused tests. The patch remains staged
for full qualification. Mesh isolation remains open.

### Measure the wake immediately before clean H2 EOF

The existing [slot observations](evidence/mesh-mixed/h2-open-occupancy.json)
give the hold-time reduction needed at the measured occupancy and
fixed shared-pool rate. The separate [receive wake observations](evidence/mesh-mixed/h2-receive-wake.json)
time client polls in the isolated arm. They bound the scale of an
opportunity, with no credit toward the frozen floor.

| Workload | Hold-time reduction required across all four pairs | Median total client receive wake-to-poll per sampled operation |
|---|---:|---:|
| Upload | 6.71–10.52 µs | 12.03 µs |
| Download | 6.51–11.92 µs | 27.94 µs |

The upload response body is empty, so its receive totals cover only
the EOF read. The download totals include DATA wake intervals as
well. These measures come from separate runs. A recorded task wake
also does not prove that both wire directions are already terminal.

The [staged diagnostic](experiments/h2-terminal-wake.patch) records
the first observed wake in the pending interval immediately before
the poll that returns clean EOF. It also counts clean EOF calls with
no measured wake so the per-operation mean includes those calls.
Apply with `git apply --unidiff-zero` at `c2f1f4ad4`. The existing
diagnostic flag selects the measurement. This patch has not yet run.
It keeps permit release, body credit and the frozen holdout unchanged.

### Qualify an earlier bulk slot return at native stream retirement

At the locked h2 0.4.21 revision, the stream state can become closed
when local END_STREAM is queued. The native stream count is decremented
later, after the send queue is empty, no buffered send data remain and
no reset is scheduled. A driver-side experiment needs this retirement
boundary and a clean END_STREAM in both directions. The receive
half's END_STREAM indication and a successful call to finish sending
are insufficient on their own. The [peer stream state](../crates/tunnel-transport/src/peer/streams.rs)
currently retains the class permit until both application halves are
dropped.

A prototype can use the clean retirement event to transfer an exchange
from active-stream accounting to the existing bounded queued-work
budget while the application still drains it. The queued-work charge
has to be acquired before returning the class, connection and
peer/global stream reservations. If no queued place is available, the
exchange keeps the current reservations. The transition must happen
once, and dropping either half or cancelling the call must return
all charges through the existing ownership path. An early transport
retirement report carries neither a successful application result nor
permission to retry a dispatched call.

This experiment also needs to retain inbound flow credit until DATA
is consumed, and to maintain the body charges on every returned chunk.
In particular, an application waiting at a completed stream must not
create an unbounded population of retained responses outside the
active-stream limit. Use an explicit queued-work charge for that
lifetime. A transport notification should only publish the retirement
signal. Acquiring and releasing application reservations under h2's
stream lock would add contention to the frame driver.

The terminal wake diagnostic is the first screen for this design.
The measured wait can help select an implementation, but a paired
holdout still needs the original seven bulk places, one RPC place,
body verification and the original 95% floor. A pure queue handoff
that only fills uncovered slot time reaches a median estimate of
94.45% for uploads and 94.28% for downloads with the observed service
times. A clean-retirement path would have to shorten those service
times as well.

### Observe native H2 retirement before application EOF

The [workspace patch](experiments/h2-native-retirement-workspace.patch)
applies to `c2f1f4ad4e9a9c1798aeb485d8625c2b0031e327` and includes the
terminal-wake measurements. The [dependency patch](experiments/h2-native-retirement-dependency.patch)
applies to the unpacked `h2` 0.4.21 registry crate with SHA-256
`b634322c4924093fe6a6e05ecbe5717cd3c6014934455f4ae8e5cf14ba3264a8`.
Apply each patch at its respective root with `git apply --unidiff-zero`.
For a local build, point the workspace's `[patch.crates-io]` entry for
`h2` at that patched copy. The lockfile change removes only the registry
source and checksum from the pinned `h2` entry.

The probe arms on sampled client streams and records clean retirement at
the native active-stream decrement. It compares that timestamp with the
application's EOF observation and counts samples where retirement arrives
later or is unavailable. It also records outstanding native receive
credit at retirement, which can include data the application has already
read. These observations do not establish wire delivery or remote
application completion. The experiment leaves permit lifetimes and flow
control unchanged. Patch applicability and the dependency digest were
checked locally. The build and socket results follow.

The [32-window run](evidence/mesh-mixed/h2-native-retirement.json)
used the checksum-pinned diagnostic release `d6bfd9e10` in both arms.
The observer was disabled for the control windows. Strict focused
Clippy and 25 example tests passed. All windows used one authenticated
H2 connection, verified 2,479,252 in-window operations and 255 in drain,
and released every admission and byte charge.

All 19,373 sampled operations reached native clean retirement by
the application's EOF observation. In the isolated windows, the
median of the mean lead per sampled operation was 13.25 µs across
the four uploads and 32.90 µs across the four downloads. Upload
samples had zero outstanding native receive credit at retirement.
An isolated download still held up to 32 KiB. The native driver can
therefore retire a stream before the application has consumed and
released all receive credit.

Both observer settings cleared zero of the eight original 95% floors.
The measured lead supports testing a capacity transfer at retirement.
The transfer must account for unread responses and leave native
receive credit and application payload verification with their
existing owners.

#### Keep the pooled link alive through response consumption

The pool's graceful drain currently treats acquiring every local
stream permit as proof that no request still needs the link. Idle
eviction also samples the permit count, along with checkout handles.
Returning a local permit at native retirement would therefore let a
graceful drain close a connection while an application still has a
retired response to read. Holding a checkout handle only protects
against idle eviction. [Pool drain](../crates/mesh-transport/src/pool/actor.rs)
and [link usage](../crates/mesh-transport/src/pool/usage.rs).

A capacity transfer needs a bounded retained-response owner as well
as the existing receive credit. Acquire the queue charge and publish
the retained owner before returning any of the local, peer or class
capacity. If that charge is unavailable, keep the original permits
through application completion. Idle eviction must include retained
owners when it samples the link. Graceful retirement must acquire
all native stream places and wait until there are no retained owners,
under the existing deadline and shutdown conditions. Keeping the
acquired places during this wait prevents another open from racing
the drain. Finish or drop releases the same retained owner once.

The first implementation needs a paused-reader control that observes
clean native retirement, fills the released native place with another
authenticated request, and then starts a graceful drain before the
original reader resumes. It must verify both responses completely and
show that the link closes only after the original reader releases its
retained owner. The queue-full control must show the original permit
lifetime. Reset, cancellation and forced shutdown need separate
observations because each can end without a clean retirement signal.
