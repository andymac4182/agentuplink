# Production deployment and release evidence

## Small AWS HTTP deployment

For one relay, a few exit nodes and workloads that can tolerate downtime,
use the [AWS runbook](aws-http-production.md) and
[launch checklist](https://agentuplink.dev/docs/production). They cover
CloudFront viewer and origin authentication, exit groups, optional Envoy,
monitoring and recovery. Verify the chosen build in your own environment.
The [hosted walkthrough](https://demo.agentuplink.dev/) uses synthetic data
on one machine. Its availability cannot establish an outage or data-loss
target for another installation.

### Verified HTTP build

For a small self-hosted installation, the [AWS runbook](aws-http-production.md#pin-one-verified-build)
pins [`v0.1.0-main.50117198555.dcd40ed9a770`](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.50117198555.dcd40ed9a770).
This is a reproducible starting point for one relay and a few exits.
Run the [traffic checks](aws-http-production.md#decide-whether-to-take-traffic)
before admitting callers in your account. A successful build cannot verify
your origin policy, identity provider, service grants, backups or alarms.

The following checks finished on 17 December 2026 UTC.

| Scope | Evidence |
| --- | --- |
| Source | [All 23 CI jobs](https://github.com/andymac4182/agentuplink/actions/runs/50117198555), [23 applicable native JavaScript jobs](https://github.com/andymac4182/agentuplink/actions/runs/50117286287), [packaging tests](https://github.com/andymac4182/agentuplink/actions/runs/50117198486) and [synthetic AWS fixtures](https://github.com/andymac4182/agentuplink/actions/runs/50117198517) passed. The [rotation run](https://github.com/andymac4182/agentuplink/actions/runs/50117198555/job/154560462399) carried 18,095 records through three default rotations. |
| Downloads | [Five native builds and verifiers, attestations and publication](https://github.com/andymac4182/agentuplink/actions/runs/50130171352) passed. We independently checked archive and checksum attestations, file hashes and release metadata for both Linux and Mac architectures and the Windows exit-only ZIP. The Linux Arm archive passed all seven checks, 22 CLI probes and 12 negative controls again in a fresh container without networking. These attestations do not provide developer signing or macOS notarization. |
| Containers | The [Intel/AMD](https://github.com/andymac4182/agentuplink/actions/runs/50143338721/job/154622140460) and [Arm](https://github.com/andymac4182/agentuplink/actions/runs/50143338721/job/154622140480) tests each ran the relay and two exits. All four [published platform digests](aws-http-production.md#pin-the-container-images) matched the tested image indexes. Each executable matched its attested native archive. We checked for SPDX and SLSA metadata and repeated the [isolated HTTP test](../deploy/docker/verify-http-proxy.md) on Arm. It covered anonymous refusal, direct and group selection, failover and retained revocation across both relay and Redis restarts. |
| Optional Envoy | Using the packaged Apple Silicon binaries with the [local fixtures](../examples/envoy/README.md), both exits reached both Envoys and both virtual hosts. The Node SDK called the group. The relay kept caller and workload credentials separate. Requests still succeeded with one gateway offline and then with one exit offline. A failed authorization check and an unavailable authorization service each produced zero backend calls. |
| Enrollment and recovery | The same packaged programs passed the [enrollment exercise](../deploy/aws/verify-enrollment.py), including scoped revocation. All 18 [recovery cases](recovery-cli.md#rehearse-a-release-before-admitting-traffic) passed against an isolated Redis primary. They covered restoring synthetic records, retaining revocations and refusing stale or replayed approvals. |

The packaged exercises used isolated fixtures. The measurements below
describe a separate AWS installation running an earlier pinned release.

### Hosted HTTP rehearsal on 16–17 December 2026 UTC

The demo used the [verified Arm64 build at `b246d52d`](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.49884541879.b246d52dee43)
with the guest instructions, selector and live monitor updates tracked in
[M6-C312](tasks.md). These observations describe that deployment only.

| Exercise | Result |
| --- | --- |
| [HTTP payload checks](http-load.md) | With each of HTTP/1.1 and HTTP/2, the operator Mac verified 96/96 calls through the hosted group (48 per exit) and 96/96 through the laptop exit. Each run transferred 42 MiB of useful synthetic payload across 256 B reads, 64 KiB in each direction, 1 MiB uploads and 4 MiB downloads. The driver capped the shared demo at eight starts/s and four concurrent requests. |
| HTTP/2 during rotation | Separate 335-second checks capped at four starts/s verified 1,334/1,334 small responses on the hosted group (667 per exit) and 1,330/1,330 through the laptop. End-to-end p95 was 295 ms and 823 ms respectively. The laptop supervisor reported one data-socket rotation. The guest checks still passed after the tests. |
| Guest walkthrough | Mobile Chromium and WebKit paired, compared both hosted responses, selected each exit and exercised both Envoy routes. Two separate guest sessions ran concurrently. One unused code expired after 181 seconds and an approved browser returned to the signed-out view after 597 seconds. Signed-out calls returned 401. The operator rehearsal also passed with the optional Mac exit stopped. |
| Small burst of reads | From the operator Mac, the Node SDK sent 30 pairs of simultaneous status requests five seconds apart, each using a fresh TLS connection. All 60 returned the expected status, path and query. Each exit handled 30. Median latency was 689 ms and p95 was 812 ms for that route and sample. |
| Guest requests during rotation | One approved session sent a group request every eight seconds. All 45 returned the expected result without a caller retry. Hosted A served seven status requests and Hosted B served eight. Both Envoys participated in the 15 Orders and 15 Reports exchanges. The live counters showed two data rotations on A and one on B. Anonymous requests returned 401 before pairing and after sign-out. |
| Enrollment | Two new Secure Enclave identities joined a separate test group. On Ubuntu Arm the Bash installer ran without Python. That exit used a software key and stayed outside the group. The issued leaves lasted at most one hour. The test covered offline selection, resuming a member and revoking all three registrations. |
| Restart and rotation | All 92 durable catalog records matched across a controlled restart using the current Redis AOF. Both exits rotated their data sockets with no receive timeouts observed. A separate local run exchanged 106,632 records across three default 300-second rotations. |
| Failure and return | Each Envoy and then each exit was offline for 38 seconds in turn. The first rehearsal found a stale status indicator after an exit returned. With the independent monitors installed, 40 of 40 group reads and 25 of 26 direct reads succeeded. The single 503 was a direct call to the stopped exit. All four processes recovered and both cards reported ready. |

On 17 December 2026 UTC, the [operator smoke check](http-production-check.md)
reached the public relay on port 8443 using TLS 1.3 with
`X25519MLKEM768`. The anonymous request returned 401. The authenticated
group request and both direct requests returned 200. The Mac shortcut
sent two more group requests, one per exit, and preserved the path and
query. A separate [guest check](../deploy/aws/check-guest.py) on port 443
confirmed both exit nodes, both Envoys and token exchange before signing
out. The two exit certificates expire on 30 January 2027 and the public
HTTPS certificates on 16 March 2027. Review or remove the
demo on 16 January 2027. The stack has no automatic expiry.

Other guests can make consecutive group calls land on the same exit.
Select **Hosted A** and **Hosted B** individually to demonstrate both.
The [guest guide](https://agentuplink.dev/docs/http-proxy#phone) includes
the host commands, a QR code and a link to the interactive walkthrough.

The [TLS measurements](aws-pqc-compatibility.md) distinguish the hybrid
viewer connection from the classical key exchange observed at the origin.
This exercise used a synthetic issuer, loopback backends and one EC2 host.
It cannot establish resilience to host loss, the safety of restoring an older
snapshot or the behavior of another operator's identity provider and alarms.
Run the [traffic checks](aws-http-production.md#decide-whether-to-take-traffic)
against the chosen release and actual deployment.

### Shared capacity

#### HTTP proxy measurements

The target is **1,000 successful requests/s per exit for every payload
size**. The [capacity check](http-load.md#check-1000-successful-requests-per-second-per-exit)
failed on 18 December 2026 UTC. Use the individual rates when sizing a
deployment. The 4 MiB target alone needs 33.55 Gbit/s per exit for the
response bodies, before accounting for headers and encryption.

The caller, TLS Redis, relay, two direct mTLS WebSocket exits and two
HTTP origins ran on the same machine in each test. The caller used three
HTTP/2 connections. Each group step lasted 335 seconds with 12 requests
in flight and a limit of 2,950 starts/s. The separate pinned runs lasted
60 seconds per exit and size, with 16 requests in flight and up to 1,800
starts/s. Each step had 64 warm-up calls. Rates include time to drain
outstanding requests. CloudFront, Envoy and the public network are outside
these measurements.

##### Catalog work on the HTTP path

Two optimizations reduce the cost of a group request. The first sends
[Redis script identifiers](redis-tls.md) for four frequent reads. Check
that the catalog user has both `EVAL` and `EVALSHA` before upgrading.
The second checks up to two members concurrently. Each check still
requires a grant before inspecting that member's availability. A failed
read stops selection. The relay considers results in UUID order, takes
one round-robin turn, then rechecks the selected service before opening
the stream. It keeps no cached authorization or ownership decision.

We measured these changes separately on a 10-core M1 Pro with Node
26.15.1, two direct mTLS exits and local TLS Redis. Each comparison used
four pairs of fresh stacks in alternating order. Percentages below are
medians of changes within each pair.

* **Script reuse.** At 12 concurrent requests, three HTTP/2 workers and
  16 seconds per size, 465,106 measured calls matched origin receipts.
  The slower exit improved by 5.8% for 256 B replies and 6.3% for 64 KiB
  each way. Redis CPU per call fell by 7.0% and 8.8% respectively.
* **Member selection.** With no added latency, two sets of trials gave
  mixed throughput results. With [2 ms of simulated catalog round trip](http-load.md#separate-caller-delay-from-tunnel-delay),
  all four pairs improved at both concurrency levels. One HTTP/2 worker
  sent 128 measured calls for a 256 B reply after eight warm-ups per
  step. All 2,048 measured calls matched origin receipts.

| Requests in flight | Sequential selection | Paired selection | Group throughput change | p95 latency change |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 14.82 ms | 8.96 ms | +20.2% | −17.5% |
| 12 | 13.94 ms | 8.46 ms | +18.1% | −10.2% |

Selection times are the median of each run's mean. The local delay
fixture also incurs scheduling overhead. These short experiments measure
the effects of individual changes. Use the longer rotation runs to size
a deployment and test with the actual catalog network.

##### Where a request waits

The [same-host timings](http-load.md#follow-a-call-from-the-generator-to-the-origin-and-back)
on a 10-core M1 Pro used relay `49415c446f90`, exit `0640a2fb7809`
and Node 26.15.1. The group completed 79,673 requests and the caller
pinned to exit A completed 100,628. Each matched the origin's receipt,
response body, timestamps and relay head count. Each size used three
HTTP/2 workers, 12 in flight, 64 warm-ups and 20 measured seconds.
The host was 87–100% busy, including other applications. These are
diagnostics on a shared laptop, separate from capacity checks.

| Group payload | Start to origin | Read upload | Origin work | Reply ready to headers | Headers to verified end | Total mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 4.893 ms | 0.007 ms | 0.001 ms | 0.527 ms | 0.133 ms | 5.562 ms |
| 64 KiB each way | 6.519 ms | 0.336 ms | 0.002 ms | 0.898 ms | 0.396 ms | 8.151 ms |
| 1 MiB upload | 12.568 ms | 11.026 ms | 0.004 ms | 1.399 ms | 0.309 ms | 25.306 ms |
| 4 MiB reply | 9.458 ms | 0.021 ms | 0.004 ms | 3.842 ms | 77.791 ms | 91.117 ms |

The relay measures overlapping intervals. For a 256 B reply it spent
0.522 ms on caller identity, 1.466 ms selecting a member and 0.825 ms
on grant checks. Selection took 0.003 ms when the caller pinned A.
Redis executed about 11 scripts per group call and six per pinned call,
including background work. For the small group request, all script
execution together averaged 0.195 ms. That time excludes network and
scheduling delays.

For 4 MiB replies, 85% of mean time came after the caller received
headers. The origin served synthetic data, so its own work before
replying took only microseconds. Inspect the response path, including
tunnel credit, TLS, HTTP/2 delivery and caller validation, before
optimizing service discovery for this payload.

##### Changing concurrency and round-trip time

We repeated the two large group transfers with 12 and 24 requests
in flight. Three caller workers used the same binaries and measured
each step for 20 seconds. The host was 93–98% busy. All 30,675 requests
matched the origins. The samples below count the slower exit and
show the peak observed depth of the relay's 128-entry actor queue.

| Payload | In flight | Slower exit req/s | Group p95 | Commands per call | Peak queue |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 12 | 268.93 | 34.34 ms | 82 | 26 |
| 1 MiB upload | 24 | 297.88 | 65.34 ms | 88 | 70 |
| 4 MiB reply | 12 | 107.68 | 66.50 ms | 205 | 20 |
| 4 MiB reply | 24 | 91.48 | 185.47 ms | 204 | 34 |

Under heavier pressure, 3,883 downloads pinned to A with 48 in flight
and 7,253 group downloads with 64 in flight all passed. At 64 the
slower exit served 80.25/s, p95 was 747 ms and the actor processed
332 commands per call. The sessions survived. These short runs do
not justify increasing the common concurrency setting.

We also added [30 ms of round-trip delay](http-load.md#separate-caller-delay-from-tunnel-delay)
to one link at a time. Each step used four concurrent calls, four
warm-ups and 24 measured requests. All 192 calls matched. Values
are means and include the delay fixture's scheduling cost.

| Payload | Delay on caller link | Delay on tunnel | After headers with tunnel delay |
| --- | ---: | ---: | ---: |
| 256 B reply | 39.44 ms | 70.13 ms | 0.17 ms |
| 64 KiB each way | 46.06 ms | 75.98 ms | 6.02 ms |
| 1 MiB upload | 159.79 ms | 417.90 ms | 0.15 ms |
| 4 MiB reply | 141.25 ms | 1,300.60 ms | 1,229.16 ms |

With 30 ms on the tunnel the exit needs **120 MiB of responses in
flight** for 1,000 replies/s at 4 MiB each. The 2.5 MiB per-exit
credit ceiling is 48 times smaller. At four requests in flight across
the group each exit usually has even less credit available. Adding
another socket that shares this allowance cannot cover the difference.

##### Credit on a delayed tunnel

With the same 30 ms added to the tunnel, we changed only the configured
exit queue. This changes the [advertised credit ceiling](http-forwarding.md#http-windows-on-smaller-relays)
and local replay budget together. At four requests in flight across the
group, we measured 12 calls after four warm-ups per size, then reversed
the order of both queue sizes and payloads. All 144 calls matched.
Values are the medians of each pair of mean request times.

| Exit queue | Credit per stream | 1 MiB upload | 4 MiB reply |
| --- | ---: | ---: | ---: |
| 1 MiB | 32 KiB | 2,670 ms | 4,871 ms |
| 2 MiB | 64 KiB | 913 ms | 2,523 ms |
| 8 MiB | 128 KiB | 461 ms | 1,309 ms |

For the largest reply, doubling credit nearly halved the duration twice.
At 32 KiB the host was only 28% busy on average during the downloads.
This is a case where adding CPU alone leaves the flow-control limit
in place. The default exit queue is 8 MiB.

##### What happens if we raise the 128 KiB ceiling?

A temporary relay increased the maximum initial request and response
credit to 512 KiB for a known pair of loopback exits. We ran the same
matrix with the unmodified relay and identical exit binaries. Each run
used 8,320 KiB per relay session including control space, the standard
8 MiB exit queue, one HTTP/2 caller, two exits, and 30 ms of simulated
tunnel round trip. All 1,152 measured calls matched the origins. Each
step had four warm-ups and 48 calls. We reversed build, concurrency and
payload order on the second pass. Each entry is the median of two runs.

| Payload | In flight across group | Slower exit req/s, 128 → 512 KiB | Group p95, 128 → 512 KiB |
| --- | ---: | ---: | ---: |
| 1 MiB upload | 4 | 4.23 → 13.76 | 519 → 153 ms |
| 1 MiB upload | 12 | 6.60 → 36.43 | 972 → 189 ms |
| 1 MiB upload | 24 | 7.36 → 42.98 | 1,728 → 311 ms |
| 4 MiB reply | 4 | 1.54 → 5.53 | 1,390 → 394 ms |
| 4 MiB reply | 12 | 4.45 → 2.57 | 1,369 → 9,339 ms |
| 4 MiB reply | 24 | 9.01 → 2.46 | 1,360 → 9,765 ms |

At 12 concurrent downloads, median latency improved from 1,328 to
660 ms while p95 rose nearly sevenfold. The
[response budget](../crates/tunnel-http-bridge/src/stream.rs) explains
how this can happen. With the 2.5 MiB pool, each of 64 slots reserves
16 KiB. If requests arrive together and stay open, the first three can
take 512 KiB each. The fourth then gets 64 KiB and the fifth gets just
16 KiB. Earlier grants stay fixed until those streams finish. At 128 KiB
all twelve streams on one exit can receive the same grant.

**Keep the existing ceiling.** This diagnostic used a private build.
The split-window capability says an exit can fragment a response.
A larger grant needs an explicit upper limit from each endpoint,
a choice by the operator, and verification under stalled handlers,
lost acknowledgements, rotation and recovery. These short runs cannot
establish the safety of a larger grant.

##### Separate upload and download credit

We repeated the previous experiment with **only request credit**
increased to 512 KiB. Response credit still started at 128 KiB or
less. We used the same 30 ms delay and 8,320 KiB relay queue in both
builds. Both passes matched all 1,152 measured requests. The table
compares each result with its own control. Rates use the slower exit.

| Group in flight | Upload req/s, 128 → 512 KiB | Upload p95 | Download req/s | Download p95 |
| ---: | ---: | ---: | ---: | ---: |
| 4 | 4.70 → 13.91 | 466 → 148 ms | 1.54 → 1.55 | 1,324 → 1,325 ms |
| 12 | 7.24 → 37.19 | 889 → 187 ms | 4.59 → 4.62 | 1,328 → 1,327 ms |
| 24 | 7.51 → 44.93 | 1,566 → 279 ms | 8.90 → 7.63 | 1,363 → 1,340 ms |

Keeping the response limit removed the long p95 stalls. One pass still
had a slow last download at 24 in flight, which reduced completed calls
per second. These short fixed-count tests include the time to drain.

Without added delay we used three HTTP/2 workers, 64 warm-ups and
12 seconds per step at four and twelve in flight, again in both orders.
All 83,970 calls matched their origins. At twelve, request throughput
for 1 MiB uploads went from 381 to 390/s per exit. CPU per call fell
from 9.65 to 8.74 ms but group p95 increased from 20.57 to 23.99 ms.
The median sampled peak relay queue grew from 1.20 to 3.21 MiB.
The benefit on the delayed link warrants further testing with explicit
per-direction limits. This remains a private experiment.

##### CPU across the seven processes

The [CPU profile](http-load.md#locate-cpu-and-allocation-costs) repeated
the four group tests with macOS stack sampling on the same build.
All 69,847 measured calls matched body, receipt and timing checks. The
table divides process CPU time by validated group calls. The exit and
origin columns each sum both processes. Process measurements include
some setup and warm-up. The caller measures timed work. Rounding can
affect totals.

| Payload | Relay | Exits | Redis | Caller | Origins | Total CPU per call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1.109 ms | 0.698 ms | 0.331 ms | 0.209 ms | 0.095 ms | 2.441 ms |
| 64 KiB each way | 1.397 ms | 1.061 ms | 0.345 ms | 0.342 ms | 0.187 ms | 3.332 ms |
| 1 MiB upload | 3.802 ms | 3.709 ms | 0.536 ms | 1.339 ms | 0.899 ms | 10.286 ms |
| 4 MiB reply | 13.765 ms | 8.320 ms | 0.673 ms | 5.484 ms | 1.299 ms | 29.542 ms |

At the measured cost, 2,000 group requests/s would consume about
20.6 cores for uploads and 59.1 for downloads. This is a work estimate
for this host. It assumes constant per-call cost and perfect parallelism.
A single data connection, bounded credit and the caller can limit
throughput even with free cores.

macOS samples include sleeping threads. On 4 MiB replies all 229 visible
relay SHA-256 samples were in replay fingerprint work. A further 253
relay samples were in AES/GCM. On uploads all 60 visible SHA-256 samples
on the exits were in replay work. A stack count is useful for locating
a function. Use the process table for CPU time and Linux user-space
sampling for shares of active execution.

##### Laptop capacity during rotation

On 18 December 2026 UTC we disabled stack sampling and path timing on
the same M1 Pro build and ran the longer [capacity check](http-load.md#check-1000-successful-requests-per-second-per-exit).
Each exit rotated once per group step. All 1,369,234 group requests
matched their origin receipts. None failed or left a POST outcome
unknown. Only 256 B cleared the rate target on average. Even at that
size, each exit fell below 1,000 completions in 126 of 335 full seconds.
The separate pinned runs verified 351,041 more calls. Both exits cleared
the average for 64 KiB when pinned. The pinned checks use a different
duration and concurrency, so the difference cannot be attributed to group
selection alone.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,227.42 | 1,201.91 | 1,104.68 | 1,104.68 | 8.18 ms | 740,141 |
| 64 KiB each way | 1,274.42 | 1,139.90 | 598.13 | 598.12 | 16.19 ms | 400,750 |
| 1 MiB upload | 370.60 | 415.55 | 269.93 | 269.93 | 30.70 ms | 180,863 |
| 4 MiB reply | 122.18 | 97.27 | 70.86 | 70.86 | 150.27 ms | 47,480 |

| Group payload | Seconds below target per exit | Lowest full second A / B | CPU per verified call | Cores used by test | Host busy |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 126 | 233 / 234 | 2.204 ms | 4.87 | 92.2% |
| 64 KiB each way | 325 | 59 / 59 | 3.461 ms | 4.14 | 99.3% |
| 1 MiB upload | 335 | 195 / 198 | 10.445 ms | 5.64 | 99.7% |
| 4 MiB reply | 335 | 30 / 27 | 28.794 ms | 4.08 | 97.1% |

CPU per call is the sum across all seven processes divided by verified
requests. The cores column divides the same CPU time by elapsed time.
For 4 MiB replies this longer run was within 3% of the 29.542 ms
measured while sampling. The test used about four cores on average while
the ten-core host was 97% busy. Other work on the laptop limits what
these results can tell us about a dedicated system. Sampled peak resident
memory was 40.6 MiB at the relay, 44.5 MiB at A and 42.7 MiB at B.

##### Isolated AWS host

On 18 December 2026 UTC the [disposable EC2 test](http-load-ec2.md)
used one 64-core Graviton `c8g.16xlarge` in Northern Virginia. We verified
[the Linux Arm archive and checksum](https://github.com/andymac4182/agentuplink/actions/runs/50215239909)
at `de3baddd` before starting the host. The relay and exit SHA-256
prefixes were `646eb87b2316` and `acda373af481`. Node was 26.15.0.
The uninstrumented group verified **2,420,061 calls**. Each exit
completed one data rotation at every size. The separate pinned runs verified another
509,577 calls. Every response matched an origin receipt and no POST had
an unknown outcome. The short profiles below used the same binaries.

Both smaller sizes exceeded 1,000 validated requests/s per exit on
average. At those sizes the generator was close to its 2,950/s group
limit. Uploads need a further 1.92× and downloads 6.81× the measured
per-exit throughput to meet the target.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,799.97 | 1,799.98 | 1,471.84 | 1,471.84 | 1.95 ms | 986,137 |
| 64 KiB each way | 1,799.86 | 1,799.81 | 1,471.46 | 1,471.46 | 2.46 ms | 985,880 |
| 1 MiB upload | 491.38 | 491.76 | 521.78 | 521.78 | 13.41 ms | 349,604 |
| 4 MiB reply | 154.28 | 155.13 | 146.91 | 146.91 | 42.53 ms | 98,440 |

| Payload | Seconds below 1,000 A / B | Lowest full second A / B | CPU per call | Cores in use | Host busy |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1 / 1 | 742 / 742 | 2.240 ms | 6.59 | 9.2% |
| 64 KiB each way | 1 / 1 | 740 / 740 | 3.316 ms | 9.76 | 13.9% |
| 1 MiB upload | 335 / 335 | 262 / 262 | 10.800 ms | 11.27 | 15.9% |
| 4 MiB reply | 335 / 335 | 96 / 96 | 27.386 ms | 8.05 | 11.6% |

The lowest full second was second 300 in all four group runs, counting
from zero. During that second the small workload delivered 1,484 calls,
down from 2,943 in second 299 and back to 2,949 in second 301. The relay
held 11 new opens during that rotation and released all 11 on commit.
The longest small request took 501.5 ms. The relay in this build polls
the completed writer barrier on a 500 ms maintenance tick.

The 4 MiB run used 27.386 CPU ms per verified call, within 3% of the
sampled result below. The relay used 12.070 ms and the exits together
used 9.410 ms. The relay command loop was busy at least 13.3% of the
time. Peak sampled resident memory for that size was 43.1 MiB at the
relay, 32.1 MiB at A and 38.1 MiB at B. The earlier 16-core run below
used a different release, so the difference combines software, machine
and run effects.

##### End-to-end CPU and timing on 64 cores

On the [same host](#isolated-aws-host) we separately ran
[`profile --mode cpu-path`](http-load.md#locate-cpu-and-allocation-costs)
for 20 seconds per size with 12 requests in flight, three HTTP/2
workers and 64 warm-ups. All 144,522 calls matched the returned bytes,
origin receipts, timing records and relay response counts. No POST had
an unknown outcome. Each row shows the mean time in milliseconds from
the caller starting a request to validating the complete reply.
Individual values are rounded.

| Payload | Start to origin | Read upload | Origin work | Reply ready to headers | Headers to verified end | Total mean |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1.446 | 0.002 | 0.000 | 0.191 | 0.053 | 1.693 |
| 64 KiB each way | 1.585 | 0.158 | 0.001 | 0.222 | 0.233 | 2.198 |
| 1 MiB upload | 2.083 | 8.527 | 0.001 | 0.550 | 0.143 | 11.304 |
| 4 MiB reply | 2.699 | 0.011 | 0.002 | 0.927 | 38.409 | 42.048 |

On uploads 75.4% of elapsed time went to transferring the body and
checking it at the origin. On downloads 91.3% came after response headers,
including transfer and validation at the caller. The relay spent 0.513 ms
selecting the exit for the average large download. Relay measurements
overlap these stages.

The next table gives process CPU milliseconds per verified group call.
Exits and origins each combine both processes. Process counters include
some setup and warm-up time. The caller measures timed work. Parallel
tasks can consume more CPU time than elapsed time. The last column sums
CPU time and divides it by the duration of each run.

| Payload | Relay | Exits | Redis | Caller | Origins | Total CPU | Cores in use |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1.155 | 0.665 | 0.293 | 0.129 | 0.046 | 2.289 | 6.75 |
| 64 KiB each way | 1.581 | 1.156 | 0.290 | 0.260 | 0.135 | 3.422 | 10.08 |
| 1 MiB upload | 4.387 | 4.242 | 0.312 | 1.179 | 0.622 | 10.743 | 11.24 |
| 4 MiB reply | 12.621 | 9.729 | 0.352 | 4.641 | 0.842 | 28.185 | 8.01 |

At constant cost, 2,000 calls/s would require about 21.5 cores for uploads
and 56.4 for downloads, including 25.2 cores at the relay for downloads.
The measured 4 MiB workload used about eight cores across all processes.
The relay handled 204 commands per reply and spent at least 0.455 ms per
call inside the command loop. Increasing the host's CPU count leaves
serialization within each data connection and the shared credit limits
in place. The core estimate assumes perfect parallelism.

Linux `perf` sampled user-space execution for six seconds at 99 Hz.
The 28 captures recorded 12,480 samples across the seven processes.
SHA-256 and AES/GCM are subsets of each process total. Exit counts
combine A and B.

| Payload | Calls | Relay samples | SHA-256 | AES/GCM | Exit samples | SHA-256 | AES/GCM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 58,950 | 1,230 | 2 | 23 | 545 | 0 | 9 |
| 64 KiB each way | 58,943 | 1,730 | 74 | 134 | 985 | 82 | 56 |
| 1 MiB upload | 20,940 | 1,635 | 0 | 263 | 1,444 | 433 | 113 |
| 4 MiB reply | 5,689 | 1,312 | 441 | 264 | 756 | 0 | 120 |

On downloads, SHA-256 accounted for 33.6% and AES/GCM for 20.1% of
relay samples. On uploads SHA-256 accounted for 30.0% of exit samples.
The direction agrees with the [Mac replay traces](#cpu-across-the-seven-processes).
A sampled symbol does not identify every caller or quantify the time saved
by replacing a digest. Kernel time and off-CPU waits are outside these
samples. No sample was classified as post-quantum work on the established
connections. This run did not measure enrollment or TLS handshakes.

##### Concurrency on 64 cores

We repeated the two large workloads with 12, 24 and 48 calls in flight
across the two exits. All 117,248 requests in these 18 ten-second steps
matched their origin receipts. Each cell gives the slower exit's validated
requests per second followed by group p95 in milliseconds.

| Payload | HTTP/2 workers | Tokio workers per process | 12 in flight | 24 in flight | 48 in flight |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 3 | Auto | 516.15 / 13.56 | 502.27 / 31.34 | 504.06 / 53.79 |
| 1 MiB upload | 6 | Auto | 512.09 / 13.77 | 479.35 / 41.89 | 436.27 / 133.89 |
| 1 MiB upload | 3 | 8 | 518.49 / 13.07 | 508.69 / 29.66 | 513.18 / 52.16 |
| 4 MiB reply | 3 | Auto | 140.94 / 44.00 | 153.33 / 81.79 | 153.48 / 162.05 |
| 4 MiB reply | 6 | Auto | 142.80 / 43.30 | 154.62 / 81.22 | 153.36 / 161.02 |
| 4 MiB reply | 3 | 8 | 143.32 / 43.42 | 154.91 / 81.15 | 155.54 / 160.77 |

Each pass used the same release as the [capacity run](#isolated-aws-host),
64 warm-ups and a group start limit of 2,950/s. The six-worker pass
reversed the order of payloads and concurrency levels. The last pass
set `TOKIO_WORKER_THREADS=8` on the relay and both exits. The [load
guide](http-load.md#locate-cpu-and-allocation-costs) explains the controls.
With three caller workers, doubling concurrency from 24 to 48 roughly
doubled p95 for both sizes with little change in throughput. None of
these short runs exercised rotation or reached the target.

As a separate check, one OpenSSL 3.5.10 worker on this host processed
1,696.91 MiB/s of SHA-256 at 64 KiB per digest. At 16 KiB per record,
AES-128-GCM encrypted and decrypted 6,448.12 and 6,341.28 MiB/s.
AES-256-GCM reached 5,525.18 and 5,525.90 MiB/s. These are medians of
three two-second trials per operation. Just reading 1,000 replies of
4 MiB each requires 4,000 MiB/s per exit. The single-worker digest
measurement illustrates the problem with serial verification. The Rust
tunnel uses different implementations. Use the [full HTTP comparisons](#sha-256-and-blake3-over-http)
to assess changes to its fingerprints.

##### Earlier 16-core host

The [disposable test](http-load-ec2.md) used a 16-core Graviton
`c8g.4xlarge` in Northern Virginia, the attested Linux Arm release for
`3248f9e3` and Node 26.15.0. All 2,236,421 group calls and 521,757
pinned calls matched their origin receipts. Each exit rotated once
per group step. Both exits exceeded the target on average for 256 B and
64 KiB. Each fell below 1,000 responses in one of 335 full seconds at
each of those sizes. Both missed the target in every full second for
1 MiB uploads and 4 MiB replies.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,799.91 | 1,799.91 | 1,468.59 | 1,468.59 | 3.58 ms | 983,962 |
| 64 KiB each way | 1,799.89 | 1,799.92 | 1,314.94 | 1,314.94 | 5.24 ms | 881,020 |
| 1 MiB upload | 483.62 | 485.92 | 419.95 | 419.95 | 17.01 ms | 281,375 |
| 4 MiB reply | 262.57 | 263.42 | 134.41 | 134.41 | 47.30 ms | 90,064 |

For 4 MiB group replies the relay used 3.65 CPU cores, the exits together
used 2.85 and the caller used 1.58. Sampled peak RSS was 48.9 MiB for the relay,
38.3 MiB for exit A and 38.8 MiB for B. The relay actor spent at least 94%
of elapsed time handling commands, including time spent waiting within
a command. The same counter was 45% on uploads. Every size used a new
stack. These results describe a single host with loopback networking.

##### CPU samples on the isolated AWS host

Four separate 12 s HTTP/2 diagnostics pinned exit A at 12 concurrent
requests. Linux `perf` sampled user-space CPU at 99 Hz for six seconds
during each step. The binaries matched the AWS capacity run. The profiler
used the updated [symbol classifier](../scripts/http_load_profile.py).
All 108,789 calls reused the caller connection and matched origin receipts.
The SHA-256 and AES/GCM columns are subsets of the adjacent process total.

| Payload | Calls | Relay samples | SHA-256 | AES/GCM | Exit samples | SHA-256 | AES/GCM |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 62,801 | 1,780 | 4 | 42 | 984 | 0 | 25 |
| 64 KiB each way | 37,101 | 1,473 | 70 | 117 | 989 | 86 | 44 |
| 1 MiB upload | 6,131 | 993 | 1 | 117 | 1,044 | 211 | 75 |
| 4 MiB reply | 2,756 | 1,038 | 366 | 200 | 599 | 0 | 85 |

SHA-256 accounted for 35.3% of the relay samples on large replies and
20.2% of exit samples on large uploads. This follows the receiver's
[replay check](protocol.md#delivery-guarantees-and-side-effects).
An earlier capture on the same host gave 31.8% and 18.9% respectively.
Optimized symbols can be shared or inlined, so these figures cannot
identify the caller of every digest. No sample was classified as
post-quantum work. This short, warmed test cannot estimate the cost of
enrollment, establishing a new tunnel or rotating a certificate.

##### Laptop

The 10-core Apple M1 Pro with 16 GiB of RAM also ran integration checks.
This release-mode build preceded the final decoder refactor in
`3248f9e3`. Its SHA-256 prefixes were `eb381d854461` for the relay and
`6342169c84bb` for the exit. The caller used Node 26.0.0.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,687.26 | 1,663.21 | 1,100.94 | 1,100.95 | 8.38 ms | 737,668 |
| 64 KiB each way | 1,564.67 | 1,712.86 | 764.96 | 764.95 | 13.90 ms | 512,526 |
| 1 MiB upload | 470.97 | 446.26 | 223.47 | 223.47 | 44.67 ms | 149,730 |
| 4 MiB reply | 197.51 | 204.78 | 84.51 | 84.51 | 108.67 ms | 56,627 |

Every one of the 1,456,551 group calls and 476,901 pinned calls matched
its origin receipt. Each exit rotated once per group step and stayed in
the same session. The small group test passed on average. A and B fell
below 1,000 completions in 135 and 136 of the 335 full seconds.

In the 4 MiB group run the relay used 2.37 CPU cores on average. Each
exit used 0.71 and the generator used 1.09. Peak sampled resident memory
was 40 MiB at the relay, 43 MiB at A and 44.5 MiB at B. Sampling about
once per second can miss brief peaks.

The next release-mode run on this machine used Node 26.15.0,
the relay beginning `37caa5914b80` and exit beginning `d248d0bb18fe`.
This pair includes [bounded upload batching](http-forwarding.md#large-proxy-uploads).
The runtime and build both changed, so this is a separate capacity
measurement. The matched [pressure test](#upload-pressure-on-the-laptop)
uses the same caller version on both builds.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,703.47 | 1,662.75 | 1,058.52 | 1,058.51 | 9.24 ms | 709,214 |
| 64 KiB each way | 1,593.25 | 1,679.27 | 726.14 | 726.14 | 14.04 ms | 486,523 |
| 1 MiB upload | 688.28 | 637.52 | 281.57 | 281.56 | 33.34 ms | 188,667 |
| 4 MiB reply | 185.59 | 199.46 | 96.13 | 96.13 | 109.31 ms | 64,414 |

All 501,030 pinned calls and 1,448,818 group calls matched the origins.
Each exit completed one data-socket rotation per group step. Both passed
the small profile on average, but each dipped below 1,000 completions in
140 of 335 full seconds. The larger group workloads all missed the target.
During the 4 MiB group run, the relay averaged 2.59 cores. Its shared
command loop handled about 203 commands per call and spent about 2.9 ms
per call processing them, including background work.

In a [matched comparison](http-load.md#compare-one-exit-and-a-group-at-the-same-load)
on the same laptop, one pinned exit and the two-member group each ran
four 20 s trials per size. Each trial used 12 requests in flight total,
three HTTP/2 caller threads and one relay. All 130,074 calls matched
their origin receipts.

| Payload | One exit, total req/s | Two exits, total req/s |
| --- | ---: | ---: |
| 1 MiB upload | 674 (595–753) | 640 (423–695) |
| 4 MiB reply | 169 (159–198) | 176 (146–210) |

The table shows medians and ranges. Run-to-run variation exceeded the
differences between the medians. Adding an exit on this host did not
give a consistent speedup. Each exit had a distinct identity and data
socket. Sharing one exit across several sockets remains a separate
protocol question.

##### Laptop with negotiated windows and reader fingerprints

We repeated the full capacity check with relay `60f8f2517b16`, exit
`162ae241fddc` and Node 26.15.1. These builds include the
[pressure fixes](#large-replies-under-pressure) and compute fingerprints
for large DATA frames in the tunnel reader. All 467,746 pinned and
1,673,431 group calls matched the two origins. Both exits rotated once
per group workload. **Seven of the twelve rate checks failed.**

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,575.68 | 1,680.16 | 1,220.93 | 1,220.93 | 5.96 ms | 818,032 |
| 64 KiB each way | 1,634.72 | 1,532.65 | 868.25 | 868.25 | 10.13 ms | 581,738 |
| 1 MiB upload | 533.10 | 546.54 | 322.57 | 322.57 | 26.99 ms | 216,134 |
| 4 MiB reply | 147.68 | 144.28 | 85.85 | 85.85 | 91.97 ms | 57,527 |

Each group member fell below 1,000 completions in 53 of 335 full
seconds on small replies, 252 on the bidirectional workload and every
second on large bodies. On the 4 MiB group run the relay averaged 2.24
cores. The shared command loop handled about 204 commands and spent
0.62 ms per call. Peak sampled resident memory reached 36.7 MiB at
the relay, 47.1 MiB at A and 45.3 MiB at B. The laptop was shared,
including a repository evidence check during part of the B download
test. Use the [alternating trials](#preparing-replay-fingerprints-in-the-reader)
to compare fingerprint placement.

##### Caller concurrency during rotation

The same laptop ran the 64 KiB bidirectional workload with one, two,
three, four or six HTTP/2 caller threads and 6, 8, 12, 16, 24 or 32
requests in flight across both exits. Each combination ran twice for
15 seconds, with the order reversed on the second pass. The ceiling
remained 2,950 starts/s for the group. All 1,388,509 calls matched the
origins. Only three steps reached the target, and no setting reached
it twice.

The two most promising short runs then faced a full rotation. A third
run reduced concurrency to the combined limit of the two
[admission queues](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).

| Caller threads | In flight | Verified calls | Refused before dispatch | Outcome |
| ---: | ---: | ---: | ---: | --- |
| 4 | 24 | 580,581 | 69 | Stopped during rotation |
| 3 | 32 | 552,537 | 66 | Stopped during rotation |
| 2 | 16 | 525,879 | 0 | Completed 335 s at 784.88 req/s per exit |

Both exits rotated once in each run. In the first two, the relay
held eight calls per exit and admitted all 16 on commit. Every refusal
was a full queue during the same second. The generator stopped issuing
work after repeated `ROTATION_FREEZE` responses. Those reports used
the planned 335 seconds for their rates even though the final calls
finished in second 300. We exclude both rates. No POST had an unknown
outcome. The 16-request run finished at p95 14.86 ms. The standard
12-request run above had a lower p95 and a higher average rate.

The [updated generator](../scripts/http-load.cjs) then repeated the
32-request test. The relay admitted all 16 held calls and refused
40 more before dispatch. The last response completed at 300.27 s and
the final interval was second 300. All 549,368 successful responses
matched the origins, with no unknown POST outcomes. The run correctly
failed as incomplete. Increasing caller concurrency beyond the combined
hold is unsafe as a capacity assumption during simultaneous rotations.

##### Rust worker counts on a shared laptop

For the same 64 KiB workload, we kept three HTTP/2 caller threads and
12 total requests in flight. We changed the number of Tokio workers in
each of the three Rust processes. Each setting ran for 15 seconds, then
we repeated the series in reverse order. All 256,494 calls matched the
origins. None of the 12 steps met the rate target. Three workers had
the highest slower repeat at 793 requests/s per exit.

We compared that setting with automatic sizing over another 335 seconds
each. All 1,032,103 requests matched their receipts, both exits rotated
in each run and no operation had an unknown outcome.

| Workers per process | Verified calls | A req/s | B req/s | Group p95 | Relay CPU cores |
| --- | ---: | ---: | ---: | ---: | ---: |
| 3 | 563,113 | 840.45 | 840.45 | 10.67 ms | 2.10 |
| Automatic | 468,990 | 699.97 | 699.98 | 12.51 ms | 2.18 |

The earlier [automatic run](#laptop-with-negotiated-windows-and-reader-fingerprints)
on the same binaries averaged 868.25/s per exit. The variation across
runs exceeds the difference in the table. Leave the default in place
and [compare on the intended host](http-load.md#locate-cpu-and-allocation-costs).

##### Linux CI

The [four-core x86-64 run](https://github.com/andymac4182/agentuplink/actions/runs/49986105350)
used `3248f9e3` and Node 26.13.1. The small pinned calls reached the
target on average. Every group step missed it. All 624,745 group and
295,143 pinned requests succeeded and matched the origins. Both exits
rotated once per group step. Throughput was the only failed check.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,324.57 | 1,335.23 | 457.53 | 457.52 | 15.58 ms | 306,548 |
| 64 KiB each way | 854.92 | 878.92 | 340.46 | 340.45 | 21.31 ms | 228,114 |
| 1 MiB upload | 189.54 | 188.49 | 95.39 | 95.38 | 78.02 ms | 63,916 |
| 4 MiB reply | 72.97 | 73.15 | 39.04 | 39.04 | 169.60 ms | 26,167 |

During 4 MiB group downloads the relay averaged 1.63 CPU cores, the
exits together used 1.06 and the caller used 0.72. They shared four
cores with the origins, Redis and the runner.

The [repeat with reader fingerprints](https://github.com/andymac4182/agentuplink/actions/runs/50107204307)
used `0af4e661` and Node 26.15.0 on four x86-64 cores. The two exits
completed eight group rotations. All 304,341 pinned calls and 657,883
group calls matched their origins. The two small pinned runs met the
rate requirement. The other ten steps fell short. Another 151,362 calls
passed across the separate concurrency, queue, rotation and latency tests.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,339.79 | 1,329.95 | 466.20 | 466.21 | 15.30 ms | 312,371 |
| 64 KiB each way | 869.99 | 866.50 | 347.30 | 347.30 | 20.93 ms | 232,702 |
| 1 MiB upload | 260.03 | 262.89 | 128.47 | 128.47 | 57.22 ms | 86,084 |
| 4 MiB reply | 70.88 | 71.00 | 39.88 | 39.88 | 168.19 ms | 26,726 |

The [next four-core run](https://github.com/andymac4182/agentuplink/actions/runs/50117304277)
at `dcd40ed9` used the same relay and exit executables and the same
six driver files by SHA-256. The hosted runner changed and Node was
26.13.1. All 1,516,100 calls matched, both exits rotated once per
group workload and eight rate checks failed. The remaining 16 fixture
reports verified another 155,304 calls across 103 steps.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,786.94 | 1,784.20 | 754.62 | 754.62 | 9.45 ms | 505,605 |
| 64 KiB each way | 1,403.78 | 1,393.64 | 556.13 | 556.13 | 12.92 ms | 372,615 |
| 1 MiB upload | 454.58 | 454.57 | 211.03 | 211.03 | 34.43 ms | 141,400 |
| 4 MiB reply | 120.23 | 116.78 | 67.94 | 67.94 | 98.75 ms | 45,525 |

The same binaries reached 39.88 and 67.94 replies/s per exit on the
largest group workload. That difference across hosts is much larger
than the [paired hash comparison](#sha-256-and-blake3-over-http).
Use repeated tests on the same hardware to attribute a change to code.

##### Upload pressure on the laptop

In a separate 30 s test of the laptop pair above, 26 of 10,387 one-MiB
POSTs had an unknown outcome at 64 concurrent requests. The synthetic
origins counted 25 interrupted bodies and no rejected bodies. The caller
did not retry. An exit could run out of temporary queue space for the
retained payload and its encoded copy.

The revised relay keeps the existing bridge permits while waiting for
space to admit a chunk. It rechecks the stream before assigning a sequence
number. In three 45 s trials with 36, 48 and 64 in flight, all 56,218
requests matched their receipts. There were no interrupted bodies or
unknown outcomes. Average per-exit throughput decreased from 211 to
204 requests/s across the three steps. The tested binary hashes begin
with `d1fffb7d2e2c` and `5ea2e10c51eb`. Both tests used Node 26.15.0.

Repeating the 45 s steps with the [large upload change](http-forwarding.md#large-proxy-uploads)
and the same generator settings gave 103,325 successful POSTs. All
receipts matched. Neither origin reported a rejection or interrupted
body. The two exits split each step within one request. All three
steps still missed 1,000 requests/s per exit.

| Concurrent requests | Earlier req/s per exit | Revised req/s per exit | Earlier p95 | Revised p95 |
| ---: | ---: | ---: | ---: | ---: |
| 36 | 211 | 380 | 169 ms | 84 ms |
| 48 | 208 | 380 | 222 ms | 117 ms |
| 64 | 204 | 386 | 295 ms | 150 ms |

We repeated the three steps after moving large frame fingerprints to
the reader and changing how the two ends share [HTTP credit](http-forwarding.md#http-windows-on-smaller-relays).
All 90,008 uploads matched the origins, with no interrupted bodies or
unknown POST outcomes. The exits averaged 336, 328 and 335 requests/s
each. At 64 in flight p95 was 180 ms, up from 106 ms at 36. More
concurrent uploads increased waiting time without raising throughput
on this host. These runs took place at different times and cannot
isolate the effect of an individual change.

##### Large replies under pressure

With 64 simultaneous 4 MiB downloads across two exits, the earlier
laptop pair (`992b607dafbb`, `aed25d28aac3`) lost 148 of 2,335 calls.
The caller saw 87 HTTP/2 internal errors, 17 interrupted responses
and 44 offline errors. Session and origin checks failed. A separate
single-exit reproduction showed the exit exceeding its bulk queue
limit when the next request arrived. Replay, waiting writes and
encoded replies were competing for the same space.

The [new window rules](http-forwarding.md#http-windows-on-smaller-relays)
hold space for incoming requests and account for the encoded reply
and replay copy together. An intermediate pair (`3a00272d349b`,
`e42682b0a4f9`) delivered all 8,177 group calls at 64 in flight and
all 3,672 calls pinned to A at 48 in flight. Those tests checked
delivery and session continuity. Group throughput was about 90.5/s
per exit, below the 1,000/s requirement.

The reader build (`60f8f2517b16`, `162ae241fddc`) then delivered all
8,766 group replies at 64 in flight and all 3,602 pinned replies at
48 in flight. With the older relay `37caa5914b80` and the updated
exit, the pinned test delivered all 4,563 replies. These 30–45 s
tests verify delivery under pressure. On the matched builds we also
kept 24 requests in flight on A for 320 s. Both exits rotated once.
All 50,989 replies came from A and matched its origin, averaging
159.30 replies/s with 187 ms p95 latency.

In three further 45 s trials, the matched pair delivered all 27,312
group replies. Each exit averaged 99, 103 and 101 replies/s at 36,
48 and 64 in flight. Group p95 rose from 393 to 437 to 611 ms.
Time spent in the relay's shared command loop accounted for 11.5% to
13.1% of the measurement interval. Increasing concurrency alone did
little for throughput. This workload still missed the target at every
step.

##### Caller latency

The laptop [added 50 ms round trip](http-load.md#separate-caller-delay-from-tunnel-delay)
between the HTTP/2 caller and relay, with no added tunnel or service
delay. Each of four alternating trials used two warm-ups and 12 measured
1 MiB uploads per concurrency level, pinned to exit A. The connection
window stayed at 1 MiB. All 96 measured uploads matched their receipts.

| Per-stream window | One in flight, req/s | Four in flight, total req/s | One in flight, p95 |
| --- | ---: | ---: | ---: |
| 128 KiB on every relay (experiment) | 1.96–1.97 | 8.14–8.16 | 546–562 ms |
| 1 MiB on the default relay | 9.01–9.02 | 14.70–15.50 | 112 ms |

A separate original-window control completed another 24 uploads at
9.41 and 15.85/s. The smaller setting is now limited to relay queues
below 1,152 KiB, where an upload can wait for a legacy exit. Repeating
the 50 ms test on a 256 KiB relay gave 1.91 and 7.50/s. All 24 uploads
completed. This last run also had less tunnel credit.

##### Mixed versions

The relay and exit builds with [independent HTTP windows](http-forwarding.md#http-windows-on-smaller-relays)
have digest prefixes `267b84050d35` and `08a97d407c29`. On the M1 Pro
they passed 864 calls with a 256 KiB budget at the relay, at the exit
or at both ends. Tests used HTTP/2 and reused HTTP/1.1 connections,
one, two or four requests in flight and three payload sizes from 64 KiB
to 4 MiB. All receipts matched.

Separate compatibility tests passed 1,200 calls including a constrained
relay paired with an older exit. In a four-run comparison at default
queue sizes, all 266,697 calls succeeded with either 128 KiB or 1 MiB of
HTTP/2 credit per upload. Run-to-run variability was too high to claim a
throughput benefit. The smaller window let an active upload finish while
a second waited for a slot on the constrained relay.

With the **newer relay and an older exit**, a burst of 48 downloads
originally caused a session loss. The relay now [accounts for outstanding
response grants](http-forwarding.md#http-windows-on-smaller-relays)
before dispatch. On a single older exit the test pair `437df72e4caf`
and `d248d0bb18fe` passed all 576 four-MiB downloads with 16, 32 and
48 concurrent requests over HTTP/2 and HTTP/1.1.

Uploads can still wait for a legacy slot while holding HTTP/2 connection
credit. Three caller connections completed all 11,757 one-MiB POSTs at
16 and 32 concurrent calls in separate 10 s trials. At 48 and 64, the
relay refused 32 of 1,928 and 182 of 732 calls before dispatch. Both
steps failed. The origins recorded every successful request, with no
aborted bodies. There were no unknown outcomes and the post-test
probes succeeded. Keep traffic drained until both ends are upgraded.

With the **older relay and a 256 KiB updated exit**, four of 16 one-MiB
POSTs were interrupted at concurrency two. The origin recorded 12 receipts
and four interrupted bodies. Both sessions survived and answered the
post-test checks. The caller recorded four unknown outcomes and retried
none of them. The older relay ignores the exit's credit limit. Follow the
[matched deployment procedure](aws-http-production.md#restart-and-rollback).

##### Small-queue rotation

The [minimum queue check](http-load.md#compare-small-and-large-requests)
used 256 KiB per exit on the M1 Pro. The HTTP/2 caller ran four workers
with a limit of 12 starts/s for 320 seconds per direction. The first run
limited the relay only (digests `992b607dafbb` and `aed25d28aac3`).
The second used the [updated builds](#mixed-versions) with both ends
limited to 256 KiB and an [8 KiB initial request window](http-forwarding.md#http-windows-on-smaller-relays).

| Minimum queue | Payload | Exit A receipts | Exit B receipts | Total verified | Data rotations |
| --- | --- | ---: | ---: | ---: | --- |
| Relay | 1 MiB upload | 1,919 | 1,920 | 3,839 | One per exit |
| Relay | 4 MiB reply | 1,893 | 1,892 | 3,785 | One per exit |
| Both | 1 MiB upload | 1,913 | 1,914 | 3,827 | One per exit |
| Both | 4 MiB reply | 1,887 | 1,887 | 3,774 | One per exit |

All replies matched their expected contents. Neither origin aborted or
rejected a body. There were no unknown POST outcomes. This checks
progress across rotation at low load. The capacity runs use 4 MiB
relay queues and 8 MiB exit queues.

We repeated the two minimum-queue checks with reader-prepared
fingerprints on relay `60f8f2517b16` and exit `162ae241fddc`. Both
exits rotated once per size. Each completed 1,918 uploads. Exit A
returned 1,917 large replies and exit B returned 1,916. All 7,669 calls
matched the origins, with no aborted bodies or unknown POST outcomes.

##### Sharing a small exit queue

With a 256 KiB exit queue, a 4 MiB reply can spend most of its time
waiting for credit. Some new streams used to get as little as 256 B of
replay space while others held 8 KiB. The exit now [shares the spare
space](http-forwarding.md#http-windows-on-smaller-relays) among active
exchanges when granting a new limit. It leaves existing grants intact.
This reduces the time the slowest readers wait, at a cost to median
latency and, under high concurrency, throughput.

We pinned exit A on the M1 Pro, limited only the exit queue and compared
two pairs of runs in opposite orders. Each step sent four warm-ups and
192 measured 4 MiB downloads. All 3,072 calls matched the origin. Values
below are medians of the two runs for each build. Rebuilding the shared
bridge changed both binary digests. The earlier pair was `4310cc0f857a`
and `162ae241fddc`. The updated pair was `49415c446f90` and
`0640a2fb7809`.

| Concurrent requests | Earlier → updated req/s | Earlier → updated p50 | Earlier → updated p95 |
| ---: | ---: | ---: | ---: |
| 1 | 15.2 → 14.5 | 59 → 57 ms | 116 → 145 ms |
| 2 | 23.6 → 24.8 | 71 → 74 ms | 137 → 133 ms |
| 4 | 22.6 → 22.8 | 93 → 160 ms | 1,161 → 193 ms |
| 8 | 18.2 → 13.6 | 223 → 460 ms | 1,771 → 883 ms |

At eight in flight the updated p95 ranged from 444 to 1,322 ms. A
second comparison of 2,688 calls also tried increasing grants when all
other streams already had a fair share. That variant took 1,010 ms at
p95 versus 933 ms for the simpler rule and 2,167 ms for the earlier
build at eight in flight. Host load varied. Keep the default queue sizes
for large transfers. These tests measure the cost of operating at the
minimum.

We also held the relay binary fixed at `49415c446f90` while alternating
the two exit builds. All 1,792 downloads matched. At four in flight the
median p95 fell from 1,301 to 237 ms and throughput rose from 19.5 to
20.2 requests/s. At eight, p95 fell from 2,720 to 777 ms at 12.8 and
12.9 requests/s. The faster half of the transfers still took longer on
the new exit, with p50 rising from 319 to 526 ms at eight in flight.

With **both** queues at 256 KiB, the updated build also completed the
320-second group check at 12 starts/s per size. All 3,838 uploads and
3,837 large replies matched origin receipts. Each exit rotated once
per size, with no aborted bodies or unknown POST outcomes.

##### Allocation and transport diagnostics

The [allocation diagnostic](http-load.md#locate-cpu-and-allocation-costs)
on the M1 Pro counted new allocations across 16 validated calls per
process and size, four at a time. It included setup and memory freed
during the test. Both builds used the same measurement scripts and
Node 26.15.0. The earlier pair had SHA-256 prefixes `04c32b216f69` and
`d8bd89750be0`. The newer pair had prefixes `eb381d854461` and
`6342169c84bb`.

| Payload | Relay MiB per call, earlier → newer | Exit MiB per call, earlier → newer |
| --- | ---: | ---: |
| 256 B reply | 0.259 → 0.253 | 0.106 → 0.099 |
| 64 KiB each way | 1.46 → 0.99 | 1.08 → 0.73 |
| 1 MiB upload | 12.87 → 7.28 | 8.49 → 5.39 |
| 4 MiB reply | 32.55 → 18.93 | 29.21 → 16.85 |

The next matched comparison kept the upload pressure fix in both
builds. The second one formats the SHA-256 digests without per-byte
strings and [joins ready fragments](http-forwarding.md#large-proxy-uploads)
on large proxy uploads. The earlier relay and exit were
`d1fffb7d2e2c` and `5ea2e10c51eb`. The revised ones were
`37caa5914b80` and `d248d0bb18fe`. Each cell shows the mean per
validated request before and after these changes.

| Payload | Relay allocations | Exit allocations | Relay MiB | Exit MiB |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,292 → 1,087 | 887 → 875 | 0.251 → 0.251 | 0.099 → 0.100 |
| 64 KiB each way | 1,495 → 1,286 | 1,288 → 1,279 | 0.997 → 1.014 | 0.721 → 0.724 |
| 1 MiB upload | 3,534 → 2,518 | 4,869 → 2,833 | 7.145 → 7.324 | 5.411 → 4.013 |
| 4 MiB reply | 3,918 → 3,710 | 6,592 → 6,522 | 18.843 → 19.018 | 16.840 → 16.850 |

The larger upload batches reduced the number of writes and allocations
while adding some copying at the relay. The total bytes allocated per
upload across relay and exit fell by about 10%. These short allocation
traces include setup costs and do not measure peak resident memory.

Separate [call-tree captures](http-load.md#what-does-cryptography-cost)
on the same revised binaries checked which functions called SHA-256.
For 4 MiB replies the receiver's `FrameFingerprint::of` appeared above
all 396 visible SHA-256 samples at the relay. For 1 MiB uploads it
appeared above all 109 at the exit. With 64 KiB in each direction the
counts were 22 at the relay and 16 at the exit. The 256 B run had no
reported SHA-256 samples. These are macOS wall-stack counts of frequently
observed functions. Use the [separate Linux CPU samples](#cpu-samples-on-the-isolated-aws-host)
to assess CPU cost.

In a separate [digest comparison](http-load.md#what-does-cryptography-cost)
on this Mac, the median of seven one-thread trials on a reused 64 KiB
buffer was 2,036 MiB/s for `sha2` and 2,282 MiB/s for `aws-lc-rs`.
Both matched known SHA-256 vectors and produced identical digests. These
numbers measure hashing alone. Even the higher rate falls short of
fingerprinting 4,000 MiB/s on a single thread.

##### Allocations with reader fingerprints

The next two builds used the same allocation checks, with 16 calls
per process and payload. The earlier pair (`437df72e4caf`,
`228a3029d662`) computed the digest in the actor. The later pair
(`60f8f2517b16`, `162ae241fddc`) includes the reader handoff and
queue changes. Each entry shows the mean per verified call, earlier
then later. These traces measure allocations, including memory
released during a call. They cannot isolate the cost of hashing.

| Payload | Relay allocations | Exit allocations | Relay MiB | Exit MiB |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,081 → 1,056 | 766 → 838 | 0.251 → 0.250 | 0.093 → 0.098 |
| 64 KiB each way | 1,265 → 1,220 | 1,164 → 1,309 | 0.976 → 0.908 | 0.720 → 0.649 |
| 1 MiB upload | 2,275 → 2,067 | 1,783 → 1,832 | 7.180 → 7.146 | 3.610 → 2.564 |
| 4 MiB reply | 3,712 → 3,367 | 6,113 → 5,831 | 18.983 → 13.558 | 16.830 → 16.808 |

Exit allocation counts increased on the first three profiles. The
largest reduction in bytes occurred at the receiver of each large body.
Four separate macOS stack captures on the later pair matched 48,148
requests to origin receipts. For 4 MiB replies the relay traced 255
of 256 visible SHA-256 samples to the fingerprint check. For 1 MiB
uploads the exit traced 70 of 70. These are sampled stacks, including
time waiting. They are separate from the uninstrumented capacity runs.

##### Allocations across the HTTP path

We repeated the allocation diagnostic on the M1 Pro with Node 26.15.1.
The earlier relay and exit were `60f8f2517b16` and `162ae241fddc`.
The updated pair was `49415c446f90` and `0640a2fb7809`. Each cell
shows the median of three per-call averages, earlier → updated. Each
capture traced one process during 16 requests pinned to exit A with
four in flight. All 768 requests matched the origin. Totals include
setup and short-lived allocations, so they do not measure peak RSS.

| Payload | Relay allocations | Exit allocations | Relay KiB | Exit KiB |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,094 → 1,046 | 886 → 918 | 267 → 228 | 102 → 105 |
| 64 KiB each way | 1,214 → 1,204 | 1,281 → 1,243 | 947 → 901 | 666 → 660 |
| 1 MiB upload | 2,108 → 2,032 | 1,921 → 2,139 | 7,333 → 7,272 | 2,692 → 2,771 |
| 4 MiB reply | 3,380 → 3,340 | 6,579 → 5,136 | 13,941 → 13,776 | 17,275 → 17,164 |

The exit made 22% fewer allocations on the large reply. The combined
volume fell by less than 1%, to 30.2 MiB per 4 MiB reply. Of that, the
tracer attributed about 12.1 MiB to cryptographic stacks and 8.3 MiB
to tunnel code. These categories include buffers. They do not indicate
how much CPU the digest took. The exit made more allocations on uploads.

##### Comparing replay hashes

On the M1 Pro, we also [hashed a rotating 16 MiB input](http-load.md#what-does-cryptography-cost)
in release mode with Rust 1.100.1. Each cell shows median MiB/s on
one thread across ten trials. The executable's SHA-256 starts with
`eb2370c53b84`. We checked known answers and recalculated the medians
from all 200 timing records. These rates exclude TLS and HTTP.

| Frame | SHA-256 RustCrypto | SHA-256 AWS-LC | BLAKE3 | SHA-384 RustCrypto | SHA-384 AWS-LC |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B | 1,696 | 1,662 | 780 | 923 | 841 |
| 8 KiB | 2,006 | 2,218 | 1,634 | 1,305 | 1,294 |
| 16 KiB | 2,010 | 2,267 | 1,684 | 1,337 | 1,326 |
| 64 KiB | 2,038 | 2,284 | 1,688 | 1,352 | 1,334 |

At 64 KiB, AWS-LC processed about 12% more bytes per second than
RustCrypto with identical SHA-256 output. For 64 full frames in a 4 MiB
reply, the difference comes to about 0.21 ms of hashing. BLAKE3 and
SHA-384 cost more on this CPU. The [choice of a local replay digest](http-load.md#does-the-replay-hash-need-to-change-for-post-quantum-tls)
is separate from the certificate and key exchange negotiated by TLS.

##### Does a faster SHA-256 implementation help HTTP?

We compared the current RustCrypto implementation with an AWS-LC
experiment for the local replay fingerprint. Both produced the same
32-byte SHA-256 result. The M1 Pro ran eight pairs of trials with the
two exits, 12 requests in flight and three HTTP/2 caller threads.
Each build ran each workload for 18 s per pair after 64 warm-up calls.
We varied build and payload order. All 57,775 downloads and 186,859
uploads matched their origins. The relay and exit digests start with
`60f8f2517b16` and `162ae241fddc` for RustCrypto, `e0f82d6accf1` and
`aa0c70c465c5` for the experiment.

Each cell shows the median change **within a pair** when using AWS-LC.
CPU covers the whole receiving process for downloads and the two
receiving exits together for uploads. The rate covers the group.

| Payload | Receiver CPU per call | Group requests/s | p95 latency | Pairs with higher throughput |
| --- | ---: | ---: | ---: | ---: |
| 4 MiB reply | −2.1% | −5.4% | +5.2% | 1 of 8 |
| 1 MiB upload | −0.3% | −1.5% | +5.1% | 2 of 8 |

The relay saved a median 0.25 ms of CPU per 4 MiB reply. This did
not produce a consistent improvement in HTTP throughput or latency.
Rates varied even on the same build. The experiment leaves the
RustCrypto replay implementation in place. Repeat both tests on the
target CPU before choosing a different implementation.

##### SHA-256 and BLAKE3 over HTTP

**Keep SHA-256 for replay checks.** BLAKE3 reduced receiver CPU time
on the [four-core Linux x86-64 runner](https://github.com/andymac4182/agentuplink/actions/runs/50117269496).
On the M1 Pro, it cost more CPU in both directions and slowed large
replies. Neither machine reached the capacity target with either hash.
We have no matched comparison on Graviton.

The [experiment](http-load.md#compare-sha-256-and-blake3-over-http)
changed only the local DATA fingerprint in a temporary build. TLS,
certificates, connection counts and replay rules stayed the same.
Each machine ran eight pairs of trials in alternating order with
two exits and 12 calls in flight. All 327,303 calls matched their
origins. Each percentage is the median change **within a pair** from
SHA-256 to BLAKE3. CPU is time per verified call on the receiving side,
the relay for replies and the two exits together for uploads.

| Machine | Payload | Receiver CPU | Group req/s | Faster pairs | p95 latency | Verified calls |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Linux x86-64 | 1 MiB upload | −6.6% | +4.1% | 7 of 8 | −4.9% | 74,668 |
| Linux x86-64 | 4 MiB reply | −7.5% | +5.3% | 8 of 8 | −7.5% | 23,383 |
| Mac M1 Pro | 1 MiB upload | +6.6% | +7.6% | 7 of 8 | −11.8% | 174,905 |
| Mac M1 Pro | 4 MiB reply | +3.3% | −4.7% | 2 of 8 | +8.9% | 54,347 |

For 4 MiB replies the median paired change in relay CPU was −1.520 ms
on Linux and +0.414 ms on the Mac. The Linux group processed a median
78.8 requests/s with SHA-256 and 83.5 with BLAKE3. These are medians
of the eight rates for each build. The gains in the table compare
adjacent runs to account for changes in machine load.

| Machine | Node | SHA-256 build, relay / exit | BLAKE3 build, relay / exit |
| --- | --- | --- | --- |
| Linux x86-64 | 26.13.1 | `3b3450ef2c7a` / `ee45cb2b9e0c` | `d782c8c62a23` / `0511719ed723` |
| Mac M1 Pro | 26.15.1 | `c96e1c196a1c` / `2e8355f8717e` | `839804896d45` / `9d8fa78b83af` |

The build identifiers are prefixes of the executables' SHA-256 checksums.
Only the experimental executable uses BLAKE3 for replay. The
[post-quantum TLS decision](http-load.md#does-the-replay-hash-need-to-change-for-post-quantum-tls)
is independent of these timings.

##### Preparing replay fingerprints in the reader

The [paired comparison](http-load.md#compare-where-the-receiver-hashes-data)
on the M1 Pro alternated two release builds. In the first, the actor
decoded frames and computed SHA-256. In the second, each carrier reader
decoded the frame and computed the same digest for DATA of 16 KiB or
more. The actor retained the [replay decision](protocol.md#delivery-guarantees-and-side-effects).
The earlier relay and exit hashes start with `437df72e4caf` and
`228a3029d662`. The revised ones start with `5d7999ba8fb9` and
`f0f76340eed6`.

Every build and size had four 18-second trials with 12 concurrent
requests across two exits and three HTTP/2 caller threads. All 123,230
calls matched the origins. Each cell gives a median across trials.
The rates are for the **whole group**. The relay actor time measures
elapsed time inside the command loop, including maintenance. Process
CPU time includes the carrier readers and other tasks.

| Payload | Digest location for large frames | Group req/s (range) | p95 | Relay actor time per call | Relay CPU time per call |
| --- | --- | ---: | ---: | ---: | ---: |
| 4 MiB reply | Actor | 190 (170–212) | 83.9 ms | 2.89 ms | 12.87 ms |
| 4 MiB reply | Reader | 211 (208–215) | 70.5 ms | 0.47 ms | 12.15 ms |
| 1 MiB upload | Actor | 642 (449–681) | 27.3 ms | 0.37 ms | 3.52 ms |
| 1 MiB upload | Reader | 693 (681–747) | 23.3 ms | 0.36 ms | 3.59 ms |

The shared relay loop spent 84% less time per large reply. Total CPU
per reply changed much less. The exit does the fingerprint work during
uploads. Rates varied enough for the two builds' ranges to overlap.
These short runs do not establish sustained throughput across rotation.

##### Small requests during a large transfer

Does less time in the relay loop help another exit? In eight more trials
on the same laptop, exit B served 256 B replies for 12 s at up to 100
requests/s, with four requests in flight. We measured B with A idle
and while A served 4 MiB replies for 18 s with 12 requests in flight.
Each exit had a separate origin and pinned HTTP/2 callers. Both used
one relay. We alternated the order of the builds and the idle check.

All 40,911 calls matched their origins. In each trial A completed at
least 1,431 large requests during B's load test. B averaged 99.5–100
requests/s under load. The table shows the median of four trials per
build, with the range for B's loaded p95 in parentheses.

| Digest location | B p95, A idle | B p95, A busy | B p99, A busy | A large replies/s |
| --- | ---: | ---: | ---: | ---: |
| Actor | 3.63 ms | 9.95 ms (8.12–15.58) | 13.14 ms | 158 |
| Reader | 4.30 ms | 9.33 ms (7.94–15.42) | 11.72 ms | 144 |

The small calls slowed in every trial. The loaded latency ranges
overlap and A served different rates across trials. This test shows
contention on a shared host. It cannot isolate the relay's contribution
or establish an improvement in latency for B.

##### Scheduling one WebSocket

We compared two changes to the relay on the M1 Pro. One checked the
outgoing queue for a second ready message immediately after a send.
The other delivered an eligible HTTP response read directly to a waiting
consumer. It still required DATA validation, sequencing and feedback.
Neither change is enabled in the release.

The relay variants used the same exit binary and one data socket per
exit. We ran all six orders of the three builds. Each step used three
HTTP/2 caller workers, 12 concurrent requests and 20 measured seconds
per size. All 226,150 requests matched origin receipts. These are
median changes within each pair relative to the unmodified scheduler.
CPU includes the caller, relay, Redis, both exits and both origins.

| Experiment | Payload | Slower exit req/s | Group p95 | CPU per call |
| --- | --- | ---: | ---: | ---: |
| Check for a second message | 1 MiB upload | +8.2% | −15.2% | −5.5% |
| Check for a second message | 4 MiB reply | −5.6% | +16.7% | −3.9% |
| Complete a waiting read | 1 MiB upload | −0.9% | −1.4% | +1.2% |
| Complete a waiting read | 4 MiB reply | −17.3% | +32.8% | +0.4% |

Other work on the laptop varied during the tests. Checking for a second
message improved uploads in five of six comparisons but large replies
in only three. Serving the waiting read directly saved less than 1% of
relay actor commands. Neither result supports changing the scheduler
for all four workloads.

##### Data sockets and receiver work

The [WebSocket comparison](http-load.md#does-another-websocket-help)
held the total in-flight allowance at 256 KiB across one, two or four
data sockets. With SHA-256 enabled, median download speeds were 679,
1,248 and 1,720 MiB/s across seven trials per configuration. Uploads
reached 744, 1,232 and 1,718 MiB/s. A second socket merits a full HTTP
trial. Even four fell short of the 4,000 MiB/s download goal in this
transport test. The shipping tunnel still uses one control and one
data socket per exit with a temporary replacement during rotation.

##### Does the receiver change the socket result?

A [second laptop comparison](http-load.md#does-another-websocket-help)
varied the total outstanding bytes and the task doing the verification.
Each row shows median download MiB/s across seven trials per socket
count. Trial order was shuffled. Every transfer used direct mTLS and
checked 512 MiB byte for byte. The executable digest began with
`70469bdfdcd0`. The complete run verified 448 transfers including
uploads and controls, or 224 GiB.

| Receiver | Total allowance | Payload SHA-256 | 1 socket | 2 sockets | 4 sockets | 8 sockets |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Inline in each reader | 256 KiB | Yes | 602 | 992 | 1,267 | 1,394 |
| Inline in each reader | 1 MiB | Yes | 680 | 1,257 | 1,922 | 2,561 |
| One shared verifier | 1 MiB | Yes | 1,269 | 1,601 | 1,455 | 1,454 |
| One verifier per socket | 1 MiB | Yes | 1,375 | 1,669 | 2,087 | 2,131 |
| One shared verifier | 1 MiB | No | 1,598 | 2,193 | 2,493 | 2,667 |

The relay applies sequence and credit decisions in one actor. With a shared verifier
the second socket improved median download throughput by 26%. Four
and eight sockets gave no further improvement. On uploads the shared
verifier reached 1,320, 1,569, 1,491 and 1,305 MiB/s respectively.
The two queued layouts used the same handoff. At four sockets, separate
verifiers achieved 1,925–2,979 MiB/s on downloads, compared with
719–1,554 MiB/s for one shared verifier.

This supports testing two data sockets with a shared budget before
considering more. The benchmark leaves out HTTP, replay and rotation.
Even the control without payload hashing fell short of 4,000 MiB/s
on the median of every configuration. Production keeps the replay
check and the original socket count.

##### Ordered verification on one socket

On the M1 Pro we kept one data WebSocket and compared
[five ways to verify frames](http-load.md#does-another-websocket-help).
The two controls checked each frame in the reader or in one shared
task. The other cases distributed frames by their position on the wire
to one, two or four workers. A collector returned credit in order.

Seven shuffled trials verified 280 transfers of 512 MiB, including the
controls without the extra SHA-256 pass. The benchmark digest began
with `eef36a294373`. Each row gives the median with direct mTLS,
full byte checks, SHA-256 and **1 MiB in flight in total**. CPU time
covers the entire process for both transfers together, including setup.

| Receiver | Upload MiB/s | Download MiB/s | CPU seconds per GiB |
| --- | ---: | ---: | ---: |
| Inline | 743 | 743 | 1.61 |
| Shared task | 1,176 | 949 | 1.68 |
| One worker and collector | 977 | 888 | 1.70 |
| Two workers and collector | 1,805 | 1,630 | 1.77 |
| Four workers and collector | 1,851 | 1,822 | 1.90 |

Two workers beat the shared task in both directions in all seven trials.
They used more CPU. Download rates ranged from 657 to 1,734 MiB/s with
two workers and 336 to 1,320 with the shared task. With 256 KiB in flight
the corresponding medians were 1,006 and 817 MiB/s. With 1 MiB and
the extra digest disabled, the shared task reached 2,085 MiB/s, ahead
of two workers at 1,918. In every case the receiver compared every byte.

The fastest median with the digest enabled was less than half the
4,000 MiB/s needed for the download target. The test excludes HTTP,
in-service replay and rotation. Check the full authenticated path before
choosing a different reader or adding a connection.

##### Ordered workers on the full HTTP path

We also tried two receiver workers in a private build of the relay,
the exit, then both. Each receiver used the existing queue permits
and held at most four frames through ordered handoff. Small frames
could run inline when no work was pending. The receiver still checked
the replay fingerprint and delivered results in wire order. There was
one data WebSocket per exit throughout.

For each row we alternated the candidate and control on the M1 Pro
over four matched pairs, 16 seconds per step, with the group, three
HTTP/2 workers, 12 requests in flight, 64 warm-ups and path timing.
All 228,460 measured calls matched response and origin checks. Changes
are medians of the four within-pair differences in percent. CPU per
call includes the caller, both origins, Redis, both exits and the relay.
The rate uses the slower exit. A win means higher throughput.

| Workers on | Payload | Rate change | Wins | Group p95 change | CPU per call change |
| --- | --- | ---: | ---: | ---: | ---: |
| Relay | 4 MiB reply | +5.62% | 4/4 | +2.65% | +3.58% |
| Exits | 1 MiB upload | −3.49% | 1/4 | +2.16% | +2.24% |
| Both | 4 MiB reply | +7.09% | 3/4 | −2.31% | +8.66% |
| Both | 1 MiB upload | +4.05% | 3/4 | −11.33% | +2.94% |

With workers on both ends, the average time to receive a 4 MiB body
after headers fell 9.69% in the paired comparison. Commands per call
rose 8.37%. Median download throughput was 124 requests/s per exit.
The shared host was busier during the candidate runs and the short
tests did not cross a rotation. These results do not justify adding
the worker queues to the live protocol. The existing two sockets,
credit limits and replay checks remain in place.

##### Linux transport measurements

On a [four-core Linux runner](https://github.com/andymac4182/agentuplink/actions/runs/50003832967)
at `334be135`, both SHA-256 implementations processed about 1,797 MiB/s
per thread with 64 KiB buffers. With fingerprints enabled, one, two and
four data sockets carried 876, 1,178 and 2,025 MiB/s of download data
respectively (median of three trials). These transport measurements omit
the HTTP service and relay routing. The full HTTP run matched 1,540,959
requests to origin receipts across the pinned and group tests and missed
the throughput requirement.

The [standalone socket run](https://github.com/andymac4182/agentuplink/actions/runs/50107185185)
on x86-64 Linux at `0af4e661` validated 192 transfers of 512 MiB each.
The table holds aggregate in-flight data at 1 MiB and reports median
download MiB/s across three trials. Every trial used mTLS and verified
the received bytes.

| Receiver | 1 data socket | 2 | 4 | 8 |
| --- | ---: | ---: | ---: | ---: |
| Shared verifier, SHA-256 | 552 | 878 | 1,211 | 1,230 |
| Inline verification, SHA-256 | 624 | 887 | 1,236 | 1,261 |
| Shared verifier, no extra digest | 941 | 1,252 | 1,595 | 1,538 |

In the separate 64 KiB frame test on this runner, median MiB/s were
1,513 for RustCrypto SHA-256, 1,512 for AWS-LC SHA-256, 3,398 for
BLAKE3 and 545 and 512 for the two SHA-384 implementations. The order
differs from the [M1 Pro results](#comparing-replay-hashes). Additional
sockets helped this isolated workload up to four. Production still
uses a control socket and one data socket with a temporary replacement
during rotation.

At `dcd40ed9`, two x86-64 runners used the same socket benchmark
executable (`b17efc4fd8b1`). Each verified 192 transfers through
direct mTLS. With 1 MiB of shared credit and SHA-256, the
[standalone run](https://github.com/andymac4182/agentuplink/actions/runs/50117319022)
reached 620, 833, 1,130 and 1,123 MiB/s with one, two, four and eight
data sockets. The [combined run](https://github.com/andymac4182/agentuplink/actions/runs/50117304277)
reached 949, 1,328, 1,271 and 1,267 MiB/s. Both used a shared verifier.
A second socket helped both times. The benefit beyond two depended on
the runner. Neither reached 4,000 MiB/s with this receiver.

#### Echo and MCP

The [121-minute soak](https://github.com/andymac4182/agentuplink/actions/runs/49924864258/job/153872916180)
on `4f4f6fb4` kept one direct WebSocket session across 24 rotations.
All 72,600 echo requests and 14,520 MCP calls succeeded. The backend
recorded exactly one extra invocation for warmup. No MCP session leak
or cleanup failure was reported. The p95 latencies were 5.05 ms for echo
and 5.65 ms for MCP. The slowest echo took 502.49 ms. Relay resident
memory averaged 27,250 KiB in the second quarter and 27,300 KiB in the
last. The relay used at most 27 file descriptors in the samples.
These measurements cover synthetic traffic on a single Linux runner.
They do not measure the CloudFront, HTTP proxy, exit-group or Envoy paths.

The [hosted load and fairness run](https://github.com/andymac4182/agentuplink/actions/runs/49924864258/job/153872917248)
on the same revision exercised echo and MCP separately. The load
steps completed 1,011,373 requests and refused 17,613 before dispatch.
The first refusals appeared at 96 concurrent echo workers and 64 MCP workers.

During the separate fairness exercise, 128 busy workers competed with a
low-rate user, first on separate exits and then on a shared exit. Counting
both low-rate probes, 1,149 of 1,254 requests succeeded during contention.
Connection limits refused 102 and rotation paused admission for three.
All 2,400 baseline and all 2,400 recovery requests succeeded. The test
requires each worker to make progress. A pass does not establish a guaranteed
share of capacity. See M6-C126 and M6-C183 for the remaining fairness work.

The wider release remains open. Track the individual checks in
[the task ledger](tasks.md), particularly M6-C221, M6-C311 and M6-C312.
Main publishes development prereleases. The records below retain the
original acceptance criteria and failures for reproducibility. Their
branch, PR, provider and next-action descriptions are historical.

## Original fleet release goal

Goal: make Agent Uplink deployable with a repeatable release, verified recovery,
and evidence for every production blocker. Requested by the owner on 2026-10-31.
Review baseline: `c749a78432c2d863572a601a7935abf73fa193a2`.

Reviewable changes are stacked draft pull requests, in dependency order:
[hardening #260](https://github.com/andymac4182/agentuplink/pull/260),
[offline authority #261](https://github.com/andymac4182/agentuplink/pull/261),
[authenticated authority transports #263](https://github.com/andymac4182/agentuplink/pull/263),
the [replacement-process canary #262](https://github.com/andymac4182/agentuplink/pull/262),
[trust-expiry classification #264](https://github.com/andymac4182/agentuplink/pull/264),
[credential replacement drill #265](https://github.com/andymac4182/agentuplink/pull/265),
[online authority #266](https://github.com/andymac4182/agentuplink/pull/266),
[actual CLI reconnect #267](https://github.com/andymac4182/agentuplink/pull/267),
and [stale authorization #268](https://github.com/andymac4182/agentuplink/pull/268),
followed by [clean-EOF expiry #269](https://github.com/andymac4182/agentuplink/pull/269),
[placeholder scan correction #270](https://github.com/andymac4182/agentuplink/pull/270)
and [Redis AOF headroom #271](https://github.com/andymac4182/agentuplink/pull/271),
then [container notices #272](https://github.com/andymac4182/agentuplink/pull/272)
and [integrated acceptance #273](https://github.com/andymac4182/agentuplink/pull/273),
then [filesystem confirmation #274](https://github.com/andymac4182/agentuplink/pull/274)
and [Mastra depth / authority lock #275](https://github.com/andymac4182/agentuplink/pull/275),
then [terminal retirement observer #276](https://github.com/andymac4182/agentuplink/pull/276)
and [client matcher correction #277](https://github.com/andymac4182/agentuplink/pull/277),
then [real actor queue acceptance #278](https://github.com/andymac4182/agentuplink/pull/278).

## Historical merge and Fly continuation

The owner has authorized merging and selected Fly for the initial deployment.
The separate `codex/production-merge-candidate` branch consolidates the complete
stack ending at [#283](https://github.com/andymac4182/agentuplink/pull/283) and
adds C257 coverage for notice-only release inputs. Main is still `c749a784` at
this observation. Merge only the final checked candidate using a merge commit;
keep its main/base/head/tree identities and post-merge results explicit.

At #283 `8c531ad4` / actual same-tree `b3e011e0`, all three Rust platforms and
full M4 pass. The actual 300-second framework gate has eight exchanges / 20,480
bytes and joined cleanup; C244 reaches three exchanges / zero streams / zero
replay with every original assertion. Thirteen CI jobs pass, with M7 still
running at this observation. All five optimized builds/native archive verifiers
and packaging pass. These results do not erase #282's unknown cleanup cause,
#278's failure or the local C256 Clippy/quarantined-cleanup failure.
[Consolidation evidence, release effects and open work](m6-merge-candidate-2026-11-02.md)
bind the exact scope. The new consolidation requires its own hosted checks.

Main's existing successful-CI workflow publishes an attested development
prerelease. This merge consequence is explicit; it is not production approval
or live deployment. License decisions and unresolved notice/provenance scope
remain open. Fly is the selected target, but the existing single-relay profile
is only intermediate: C258 retains the three-relay/authority/durable-Redis
requirements. Fly account access and actual inventory are not available here.

## Retained predecessor evidence

Current published [draft #282](https://github.com/andymac4182/agentuplink/pull/282),
`cb619ee1` / actual `bdb17f6d`, has a new hosted M4-68 connector cleanup
failure after expected native rotation/revocation outcomes. The completed
connector error was discarded, so the cause remains unknown. Final gate
validation was not reached and the later C244 gate did not run. All three
Rust platforms, M1/M2/M3, TypeScript, image smoke, M0 and packaging pass;
full M7 with ten complete OG-02 rows also passes. CI finishes at
2026-11-02T14:17:54+10:00 with 13 passes / 1 M4 failure. Five optimized builds and five native
archive verifiers pass, closing C255's declared trigger/check scope. Attestation
and publication are skipped. [Exact hosted evidence and C256 follow-up](m6-fs-cleanup-diagnostics-2026-11-02.md)
retain the failure and artifact identities.

Isolated follow-up branch `codex/fs-cleanup-publication` preserves only closed
cleanup-stage/error-code/retryability fields and adds diagnostic controls.
At frozen `e3842fc5`, full formatting and eight focused tests pass with a fresh
executable. Local Clippy fails the unchanged memory floor and shutdown leaves
three zombie children; the attempt remains failed and its local lease is
quarantined. Required checks and real acceptance remain pending on separate
hosted runners. This change does not alter connector
shutdown behavior or establish the original failure's cause. The preceding
C254 frozen runtime `f12c9d81` retains its 41 focused passes, strict scoped
Clippy, formatting and unchanged local C244 pass in 9.146 seconds, with all
three earlier failed attempts preserved. No owner license exception, merge,
release publication or deployment is included.

Preceding draft #278 is `a2a6a62a` / actual runner `cf344feb`, same tree
`6c53ff20`. All three Rust platforms pass required checks and all ten C240
actor/handler cases; TypeScript and packaging pass. M4 fails its C244 terminal
observer with two completed exchanges instead of three, while streams and replay
are zero. Its preceding 300-second framework rotation passes. The final CI run
completes at 2026-11-01T01:07:24+10:00: 13 jobs pass, including full M7 with
all ten OG-02 rows, and M4 is the sole failure. C244 acceptance
is reopened for this candidate; the earlier completions remain historical.
[Exact failure and source-derived accounting follow-up](m6-fs-ledger-retirement-2026-11-01.md)
keep C254 regression evidence separate from attribution of the hosted failure.
The isolated baseline reproduces three completed-report losses while both
controls pass. Fixed source `f12c9d81` now passes 41 focused test executions,
strict client Clippy and full workspace formatting with a freshly compiled
266-test executable. Three earlier failed attempts remain recorded, including
rejection of a nominal fixed build that reused baseline bytes. The unchanged
real C244 gate now passes locally; full final-candidate hosted checks remain pending. The
three-exchange assertion and deadline are unchanged.

C240's earlier local implementation is clean `bf21e353ede811088cf31b64f8b9076d28378f11`
(tree `2b3aa8f155d65c4ac07b327e835fbf440216de78`): six new real actor tests and
four handler controls pass, 10/0/0 in 2.78 seconds. Separate full formatting
passes. Its first overall attempt remains **failed before Clippy** because tmp
capacity was 138,395,648 bytes below its startup reserve. The new hosted passes
do not relabel that attempt. [Exact actor evidence](m6-c240-queue-boundary.md#first-real-actor-loop-run-and-retained-validation-failure)
retains public scope B as open.

The current 2f authority image also passes its first older-backup recovery drill,
132.38 seconds, under fixture UID 1000. All 13 owned containers and 29 command
groups are absent afterward; revocations, approval refusals and fresh-session
recovery pass. [Exact local recovery evidence](m6-fs-ledger-retirement-2026-11-01.md#separate-current-authority-image-recovery)
does not establish an image rebuilt at #278, default-UID recovery, or live DR.

Latest fully successful hosted baseline [#277](https://github.com/andymac4182/agentuplink/pull/277)
head `bd93cfbd828a2d23415e5e406120f9a70e9e92c0` and actual runner checkout
`3615d7a2ff4ffb5837a8e0f894f353ea68115ac4` share tree
`00fcf8d247642d9ace69b6223c7500858385e6d3`.
[CI run 41202356267, attempt 1](https://github.com/andymac4182/agentuplink/actions/runs/41202356267)
completed successfully at 2026-10-31T23:22:58+10:00: all 14 jobs pass, including
all Rust platforms, TypeScript 610 offline / 40 installed peers, actual consuming-root
resolver controls and audit 0, full M4 and full M7. M7 retains 10 complete OG-02 rows
and zero incomplete rows. The hosted framework gate preserves the 300-second
schedule, 8 completed exchanges / 20,480 bytes, 1546 ms resumption, 465 ms revocation,
zero replay/recovery/forced retirement and joined cleanup. Packaging passes;
no new optimized-release workflow or live deployment is claimed.

C252's scoped just-bash/minimatch correction is verified within its declared
advisory and compatibility scope. The separate local clean `95eb2d83` actual framework
gate passed 309.108 s, alongside pinned Node checks, matcher negatives, resolver
controls and a fresh zero-finding audit. [Exact local input binding and proof](m6-client-followup-2026-10-31.md#c252-actual-framework-integration)
distinguishes the older frozen Rust driver from the actual new TypeScript graph.
The distinct [C253 client license coverage gap](m6-client-license-coverage-2026-10-31.md)
remains blocked on owner policy and artifact-aware enforcement; neither advisory
checks nor successful CI grant a license exception. New dependency evidence
remains separate from older frozen trees and optimized archives.

The previous PR #276 (`2f3686b7` / `2f30edff`) candidate shares tree `736c7bbc`; its full M4 and Rust
platform results established C244's narrow confirmation scope. Its earlier
13-pass/M7-pending observation remains in the dated evidence report. The current
PR #277 pass adds the corrected dependency graph's own hosted evidence; it does
not rewrite any earlier failed run or close broader M4-21.

Actual authority image
`sha256:52606609ffc52ed3206fd7dbe26b34fdf8d213368983a556beff338ff480f956`
built from clean `2f3686b7` in the second guarded attempt. The optimized build and
212-package / 389-file notice staging pass. A conservative 713-tracked-input
comparison confirms the authority Docker build inputs match `bd93cfbd`, while the
whole trees differ; no rebuild at `bd93cfbd` or byte-reproducibility claim follows.
The first build attempt remains failed before build launch because Buildx did
not support its inspection flag. The reviewed correction validates the actual
plugin and exact BuildKit cache records while keeping pinned FROM digests and
all resource guards.

The current image now passes its separate lifecycle and mounted default-UID
proofs. Lifecycle attempt 3 runs the selected decc native test in 130.74 s
(command 130.794 s; total controller 140.000 s), with the original5909 relay's
explicitly unchanged runtime/build closure. Four inspection and ten runtime
containers are absent, all 53 owned process groups are gone, and 51 protected
inputs are unchanged. Extracted authority bytes and the 212-package / 389-file
normal/build Cargo notice manifest are verified; OS package coverage is separate.
The lifecycle fixture uses UID1000, while startup UID/help/missing-config checks
and the following independent proof exercise the image's default user.

The first mounted default-UID attempt passes in 42.200 s at UID10002/GID999
without --user, with no network, read-only root/secrets and writable whole state
directory. It verifies exact initialization, revision1→2, changed state inode,
stable lock, temporary collision preservation, seven exact refusals and clean
stop/reopen. All 15 containers and 218 owned groups are absent; 56 protected
inputs are unchanged and synthetic material is removed. This default-UID proof
expects pending/publication-unavailable startup; it does not establish successful
publication, recovery, target deployment or crash/fsync durability.

Both earlier lifecycle attempts remain **failed**: malformed inspection JSON
before creation, then an absent optional HostConfig.Init projection that also
blocked automatic cleanup of one stopped inspection container. Separate cleanup
receipt31550cf3 succeeds without relabelling either failed attempt. The reviewed
v4 correction passed 135 pure controls and used the measured197787648B first-
container allocation to set2271084544B startup headroom with unchanged active
bounds. Older8c image and5909 archive successes retain their original scope.
C251's proven descriptor-lifetime correction and current checks are verified;
its exact historical PR274 failure remains unattributed, so that full diagnosis
row stays open.

Previous hosted candidate [#275](https://github.com/andymac4182/agentuplink/pull/275)
head `b13f43cd38c356863dfdd9a99a4573c191d58965` and actual checkout
`5909dc38ec843275e81dd2c73116b91ded575934` share tree
`2bf1832d3554b1c9aba2f9478d2f980fc10b2ed8`. CI is **failed**:13 jobs pass,
including all three Rust platforms and complete M7; M4 passes its actual
300-second framework gate, then fails the C244 grouped terminal witness.
The failed scalar was not retained and is not retrospectively attributed.
[Current follow-up evidence](m6-production-followup-2026-10-31.md) records
exact runs, logs, artifacts and the subsequent fixture correction.

All five release builds/native archive verifiers pass. All original uploaded
ZIPs were downloaded and independently verified. The new original Linux
archive authority/relay pass local lifecycle120.539s and older-backup recovery
117.204s, with all C243 witnesses and joined cleanup. These use the native880
test driver with1082 identical non-document inputs; they do not execute the
packaged device CLI or establish current actual-image/default-user operation.

Locally tested `88083555ffec868012938e0d253e9090177deec2` still supplies the
required2,932-test Rust result and native authority lifecycle/fault/recovery
proofs. The [C251 report](m6-c251-authority-lock-2026-10-31.md#integrated-checks-at-88083555)
retains failed artifact selection, separate selection recovery, first disk-guard
setup failure and successful recovery-only run. PR275 now passes Ubuntu's
original permission test and all21 authority tests; the historical PR274
failure's exact cause remains unattributed. M4-75 closes only its Mastra
traversal-depth/framework scope. Current PR #277 CI and C252 integration now pass as recorded above. Current image proofs now pass at their declared scopes. Exact historical C251
attribution, M4-47 and C253 license policy/enforcement remain explicit follow-up
work.

Earlier integrated candidate `8c8c14fc9f6bb164daad224ad7300c04389a296f` passes
complete local Rust checks (2,922 tests), all 90 frozen M1/M2/M7 stages, all
14 hosted CI jobs, packaging, and all five optimized release builds/native
archive verifiers. Hosted checkout `f2945e8196187bc7aec1d4415a58d3dde19b4e8b`
has the identical tree `d6969b5a8e13cf09ade1cf6b410848f7ced2851f`.
Fresh hosted full M4 includes all four installed frameworks across a real
300-second rotation. Four separate drills with unchanged original Linux
archive binaries pass: authority lifecycle, older-backup/operator recovery,
actual CLI reconnect and three synthetic CLI rotations. The actual authority
image built from 8c separately passes its lifecycle, notices and startup checks.
The [exact-candidate evidence](m6-final-candidate-2026-10-31.md) records hashes,
commands, timings, fixture boundaries and local/hosted distinctions.

Earlier full-M7, hosted, framework, recovery and disk-reserve failures remain
in the [acceptance history](production-acceptance-2026-10-31.md). The earlier
mixed-binary OG-02 result remains inconclusive. No unchanged retry or narrower
continuation converts those attempts to passes. C240's expected-green valid
queue-boundary tests now pass without a runtime change; its broader claim
remains open. C240 actor scope A now passes locally and on all three hosted Rust platforms
at #278, as recorded above. Public-close scope B remains open. C244 [real-endpoint fid confirmation](m6-fid-confirmation.md) now passes its
positive and meaningful premature-release controls at source8804, with restored
source passing again. The invalid first clunk control is retained and excluded.
These follow-up tests do not change the accepted8c runtime identity; their
integrated86fb workspace checks pass2,931tests. PR #274 at head
`107d94a2e331f850bcc70a2b9406bc79ccfa1cbf` has a successful full hosted M4
run, including C244, but its Ubuntu Rust job failed before the authority
permission-refusal test could begin: reopening state returned `authority state
is already open` (M6-C251). The hosted M7 job has now passed, including all ten
OG-02 correlation rows; the final CI result is failure with thirteen successful
jobs and that one failed Ubuntu job.
The [follow-up evidence](m6-final-candidate-2026-10-31.md#hosted-follow-up-at-107d94a2)
preserves the actual checkout and failed log. A separately reproduced duplicate-
descriptor lock-lifetime defect now has an independently reviewed correction
and 21 passing authority tests; [C251 evidence](m6-c251-authority-lock-2026-10-31.md)
keeps historical causation unproven. Integrated required checks and affected
native lifecycle/fault/recovery now pass at880. That earlier statement left new-candidate hosted checks, optimized artifacts
and image verification pending. The current PR277 hosted pass and separate
2f image build/lifecycle/default-UID proofs above update only their named scopes;
no deployment or historical-causation claim follows.

Mastra depth enforcement (M4-75) now rejects descriptor-ceiling overrides and
incomplete default listings, preserving explicit bounded views. Its 610 offline
and 34 installed-peer checks pass. Separate actual relay/device integration
passes the unchanged 300-second framework rotation gate in311.020s, with
zero replay, live revocation and joined cleanup; [exact evidence](m4-mastra-depth-2026-10-31.md)
retains the prelaunch diagnostic failure. PR275 and PR276 hosted framework checks also pass for their respective dependency graphs. The separate M4-47 valid-state reproduction demonstrates that
ordinary in-credit DATA can exhaust the response budget and fence all 33
streams. That production correction and its complete acceptance remain open.

The universal MCP dependency policy still requires owner disposition of
MIT-0, PSF-2.0 and Windows bundled LGPL obligations; seeded checker tests are
not a live-policy pass. Actual target inventory, credential/PKI/OIDC setup,
off-host capacity and soak, monitoring/alerts and recovery ownership remain
unverified. The earlier [default-UID mounted-secret/state proof](m6-authority-default-user-2026-10-31.md)
passed with the actual 8c image as UID 10002, retaining its first fixture
provisioning failure. It does not prove readiness or production provisioning.
The three-relay requirement
is unchanged. The C131 diagnostic feature remains outside this candidate;
its [causal evidence](m7-c131-diagnostic-evidence-2026-10-31.md) is separate.
No changes have been merged or deployed, and release publication/attestation
were skipped for the draft PR.

Existing task IDs in `tasks.md` retain their acceptance criteria. A historical
green gate is not evidence that the current release is production ready. The
three-relay requirement remains in scope; validating the shipped single-relay
Fly profile is an intermediate step. This document is a persistent work tracker,
not itself a background scheduler. A separately enabled hourly continuation
task, "Agent Uplink production readiness", resumes available work and checks
this goal. It must report unavailable execution access honestly and stop once
these completion criteria are evidenced; scheduling is not verification.

## Completion criteria

- [ ] A clean build and the required Rust, TypeScript, packaging and dependency
  checks pass at the candidate revision.
- [ ] The shipped deployment image starts from fresh configuration and
  enrollment; an authenticated consumer reaches a device over verified TLS.
- [ ] Tenant isolation, revocation, reconnect, scheduled rotation and bounded
  shutdown pass through the deployed topology.
- [ ] Backup restoration, simultaneous relay/Redis restart, credential rotation
  and rollback have tested operator procedures preserving revocations.
- [ ] Cluster authority, membership refresh, device liveness and key rotation
  have production implementations and regression evidence.
- [ ] Supported MCP, filesystem and ACP flows pass using real clients; CUA
  remains disabled until its operation-level authorization and VM gates pass.
- [ ] Capacity limits, monitoring, alerts, secret handling and incident ownership
  are configured for the actual target.
- [ ] A release artifact and deployment plan are ready for review; live
  deployment verification is recorded separately from local tests.

## Prioritized work

| Priority | Work | Evidence / existing tasks | Closure condition |
| --- | --- | --- | --- |
| Verified at 8c | Ship the cluster and recovery authority | M6-C22/C234; offline signer and authenticated transports verified. Online service, durable independent approvals/counters and mandatory-mTLS checkpoints pass native and actual-container three-relay lifecycle, lost-reply and real Redis-restart gates. Final 8c combined acceptance and original packaged operator recovery pass; actual deployment provisioning remains separate | Shipped services, packaged operator execution and three-relay startup, rotation and recovery procedures |
| P0 | Verify deployed credential replacement before expiry | M6-C56 remains owner-deferred for same-device renewal. M6-C233 locally verifies the approved new-device workaround, including migrated grants, revocation, restart and actual expiry | Execute the procedure against the real deployment inventory before expiry; deliver same-device renewal separately when taken up |
| P0 | Prove durable recovery | M6-C82; the single-relay continuity witness is process-local | Simultaneous restart recovers with an independent witness; rollback remains refused; restore drill completed |
| Verified at 8c | Vanished-device CLI recovery | M6-C68; remote owner release and fresh library reconnect pass complete cluster acceptance. M6-C229 quiet-session fix is verified. Actual CLI through the cut-client/held-relay proxy and all three negative controls pass; same PID regains readiness in 30.643 s after owner release at 30.021 s. Final 8c combined and original packaged CLI acceptance pass | Same CLI PID reaches a fresh ready session after remote owner cleanup within the stated bounds, with real echo and negative controls; full combined acceptance |
| P1 | Stabilize cluster membership and key changes | M7-C06/C80/C81/C83/C86/C131/C150; M8-C46/C47/C48/C61; M6-C232 passes prior combined acceptance. C235 identifies an additional clean-EOF path; C238 has deterministic regressions and a completed fixed20/20 versus control19/20 comparison; final 8c full local and hosted M7 pass | Repeatable re-sign, trust-expiry, rotation and restart acceptance; retain intermittent failures |
| P1 | Finish limits and real adapter acceptance | M4-21/47/68/70/72/73/74; M4-75 is verified at its narrow depth/integration scope; M3-12/13/37/41/42/44 | Enforced advertised limits, long-lived streams and framework clients across peer hops/rotation/revocation |
| P1 | Resolve authority state test bootstrap lock collision | M6-C251; duplicated-descriptor regression/correction, required/native/original-packaged/hosted checks and current image lifecycle/default-UID proofs pass. Exact PR274 cause remains unattributed; both failed lifecycle controllers stay retained | Preserve the proven mechanism and current verification; establish the exact historical diagnosis before closing the full row |
| Verified at declared scope | Correct current dependency advisory | M6-C252; scoped 11.0.1 correction passes local 610/40, matcher/resolver controls, audit 0 and actual 309.108 s framework gate. PR #277 same-tree `bd93cfbd` / `3615d7a2` passes all 14 CI jobs including affected TypeScript/full M4 and full M7; completed 2026-10-31T23:22:58+10:00. C253 license policy remains separate and open | Compatible graph correction, fresh audit, real framework checks and explicit consumer override contract; no broader license or production approval |
| P1 | Define and enforce client dependency license coverage | M6-C253; separate client graph is outside Cargo/MCP gates; existing BlueOak/LGPL declarations plus one new BlueOak dependency remain unapproved | Owner-reviewed client policy, artifact-aware alias-capable gate, unchanged universal scope and complete graph result |
| P1 | Establish load and recovery budgets | M6-03/C125/C126/C183/C192/C201/C239 | Off-host multi-tenant load and soak at declared capacity, explicit latency/error/recovery targets, Redis peak-memory/AOF rewrite evidence |
| P1 | Close release and operator verification gaps | M6-01/C217/C220/C241; M3-50 | Exact final-candidate checks, clean-machine archives and executed deployment guide |
| P1 | Configure operations | M6-C218; private metrics exist, privileged-change audit is deferred | Scraper, alerts, retention, certificate/JWKS rotation and incident/restore ownership verified |
| Restricted | CUA is not eligible for ordinary production enablement | M5-C28/C29 and remaining OS/backend gates | Per-operation caller grants, revocation, lease expiry and dedicated-VM acceptance |

## Verification ledger

- **Prior PR #277 candidate:** run 41202356267 attempt 1 passes all 14 jobs at `bd93cfbd` / same-tree `3615d7a2`, including full M7 with 10 complete OG-02 rows. C252 closes at its declared advisory/compatibility scope; local, hosted, image-build and live deployment remain separate evidence.

- **Current authority image:** actual2f image52606609 has713tracked build inputs matchingbd93 and now passes lifecycle130.74s plus separate mounted default-UID42.200s proof. Exact image/binary/notice identities and owned cleanup are retained; both earlier failed controllers remain failed. The default-UID network-none proof does not claim publication, recovery or crash durability.

- **New C244 local correction:** clean `decc5b58` passes its controlled negative, eleven fixed controls, required Rust checks (2938/0/108/174), and one actual gate13.0765s. The real run observes handler completion before stream/replay retirement and then reaches the unchanged terminal assertions. PR276 full M4 and all Rust platforms now pass, closing the declared C244 scope; [local evidence](m6-production-followup-2026-10-31.md#verified-observer-correction-at-decc5b58) and [hosted evidence](m6-client-followup-2026-10-31.md) preserve their separate identities.

- **Prior PR275 follow-up:** [exact evidence](m6-production-followup-2026-10-31.md) records the failed13-pass/1-fail CI, successful five-platform original archives, and new Linux packaged lifecycle/recovery. Older complete acceptance below remains bound to8c.

- **Prior complete acceptance baseline:** [8c8c14fc final-candidate report](m6-final-candidate-2026-10-31.md)
  supersedes the pending-verification statements for that source in the dated entries below.
  It supplies final local/hosted acceptance, exact original release archives,
  packaged operator drills and current actual-image lifecycle evidence.
  The following entries retain earlier attempts and scope; their failed
  results and unidentified historical causes have not been rewritten.

- Filesystem client deadline/fid work passes the official SHA-256-verified
  Node 24.21.0 check: 598 offline tests and 25 installed-framework tests, plus
  lint, type checking and build. The actual relay/device filesystem demo with
  frozen `20b92455` companions passes 22 host checks, live revocation in
  221 ms and complete namespace cleanup. A blocked JavaScript event loop can
  process a final acknowledged reply before its delayed expiry callback;
  this is documented completion ordering, not a hard wall-time guarantee.
  Later composite dispatch still refuses after the monotonic deadline.
- M6-C245's corrected exact stale-refresh assertion passes seven focused tests
  and one actual timing gate in 53.614 seconds. M6-C247 reproduces the original
  queue-margin assumption and replaces it with controlled timer barriers
  around real signing/fsync: all twenty authority tests and scoped strict
  Clippy pass, with unchanged production budgets. These local corrections
  still require combined and hosted acceptance.
- The exact historical guide-placeholder correction passes local controls and
  hosted dependency/license/secret jobs 124447394040 and 124447619897. M3-50 is
  a separate unresolved policy gap: its universal MCP test lock inspection
  finds MIT-0, PSF-2.0 and a Windows wheel with bundled LGPL obligations outside
  the current policy. [The prepared gate](mcp-test-dependency-gate.md) keeps all
  platforms and has no active exceptions. The owner's platform/license
  disposition remains pending; seeded checker tests are not a live-policy pass.
- Current combined runtime `20b92455`: fmt and strict workspace/all-target
  Clippy pass; locked workspace tests pass with 2,889 passed, zero failed and
  107 ignored across 174 suite results. M1 passes in 80.63 seconds, accelerated
  M2 with faults in 32.27 seconds, and three actual 300-second rotations in
  912.67 seconds with 18,987 records and zero replayed records. Full M7 fails
  after 1,273.73 seconds at EC-055's authorization cause assertion. Earlier
  gates in that run pass, including actual CLI reconnect (same PID ready in
  30.415 seconds) and clean-EOF trust expiry (10.059 seconds). Hosted runtime
  CI also fails that timing assertion, plus an authority serializer test;
  earlier authority CI fails GOAWAY cleanup within OG-02. These are retained
  blockers, not waived flakes. Detailed evidence and limits are in the
  [current report](production-acceptance-2026-10-31.md).
- Accepted runtime candidate `89552a1f` includes hardening, offline authority,
  authenticated transports, replacement canary and M6-C232. Later `fd03cdee`
  changes only verification documents. This is the pre-online-service stack.
  Rust 1.95.0 formatting, strict workspace/all-target Clippy and locked workspace
  tests pass: 2,848 passed, zero failed, 102 ignored, across 173 suite results.
  Separate required-mTLS HTTPS tests (3), authority CLI tests (10), actual
  CLI-to-Redis recovery (1), publisher Redis TLS/ACL (1), and replacement-process
  SPKI/canary (1, 24.35 seconds) pass. Complete local M1 passed in 22.19 seconds,
  accelerated M2 plus faults in 32.68 seconds, and the entire M7 script in
  1,784.40 seconds, including expiry, forwarded liveness, replacement, all fault
  gates, C11 and OG02. Binaries/logs were preserved with SHA-256 hashes before
  cache reuse. New service/barrier changes need their own combined acceptance.
  The environment has a non-reaping PID 1, so process tests run under a child
  subreaper; assertions are unchanged. Ignored real-Redis gates run separately.
- Full local M7 at `89acdcad` failed existing M7-C131: the expired target was
  removed and the owner event said PeerMembershipExpired, but ingress recorded
  `(IngressReceive, Closed)` instead of TrustExpired. A separate continuation
  passed every remaining gate, including OG02's ten correlation rows. That is
  not a full M7 pass. M6-C232 fixes a separately reproduced classification
  defect; the earlier failure cannot be attributed to it without a correlated
  event timeline. The predeclared, interleaved comparison completed all forty
  runs: fixed 20/20; unchanged control 18/20, with the same Closed-at-ingress
  failure in pairs 2 and 17. No run was retried or discarded. The immutable
  hashes, all outcomes and limitations are recorded in the
  [comparison report](m7-c131-expiry-comparison-2026-10-31.md).
  The subsequent complete M7 run passed; its expiry gate took 10,016 ms.
  The later M6-C235 capture establishes one exact failure: clean EOF arrived
  after ingress admission expiry but before its expiry reason was latched.
  Its separate instrumented comparison was control 19/20 and fixed 20/20,
  with 37 complete analyses and three inconclusive intervals. This explains
  that observed EOF ordering, not all historical failures or C232 efficacy.
  M6-C238 changes only clean-EOF classification after decoder validation,
  preserving actual earlier non-expiry reasons and malformed-record errors.
  Its own unchanged, uninstrumented 20-pair comparison is now complete:
  fixed20/20, control19/20, with the sole failing control preserving the exact
  ingress Closed/owner membership-expiry mismatch. All forty outcomes, unique
  namespaces and final source/tool/binary hashes are retained in the
  [C238 comparison report](m6-c238-clean-eof-comparison-2026-10-31.md).
  There were no retries or timeouts. Final combined acceptance remains required.
- Hosted CI at `89acdcad` passed every job, including M7:
  [41156405921](https://github.com/andymac4182/agentuplink/actions/runs/41156405921).
  Offline-authority candidate `8997e7f6` also passed every job:
  [41156556356](https://github.com/andymac4182/agentuplink/actions/runs/41156556356).
  Both built and verified all five release platforms; draft publication and
  provenance attestation were skipped. Hosted success does not erase local
  intermittent failure. Latest combined hosted checks remain required.
- Authority transports at `6a304214` and replacement canary at `ba120f71` also
  passed every hosted CI job, including full M7, in runs
  [41158151084](https://github.com/andymac4182/agentuplink/actions/runs/41158151084)
  and [41158468116](https://github.com/andymac4182/agentuplink/actions/runs/41158468116).
  Their five-platform optimized build/archive matrices passed in release runs
  41158151070 and 41158467654; draft attestation/publication were skipped.
- The actual optimized Linux CI archive from offline-authority release
  [41156556410](https://github.com/andymac4182/agentuplink/actions/runs/41156556410)
  passed all seven archive checks and planted negative controls. Its documented
  flat-archive operator path passed 65 commands, 78 output assertions and 14
  shape checks without Cargo available. Eleven documented Redis commands then
  passed with real TLS echo, unauthorized-user refusal, unprovisioned-start
  refusal and orderly shutdown. Recovery/rebind operations requiring an
  independently approved restart were not executed in that session. These are
  CI-archive checks, not a maintainer provenance-bundle or live-Fly proof.
- M7-C06 was reopened after full-history inspection found the claimed
  replacement-process application canary had never been committed. PR #262
  now proves a fresh device's different relay boot/session and higher owner
  epoch, exact public canary through a peer, stable owner/generation and clean
  stop. Two isolated whole-fixture runs and four intentional negative controls
  validate the new checks; the combined candidate passes once. Complete local
  M7 at `89552a1f` and hosted M7 at `ba120f71` subsequently passed, completing
  the corrected C06 scope.
- M1 real-socket acceptance and M2 accelerated rotation/fault gates passed.
  Three actual 300-second rotations passed with 18,913 records; hosted runs at
  `89acdcad` and `8997e7f6` subsequently passed M2. Earlier configured fixture
  failures caused by inherited error-only RUST_LOG are fixed (M6-C230); SPKI,
  bootstrap and M8 rekey now pass under an explicitly error-only parent.
- The actual Fly Dockerfiles built, and the candidate image/client passed
  `deploy/fly/local-proof.sh`, nonce `m6c60-proof-20261031T010953Z-132985`:
  verified TLS, enrollment, echo, all seven catalog commands, revocation,
  bounded shutdown, relay restart, Redis-down refusal, AOF recovery with real
  device traffic within 60 seconds and fresh relay startup. Serving containers
  were capped at 256 MiB. That earlier proof tested the 160 MiB/noeviction dataset bound, not rewrite
  headroom. A subsequent M6-C239 test reproduced an OOM kill at the shipped
  256 MiB VM limit during AOF rewrite and existing-key churn: Redis exited 137
  after 4,512 acknowledged overwrites. The predeclared 96 MiB comparison
  completed the same rewrite overlap, 45,344 writes and intact canary with
  zero OOM kills and no swap. A lower-limit profile and reproducible image
  gate are in progress. This bounded workload is not a capacity guarantee;
  off-host soak, cache pressure and AOF disk budgeting remain required.
- Node 24 checks passed: 573 core tests, 25 real-framework peer tests, lint,
  typecheck, build and distribution lint. MCP SDK direct-loopback interoperability
  passed 12 cases; full relay conformance passed all 76 SDK cases. External
  conformance passed 30/31, retaining accepted M3-49 for authenticated non-browser
  DNS-rebinding behavior; Origin refusal passes. Packaging tests and the command
  inventory pass. Final-source and supported-platform acceptance still apply.
- Fresh RustSec checks pass after rustls/webpki/Tokio/root updates and the JWT
  AWS-LC backend change, preserving RS256/EdDSA policy. No advisory exception was
  added; existing test-only RSA and unmaintained PEM-parser exceptions remain.
  Python test dependencies audit clean after OpenTelemetry API 1.45.1; Python
  3.10 conformance passes with its exception-group backport. Both npm trees
  audit clean. Mastra 1.65 behavior is retained with a scoped MCP-server 2.3.0
  override, verified by real SDK positive/negative controls; downstream apps
  need that root override. These branch results do not close default-branch
  dependency alerts.

## Implemented slices and remaining integration

- M6-C68/C229: ingress WebSocket heartbeat plus absolute inbound timeout, and
  compatible owner protocol heartbeat. Real three-relay proof stays healthy
  for 70 quiet seconds, releases a blackholed device's owner within 30.05 seconds
  and restores fresh same-device echo within 30.15 seconds. Removing the owner
  fix closes the healthy session at 59.99 seconds; removing the ingress timeout
  leaves OWNER_BUSY beyond 35 seconds. The registered M7 gate passes locally
  and hosted. The subsequent actual-CLI gate proves same-process automatic
  retry and exact public canaries; all three controls fail as intended.
  Restored CLI/raw gates pass 2/2 in 205.76 s, and barrier/H3 cleanup
  regressions pass. The registered new gate awaits combined M7 acceptance.
- M6-C22: offline authority key generation and self-verified recovery approval
  signing, protected owner-only files and Unix server-archive integration.
  Actual Redis recovery preserves revoked grants/credentials and rejects stale
  digest, run, nonce and replay. It does not publish membership or checkpoints.
- M6-C231: strict paired checkpoint client identity without anonymous fallback,
  and explicit publisher Redis TLS. Real mTLS/ACL tests cover correct identity,
  wrong trust/name/credentials, denied authorization and unrelated writes.
- M6-C233: the complete new-device workaround passes locally through shipped
  commands. Two users retain their grant operations/expiry; old revocation is
  observed before actual certificate expiry, replacement epochs increase across
  client/relay restarts, and exact canaries still pass beyond the old expiry.
  Full provisioning acceptance passes 8 catalog, 3 Redis-stage and 9 process
  gates. Four intentional controls fail correctly. Full workspace tests pass
  2,848/0 failed/103 ignored with strict Clippy. This is single-relay local
  evidence; M6-C56 remains deferred for same-device renewal.
- M6-C234: the online service has independent durable approvals and separate
  membership/checkpoint counters, exclusive writer locking, required client
  identity/pins, and fixed confirmed expiry during refresh failures. Initial
  actual-service acceptance passed in 115.80 seconds, including exact traffic
  through a non-owner relay, two refreshes and authority restart without
  replacing the device session. Independent review then reproduced a publisher
  queue-starvation schedule; the bounded queue fix passes its regression while
  retaining the I/O watchdog. Actual owned-daemon lost-reply/restart paths pass in 67.14 s. Native
  three-relay lifecycle passes in 119.01 s and the actual Docker authority
  passes the same unchanged lifecycle in 127.44 s: two confirmed refreshes,
  restart, persisted checkpoint/all-node floors, exact non-owner canaries and
  unchanged device session/socket. Authority outage becomes unavailable at
  the original expiry (53.052 s in the container run). The image default
  UID 10002 and missing-config refusal pass separately; the lifecycle uses
  non-root fixture UID 1000 to read its owner-only synthetic files. These are
  local fixtures, not live deployment. Full Rust at `cd509527` passes
  2,868 tests, zero failed, 106 ignored, plus strict Clippy. Build-layer disk
  exhaustion was corrected with a read-only source bind; the runtime image
  is unchanged. Combined newer-runtime acceptance remains owed. Never restore older authority
  volume state: whole-volume rollback cannot be detected from that same volume.
  M6-C236 records the retained directory's 32 historical node-ID slots.
- M6-C232: reconciliation preserves TrustExpired when the admitted stream's
  existing deadline has already passed. Two regressions fail without the fix;
  pre-expiry revocation retains its original reason. Admission lifetime, retry
  permissions, EOF handling and acceptance predicates are unchanged. M7-C131
  remains open.
- M6-C222/C223/C224/C225: bounded Redis memory without eviction, restoration
  requiring reconciliation of later revocations, CI dependency/TypeScript/Fly
  gates, and compatible dependency updates with interoperability evidence.

## Deployment-specific work still required

The checked-in Fly configuration is one relay and one Redis in one region,
with immediate replacement and no automatic failover. It cannot provide
uninterrupted upgrades or high availability. Do not scale it to two relays
without cluster configuration and the external authority.

The configuration still contains an example OIDC issuer. Actual Fly identity,
deployed image, JWKS, TLS certificates, catalog provisioning, backups and
monitoring are unverified. Repository notes are historical evidence. JWKS load
at relay startup; coordinate overlapping IdP keys and restarts. Monitor and
exercise consumer, device and Redis certificate rotation before expiry.

Establish scraper/alerts/retention and incident ownership. Monitor readiness,
reconnects, owner/authority failures, admission refusals, clock offset, queue
pressure, memory, AOF disk headroom and certificate expiry. Record acceptable
outage, data-loss and recovery budgets; single-primary Redis has no supported
automatic promotion. The 100-device/24-hour off-host soak and per-user fairness
proof remain outstanding.

Credential-rotation attestations M6-C15 remain open. This review did not prove
credentials outside the repository were exposed; reconcile the inventory with
provider evidence. A clean source pattern scan does not attest deployed secrets.
OS signing/notarization is separate from release provenance. The TypeScript
package is private and exports source; settle its supported distribution method
before offering an npm-installed SDK. CUA remains disabled pending grants,
lease cleanup and dedicated-guest acceptance.

## Next action at the historical review

Settle C253's client license policy and artifact-aware enforcement without
silently granting exceptions. PR #277 full CI, C252's declared advisory scope,
and the current authority image's lifecycle/default-UID fixture proofs are
complete within their stated bounds. C251 retains an unattributed historical
failure; no further image-pending claim remains. Keep the new six-test C240
actor-loop draft at source-only status until actual compilation and acceptance;
public-close proof remains separate. complete M4-47 when its recorded account-security requirement is
satisfied. Resolve universal-license decisions, actual deployment inventory/
PKI/OIDC, simultaneous-restart recovery, off-host capacity/soak and operational
ownership before any deployment claim. Preserve all failed attempts and older
artifact identities. Keep this goal active while any criterion or deployment
input remains unresolved.
