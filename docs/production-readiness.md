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
pins [`v0.1.0-main.49938343918.175afc946ca1`](https://github.com/andymac4182/agentuplink/releases/tag/v0.1.0-main.49938343918.175afc946ca1).
This is a reproducible starting point for one relay and a few exits.
Run the [traffic checks](aws-http-production.md#decide-whether-to-take-traffic)
before admitting callers in your account. A successful build cannot verify
your origin policy, identity provider, service grants, backups or alarms.

The following checks finished on 17 December 2026 UTC.

| Scope | Evidence |
| --- | --- |
| Source | [All 23 CI jobs](https://github.com/andymac4182/agentuplink/actions/runs/49938343918), [23 applicable native JavaScript jobs](https://github.com/andymac4182/agentuplink/actions/runs/49938343888), [packaging tests](https://github.com/andymac4182/agentuplink/actions/runs/49938343811) and [synthetic AWS fixtures](https://github.com/andymac4182/agentuplink/actions/runs/49938343860) passed. The [rotation run](https://github.com/andymac4182/agentuplink/actions/runs/49938343918/job/153919726553) carried 18,067 records through three default rotations. |
| Downloads | [Five native builds and verifiers, attestations and publication](https://github.com/andymac4182/agentuplink/actions/runs/49946183229) passed. We independently checked archive and checksum attestations, file hashes and release metadata for both Linux and Mac architectures and the Windows exit-only ZIP. The Linux Arm archive passed all seven checks, 22 CLI probes and 12 negative controls again in a fresh container without networking. These attestations do not provide developer signing or macOS notarization. |
| Containers | The [Intel/AMD](https://github.com/andymac4182/agentuplink/actions/runs/49948762218/job/153955827032) and [Arm](https://github.com/andymac4182/agentuplink/actions/runs/49948762218/job/153955827119) tests each ran the relay and two exits. All four [published platform digests](aws-http-production.md#pin-the-container-images) matched the tested image indexes. Each executable matched its attested native archive. We checked for SPDX and SLSA metadata and repeated the [isolated HTTP test](../deploy/docker/verify-http-proxy.md) on Arm. It covered anonymous refusal, direct and group selection, failover and retained revocation across both relay and Redis restarts. |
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
failed on 17 December 2026 UTC. Use the individual rates when sizing a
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

##### Isolated AWS host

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

##### Allocation and transport diagnostics

The [allocation diagnostic](http-load.md#locate-cpu-and-allocation-costs)
on the M1 Pro counted new allocations across 16 validated calls per
process and size, four at a time. It included setup and memory freed
during the test. Both builds used the same measurement scripts and
Node 26.15.0. The earlier pair had SHA-256 prefixes `04c32b216f69` and
`d8bd89750be0`. The newer pair is the one in the laptop table.

| Payload | Relay MiB per call, earlier → newer | Exit MiB per call, earlier → newer |
| --- | ---: | ---: |
| 256 B reply | 0.259 → 0.253 | 0.106 → 0.099 |
| 64 KiB each way | 1.46 → 0.99 | 1.08 → 0.73 |
| 1 MiB upload | 12.87 → 7.28 | 8.49 → 5.39 |
| 4 MiB reply | 32.55 → 18.93 | 29.21 → 16.85 |

In a separate [digest comparison](http-load.md#what-does-cryptography-cost)
on this Mac, the median of seven one-thread trials on a reused 64 KiB
buffer was 2,036 MiB/s for `sha2` and 2,282 MiB/s for `aws-lc-rs`.
Both matched known SHA-256 vectors and produced identical digests. These
numbers measure hashing alone. Even the higher rate falls short of
fingerprinting 4,000 MiB/s on a single thread.

The [WebSocket comparison](http-load.md#does-another-websocket-help)
held the total in-flight allowance at 256 KiB across one, two or four
data sockets. With SHA-256 enabled, median download speeds were 679,
1,248 and 1,720 MiB/s across seven trials per configuration. Uploads
reached 744, 1,232 and 1,718 MiB/s. A second socket merits a full HTTP
trial. Even four fell short of the 4,000 MiB/s download goal in this
transport test. The shipping tunnel still uses one control and one
data socket per exit with a temporary replacement during rotation.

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
