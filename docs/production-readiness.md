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

The `dcd40ed9` pin is the historical HTTP baseline and predates the optional
single-relay `redis_restart_witness_path`. Current source supports
[same-device credential renewal](device-certificate-lifecycle.md#renewal-and-revocation)
(M6-C56) and an optional [restart witness](operator.md#the-restart-witness)
persisted independently of Redis (M6-C82/T3C-47). Verify renewal and, if used,
simultaneous relay and Redis restart separately on the chosen artifact and
deployment target before admitting traffic.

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

#### Where the two CloudFront routes waited

On 17 December, the same Mac sent HTTP/2 requests to the AWS relay.
Both routes used existing outbound WebSockets through CloudFront.
The group used two exits on the AWS host. The laptop route came back
to one exit on the Mac. The caller reused its TLS connection after
warm-up and advertised a 5 MiB HTTP/2 window per stream.

| Payload | Calls per route | To headers, AWS / laptop | Body, AWS / laptop | Total, AWS / laptop |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 32 | 295 / 666 ms | 0.745 / 1.328 ms | 295 / 666 ms |
| 64 KiB each way | 8 | 325 / 759 ms | 30 / 477 ms | 342 / 1,236 ms |
| 1 MiB upload | 4 | 947 / 4,633 ms | 0.134 / 0.517 ms | 947 / 4,633 ms |
| 4 MiB reply | 4 | 410 / 802 ms | 1,084 / 9,282 ms | 1,419 / 10,035 ms |

Each column is a separate p95 at up to four requests in flight, capped
at eight starts/s. Different calls can set each p95. With four samples
it describes the slowest call. These 96 calls and the 96 sequential
checks all verified. The two reports had matching test script hashes.
The measurements predate the larger tunnel windows and exclude Envoy.

* **Slow before headers.** For a small reply, compare the
  [relay's six stages](production-monitoring.md#http-proxy-cloudfront-and-exit-groups)
  with the caller's time to headers. The upload also has to reach the
  synthetic service before it can respond.
* **Slow after headers.** On the laptop route the 4 MiB reply took
  over nine seconds to receive and check. Compare the tunnel round
  trip and credit, then the caller's HTTP/2 window and available
  bandwidth. Changing exit location also changed the exit count and
  network path. These numbers cannot isolate CloudFront's contribution.

### Shared capacity

#### HTTP proxy measurements

The target is **1,000 successful requests/s per exit for every payload
size**. The [capacity check](http-load.md#check-1000-successful-requests-per-second-per-exit)
still failed on 20 December 2026 UTC. Use the individual rates when sizing a
deployment. The 4 MiB target alone needs 33.55 Gbit/s per exit for the
response bodies, before accounting for headers and encryption.

For distant exits, see the [200 ms tunnel measurements](http-distance.md).
They separate the direct transport, warm HTTP opening, transfer windows
and scheduled rotation. [Delaying packets on Linux](http-distance.md#packet-delay-on-linux)
also exposed refusals under pressure. Recheck all four payloads with
the intended link, concurrency, authorization path and storage before setting
a rate commitment. The public CloudFront deployment uses WebSocket.
The fixed four-size capacity gate remains a separate release check.

**Timing correction for simulated links.** Earlier Python forwarders
could add their own TCP delays on top of configured latency. The current
scripts set `TCP_NODELAY` on both legs. For [48 concurrent interrupted
downloads](exit-fleets.md#20000-online-exits-on-ec2), this reduced p95
from 11,272 to 655 ms on the same 20,000-exit setup. Treat the earlier
injected network delay and cut timings below as historical observations.
Recheck them before tuning. Timed direct loopback runs without an
injected network delay or cut do not use this forwarder.

The caller, TLS Redis, relay, two direct mTLS WebSocket exits and two
HTTP origins ran on the same machine in each test. The caller used three
HTTP/2 connections. Each group step lasted 335 seconds with 12 requests
in flight and a limit of 2,950 starts/s. The separate pinned runs lasted
60 seconds per exit and size, with 16 requests in flight and up to 1,800
starts/s. Each step had 64 warm-up calls. Rates include time to drain
outstanding requests. CloudFront, Envoy and the public network are outside
these measurements.

The following rates are for the **slower of the two exits**. The AWS
host ran an earlier build. The laptop ran the release binaries with
[fleet support](exit-fleets.md) while other applications shared the host.
These are separate two-exit capacity checks. The laptop column uses
the second run with the updated exit.

| Payload | [64-core Graviton](#isolated-aws-host) req/s | [M1 Pro](#laptop-capacity-with-fleet-support) req/s | Factor needed on Graviton |
| --- | ---: | ---: | ---: |
| 256 B reply | 1,471.84 | 1,226.68 | Met on average |
| 64 KiB each way | 1,471.46 | 842.58 | Met on average |
| 1 MiB upload | 521.78 | 326.62 | 1.92× |
| 4 MiB reply | 146.91 | 93.63 | 6.81× |

On Graviton even the two smaller sizes dipped below 1,000 for one
second at rotation.

##### One busy exit with 20,000 online

The [larger fleet test](exit-fleets.md#20000-online-exits-on-ec2) used
a different build with grouped owner renewals and 25,000 registrations
in one tenant. It verified 653,524 requests to one exit by ID. Every
exit rotated its data socket. The pinned member completed at least
1,394 small calls in each of 335 seconds and 1,342 calls with 64 KiB
each way in each of 60 seconds. Uploads of 1 MiB averaged 512.22/s
and 4 MiB replies averaged 155.04/s. A separate active pair verified
490,297 calls. Its slower member averaged 532.41, 509.38, 446.68 and
156.51 requests/s for the same four payloads in order. The all-size
target remains open.

Two more pinned runs with the larger queues compared 512 KiB and
1 MiB of initial tunnel credit. At 512 KiB, 4 MiB replies averaged
156.26/s at 114.62 ms p95. Raising the ceiling to 1 MiB gave
162.01/s at 186.37 ms p95. Neither setting met the bulk target.
Repeat the checks with your own disk, network, identity provider and
services before adopting a capacity estimate.

##### What limits request speed?

* **Small requests** spend most of their time reaching the origin.
  On Graviton, a 256 B reply took 1.69 ms on average. Of that,
  1.45 ms elapsed before the origin saw the request. Check
  [group selection and the catalog round trip](#catalog-work-on-the-http-path).
* **Large requests** spend most of their time moving and checking
  the body. The [AWS profiles](#end-to-end-cpu-and-timing-on-64-cores)
  put 75% of upload time and 91% of download time there. With six
  requests in flight per exit on average, the target allows
  [6 ms per request](#time-available-at-1000-requests-per-second-per-exit).
  The 4 MiB reply alone took 38.41 ms after headers. [More requests
  in flight](#concurrency-on-64-cores) increased latency without
  closing either gap.
* **Delayed tunnels** can run out of credit. Each request can send
  only a bounded number of bytes before the other side must receive
  and consume some of them. On the laptop, adding 10 ms of round-trip
  delay increased the [time an exit held a write](#waiting-for-http-credit-on-one-data-socket)
  from 51 to 464 ms per 4 MiB reply. In a [separate comparison](#how-the-negotiated-window-changes-the-wait)
  at that delay, raising the ceiling from 128 KiB to 1 MiB cut the
  exit's blocked time from 414 to 71 ms. Larger windows use more
  memory. CPU and socket throughput can still limit the rate.
* **Busy exits** can have credit but no room in the writer queue.
  If a few responses pause while others keep moving, compare the
  [time queued at the exit](#when-the-exit-data-writer-is-full)
  with the [time to restore the socket](#is-the-longest-response-pause-the-time-to-recover).
  Increasing the credit ceiling can put more pressure on that queue.

The [AWS CPU samples](#how-much-cpu-work-was-hashing) put 16.2% of
user-space execution in SHA-256 and 19.8% in AES/GCM on 4 MiB replies.
Those are shares of work across seven processes. They exclude time
waiting for the other end of the tunnel. In a [separate laptop
comparison](#does-skipping-the-replay-hash-make-http-faster), skipping
the DATA replay hash improved download rate by 16.7% and reduced total
CPU per call by 6.2%. The release still computes replay fingerprints.

Before sizing a relay, check the [caller without a tunnel](#caller-and-tls-listener-without-a-tunnel),
the [per-exit bandwidth and credit](http-load.md#size-the-group-and-its-failover-path)
at the intended round-trip time, and the [full authenticated path](http-load.md#check-1000-successful-requests-per-second-per-exit).
Keep the [socket benchmark](#data-sockets-and-receiver-work) separate.
It omits HTTP routing, application work, replay recovery and rotation.

##### How many round trips does a small reply need?

By default, an HTTP proxy request crosses the warm tunnel four times.
The [optional opening protocol](protocol.md#reserved-http-openings)
lets the owning relay send a new authorization and the request together.
A bodyless GET or HEAD can then return a small reply in **one tunnel
round trip**. A matched `small-256` exit can also take a declared
1–65,536 byte POST this way. Every call needs a fresh Redis decision.
A new connection, an expired offer, a private HTTP/3 forward or a larger
upload follows the ordinary four crossings below. A large reply can
require additional credit even with a fast opening.

The following measurements used ordinary openings.

1. The relay sends `OPEN` for the selected exit and service.
2. The exit queues [`OPENED` and a fresh authorization challenge](protocol.md#control-messages).
3. The relay checks the [grant and current owner](cluster.md#device-authorization-confirmation)
   and returns `AUTHORIZATION_CONFIRMED`. The exit checks both deadlines
   before dispatch.
4. The exit sends the reply back to the relay.

The control and data sockets can have different delays. For equal
one-way delays these steps take at least **two tunnel round trips**
before queueing, service work and moving a larger body. Reusing the
caller or service connection saves setup time on that leg. It leaves
these four crossings in place.

The [four-CPU Linux check](https://github.com/andymac4182/agentuplink/actions/runs/50753086900)
at `3e576f09` used the corrected forwarder with `TCP_NODELAY` on
both legs. It verified 6,912 timed 256 B replies in 72 runs. The
median group call took 2.20 ms on loopback, 12.83 ms with 10 ms
added to the caller round trip and 23.80 ms with 10 ms added to
the tunnel round trip. Over the 10–60 ms range, each extra
millisecond cost 1.02 ms on the caller link and 2.03 ms on the
tunnel, for both group and pinned traffic.

With 5 ms added to the Redis round trip alone, group p50 reached
22.30 ms and pinned p50 reached 15.05 ms. From 2 to 5 ms the
respective increases were 4.29 and 2.80 ms per added millisecond.
These slopes include scheduling and forwarding. They do not count
commands. Keep the relay close to Redis, especially for groups,
and measure the tunnel round trip separately.

An earlier [serial check](http-load.md#measure-the-cost-of-each-round-trip)
used relay `2db1bf1dd52e` and exit `adaa6db507a6` on the M1 Pro.
It verified 6,912 calls with 256 B replies and no rotation. Each
case ran four times, with eight warm-ups then 96 calls on one HTTP/2
connection. Only one link changed at a time. Latency is in milliseconds.
The table shows medians across the four runs.

| Added round trip | Group p50 | Pinned p50 | Group p95 | Pinned p95 |
| --- | ---: | ---: | ---: | ---: |
| 0 ms | 1.28 | 1.22 | 2.06 | 1.78 |
| Redis 2 ms | 11.50 | 7.90 | 13.97 | 8.41 |
| Redis 5 ms | 22.32 | 15.70 | 24.09 | 18.10 |
| Tunnel 10 ms | 28.43 | 27.86 | 31.85 | 32.86 |
| Tunnel 30 ms | 69.66 | 69.76 | 70.46 | 70.69 |
| Tunnel 60 ms | 130.01 | 130.46 | 133.63 | 135.55 |
| Caller 10 ms | 17.13 | 16.07 | 20.92 | 18.29 |
| Caller 30 ms | 36.93 | 36.64 | 37.87 | 38.32 |
| Caller 60 ms | 67.33 | 67.97 | 72.80 | 74.43 |

Each extra millisecond of Redis round-trip delay between 2 and 5 ms
added **3.70 ms** to median group latency and **2.60 ms** pinned.
The same calculation over 10–60 ms gave 2.02 ms per millisecond
on the tunnel and 1.03 ms at the caller for a group. Pair the
runs before taking the median. The injector adds scheduling and
forwarding costs, so measure the number of calls separately.

| Added Redis RTT | Route | Scripts | Redis execution (µs) | Identity + selection (ms) | Grant (ms) | All three stages (ms) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 ms | Group | 3.04 | 173.88 | 0.28 | 0.12 | 0.41 |
| 0 ms | Pinned A | 2.02 | 96.94 | 0.20 | 0.00 | 0.21 |
| 2 ms | Group | 3.09 | 294.44 | 3.38 | 3.10 | 6.49 |
| 2 ms | Pinned A | 2.05 | 139.15 | 3.22 | 0.00 | 3.23 |
| 5 ms | Group | 3.13 | 274.50 | 7.04 | 6.84 | 13.88 |
| 5 ms | Pinned A | 2.09 | 177.63 | 7.13 | 0.01 | 7.13 |

Redis counts and execution include warm-up and background operations.
The relay counters exclude warm-up. The last column sums the first
three relay stages in each run before taking the median. It includes
the Redis wait. The exit's later challenge contributes to the wait
for headers.

**Before combining identity and service reads** the same test used
the following builds and workloads.

The [checkout script](../scripts/http-load-round-trips.py) timed **6,912
serial 256 B replies** on the M1 Pro with relay `7f53ccc6d804` and exit
`d68b01fe22ea`. Four passes used 96 calls after eight warm-ups per case,
one reused HTTP/2 connection and two local exits. All receipts matched
and no socket rotated. Each row varies one link. Values are medians of
four runs in milliseconds. The local delay injector also adds scheduling
and forwarding work.

| Added round trip | Group p50 | One exit p50 | Group p95 | One exit p95 |
| --- | ---: | ---: | ---: | ---: |
| None | 1.81 | 1.51 | 2.86 | 2.25 |
| Caller 10 ms | 15.93 | 15.34 | 18.30 | 17.86 |
| Caller 30 ms | 37.89 | 36.78 | 41.20 | 39.45 |
| Caller 60 ms | 67.01 | 67.39 | 69.85 | 70.56 |
| Tunnel 10 ms | 28.15 | 26.72 | 33.18 | 28.77 |
| Tunnel 30 ms | 69.50 | 68.96 | 75.01 | 77.12 |
| Tunnel 60 ms | 130.30 | 130.01 | 138.56 | 136.32 |
| Redis 2 ms | 17.97 | 11.02 | 22.42 | 12.99 |
| Redis 5 ms | 36.70 | 22.25 | 45.30 | 27.39 |

**Which link is worth shortening?** Each cell below is the extra p50
time per millisecond of round-trip delay, paired within each pass
before taking the median. Three earlier local comparisons of 6,912 calls
each used the same conditions. These values include scheduling time.
See [the route breakdown](#catalog-work-on-the-http-path) for command
counts.

| Link and tested RTT range | Group | One exit | Earlier groups | Earlier pinned |
| --- | ---: | ---: | ---: | ---: |
| Caller, 10–60 ms | 1.02 | 1.04 | 1.09 / 1.06 / 1.05 | 1.06 / 1.06 / 1.03 |
| Tunnel, 10–60 ms | 2.03 | 2.05 | 2.11 / 1.99 / 2.06 | 2.09 / 2.04 / 2.08 |
| Redis, 2–5 ms | 6.24 | 3.74 | 7.18 / 6.13 / 6.35 | 4.20 / 3.94 / 3.91 |

Keep TLS Redis close to the relay, then check the relay-to-exit path.
At 60 ms added tunnel delay, group calls took a mean 98.61 ms to
reach the service and 32.44 ms to return headers after the service
prepared the response, using the median of four run means for each
stage. A larger body window cannot remove this cost. Use a pinned exit
for diagnosis. Keep the group when you need failover.

[Check how many calls can fit](http-load.md#size-the-group-and-its-failover-path)
before increasing concurrency. At 50 ms tunnel RTT the ordinary 64-stream
maximum gives a ceiling of 640 requests/s per exit, even with a tiny
reply and no other delays.

##### Which delay changes the slowest requests?

On the same M1 Pro, we varied one link at a time. All **690,933
requests** matched origin receipts across 128 timed steps. Each run used
three HTTP/2 caller threads, 12 calls in flight, two exits, 24 warm-ups
and 12 measured seconds. The first table shows **whole-request p95 in
milliseconds**, including the caller's check of the last byte. Each cell
is the median of four runs.

| Payload | No delay added | Service +10 ms | Redis +2 ms | Caller +10 ms, Node defaults | Caller +10 ms, tuned | Tunnel +10 ms, 128 KiB | Tunnel +10 ms, 512 KiB | Tunnel +10 ms, 1 MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 26.06 | 13.89 | 25.31 | 13.97 | 15.65 | 26.49 | 25.86 | 25.67 |
| 64 KiB each way | 24.77 | 18.50 | 27.50 | 97.98 | 16.91 | 30.75 | 29.73 | 41.50 |
| 1 MiB upload | 56.11 | 34.49 | 61.65 | 67.45 | 66.97 | 159.17 | 54.72 | 75.18 |
| 4 MiB reply | 108.32 | 87.10 | 102.50 | 6,178.82 | 138.30 | 484.99 | 136.83 | 157.82 |

The service paused after reading the request. On each other leg we
added round-trip time to the local TCP byte stream. The tuned Node
26.15.1 caller used 5 MiB per HTTP/2 stream and up to 16 MiB per
connection in all columns except Node defaults. The last two columns
also raised the relay and exit queue budgets to 64 and 128 MiB. These
are local comparisons without CloudFront, Envoy or rotation. On a busy
machine an added delay can reduce contention, so small changes in
either direction are inconclusive. In the 256 B baseline the median
whole-host utilization was 97%, with the test accounting for about 35%
of the machine. With 10 ms added on the tunnel the figures were 59%
and 12%. The 4 MiB case with Node defaults finished only 35–36 calls
per run. The four tuned runs ranged from 83.8 to 343.3 ms at p95.

**Where did the slow calls spend their time?** At 10 ms added tunnel
round trip and 128 KiB initial credit, we selected the slowest 5% by
total latency in each run, rounding up. The table shows the median of
four means for that subset in milliseconds. Within a run each column
uses the same calls. Independently taking the median of each column
means the rows may not sum to the final value.
Times under 0.005 ms round to zero.

| Payload | Start to origin | Upload and check | Service work | Return headers | Read and check reply | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 22.77 | 0.02 | 0.00 | 7.22 | 0.23 | 30.03 |
| 64 KiB each way | 30.66 | 0.76 | 0.00 | 12.76 | 1.69 | 46.23 |
| 1 MiB upload | 24.52 | 156.34 | 0.01 | 7.29 | 0.17 | 188.37 |
| 4 MiB reply | 21.70 | 0.03 | 0.00 | 6.38 | 479.09 | 507.06 |

* **Small requests.** Start with the time to reach the service. This
  includes caller scheduling, relay authentication, group selection,
  grant checks and opening the stream. Compare one pinned exit with
  the group and inspect Redis round trips before changing body credit.
* **1 MiB uploads.** Watch the service reading and checking the request.
  A larger window lets more of the body travel before the sender needs
  more credit. Measure the actual grant on both peers.
* **4 MiB downloads.** If caller delay makes the gap grow, check
  [both HTTP/2 receive windows](#which-caller-receive-window-matters).
  If tunnel delay makes it grow, [time the credit cycle](#how-the-negotiated-window-changes-the-wait)
  and check the actual grants. Both can stall the same interval after headers.
  The service work column excludes time spent sending the response.

[Reproduce each delay](http-load.md#isolate-one-delay-at-a-time) and
compare the mean for all calls with the slowest subset. Stage times
overlap the relay's internal timers. Do not add the two sets of times.

##### Which caller receive window matters?

For a delayed HTTP/2 caller, check **both** the per-stream and
connection receive windows. Body DATA needs space in both. If the
caller stops reading, the relay can fill its own buffers and stop
granting more tunnel credit. The exit then waits even on a fast
tunnel. Changing only the tunnel window misses the cause.

We added 10 ms round trip **only between the caller and relay**.
All 8,838 verified 4 MiB replies started with 128 KiB of tunnel
credit and matched origin receipts. Values are median p95 times
across four 12-second runs per case, after warm-up and including
completion of the last calls. One caller used one HTTP/2 connection.
Twelve calls shared three connections. The table also gives the
total number of replies checked in each case.

| Node 26.15.1 receive settings | 1 in flight, ms | Replies | 12 in flight, ms | Replies |
| --- | ---: | ---: | ---: | ---: |
| Defaults | 1,582.59 | 35 | 6,221.82 | 120 |
| Raise stream only | 1,573.38 | 35 | 6,168.57 | 123 |
| Raise connection only | 1,457.66 | 37 | 1,468.41 | 467 |
| Raise both | 33.30 | 1,657 | 114.05 | 6,364 |

The [load generator](http-load.md#measure-larger-http-windows) sets
5 MiB per stream and 5 MiB times the concurrent calls per connection,
capped at 16 MiB. We tested each change separately in private variants.
With twelve in flight, the time spent reading and checking a reply
fell from 5,853 ms to 56 ms (median of the four run means). The slower cases
completed few requests, so use this to diagnose a stall. Size the
windows for the caller's memory budget and repeat with the real client.
These are local tests without CloudFront, Envoy or rotation.

##### When does a reusable HTTP/2 caller help?

We used the [Rust caller SDK](sdks.md#reuse-a-connection-for-repeated-http-requests)
against the same two local exits, relay and TLS Redis. A fresh call
opened a new TLS 1.3 connection and used HTTP/1.1. In the other case
all calls shared one HTTP/2 session. Both used the same strict hybrid
TLS setup, routing, per-request bearer and full response checks. This
compares the two SDK modes together, including the protocol change.

All **26,112 measured calls** and 1,536 warm-ups matched unique origin
receipts. We alternated order over four passes on the M1 Pro. Each
step used one Rust runtime thread and 12 warm-ups, followed by 120
serial or 288 concurrent calls. The table shows median p95 across
passes with 10 ms added caller round trip, including delays for TLS
messages. The local TCP handshake itself had no injected delay.

| Payload | Serial p95 ms, fresh → shared | 12 in flight p95 ms, fresh → shared | Group req/s at 12, fresh → shared |
| --- | ---: | ---: | ---: |
| 256 B reply | 35.29 → 18.62 | 31.44 → 17.72 | 440.29 → 745.98 |
| 64 KiB each way | 33.61 → 17.58 | 30.54 → 19.69 | 442.93 → 810.82 |
| 1 MiB upload | 34.54 → 28.59 | 53.28 → 226.48 | 344.61 → 67.57 |
| 4 MiB reply | 41.61 → 27.38 | 89.85 → 145.57 | 174.12 → 92.62 |

Reuse helped serial calls of every size in every delayed pair. At
12 in flight, one connection helped both small workloads in all four
passes and slowed both bulk workloads in all four. The relay grants
1 MiB of total HTTP/2 upload credit **per caller connection**. Twelve
fresh connections can each use that amount. Twelve clones of one
session compete for it. The caller's receive credit for replies is
separate.

Without added delay, results were less consistent. At 12 in flight
one connection lowered p95 in three of four 256 B pairs, all four
64 KiB pairs and one pair per bulk size. An earlier comparison of
the single-session implementation split two to two at each size.
Both comparisons exclude CloudFront, rotation and optional Envoy.

##### How many HTTP/2 connections should a caller open?

Start with one for small calls. If several large transfers share a
caller, try three and six under the same load. Check both p95 and
rate. Each extra connection consumes a listener slot, a TLS session
and separate flow-control buffers at the caller and relay. The SDK
shares a limit of 16 in-flight calls across the pool and its clones.
The exit keeps one control and one data WebSocket in steady state.

In a separate run with **12 concurrent calls and 10 ms added caller RTT**,
the Rust SDK distributed new calls in turn across the live connections.
The table gives **p95 in milliseconds** and **requests/s for the group**
in each cell. Values are medians of four runs. The rates exclude setup
and warm-up.

| Payload | 1 connection | 3 connections | 6 connections | 12 connections |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 24.15 / 693 | 18.03 / 727 | 19.46 / 725 | 18.60 / 741 |
| 64 KiB each way | 18.98 / 776 | 20.84 / 749 | 25.68 / 652 | 20.67 / 741 |
| 1 MiB upload | 253.29 / 63 | 95.67 / 196 | 86.29 / 273 | 49.24 / 376 |
| 4 MiB reply | 205.67 / 87 | 133.08 / 130 | 125.31 / 139 | 149.65 / 134 |

The single-threaded caller verified **79,872 timed responses** and
1,536 warm-ups across 128 steps with 0 or 10 ms added caller RTT.
Each step had 12 warm-ups followed by 768 calls for the smaller sizes
or 480 for bulk. The same local two-exit stack matched all receipts.
One connection already carried 776 calls/s for the 64 KiB workload.
For concurrent uploads, independent receive windows helped. For
downloads, the 12-connection median was slower than six. With no
added delay, median download p95 ranged from 104 to 132 ms and the
fastest median rate was 183/s for six connections.

An earlier experiment assigned each worker a fixed connection.
It also verified 79,872 timed calls. At 10 ms added caller RTT its
upload p95 fell from 217.45 to 36.89 ms between one and six sessions,
and download p95 from 143.41 to 78.53 ms. Those independent runs
on the shared laptop varied enough that they cannot isolate the
effect of scheduling. Recheck on the target host before sizing a pool.

**Does picking the least busy connection help?** We kept round robin.
A private caller variant counted active calls on each connection and
favored the least busy, rotating ties. The comparison used 12 callers
on one runtime thread, three, six or twelve connections, four payload
sizes and 0 or 10 ms of added caller RTT. Across 96 alternating pairs,
119,808 timed replies and 2,304 warm-ups matched receipts. Counting
calls lowered p95 in 49 pairs. The median paired change was −0.21%
for p95, +0.55% for rate and −0.08% for CPU per call. At 10 ms it
lowered p95 in six of twelve pairs for each bulk size.

##### Should small requests share connections with large transfers?

If big **downloads** delay interactive calls, try reserving one caller
connection for the small requests. Under an **upload** workload the
same split can cost throughput. Keep the total number of connections
and active requests fixed when comparing.

Four tasks each fetched 120 small 256 B replies. Eight other tasks
kept uploading 1 MiB or downloading 4 MiB through the same active-active
group. Each background task completed a verified call before timing
started. We compared round robin across all connections with a separate
connection for the four foreground tasks and the rest for transfers.
Each cell gives the median **small request p95 in ms / bulk calls per
second** over eight passes with 10 ms added caller RTT.

| Background work | Total caller connections | Shared | One reserved | Pairs with lower small p95 |
| --- | ---: | ---: | ---: | ---: |
| Upload | 3 | 15.87 / 196 | 15.56 / 143 | 3 of 8 |
| Upload | 6 | 18.71 / 279 | 17.89 / 318 | 4 of 8 |
| Download | 3 | 28.70 / 141 | 25.66 / 139 | 7 of 8 |
| Download | 6 | 29.75 / 134 | 23.18 / 144 | 7 of 8 |

With downloads, the median paired p95 improvement was 13.7% across
the two pool sizes. With three connections and uploads, the split
reduced bulk throughput in every pair, by a median 27.9%. The pairs
compare runs in the same pass. Their median change can differ from the
change between column medians.

All 53,760 small replies, 37,557 background calls and 2,496 warm-ups
matched receipts across 112 steps, including idle and fewest-active
controls. Bulk rate counts only transfers completed while the small
calls ran. These are local results on a shared Mac, without CloudFront,
Envoy or rotation. To try the split, use one Rust `connect_http2()` and
one `connect_http2_pool(n - 1)` with separate application concurrency
limits. Each pool has its own admission limit. Both can use the same
exit group. This does not create extra tunnel sockets.

##### How much does Node keep-alive save?

For repeated [Node proxy calls](sdks.md#reuse-node-https-connections),
reuse sockets within the same trust context. Both modes use HTTP/1.1.
The first call still pays for TLS. The gain comes from later calls.
We compared one new connection per request with a keep-alive pool
sized to the number of concurrent calls.

On the M1 Pro, Node 26.15.1 called the same two exits through the
local relay with hybrid TLS 1.3, a per-call token provider and 10 ms
added caller RTT. The table shows median p95 and aggregate throughput
across four paired passes. Each started with 12 serial warm-ups,
followed by 120 serial or 288 concurrent calls. Only one pool socket
was warm at the start of concurrent traffic.

| Payload | Serial p95 ms, fresh → pooled | 12 in flight p95 ms, fresh → pooled | Group req/s at 12, fresh → pooled |
| --- | ---: | ---: | ---: |
| 256 B reply | 36.64 → 18.97 | 39.01 → 18.23 | 430 → 764 |
| 64 KiB each way | 34.50 → 19.57 | 44.86 → 19.23 | 366 → 746 |
| 1 MiB upload | 36.42 → 20.42 | 56.45 → 45.84 | 276 → 456 |
| 4 MiB reply | 43.74 → 31.51 | 120.96 → 106.98 | 133 → 168 |

Across runs with 0 or 10 ms added caller RTT, reuse lowered p95 in
59 of 64 comparisons, including all 32 serial pairs. At twelve
concurrent 4 MiB downloads without added delay, p95 barely changed
(87.04 → 87.20 ms). All 26,112 timed replies and 1,536 warm-ups
matched receipts. An earlier run with the original response reader
also checked 26,112 timed replies, with lower p95 in 62 of 64 pairs.
The tests excluded CloudFront, Envoy and rotation. The pool is opt-in
and leaves the number of exit sockets unchanged.

##### Where does the Node caller spend memory?

The caller used to copy every network chunk and then copy all chunks
into the returned body. It now keeps complete buffers until assembly
and copies slices so a short piece cannot keep a larger allocation
alive. The final response still owns its bytes. The 16 MiB response
limit applies even without a declared length.

In a separate comparison on the same Mac, all 35,424 timed replies and
1,728 warm-ups matched receipts. We ran the three readers in all six
orders, at 0 and 10 ms added caller RTT. Each used an HTTP/1.1 pool.
For 4 MiB replies with one or twelve requests in flight, retaining whole
buffers cut caller CPU time per request by a median 10.1% and peak
resident memory by 9.8%. Both fell in all 24 paired comparisons. CPU
includes response verification. Peak memory includes the warm-ups.

Latency varied. P95 fell in 14 of 24 download pairs, by 1.5% at the
median across all pairs. With no added delay, the median paired p95
change was +17.5% serial and −25.6% at twelve in flight. We kept
the memory saving and continue to measure end-to-end latency separately.
Allocating the advertised length on the first byte saved 14.5% CPU
at the median, but could reserve the full limit for a stalled reply.
The SDK allocates as data arrives.

##### Do larger queues alone explain the speedup?

We kept the initial tunnel credit at 128 KiB and changed the queue
budgets from 4 MiB at the relay and 8 MiB at each exit to 64 and
128 MiB respectively. The [matched queue control](http-load.md#measure-larger-http-windows)
sets the relay ceiling to 128 KiB and each exit ceiling to 1 MiB.
All **87,922 requests** matched origin receipts. In every step, all
initial response grants fell in the ≤128 KiB bucket. The relay
sampled two sessions and four WebSockets throughout.

| Added tunnel RTT | Payload | Slower exit req/s, standard → large queues | Group p95 ms, standard → large queues | Paired p95 change |
| ---: | --- | ---: | ---: | ---: |
| 0 ms | 1 MiB upload | 303.13 → 308.43 | 31.17 → 30.71 | +8.51% |
| 0 ms | 4 MiB reply | 97.18 → 96.64 | 84.89 → 83.42 | −1.62% |
| 10 ms | 1 MiB upload | 41.01 → 40.07 | 159.23 → 163.90 | +3.67% |
| 10 ms | 4 MiB reply | 13.08 → 13.21 | 477.44 → 471.42 | −1.00% |

Each case used four alternating pairs, 12 calls in flight, three
HTTP/2 workers, 24 warm-ups and 12 measured seconds on the same Mac.
Each arrow compares the median for each configuration. The last column
takes the median of the four percentage changes within pairs, which
can differ in sign. Increasing only the queue limits did little for
delayed transfers. Measure the negotiated grant before allocating
more queue memory. The 512 KiB and 1 MiB settings share a larger
response pool, so compare those two to hold the pool size fixed too.

##### Which window should I test first?

Start at **512 KiB on delayed links** where the exit spends most of its
time waiting for response credit. Check the negotiated grant, p95 and
resident memory at the intended concurrency before trying 1 MiB. Keep
the 128 KiB default as a control. On local links, check CPU and the
caller first.

We [held the queues fixed](http-load.md#measure-larger-http-windows) at
64 MiB on the relay and 128 MiB per exit and changed the negotiated
ceiling. The 128 KiB control retains its 2.5 MiB response pool. Both
larger ceilings share the same 20 MiB per direction. The same builds
served **451,318 verified requests** across 144 steps on the M1 Pro.
Three warm HTTP/2 callers shared two direct mTLS exits. The table shows
group p95 in milliseconds, using the median of four 15-second steps per
setting. The group start rate was capped at 2,950/s. These short steps
exclude rotation and CloudFront.

| Added tunnel RTT | Payload | In flight | 128 KiB | 512 KiB | 1 MiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 ms | 1 MiB upload | 24 | 60.4 | 70.5 | 77.5 |
| 10 ms | 1 MiB upload | 12 | 159.8 | 56.8 | 74.8 |
| 10 ms | 4 MiB reply | 12 | 472.3 | 143.2 | 118.7 |
| 10 ms | 4 MiB reply | 24 | 521.5 | 290.2 | 256.3 |
| 30 ms | 1 MiB upload | 24 | 650.5 | 150.9 | 167.7 |
| 30 ms | 4 MiB reply | 12 | 1,407.5 | 372.9 | 264.4 |

With 10 or 30 ms of added delay, both larger ceilings improved the
slower exit's rate in all 64 paired comparisons against 128 KiB.
Group p95 improved in 62. Without added delay the rate improved in
19 of 32 comparisons and p95 worsened in 17. For 24 concurrent downloads
at 10 ms the larger of the two sampled exit memory peaks rose from
55.8 to 65.3 to 74.6 MiB at the median. The slower exit delivered 26.98, 61.08 and
71.69 replies/s respectively. These measurements show a substantial
latency reduction and a remaining gap to 1,000 replies/s per exit.

**Repeat after the credit recovery changes.** On the same M1 Pro,
the ordinary and fixed queue runs verified 472,303 and 423,215 calls
respectively over 144 steps each. At 10 ms of added tunnel delay
and 12 concurrent 4 MiB replies the medians were as follows.

| Queues | Negotiated ceiling | Slower exit replies/s | Group p95 ms | Larger exit peak MiB |
| --- | ---: | ---: | ---: | ---: |
| Ordinary | 128 KiB | 12.20 | 562.94 | 36.99 |
| Ordinary | 512 KiB | 49.09 | 142.46 | 51.36 |
| Ordinary | 1 MiB | 56.71 | 160.64 | 54.18 |
| Fixed large | 128 KiB | 12.36 | 571.65 | 38.51 |
| Fixed large | 512 KiB | 47.51 | 153.28 | 49.98 |
| Fixed large | 1 MiB | 54.54 | 149.57 | 60.90 |

At 10 or 30 ms both larger windows improved p95 and the slower
exit's rate in **128 of 128** paired comparisons with 128 KiB across
uploads and downloads. That includes all 110 pairs where neither
step recorded a Redis latency event of 100 ms or more. Without added
delay the rate improved in 54 of 64 and p95 improved in 40 of 64.
The ordinary and fixed runs were separate blocks, so compare windows
within a block. Sampled process peaks include more than buffer memory.

##### How quickly can one pinned request finish?

We verified 65,428 calls with just one outstanding request on a warm
HTTP/2 connection. The caller always used exit A. The second exit was
connected and idle. The relay (`2db1bf1dd52e`), exits (`adaa6db507a6`),
origins and Redis ran on the same M1 Pro. The identifiers are SHA-256
prefixes of the release executables.

Each entry gives **p50 / p95 milliseconds** from the start of a request
through verification. These are medians of four runs. Each run used
three warm-ups followed by 15 seconds plus drain. We changed the order
of settings and payloads between runs.

| Added tunnel RTT | Body | 128 KiB | 512 KiB | 1 MiB |
| ---: | --- | ---: | ---: | ---: |
| 0 ms | 1 MiB upload | 4.58 / 7.44 | 3.59 / 4.98 | 4.01 / 4.98 |
| 0 ms | 4 MiB reply | 11.94 / 18.05 | 8.08 / 13.93 | 7.89 / 11.12 |
| 10 ms | 1 MiB upload | 158.85 / 164.74 | 53.81 / 55.47 | 40.59 / 42.34 |
| 10 ms | 4 MiB reply | 496.25 / 507.65 | 131.01 / 135.04 | 77.85 / 81.09 |
| 30 ms | 1 MiB upload | 422.91 / 436.10 | 140.80 / 143.55 | 105.12 / 109.69 |
| 30 ms | 4 MiB reply | 1,320.45 / 1,330.17 | 350.21 / 357.63 | 209.98 / 230.91 |

At 10 and 30 ms the two larger settings reduced median latency and
increased the rate in all 32 matched comparisons against the default.
Every call received its configured initial credit. The standard relay
and exit queue limits were 4 and 8 MiB. Both larger profiles used 64
and 128 MiB respectively. Only those two profiles hold the larger queue
limits and response pool constant.

The [single-request commands](http-load.md#time-one-pinned-call-without-competing-traffic)
leave authentication, TLS and replay hashes enabled. Repeat with
concurrent work before sizing an exit. The test excludes rotation,
CloudFront and Envoy.

##### What happens when small calls share a busy exit?

Keep the 128 KiB default for latency-sensitive traffic. On a delayed link
that runs out of credit, test 512 KiB first. Check the p95 of small calls
while the large transfers are running. On the same laptop and release
builds as the [single-call test](#how-quickly-can-one-pinned-request-finish),
larger ceilings improved bulk throughput in 31 of 32 paired comparisons.
Small-call p95 increased in 31 of 32.

Each cell shows **small-call p95 in ms / bulk requests per second**.
These are medians across four runs in balanced order. The dash marks
an idle background. Only the tunnel had artificial delay.

| Added RTT | Background | Default | 128 KiB, larger queues | 512 KiB | 1 MiB |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 ms | Idle | 4.23 / — | 2.83 / — | 2.90 / — | 3.87 / — |
| 0 ms | 1 MiB uploads | 8.57 / 524.76 | 9.97 / 506.52 | 17.18 / 573.06 | 18.77 / 574.02 |
| 0 ms | 4 MiB replies | 10.57 / 142.95 | 8.88 / 148.03 | 22.96 / 163.58 | 25.30 / 168.20 |
| 10 ms | Idle | 26.49 / — | 30.18 / — | 29.92 / — | 30.77 / — |
| 10 ms | 1 MiB uploads | 26.90 / 85.80 | 26.12 / 85.40 | 29.83 / 234.53 | 42.05 / 225.18 |
| 10 ms | 4 MiB replies | 26.24 / 25.78 | 27.14 / 25.31 | 31.29 / 86.24 | 39.52 / 95.59 |

The paired comparisons use the last three columns, all with 64 MiB
relay and 128 MiB exit queues. With the relay set to 128 KiB and the
exit to 1 MiB, the peers negotiated the ordinary 128 KiB ceiling and
2.5 MiB pool. The two extended settings shared up to 20 MiB in each
direction. Every opening at 512 KiB received the full grant. At 1 MiB,
7,357 of 105,166 openings received a smaller grant, including warm-ups.

All 96 trials used direct mTLS and one data socket on exit A. A small
HTTP/2 caller offered 100 requests/s for 12 s with at most four in
flight. The bulk caller used three workers and at most 12 in flight
for 18 s including time on either side of the small workload. The
rate uses the full run including drain. Both callers reached the same
origin. In all 64 mixed trials that origin accepted bulk calls before,
during and after the small requests. We checked 114,504 small calls,
201,832 uploads, 61,027 downloads and 1,920 warm-ups against bodies
and receipts. These trials include contention on the shared host and
did not cross a rotation.

##### When should I stop adding concurrent calls?

Compare p95 at the rate you need. Keep the lower limit if a larger
one mainly adds waiting. A longer tunnel can benefit from more calls
in flight, even when they share the same data WebSocket.

The [six-pass comparison](http-load.md#how-many-requests-should-run-at-once)
ran on one shared M1 Pro. It verified **947,090** timed calls in
288 steps with the same 512 KiB ceiling, 64 MiB relay queue per
session and 128 MiB exit queue per exit. Three warm HTTP/2 workers
could start up to 2,950 calls/s. Each step lasted 12 seconds plus drain
after 24 warm-ups. Both exits used direct mTLS. The tests excluded
CloudFront, Envoy and rotation.

Each row compares the **lowest tested concurrency** reaching 90% of
the best median rate on that route with the **highest concurrency**.
Counts are total caller limits. The rate is for the pinned exit or
the slower of two exits. Each value is the median of six runs. Full
grants are the share of initial **reply** windows at 512 KiB.

| Route | Payload | Added tunnel RTT | In flight | Verified/s per exit | p95 ms | Full grants | Relay peak sampled RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Exit A | 1 MiB upload | 0 ms | 6 → 48 | 517.93 → 466.75 | 16.61 → 128.89 | 100.0% → 1.2% | 44.8 → 59.2 |
| Exit A | 4 MiB reply | 0 ms | 6 → 48 | 154.07 → 143.19 | 55.53 → 473.47 | 100.0% → 2.4% | 29.5 → 35.3 |
| Exit A | 1 MiB upload | 10 ms | 24 → 48 | 317.89 → 313.59 | 109.47 → 182.53 | 100.0% → 0.9% | 52.6 → 52.8 |
| Exit A | 4 MiB reply | 10 ms | 24 → 48 | 89.35 → 95.54 | 341.38 → 546.56 | 100.0% → 2.7% | 29.6 → 31.1 |
| Group | 1 MiB upload | 0 ms | 12 → 96 | 320.60 → 314.80 | 31.09 → 218.24 | 100.0% → 21.2% | 55.2 → 68.2 |
| Group | 4 MiB reply | 0 ms | 12 → 96 | 103.90 → 107.12 | 87.10 → 676.86 | 100.0% → 52.0% | 67.8 → 182.9 |
| Group | 1 MiB upload | 10 ms | 48 → 96 | 256.59 → 149.15 | 139.62 → 462.21 | 100.0% → 1.7% | 68.3 → 62.1 |
| Group | 4 MiB reply | 10 ms | 48 → 96 | 78.06 → 60.55 | 387.07 → 1,338.37 | 100.0% → 6.6% | 45.3 → 46.5 |

For the group at 10 ms, the 4 MiB rate reached 78.06 per exit at
48 in flight. Among the slowest 5% of those calls, receiving and
checking the reply accounted for 354.34 of 418.94 ms, using the
median of each run’s means. At 12 in flight the slower exit delivered 42.54
downloads/s at 179.58 ms p95. The 90% marker is a way to choose
a starting point. It does not establish the 1,000/s target.

At 48 instead of 96 in flight, p95 was lower in **6 of 6** paired
runs. The median change within pairs was 69.7% lower p95
and 30.8% higher throughput on the slower exit. The rate rose in
4 of 6 runs. At 96 in flight,
receiving the body accounted for 1,389.55 of 1,517.15 ms among
the slowest 5%. The host was 98.5% busy at 48 calls and 98.8% busy
at 96. The share of full grants fell from 100.0% to 6.6%. This comparison
cannot separate the effects of queueing, credit and CPU contention.

**Two previous attempts failed.** The [17 failed content checks](#what-did-the-caller-reject-at-96-downloads)
remain unexplained. The table uses six new complete passes.

On 21 December we repeated the 4 MiB group download at 10 ms added
tunnel RTT using the installed Mac release and Node 26.0.0. The relay
and exit binary digests began with `d61a7e4bac54` and `4400c22129d0`.
Four paired passes started with 48, 96, 96 and 48 calls in flight,
respectively. Each step used three HTTP/2 workers, 24 warm-ups,
12 timed seconds and a 512 KiB ceiling. Both exits served traffic
in every step. All **17,156** timed replies matched their receipts.

| In flight | Verified replies | Slower exit req/s | Group p95 ms | Full initial grants |
| ---: | ---: | ---: | ---: | ---: |
| 48 | 8,698 | 87.38 | 328.83 | 100.00% |
| 96 | 8,458 | 82.65 | 673.28 | 3.73% |

Counts are totals. The other columns are medians of four passes.
In each pair, 48 in flight gave both a higher rate and lower p95.
The shared host was about 94% busy at both limits.

##### Which settings held up on a separate Linux runner?

The [credit test](https://github.com/andymac4182/agentuplink/actions/runs/50752980406)
at `3e576f09` verified 317,535 requests in 144 steps on a four-CPU
runner. With 10 ms added tunnel RTT and 24 requests in flight across
the pair, moving from 128 to 512 KiB also increased queue budgets.
The slower exit went from 23.55 to 42.39 replies/s for 4 MiB bodies and
group p95 fell from 521.47 to 314.88 ms. At 1 MiB with the same larger
queues the rate rose to 43.79/s but p95 rose to 326.27 ms. Uploads
of 1 MiB followed a similar pattern at 64.07, 140.09 and 146.48/s.
Try the 512 KiB configuration first for this delay and measure memory
under concurrent load. These short tests excluded rotation.

The [concurrency test](https://github.com/andymac4182/agentuplink/actions/runs/50753022261)
at `3e576f09` verified another **610,785** calls in 288 steps.
The relay and exit binary hashes matched the credit test. With the
512 KiB ceiling and 10 ms added tunnel RTT, the group saw these
medians across six passes. Rates are for the slower member.

| In flight across both exits | 1 MiB uploads/s | Upload p95 ms | 4 MiB replies/s | Reply p95 ms |
| ---: | ---: | ---: | ---: | ---: |
| 24 | 132.40 | 104.32 | 41.03 | 324.61 |
| 48 | 135.24 | 208.13 | 41.49 | 657.66 |
| 96 | 119.82 | 429.44 | 41.00 | 1,302.01 |

Start with **24 in flight** for this setup. It reached 98.9% of the
best median download rate. Download p95 was lower at 24 than at 48
or 96 in all six passes. Even pinned to one exit with no added delay,
three concurrent downloads delivered 81.90/s at 40.75 ms p95 while
48 delivered 86.03/s at 591.10 ms. Repeat the comparison on the
intended host before choosing a limit.

Three earlier jobs at [`1fff26a8`](https://github.com/andymac4182/agentuplink/commit/1fff26a8e0228dbdb290e956739c5e37e8bd2d35)
used identical driver files and release binaries. The GitHub runners
reported four x86-64 CPUs. All three archived comparisons reproduced
from the downloaded reports. Each job used direct loopback and two
exits. The short steps excluded rotation and the larger idle fleet.

* The [concurrency test](https://github.com/andymac4182/agentuplink/actions/runs/50692258600)
  verified 805,533 calls. With 512 KiB on the tunnel and no added
  delay, three pinned downloads delivered 131.71/s with 25.93 ms p95.
  At 48 in flight throughput was 131.70/s and p95 was 396.16 ms.
  With 10 ms added to the tunnel, the pair delivered 63.27/s on its
  slower member at 48 in flight and 62.38/s at 96. Group p95 rose
  from 427.39 to 817.15 ms. All six passes finished.
* The [credit comparison](https://github.com/andymac4182/agentuplink/actions/runs/50692205938)
  verified 366,682 calls. With that same 10 ms delay and 24 concurrent
  group downloads, the slower member delivered 9.31, 28.96 and
  53.49/s with 128, 512 and 1,024 KiB ceilings. The larger two
  configurations also increased queue limits.
* The [serial comparison](https://github.com/andymac4182/agentuplink/actions/runs/50692334661)
  verified 6,912 timed calls. Between 2 and 5 ms of added Redis round
  trip time, the group median grew by 4.18 ms per extra millisecond.
  A pinned call grew by 2.81 ms. These slopes include waiting and
  scheduling. They cannot tell you how many Redis commands ran.

##### What changed on the same HTTP path?

On 19 December the M1 Pro verified **612,040 requests** in 72 timed
steps. We built [`f2f60381`](https://github.com/andymac4182/agentuplink/commit/f2f603817286e78fc66723a0f7a0976eb437bbf1)
in a separate directory. The updated pair had SHA-256 prefixes
`80bfcf7d0cb8` for the relay and `d29a572dc6f3` for the exit.
Both used direct mTLS, a single data WebSocket per exit and replay
fingerprints. We used three HTTP/2 workers, 12 requests in flight
across two exits, 24 warm-ups and 12 seconds per step at up to 2,950
starts/s. Each case ran four times in alternating order.

| Workload | Change | Slower exit req/s | Group p95 ms | Pairs with lower p95 |
| --- | --- | ---: | ---: | ---: |
| 256 B, Redis +2 ms | Update, same defaults | 251 → 414 | 26.42 → 17.65 | 3/4 |
| 64 KiB each way, Redis +2 ms | Update, same defaults | 240 → 376 | 28.36 → 20.31 | 3/4 |
| 1 MiB upload, tunnel +10 ms | Update, same defaults | 40.92 → 40.73 | 158.59 → 166.66 | 1/4 |
| 4 MiB reply, tunnel +10 ms | Update, same defaults | 13.06 → 12.97 | 472.83 → 504.83 | 1/4 |
| 1 MiB upload, tunnel +10 ms | Updated pair, 128 KiB → 1 MiB | 40.73 → 148.01 | 166.66 → 45.94 | 4/4 |
| 4 MiB reply, tunnel +10 ms | Updated pair, 128 KiB → 1 MiB | 12.97 → 65.89 | 504.83 → 111.39 | 4/4 |

Values are medians of four runs. A delay is additional round-trip time
on one link. The comparison includes both the [tunnel challenge](#catalog-work-on-the-http-path)
and the [two route changes](#reducing-round-trips-before-the-origin).
For 256 B replies with 2 ms added at Redis, the median number of
script calls per group request fell from 11.011 to 6.008. We divided
the change in Redis `INFO commandstats` by timed completions plus 24
warm-ups. The counters include background work.

Changing the binaries alone did little for bulk traffic across a
delayed tunnel. Raising the
[credit and queue limits](http-load.md#measure-larger-http-windows) cut
the time **after headers** on a 4 MiB reply from 433 to 62 ms (median of
four step means). The synthetic service's time reading and checking
a 1 MiB upload fell from 120 to 13 ms.

With no added delay, 1 MiB upload p95 improved in three pairs and 4 MiB
reply p95 improved in two. On the latter, the median paired change in
CPU per verified call across all seven processes was −6.1% while p95
rose 4.5%. The gap between whole-host CPU use and the estimated test
share ranged from 27 to 87 percentage points across the test. Treat
small differences on this shared laptop as inconclusive.

An earlier block stopped when the published build changed sessions.
The driver verified 204 of 228 downloads, matching 204 receipts, with
12 authorization and 12 offline errors. The original report lacked a
terminal reason. Eight diagnostic repeats across both builds verified
9,389 calls without another interruption. The table uses only the
subsequent four complete blocks. This experiment excludes rotation,
CloudFront and Envoy. Use the [capacity test](http-load.md#check-1000-successful-requests-per-second-per-exit)
to evaluate a deployment.

##### Catalog work on the HTTP path

The relay checks the bearer signature, claims and scopes before
asking Redis for service data. Redis resolves the active tenant and
principal on every request. An unqualified identity with two active
memberships remains ambiguous. Service selectors cannot resolve it.

| Route on a single relay | Before opening the stream | After the exit challenges the relay | Total Redis calls |
| --- | --- | --- | ---: |
| Pinned exit | Read identity, indexed device, service and grant together | Check grant, live owner and device credential together | 2 |
| Two local exits | Read identity, members, invocation grants and owners together. Choose a ready exit locally, then recheck that exact service and grant | Check grant, live owner and device credential together | 3 |

These totals exclude script loading, background work and renewals.
The pinned read looks at each key once when the call is allowed, and at no
other service of the device. At the first value that an allowed call would not
have, the full script reads everything again and gives the answer, in the
same atomic run. A refusal therefore costs Redis more than it did, but
less than an allowed call used to.
The group optimization requires one or two visible devices with the
standard HTTP proxy service metadata for that group. Other groups
return the full listing. The relay checks matching members in pairs.
A cluster verifies the signed route to the owner separately.

Redis checks permission before reading presence. The relay checks
the grant again in Rust and keeps the selection cursor locally.
It considers results in UUID order and reserves one request slot
on the next eligible exit with room. If all preferred members are
full, it returns HTTP 429 before dispatch. It never retries a
dispatched request on a sibling.

At stream admission and every authorization refresh, the relay
compares the grant, owner and credential with the session, its current
lease and the stream’s original permissions. The [Redis ACL](redis-tls.md)
needs both `EVALSHA` and `EVAL`. A cache miss reloads only the
script, on the same connection and within the same deadline.
A previous answer cannot extend a lease or grant.

**How did this change?** The earlier two-exit implementation used
six Redis calls with five sequential waits. Pinning an exit skipped
the two selection rows. These earlier measurements separate the
costs now included in the combined read.

| When | What the relay needs | Redis calls | Waits |
| --- | --- | ---: | ---: |
| Identity | Resolve the verified token to a principal and tenant | 1 | 1 |
| Selection | List visible members for this service | 1 | 1 |
| Selection | Check each member's operation grant and owner in parallel | 2 | 1 |
| Grant | Recheck the selected service, its capabilities and the exact grant | 1 | 1 |
| After OPEN | Answer the exit's fresh challenge using the grant, owner and credential | 1 | 1 |

**Which relay stage is slow?** In the [serial test](#how-many-round-trips-does-a-small-reply-need)
we divided [each stage counter](production-monitoring.md#http-proxy-cloudfront-and-exit-groups)
by 96 response heads per run. Each value is the median of four run means,
in milliseconds. These counters cover the relay through receipt of origin
headers. The caller also measures its own connection and body transfer.

| Route | Added RTT | Identity | Selection | Grant | Admission | Open | Wait for headers |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Group | None | 0.16 | 0.34 | 0.14 | 0.01 | 0.03 | 0.86 |
| Group | Redis 2 ms | 3.24 | 6.59 | 3.25 | 0.03 | 0.08 | 4.79 |
| Group | Redis 5 ms | 7.16 | 14.69 | 7.28 | 0.03 | 0.07 | 8.88 |
| Pinned | Redis 5 ms | 6.82 | 0.01 | 6.88 | 0.03 | 0.07 | 8.32 |
| Group | Tunnel 10 ms | 0.38 | 0.64 | 0.27 | 0.02 | 0.05 | 26.56 |
| Group | Caller 10 ms | 0.33 | 0.54 | 0.22 | 0.02 | 0.05 | 1.37 |

* When identity, selection and grant all rise together, check the
  relay's Redis round trip. Group selection includes the local
  availability check and permit reservation. It checks candidates in
  pairs. The final read catches a membership change or revocation.
  A clustered relay also verifies the signed route to the owner.
* When the wait for headers dominates, time the tunnel and service
  separately. This stage includes the exit's authorization challenge.
  Adding 10 ms to the tunnel took that stage from 0.86 to 26.56 ms.
* When caller latency rises but relay times stay low, check the
  caller connection. With 10 ms added there, group p50 was 15.93 ms
  while the relay waited only 1.37 ms on average for origin headers.

##### Does caching the caller help?

We tried caching **only the IDs** of a resolved tenant and principal.
The relay held up to 1,024 hints for one second. A hit let the relay
prepare the expected keys for Redis, which still resolved the caller
and checked the active memberships before using those keys. A miss
needed a separate identity read. We also tried deriving the keys
inside the same Redis read, which works on the first call too.

On the M1 Pro the four designs below used the same two exit binaries,
local TLS Redis, direct mTLS tunnels, HTTP/2 and a 256 B reply.
Every one of **9,216** measured requests matched an origin receipt.
At each delay we ran each design in all four positions. Each run
made eight warm-up calls, then 192 calls one at a time. Entries
are medians of the four run statistics. Times are milliseconds.

| Added Redis RTT | Group read strategy | Calls to Redis¹ | Identity + selection² | Caller p50 | Caller p95 |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 ms | Separate reads | 6 | 0.497 | 1.860 | 2.877 |
| 0 ms | Combine member checks | 4 | 0.404 | 1.735 | 2.868 |
| 0 ms | One-second hint | 3 on hit | 0.307 | 1.646 | 2.668 |
| 0 ms | Fresh combined read | 3 | 0.275 | 1.435 | 2.126 |
| 2 ms | Separate reads | 6 | 9.543 | 16.519 | 22.391 |
| 2 ms | Combine member checks | 4 | 5.936 | 13.375 | 14.683 |
| 2 ms | One-second hint | 3 on hit | 3.195 | 10.703 | 13.403 |
| 2 ms | Fresh combined read | 3 | 3.129 | 10.519 | 11.651 |
| 5 ms | Separate reads | 6 | 19.119 | 33.407 | 35.759 |
| 5 ms | Combine member checks | 4 | 13.301 | 27.391 | 33.135 |
| 5 ms | One-second hint | 3 on hit | 6.961 | 21.239 | 25.471 |
| 5 ms | Fresh combined read | 3 | 6.539 | 20.863 | 22.111 |

¹ The ordinary path counts one selected-service recheck and one exit
challenge. The Redis counters include maintenance, script loading and
warm-ups. At 5 ms they measured 6.20, 4.16, 3.15 and 3.12 script
calls per request. A command can run in parallel with another.

² Sum these two relay stages **before** comparing builds. One design
charges the selection read to identity, another to selection. Redis
execution is already inside the measurement.

The fresh combined read lowered p50 against separate reads in all
eight pairs with added delay. In each delay setting it beat the
one-second hint on p50 in three of four pairs. The hint saved no
additional round trip. The injected delay includes local timer and
forwarding overhead. These short runs exclude rotation, CloudFront
and Envoy.

With **12 requests in flight** we then verified **1,196,713**
calls. Three HTTP/2 workers shared a ceiling of 2,950 starts/s.
Each condition ran for 12 seconds after 32 warm-ups, four times with
the designs in different positions. Each cell gives **requests/s on
the slower exit** and **caller p95 in ms**. Each number is a median
of four run statistics.

| Added Redis RTT | Payload | Separate | Combine members | One-second hint | Fresh combined read |
| ---: | --- | ---: | ---: | ---: | ---: |
| 0 ms | 256 B reply | 1047 / 9.57 | 1101 / 8.70 | 889 / 12.02 | 1146 / 8.59 |
| 0 ms | 64 KiB each way | 800 / 12.56 | 746 / 12.99 | 655 / 17.38 | 794 / 13.12 |
| 2 ms | 256 B reply | 390 / 18.95 | 430 / 20.16 | 525 / 16.58 | 520 / 16.65 |
| 2 ms | 64 KiB each way | 307 / 28.63 | 349 / 26.70 | 466 / 18.77 | 451 / 22.21 |
| 5 ms | 256 B reply | 194 / 36.03 | 243 / 27.98 | 298 / 24.68 | 307 / 23.18 |
| 5 ms | 64 KiB each way | 188 / 36.86 | 212 / 37.31 | 285 / 26.26 | 291 / 24.67 |

* At 2 or 5 ms added delay, the fresh read beat separate lookups
  on rate in 15 of 16 pairs and on p95 in 13. Median changes within
  pairs were **+50.1%** in rate and **−25.8%** in p95. Across the
  13 pairs where both runs recorded Redis latency events below 100 ms
  or no events, the changes were +50.3% and −26.2%.
* In those 16 delayed pairs the fresh lookup and the hint each
  won eight times on rate and eight on p95. At zero added delay,
  the fresh read beat the hint on both measures in six of eight
  comparisons each. Results varied with host load. For example,
  with 64 KiB each way and no added delay, the fresh lookup had a
  slightly lower median rate and higher p95 than separate reads.
* In all 16 delayed pairs the combined read reduced the sum of
  identity, selection and grant time. The median reduction was
  **47.8%**. CPU time per success across the caller, relay, exits,
  origins and Redis fell 8.9%. Redis script execution per request
  rose 4.8%. A faster call can still put more load on the primary.
  Compare [the admission counters](production-monitoring.md#http-proxy-cloudfront-and-exit-groups)
  with Redis execution and persistence latency at the intended rate.

##### Reducing round trips before the origin

Two reads can each avoid waiting for an extra Redis reply. On a
single relay the exit group check reads the owner after authorizing
the operation in the same script. The next check reads the selected
device and its grant together when the caller specifies an HTTP
service UUID. The relay still checks the chosen member again and
answers the tunnel's authorization challenge separately. Clusters
retain the signed peer lookup.

Both builds in this comparison already used the combined challenge
read. Counting only the calls required by a successful request, the
two-exit group route went from **nine to six** Redis script calls.
The pinned route went from **four to three**. Group
checks for two members run concurrently, so three fewer script calls
remove two sequential waits.

We compared all four combinations on the same M1 Pro. For observed
script counts and execution time per request, we took the change in
Redis `INFO commandstats` for the EVAL and EVALSHA families and divided
by timed completions plus 32 warm-ups. These counters also include
background work during the step. They can differ slightly from the
route counts above. Latency and throughput exclude warm-ups.

| Route and response | Added Redis RTT | Caller to origin | Selection | Grant | Total p95 | Slower or pinned exit/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Group, 256 B | 0 ms | 3.38 → 2.96 ms | 1.15 → 0.90 ms | 0.65 → 0.37 ms | 5.51 → 4.83 ms | 1,506 → 1,680 |
| Group, 256 B | 2 ms | 19.55 → 13.77 ms | 8.02 → 5.26 ms | 5.30 → 2.62 ms | 23.22 → 16.66 ms | 296 → 419 |
| Group, 64 KiB each way | 2 ms | 19.25 → 13.88 ms | 7.94 → 5.28 ms | 5.23 → 2.60 ms | 22.64 → 16.82 ms | 298 → 407 |
| Group, 256 B | 5 ms | 49.18 → 34.10 ms | 20.10 → 13.30 ms | 13.89 → 6.53 ms | 60.48 → 40.22 ms | 118 → 169 |
| Pinned, 256 B | 2 ms | 11.27 → 8.42 ms | <0.01 ms both | 5.18 → 2.56 ms | 14.24 → 10.72 ms | 1,008 → 1,340 |

All **2,281,158** measured requests verified across 144 steps.
Each entry is the median of four runs of 12 seconds after 32 warm-ups,
with three HTTP/2 workers sharing 12 requests in flight. Selection and
grant are parts of the time to the origin. At 2 ms added Redis delay,
the scripts themselves took about 0.17 ms in total for either small
group case. The gain comes mainly from waiting for fewer replies.
With no added delay the pinned route was mixed, with p95 increasing
by a median 6.37% across eight pairs. These short tests used local
TLS Redis, synthetic origins and direct mTLS.

##### Can p95 rise as throughput improves?

When callers always refill 12 slots, a quicker relay also does more work
per second. Check the **same offered rate** before attributing a change
in p95 to the code.

We compared the earlier window build (relay `876a70b27758`, exit
`35dcea42ba5e`) with the later build (`7f53ccc6d804`, `d68b01fe22ea`).
This time the baseline also predates the combined challenge read.
The group averaged about 11 Redis script calls per request before
the changes and six after, including background work. Writer and
deadline changes also separate the builds.

Across **1,137,329** verified calls on the M1 Pro, the later build
delivered more requests per second in all 32 pairs with added Redis
delay. It lowered p95 in 26. With no added delay those counts were
11 and 10 of 16. Each row below shows medians of four runs per build.
Three warm HTTP/2 workers shared 12 slots for 12 seconds after 32 warm-ups.
Both builds used the 128 KiB default. The rate is for the whole route.

| Route, reply | Added Redis RTT | Verified/s | Mean time to origin | p95 total |
| --- | ---: | ---: | ---: | ---: |
| One exit, 256 B | 2 ms | 582 → 1,111 | 19.52 → 10.04 ms | 27.21 → 15.88 ms |
| Group, 256 B | 2 ms | 404 → 559 | 28.62 → 20.39 ms | 40.72 → 45.66 ms |
| Group, 64 KiB each way | 2 ms | 432 → 551 | 26.53 → 20.50 ms | 35.26 → 38.27 ms |
| Group, 256 B | 5 ms | 187 → 320 | 62.59 → 36.12 ms | 71.62 → 46.00 ms |

For the group with 256 B replies and 2 ms of extra delay, p50 fell
from 27.64 to 16.87 ms while host utilization rose from 74% to 90%.
The slowest 5% of calls spent 61.84 of 64.95 ms reaching the origin
on the later build. The longer waits were already visible before the
service processed the request.

##### Does p95 improve at the same rate?

**Usually on this host.** With 2 ms of added Redis delay, the later
build lowered p50 in all 28 pairs with similar throughput. It lowered
p95 in 22 and shortened the time to reach the origin for the slowest
5% of calls in 20. The change in p95 depended on the offered load.

We kept the builds and setup above and alternated build and payload
order. The caller skipped missed starts. We counted verified calls
through drain and treated rates within 5% of the earlier rate as
comparable. Of 129,656 replies in the 30 complete original pairs,
**118,206** met that comparison rule. Host CPU usage across those
pairs was 67.9% → 65.4% at the median.

Each row shows medians for those pairs, earlier → later. Times are in
milliseconds. The two columns for slow calls use the same slowest 5%
by total duration in each run. The last column counts pairs in which
the later build lowered p95.

| Start cap/s | Payload | Verified/s | p50 | p95 | Slow calls to origin | Slow calls total | Lower p95 |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 125 | 256 B | 124.78 → 124.91 | 25.88 → 15.55 | 33.52 → 19.03 | 41.60 → 21.44 | 42.67 → 22.53 | 6/8 |
| 125 | 64 KiB each way | 124.69 → 124.73 | 26.97 → 16.25 | 39.38 → 30.00 | 48.45 → 41.77 | 50.48 → 44.53 | 6/8 |
| 250 | 256 B | 247.59 → 248.64 | 25.52 → 14.95 | 33.15 → 31.23 | 44.35 → 39.80 | 45.57 → 41.44 | 6/7 |
| 250 | 64 KiB each way | 248.84 → 246.04 | 26.46 → 15.42 | 39.62 → 30.51 | 42.54 → 46.89 | 44.32 → 50.28 | 4/5 |

At 250/s with 64 KiB each way, the average for the slowest 5% rose
even though p95 fell. Two more pairs missed the rate criterion.
Both were at this setting. Median rate fell from 246.84 to 229.33/s
and p95 rose from 36.70 to 66.41 ms. Check the caller event loop and
time to the origin under load before assuming the catalog is the only
source of tail latency.

**One comparison stopped.** In the final run at 250/s the earlier build
refused two of 2,520 POSTs before dispatch. The origins recorded exactly
2,518 requests, matching the verified responses. No exit disconnected.
The report lacks the precise refusal code. We excluded both builds at
that setting for that pass, including 5,843 successes on the newer build.
A separate repeat of both stacks verified all 11,988 calls that started.
Including this repeat, p50 improved in 30 of 30 comparable pairs and
p95 in 24. These runs measure the combined changes to the catalog,
deadlines and writers. See the [separate catalog comparison](#reducing-round-trips-before-the-origin)
for the effect of combining reads.

##### Script reuse and parallel member checks

We measured script reuse and member selection separately on a 10-core M1 Pro with Node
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

##### When authorization stalls

**A group can stop serving even with both exits connected.** Two
four-size runs on the M1 Pro used the same release binaries,
three warm HTTP/2 connections, 12 requests in flight, 1 MiB of initial
credit per response and up to 2,950 starts/s. Each stage lasted 335
seconds. Both exits rotated once per stage without retained recovery.

| Workload | Verified / attempted | Slower exit/s | Both exits reached 1,000 in these full seconds |
| --- | ---: | ---: | ---: |
| First run, 256 B | 806,752 / 806,752 | 1,204.10 | 275 of 335 |
| Repeat, 256 B | 760,805 / 760,805 | 1,135.52 | 237 of 335 |
| First run, 64 KiB each way | 536,564 / 536,564 | 800.83 | 87 of 335 |
| Repeat, 64 KiB each way | 627,433 / 627,433 | 936.46 | 169 of 335 |
| First run, 1 MiB upload | 261,821 / 261,821 | 390.77 | 0 of 335 |
| Repeat, 1 MiB upload | 220,739 / 220,739 | 329.45 | 0 of 335 |
| First run, 4 MiB reply | 69,395 / 69,407 | 103.57 | 0 of 335 |
| Repeat, 4 MiB reply | 61,254 / 61,254 | 91.41 | 0 of 335 |

During the first download stage, no requests completed in second 235.
In second 236 the relay refused twelve caller identity lookups before
dispatch. The caller received twelve `AUTHORIZATION_UNAVAILABLE` replies.
The readiness gauge fell to zero. Both exit sessions survived. The relay
reported no owner or credential maintenance errors. Every successful
request matched an origin receipt.

Redis recorded a 1,988 ms file write in the failed stage and a maximum
of 14 ms on the repeated downloads. The first value is a stage peak.
It cannot establish the cause of the refusals. The host also experienced
memory pressure. Compare the local results with a dedicated host before
choosing capacity. The [fleet test](exit-fleets.md#run-the-disposable-test)
measures busy exits alongside idle sessions.

To check how the two-second authorization deadline behaves, we paused
a disposable TLS Redis instance during 12-second runs of 4 MiB downloads.
We kept the same caller settings, started each run with a fresh pair of
exits and disabled caller retries. The table combines two runs per setting.

| Redis pause | Verified / attempted | Identity refusals | Interrupted streams | Offline |
| --- | ---: | ---: | ---: | ---: |
| None | 5,607 / 5,607 | 0 | 0 | 0 |
| 1,500 ms | 5,186 / 5,186 | 0 | 0 | 0 |
| 2,240 ms | 4,352 / 4,376 | 22 | 2 | 0 |
| 2,650 ms | 4,603 / 4,632 | 20 | 4 | 5 |

All 19,748 successful responses matched receipts from the corresponding
exit. Both sessions survived every pause. An interruption leaves application
side effects uncertain. Check them before retrying a write.

A second reader sampling every 120 ms saw readiness fall to zero
during both longer pauses. The once-per-second reader missed a short
dip and reported one unavailable scrape during the longest pause.
Only one reader can take the metrics snapshot at a time. In the second
set of runs we used the standard reader alone and timed a separate
Redis PING. The three pauses delayed its reply by 1,575, 2,318 and
2,715 ms including setup. All scrapes succeeded, yet both longer
pauses still caused request errors. Monitor authorization timeouts
even when readiness and session counts look healthy.

In a group run with **96 concurrent 4 MiB downloads**, 96 requests
failed when Redis commands hit their two-second deadline. We timed
a private build on the Mac with a 1 MiB ceiling, three warm HTTP/2
connections and no added delay. We counted 99 Redis response
timeouts, including background work.

| Where the HTTP request stopped | Requests | Longest wait | Caller result |
| --- | ---: | ---: | --- |
| Caller identity lookup | 94 | 2,003 ms | `AUTHORIZATION_UNAVAILABLE` |
| Final service grant | 1 | 2,001 ms | `AUTHORIZATION_UNAVAILABLE` |
| Waiting for response headers while a challenge timed out | 1 | 2,006 ms | `HTTP_STREAM_INTERRUPTED` |

The other 1,184 calls matched origin receipts. Both exits kept their
sessions and neither replaced a data socket. The longest observed
interval for an independent 20 ms timer in the relay was 127 ms.
The two-second wait started after admission to a Redis connection.
It includes queueing in the Redis client, transport, server work and
delivery of the reply.

Across 36 group runs, 69,242 of 69,338 calls verified. Only the run
above had failures. Twelve of the other runs timed a separate connection
to Redis. All 2,283 PINGs returned in at most 66 ms. That probe was
absent during the interruption. The counters cannot establish why an
[earlier run](#should-the-relay-combine-credit-updates) without timers
had 149 failed requests.

On a single exit at 48 in flight and 512 KiB, another 28 steps
verified all 40,671 calls. The 14 timed runs measured up to 42 ms for
a Redis response. In three separate controls we paused the disposable
Redis for 2.24 seconds. Two runs reproduced the [48 refusals](#should-the-relay-send-more-feedback-before-reading-again)
at caller lookup. The third saw 13 lookup failures, 34 offline replies
and one interrupted stream. We excluded deliberate pauses from speed
comparisons.

The load tester originally dropped a metrics sample on each pause
because it did not recognize the relay’s `identity_lookup_unavailable`
label. After updating the parser, we repeated the three pauses. All
39 metrics samples were readable. The three reports counted 47, 48
and 47 failed identity lookups, matching the relay timers. All three
tests still failed. A missing session snapshot or interrupted request
needs its own investigation even when the metrics endpoint is healthy.

We repeated 32 group and eight pinned runs with a 5 ms threshold on
Redis’s own latency monitor. All **75,735** downloads matched their
receipts. The relay timed 428,952 Redis operations, including background
work. Only 61 waits after admission reached 100 ms and none reached a
second. Two runs show why we check the server and relay separately.

* One run recorded a 187 ms synchronous flush of the append-only file.
  The relay saw 33 waits of at least 100 ms and a peak of 188 ms.
* Another had a single 297 ms wait. The server’s largest recorded
  event was 12 ms and the slowest of 192 independent PINGs took 12.4 ms.
  Caller lookup, selection, grant and challenge each took less than 45 ms.

The peaks are per run and cannot identify the same operation. The
relay timers include startup and shutdown. Thirty runs used an extra
TLS connection to PING Redis about every 50 ms. All 5,714 PINGs
returned within 90 ms. These observations leave the cause of the
earlier two-second pause open. They give no reason to weaken durability
or extend an authorization.

In the 64,074 successful group calls, the caller spent a mean
444 ms of 485 ms reading and checking the response. Across the slowest
5% of each step, that rose to 845 ms of 918 ms. For a slow but healthy
bulk transfer, start with the [body path](http-load.md#decide-where-to-optimize).

If a wave of failures lasts about two seconds, check
[caller lookup refusals](production-monitoring.md#http-proxy-cloudfront-and-exit-groups),
Redis latency and transport errors alongside the session count.
The normal timing charts describe successful calls. The relay keeps its
[Redis deadline](../crates/tunnel-catalog/src/redis.rs) and stops when
it cannot confirm authorization. Check origin outcomes before repeating
a request with side effects.

##### What if both exit sessions disappear?

Check **Redis storage latency** alongside command time and tunnel
health. A relay can lose both exits while waiting on their shared
catalog. Adding WebSockets would leave that dependency in place.

One local group run with 24 simultaneous 1 MiB uploads stopped after
5,870 verified replies out of 5,941 attempts. Both exits disappeared.
The caller counted 21 authorization failures, 47 offline refusals
and three interrupted POSTs with unknown outcomes. The origins
recorded exactly 5,870 complete requests. We excluded the run from
the window comparison. It had no independent storage timer.

We repeated that sequence eight times with separate probes of the
local TLS Redis server and a host timer. Four runs used the ordinary
binaries and four also timed relay operations. Each began at 12
concurrent uploads and moved to 24, with a 1 MiB tunnel ceiling
and no added delay. The origins recorded **148,103** complete
requests and the caller verified all of them. Another 72 attempts
failed together in one run on the ordinary binaries.

| During that failed step | Observation |
| --- | ---: |
| Peak synchronous flush of the Redis append-only file | 5,335 ms |
| Peak file write | 575 ms |
| Peak Redis command execution | 23 ms |
| Separate Redis PING | Timed out after 3,521 ms |
| Gaps over 50 ms in a separate 20 ms host timer | 0 |
| Caller results | 1,990 verified, 71 authorization failures, one interrupted POST |

The peak sync was 16 ms before that step. The new peak exceeded the
[2,000 ms operation deadline](../crates/tunnel-catalog/src/redis.rs).
Both sessions changed. This locates a server stall during a failed step.
It cannot identify the exact operation that delayed each call or explain
an earlier run without storage timings. The three other ordinary runs and
all four runs with extra relay timers had no errors.

Another 335-second run had a **4,315 ms file write** during the
64 KiB step. Both exits disconnected. The caller verified 468,570
of 468,594 requests. The other 24 were 23 authorization errors
and one interrupted POST with an unknown outcome. All 468,570
verified requests matched receipts. For this step the maximum
file sync was 564 ms and command execution peaked at 118 ms.
The run stopped before the two bulk steps. A local routing hint
cannot keep a lease or permission alive during a Redis outage.

Use [per-step Redis peaks](http-load.md#follow-a-call-from-the-generator-to-the-origin-and-back)
on an isolated host. Check the storage behind Redis and compare
with a quiet host before adjusting HTTP queues. Keep synchronous
durability and authorization deadlines intact. If a POST was
interrupted after dispatch became possible, check the service's
operation record before deciding whether to retry.

##### Authorization when many requests start together

On a local M1 Pro we compared two ways to schedule [HTTP renewals](protocol.md#authorization-deadlines-during-transfer).
One sent every due challenge on the same maintenance tick. The other
used the stream ID to spread them over five ticks. The two-second
authorization limit stayed fixed. Each build completed **3,840 of
3,840** 4 MiB downloads across 32 matched bursts.

| In flight | Origin delay | HTTP window | Median paired change in p95 |
| ---: | ---: | ---: | ---: |
| 128 | 250 ms | 128 KiB | −12.7% |
| 128 | 250 ms | 1 MiB | +2.6% |
| 128 | 1,750 ms | 128 KiB | +1.1% |
| 96 | 1,750 ms | 128 KiB | −0.1% |

Spreading renewals cut the number of due challenges left waiting for
the control writer from 3,924 to 103, counting each tick a challenge
waited. Total Redis script calls fell from 43,904 to 41,039. The
effect on end-to-end latency varied. Waking the actor whenever the
control writer drained had no consistent benefit in a separate 40-pair
comparison. Both builds in that experiment lost 12 of 4,800 replies
to expired authorization.

We also delayed the test Redis server for 1.75–1.85 seconds after a
private origin received a request. Before the catalog and timing
changes, all six delayed downloads ended with `AUTHORIZATION_STALE`.
The combined build completed all six. Both builds passed their two
undelayed controls and every request had exactly one origin receipt.
This checks a temporary pause on a local TLS connection. It does not
guarantee success during an outage. The exit still rejects expired
confirmations and the relay never retries a dispatched request.

##### Which grant should renew first?

When Redis answers several checks at once, many grants can need another
refresh on the same tick. In one trace, four grants with **99 ms left**
waited behind a challenge with 401 ms left. All four expired at the next
100 ms check. The exit now [renews the earliest deadlines first](protocol.md#authorization-deadlines-during-transfer)
within its 16-slot control writer. It keeps the original nonce for
a challenge already waiting at the writer.

We ran 27 pairs of 64 concurrent downloads to one exit, changing only
the exit build. The synthetic origin waited two seconds before each
4 MiB reply. After the final origin receipt we waited 430–470 ms and
paused the isolated TLS Redis process for 1.6–1.94 seconds. Each build
had 24 delayed bursts and three undelayed controls. We alternated
the build order over three passes on the M1 Pro.

| Order for due renewals | Valid replies | Stale resets | Bursts with a reset | Median burst time |
| --- | ---: | ---: | ---: | ---: |
| Stream ID | 1,662 / 1,728 | 66 | 11 / 27 | 2.61 s |
| Earliest deadline | 1,728 / 1,728 | 0 | 0 / 27 | 2.61 s |

Every request reached the origin once. Both sessions stayed connected
in all 54 release runs. The change improved completion under contention
without extending grants. If a confirmation arrives after expiry, the
exit still stops the stream. In separate instrumented checks, two runs
with the updated order lost all 64 replies each without a stale reset.
One exit reported a writer failure and the other run lost responses on
the shared caller connection. Their cause remains open.

##### What happens in a synchronized burst?

The caller started bursts of 64–128 calls on a single HTTP/2 connection.
The local origin delayed each response by 250 ms. The listener advertises
a limit of 100 HTTP/2 streams per connection, so the largest bursts can
queue at the caller. A pinned exit could admit 64 calls. In a burst
of 96, each of the other 32 received HTTP 429 before reaching the
origin. A group could distribute the requests across both exits.

**Repeat with fleet support.** On the M1 Pro we used relay
`2db1bf1dd52e` and exit `adaa6db507a6` with two connected exits.
In 15 bursts pinned to A, the relay admitted 64 of 96 requests each
time and refused 32 before dispatch. The other 33 bursts fit their
limits. All 4,128 admitted calls across the 48 bursts matched the
receipts for the selected exits. All 480 refusals returned HTTP 429.
In nine bursts of 128 downloads the group split every burst 64–64
across the pair. We tested 128, 512 and 1,024 KiB ceilings. Neither
exit lost its session or replaced a data socket. Each burst used a
fresh caller connection. These counts describe admission and completion
under pressure. Use the [sustained checks](http-load.md#check-1000-successful-requests-per-second-per-exit)
to size the service.

**Previous check.** With relay `7f53ccc6d804` and exit
`d68b01fe22ea`, all 4,128 admitted calls across 48 bursts matched
origin receipts. Another 480 received an explicit admission refusal.
In nine bursts of 128 downloads each exit served 64. No data socket
needed recovery and no cancellation was refused.

To isolate caller loss, we pinned 96 downloads to A with 128 KiB
of credit. In 36 trials all 2,304 admitted calls completed. In 18 more,
we deliberately disconnected the caller after 64 response headers.
The caller reported 1,152 [short bodies](http-load.md#read-the-evidence)
and the origin had received all 1,152 requests. Neither exit lost its
session. One separate fixture failed during setup before the caller
started. An independent run replaced it. This test explains why an
incomplete response alone cannot tell you whether a service ran.

**Earlier builds.** Across 48 bursts, 3,968 of 4,128 admitted calls
completed. A further
480 received the expected 429. Two consecutive caller connections lost
all their admitted 4 MiB replies, 64 on a pinned exit with a 1 MiB
window and 96 in a group at the default setting. Each request reached
the origin once. Neither tunnel changed session, rotated or recovered.
The caller recorded a reset on one connection and incomplete bodies
on the other. The cause of the connection losses is unresolved.

All 25,472 admitted downloads across 284 further bursts completed.
Another 3,456 calls received the expected 429. These repeats included
128 bursts alternating the same two cases with and without caller
tracing. They do not establish that connection loss is fixed.

With the first version of the early credit retry, one of 48 more bursts
lost the caller connection. All 64 admitted requests had reached the
pinned exit's origin when the caller recorded connection resets. The
relay closed the session with `CANCEL_UNDELIVERABLE`. No delayed credit
was published during that step. These observations do not establish
which failure happened first. In 36 repeats, all 2,304 admitted replies
completed. In 18 additional tests we deliberately disconnected the caller
after it received 64 response headers. Both exits stayed connected
throughout those tests.

In a subsequent 48-burst check, 4,117 of 4,128 admitted requests
completed. The remaining 11 were stale authorizations on one exit in
a 128-call group burst. Both sessions stayed connected. All 3,072
downloads completed in 24 further trials of that case. These runs
preceded the change to [renewal order](#which-grant-should-renew-first).

After the renewal change, 4,032 of 4,128 admitted downloads completed
in 48 bursts. In one 96-call group burst at the default window, both
data sockets closed. Each origin had received 48 calls. All 96 replies
were incomplete. The relay ended both sessions with
`REVERSE_CHANNEL_UNAVAILABLE`. No authorization expired and the relay
recorded no refusal to queue a cancellation. These counters do not
identify which connection failed first.

In 60 additional runs with error probes on a Mac, 4,704 of 4,800
admitted replies completed. In one burst the relay reported an HTTP/2
connection error. About 1.7 ms later, exit A's data write reported
[`ENOBUFS`](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/send.2.html).
The relay then saw a broken pipe to A. All 96 caller replies were
incomplete. B stayed connected. The first error had no OS error number,
so we cannot attribute both events to the same cause. In 12 separate
tests the caller disconnected deliberately after the last response
headers. Neither exit lost its session.

On macOS, an exit now asks for a 128 KiB receive buffer before it
connects to an approved loopback HTTP origin. This limits initial
read-ahead. The kernel can grow the buffer. Other destinations retain
their system defaults.

In 32 alternating 96-call bursts with diagnostic builds, all 3,072
downloads completed. The median peak estimate of network memory across
the host fell from 279.0 MiB at the system default to 129.6 MiB at
128 KiB. The corresponding median increases in the host's denied
network allocation counter were 24,581 and 5,140. The group delivered
106.5 and 103.5 replies/s respectively. Other applications can affect
these measurements.

All 88,824 replies also completed in 36 sustained steps. At 96 calls
in flight the slower exit delivered 97.7, 99.1 and 99.0 replies/s with
the system default, 64 KiB and 128 KiB respectively. Reply p95 was
583, 686 and 589 ms. We chose 128 KiB to reduce memory pressure while
keeping latency close to the system default. These tests cannot rule
out another caller disconnect.

We then [repeated a high-concurrency interruption](#sharing-stream-identifiers-between-reads)
with 96 calls in flight, three HTTP/2 workers, a 1 MiB tunnel ceiling
and the 128 KiB hint. A private build recorded byte counts and numeric
socket errors below TLS on the relay. It did not change write handling.
We alternated 12 runs of that build with 12 without those probes.

One instrumented run failed. All three relay sockets writing to callers
reported [insufficient buffer space](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/send.2.html)
within 0.76 ms of each other. The relay then recorded broken pipes on
the two data sockets 4.05 and 5.51 ms after the first caller write error.
Both tunnels recovered. Of 104 requests, the origins received 101 and
the caller verified eight replies. It did not resend any request.
Across the other 23 runs all 49,893 replies verified. The trace
establishes the order of events for one run. A failure on the caller
side can coexist with a healthy or recovered tunnel. Always compare
completed requests, origin receipts and socket errors.

##### Reducing buffer pressure on a Mac

At the same load, another 32 short runs verified 71,786 replies.
Reapplying the exit's receive hint after the connection opened did
little for peak network memory. In 24 more runs with 59,784 verified
replies, changing the **relay's send buffer to the local caller**
had the largest effect on network allocation denials. A 256 KiB
hint reduced the median from 41.12 to 2.85 per call. Changing only
the receive buffer on the relay's tunnel sockets gave 21.09.

We varied the caller buffer alone in 24 further runs. All 67,126
requests verified. Each row below is a median across six runs with
96 requests in flight, two direct mTLS exits, three HTTP/2 workers,
1 MiB negotiated windows and no added network delay.

| Send buffer hint | Slower exit replies/s | 4 MiB p95 | Total CPU per call | Peak network use | Buffer denials per call |
| --- | ---: | ---: | ---: | ---: | ---: |
| System default | 117.67 | 608 ms | 25.59 ms | 117.64 MiB | 36.69 |
| 128 KiB | 110.36 | 535 ms | 27.26 ms | 100.58 MiB | 1.57 |
| 256 KiB | 115.09 | 584 ms | 26.51 ms | 112.03 MiB | 2.30 |
| 512 KiB | 115.72 | 610 ms | 25.76 ms | 111.85 MiB | 6.53 |

Peak use and denials are sampled **host-wide** network statistics.
Denials count allocator events. They can occur even when every reply
arrives. The kernel can adjust [socket buffer sizes](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/setsockopt.2.html)
and other processes can contribute. Smaller buffers can cost more
CPU and reduce throughput.

Without connection tracing, we then compared the system default with
256 KiB. All **510,349** replies in 28 pairs verified. At 96 in flight
the 4 MiB p95 fell in all four pairs. Its median across runs fell from
681 to 603 ms and the slower exit delivered 115.4 and 115.8 replies/s.
At 12 in flight with the default tunnel window, 4 MiB p95 fell from
64.7 to 61.7 ms. Across all seven workloads the median paired changes
were +1.03% throughput, −2.23% p95 and +0.65% total CPU per call.

On macOS the relay now requests a 256 KiB send buffer for **loopback
callers**. An explicit buffer setting takes precedence. This leaves
remote callers, the device listener and the AWS Linux builds unchanged.
It reduces local buffer pressure. A successful short test cannot
exclude future disconnects.

We saw a separate caller disconnect with this setting and 96 downloads
in flight. Three warm HTTP/2 connections shared two exits. In one of
six runs the caller verified **73 of 106 replies**. It reported 32
incomplete responses and one body or timing validation failure. One
HTTP/2 connection ended early. Each origin had 53 receipts and the
relay continued to see two sessions and four tunnel sockets. We did
not capture the reason for that connection ending. The other five
runs verified 9,123 replies.

After the recovery changes, a repeat verified all **14,746** replies
across six runs. The machine still recorded network buffer denials.
These system-wide counters cannot determine which socket failed.
Neither set needed tunnel recovery. Match caller completions to origin
receipts before treating throughput as usable.

We then recorded numeric write errors below the caller's TLS layer on
two private relay builds. All **44,134** downloads in ten alternating
pairs verified, with one receipt each. The host reported 295,808 buffer
allocation denials. The relay recorded **zero** caller writes refused for
lack of buffers. The second build's bounded wait for that error never ran,
so this experiment cannot establish a benefit from retrying those writes.
The earlier disconnect remains unexplained.

After observing [both exits recover in the same test](#when-the-exit-data-writer-is-full),
we repeated that scheduling variant with socket tracing in 12 more
alternating pairs. All **34,703** downloads verified, with no missing
receipts, recoveries or caller write errors. The host recorded 405,132
allocation denials. This also left the experimental wait untested.
The cause of that individual failure remains open.

An uninstrumented release comparison also lost replies at 96 in flight
with a 1 MiB ceiling. The first of six steps verified 139 of 203
attempts. All 203 reached an origin. One HTTP/2 connection ended and
another reset about a millisecond later. Exit A recovered its data
socket once. The other five steps verified all 13,056 replies.
Count the 64 failures when evaluating reliability. An origin receipt
does not establish that a caller received the response.

With the same release exit and the two traced relay variants, another
28 steps verified all 66,854 requests. No tunnel recovered and no raw
caller write reported insufficient buffer space. One broken pipe
coincided with an HTTP/2 connection closing after its replies were
received. The original two disconnects remain unexplained. These
stress tests shared one Mac. They do not measure a CloudFront or AWS
failure rate.

##### What happens if the Mac refuses a caller write?

On a Mac, a single refused TCP write can interrupt every outstanding
request on that HTTP/2 connection. We reproduced that specific error
by making a private test socket return `ENOBUFS` before submitting
any bytes. The fault started after 60 MiB on one of three warm caller
connections. The other two connections continued.

* Closing immediately on the first refusal lost 108 replies in six
  steps. Four calls on that connection failed each time at 12 in flight
  and 32 at 96 in flight.
* With short waits, all **9,479** replies across 12 steps matched
  origin receipts after one or four refusals. The median delay until
  the next successful write after one refusal was about 2 ms. No
  caller connection was reopened during measurement.
* Five consecutive refusals still closed the connection and lost 108
  replies in six steps. Some failed calls reached the origin. Do not
  automatically repeat them.

The [relay's loopback adapter](../crates/tunnel-transport/src/server/loopback.rs)
applies only on macOS to direct consumer connections from loopback
addresses without a device HTTP/2 callback. On a raw TCP write refused
for lack of buffers, the relay waits 1, 2, 4 and 8 ms before giving up.
Scheduling and normal backpressure can extend the elapsed time. A
partial write returns the number of bytes accepted immediately. The
adapter keeps no copy of the data. TLS still owns the unsent bytes.
Neither TLS records nor HTTP requests are replayed. The change leaves
remote callers, device sockets, CloudFront origin connections and Linux
unchanged. It cannot prevent other causes of disconnection.

With the actual adapter above the private test socket, a separate
16-step test verified **7,924** downloads against receipts across
12 steps with one, two or four refusals. The other four steps each
refused five writes and lost 72 replies in total. At 96 in flight
with no deliberate refusal, six release runs verified all 15,970
replies. These checks do not establish how often the operating system
will return this error.

We also compared two release builds with **no injected faults**. On
the same M1 Pro, relay `48375be81511` used the plain socket and
`7f53ccc6d804` added the adapter. Both used the same local socket
buffer hint and exit `6eb7818abb83`. All 885,873 requests across 104
steps matched origin receipts. These were short tests at up to 2,950
starts/s with 12 warm-ups and three HTTP/2 connections.

The median change within the 52 pairs was **+4.8% in request p95**,
−1.9% in verified rate and +0.7% in combined CPU time for the relay and
exits per request. The largest difference appeared at 96 simultaneous
4 MiB downloads with the 1 MiB ceiling. P95 rose in eight of 12 pairs,
with a median paired increase of 34.1%. The whole machine was 99.4%
busy at the median for each build. CPU use by the test fell from
55.7% to 48.7% of the host. The runs cannot isolate the cost of
checking for a refused write from changes in available CPU time.

To separate the adapter from differences between builds, we chose
the socket path once per connection in one private relay executable.
Each path handled 256 connections including probes and warm-up.
All **173,283** requests in 32 new pairs matched origin receipts.
The adapter never had to wait for a refused write. At 96 simultaneous
downloads the median paired increase in p95 was 7.9%, with three of
eight pairs faster. At 48 on one exit with a 512 KiB ceiling, six of
eight were faster and the median change was −16.5%. Across all pairs,
combined CPU per request rose 1.0% and p95 fell 7.6%. The Mac was over
99% busy at the median for both paths at 96 calls. These mixed results
give no consistent latency advantage to either socket path. We keep
the adapter for the verified refusal handling above.

##### Can an upload or download survive a lost data socket?

The [recovery test](http-load.md#interrupt-one-data-socket-during-a-transfer)
cuts the encrypted data socket of a single exit while the control socket
stays connected. The relay and exit use their retained sequence numbers
to agree on what needs replaying. The replacement writer accepts those
frames in bounded batches. A full queue pauses the replay cursor.
After both peers confirm recovery, the relay can send a held request
chunk, followed by the end of the request. A lost control session or
missing history still fails recovery.

In six alternating passes of three 48-call cases, the earlier writer
recovered 10 of 18 bursts (527 of 864 calls). It lost seven download
bursts and one upload. With the replay cursor, all 864 calls completed
with one receipt each. The cases used 4 MiB downloads with the cut at
4 or 8 MiB of aggregate traffic and 1 MiB uploads cut at 4 MiB.
These checks ran on a Mac using direct mTLS.

A separate check then caught one interrupted upload among 528 calls.
The relay could reject a request chunk or FIN after its writer stopped
but before it processed the disconnect. It now holds that write in
order only when the active socket signalled its own loss and the session
can recover. A retained request keeps its existing byte charge and
authorization checks.

After that change, 35 cuts during uploads and downloads and 24 more
cuts during uploads completed all 1,288 requests on the laptop. Each
request had one receipt. The application did not retry. The relay
also stops admitting new requests to a socket as soon as its writer
announces the loss. The exit checks the entire recovery snapshot
before releasing any retained frames, so a bad cursor on one stream
cannot discard another stream's replay data.

Does fairer replay speed up recovery? A follow-up compared relay and
exit builds `80bfcf7d0cb8` / `d29a572dc6f3` with `48375be81511` /
`6d5e1cee7168` (SHA-256 prefixes). The latter gives each retained stream
a turn, reserves space for feedback on the replacement writer and wakes
parked output when the tunnel resumes. All 3,456 calls across 96 cuts
completed with one origin receipt each and no application retries.
The two builds alternated over eight pairs per case, on exit A with
one HTTP/2 caller session. Downloads include a deliberate 250 ms hold
at the origin. The cut threshold counts encrypted bytes across streams.

| Transfer | In flight | Cut at | Window | Median p95 before → after | Pairs with lower p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 12 | 2 MiB | 128 KiB | 101.4 → 110.3 ms | 4/8 |
| 1 MiB upload | 48 | 4 MiB | 128 KiB | 161.2 → 176.4 ms | 4/8 |
| 1 MiB upload | 48 | 4 MiB | 1 MiB | 179.7 → 206.0 ms | 5/8 |
| 4 MiB download | 12 | 2 MiB | 128 KiB | 379.5 → 387.3 ms | 3/8 |
| 4 MiB download | 48 | 4 MiB | 512 KiB | 751.6 → 840.2 ms | 5/8 |
| 4 MiB download | 48 | 8 MiB | 1 MiB | 754.4 → 681.5 ms | 6/8 |

With 27 wins in 48 pairs, the timings give little reason to expect a
consistent latency improvement from scheduling alone. For example,
the 48-call download with a 1 MiB window had a 99.9 ms p95 longest
body gap on both builds. This measures how long the caller went without
receiving data, including pauses elsewhere in the request.

We repeated the same 96 cuts after changing [how the exit resumes
queued writes](#when-the-exit-data-writer-is-full). Relay
`48375be81511` stayed fixed. Exit `6d5e1cee7168` alternated with
`6eb7818abb83`. All 3,456 calls verified with matching origin receipts.

| Transfer | In flight | Window | Median p95 before → after | Longest body gap p95 | Pairs with lower total p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 12 | 128 KiB | 99.2 → 102.2 ms | — | 3/8 |
| 1 MiB upload | 48 | 128 KiB | 231.2 → 207.6 ms | — | 3/8 |
| 1 MiB upload | 48 | 1 MiB | 205.7 → 214.2 ms | — | 3/8 |
| 4 MiB download | 12 | 128 KiB | 378.9 → 377.6 ms | 9.8 → 10.3 ms | 2/8 |
| 4 MiB download | 48 | 512 KiB | 869.4 → 704.0 ms | 100.6 → 73.0 ms | 5/8 |
| 4 MiB download | 48 | 1 MiB | 674.0 → 639.2 ms | 97.8 → 42.9 ms | 6/8 |

Only the two busy download workloads improved in a majority of pairs.
The medians summarize each build independently, so a lower median can
coexist with fewer than four wins. This change addresses the exit's
response queue. We saw no consistent improvement in interrupted uploads.

A caller losing a connection after dispatch cannot assume the operation
failed at the origin. Follow the
[HTTP retry guidance](http-forwarding.md#cancellation-resets-and-execution-uncertainty)
for an uncertain outcome.

##### Why did an upload pause after reconnecting?

The replacement TCP connection could open in under 2 ms and still
take over 100 ms to carry its first 1 MiB. The relay was waiting for
the last acknowledgement of replayed upload data before sending
`READY`. The exit normally combines acknowledgements. With new writes
frozen, it could wait for the 100 ms maintenance tick.

The exit now tries to send the cumulative acknowledgement when
contiguous DATA on the replacement reaches the [original replay
fence](protocol.md#recovery-control-handshake). A gap still blocks
progress. If there is earlier output for that stream or the writer
is full, ordinary ordering and queue limits still apply.

We tested one change to the exit on an M1 Pro with two live exits,
local TLS Redis and a single HTTP/2 caller pinned to A. In each pair,
the exit builds used the same release flags and alternated order.
Each request uploaded 1 MiB. The fixture cut A's initial data socket
once at the indicated total encrypted byte count, leaving its control
connection open. The caller start offset varied from 0 to 80 ms.

| Uploads in flight | Cut at | Window | Pairs | Cut to TCP, ms | Cut to 1 MiB, ms | Caller p95, ms |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | 512 KiB | 128 KiB | 20 | 1.80 → 1.74 | 104.13 → 8.53 | 126.43 → 29.59 |
| 12 | 2 MiB | 128 KiB | 8 | 1.82 → 2.02 | 99.20 → 8.21 | 145.02 → 53.79 |
| 48 | 4 MiB | 1 MiB | 8 | 5.72 → 2.19 | 88.09 → 7.00 | 246.72 → 133.28 |

Values are medians of the per-run measurements, before → after.
The [forwarder](http-load.md#interrupt-one-data-socket-during-a-transfer)
counts encrypted bytes across the replacement socket, including
handshake and replay. The caller times each complete HTTP request.
The revised exit reduced both time to 1 MiB and caller p95 in all
36 pairs. Every burst recorded one recovery on A and none on B.
All 1,120 responses matched their origin receipts. No caller retried.
These interrupted uploads measure recovery, independent of the
[steady throughput target](http-load.md#check-1000-successful-requests-per-second-per-exit).

The relay was `2db1bf1dd52e`. The two exit builds were
`cacaef8464e0` and `dad8e31c6183` (SHA-256 prefixes), compiled
with the exit package alone. The regular release builds the relay
and exit together and can enable additional dependency features.

##### Is the longest response pause the time to recover?

A long pause on one HTTP response can happen while the tunnel keeps
moving other data. At 48 concurrent downloads and a 512 KiB window,
the caller saw an 88.7 ms p95 gap on a healthy tunnel. With a forced
disconnect it saw 99.0 ms. The replacement TCP link took 6.9 ms to
open and the first 1 MiB passed the forwarder 13.1 ms after the cut.

We paired interrupted and uninterrupted 4 MiB downloads on the same
loopback forwarder with relay `48375be81511` and exit `6d5e1cee7168`.
A single HTTP/2 session used exit A. The origin held each reply for
250 ms. Eight pairs per case alternated the order of the two paths.
All 2,880 replies across 96 bursts matched their origin receipts.
Every cut recovered once and the controls had no replacements.

| In flight | Window | Cut at | Healthy gap p95 | Gap p95 with cut | Cut to TCP | Cut to 1 MiB |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 12 | 128 KiB | 2 MiB | 7.8 ms | 10.1 ms | 4.0 ms | 9.7 ms |
| 12 | 512 KiB | 4 MiB | 5.2 ms | 13.7 ms | 10.8 ms | 16.1 ms |
| 12 | 1 MiB | 8 MiB | 14.9 ms | 33.2 ms | 7.7 ms | 13.7 ms |
| 48 | 128 KiB | 2 MiB | 24.5 ms | 19.6 ms | 7.3 ms | 14.0 ms |
| 48 | 512 KiB | 4 MiB | 88.7 ms | 99.0 ms | 6.9 ms | 13.1 ms |
| 48 | 1 MiB | 8 MiB | 89.8 ms | 93.9 ms | 5.9 ms | 11.8 ms |

Each value is a median across bursts. Each caller gap runs from
headers to the first data event or between consecutive data events.
The [forwarder timings](http-load.md#interrupt-one-data-socket-during-a-transfer)
count encrypted bytes, including handshake and replay, across all
responses on the replacement socket.

For the two larger windows at 48 in flight, **726 of 768** interrupted
responses had their longest gap start after the first 1 MiB had already
arrived on the replacement. The forwarder saw another 1 MiB or more
during each of those gaps, with a median of 21 MiB. We measured this
overlap on one machine by recording only byte totals and timestamps
at 32–96 KiB intervals. Partial intervals were excluded. Check how the
exit schedules queued writes before tuning connection timeouts.

##### When the exit data writer is full

On a busy exit, a response could have credit and still wait almost
100 ms for the next maintenance check. The [exit actor](../crates/tunnel-exit-core/src/m2_runtime/mod.rs)
now retries up to eight queued frames in order after each event. If
the writer is still full, the actor can wake when space opens. Control,
deadlines and carrier events have priority. DATA still leaves four
slots for feedback, and the actor rechecks the memory limit before
sequencing a frame. A wake cannot grant credit or cross a rotation fence.

To isolate this wait, we timed each frame from joining the exit's
deferred queue to leaving it for the writer. That interval includes
time the queue really was full. It excludes time the writer then spent
on the socket. The caller independently timed the longest gap between
chunks of each 4 MiB reply, starting at the headers.

| Change to the exit | Clean runs | Queued frames | Waited ≥50 ms | Mean queue time | Longest wait | Caller gap p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Previous scheduling | 12 | 4,623 | 3,023 | 61.18 ms | 99.99 ms | 90.27 ms |
| Retry after events | 12 | 7,282 | 0 | 1.97 ms | 8.16 ms | 28.99 ms |
| Also wake on writer space | 11 | 11,467 | 0 | 1.06 ms | 4.25 ms | 30.05 ms |
| Only skip unchanged freeze signals | 12 | 4,813 | 3,248 | 62.43 ms | 99.77 ms | 86.78 ms |
| Retry, wake and skip unchanged signals | 12 | 12,183 | 0 | 1.30 ms | 6.71 ms | 43.39 ms |

Times are medians of run statistics. The frame counts include warm-up.
The three workloads used 48 calls on one exit with 512 KiB or 1 MiB
credit ceilings, or 96 on the group with 1 MiB. Four passes changed
the order of the five variants. All used three HTTP/2 connections,
direct mTLS, no added delay, 12 warm-ups and eight measured seconds
on one M1 Pro. In 4,566 of the 4,623 baseline deferrals, the writer
had at most four slots free. A frame can leave the queue sooner
even as more frames enter it. Neither the counts nor the queue times
measure the time the caller waited for the entire response.

Checking whether exchange clocks needed a freeze signal visited
about 9,000 stream entries per verified call, including visits during
warm-up. The new exit initializes each clock in the
current state and signals changes when writes freeze or resume.
With the scheduling policy otherwise unchanged, skipping redundant
signals reduced exit CPU per call in all 12 pairs, by a median 4.9%.
Combining the changes saved 7.5% compared with the baseline. The
shortest queue wait did not always give the shortest caller gap.
At 48 calls on one exit the gap p95 fell from 88.48 to 36.73 ms at
512 KiB and from 96.45 to 23.66 ms at 1 MiB. At 96 on the group
it rose from 89.15 to 105.31 ms. Whole-call p95 improved in six
of the 12 pairs. These short instrumented runs isolate a source
of waiting without establishing a uniform latency gain.

The experiment also covered one exit with 48 calls at 128 KiB and
the group with 24 calls at 1 MiB and 10 ms added tunnel delay. Across
all five workloads, 99 complete steps verified 119,669 replies and
matched their origin receipts. One 96-call group step with the writer
wake alone verified **32 of 99 attempts**, with 98 origin receipts
and a data-socket recovery on each exit. We excluded that step from
the timing table. The queue trace cannot establish what closed the
connections. See [the separate socket diagnostics](#reducing-buffer-pressure-on-a-mac).

##### Did the exit use the space as soon as it opened?

All **208** observed waits of at least 50 ms in the old policy spent
at least that long **after space first opened**. We
timed the first DATA frame that entered an empty deferred queue
when the active writer had fewer than five slots free. One clock
stopped at the first observed dequeue that left room for that frame
and the four reserved slots. The next stopped when the exit began
its successful attempt to queue that frame. Between those points
the actor could be busy, or other work could take the space again.

| Exit retry policy | Observed waits | Until space | After space | After space ≥50 ms | Caller gap p95 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Stream events and maintenance | 327 | 0.413 ms | 62.043 ms | 208 | 90.751 ms |
| Also retry on other actor events | 750 | 0.270 ms | 0.598 ms | 0 | 37.423 ms |
| Also wake when the writer has room | 542 | 0.294 ms | 0.391 ms | 0 | 30.455 ms |

These are medians of per-run means for the two waits and of per-run
p95 for caller gaps. Counts include warm-up. In 19 more cases
we could not observe a dequeue before the successful attempt, so
those waits are excluded. The frame timers stop before the socket
write. The caller measures the entire response independently.

We rotated the three policies in one private exit binary and included
the release without probes as a control. The table covers 48 concurrent
4 MiB replies on one exit with a 512 KiB ceiling and 96 on two exits
with 512 KiB or 1 MiB. Four passes also included a lighter 12-call,
128 KiB workload with 10 ms added tunnel delay. Each step used warm
HTTP/2 on the same Mac for nine seconds. The lighter workload
had no qualifying queue waits. All 89,285 replies in 64 steps matched
their origin receipts.

Across the 12 busy pairs the last policy cut the p95 gap between
chunks by a median 57.8% and whole-request p95 by 14.3% compared
with the first. CPU per verified call on the relay and exits rose
0.8%. Whole-request p95 improved in eight pairs. In the 96-call
group with 512 KiB, its median rose from 678 to 769 ms even though
the long writer waits disappeared. Check complete response times
[without probes](#what-reached-the-caller-under-sustained-load)
before applying these results to a particular load.

##### What reached the caller under sustained load?

The strongest repeatable gain came from **busy downloads with a 512 KiB
ceiling**. On one exit, p95 for the whole request fell in all six
pairs. Across the group it fell in five of six. Allowing 1 MiB gave
less consistent results. The ceiling is an upper bound. At 96 in flight
with the 1 MiB setting, only 1.7% of replies on the updated build
started with the full grant in the median run.

We removed the probes and alternated the two release builds in six
pairs per workload. The relay stayed at `48375be81511`, and the exit
changed from `6d5e1cee7168` to `6eb7818abb83`. Each local step on
the M1 Pro ran for 10 seconds plus drain, after 12 warm-up calls, over
three HTTP/2 connections and direct mTLS. The caller capped starts
at 2,950/s. All **796,410** calls across 144 steps verified against
origin receipts. None needed a replacement connection.

| 4 MiB replies, no added delay | Ceiling | Whole-call p95 | Lower p95 | Longest body gap p95 | Slower exit req/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 48 on one exit | 128 KiB | 440.57 → 529.79 ms | 1/6 | 11.99 → 10.75 ms | 142.16 → 149.46 |
| 48 on one exit | 512 KiB | 490.75 → 373.50 ms | 6/6 | 84.25 → 26.22 ms | 145.99 → 163.55 |
| 48 on one exit | 1 MiB | 472.57 → 478.72 ms | 4/6 | 81.44 → 44.94 ms | 152.10 → 133.33 |
| 96 on the group | 512 KiB | 862.46 → 758.78 ms | 5/6 | 98.66 → 65.26 ms | 88.21 → 100.10 |
| 96 on the group | 1 MiB | 667.65 → 694.53 ms | 2/6 | 71.20 → 48.89 ms | 107.12 → 106.70 |

Each arrow compares the medians for the two builds. Each pair used
the same queue sizes. The 128 KiB runs used the defaults. The larger
ceilings used 64 MiB at the relay and 128 MiB at each exit.
For the four rows with larger ceilings, 85,089 downloads completed.
Of 24 pairs, 21 had shorter gaps, 17 had lower total p95 and 22 used
less exit CPU per call. The median changes **within pairs** were
−42.6%, −15.0% and −6.0% respectively. Per-exit throughput rose
3.5%. These are measurements under contention. Median whole-host CPU
use was 98.8% and the test processes used an estimated 42.7% of the host.

The other 48 pairs included smaller transfers, delayed tunnels and
the first row above. Their median p95 change was +0.5%. In particular,
at 48 on one exit with the default queues the median paired increase
was 15.1%. A shorter gap can still accompany a slower response.
A separate repeat held the ceiling at 128 KiB and pinned 48 downloads
to one exit. All **101,359** calls matched their origin receipts. Over
12 more pairs of 15-second runs per configuration, the original p95
increase did not repeat consistently.

| Queues at relay / exit | Pairs with lower p95 | Paired p95 change | Paired exit CPU change | Paired throughput change |
| --- | ---: | ---: | ---: | ---: |
| 4 / 8 MiB | 7/12 | −3.4% | −7.2% | +0.8% |
| 64 / 128 MiB | 8/12 | −4.8% | −7.5% | +1.4% |

Exit CPU per call fell in all 24 pairs. Whole-host CPU use was
91–93% in the median run of each configuration. With similar rates
and mixed latency results, there is no reliable reason here to raise
the queues alone. For either queue size the relay processed about
420 commands per call. In the 512 KiB case above, it processed about
203 per call on the revised build. More frequent handoffs matter even
when no single gap is long. The counts include ordinary session work
during the step. They are separate from Redis commands.

##### Does the later writer change speed up healthy connections?

The exit also wakes when a write releases bytes and gives pending
feedback priority when space opens. It parks output as soon as the
writer announces a failure. A pending window uses an absolute byte
limit so that a socket switch cannot grant the same bytes twice.

These are recovery and backpressure changes. In **65 complete pairs**
of ten-second runs across 11 workloads, request p95 fell in 29 pairs.
The median paired change was +3.0% for p95, −0.6% for the longest
gap p95, −1.3% for throughput and +0.5% for exit CPU per call.
The same relay (`7f53ccc6d804`) ran with exits `6eb7818abb83`
and `d68b01fe22ea` in alternating order. The largest benefits from
[retrying queued frames](#what-reached-the-caller-under-sustained-load)
came from the earlier change.

Of 132 steps on the M1 Pro, 131 verified **613,322** requests against
the origins. We excluded both halves of the remaining pair from the
speed comparison. With 96 concurrent 4 MiB downloads and a 1 MiB
ceiling, the origins recorded 111 receipts using the older exit
build. The caller verified 110. The old driver used one code for
several validation errors, including invalid timing data. The report
cannot tell us which one failed. The [current driver](http-load.md#read-the-evidence)
reports these separately.

In 12 more pairs at this setting the caller verified all **40,930**
replies. The newer exit shortened the longest body gap p95 in nine
pairs and the whole-request p95 in seven. Median paired changes were
−16.9% and −2.3% respectively. Shorter gaps do not guarantee an
equally large improvement in completion time. The earlier failure
remains unexplained.

##### What did the caller reject at 96 downloads?

**Two group runs failed the content check.** In the first, we
used three warm HTTP/2 callers, 512 KiB windows and 10 ms of added
tunnel RTT. Of 96 simultaneous 4 MiB replies, the caller verified
41 from A and 42 from B. Each origin had 48 receipts. The other
13 replies triggered `INVALID_BODY`. This driver distinguishes
[unexpected bytes from timing, length and marker failures](http-load.md#read-the-evidence).
The step ended early and the incomplete pass is excluded from speed comparisons.

A's data socket recovered once. B's did not change. The longest
gap in a verified reply was 4.98 seconds. The aggregate report cannot
locate the first differing byte or tell whether the recovery began
before the content failures. The cause remains open.

* Two repeats and 24 more fresh runs with numeric mismatch diagnostics
  verified **24,021** replies, including 14,743 at 96 in flight.
* In a separate local fixture we interrupted A's encrypted data stream
  at 60, 92, 144 or 210 MiB including warm-up, three times per setting.
  Each burst delivered all 96 replies with one recovery on A and none
  on B. All **1,152** receipts matched.
* A [real HTTP/2 fixture](../scripts/test-http-load-h2-integrity.cjs)
  exercises interleaved replies, single-byte changes, a short body and
  a stream reset. It checks the caller independently of the tunnel.

A second attempt finished 19 more stacks with **739,224** verified
calls before failing in the first phase of stack 20. The same 96
concurrent downloads, 512 KiB ceiling and 10 ms added tunnel delay
produced four `INVALID_BODY` errors. In 846 ms the caller started
122 calls. It received 44 valid replies, all from B. Other failures
were 30 HTTP/2 internal errors, 18 interrupted HTTP streams and
26 offline refusals. Each origin received 48 calls. At least one
session changed. Neither report identifies a common cause.

The new local caller records the range of [first differing byte
offsets](http-load.md#read-the-evidence). Earlier reports lack
these offsets. Neither failed attempt contributes to the concurrency
comparison.

Keep any failed report and the exact build identifiers. A passing rerun
alone cannot establish the integrity of the failed transfer.

##### Did the data change at the exit or at the relay?

The first trials with checks at all three points found no mismatches.
On the same 96-call workload we scanned the reply as the exit read
the synthetic origin, as the relay handed it to HTTP and as the caller
received it. Twelve short trials verified 5,970 requests and five
longer ones verified another 8,404. The checks ran in private builds.
They compared bytes in memory and retained only numeric evidence.

A sixth long run **did lose requests**. Both exit readers and the relay
stopped finishing replies for about 4.3 seconds. Of 617 calls, 583
reached an origin and 500 finished. The caller counted 74 HTTP/2
internal errors, 13 interrupted streams, 27 offline refusals and three
authorization failures. The relay recorded 74 partial bodies.
All bytes checked up to interruption matched. We could not retrieve the
final session snapshots. This run does not explain the 17 content errors.

We checked the delay fixture separately. Across 34 additional runs
with the same concurrency and delay, all 39,837 replies matched. The
largest of 6,572 Redis probe times was 76 ms. The longest measured wait
for the delay fixture to drain its writes was 120 ms. The 4.3-second
pause did not recur. These later timings cannot rule out a stall at
either component during the earlier interruption.

Two changes to the local test setup illustrate why to keep it fixed.

* Across six orders, all 11,777 downloads matched. Changing how the
  synthetic origin wrote each 4 MiB reply from one call to 256 KiB
  or 64 KiB chunks moved median p95 from 640 to 708 or 1,246 ms.
* In the delay trials above, a 256 KiB send and receive buffer hint on
  the delay fixture lowered p95 in seven of ten pairs using the regular
  binaries. With the additional byte checks it did so in two of four.
  The median host CPU use exceeded 96% for every configuration.

The buffer hint on the delay fixture remains experimental.

##### Why the synthetic origin sends bounded writes

Two later attempts reproduced a content failure **before the first
tunnel hop**. Both used 96 concurrent downloads, 512 KiB of credit and
10 ms of added tunnel RTT. Neither injected a pause.

* In the first attempt, 10 calls reached the caller with a 260-byte
  mismatch. The first different byte in each was at the same offset
  in the exit's HTTP read from its local origin and in the relay's
  response. The host reported 9,190 socket memory denials. The attempt
  also lost requests and ended early.
* In the second, the caller rejected 12 of 96 replies. Each failed
  region matched the status line, fields including that call's timing
  ETag, and the synthetic prefix of **its own HTTP response**. The
  first offsets matched at all three checkpoints for all 12 calls.
  Neither tunnel recovered or changed session. The host reported
  4,282 socket memory denials. Only counts, positions and matches
  against known synthetic markers were recorded.

The test origin had submitted its prefix and a complete 4 MiB body
together. The evidence places the repeated response header on the
origin-to-exit leg. It does not distinguish a runtime issue from a
socket or operating system issue. The host counters cover the whole
Mac. The two earlier reports with 13 and four content errors lack the
per-hop observations needed to attribute those failures.

On a private build with the same checks, 64 KiB writes respecting
backpressure verified **1,875 of 1,875** replies in three fresh runs.
We then paused each of six combinations of data, control and catalog
traffic. All 160 completed when both data paths paused for 4.6 seconds.
Other pauses interrupted streams or refused new requests. Across the
six tests 743 of 1,220 calls completed, with 288 HTTP/2 internal errors,
169 authorization checks unavailable and 20 offline refusals. Every
observed byte up to interruption passed. An initial setup run exhausted
a diagnostic connection limit before sending any requests and was
repeated with a larger bounded counter table.

The [load tool](http-load.md) now uses bounded writes. Its large local
payloads also distinguish blocks at different offsets. Five more runs
with the new data and ordinary release binaries verified **3,741 of
3,741** downloads and matching receipts. A real HTTP/2 test rejects a
duplicated interior block even with a valid marker and length. The
origin separately rejects a repeated upload block before issuing a
receipt. These are fixture checks. The tunnel cannot infer which bytes
a real upstream HTTP service intended to send.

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
Before the combined challenge read, Redis executed about 11 scripts per
group call and six per pinned call, including background work. For the small group request, all script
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

##### Waiting for HTTP credit on one data socket

On the M1 Pro we timed individual WebSocket polls, receiver replay checks,
post-OPEN authorization, origin connection reuse and actor waits. The
private probes ran on the writer and HTTP scheduling build before the
shortened-grant check. We used three HTTP/2 callers, a two-exit group
and up to 12 concurrent calls. All **749,027** measured calls matched their
origin receipts. The number and total byte length of the binary frames
written at each end matched the other end’s decoder in every probed step.

| Payload | Added RTT | Caller | Sender waiting on actor | WebSocket write | WebSocket read | Receiver SHA-256 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 0 ms | 21.30 ms | 11.34 ms | 0.99 ms | 0.80 ms | 0.59 ms |
| 1 MiB upload | 10 ms | 154.78 ms | 136.40 ms | 0.90 ms | 1.02 ms | 0.60 ms |
| 4 MiB reply | 0 ms | 70.63 ms | 58.03 ms | 3.37 ms | 3.28 ms | 2.33 ms |
| 4 MiB reply | 10 ms | 492.23 ms | 467.08 ms | 3.70 ms | 4.66 ms | 2.61 ms |

Values are medians of per-run means. The caller excludes 64 warm-ups.
The other clocks divide by all requests including warm-ups. Read and
write count elapsed time inside WebSocket polls, including TLS and any
scheduling delay during a poll. The sender wait covers time between
polls while handing off to the actor. These times overlap. See the
[CPU samples](#cpu-across-the-seven-processes) for processor use.

With no added delay the exit held writes for 51.44 ms per reply,
included in the sender wait. Of 727,630 initial attempts that had to wait,
727,540 first failed the send credit check and 90 first ran
out of replay room. With 10 ms of added round-trip latency, held time rose
to 464.02 ms. The exit needs the relay to receive, check and consume
bytes before it can use the returned credit. Some of the time the
exit waits therefore reflects work on the relay. The credit ceiling
can limit throughput even when a write itself is fast.

Without added delay we alternated the probe and control builds across
four 20-second pairs per payload. The slower exit’s rate changed by
-35.1% to +55.2% across all pairs on the shared host. Two 25-second
passes added delay on the tunnel only, with the probes enabled. Use
these clocks to locate waits. Use the separate uninstrumented runs
to assess capacity.

##### How long does it take to reuse credit?

We timed the 128 KiB window again on the laptop after the dispatch
checks. Three HTTP/2 callers shared 12 concurrent requests across the
two exits. Each row summarizes four 18-second steps and four controls
without the probes. We varied the order. All 117,342 measured
calls passed, including 61,115 with the timers.

| Payload | Added RTT | Mean call | Send to acceptance | Send to ACK | Acceptance to credit queued | Send to credit returned |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 0 ms | 20.14 | 0.53 | 0.86 | 0.07 | 0.92 |
| 1 MiB upload | 10 ms | 147.16 | 6.07 | 11.97 | 0.03 | 11.99 |
| 4 MiB reply | 0 ms | 70.75 | 0.99 | 1.37 | 0.16 | 1.63 |
| 4 MiB reply | 10 ms | 461.90 | 6.40 | 12.49 | 0.02 | 12.55 |

The table uses milliseconds. Each timing is a median of run
means with the timers enabled. Send starts when the sender records a
sequenced frame. Acceptance includes socket and TLS work, transit,
the replay check and receiver scheduling. We weighted that column by
bytes across 2,231,299 DATA frames on the bulk side of each exchange.
The binary frame counts and byte totals matched at both ends.

The last three columns track 274,068 checkpoints at 256 KiB intervals
through the first 512 KiB of an upload or 3 MiB of a reply. The sender
can release replay data after a transport acknowledgement. It needs
returned credit to keep sending beyond the byte limit. The intervals
overlap. The internal clocks include 64 warm-ups per step. Mean call
time excludes warm-ups and includes the caller's checks.

For 4 MiB replies, the exit held writes for 49.45 ms per call on
loopback and 439.37 ms with 10 ms added. With that delay the relay
took 0.02 ms after acceptance to queue more credit, while the exit
waited 12.55 ms from sending a checkpoint to receiving credit for it.
Credit was the first limit reached on 128,388 of
128,820 held writes. The receiver spent 2.23 ms per reply computing DATA
fingerprints. This work can overlap the sender's wait.

More bytes in flight can reduce the number of times a response has
to wait. On a busy host, the same wait can include time for the other
process to run.

The slower exit's rate changed by −8.7% to +39.2% across all pairs
when we enabled the timers. With 10 ms added, the median change was
−1.0% on downloads. These figures include variation on the host.
Use [sustained tests](http-load.md#check-1000-successful-requests-per-second-per-exit)
for capacity. The probes were confined to a temporary build.

##### Allowing more HTTP data in flight

The [earlier ceiling experiment](#what-happens-if-we-raise-the-128-kib-ceiling)
ran short of memory for sibling streams. To isolate the effect of
credit, we built a matched relay and two exits for this test only.
The binaries checked the handshake, both opening grants and the exit's
local replay limit. Every setting used the same larger queues of
64 MiB per relay session and 128 MiB per exit, with an experimental
32 MiB response pool. This kept the ceiling available to every measured
stream. The [negotiated settings](#which-window-should-i-test-first)
use different pools.

Three HTTP/2 callers shared 12 or 24 in-flight requests across the
group. Each step used 12 warm-ups and 15 seconds of measured traffic
plus drain time. We changed the order across four passes. Delay was
added to the WebSocket tunnel on M1 Pro loopback. Each cell reports
medians at **128 / 512 / 1,024 KiB** per stream in each direction.

| Added RTT | Payload | In flight | Slower exit req/s | Group p95 ms |
| ---: | --- | ---: | ---: | ---: |
| 0 ms | 1 MiB upload | 12 | 238.96 / 230.93 / 265.85 | 40.5 / 41.1 / 36.9 |
| 0 ms | 1 MiB upload | 24 | 280.88 / 273.88 / 278.16 | 74.6 / 75.1 / 77.6 |
| 0 ms | 4 MiB reply | 12 | 75.77 / 95.58 / 93.14 | 115.8 / 101.7 / 109.4 |
| 0 ms | 4 MiB reply | 24 | 86.91 / 91.10 / 105.66 | 192.8 / 236.3 / 242.9 |
| 10 ms | 1 MiB upload | 12 | 41.06 / 113.04 / 134.07 | 158.0 / 70.4 / 58.1 |
| 10 ms | 1 MiB upload | 24 | 65.44 / 189.05 / 210.28 | 213.7 / 86.8 / 82.2 |
| 10 ms | 4 MiB reply | 12 | 12.79 / 46.60 / 57.50 | 485.2 / 155.1 / 143.2 |
| 10 ms | 4 MiB reply | 24 | 26.69 / 61.07 / 75.74 | 466.6 / 255.7 / 224.3 |
| 30 ms | 1 MiB upload | 12 | 14.08 / 43.28 / 57.02 | 444.3 / 144.6 / 117.6 |
| 30 ms | 1 MiB upload | 24 | 23.25 / 86.67 / 72.95 | 573.4 / 155.5 / 173.8 |
| 30 ms | 4 MiB reply | 12 | 4.60 / 16.93 / 24.44 | 1,353.7 / 373.5 / 267.8 |
| 30 ms | 4 MiB reply | 24 | 9.39 / 27.92 / 29.28 | 1,307.1 / 448.6 / 437.6 |

All **437,161** measured calls matched their origin receipts and
payloads. With added delay, both larger grants improved the slower
exit's rate in all 64 comparisons. The median of the four within-pass
rate ratios for each combination ranged from **2.26× to 5.34×**.
In 63 of 64 comparisons p95 also improved. In the exception, 24
downloads with 10 ms added delay and a 512 KiB grant, p95 rose from
499 to 786 ms.

Without added delay throughput improved in 23 of 32 comparisons,
but p95 got worse in 17. The largest sampled relay resident size
rose from 52.5 to 114.1 MiB between the 128 KiB and 1 MiB settings.
The largest single-exit sample rose from 61.2 to 94.1 MiB. The best
observed slower-exit rate in any step was 366.47 uploads/s or 123.69
downloads/s. Neither met the target.

These short steps used direct mTLS and one data WebSocket per exit
on a shared laptop. We kept SHA-256 replay checks and TLS enabled.
They did not include rotation, CloudFront or Envoy. This experiment
shows why it is worth testing more credit on a delayed connection.
It does not establish an operating limit or justify increasing the
default grant.

##### How the negotiated window changes the wait

With [both peers configured](http-forwarding.md#larger-http-windows),
the exit could send more of each response before waiting for credit.
It still had to wait for the relay to consume those bytes. The relay
returned credit as the HTTP reader took data. An ACK alone released
replay storage.

The two exits shared 12 concurrent HTTP/2 requests on the M1 Pro with
10 ms added round-trip time on each tunnel. We kept direct mTLS,
replay checks and one data WebSocket per exit. All requests in the
two larger configurations received the full response grant here.

| Ceiling per stream | Mean 4 MiB reply | Exit write blocked | Relay hashing | Send to credit returned | Slower exit replies/s | Group p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 128 KiB | 442.71 ms | 413.72 ms | 2.30 ms | 11.80 ms | 13.26 | 480.89 ms |
| 512 KiB | 156.54 ms | 115.68 ms | 2.71 ms | 14.90 ms | 43.59 | 193.41 ms |
| 1 MiB | 114.23 ms | 70.84 ms | 2.77 ms | 19.52 ms | 59.66 | 142.91 ms |

The first four measurements use the [timing probes](#how-long-does-it-take-to-reuse-credit)
and overlap. The final two use matching runs without probes. Each
entry is the median of four 18-second steps. Sending more between
waits helped even though each credit round trip took longer. For
1 MiB uploads, the slower exit processed 40.04, 114.80 and 121.84
requests/s respectively without probes.

Across both payloads and both 0 and 10 ms of added delay, 186,463
instrumented and 198,330 ordinary requests matched their receipts
and payloads. We reconciled 6,859,299 DATA frames in the bulk
directions and 837,490 credit checkpoints. We repeated one pair
after its clock check exceeded 5 ms. Its 11,431 successful requests
are excluded. Without added delay, the timers changed one case's
median paired rate by −34.8%. Use the [unmodified binaries](http-load.md#measure-larger-http-windows)
for throughput comparisons. These short local steps did not exercise
CloudFront or a tunnel rotation.

We also tried delivering DATA straight to a waiting reader in one
actor turn. The current path wakes the reader and serves its next
read from the bounded buffer. Over 80 paired comparisons and 656,429
verified calls, the direct path improved median throughput by 0.8%
and reduced p95 by 2.3%. Only 41 pairs improved on both measures.
With 10 ms added, throughput fell by 0.3% at the median. We kept
the existing reader and its credit accounting.

We repeated the test after changing how the relay retries credit. The
first version waited for all frames in an ordered batch before serving
a reader. The second also handled a cancelled reader and gave pending
ACKs and terminals priority over new credit. Both trials used the same
exit binary, four alternating pairs per condition and 12 seconds per
step. A negative rate change means fewer verified requests per second.

| Immediate delivery | Verified calls | Commands per call | Rate | p95 | Group 4 MiB rate at 10 ms added RTT | Group 4 MiB p95 at 10 ms added RTT |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First trial | 626,834 | −18.22% | +0.03% | +1.24% | +6.38% | −15.87% |
| Second trial | 594,757 | −18.80% | −1.18% | +2.92% | −20.05% | +96.33% |

These are median changes within 48 pairs per trial. The last two
columns cover the eight delayed group pairs with a 1 MiB ceiling.
The improvement there did not repeat. In the second trial, immediate
delivery saved 0.88% of relay CPU per call and improved both rate and
p95 in 18 pairs. We kept the separate read. A cancelled read leaves
the chunk at the front of the queue and does not return credit.

In a separate test, one exit served up to 100 small requests/s alongside
12 concurrent 4 MiB downloads. All 95,482 calls matched their origin
receipts. At the default window with no added delay, the second trial's
change raised small-request p95 from 9.71 to 19.84 ms. With 10 ms
added, p95 fell from 38.48 to 29.12 ms. Across the default and 1 MiB
windows, only five of 16 pairs improved small-request p95.

##### Where did response credit wait inside the relay?

As concurrency rose from 12 to 96 downloads, the time the relay
took to return credit rose from **0.789 to 4.183 ms** per update.
At 96 downloads, an update spent 3.512 ms waiting in the writer
queue and 0.011 ms in the local send. Both cases used 4 MiB replies,
a 512 KiB ceiling, two exits and no added delay. These figures
are medians of four run averages.
The four means at 96 calls ranged from 2.947 to 13.473 ms per
update. In all four runs the writer queue took the largest share.

With 10 ms added tunnel delay, the relay's local share at 12 calls
was only 0.072 ms. Requests can still wait much longer for the
[full round trip](#how-the-negotiated-window-changes-the-wait).
If slow calls appear only with many transfers, check both writer
queues before raising the window. If the tunnel is slow even at
low concurrency, test more credit first.

The exit can be blocked even after the relay has delivered data to
the HTTP reader. To allow more bytes through, the relay has to put a
`WINDOW_UPDATE` in its bounded send queue. The socket task then takes
the frame and sends it to the exit.

We timed each step inside the relay on the M1 Pro over direct mTLS.
The clock starts at the first successful reader handoff covered by
that update. **Until queued** includes waiting for space, earlier
feedback and the relay actor to run. **In queue** lasts until the
socket task takes the frame. **Local send** ends when the local
WebSocket send completes. Neither network delivery nor exit scheduling
is part of these times.

Each row shows medians of run means for successful updates in
milliseconds. **Delayed** is the share of sent updates with a previous
refusal. A single update can cover several reads. Different updates can
overlap. Adding the times for all updates would overstate how long the
request waited.

| Target | In flight | Ceiling KiB | Added RTT ms | Updates | Delayed % | Until queued | In queue | Local send | Total | Total ≥10 ms % |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Pin A | 48 | 128 | 0 | 811,257 | 0.000 | 0.000 | 0.996 | 0.006 | 1.003 | 0.012 |
| Pin A | 48 | 512 | 0 | 226,227 | 56.394 | 2.643 | 8.016 | 0.008 | 10.632 | 63.560 |
| Group | 12 | 128 | 0 | 599,580 | 0.000 | 0.000 | 0.168 | 0.009 | 0.178 | 0.002 |
| Group | 12 | 128 | 10 | 83,727 | 0.000 | 0.000 | 0.027 | 0.007 | 0.035 | 0.002 |
| Group | 12 | 512 | 0 | 685,128 | 0.000 | 0.000 | 0.781 | 0.009 | 0.789 | 0.075 |
| Group | 12 | 512 | 10 | 283,194 | 0.000 | 0.000 | 0.063 | 0.008 | 0.072 | 0.000 |
| Group | 12 | 1,024 | 0 | 595,994 | 0.549 | 0.010 | 1.864 | 0.010 | 1.886 | 1.912 |
| Group | 12 | 1,024 | 10 | 324,529 | 0.038 | 0.002 | 0.344 | 0.010 | 0.355 | 0.629 |
| Group | 96 | 128 | 0 | 763,735 | 0.000 | 0.000 | 1.166 | 0.012 | 1.178 | 0.546 |
| Group | 96 | 512 | 0 | 495,768 | 11.383 | 0.661 | 3.512 | 0.011 | 4.183 | 12.126 |
| Group | 96 | 512 | 10 | 326,411 | 2.491 | 0.186 | 1.607 | 0.012 | 1.804 | 4.866 |
| Group | 96 | 1,024 | 0 | 581,724 | 8.884 | 0.425 | 2.844 | 0.010 | 3.279 | 8.481 |

All **150,218** measured calls in 96 ten-second steps matched
origin receipts. The timed relay sent all **5,777,274** updates it
accepted, including warm-up. The 128 KiB tests used the default
queues. Both larger ceilings used 64 MiB at the relay and 128 MiB at
each exit. The ceiling limits the initial grant. The shared pool
can reduce the actual grant under load. Values below 0.0005 round
to zero. Independent medians need not add up to the total.

Each case paired four timed runs with four ordinary runs. For the two
512 KiB examples above, median whole-request p95 in milliseconds was
95.8 vs 72.0 at 12 calls and 689.2 vs 825.9 at 96 calls
(ordinary vs timed). Use the timers to locate the wait. Compare
builds with timing disabled to judge a change in caller latency.

##### Should the relay send more feedback before reading again?

The relay reads DATA and writes ACKs and credit updates on the same
WebSocket. We tried giving queued writes more turns. After sending a
header-sized frame with 16 or more frames still queued, a private
relay could send up to three more in order. It stopped after a payload,
a barrier or closure. This left the queue limits and grants unchanged.

All **102,066** 4 MiB downloads matched their receipts in 48 pairs
of eight-second steps on the M1 Pro. Both versions used the
[relay timers](#where-did-response-credit-wait-inside-the-relay).
The table shows median percentage changes within pairs. The update
count per reply includes 12 warm-ups per step. Request time, CPU
and throughput exclude warm-ups.

| Workload | Pairs | Writer queue time | Local credit return | Request p95 | Body gap p95 | Verified rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 48 calls on one exit or 96 across two, 512 KiB or 1 MiB ceiling | 16 | −17.6% | −29.9% | +15.0% | +45.8% | −14.4% |
| 12 calls or 128 KiB ceiling | 32 | −0.3% | −0.5% | +4.2% | +6.7% | −3.3% |

In the first row the number of reader handoffs barely changed.
The relay sent more updates per reply in all 16 pairs, with a median
increase of 39.9%. Each update covered 27.7% fewer bytes. The time
per update fell in 11 pairs. Only three of those also improved
whole-request p95. Getting an individual update out sooner can mean
sending more small messages through the same socket.

We then removed the timers and alternated the release relay with the
experimental one across 14 workloads. The same exit build handled
both. In 167 clean ten-second steps **728,794** calls verified against
the origins. We excluded both sides of one pair. The ordinary build
completed 1,285 replies on one exit and refused 48 requests before
dispatch with `AUTHORIZATION_UNAVAILABLE`. Only the 1,285 reached
the origin. An unavailable metrics sample and missing exit status
also prevent a claim of uninterrupted service for that step.

| Without relay timers | Pairs | Lower p95 | Whole p95 | Gap p95 | Verified rate | CPU per call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 48 or 96 downloads at 512 KiB or 1 MiB | 29 | 11 | +10.0% | +10.9% | −2.2% | −1.3% |
| All other workloads | 54 | 30 | −1.9% | −4.2% | +0.6% | −1.0% |

CPU covers the relay and both exits. Rate uses the slower exit for
group requests. The gains on lighter traffic varied and did not
carry over to the busy downloads. The relay keeps its normal read
and write order.

##### Should the relay combine credit updates?

A separate experiment kept the normal read and write order. We let
the relay defer a window increase if it already had another ordered
response chunk for that stream. It never waited for data to arrive.
The actual starting grant had to be at least 512 KiB, with under
128 KiB to return. Refused credit kept its existing retry path.

Of 31 matched pairs with extended ceilings, 28 sent fewer updates
per response when we combined the returns. The median
paired reduction was 28.8%. Time between consuming the first byte
covered by an update and finishing the local send grew 12.3% per
update. Whole-call p95 rose 3.6%. At 12 in flight all 16 pairs sent
fewer updates but only four had lower p95.

The timed test verified **93,266** 4 MiB downloads with matching
receipts in 72 eight-second steps, including controls at 128 KiB.
One ordinary step with 96 calls, a 512 KiB ceiling and 10 ms added
tunnel delay recovered both data sockets. All 1,224 responses
verified, but p95 reached 1,241 ms. We kept that pair out of the
comparison. In 32 repeats with close and connection counters, all 40,630
downloads matched receipts. Neither exit replaced a socket. These runs
leave the original cause unresolved.

With both sets of timers removed, 107 ten-second steps verified
183,904 replies against receipts. For 47 matched pairs with extended
ceilings the median paired changes were −8.2% in whole-request p95,
−10.1% in gap p95, +5.7% in verified rate and −2.1% in CPU per call.
The group with 96 downloads, 512 KiB and 10 ms delay improved p95
in all six pairs. On one exit with 48 downloads at 512 KiB and no
added delay, p95 rose 15.9% at the median. The control at 128 KiB
also rose 24.3%, even though it couldn't combine any returns.

One further step on the unchanged release stopped with 820 of 969
replies verified and only 820 origin receipts. It used 96 downloads
on the group at 1 MiB. The relay returned 95 authorization errors,
53 offline responses and one interrupted stream. Missing metrics
and session data prevent a count of recoveries. Its pair is excluded.

To separate scheduling from differences between executables,
we switched policies at startup in a **single private relay build**.
Both paths tested eligibility. Counters confirmed 1,491,277 actual
holds including warm-up, and none in the default-window controls.
There were no per-frame timers. Of 108 steps, 107 verified all
174,025 replies. Another step with immediate credit verified 1,978
of 2,073, with 93 authorization failures and two interrupted streams.
Neither exit reported recovery or a session change. We excluded
that pair.

| Same executable, extended ceilings | Pairs | Lower p95 | Whole p95 | Gap p95 | Verified rate | CPU per call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 12 downloads in flight | 24 | 12 | +0.2% | 0.0% | +0.6% | −2.0% |
| 48 or 96 in flight | 23 | 6 | +9.4% | +19.4% | −2.7% | +0.4% |

The table shows median paired changes from immediate to combined
returns. Rate uses the slower exit for a group. CPU includes the
relay and both exits. Only four busy pairs improved both p95 and
rate. Combining updates saved some work on lighter traffic, but
the improvement in completion time did not repeat. The relay
continues to return credit as soon as it can.

##### Should the exit combine response fragments?

Combining fragments helped on loopback and slowed the delayed link.
The exit continues to hand each response fragment to its writer
separately. A private build combined at most four fragments already
waiting in the bridge, up to 64 KiB, without waiting for another
fragment. A second control held the bridge slot until the writer
accepted each fragment but kept the fragments separate.

On the M1 Pro, three warm HTTP/2 callers and two exits completed
**121,582** verified 4 MiB replies with matching origin receipts. The
test used 12 and 24 concurrent requests, the 128 KiB window, four
passes per case and eight seconds per step. The origin issued one
write per reply or yielded between 16 or 32 KiB writes. HTTP and TCP
could still split or combine them. The figures compare the combining
build to the ordinary writer using median paired percentage changes.
CPU includes the relay and both exits per verified call.

| Added tunnel RTT | Slower exit rate | Reply p95 | Headers p95 | Body gap p95 | CPU | Lower reply p95 |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 ms | +7.3% | −9.7% | −11.5% | −16.6% | −2.0% | 17/24 pairs |
| 10 ms | −1.1% | +7.8% | +4.0% | +19.8% | +0.7% | 8/24 pairs |

Holding the bridge slot alone lowered reply p95 in 22 of 48 pairs.
Combining fragments reduced relay actor commands by 2.6% at the
median across the 48 pairs. That saving did not predict caller latency.

##### Returning credit while a data writer is busy

When the relay had consumed part of a reply but could not queue the
window update, the exit could stall until the next 500 ms sweep. The
relay now gives up to eight waiting streams another turn in FIFO order
when it processes work on the same session. The receive limit still
advances only when the writer accepts the update.

Three HTTP/2 workers downloaded 4 MiB replies on one M1 Pro with two
exit nodes, direct mTLS and replay checks enabled. Each row shows the
median of four runs per relay, with 24 warm-ups and 12 seconds of
traffic plus drain time per step. Each arrow compares relay
`32e9adc66467` with `01a37506a96f` on the same exit build
`f6d6e9826211`. The gap is the p95 of the longest pause between
body chunks per call. Times are in milliseconds. The rate counts
complete, verified replies on the slower exit in a group or on the
named exit for a pinned request.

| Route | Added RTT | Ceiling KiB | In flight | Verified req/s | Reply p95 | Gap p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Pin A | 0 | 1,024 | 32 | 139.6 → 142.3 | 1,061 → 394 | 491 → 93 |
| Pin A | 0 | 1,024 | 48 | 142.0 → 138.0 | 1,541 → 536 | 500 → 92 |
| Group | 0 | 128 | 64 | 57.9 → 62.4 | 1,149 → 1,056 | 98 → 90 |
| Group | 0 | 128 | 96 | 53.3 → 55.4 | 1,409 → 1,753 | 110 → 136 |
| Group | 0 | 512 | 64 | 79.5 → 74.8 | 1,221 → 953 | 502 → 135 |
| Group | 0 | 512 | 96 | 81.1 → 87.9 | 2,046 → 862 | 556 → 99 |
| Group | 0 | 1,024 | 64 | 79.7 → 84.8 | 1,361 → 813 | 506 → 119 |
| Group | 0 | 1,024 | 96 | 61.8 → 102.0 | 2,265 → 778 | 781 → 100 |
| Group | 10 | 1,024 | 12 | 52.6 → 53.1 | 215 → 165 | 41 → 30 |
| Group | 10 | 1,024 | 24 | 61.3 → 53.5 | 348 → 354 | 61 → 77 |

The previous relay completed 66,612 of 66,612 requests. The updated
relay completed 69,199 of 69,200. The fourth 96-call group run at
128 KiB lost one reply during authorization renewal after dispatch.
The exit had received two confirmations when it stopped the stream
with reset 4006. The relay had queued a third. The table includes that
run. All sessions stayed up without rotation or recovery.

Across the 40 pairs, reply p95 improved in 32 and verified throughput
improved in 23. The new relay returned 96.3% of delayed bytes on other
work in the session, 3.6% on a later read and 0.1% on a sweep.
Neither default-window case recorded delayed credit. The largest gains
were at higher concurrency with the larger windows. The results do not
establish sustained capacity or performance through CloudFront.

##### Does skipping the replay hash make HTTP faster?

For 4 MiB replies on the M1 Pro, **yes**. Skipping SHA-256 for incoming
DATA frames increased the slower exit's rate in eight of eight paired
group trials. The median increase was 16.7%. Even the fastest of those
group trials without it reached only 109.29 downloads/s per exit. The target is
1,000. The [AWS CPU samples](#how-much-cpu-work-was-hashing) measure a
different machine. We ran this comparison only on the laptop.

We built a disposable relay and exit for direct loopback. Both modes
rejected all duplicate sequences, including identical retransmissions.
That let us time the fingerprint on a clean connection without ever
accepting an unchecked duplicate. Both modes used the same binaries,
bounded replay tables, frame lengths, sequence checks, flow control,
TLS, caller and exit authentication, Redis policy and receipt checks.
Only the DATA payload digest changed. There was no rotation or recovery
during the comparison. **Production keeps SHA-256.** It needs to tell a
safe replay from a conflicting one after a disconnect.

The two-exit group verified **1,121,528** calls in 32 matched pairs.
Each trial used three HTTP/2 workers, 12 calls in flight, 64 warm-ups,
18 measured seconds per payload and a ceiling of 2,950 starts/s.
We varied the payload order and ran each mode first four times.
Rates below are separate medians. Percentage changes use the median
of the eight changes within pairs. CPU time covers the caller, relay,
two exits, Redis and both origins.

| Payload | With SHA-256 req/s per exit | Without DATA digest | Rate change | Faster runs | CPU per call change |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 944.65 | 868.44 | −0.8% | 4/8 | −0.5% |
| 64 KiB each way | 684.15 | 652.77 | −15.0% | 2/8 | −0.5% |
| 1 MiB upload | 257.43 | 264.74 | +7.3% | 6/8 | −5.9% |
| 4 MiB reply | 78.94 | 92.42 | +16.7% | 8/8 | −6.2% |

Receiver CPU per request fell in all 16 large-body pairs. The median
saving was 14.4% across both exits on uploads and 16.1% at the relay
on downloads. Download throughput improved by 7.0–31.6% across pairs,
with similar medians whether SHA-256 ran first or second. Upload
changes ranged from −18.4% to +60.7%. Background work varied enough
that even the tiny reply moved between −34% and +67%.

We then pinned all 16 concurrent requests to exit A or ran the
12-request group with 10 ms added to the tunnel round trip. Each case
used four pairs of 16-second trials. The pinned comparison verified
100,543 calls and the delayed comparison verified 14,120.

| Route | Payload | With SHA-256 req/s per exit | Without DATA digest | Paired rate change | Faster runs | CPU per call change |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Exit A, 16 in flight | 1 MiB upload | 548.60 | 681.59 | +20.3% | 4/4 | −12.2% |
| Exit A, 16 in flight | 4 MiB reply | 158.57 | 198.84 | +25.4% | 4/4 | −6.4% |
| Group, 10 ms added | 1 MiB upload | 41.60 | 41.76 | +0.4% | 3/4 | −4.1% |
| Group, 10 ms added | 4 MiB reply | 12.88 | 12.96 | −0.1% | 2/4 | −1.9% |

With 10 ms of added delay the median change in rate was less than
half a percent in either direction. The receiver still used less CPU.
In the [separate window experiment](#allowing-more-http-data-in-flight)
at that delay and concurrency, the slower exit rose from 12.79 to
57.50 downloads/s with SHA-256 enabled. That comparison used larger
session budgets throughout. For a delayed link, first check how much
body data can be in flight before the sender must wait.

To compare single-request latency, we also sent exactly 1,024
requests per size and mode in each of eight pairs. One HTTP/2
connection to the relay sent one request at a time to exit A,
without pacing. All 65,536 measured calls matched their receipts.
The table shows medians of the mean times from start to validation.

| Payload | With SHA-256 | Without DATA digest | Median paired change |
| --- | ---: | ---: | ---: |
| 256 B reply | 1.382 ms | 1.687 ms | +26.4% |
| 64 KiB each way | 2.095 ms | 2.317 ms | +9.3% |
| 1 MiB upload | 5.983 ms | 5.284 ms | −10.5% |
| 4 MiB reply | 12.726 ms | 11.974 ms | −14.1% |

The laptop was 46–100% busy. For 4 MiB replies, the change in mean
time ranged from −44.5% to +83.2%. Even with equal request counts,
these short trials cannot predict an individual request's latency.
Two steps in the third pair lacked endpoint CPU samples. We kept
all original times and counts and repeated that pair for the two
CPU comparisons. The extra 8,192 valid calls are outside the totals.

Across the **1,301,727** original calls and their warm-ups, the
receivers counted 21,197,594 DATA frames. They hashed 322.54 GiB in
one mode and skipped 356.91 GiB in the other, with zero observed
replays. The byte totals include record headers. The timed trials
completed different numbers of requests.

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

##### Reducing the pause during data rotation

On the original relay, a completed writer flush could sit unnoticed
until the next 500 ms maintenance tick. The writer now wakes the relay
after it signals the flush. The relay checks the physical socket,
deadline and pending flush before proceeding. Both peers still have to
drain their sequence fences. A full mailbox leaves the tick as a fallback.

We tested just this change on the M1 Pro. Each 320-second run sent up to
250 requests/s for 256 B replies across the group, using three HTTP/2
workers and 12 requests in flight. Each exit rotated once per run.
The table counts completions during seconds 296 through 303 inclusive
and the relay's count of new requests held during rotation. At the
offered rate this window would contain about 2,000 completions.

| Pair | Original relay | Relay with wake | Held before | Held after |
| --- | ---: | ---: | ---: | ---: |
| 1 | 1,887 | 1,985 | 12 | 2 |
| 2 | 1,884 | 1,991 | 12 | 0 |
| 3 | 1,885 | 2,000 | 12 | 1 |

Across all six runs, 478,503 calls matched receipts. The original and
experimental relay SHA-256 prefixes were `49415c446f90` and `9dbb20fcd296`.
The exit stayed at `0640a2fb7809`. We reversed the order for the second
pair. The first pair overlapped other builds. Slow intervals also occurred
away from rotation. This comparison isolates the handover at a low rate.
The [AWS numbers](#isolated-aws-host) below predate the change.

The faster handover exposed a separate stall on the
[three-relay filesystem path](protocol.md#rotation-state-machine). In six
local failures a read completed across rotation and a later read timed
out. An update releasing response credit could be queued after the
old writer flushed and then disappear when that socket closed. The
owner now repeats the absolute limit on the new socket. A regression
test drops the old update for both HTTP and 9P and fills the replacement
queue to check the retry. With the fix, eight consecutive transfers
each verified all 1,572,864 bytes across 25 reads, one attach and one
rotation, without replay. The timing comparison above predates this fix.

The owner also repeats cumulative acknowledgements on the new socket.
The pipelined write and cancellation test exposed a separate stall even
with the credit fix. In an isolated three-relay reproduction, dropping
two old-socket acknowledgements left 65,541 bytes in the exit's replay
buffer. With a 131,072-byte limit the next 65,536-byte chunk missed
by five bytes. Four successive generations advertised enough credit.
Only a new request carrying the missing acknowledgement released the
buffer. With both controls repeated, four trials dropping two or three
acknowledgements each reached zero replay bytes on activation, returned
all eight pipelined replies and confirmed the cancellation and write
checksum across two rotations. Neither control repeats the operation.

##### Laptop capacity after the writer change

We repeated the [full capacity check](http-load.md#check-1000-successful-requests-per-second-per-exit)
on 18 December 2026 UTC with the writer wake and the HTTP body
cancellation fix. The M1 Pro ran Node 26.15.1, relay `06b3e43a112c`
and exit `8315f1561857` (SHA-256 prefixes). All 2,153,954 measured
calls matched the origins. No POST outcome was unknown. Both exits
rotated once per group step and admitted all seven requests held
across the eight rotations.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Valid group calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,668.38 | 1,728.32 | 1,233.97 | 1,233.97 | 5.95 ms | 826,815 |
| 64 KiB each way | 1,313.91 | 1,479.95 | 927.35 | 927.35 | 9.07 ms | 621,331 |
| 1 MiB upload | 416.98 | 446.33 | 325.29 | 325.29 | 34.72 ms | 217,953 |
| 4 MiB reply | 121.79 | 128.21 | 73.97 | 73.97 | 137.85 ms | 49,564 |

The table below counts completions per exit in the 335-second group
tests. The first full second is zero. Each pair shows A / B.

| Payload | Seconds below 1,000 | Lowest count | First low at (s) | 299 s | 300 s | 301 s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 53 / 53 | 185 / 186 | 214 / 214 | 1,086 / 1,089 | 1,312 / 1,313 | 1,434 / 1,433 |
| 64 KiB each way | 121 / 122 | 190 / 191 | 78 / 78 | 1,102 / 1,103 | 1,085 / 1,085 | 1,063 / 1,062 |
| 1 MiB upload | 335 / 335 | 103 / 105 | 58 / 58 | 148 / 147 | 146 / 145 | 144 / 144 |
| 4 MiB reply | 335 / 335 | 11 / 9 | 71 / 71 | 67 / 67 | 70 / 71 | 73 / 72 |

The lowest counts occurred outside the scheduled rotation window in
all four runs. The host was 91–99% busy while the seven processes used
4.43–6.26 cores on average. Background work varied across runs. Use
the [matched low-rate comparison](#reducing-the-pause-during-data-rotation)
to judge the writer change. The full run still missed the throughput
target for three of the four group workloads.

We also collected four separate 20-second [CPU profiles](http-load.md#locate-cpu-and-allocation-costs)
with the same binaries. All 54,278 calls matched the origins. These
figures include sampling overhead. CPU time is work summed across
the seven processes, while elapsed time follows one request.

| Payload | Total mean | Read upload | Headers to verified end | Relay CPU per call | Total CPU per call |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 8.802 ms | 0.010 ms | 0.170 ms | 1.163 ms | 2.649 ms |
| 64 KiB each way | 11.962 ms | 0.379 ms | 0.470 ms | 1.576 ms | 3.845 ms |
| 1 MiB upload | 33.768 ms | 17.816 ms | 0.354 ms | 4.005 ms | 10.778 ms |
| 4 MiB reply | 95.581 ms | 0.025 ms | 81.633 ms | 14.209 ms | 30.971 ms |

On downloads the relay handled 204 commands per call and spent
2.55 ms selecting the exit. The caller spent 85% of elapsed time
receiving and validating the response after headers. Peak sampled
resident memory was 32.6 MiB at the relay and 38.1 and 44.1 MiB at
the exits. The caller reported a 294.1 MiB high-water mark.

##### Checking for a scheduling regression

The rotation wake changes the relay. The
[HTTP bridge](../crates/tunnel-http-bridge/src/pump.rs) on both sides
also gives cancellation and deadline checks a turn when the body source
is always ready. In four short matched pairs, 623,359 calls passed. The
revised builds showed a median 19.38% drop in the slower exit's upload
rate despite using only 1.12% more CPU per call across the whole stack.

To investigate, we alternated **all four** combinations on the M1 Pro.
Each started a fresh group with three HTTP/2 workers and 12 requests in
flight, 64 warm-ups and 80 measured seconds per size. Each build
combination occupied each position once. The table gives medians of
the four trials. The earlier relay and exit digests started with
`49415c446f90` and `0640a2fb7809`. The revised pair used
`06b3e43a112c` and `8315f1561857`.

| Relay | Exits | 256 B reply req/s per exit | 1 MiB upload req/s per exit | Upload group p95 | Upload CPU ms/call |
| --- | --- | ---: | ---: | ---: | ---: |
| Earlier | Earlier | 1,202.35 | 325.37 | 33.39 ms | 9.778 |
| Revised | Earlier | 1,026.36 | 272.60 | 38.22 ms | 9.823 |
| Earlier | Revised | 1,072.17 | 297.05 | 35.26 ms | 9.804 |
| Revised | Revised | 1,260.18 | 323.12 | 27.36 ms | 9.755 |

All 3,664,280 calls matched the origins. The rates are for the slower
exit. Comparing both revised binaries with both earlier ones **within
each round**, the median upload rate change was −4.80%, and CPU per call
changed by −0.12%. Host load ranged from 98.3% to 99.7% on uploads.
The three rounds with lower upload rates also used fewer cores across
the seven processes. Small replies ranged from 383 to 1,403/s per exit.
This much variation makes a sequential comparison inconclusive.

##### Running the two builds simultaneously

We ran independent copies of the full stack on the same laptop, each
with its own caller, relay, Redis, two exits and origins. Each group
used three HTTP/2 workers and 12 calls in flight. Eight pairs reversed
the launch order each round and the payload order every two rounds.
The two generators started within 7.4 ms of each other. After accounting
for setup, warm-ups and drain, the 48-second runs overlapped by at least
44.1 seconds per pair. All 805,846 calls matched.

| Payload | Median paired rate change | Faster trials | Group p95 change | Total CPU per call change |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | +0.04% | 4/8 | −1.98% | +0.27% |
| 1 MiB upload | −0.86% | 1/8 | +2.11% | +0.51% |

The rates use the slower exit of each group. All three changes are
medians of the within-pair percentage differences. On uploads the host
was over 99% busy, and each stack used between 1.0 and 2.85 cores. The
revised build trailed in seven upload pairs. The largest drop was 4.71%.
The earlier 19% drop did not recur here. We kept the bounded scheduling
point so cancellation and deadline checks can run even while more body
frames are immediately available. These short tests compare the two
scheduler builds before the stricter confirmation deadline check. They
cannot establish throughput on a dedicated host.

##### Laptop capacity with fleet support

On 20 December 2026 UTC, the two-exit test verified **2,186,200
requests**. Both exits rotated once per group stage. All 20 calls that
waited for rotation resumed on commit. There was no data socket recovery.
No stage lost a response or an origin receipt. Seven of twelve rate checks
failed. Only the smallest payload met the per-exit target on average
across both the pinned and group runs.

These are the same release binaries as the [1,024-exit
test](exit-fleets.md#one-busy-exit-among-1024-online), with relay
`2db1bf1dd52e` and exit `adaa6db507a6`. Here just two exits were online.
Each used one control and one data socket, the default queue sizes and
128 KiB initial credit. The table shows verified requests/s. A and B
ran separately when pinned. The last column counts full seconds when
both members completed at least 1,000 calls during the group run.

| Payload | Pinned A | Pinned B | Group A | Group B | Group p95 ms | Both at target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,753.52 | 1,793.69 | 1,185.19 | 1,185.18 | 7.54 | 265 of 335 |
| 64 KiB each way | 1,692.69 | 1,779.93 | 944.14 | 944.14 | 10.18 | 155 of 335 |
| 1 MiB upload | 562.83 | 546.20 | 296.18 | 296.19 | 33.47 | 0 of 335 |
| 4 MiB reply | 162.13 | 129.20 | 83.14 | 83.14 | 99.26 | 0 of 335 |

Each pinned exit reached 1,000/s in all 60 full seconds for both smaller
sizes. In the group run the lowest second for the small workload was
second 243, when B completed 377 calls. In second 300 both completed
1,457. The group and pinned runs used different concurrency, routing
and host load. The group stages measured 96.5–99.8% total host CPU use.

**Where to look next.** In four separate 20-second profiles, all 49,058
calls matched. The first column of timings below ends when the origin
receives the request headers. The second measures how long the origin
reads the request body. The last phase measures the time from the
caller receiving response headers until it verifies the last byte.
The total also includes origin work and the return of the headers.
Time is in milliseconds per verified call.

| Payload | To origin | Read upload | Receive and verify | Total time | Relay CPU | All seven processes CPU |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 6.746 | 0.010 | 0.220 | 8.362 | 0.799 | 2.005 |
| 64 KiB each way | 10.013 | 0.580 | 0.637 | 13.496 | 1.239 | 3.104 |
| 1 MiB upload | 11.045 | 23.646 | 0.495 | 38.384 | 3.286 | 8.937 |
| 4 MiB reply | 10.928 | 0.029 | 110.922 | 126.330 | 13.166 | 27.678 |

For the slowest 95 large replies, the last phase averaged 420.55 ms of
472.96 ms. The relay used the most process CPU. These macOS samples
include waiting. During downloads 245 of 11,746 relay samples contained
SHA-256 and 273 contained AES/GCM. Those counts cannot establish CPU
shares. Across the four profiles, the host was 94.8–98.0% busy, while
the test processes accounted for about 24.4–27.5% of the machine.
Keep these observations separate from the sustained rates above.

In 24 additional allocation captures, all 384 pinned calls verified.
For a 4 MiB reply, the median across three captures per process was
3,471 allocations and 13.53 MiB allocated by the relay, and 1,755
allocations and 16.72 MiB by the exit per request. This includes bytes
freed during the request. Use [resident memory
samples](http-load.md#locate-cpu-and-allocation-costs) for process sizing.

The repeat after the exit began [acknowledging the replay
fence immediately](#why-did-an-upload-pause-after-reconnecting)
used the same relay, exit `4400c22129d0` and the same settings. It verified
**2,118,287 requests** with matching origin receipts. All 13 calls held
during the eight rotations resumed on commit. There were no interrupted
replies, unknown POST outcomes or data socket recoveries. Seven of the
twelve rate checks still failed.

| Payload | Pinned A | Pinned B | Group A | Group B | Group p95 ms | Both at target |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,558.68 | 1,740.79 | 1,226.68 | 1,226.68 | 7.19 | 284 of 335 |
| 64 KiB each way | 1,428.54 | 1,583.61 | 842.58 | 842.58 | 11.92 | 87 of 335 |
| 1 MiB upload | 402.10 | 517.63 | 326.62 | 326.63 | 29.01 | 0 of 335 |
| 4 MiB reply | 133.33 | 139.00 | 93.63 | 93.63 | 88.58 | 0 of 335 |

The group divided the 1,668,006 requests within one call of an even
split in every stage. The 256 B average cleared the goal, but the longest
stretch below it on at least one member lasted 15 seconds. For 64 KiB
the longest stretch was 54 seconds. The pinned 64 KiB test cleared
the goal in 55 of 60 full seconds on A and all 60 on B. The group
stages used a host that was 94.4–99.2% busy. No recovery ran in either
capacity test, so changes in throughput cannot be attributed to the
earlier replay acknowledgement.

In four new 20-second profiles (66,057 verified calls), the main delay
for 256 B replies was reaching the origin, 4.73 ms of a 6.00 ms mean.
For 1 MiB uploads the origin spent 19.95 ms reading the body out of
31.69 ms total. For 4 MiB replies the caller spent 80.17 ms of
90.38 ms receiving and checking the body. In the slowest 5% of large
replies that phase averaged 415.07 ms of 465.06 ms. Relay CPU per
4 MiB reply was 12.71 ms of 27.21 ms across the seven processes.
The relay recorded SHA-256 in 117 of 6,413 wall-clock samples during
downloads. A count of sampled stacks cannot measure the improvement
from changing a digest.

All 384 pinned calls in the additional 24 allocation captures verified.
The median per 4 MiB reply was 3,458 allocations (13.52 MiB) at the
relay and 1,758 (16.75 MiB) at the exit. These totals include transient
buffers. They do not estimate the memory needed by an idle exit.

##### Laptop capacity after the dispatch checks

We repeated the same capacity test after adding the
[authorization deadline and dispatch checks](#when-an-interrupted-post-has-no-dispatch-proof).
With relay `53b9911ec9d0` and exit `2e6066d6c03e`, the M1 Pro verified
**1,863,821** calls. That includes 445,045 pinned calls and 1,418,776
group calls. Every completed response matched the expected body and
origin receipt. No POST had an unknown outcome. The exits completed
eight rotations and admitted all 14 opens held during the switch.

| Payload | Pinned A req/s | Pinned B req/s | Group A req/s | Group B req/s | Group p95 | Seconds below 1,000 per exit (A / B) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,582.04 | 1,416.22 | 1,078.45 | 1,078.45 | 8.18 ms | 79 / 79 |
| 64 KiB each way | 1,582.39 | 1,592.25 | 743.28 | 743.27 | 14.09 ms | 290 / 290 |
| 1 MiB upload | 489.07 | 471.37 | 240.25 | 240.25 | 42.72 ms | 335 / 335 |
| 4 MiB reply | 146.95 | 135.92 | 55.55 | 55.55 | 189.82 ms | 335 / 335 |

Only the 256 B group average passed the target. Every group workload
had at least one second below the target. None reached its lowest rate
in seconds 299–301 around the scheduled rotation. The laptop was
97–100% busy and the fixture used 3.06–4.91 of its ten cores. The
pinned and group runs used different concurrency levels. That makes it
hard to isolate the cost of group routing. Background work also varied
between builds. Use paired trials to judge individual changes.

We separately [profiled all seven processes](http-load.md#locate-cpu-and-allocation-costs)
for 20 seconds per size on the same binaries. All 71,789 measured
calls matched the expected body, origin receipt and relay response
head. Times below are milliseconds per call. The last two columns
give CPU time, which can overlap across processes.

| Payload | Elapsed | Read upload | Headers to verified end | Relay CPU | All CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 6.680 | 0.008 | 0.106 | 1.034 | 2.319 |
| 64 KiB each way | 8.497 | 0.262 | 0.305 | 1.379 | 3.307 |
| 1 MiB upload | 24.210 | 12.975 | 0.217 | 3.485 | 9.333 |
| 4 MiB reply | 75.613 | 0.019 | 64.590 | 13.015 | 28.587 |

A 4 MiB reply took 85.4% of its time after headers. The relay
processed 205 commands per reply, spending 506.8 µs per call in
the shared command loop. That work occupied 8% of the observed
interval. At 2,000 group calls/s the same cost would consume
1,013.6 ms per second, exceeding one loop's budget. This is a
projection. The measured run also used only 4.52 cores for the
fixture while the laptop was 88% busy. Check both the transfer
and the [serialized work per call](#relay-work-and-memory-in-the-64-core-profiles)
when tuning for a higher rate.

We captured heap activity separately in 24 runs, each with 16 requests
pinned to exit A and four in flight. All 384 calls verified. These are
medians of three captures per role, per size. KiB is the sum allocated
per call, including buffers that had already been freed. Setup also
contributes to the totals.

| Payload | Relay allocations | Exit allocations | Relay KiB | Exit KiB |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 1,037 | 927 | 222.7 | 104.7 |
| 64 KiB each way | 1,203 | 1,261 | 883.3 | 657.1 |
| 1 MiB upload | 2,215 | 2,453 | 7,350.1 | 2,859.1 |
| 4 MiB reply | 3,334 | 6,787 | 13,744.8 | 17,278.8 |

The relay and exit allocated about 30.3 MiB per 4 MiB reply. About
12.1 MiB was in cryptographic stacks, including TLS buffers. This
measures allocation volume. For peak memory, the separate 20-second
download profile sampled up to 30.8 MiB resident at the relay, 38.2
and 40.5 MiB at the exits and a caller high-water mark of 291.9 MiB.

A separate comparison repeated the two largest sizes across four
builds in changing order. All 512 requests in 32 exit captures
verified. The earlier exit made a median 6,466 allocations per
4 MiB reply, compared with 6,427 after the dispatch checks.
The four paired changes ranged from −6.4% to +12.8%. The higher
count in the first three captures did not repeat consistently.

Status publication and copying accounted for about 4,255 allocations
per 4 MiB reply after the dispatch checks. That was 66% of the count
and 0.9% of the bytes. Reducing these small allocations could save
allocator work. It would do little for the volume of buffers moved.

##### Reusing exit status storage

The exit publishes connection and rotation status as data moves. We
tried reusing storage for its identifiers, journal and supervisor
snapshots while keeping the notifications. The relay binary stayed
the same. We kept TLS and replay verification enabled.

In 16 fresh exit captures on the M1 Pro, all 256 calls passed. Each
capture used 16 requests pinned to exit A with four in flight.
Counts include setup and are medians per request. The last two
columns are medians of changes within the four pairs for each size.

| Payload | Allocations before | With reuse | Count change | Allocated bytes change |
| --- | ---: | ---: | ---: | ---: |
| 1 MiB upload | 2,066 | 935 | −53.81% | −4.79% |
| 4 MiB reply | 5,511 | 1,790 | −67.12% | −0.99% |

We compared the exit builds again with the allocation profiler off.
All 1,225,903 group requests matched their origin receipts. Three HTTP/2
workers shared 12 calls in flight. Each step ran for 16 seconds after
64 warm-ups. The order varied by pass. Rates are medians for the
slower exit in each step.
Changes are medians of paired differences. Exit CPU combines both
exits. Total CPU includes the caller, relay, Redis, exits and origins.
Both show CPU per call. The last column counts pairs with complete
CPU readings for both builds. We retained all calls for rate and latency.

| Payload | Before req/s | With reuse req/s | Rate change | Faster pairs | Group p95 change | Exit CPU | Total CPU | CPU pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 1,200.85 | 1,213.92 | +3.45% | 6/8 | −8.34% | −2.39% | +0.53% | 8/8 |
| 64 KiB each way | 887.20 | 828.77 | −6.60% | 2/8 | +14.82% | −3.47% | +1.25% | 8/8 |
| 1 MiB upload | 311.63 | 312.02 | −0.08% | 4/8 | +1.50% | −3.15% | −3.57% | 8/8 |
| 4 MiB reply | 100.81 | 98.42 | −1.75% | 1/8 | +3.24% | −2.31% | −0.80% | 7/8 |

We also ran both builds at once to expose them to the same host load.
Each had its own relay, Redis, two exits, caller and two origins.
The two callers used the same settings as above with a 24-second
measurement. They synchronized before each step. The timed intervals
overlapped for at least 22.3 s in every pair.
All 1,058,656 requests matched their receipts.
Use these paired changes to compare the builds under contention.

| Payload | Rate change | Faster pairs | Group p95 change | Exit CPU | Total CPU | CPU pairs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | −0.94% | 2/8 | +3.10% | −1.87% | −0.19% | 8/8 |
| 64 KiB each way | −0.21% | 3/8 | +1.09% | −1.56% | −0.39% | 8/8 |
| 1 MiB upload | −0.44% | 3/8 | +0.84% | −1.73% | −0.56% | 8/8 |
| 4 MiB reply | +0.23% | 6/8 | −1.05% | −2.34% | −0.80% | 8/8 |

The storage change stayed in the experiment. It saved thousands of
small allocations on a large reply. Across the simultaneous pairs,
median CPU per call fell by less than 1% for the full stack at each
size. No size gained 1% in median throughput. These short loopback
runs ended before rotation. The [credit tests](#how-long-does-it-take-to-reuse-credit)
address the much longer waits on delayed links.

##### Sampling HTTP progress on the exit

The exit used to walk every retained stream and rebuild the status
snapshot on each ACK, window update and HTTP body frame. The actor now
publishes routine progress on its next status event or its existing
100 ms maintenance tick. It still processes credit, replay, authorization,
terminal frames and handovers immediately. It takes a final snapshot
before closing the carriers. The status feed can skip intermediate
snapshots. It cannot confirm that a request took effect at the service.

On the M1 Pro, 32 allocation captures pinned to one exit verified all
512 calls. Each capture included 16 requests with four in flight.
Counts are medians per call. The changes are medians within four pairs.

| Payload | Exit allocations before | With sampling | Count change | Bytes change |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 903 | 740 | −19.1% | −9.2% |
| 64 KiB each way | 1,135 | 884 | −20.1% | +0.2% |
| 1 MiB upload | 2,235 | 1,066 | −51.4% | −6.6% |
| 4 MiB reply | 6,133 | 1,737 | −71.8% | −1.1% |

With allocation tracing off, 64 matched pairs held the relay build
fixed within each pair. Median exit CPU per request fell **12.76%**,
total CPU fell **4.54%** and p95 fell **4.79%**. The effect on latency
varied. Upload p95 fell in all four comparisons. On local 4 MiB replies
without added delay it fell in 9 of 20, with a median **2.99% increase**.
This change primarily saves CPU.

The comparison included a separate experimental relay that combined
credit updates while more data was buffered. Holding the exit build
fixed, that raised median slower-exit throughput by 10.57% in 12 local
download pairs with no added delay. With a 10 ms simulated tunnel round
trip, it raised throughput by only 0.30% and reduced p95 in 16 of 32
pairs. These runs used direct mTLS, TLS Redis and the standard replay
hashes. Each step lasted 12 seconds plus drain.

The matched comparisons include 627,091 verified requests. We excluded
one entire four-build block because the combined experimental build
completed only 38 of 102 calls at 96 in flight with a 1 MiB ceiling.
There were 101 origin receipts, 64 incomplete responses and one exit
data connection recovery. A receipt alone does not establish delivery.

We repeated that load six times on each of the four builds, recording
HTTP/2 connection events and host network buffer counters. All **48,191**
requests verified with no exit recoveries. The macOS denied allocation
counter rose even on successful runs, so it cannot identify what failed
first. The combined build improved throughput in only two of six pairs.
We kept immediate credit updates. Median whole-host CPU use during those
repeats was 99.5%. The original comparison also ran on a busy laptop.
Treat these short latency changes as directional and rerun on an isolated
host before sizing a deployment.

##### Checking write capacity and flushing feedback

We tried two changes independently on the M1 Pro. The first checks a
stream's credit before scanning the exit's session byte budget and
avoids copying its carrier identifier. The second allows the relay to
flush up to four adjacent, already queued header-only WebSocket messages
together. Each message retains its own sequence and byte charge.

Across 96 fresh stacks, all **1,212,530** measured calls verified. We
rotated the order of all four combinations. Each comparison holds the
other endpoint fixed. The table shows medians of paired changes for
12-second steps, including drain, with direct mTLS and replay checks.
Throughput uses the slower exit for groups and the selected exit for pins.

| Change | Workload | Pairs | Throughput | p95 time | Pairs with lower p95 | CPU per call, both exits | CPU per call, relay |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Check credit first | All sizes | 88 | −0.65% | +1.61% | 41 | −0.81% | +0.07% |
| Group feedback writes | All sizes | 88 | +0.70% | +1.09% | 41 | −2.83% | −3.30% |
| Group feedback writes | 4 MiB reply, no added delay | 32 | +4.66% | −2.63% | 18 | −5.82% | −6.65% |
| Group feedback writes | 4 MiB reply, 10 ms added tunnel round trip | 32 | +0.70% | +1.21% | 14 | −1.56% | −1.90% |

Median whole-host CPU use was 94.9%. In 65 of 176 steps, the host was
over 95% busy while the seven test processes accounted for an estimated
share below 65%. The original snapshots include some setup and warm-up,
so this comparison cannot isolate other applications' exact cost. The
[current timing diagnostic](http-load.md#locate-cpu-and-allocation-costs)
brackets the process and host counters after warm-up. Neither change
demonstrated a reliable reduction in p95. The release retains the
existing write checks and flushes feedback immediately.

##### Sharing stream identifiers between reads

We tried sharing the relay's stream and carrier identifiers across
commands and changing how a reader learns that more bytes are available.
We varied each change independently. The other change stayed fixed
within each pair. As with the [writer tests](#checking-write-capacity-and-flushing-feedback),
the caller checked the exit, response and origin receipt.

One step with 96 requests in flight and three HTTP/2 connections
verified 49 of 113 downloads. The caller reported 32 incomplete
replies and 32 resets. The origins recorded 108 receipts. Neither
exit recovered a tunnel. We kept this failure for the socket investigation.
We discarded this series for timing and allocation comparisons. The
control executable reused the previous grouped-feedback build. We
rebuilt all four variants in an isolated directory and checked the
executables before collecting new timings.

Two rebuilt trials with 96 requests in flight, a 1 MiB window and
the previous system socket buffers completed 4 of 100 and 3 of 99
requests. Their origins recorded 99 and 98 receipts respectively.
One changed sessions. Both failed trials used shared identifiers.
Without tracing we cannot attribute those failures to a specific
socket or to identifier sharing. We set aside the whole matched
four-build block. The other blocks verified **1,250,101** requests.

| Change | Pairs | Slower or pinned exit rate | p95 | Pairs with lower p95 | Relay CPU per call |
| --- | ---: | ---: | ---: | ---: | ---: |
| Shared identifiers | 84 | +0.55% | −0.55% | 44 | −0.31% |
| Changed notification | 84 | +0.34% | −0.57% | 45 | +0.06% |
| Both together | 42 | +0.87% | −2.03% | 25 | −0.18% |

Changes are medians within pairs. Repeating the analysis without
pairs where a run showed more than 95% host CPU use but less than
65% estimated test CPU use left 43 pairs for each individual change.
The median p95 changes were −0.62% and −0.23%. Neither change on its
own consistently helped. The relay keeps its existing identifiers
and reader notifications.

In 32 separate allocation captures (512 verified calls), sharing
identifiers cut relay allocation counts by 15.4% per 1 MiB upload and
14.7% per 4 MiB download. Total bytes allocated per download barely
changed, from 13.490 to 13.482 MiB. Removing those small allocations
did little to reduce the cost of moving the response body.

##### Caller and TLS listener without a tunnel

To measure the test driver separately, we ran a private loopback
responder on the M1 Pro. It used the same Rust TLS 1.3 listener,
hybrid key exchange, HTTP/2 settings and caller byte checks as the
[full path](#laptop-capacity-after-the-writer-change). It verified
each upload and returned a receipt followed by fixed response bytes
in chunks of up to 64 KiB. It checked a test bearer value. It did
no JWT or catalog work and had no WebSocket, exit or separate origin.

Each row summarizes four 16-second trials with 12 calls in flight
in total, 64 warm-ups and a ceiling of 2,950 starts/s. We varied
the order across trials. The responder and caller agreed on all
448,137 measured receipts with no duplicate or missing indexes.
The rates below are **totals for one laptop**. There is no per-exit
rate in this test.

| Payload | HTTP/2 workers | Median total req/s | Median p95 | Caller CPU ms/call | Listener CPU ms/call |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 3 | 2,766.4 | 5.49 ms | 0.639 | 0.612 |
| 1 MiB upload | 6 | 2,877.7 | 4.33 ms | 0.751 | 0.618 |
| 4 MiB reply | 3 | 685.5 | 25.65 ms | 4.153 | 3.880 |
| 4 MiB reply | 6 | 658.6 | 36.93 ms | 4.400 | 4.264 |

This caller and listener could handle the 2,000 uploads/s needed for
two exits. They fell short of 2,000 large replies/s on every trial,
even with no tunnel work. The laptop was 98–99% busy on those replies,
including background applications. Six workers raised upload throughput
in all four pairs and lowered download throughput in all four. At
the three-worker cost, serving and checking 2,000 replies/s would
alone consume about 16 CPU cores. Use separate caller machines for
that rate and verify direct capacity first. A different server or
runtime can give different results.

We repeated this with the [reusable caller check](http-load.md#check-the-caller-without-the-tunnel)
on the same laptop. All 251,589 requests passed. Host contention varied
substantially. Six workers handled 871–2,912 uploads/s and 170–815
downloads/s across four trials each. The ranges overlap those for three
workers. The results confirm the download limitation on this machine
but do not establish an optimal worker count. The
[Graviton tests](#isolated-aws-host) did not include this direct control.

The [GitHub Linux caller check](https://github.com/andymac4182/agentuplink/actions/runs/50370321687/job/155395293947)
at `4784f25d` verified 197,391 calls. Each row is the median of four
16-second trials with 12 calls in flight. Both endpoints ran on the
same runner. These rates cover the **whole host**.

| Payload | Workers | Calls | Median req/s | p95 | Host busy |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 3 | 78,660 | 1,279.39 | 11.59 ms | 78.5% |
| 1 MiB upload | 6 | 86,716 | 1,348.12 | 12.89 ms | 95.9% |
| 4 MiB reply | 3 | 16,097 | 249.84 | 67.36 ms | 98.4% |
| 4 MiB reply | 6 | 15,918 | 248.84 | 66.94 ms | 99.1% |

With no tunnel, the runner already spent virtually all available CPU
on the download test. Doubling the worker count left the median rate
near 249/s. Use this runner for regressions. A test of two exits at
1,000/s each needs a caller and origin setup that can first sustain
2,000 verified responses/s for the same payload.

**Position-dependent bodies.** The newer caller and listener check
the position of data throughout each large body. The [Linux run](https://github.com/andymac4182/agentuplink/actions/runs/50753145283)
at `3e576f09` verified 407,737 measured calls. Three complete M1 Pro
runs with additional failure diagnostics verified 1,396,818 calls.
An earlier laptop run stopped during its first large download without
enough detail to establish why. We excluded that partial run.

Each row below covers four 16-second trials at 12 calls in flight,
64 warm-ups per trial and at most 2,950 starts/s. The laptop rows
show the last complete run. Rates, p95 and host activity are medians.
The caller and listener shared one host. Neither test used a relay,
exit, Redis or CloudFront.

| Host | Payload | Workers | Verified calls | Total req/s | p95 | Host busy |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Linux, 4 CPUs | 1 MiB upload | 3 | 153,879 | 2,446.36 | 6.11 ms | 77.3% |
| Linux, 4 CPUs | 1 MiB upload | 6 | 178,273 | 2,785.96 | 6.04 ms | 93.4% |
| Linux, 4 CPUs | 4 MiB reply | 3 | 37,288 | 582.93 | 29.60 ms | 97.0% |
| Linux, 4 CPUs | 4 MiB reply | 6 | 38,297 | 597.00 | 30.00 ms | 98.6% |
| M1 Pro | 1 MiB upload | 3 | 178,035 | 2,812.30 | 5.18 ms | 67.1% |
| M1 Pro | 1 MiB upload | 6 | 186,379 | 2,933.13 | 3.14 ms | 70.3% |
| M1 Pro | 4 MiB reply | 3 | 45,062 | 705.95 | 23.34 ms | 95.4% |
| M1 Pro | 4 MiB reply | 6 | 47,915 | 744.27 | 30.64 ms | 99.2% |

Every upload trial in the four complete runs exceeded 2,000/s.
Every download trial fell below 1,000/s. For large downloads,
verify spare capacity on the generator and listener before attributing
a limit to the tunnel. These host limits do not establish a ceiling
for Graviton.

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

##### How much CPU work was hashing?

The receiver pays most of the cost of checking each incoming DATA
frame. The rest of the path also uses CPU. Across the seven processes,
the share of samples in SHA-256 was **11.13% on uploads** and **16.22%
on large replies**. AES/GCM accounted for slightly more in each case.

| Payload | All user-space samples | SHA-256 | AES/GCM | All TLS and cryptography |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 2,356 | 2 (0.08%) | 51 (2.16%) | 117 (4.97%) |
| 64 KiB each way | 3,515 | 156 (4.44%) | 249 (7.08%) | 505 (14.37%) |
| 1 MiB upload | 3,890 | 433 (11.13%) | 509 (13.08%) | 1,032 (26.53%) |
| 4 MiB reply | 2,719 | 441 (16.22%) | 539 (19.82%) | 1,052 (38.69%) |

For each payload we combined the six-second `perf` captures at 99 Hz
from the caller, relay, Redis, both exits and both origins. Each
percentage divides the pooled count by all user-space samples for
that payload. The last column includes the two preceding categories.
These shares exclude kernel time and waits. See the [separate flow
control timings](#waiting-for-http-credit-on-one-data-socket) for
what kept the sender waiting on the laptop. The two measurements
cannot be added or treated as predictions of latency saved.

##### Relay work and memory in the 64-core profiles

The [offline CPU summary](http-load.md#locate-cpu-and-allocation-costs)
breaks down time inside the relay through response headers. The first
five columns of timings cover request preparation and opening the
local stream. The last includes time waiting for the origin and any
upload it reads before responding. These are mean milliseconds per
verified call and overlap the [caller measurements](#end-to-end-cpu-and-timing-on-64-cores).

| Payload | Authenticate | Select exit | Check grant | Prepare | Register | Wait for headers |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 0.139 | 0.397 | 0.207 | 0.011 | 0.030 | 0.713 |
| 64 KiB each way | 0.142 | 0.404 | 0.205 | 0.013 | 0.037 | 0.918 |
| 1 MiB upload | 0.119 | 0.363 | 0.165 | 0.015 | 0.063 | 10.202 |
| 4 MiB reply | 0.130 | 0.513 | 0.179 | 0.016 | 0.262 | 2.237 |

The 4 MiB profile spent 3.34 ms inside the relay through response
headers, followed by 38.41 ms receiving and checking the reply at the
caller. Across the four workloads Redis spent 149.20–156.35 µs per call
executing scripts, including warm-up and background work. The relay
handled 24 commands per small reply and 204 per large reply.

**How much work must run in sequence?** One command loop serves all
tenants on this relay. The table projects the work for **two exits
at 1,000 calls/s each** using the measured cost per call. The relay
and the fixture Redis process each have 1,000 ms per second. They can
work concurrently, so compare each column with its own budget.

| Payload | Relay commands/s | Actor µs/call | Actor ms/s | Redis scripts/s | Redis script ms/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 47,716 | 101.50 | 203.0 | 22,004 | 298.4 |
| 64 KiB each way | 74,217 | 131.39 | 262.8 | 22,004 | 300.0 |
| 1 MiB upload | 242,443 | 391.12 | 782.2 | 22,010 | 302.1 |
| 4 MiB reply | 408,480 | 455.15 | 910.3 | 22,038 | 312.7 |

On the actual 4 MiB run, command handling occupied 12.9% of the scrape
window. The low rate already occurs well before saturation here. At
the target, that cost would leave about 90 ms/s for the other branches
of the loop and any increase in queueing. Actor time includes waits
inside a command and excludes idle time and separately scheduled
maintenance. Redis counts script execution and includes warm-ups.
These are projections from one workload. Measure again after changing
how many frames or commands a request needs.

The relay's highest sampled resident memory was 45.0 MiB on uploads.
On downloads the relay reached 32.1 MiB and the exits reached 28.4 and
28.5 MiB. The caller reported a 356.8 MiB high-water mark on downloads.
Keep these separate from [cumulative allocation volume](#allocations-across-the-http-path)
and from the longer capacity runs without stack sampling.

##### Time available at 1,000 requests per second per exit

With 12 calls in flight across two exits, completing 2,000 calls/s
requires a mean of **6 ms or less** from start to verified reply.
The 4 MiB transfer after headers alone took 38.41 ms on this host.
Even removing all time before the headers would leave it over budget.

| Payload | Mean calls in flight | Mean at target with unchanged latency | CPU cores at target | Upload Gbit/s per exit | Reply Gbit/s per exit |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | 4.99 | 3.39 | 4.58 | 0.000 | 0.002 |
| 64 KiB each way | 6.48 | 4.40 | 6.84 | 0.524 | 0.524 |
| 1 MiB upload | 11.83 | 22.61 | 21.49 | 8.389 | 0.002 |
| 4 MiB reply | 11.94 | 84.10 | 56.37 | 0.000 | 33.554 |

These estimates use the [20-second profiles](#end-to-end-cpu-and-timing-on-64-cores).
Multiply mean latency in seconds by measured group throughput for
the first column of figures and by 2,000 for the second. The CPU
estimate holds per-call work constant across all seven processes.
The per-exit bandwidth excludes framing, receipts, encryption overhead
and retransmissions. The next experiment checks what actually happened
when we raised concurrency.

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

##### Staggering exit startup

With the [writer wake](#reducing-the-pause-during-data-rotation) in
place, an initial run at 32 in flight still refused one request before
dispatch in second 299. The relay admitted all 15 held requests and the
origins confirmed 616,764 calls. Waiting 10 seconds after A became
ready before starting B let the repeat finish all 705,612 requests.
Both exits rotated in both runs.

We then compared both startup orders with the packaged
[local load tool](http-load.md#compare-simultaneous-and-staggered-rotations).
Each run on the M1 Pro used 64 KiB each way, three HTTP/2 workers,
32 calls in flight across the group, 64 warm-ups and up to 2,950
starts/s for 335 seconds. No startup delay is included in those
335 seconds. Each row uses the [same release pair](#laptop-capacity-after-the-writer-change).
The host was 98.8–99.2% busy. Rates count only the slower exit's
verified calls.

| Run | Start delay | Held | Verified group calls | Req/s per exit | Group p95 | Request errors |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 10 s | 1 | 682,415 | 1,018.49 | 24.78 ms | 7 interrupted POSTs |
| 2 | None | 11 | 667,302 | 995.94 | 24.72 ms | 1 authorization unavailable |
| 3 | None | 3 | 461,624 | 688.89 | 70.53 ms | None |
| 4 | 10 s | 1 | 460,804 | 687.75 | 75.14 ms | None |

All eight rotations completed. The relay admitted all 16 held requests
and refused none during rotation. Fewer requests waited in the two
staggered runs. The last two runs had similar throughput despite the
different timing. A reconnect can align the rotations again. Keep the
normal capacity test at 12 concurrent requests across two exits.

**The first two runs failed.** Run 1 had no completions in second 64.
Seven POSTs returned `HTTP_STREAM_INTERRUPTED` in second 65 with
unknown execution. In run 2, `AUTHORIZATION_UNAVAILABLE` occurred
before dispatch in second 317. Both incidents fell outside the expected
rotation windows. Across all four runs, 2,272,145 of 2,272,153 attempts
matched the origin receipts. There were no extra receipts, rejected or
aborted bodies. These counts cannot establish that an uncertain POST
had no side effects. Never retry one on the strength of these counters.

After the [dispatch checks](#laptop-capacity-after-the-dispatch-checks)
we repeated the simultaneous-start test at 32 in flight. The M1 Pro
verified **711,918 of 711,918** requests, 355,959 per exit, while
99.5% busy. The two rotations completed and all 14 held opens were
admitted. Each exit averaged 1,062.52 requests/s. Group p95 was
21.47 ms. Both exits fell below 1,000 in 77 of 335 seconds, reaching
their lowest counts, 697 and 692, in second 47. They served 954 and
958 in second 300. This additional run reached the average for
64 KiB each way. The standard 12-in-flight check remains separate.

##### When an interrupted POST has no dispatch proof

To reproduce a similar pause, we ran the same size of POST on an
isolated Mac with 32 calls in flight. We paused Redis, the relay or
all six server processes five times for 1.38 seconds per run. Each
row combines those three 35-second runs. An uninterrupted control
on the last build verified 11,684 calls. These tests establish a
failure mechanism. They cannot identify the original source of the
pause in second 64.

An exit measures its authorization deadline from the start of its
challenge. The relay shortens the grant to account for time already
spent. In a preliminary test, 39 interrupted POSTs reached an exit
with a confirmation that had already expired on its clock. The old
exit accepted the confirmation before noticing the expiry. With the
new guard it rejected all 40 such confirmations in the repeat,
including cases without a buffered body. Both tests still reported
unknown outcomes to the caller.

The exit now discards the held request and sends a
[dispatch status](http-forwarding.md#first-grant-status) when it can
prove the first grant never took effect. The control WebSocket can
deliver that status after the data WebSocket delivers the RESET.
Previously the owner could release the stream in between. A waiting
reader now keeps its status channel until the proof arrives or the
500 ms deadline passes, subject to session closure.

| Owner | Matched calls | Failed calls | Proven not dispatched | Unknown |
| --- | ---: | ---: | ---: | ---: |
| Before the wait, with counters | 169,698 | 83 | 62 | 21 |
| With the wait and counters | 148,434 | 108 | 108 | 0 |
| With the wait, ordinary release build | 127,329 | 87 | 87 | 0 |

The first owner received 40 statuses before RESET and 22 after RESET
while the stream was still present. Another 21 arrived after release.
The corrected owner received 53 before RESET and 55 after it, all
before release. The number of failures depends on which requests are
in flight at the pause. All these failures still count against the
load check. Nothing was replayed.

A separate **2.32-second Redis pause** ended the release run early.
Of 5,846 attempts, 5,774 matched origin receipts, 25 lacked authorization,
40 found the device offline and seven POSTs were still unknown. Those
seven had an owner-side authorization error and no confirmation sent.
The peer RESET proof did not apply. None of the fault runs produced
extra, rejected or aborted origin receipts. A missing receipt alone
cannot prove whether work ran.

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

We separately checked [larger HTTP windows](http-forwarding.md#larger-http-windows)
with the previous release build from `f2f60381` and the newer fleet
build (relay `2db1bf1dd52e`, exit `4400c22129d0`). Seven configurations
each served 384 verified calls with four payload sizes, four or twelve
in flight and 5 ms extra tunnel RTT. The previous binaries kept their
ordinary queue sizes. All 2,688 responses matched receipts.

* A newer relay with two previous exits started every stream at or
  below 128 KiB. The older relay lacks a credit counter.
* With a 512 KiB limit on one side and 1 MiB on the other, all streams
  started at 512 KiB, whichever side set the lower limit.
* With a 1 MiB relay and exits set to 512 KiB and 1 MiB, 192 calls got
  each amount. Restoring one exit to the default gave 192 calls at or
  below 128 KiB and 192 at 1 MiB.

These runs check mixed versions at modest concurrency. Keep the matched
deployment procedure for production, especially with small queues.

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

##### Reusing received WebSocket buffers

A private build kept DATA as a slice of the received WebSocket message
through ordering and HTTP delivery. A matching control used the same
frame type but copied each payload. The original build used an owned
vector. Each figure is the median of four allocation captures on the
M1 Pro, with 16 calls per capture pinned to A and four in flight.
All 768 calls matched their receipts across both experiments.

| Receiver | Relay MiB allocated per 4 MiB reply | Exit MiB allocated per 1 MiB upload |
| --- | ---: | ---: |
| Original | 13.515 | 2.593 |
| Copy control | 13.546 | 2.599 |
| Reuse 64 KiB DATA | 16.303 | 2.588 |
| Reuse DATA from 16 KiB | 15.597 | 2.641 |

Keeping a slice can keep a larger backing buffer alive. In a second
download comparison the copy control allocated 13.550 MiB per call
and the 16 KiB variant allocated 15.529 MiB. Reducing the relay's
WebSocket read buffer to 4 KiB brought these to 13.324 and 13.382 MiB
respectively. A change that saves a copy in the decoder can move
the allocation to the reader. These are cumulative bytes allocated,
including buffers that were subsequently freed.

We then tested the six builds in six orders. Each build occupied
each position once. With 12 group requests in flight, three HTTP/2
workers and 16 seconds per size, all 267,084 calls matched the
origins. The table gives median changes within each round relative
to the copy control with the same WebSocket read buffer. Rates use
the slower exit. Memory is peak sampled relay RSS on downloads.

| Reused DATA | Relay read buffer | Upload rate | Download rate | Download p95 | Relay memory |
| --- | --- | ---: | ---: | ---: | ---: |
| 64 KiB | Default | −0.06% | −0.31% | −8.00% | +31.29% |
| From 16 KiB | Default | +3.46% | −0.22% | −7.95% | +32.34% |
| From 16 KiB | 4 KiB | +4.20% | −2.53% | +2.48% | +11.38% |

With default buffers each reuse variant won three of six download
comparisons on the busy host. We kept the existing owned payloads.
They bound retained bytes without keeping a larger WebSocket allocation
alive behind a small slice.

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

**These results led to no change.** Task MPATH-08 later replaced SHA-256
with XXH3. BLAKE3 reduced receiver CPU time on the
[four-core Linux x86-64 runner](https://github.com/andymac4182/agentuplink/actions/runs/50117269496).
On the M1 Pro, it cost more CPU in both directions and slowed large
replies. Neither machine reached the capacity target with either hash.
We have no matched comparison on Graviton.

The [experiment](http-load.md#compare-the-replay-hash-with-sha-256-over-http), which now
compares XXH3 with SHA-256, changed only the local DATA fingerprint in a temporary build. TLS,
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
Only the experimental executable used BLAKE3 for replay. The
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

##### Reading and writing the same WebSocket independently

We compared three private relay builds on the M1 Pro. The control
handled reads and writes in one loop. The first variant polled separate
read and write operations on one task. The second ran them on two tasks.
They kept one data socket per exit, the queue limits, replay checks,
frame ordering and the exit executable. All 202,784 calls matched their
origin receipts. The six trials used each possible build order, three
HTTP/2 workers, 12 requests in flight, 64 warm-ups, path timing and 16
seconds per size.

These are median percentage changes within each pair. The rate is for
the slower exit. CPU per call covers all seven processes.

| Separate operations | Payload | Rate change | Faster trials | Group p95 change | CPU per call change |
| --- | --- | ---: | ---: | ---: | ---: |
| One task | 1 MiB upload | −1.99% | 2/6 | −1.51% | +3.31% |
| One task | 4 MiB reply | +1.05% | 3/6 | −0.41% | −2.10% |
| Two tasks | 1 MiB upload | −4.14% | 2/6 | +7.74% | +1.54% |
| Two tasks | 4 MiB reply | +2.86% | 5/6 | −3.95% | −2.61% |

Available CPU time varied sharply in the sixth trial. On downloads the
control and two-task runs used 2.46 and 3.91 cores respectively across
all processes. The control fell to 18.83 requests/s per exit from a
range of 83.7–105.2 in the first five trials. We kept that trial in
the table. Using the first five pairs alone gives +1.32% on downloads
and −1.04% on uploads for two tasks. Neither version improved both
directions consistently. We kept the original loop. These short runs
did not test rotation or recovery in the experimental builds.

##### Distributing large requests between exits

Does spreading work across independent tunnels help even with the same
combined queue settings? A private M1 Pro fixture called one exit directly
or alternated direct exit IDs by request index. Both exits had their own
certificate, session, process and origin. One was idle in the single-exit
control. Pinning every request kept group selection out of all three
tests. Each used one relay, three HTTP/2 generator workers, 12 requests
in flight across them and about six Redis script calls per request.
These measurements predate the combined Redis challenge read.

The control used a 4,352 KiB relay queue and an 8,192 KiB exit queue on
the active session. We either divided those settings equally between two
active sessions or gave both the full amounts. Equal totals do not imply
equal usable credit. Each session reserves space for its own control and
replay state. The trials used all six orders of the three configurations
and alternated which payload went first. All 336,067 measured calls in
36 steps of 24 seconds matched the expected exit, bytes and origin receipts.

| Payload | Queue settings | Median requests/s total | Paired rate change | Faster trials | CPU per call change |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 MiB upload | One exit | 567.0 | — | — | — |
| 1 MiB upload | Two, half each | 734.6 | +30.25% | 6/6 | −2.59% |
| 1 MiB upload | Two, full each | 653.2 | +24.34% | 6/6 | −0.78% |
| 4 MiB reply | One exit | 159.4 | — | — | — |
| 4 MiB reply | Two, half each | 195.9 | +23.55% | 5/6 | +8.10% |
| 4 MiB reply | Two, full each | 190.9 | +16.08% | 4/6 | +6.91% |

The changes are medians of ratios within rounds. CPU includes the
caller and all fixture processes. In the final round the single-exit
upload ran on 1.75 cores and fell to 89.7 requests/s. The two full
queues used 2.00 cores on the download and managed 37.3 requests/s.
Keeping only the first five rounds as a sensitivity check gives +23.92%
on uploads and +26.24% on downloads for two half-sized queues. The
table includes all six. Spreading requests helped aggregate throughput,
with extra CPU per large reply. The experiment changes how many exit
processes do work and how many tunnels carry traffic. It cannot predict
the gain from another WebSocket inside a single exit or establish a
per-exit rate through a rotation.

##### Data sockets and receiver work

The [WebSocket comparison](http-load.md#does-another-websocket-help)
held the total in-flight allowance at 256 KiB across one, two or four
data sockets. With SHA-256 enabled, median download speeds were 679,
1,248 and 1,720 MiB/s across seven trials per configuration. Uploads
reached 744, 1,232 and 1,718 MiB/s. The [later full HTTP
experiment](http-tunnel-design.md#parallel-data-sockets) found larger
gains on a pinned exit than on a pair. Even four sockets fell short
of the 4,000 MiB/s download goal in this
transport test. The shipping tunnel still uses one control and one
data socket per exit with a temporary replacement during rotation.

##### One verifier per data socket on Graviton

On a 64-core c8g.16xlarge, the [transport test](http-load.md#does-another-websocket-help)
used one shared allowance of 1 MiB for all data sockets combined. Each
cell shows the median MiB/s of three 512 MiB transfers across loopback
with mTLS, byte checks and SHA-256 at the receiver.

| Direction and receiver | 1 socket | 2 sockets | 4 sockets | 8 sockets |
| --- | ---: | ---: | ---: | ---: |
| Upload inline | 855 | 1,124 | 2,436 | 4,879 |
| Upload shared verifier | 800 | 1,210 | 1,211 | 1,182 |
| Upload verifier per socket | 804 | 1,762 | 3,200 | 5,833 |
| Download inline | 850 | 1,089 | 2,365 | 4,723 |
| Download shared verifier | 671 | 1,205 | 1,195 | 1,186 |
| Download verifier per socket | 675 | 1,687 | 3,179 | 5,847 |

With one shared verifier the download rate flattened after two
sockets. Eight sockets crossed 4,000 MiB/s when verification ran
inline or in a task per socket. The complete experiment covered 192
transfers, including separate controls for the hash and allowance.
It excluded HTTP, Redis, group routing, rotation, recovery and the
other 19,999 exits. The [HTTP experiment](http-tunnel-design.md#parallel-data-sockets)
covers the extra work on a different host. Keep sizing deployments
using the single data socket that ships today.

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

We used two data sockets with a shared budget in the later HTTP
experiment. This transport benchmark leaves out HTTP, replay and rotation.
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

##### Checking the receiver comparison on Linux

The [Linux x86-64 run](https://github.com/andymac4182/agentuplink/actions/runs/50225033283)
at `0f224f20` verified 312 transfers of 512 MiB each. The socket-count
and ordered comparisons used the same executable (`6fcce94971ef`).
Each rate is the median of three trials with hybrid TLS 1.3, ML-DSA-65
mTLS, SHA-256 and byte validation. The total allowance was 1 MiB.

| One WebSocket | Upload MiB/s | Download MiB/s |
| --- | ---: | ---: |
| Inline | 623 | 667 |
| Shared task | 654 | 581 |
| One worker and collector | 549 | 464 |
| Two workers and collector | 838 | 798 |
| Four workers and collector | 831 | 791 |

The two-worker case improved on the shared task in all three trials
in each direction. In the separate socket-count comparison, keeping
one shared verifier and increasing the socket count from one to two,
four and eight gave 512, 860, 1,199 and 1,213 MiB/s on downloads.
Even the fastest median across all socket counts with the digest enabled
was only 1,262 MiB/s on downloads. The [full HTTP trial](#ordered-workers-on-the-full-http-path)
shows how much of the improvement survived routing and replay on a laptop.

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
