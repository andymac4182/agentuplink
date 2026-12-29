# HTTP proxy performance over a 200 ms tunnel

For the CloudFront demo choose **WebSocket**. For a direct deployment,
start with the same transport and measure a busy exit before choosing a
MASQUE mode. For [20,000 mostly idle exits](exit-fleets.md), one WebSocket relay
has loopback fleet evidence. For 20,000 exits rotating every five
minutes, a single owner has only [120 ms of preparation time per exit](exit-fleets.md#size-replacement-capacity-for-distant-exits)
on average. At 200 ms RTT, distribute sessions across multiple relays.
A single direct MASQUE listener
cannot hold that many exits. [Count listener slots](device-transports.md#size-a-direct-masque-listener)
when planning a cluster. The [transport guide](device-transports.md) explains when
HTTPS proxies, UDP reachability and the client certificate determine
which connections can be made.

## Which transport should I use?

**Use WebSocket through CloudFront.** On a direct laptop connection
with 200 ms round-trip delay, start with WebSocket and measure before
increasing concurrency. With 64 simultaneous 64 KiB POSTs it delivered
**209 verified replies/s**, versus **186/s** for HTTP/2 MASQUE and
**79/s** for HTTP/3 MASQUE. All 41,209 calls verified. WebSocket also
had the lowest p99 at that setting.

| Direct link, 64 KiB each way | WebSocket | MASQUE HTTP/2 | MASQUE HTTP/3 |
| --- | ---: | ---: | ---: |
| [64 in flight, 4 / 6 MiB TCP limits](#concurrency-after-the-renewal-change) | 209/s | 186/s | 79/s |
| p99 at 64 in flight | 426 ms | 3,047 ms | 1,285 ms |
| [240 in flight, 4 / 6 MiB TCP limits](#concurrency-after-the-renewal-change) | 186/s | 160/s | 96/s |
| [240 in flight, 64 / 64 MiB TCP limits](#repeating-the-64-mib-comparison) | 629/s | 894/s | UDP, outside this test |
| Full seconds at 1,000/s with both limits raised | 18 / 180 | 39 / 180 | — |

These are medians of three Linux runs per transport at the original
limits and six with both limits raised on `0dcfb6aa`. The final row
counts whole seconds. The simulator delayed
packets in both directions, including acknowledgements. The two TCP
limits are the send and receive ceilings. The 64 / 64 MiB comparison
sampled socket state separately. Neither transport sustained 1,000/s.
No test in this table used CloudFront.

* **Check failures alongside speed.** At 240 in flight with the original
  limits, WebSocket had 37 stream limits and HTTP/2 had 67 failures,
  including two uncertain POSTs. HTTP/3 completed those three runs but
  [lost a session](#release-results-with-the-renewal-change) in another
  trial at the same load. Check the destination before retrying a write.
* **Check a full rotation.** In single 335-second trials with 64 MiB
  ceilings, HTTP/2 averaged [1,026 and 1,089/s](#rotation-with-the-higher-ceilings-after-the-renewal-change)
  at 240 and 252 in flight. WebSocket averaged 512 and 502/s. With both
  exits busy on the Mac and TCP acknowledgements local, WebSocket was the
  only transport to average [1,000/s per exit](#two-busy-exits-after-the-renewal-change)
  at this size.
* **Check the link before increasing concurrency.** With 64 MiB ceilings
  on both ends HTTP/2 led by 42% across six trials. The first three
  were within 1% on median rate. Raising only the send ceiling
  produced the lowest rates. A 20 Mbit/s uplink
  can carry at most 38 replies/s of 64 KiB before overhead.
* **Distinguish control delay from data delay.** The exit now [renews
  busy streams sooner](#renewals-on-a-busy-http-exit) when its control
  writer drains. HTTP/3 data still [waited seconds](#when-the-first-data-frame-reached-the-exit)
  in a separate diagnostic. The renewal change did not demonstrate
  a consistent increase in end-to-end throughput.

### When TCP acknowledgements stay local

With 200 ms added at the application layer on the Mac, WebSocket
handled 32% more 64 KiB POSTs per second than HTTP/2 MASQUE and
2.39 times as many as HTTP/3 MASQUE. Small GETs were close. For
larger transfers at 16 in flight, all three fell far short of 1,000/s.
The Linux packet tests above are a better guide for a distant laptop.

| Request and reply | In flight | WebSocket | MASQUE HTTP/2 | MASQUE HTTP/3 |
| --- | ---: | ---: | ---: | ---: |
| [GET, 256 B reply](#small-gets-over-200-ms) | 232 | 1,097/s | 1,100/s | 1,061/s |
| [POST, 64 KiB each way](#64-kib-posts-over-200-ms) | 240 | 1,081/s | 816/s | 453/s |
| [POST, 1 MiB request](#1-mib-posts-on-bulk-64) | 16 | 25.15/s | 25.43/s | 24.58/s |
| [GET, 4 MiB reply](#4-mib-replies-on-bulk-64) | 16 | 12.76/s | 12.92/s | 12.50/s |

These are medians of three completed trials on macOS at 200 ms added
tunnel RTT, with no bandwidth cap. TCP acknowledgements stayed local.
The [335-second tests through rotation](#pinned-exit-after-the-renewal-change)
show how often each exit actually met the per-second target.
Use the [interactive comparison](https://agentuplink.dev/docs/production#direct-transports)
to check p99 latency and relay CPU. See [the matched application tests](#measurements-with-the-duplex-relay)
and [how the tests account for failed calls](#what-the-tests-measure).

* For [occasional or serial GETs](#occasional-and-back-to-back-requests),
  all three transports had nearly identical latency. The age of the
  authorization offer made the bigger difference.
* With [232 concurrent GETs](#small-gets-over-200-ms), WebSocket and
  HTTP/2 MASQUE came close to the 1,120/s starting limit. Compare p99
  and CPU per call when the load generator limits the rate.
* With [64 KiB POSTs](#64-kib-posts-over-200-ms), only WebSocket reached
  1,000/s at 200 ms. [Without the added delay](#64-kib-posts-on-loopback)
  it also handled more requests per second.
* For [large transfers](#choosing-a-profile-for-48-transfers), start with Bulk-64.
  Check transfer credit and the service's request timeout. No transport
  reached the [1,000/s bulk target](#what-changed-for-bulk-websocket-calls).
  WebSocket also [allocated fewer bytes](#allocation-costs-after-the-renewal-change)
  in a separate local profile.
* The [Linux packet tests](#packet-delay-on-linux) also delayed TCP
  acknowledgements. They exposed refused requests under pressure. The
  laptop's application-delay rates do not establish WAN capacity.
* On a [20 Mbit/s uplink](#how-a-20-mbits-exit-uplink-changes-the-result),
  the bodies alone limit throughput to about 38 replies of 64 KiB
  per second. Size the exit link for the response traffic.
* With [0.1% random packet loss](#when-the-link-loses-packets),
  MASQUE HTTP/2 had the highest median throughput for both small
  GETs and 64 KiB POSTs. The result depends on the link.

## What one round trip means

Consider a warm GET where the owning relay and the caller are close
together and the exit node is 100 ms away in each direction.

| Time | Ordinary opening | Reserved opening |
| --- | --- | --- |
| 0 ms | The owner sends OPEN. | The owner uses a slot from a prior authenticated OPENED. It sends OPEN, checks the fresh grant and can send the bounded request on the data connection. |
| 100 ms | The exit sends a challenge back. | The exit can dispatch once OPEN, the matching authorization confirmation, complete input and local policy all agree. |
| 200 ms | The owner can answer the challenge. | The response can reach the relay. |
| 300 ms | The exit can dispatch. | |
| 400 ms | The response can reach the relay. | |

These are ideal arrival times. They omit service time, queuing, body
transfer and the caller connection. Each request still needs a fresh
Redis authorization decision. No credentials or successful decisions are
cached for the next call. The first eligible call starts the exchange.
The owner has less than 500 ms after receiving an offer to use it.
An exit can stay connected all day and still need two round trips after
a quiet period. A missing, expired or retired offer leaves the ordinary
path available.
A failed operation never restarts automatically on another path.

The 64-stream profile supports complete, bodyless proxy GET and HEAD
requests. The matched `small-256` settings also allow a fixed POST of
1 byte through 64 KiB. The exit validates the declared and actual length
and waits for the end of input. Streaming uploads and a non-owning
ingress use ordinary opening. See [configuration and rollout](http-forwarding.md#long-distance-http-profiles)
and [the wire contract](protocol.md#reserved-http-openings).

## How much time does the opening save?

The same 256-byte GET used the original binaries (`8e2be35e`) and the
new ones (`33cf9fee`) with just `--http-open-reservations` enabled.
The HTTP/2 caller used the same WebSocket fixture, 200 ms added round
trip, eight warm-up calls and a 12-second timed step at each concurrency.
All 11,279 measured replies matched their origins.

| Calls in flight | Ordinary p50 | Reserved p50 | Ordinary requests/s | Reserved requests/s |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 409.9 ms | 205.2 ms | 2.44 | 4.83 |
| 16 | 406.0 ms | 204.9 ms | 38.91 | 76.22 |
| 48 | 404.0 ms | 202.9 ms | 112.21 | 228.80 |
| 64 | 407.0 ms | 203.5 ms | 151.65 | 306.55 |

Overlap saves about 200 ms. Even at that speed, 64 active calls can
supply only about 320 requests/s at 200 ms. A rate of 1,000/s requires at
least 200 in flight, plus headroom for service time and queueing.

## What the tests measure

A local HTTP/2 caller, a relay with a dedicated device listener, Redis,
two separately authenticated exits and synthetic HTTP origins ran on one
Apple M1 Pro laptop. A pinned test sent all timed requests to A while B
stayed connected. The group test let the relay select either exit.
The simulator added 100 ms in each direction to every exit connection,
including control, data and replacement connections. Caller, Redis and
origin links stayed on loopback. The macOS simulator used no bandwidth
cap or intentional packet loss. This setup excludes CloudFront, Envoy, Internet jitter,
physical upload speed and competition from other tenants.

The two simulators deliver the same nominal application delay but treat
transport acknowledgements differently. The TCP forwarder terminates
each TCP connection locally, so WebSocket and HTTP/2 see local TCP ACKs.
HTTP/2 credit updates still cross the delay. The UDP forwarder delays
QUIC packets including ACKs, so HTTP/3 sees the full round trip for
congestion control. Compare the clean loopback runs as well. The [Linux check](#packet-delay-on-linux) delays TCP and QUIC ACKs.
Measure the intended route between the laptop and AWS before sizing it.

Successful calls have valid status, response content and exit identity.
The driver reconciles those calls with the synthetic origins. A lost
reply after a possible write is an unknown outcome. Neither retries nor
warm-up calls contribute successes. Reported rates include drain time.

## Measurements with the duplex relay

All three transports used the same `0dcfb6aa` release binaries.
An HTTP/2 caller selected exit A by ID. Each transport ran first,
second and third once per workload. The [36-trial matrix](http-load.md#compare-websocket-with-masque)
covered 54 steps and verified all 1,051,810 replies. Nine more POST
runs with no artificial delay verified all 255,391.
Across the 63 steps, the origin recorded 1,307,201 requests.
Every trial had matching receipt, completion and verified reply
counts. Some missed the rate target.

Rates, latency percentiles and CPU time are medians of three trials
per transport. The counts combine all three. The [Linux packet
tests](#packet-delay-on-linux) show how much the result can change
when TCP acknowledgements cross the delay too.

### Small GETs over 200 ms

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 1,097 | 202 ms | 204 ms | 213 ms | 843 µs | 779 µs | 98,090 / 98,090 | 0 | 98,090 |
| MASQUE HTTP/2 | 1,100 | 202 ms | 206 ms | 221 ms | 1,329 µs | 847 µs | 99,654 / 99,654 | 0 | 99,654 |
| MASQUE HTTP/3 | 1,061 | 203 ms | 221 ms | 401 ms | 1,708 µs | 1,129 µs | 96,090 / 96,090 | 0 | 96,090 |

We allowed 232 concurrent GETs, starting at most 1,120/s for 30 seconds.
Each reply carried 256 bytes. WebSocket and HTTP/2 were within 0.3%
of each other at this cap. The relay used 58% more CPU per verified
call on HTTP/2 and 103% more on HTTP/3 than on WebSocket.

### Small GETs on loopback

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 5,184 | 5.3 ms | 9.3 ms | 13.8 ms | 560 µs | 405 µs | 312,342 / 312,342 | 0 | 312,342 |
| MASQUE HTTP/2 | 2,042 | 14.8 ms | 20.8 ms | 27.7 ms | 1,221 µs | 726 µs | 122,967 / 122,967 | 0 | 122,967 |
| MASQUE HTTP/3 | 1,643 | 18.4 ms | 25.7 ms | 32.6 ms | 1,568 µs | 963 µs | 100,512 / 100,512 | 0 | 100,512 |

With no injected delay the caller used 32 concurrent requests and at
most 10,000 starts/s for 20 seconds. All components ran on one laptop.

### 64 KiB POSTs over 200 ms

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 1,081 | 202 ms | 210 ms | 256 ms | 1,235 µs | 1,113 µs | 97,991 / 97,991 | 0 | 97,991 |
| MASQUE HTTP/2 | 816 | 276 ms | 326 ms | 391 ms | 2,312 µs | 1,354 µs | 74,991 / 74,991 | 0 | 74,991 |
| MASQUE HTTP/3 | 453 | 515 ms | 578 ms | 1,048 ms | 3,926 µs | 3,059 µs | 40,829 / 40,829 | 0 | 40,829 |

For this 30-second test, up to 240 requests were in flight at a
starting limit of 1,100/s. Each POST sent and received 64 KiB. All
213,811 replies were verified. Only WebSocket reached 1,000/s.

| Median of the three trial means | Caller to service | Upload | Service work | Reply ready to headers | Read reply body |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 103 ms | <1 ms | <1 ms | 101 ms | 0.85 ms |
| MASQUE HTTP/2 | 103 ms | <1 ms | <1 ms | 175 ms | 1.09 ms |
| MASQUE HTTP/3 | 231 ms | <1 ms | <1 ms | 319 ms | 2.67 ms |

The biggest difference for HTTP/2 was on the return leg before
headers reached the caller. HTTP/3 also took longer to reach the
service. This test includes the local delay proxies, framing, flow
control, queueing and scheduling. It cannot isolate the network
protocol's contribution to the wait.

### 64 KiB POSTs on loopback

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 2,833 | 10 ms | 17 ms | 22 ms | 948 µs | 702 µs | 174,504 / 174,504 | 0 | 174,504 |
| MASQUE HTTP/2 | 852 | 37 ms | 45 ms | 50 ms | 2,199 µs | 1,267 µs | 50,415 / 50,415 | 0 | 50,415 |
| MASQUE HTTP/3 | 501 | 62 ms | 75 ms | 92 ms | 4,071 µs | 2,908 µs | 30,472 / 30,472 | 0 | 30,472 |

The same 64 KiB POSTs used 32 concurrent calls and a 10,000/s start
limit for 20 seconds without simulated delay.

### 64 KiB POSTs on Bulk-64

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 37.47 | 420 ms | 434 ms | 449 ms | 1,487 µs | 1,250 µs | 1,376 / 1,376 | 0 | 1,376 |
| MASQUE HTTP/2 | 37.65 | 425 ms | 439 ms | 453 ms | 2,823 µs | 1,509 µs | 1,392 / 1,392 | 0 | 1,392 |
| MASQUE HTTP/3 | 36.07 | 425 ms | 447 ms | 844 ms | 5,336 µs | 4,086 µs | 1,338 / 1,338 | 0 | 1,338 |

The three Bulk-64 cases each ran for 12 seconds with up to 16
simultaneous calls at 200 ms. The 64 KiB POSTs used the ordinary
opening. The 240-call test above changes the profile and concurrency.

### 1 MiB POSTs on Bulk-64

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 25.15 | 631 ms | 642 ms | 649 ms | 4,079 µs | 4,062 µs | 928 / 928 | 0 | 928 |
| MASQUE HTTP/2 | 25.43 | 615 ms | 649 ms | 831 ms | 8,396 µs | 4,465 µs | 956 / 956 | 0 | 956 |
| MASQUE HTTP/3 | 24.58 | 614 ms | 901 ms | 1,056 ms | 15,691 µs | 13,454 µs | 914 / 914 | 0 | 914 |

The exit returned 256 bytes. Large requests required further
upload credit. All three median rates fell within 0.9 calls/s.

### 4 MiB replies on Bulk-64

| Transport | Verified/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call | Verified / attempted | Uncertain POSTs | Origin receipts |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 12.76 | 1,244 ms | 1,271 ms | 1,426 ms | 14,062 µs | 9,250 µs | 480 / 480 | 0 | 480 |
| MASQUE HTTP/2 | 12.92 | 1,232 ms | 1,261 ms | 1,296 ms | 27,375 µs | 11,500 µs | 480 / 480 | 0 | 480 |
| MASQUE HTTP/3 | 12.50 | 1,250 ms | 1,375 ms | 1,494 ms | 70,750 µs | 53,125 µs | 480 / 480 | 0 | 480 |

A 4 MiB reply needs multiple credit updates. The three median
rates were within 0.5 calls/s. The [bandwidth and credit needed
for 1,000/s](#what-changed-for-bulk-websocket-calls) exceed this
test profile.

### What changed when we switched only the relay?

We ran four pairs of delayed 64 KiB POST trials per transport. Each
pair used the same exit executable and test files. The two input
manifests differed only in the relay executable. The earlier relay
was `e2385339` and the new one was `e5a52278`. We ran the earlier
one first in rounds one and four and the new one first in rounds
two and three. The carrier starting each round also changed. This
reduces the chance of crediting the relay for a busier or quieter
laptop. All **539,142** replies matched their origin receipts and
the service finished all 539,142. No session rotated or recovered.

Every pair of numbers below shows **earlier / new** medians across
four runs. For the percentage we calculated the change within each
pair and then took the median of those four changes. Dividing the
two independently computed median rates gives a different estimate.

| Transport | Verified / attempted | Verified/s | Paired change | p99 ms | To service ms | Reply ready to headers ms | Relay CPU µs/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 261,643 / 261,643 | 1,082.0 / 1,084.5 | +0.2% | 230 / 221 | 103 / 102 | 101 / 101 | 1,231 / 1,225 |
| MASQUE HTTP/2 | 174,754 / 174,754 | 647.7 / 811.9 | +28.8% | 476 / 375 | 102 / 103 | 264 / 188 | 2,481 / 2,346 |
| MASQUE HTTP/3 | 102,745 / 102,745 | 399.0 / 454.3 | +13.7% | 1,028 / 965 | 119 / 173 | 473 / 344 | 4,085 / 4,080 |

* The WebSocket control stayed within 0.7% in every pair.
* HTTP/2 MASQUE improved by 18.0–30.0%. The service saw requests
  at about the same time. The wait for headers fell by 76 ms.
* HTTP/3 MASQUE improved by 10.4–14.6%. The return leg shortened
  by 129 ms, while reaching the service took 54 ms longer.

These 24 trials used the same `post` case as the direct matrix. Each
had 64 warm-ups, a 30-second measurement, four generators with 240
concurrent calls and up to 1,100 starts/s. The HTTP/2 caller selected
exit A. TCP acknowledgements stayed local and the two application
directions each had 100 ms delay. The two MASQUE modes gained in
all eight pairs. Neither reached 1,000/s in this experiment. See the
[blocking write test](#what-changed-when-the-relay-kept-reading) for
the condition addressed by the relay change. The comparisons with
[delayed TCP acknowledgements](#which-direction-slowed-down) use a
different network model.

## WebSocket and MASQUE on the same host

The caller kept HTTP/2 throughout these tests. The explicit modes used direct
device mTLS, TLS 1.3, ML-DSA-65 device certificates and hybrid key
exchange. Each round used the same pair of release binaries with the
exit's `masque` feature enabled. The order rotated between rounds. The
MASQUE listener accepts HTTP/2 over TCP and HTTP/3 over UDP, so the
HTTP/2 trial also has an idle UDP listener.

The earlier macOS comparison used runtime `a79957ed` and the test tools
at `3bf2de70`. The 36 trials included in the four-workload comparison
verified 969,540 replies against their origins. All the MASQUE trials
with 240 concurrent POSTs missed the 1,000/s threshold. A complete
comparison can include missed rate targets.

Two workloads required a second set of nine runs each. We kept the
original results separate and repeated all three transports in all
three positions with identical binaries and driver files.

* In the first 232-call GET set all 293,551 responses matched. In the
  second HTTP/3 trial the caller clock measured 30.31 s and the relay
  sampler measured 68.54 s. The [time check](http-load.md#compare-websocket-with-masque)
  rejected that trial even though all 30,859 requests completed.
* In the first 240-call POST set 182,381 of 182,465 requests completed.
  The second HTTP/3 trial ended after 24.52 s. It recovered its data
  connection and passed a follow-up probe. All 6,652 verified replies
  matched the origin and 84 calls never dispatched. We observed no
  drops in the delay queue. The release counters do not tell us why
  that connection was replaced. Keep this incident in mind alongside
  the successful repeats.

### Occasional and back-to-back requests

On an established tunnel with 200 ms added RTT and one active GET,
the time since the last request mattered more than the transport.
All three used the same release binaries (`a79957ed`).

| Transport | Warm p50 | Warm p95 | Occasional p50 | Occasional p95 |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 208.1 ms | 210.4 ms | 417.5 ms | 421.9 ms |
| MASQUE HTTP/2 | 208.6 ms | 213.1 ms | 416.8 ms | 428.5 ms |
| MASQUE HTTP/3 | 207.4 ms | 211.8 ms | 418.8 ms | 422.7 ms |

In the warm test each run excluded six initial requests and measured
28 back-to-back calls. All 252 across nine trials used early DATA. In
one 15-second trial per transport we sent a single GET every second,
with no warm-up. All 45 used the ordinary opening. The owner has less
than 500 ms to use an offer, so it can expire between occasional calls.
All 297 replies matched. The timings exclude setup and fallback.

### Starting a new connection

When both exits started together, how long did it take to see the first
data connection begin? The six fresh stacks per transport in the
delayed GET and POST comparisons below gave these times.

| Carrier | From first control start to first data start, median | Range |
| --- | ---: | ---: |
| WebSocket | 649 ms | 647–653 ms |
| MASQUE HTTP/2 | 854 ms | 825–871 ms |
| MASQUE HTTP/3 | 1,237 ms | 1,234–1,243 ms |

The delay fixture recorded four paths in each trial. The control
connections began within 7 ms of one another. The third entry in
`socketStartMs` marks the first data path. The forwarder sees TCP
connections at local setup and QUIC paths at the first datagram.
The data connection still has to authenticate and attach. These times
exclude retries and automatic fallback. The caller measurements below
start after the connections are ready.

### At 232 concurrent calls

With the [larger carrier windows](device-transports.md#credit-for-busy-exits)
and revised codec in `a79957ed`, each 30-second round allowed up to
1,120 starts/s. These results show how closely each carrier followed
that pace. Faster traffic could expose other limits. The exit received
early DATA on 294,968 of the 294,970 requests. All nine runs exceeded
the 99% floor. All 294,970 replies matched the origins.

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 1,104 | 202 ms | 204 ms | 213 ms | 836 µs | 776 µs |
| MASQUE HTTP/2 | 1,102 | 202 ms | 209 ms | 223 ms | 1,354 µs | 887 µs |
| MASQUE HTTP/3 | 1,049 | 203 ms | 236 ms | 411 ms | 1,734 µs | 1,184 µs |

**All three transports averaged over 1,000/s in every repeat.**
The WebSocket and HTTP/2 medians were within 1% of each other.
HTTP/2 needed 62% more relay CPU per call. HTTP/3 used about twice
the relay CPU and handled 5% fewer calls per second at the median.
Its median p99 was 411 ms, compared with 213 ms on WebSocket.

For the slowest 5% of calls, the median across runs of the mean wait
to reach the origin was 107 ms for WebSocket, 106 ms for HTTP/2 and
212 ms for HTTP/3. Returning the response headers took another 103,
112 and 151 ms respectively. The synthetic origin spent less than
1 ms handling the request. The extra wait on HTTP/3 was mostly on the
way to the service.

The whole computer was 58.5%, 73.3% and 79.6% busy at the median. The worst
delay above the simulator's 100 ms per direction reached 56, 72 and
226 ms respectively. These peaks include setup and warm-up. None of the
simulators filled a queue or recorded a drop. We cannot isolate QUIC
behavior from host scheduling and the cost of forwarding datagrams in
this experiment.

A request does not get its own QUIC stream. Each MASQUE connection
carries many calls in order through a single reliable CONNECT stream
with capsule framing and a pair of local UDP sockets. There is no extra
remote service. WebSocket carries tunnel frames directly. The choice of
carrier does not change authorization, stream ordering or the number
of application round trips.

### At 240 concurrent POSTs

Sending and returning 64 KiB put more pressure on the tunnel. Each
30-second run used `small-256`, 64 warm-ups, four HTTP/2 workers and a
ceiling of 1,100 starts/s. The synthetic origins confirmed all
191,735 calls. All of them used early DATA. WebSocket cleared 1,000/s
in all three trials. Neither MASQUE transport reached that rate in any
trial.

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 1,076 | 203 ms | 214 ms | 236 ms | 1,241 µs | 1,104 µs |
| MASQUE HTTP/2 | 643 | 365 ms | 422 ms | 448 ms | 2,427 µs | 1,495 µs |
| MASQUE HTTP/3 | 386 | 604 ms | 682 ms | 1,208 ms | 4,176 µs | 3,311 µs |

At 1,000/s, each direction alone needs at least 524 Mbit/s for the
bodies. Check the exit’s upload speed as well as its download speed.

The biggest gap came between the origin having a reply ready and the
caller receiving the response headers. The median of the three run averages
was 101 ms over WebSocket, 267 ms over MASQUE HTTP/2 and 493 ms over
MASQUE HTTP/3. Reaching the origin took 103, 102 and 121 ms respectively.
The origin itself took less than 1 ms. The return interval includes
queueing and transport. It does not isolate either one.

### Why the carrier window matters

The first high-concurrency comparison (`6e2f574d`) had a 256 KiB outer
stream window for both MASQUE modes. All 223,866 measured requests
passed content and origin checks. The rate check missed on both
MASQUE transports in all three rounds.

| Transport before larger carrier windows | Requests/s | p50 | p95 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 1,101 | 202 ms | 205 ms | 851 µs | 788 µs |
| MASQUE HTTP/2 | 633 | 356 ms | 401 ms | 1,175 µs | 701 µs |
| MASQUE HTTP/3 | 732 | 295 ms | 344 ms | 1,519 µs | 947 µs |

The data carrier has one reliable CONNECT stream. The control carrier
has another. Each carries many logical HTTP exchanges. At 200 ms, even
a fully utilized 256 KiB credit window only circulates about 1.25 MiB/s.
The 256-byte bodies are a small part of what travels over the connections.
OPEN, authorization, HTTP headers, acknowledgements and stream retirement
also consume credit. Raising only the inner HTTP window leaves this limit
in place.

Unless a test states otherwise, the comparison tables show the median
of three per-run values for each transport. The [timed comparison](http-load.md#compare-websocket-with-masque)
uses 232 in flight, 64 warm-ups, 30 seconds at up to 1,120 starts/s and
four generator workers. CPU is process CPU time divided by valid calls.
It excludes the simulator, caller, origins and Redis. The TCP forwarder
delays bytes in batches. The UDP forwarder handles individual datagrams.
It counts its own drops but cannot see kernel loss or QUIC retransmission.
These tests do not predict which transport would fare better on a lossy
wireless connection.

### Clean loopback

With `a79957ed` and no delay forwarders the throughput gap was larger.
Each transport ran three times. With one call in flight,
each run measured 1,024 replies after 32 warm-ups. All 9,216 passed.
For throughput, three HTTP/2 workers kept up to 32 calls in flight,
with 64 warm-ups, a 10,000/s start ceiling and 20 seconds per trial.
All 474,472 replies matched the origins.

| Transport | Serial p50 | 32 in flight, valid requests/s | Loaded p95 | Loaded p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 0.928 ms | 4,808 | 10.3 ms | 14.2 ms | 592 µs | 423 µs |
| MASQUE HTTP/2 | 1.082 ms | 1,714 | 24.1 ms | 29.4 ms | 1,295 µs | 833 µs |
| MASQUE HTTP/3 | 1.179 ms | 1,454 | 28.1 ms | 35.3 ms | 1,631 µs | 1,071 µs |

At the median WebSocket handled 2.80 times as many requests per second
as MASQUE HTTP/2 and 3.31 times as many as MASQUE HTTP/3. It led in all
three rounds. The slowest WebSocket run delivered 4,463/s. The fastest
HTTP/2 and HTTP/3 MASQUE runs reached 1,745/s and 1,473/s respectively.
Median CPU use across the whole computer was 98%, 81% and 83% in the
same transport order. These are results for the entire fixture, including
caller and services. A relay on a dedicated machine can behave differently.

### Clean loopback with 64 KiB POSTs

For the same 32-way loopback test we changed the request and reply
to 64 KiB each. All 243,440 responses matched their origins. The
`small-256` profile remained in effect. No delay forwarder ran.

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 2,814 | 11 ms | 17 ms | 22 ms | 947 µs | 701 µs |
| MASQUE HTTP/2 | 711 | 44 ms | 50 ms | 59 ms | 2,173 µs | 1,297 µs |
| MASQUE HTTP/3 | 454 | 70 ms | 82 ms | 89 ms | 3,971 µs | 2,932 µs |

WebSocket delivered 4.0 times the POST rate of MASQUE HTTP/2
and 6.2 times that of MASQUE HTTP/3. Host utilization was
96%, 56% and 68% respectively. The gap persisted without the delay
simulators. The [200 ms comparison](#at-240-concurrent-posts) offered
a different rate and more concurrency, so subtracting its results
would not measure the cost of the simulators.

## Packet delay on Linux

To repeat the packet tests on a laptop or Linux server, use the
[isolated Docker fixture](http-load.md#delay-packets-and-acknowledgements-in-docker).
Its plans reproduce the recorded trial arguments. Rates depend on the
host, kernel, VM clock and scheduling.

We repeated the direct comparison on the same laptop in a Linux
5.10.104 ARM64 VM with five virtual CPUs and 4 GiB of RAM. The
standalone owner, two exits, HTTP/2 caller, Redis and both HTTP origins
shared a disposable container with no external network. Unless labelled
otherwise, all three transports used the same `52b80413` release build. Redis used mTLS
and `appendfsync always` on RAM-backed temporary storage. This test
provides no disk durability evidence.

Only TCP or UDP packets to or from the relay's device port saw
`netem` delay. The caller, Redis, origins and the local MASQUE UDP
sockets were outside the filter. We disabled the application delay
fixture to avoid adding delay twice. The [loss comparison](#when-the-link-loses-packets) injected
0.1% random drops in half its trials. The other Linux runs had no
configured loss. Only the [access link test](#how-a-20-mbits-exit-uplink-changes-the-result)
limited the rate. Changes in CPU, OS, storage and scheduling prevent
isolating the cost of delayed ACKs by subtracting one host's result
from another.

### Sender queue stress test

The first experiment delayed packets as they **left** the sender,
including transport acknowledgements. The [Linux netem manual](https://man7.org/linux/man-pages/man8/tc-netem.8.html#LIMITATIONS)
explains how TCP Small Queues can distort the result in that position.
Use this test to see what happens when queues back up. Use a real
network or receiver-side delay for TCP capacity planning.

The sustained run's median one-byte echo took 212.3 ms over TCP and
211.2 ms over UDP. The undelayed controls took less than 0.1 ms. In
a separate serial test on an established tunnel, all 48 GETs used
early DATA and matched their receipts. Median call time was 214.4 ms
for WebSocket, 215.0 ms for MASQUE HTTP/2 and 213.9 ms for HTTP/3.
Each mode got six warm-ups and 16 measured GETs.

The same high concurrency as the macOS trials produced different
results. Each transport occupied each position once across three
rounds. Counts below exclude warm-up. A rate is shown only for a
complete run in which every measured reply matched the origin.
Where a run failed, read the totals as counts of attempted calls.
An early stop means the runs had different durations.

| Tunnel | 232 concurrent GETs, valid / attempted | Complete GET rates, calls/s | 240 concurrent 64 KiB POSTs, valid / attempted | Complete POST rates, calls/s |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 87,316 / 87,348 | 949 | 2,163 / 2,697 | None |
| MASQUE HTTP/2 | 58,184 / 58,184 | 984, 942 | 3,919 / 4,622 | None |
| MASQUE HTTP/3 | 48,204 / 48,301 | 841, 740 | 6,018 / 6,018 | 65, 39, 71 |

* One HTTP/2 GET round failed during warm-up and contributed no timed
  calls. One HTTP/3 GET round ended after 453 attempts. Two WebSocket
  GET rounds had errors. All 193,704 successful GETs had receipts.
  Of 129 timed failures, 122 returned `DEVICE_REJECTED` and seven
  returned another pre-dispatch error.
* The six TCP POST rounds hit `RESOURCE_EXHAUSTED` and stopped early.
  All 12,100 successful POSTs across the three transports had receipts.
  The remaining 1,237 were refused before dispatch. There were no
  unknown writes and no aborted origin requests.
* The kernel reported 68, 572 and 21 UDP receive-buffer errors in the
  HTTP/3 POST rounds. Those rates include the effects of lost packets.
  The delay queue itself reported no drops in the GET or POST trials.
  Counters include setup, warm-up and teardown in the container. A
  retransmission count alone cannot identify the affected connection.

### Sender queue results for Bulk-64

At 16 concurrent calls, all 5,746 replies matched. We kept the slow
rounds, including HTTP/3 runs that incurred UDP receive-buffer errors.
The three tested profiles used separate fresh sessions per round. Rates
are the medians of three runs in calls per second.

| Tunnel | 64 KiB each way | 1 MiB upload | 4 MiB reply |
| --- | ---: | ---: | ---: |
| WebSocket | 36.14 | 11.82 | 3.33 |
| MASQUE HTTP/2 | 36.24 | 13.76 | 1.63 |
| MASQUE HTTP/3 | 35.58 | 9.76 | 2.35 |

The two TCP transports traded places between uploads and downloads.
On 4 MiB replies, the median of the three p99 latencies rose from
5.10 s on WebSocket to 10.05 s over HTTP/2 MASQUE and 6.96 s over
HTTP/3. Linux recorded 44, zero and 117 UDP receive-buffer errors in
the HTTP/3 bulk rounds. Each counter spans all three payloads, so
we cannot assign a drop to a particular transfer.

### Receiver-side delay at moderate load

We moved the same 100 ms queue onto the receive path. A filter on
loopback ingress redirected only device traffic through a private
virtual Ethernet pair. Both interfaces used an MTU of 65,535 and
neither had an IPv4 address. The private queue held at most 16,384
packets. The median TCP and UDP echo round trips were 208.9 and
210.0 ms. The undelayed controls were under 0.1 ms at the median.

A separate serial check with six warm-ups and 16 GETs per transport
returned all 48 replies. Median times were 213.5 ms for WebSocket,
214.8 ms for HTTP/2 and 212.4 ms for HTTP/3. Then each carrier ran
three 18-second rounds per workload, with 12 warm-ups and four workers.
The GET limit was 280 starts/s and the POST limit was 100 starts/s.

| Tunnel | 48 concurrent GETs, valid / attempted | GET rates from complete rounds, calls/s | 16 concurrent 64 KiB POSTs, valid / attempted | POST rates, calls/s |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 12,368 / 12,369 | 227.6, 225.8 | 4,187 / 4,187 | 76.4, 76.8, 76.8 |
| MASQUE HTTP/2 | 12,419 / 12,419 | 227.5, 227.3, 227.4 | 4,172 / 4,172 | 76.7, 76.2, 76.4 |
| MASQUE HTTP/3 | 11,604 / 11,606 | 221.1, 215.0 | 3,316 / 3,316 | 49.1, 62.0, 69.9 |

Every success had an origin receipt. Two GETs returned `DEVICE_REJECTED`
and one returned `NOT_DISPATCHED`. No POST had an unknown outcome.
The rate ranges overlap for WebSocket and HTTP/2 at this load.
HTTP/3 showed more variability. Its POST p99 ranged from 408 to
1,669 ms. The last HTTP/3 POST run recorded 63 UDP receive-buffer
errors. The kernel delay queue dropped zero packets in these rounds.

These are descriptive rates for complete exchanges. The VM's wall
clock also moved relative to the monotonic clock. An independent
observer sampled about every 8 ms, recording backward samples and
changes above 2 ms across the whole invocation, including setup.
Seven GET and four POST invocations saw a change. The stricter
comparison flag excludes any such invocation as well as any kernel
drops. This leaves too few matched rounds to rank the carriers on
a stable Linux clock.

We also compared four concurrent transfers using Bulk-64 on the same
receive path. Each of three rounds allowed up to 1,200 starts/s for
12 seconds per payload with three generator workers and eight warm-ups.
All 1,844 replies matched their receipts, with no unknown POST outcomes.

| Transport | 64 KiB each way, calls/s | 1 MiB uploads/s | 4 MiB replies/s |
| --- | ---: | ---: | ---: |
| WebSocket | 8.22 | 6.16 | 2.75 |
| MASQUE HTTP/2 | 9.17 | 6.12 | 2.74 |
| MASQUE HTTP/3 | 8.14 | 5.27 | 1.60 |

These are medians of completed trials. VM clock changes and zero,
39 and 866 UDP receive-buffer errors across the three HTTP/3 rounds
limit the comparison. The error counts cover the whole trial and
include transport traffic for all three sizes. Do not count them as
failed HTTP requests.

### Why calls failed under pressure

Two local diagnostic builds added counters to `52b80413`. They preserved
the device's time checks, the terminal proofs and the rejection path.
The following measurements explain individual incidents. The builds
have extra instrumentation and the driver can stop early on errors.

* **Exit journal full.** With 240 simultaneous 64 KiB POSTs and
  receive-side delay, the first WebSocket refusal found 512 entries
  using 823,544 bytes. Only 164 streams were active. 284 cleanup
  messages still awaited a proof or barrier. With HTTP/2 MASQUE the
  same limit was reached with 118 active and 313 awaiting cleanup.
  The limiting resource was the entry count. The [release notice](protocol.md#http-exit-capacity-feedback)
  now lets matching peers pace new work using the exit's actual progress.
* **TCP buffering.** The VM's [automatic TCP ceilings](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html)
  were 4 MiB for sending and 6 MiB for receiving. At 200 ms, moving
  1,000 bodies of 64 KiB per second needs 12.5 MiB in flight in each
  direction before overhead. We raised both automatic limits to 64 MiB
  inside a disposable network namespace. Observed queued data reached
  about 15 MiB. The host settings were unchanged. A higher ceiling
  increases possible memory use per socket. Plan for competing
  connections before changing it on a real system.
* **Clock correction.** In one 232-way WebSocket GET run the observer
  measured a 38.9 ms backward adjustment. The exit saw its clock
  move back 24.2 ms between samples. Eighteen of 512 offers were now
  from the future. The exit counted 37 missing offers and rejected
  37 openings. Eight streams were interrupted and ten other calls
  did not dispatch. All 29,986 successes matched the origin. A
  different diagnostic run had 38 more origin receipts than confirmed
  replies on HTTP/2. The relay never automatically retried a call.
  Monitor clock discipline when using this profile. The exit requires
  both clocks to validate the offer, including after host suspension.

| Instrumented POST | TCP maximum send / receive | Verified / attempted | Verified/s | Observed refusal |
| --- | ---: | ---: | ---: | --- |
| WebSocket | 4 / 6 MiB | 644 / 794 | 149.8 | 150 full journal |
| WebSocket | 64 / 64 MiB | 23,911 / 23,944 | 788.8 | 33 expired authorization windows |
| MASQUE HTTP/2 | 4 / 6 MiB | 4,125 / 4,171 | 127.0 | 46 full journal |
| MASQUE HTTP/2 | 64 / 64 MiB | 25,648 / 25,648 | 848.5 | None |

Each row is one trial. All successful POSTs had receipts, with no
unknown POST outcomes. The 64 MiB HTTP/2 trial also saw a VM clock
adjustment. These observations support testing socket ceilings on
the intended network. They do not establish a throughput guarantee.

### What changed after the exit reported free slots?

Starting at `add9e6d6`, matching `small-256` peers use
[exit capacity feedback](protocol.md#http-exit-capacity-feedback).
The owner counts unfinished cleanup until the exit confirms that it
has freed the slot. The relay can then send more work. At the limit it
holds new proxy calls briefly before allocating an ID and prefers a
ready sibling when routing to a group. There are still 256 active slots,
512 retained slots and two steady sockets per exit.

We repeated the receiver-side test with the uninstrumented release
binaries. Each row below covers three rounds of up to 30 seconds,
with 64 warm-ups, four workers and one busy exit. Each carrier took
each position in the running order once. A partial round can have a
high rate despite failing requests. The table counts those calls and
shows rates only for complete rounds with matching replies and receipts.

We used the original 4 MiB send and 6 MiB receive ceilings, keeping
up to 232 GETs or 240 POSTs in flight. POST bodies and replies were
64 KiB each. GETs returned 256 bytes.

| Tunnel | Verified GETs / attempted | Complete GETs/s | Verified POSTs / attempted | Complete POSTs/s |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 91,751 / 91,758 | 1,029.0, 1,011.7 | 15,782 / 15,852 | None |
| MASQUE HTTP/2 | 90,865 / 90,865 | 968.7, 1,025.1, 1,013.6 | 7,918 / 8,137 | 62.7, 134.6 |
| MASQUE HTTP/3 | 79,321 / 79,391 | 857.2 | 7,169 / 7,175 | 82.2 |

HTTP/2 completed every GET. WebSocket missed seven in its last
round and HTTP/3 missed 70 across two rounds. There were 75 exit
rejections and two other calls that never dispatched. The clock
observer flagged 17 of the 18 invocations, including setup. The only
unflagged run was the last HTTP/2 GET round. Interpret these rates as
observed behavior under pressure.

None of the six TCP POST rounds reported a full exit journal. Callers
still hit the admission deadline. WebSocket logged 10,857 waits at the journal
limit and 70 `STREAM_LIMIT` responses. HTTP/2 logged 2,485 waits across
three rounds. All 219 refusals came in a round that stopped early. Waits count repeated
checks. One request can wait more than once. Across the three
WebSocket rounds the exit released 15,491 slots in 707 batches during
measurement. Cleanup can finish after the measurement stops.

The first two HTTP/3 POST rounds recorded nine and 211 kernel UDP
receive errors. Four POSTs were interrupted and two were rejected.
The synthetic origins recorded exactly 30,869 receipts for 30,869
successful POSTs across all carriers. The caller still had four
unknown outcomes. A real caller cannot use the fixture's later receipt
count to decide to retry a write.

### Raising the TCP ceilings in the test container

We then repeated both TCP transports with the 64 MiB automatic send
and receive ceilings in the private network namespace. We kept the
default buffer sizes and all application budgets unchanged. The
other trial settings matched the previous table. Neither protocol
received a fixed allocation of 64 MiB. The OS still chose the sizes.

| Tunnel | Verified GETs / attempted | Complete GETs/s | Verified POSTs / attempted | Complete POSTs/s |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 58,014 / 58,407 | 932.6 | 69,782 / 69,849 | 556.5 |
| MASQUE HTTP/2 | 91,931 / 91,931 | 1,002.4, 1,021.1, 1,019.9 | 79,883 / 79,931 | 830.6 |

The higher limits had the largest effect on the 64 KiB POSTs.

* WebSocket completed its third round at 557/s with a 911 ms p99.
  Its first two rounds achieved 802 and 949 verified replies/s but
  failed 56 and 11 calls respectively. Thirteen writes had unknown
  outcomes.
* HTTP/2 MASQUE completed the first round at 831/s with a 564 ms
  p99. Its other rounds reached 886 and 922 verified replies/s but
  failed 44 and four calls. None had an unknown outcome.
* None of the six POST rounds returned `STREAM_LIMIT`. The owner
  counted five waits for journal capacity across them. The origins
  confirmed exactly 149,665 successful calls. There were 115 failures.
  These include 92 rejections, ten other calls that did not dispatch
  and 13 interrupted writes.

The second WebSocket GET run stopped after 669 attempts in 1.65 s.
The observer recorded a 95.6 ms backward clock correction during that
invocation. Eleven of 12 invocations recorded clock changes, including
all six POST runs. There is too little evidence here to rank the two
transports by their peak rates. At long RTT, check socket memory limits,
clock stability and service time before choosing a transport. Repeat
on the intended link and reserve memory for other tenants.

### Increasing the load gradually

We restored the default TCP ceilings and kept the receiver-side delay.
For each transport and payload we started a fresh stack and increased
concurrency in four steps, keeping the exit sessions in place.
Each step used eight warm-ups and four generator workers. GETs ran for
15 seconds at up to 1,120 starts/s. POSTs ran for 12 seconds at up to
1,100 starts/s. Each cell shows **verified calls/s and p99 latency** for
one step. Use a full rotation to check sustained throughput.

| Workload | In flight | WebSocket | MASQUE HTTP/2 | MASQUE HTTP/3 |
| --- | ---: | ---: | ---: | ---: |
| GET | 32 | 144.7 / 615 ms | 149.2 / 435 ms | 150.0 / 411 ms |
| GET | 96 | 405.0 / 591 ms | 454.1 / 380 ms | 449.9 / 290 ms |
| GET | 176 | 775.7 / 617 ms | 819.0 / 376 ms | 694.4 / 380 ms |
| GET | 248 | 1,044.8 / 329 ms | 1,071.2 / 270 ms | 981.2 / 370 ms |
| POST | 16 | 75.1 / 426 ms | 75.4 / 488 ms | 65.6 / 778 ms |
| POST | 32 | 148.4 / 422 ms | 150.2 / 436 ms | 81.8 / 518 ms |
| POST | 64 | 209.9 / 416 ms | 180.8 / 1,597 ms | 97.2 / 945 ms |
| POST | 128 | 174.2 / 2,193 ms | 177.8 / 2,513 ms | 70.9 / 2,204 ms |

All 108,674 GETs matched. No GET waited on full journal capacity.
At 248 simultaneous requests, p50 was 205 ms on WebSocket, 206 ms on
HTTP/2 MASQUE and 211 ms on HTTP/3 MASQUE. The two TCP transports both cleared 1,000/s
during that step. The HTTP/3 trial finished just under the target.
The VM clock observer flagged both TCP trials.

All 18,718 POSTs matched, with no full-journal waits, unknown writes
or kernel UDP receive errors. The fastest POST step for all three modes
used 64 calls in flight. Doubling to 128 hurt throughput and raised
p99 above two seconds everywhere. At 32 in flight WebSocket and HTTP/2
delivered about 150 POSTs/s with p99 under 450 ms. For this load,
32 is a useful place to start a POST test on the default VM. Check
the service's latency budget before raising concurrency.

At 248 GETs in flight the five-vCPU VM was 63–67% busy. At 64 POSTs
in flight it was about 17% busy on each transport. Relay CPU time per
verified POST was 1.65 ms on WebSocket, 2.28 ms on HTTP/2 MASQUE and
4.79 ms on HTTP/3 MASQUE. A low VM average still allows a single worker
to be saturated. The delay and buffer tests above show why total CPU
alone cannot identify the limit.

The clock observer flagged all three POST runs. A single ramp cannot
separate the effects of concurrency, earlier TCP growth and host
scheduling. The eight warm-ups at each step were excluded, and each
step counted the final drain in elapsed time.

### Does HTTP/3 need more UDP receive space?

A separate test build changed the requested kernel UDP receive buffer
on the large-profile QUIC endpoints only. It left the local UDP service,
TCP sockets, QUIC flow control and host limits unchanged. The default
Linux socket reported 208 KiB. A probe socket requesting 4 MiB under
the same kernel limits reported 416 KiB. These are [Linux socket API
readings](https://man7.org/linux/man-pages/man7/socket.7.html), which
include kernel bookkeeping. The trial did not get 4 MiB of usable space.

Each pair of tests used the same workloads in the same order. We ran
the release first in rounds one and three, then the experiment first
in round two. The high-load POSTs used 240 workers, the lighter POSTs
used 16. The four-worker Bulk-64 test included three different body
sizes. Kernel counts include the entire private namespace per trial.

| Case | Release replies / attempts | Experiment replies / attempts | Release UDP receive errors | Experiment UDP receive errors |
| --- | ---: | ---: | ---: | ---: |
| 240 POSTs in flight | 6,962 / 6,966 | 7,523 / 7,724 | 505 | 4 |
| 16 POSTs in flight | 3,232 / 3,232 | 3,849 / 3,849 | 0 | 0 |
| 4 transfers in flight | 553 / 553 | 560 / 560 | 531 | 168 |

At 16 in flight, median verified throughput increased from 56.7 to
70.2 POSTs/s. Neither set had a kernel receive error at this load.
The 1 MiB upload medians were 4.67 and 4.68/s. The 4 MiB reply
medians were 1.84 and 2.02/s, with overlapping ranges.

Under high load, the second experimental run lost a session. The
caller confirmed 2,408 replies, recorded one rejection, 195 interrupted
POSTs and five caller HTTP/2 errors. The origin had 2,413 receipts.
**All 200 uncertain writes remain unknown to the caller.** The kernel
recorded four receive errors. A trial with 330 receive errors returned
all 2,866 responses. These counters cannot attribute the disconnect,
and the VM clock shifted in 17 of the 18 trials. We kept the existing
socket defaults.

### Why a busy exit could lose its entire session

With a slow, full data connection the relay can receive the final response,
acknowledge it on data and publish its retirement proof on control. The
proof can arrive first. If the response ACK is still absent five seconds
later, the exit closes the session. The caller cannot safely repeat a
write that might have reached the origin.

A local diagnostic build of `add9e6d6` recorded the proof-expiry
reason and the outstanding counts at that instant. Each trial used
receiver-side packet delay, the default Linux socket limits, 240 concurrent
64 KiB two-way POSTs and 64 warm-ups. The generator offered 1,100/s.
The runs were scheduled for 75, 65, 60, 85 and 90 seconds respectively.
Some ended early. These are failure reproductions, not a speed ranking.

| Trial | Verified / attempted | Writes with unknown outcome | Origin receipts | Response frames awaiting ACK at expiry | Proofs waiting / streams retained |
| --- | ---: | ---: | ---: | ---: | ---: |
| MASQUE HTTP/3 | 3,064 / 3,316 | 240 | 3,069 | 5 | 218 / 458 |
| MASQUE HTTP/2 | 6,817 / 7,078 | 241 | 6,817 | 5 | 234 / 474 |
| WebSocket | 10,710 / 10,842 | 0 | 10,710 | — | — |
| MASQUE HTTP/2 | 13,422 / 13,422 | 0 | 13,422 | — | — |
| MASQUE HTTP/3 | 5,791 / 6,126 | 221 | 5,795 | 4 | 227 / 455 |

All three lost sessions ended at the same proof check. The affected
streams still held 65,764, 65,764 and 65,569 bytes of replay respectively.
None had deferred application output or queued controls on the active
exit carrier. Nine more writes reached the origins than the callers could
verify. This identifies the immediate reason for the three closures.
It does not identify where each ACK waited or prove the earlier UDP
experiment had the same cause.

### Cost of waiting for the last ACK

Previously the exit cloned outstanding proofs and rechecked them on
unrelated stream events. Starting at `c5e0bf41` it borrows the entries
and skips constructing a predictable validation error only while the
original convergence check still allows waiting. Contradictions and
expiry go through the full checks. Validation still precedes expiry
and no retry extends the deadline.

The diagnostic counters below cover matched 30-second POST plans on
the same isolated link. They include warm-up, stop at the last group
of 2,048 sweeps and count only the background recheck, excluding first
receipt and final removal. The rows have different amounts of work.
Elapsed time per sweep includes scheduling delays.

| Transport | Full checks before / after | Retained entries visited before / after | Mean µs per sweep before / after |
| --- | ---: | ---: | ---: |
| WebSocket | 3,007,338 / 3,563 | 11,456,490 / 9,909,345 | 15.61 / 11.48 |
| MASQUE HTTP/2 | 1,780,696 / 1,301 | 7,098,293 / 4,110,239 | 15.47 / 9.63 |
| MASQUE HTTP/3 | 247,277 / 589 | 268,784 / 78,980 | 2.98 / 1.53 |

All 5,453 full rechecks on the changed build converged. Both HTTP/2
runs ended early. The first lost its session with 240 unknown writes.
The second returned 137 pre-dispatch refusals. WebSocket returned 20
such refusals on the second build. Reducing repeated validation alone
did not ensure reliable delivery or higher throughput.

### Sending a second copy of the last ACK

On `9ef8a154` a negotiated `small-256` session can send the final
response acknowledgement on control with the stream's retirement
proof. The regular data ACK still goes out. The exit checks the stream,
generation, sequence and byte count before it releases replay. The same
writer barriers and five-second deadline still apply. This never
acknowledges a service side effect. See [the protocol](protocol.md#final-http-response-acknowledgement)
and [the six-second hold test](http-load.md#hold-the-final-data-acknowledgement).

We repeated the five diagnostic trials in the same order. The last ACK
arrived first on control in 18,830 of 22,784 observations (83%). This
counter includes warm-ups and stops at the last block of 256 per
process. The other columns exclude warm-ups and count the whole trial.

| Trial | Verified / attempted | Writes with unknown outcome | Origin receipts | Control first / observed | Stream limit |
| --- | ---: | ---: | ---: | ---: | ---: |
| MASQUE HTTP/3 | 4,969 / 4,991 | 22 | 4,969 | 3,714 / 4,864 | 0 |
| MASQUE HTTP/2 | 1,344 / 1,651 | 102 | 1,344 | 1,191 / 1,280 | 0 |
| WebSocket | 10,735 / 10,770 | 0 | 10,735 | 9,668 / 10,752 | 35 |
| MASQUE HTTP/2 | 651 / 856 | 0 | 651 | 423 / 512 | 205 |
| MASQUE HTTP/3 | 5,511 / 5,511 | 0 | 5,511 | 3,834 / 5,376 | 0 |

None of these trials recorded the earlier proof expiry. Across 23,779
attempts there were 23,210 verified replies, 240 pre-dispatch capacity
refusals, 205 exit rejections and 124 uncertain writes. The origins saw
23,210 requests. Matching aggregate counts do not resolve an individual
caller's uncertainty. No write was retried.

Both HTTP/2 trials stopped early. In the first, the observer measured
a 161 ms backward clock step, the exit detected time moving backwards
and 205 reservations failed the authorization deadline check. The
second exhausted the admission wait. Each trial, including the runs
on the other transports, recorded a clock change. The first HTTP/3 run
also recorded 370 UDP receive errors. The counters cannot explain every
interruption. Use the release runs below for throughput and keep the
[steady-clock caveat](#receiver-side-delay-at-moderate-load) in mind.

### Short release trials with packet delay

The final Linux release build (`9ef8a154`) used the same transport
and buffer settings as the 335-second runs. Here we allowed 232 calls
in flight for GETs and 240 for POSTs, with 64 warm-ups, four generator
workers and a 30-second target for each step. The starting limits were
1,120 and 1,100 calls/s respectively. Each transport occupied each
starting position once. The POST carried 64 KiB in each direction.
We required 99% early openings, 1,000 successful calls/s on the busy
exit, no errors and matching receipts. These short runs do not cross
a scheduled rotation.

| Workload | Tunnel | Valid / attempted | Valid/s in rounds 1, 2, 3 | p99 in ms by round | Passed |
| --- | --- | ---: | ---: | ---: | ---: |
| GET | WebSocket | 94,540 / 94,621 | 1032.8, 1045.9, 1051.0 | 371, 400, 395 | 2 / 3 |
| GET | MASQUE HTTP/2 | 89,004 / 89,063 | 1039.4, 871.2, 1035.3 | 555, 1329, 466 | 0 / 3 |
| GET | MASQUE HTTP/3 | 83,170 / 83,170 | 891.0, 920.5, 933.2 | 456, 434, 415 | 0 / 3 |
| POST | WebSocket | 7,772 / 7,944 | 132.5†, 112.6, 83.6 | 4243, 8081, 9519 | 0 / 3 |
| POST | MASQUE HTTP/2 | 6,555 / 7,188 | 24.9†, 143.3, 38.0† | 2300, 7049, 7246 | 0 / 3 |
| POST | MASQUE HTTP/3 | 7,769 / 7,769 | 85.7, 52.3, 92.3 | 4135, 8122, 3355 | 0 / 3 |

† Incomplete run. Sending stopped early. The rate includes the time
it took to finish or fail outstanding calls, which can extend beyond
30 seconds. The first HTTP/2 POST run failed its final readiness
probe. Only the first and last WebSocket GET runs passed every check.

All 288,810 replies matched origin receipts. Of the 945 failures,
139 GETs were rejected by the exit and one was never dispatched.
The 805 POST failures were 633 `NOT_DISPATCHED` and 172 `STREAM_LIMIT`.
No POST had an unknown outcome. The fastest POST run delivered
143.25 valid replies/s, with a p99 of 7.05 seconds. A link with
delayed TCP acknowledgements can perform very differently from the
[macOS application-delay test](#at-240-concurrent-posts).

There were 2,437 namespace-wide TCP retransmissions, 183 UDP receive
errors, 22 clock changes including five backward samples and zero
delay-queue drops. HTTP/3 alone completed these 30-second trials
without request errors on both workloads. Its GET rate remained below
1,000/s in all three rounds. The longer runs above did see request
errors on HTTP/3.

### TCP buffers on the release build

We repeated the 232-call GET and 240-call POST plan on both TCP carriers
with `9ef8a154`. Inside the disposable container only, we raised the
automatic send ceiling from 4 to 64 MiB and the receive ceiling from
6 to 64 MiB. Initial buffer sizes, application limits and other options
stayed the same. HTTP/3 uses UDP for the tunnel and is excluded here.

| Workload | Tunnel | Valid / attempted | Valid/s in rounds 1, 2, 3 | p99 in ms by round | Passed |
| --- | --- | ---: | ---: | ---: | ---: |
| GET | WebSocket | 88,474 / 88,510 | 999.9, 1031.1, 898.0 | 737, 532, 1377 | 1 / 3 |
| GET | MASQUE HTTP/2 | 94,832 / 94,862 | 1053.2, 1043.4, 1042.2 | 372, 388, 371 | 2 / 3 |
| POST | WebSocket | 72,920 / 72,920 | 555.2, 876.8, 972.5 | 846, 590, 473 | 0 / 3 |
| POST | MASQUE HTTP/2 | 84,204 / 84,307 | 954.3, 908.4, 923.2 | 505, 554, 585 | 0 / 3 |

On 64 KiB transfers the best error-free WebSocket run reached
**972.47/s** with a 473 ms p99. The best error-free HTTP/2 run
reached **923.20/s** with a 585 ms p99. HTTP/2's 954.31/s run had
80 failures. Round-to-round variation is large. For GETs, the first
WebSocket result of 999.91/s still missed the threshold.

All 340,430 successful calls matched receipts. Across 340,599 attempts,
166 were rejected by the exit, two did not dispatch and one GET was
interrupted. No writes were uncertain. The queue saw zero drops, the
namespace saw 5,515 TCP retransmissions and the observer recorded
16 clock changes, including six backward samples.

At 1,000/s, 64 KiB in 200 ms needs about 12.5 MiB in flight **each way**
before overhead. Check both ends of the path and the amount of memory
available per busy exit. Higher ceilings allow sockets to grow. They
do not guarantee throughput or allocate 64 MiB on every idle connection.

### Starting more calls and rotating under load

Keeping the 64 MiB TCP ceilings, we tested 248 simultaneous 64 KiB
POSTs instead of 240. First we raised the start limit from 1,100
to 1,450/s in a separate set of three 30-second runs. Both transports
used early data on every attempt. Even with the extra starts, neither
reached 1,000/s. All 332,202 successes matched receipts. There were
23 refusals and no unknown writes.

| Tunnel | Starts/s limit | Valid / attempted | Valid/s by round | p99 in ms by round |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 1,100 | 84,989 / 84,989 | 936.3, 945.1, 930.1 | 647, 495, 505 |
| WebSocket | 1,450 | 84,227 / 84,227 | 945.4, 924.7, 915.8 | 743, 647, 791 |
| MASQUE HTTP/2 | 1,100 | 80,607 / 80,629 | 884.1, 911.4, 871.4 | 625, 551, 608 |
| MASQUE HTTP/2 | 1,450 | 82,379 / 82,380 | 859.9, 944.7, 919.0 | 781, 508, 756 |

Two separate 335-second tests used the original 1,100/s limit and
the same 248 calls in flight. Both exits completed one scheduled
data swap each without a recovery. Only A carried traffic. Both
tests had **zero completed calls in second 294**. All observed held
requests were admitted after the handover. Admission does not
guarantee completion.

| Tunnel | Valid / attempted | Valid/s | p50 / p99 | Seconds at 1,000/s | Held/admitted | Uncertain writes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 312,797 / 312,842 | 933.13 | 230 / 440 ms | 88 / 335 | 248/248 | 8 |
| MASQUE HTTP/2 | 307,027 / 307,038 | 915.93 | 236 / 445 ms | 63 / 335 | 240/240 | 3 |

The two origins recorded exactly 619,824 receipts. There were 43 exit
rejections, one capacity refusal, one other call that never dispatched
and 11 interrupted POSTs. An interrupted POST may already have taken
effect. We did not repeat any of them.

| Mean time per successful call | Start to origin | Request body | Origin work | Back to headers | Response body | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 126.0 ms | 0.2 ms | <0.1 ms | 111.6 ms | 6.1 ms | 243.9 ms |
| MASQUE HTTP/2 | 128.5 ms | 0.1 ms | <0.1 ms | 115.3 ms | 5.7 ms | 249.7 ms |

At 248 in flight and 1,000/s the total mean time budget is 248 ms,
including any time a slot stays idle. The network delay alone uses
200 ms. Of the remaining 48 ms, the mean time getting to the origin
above the nominal one-way delay consumed 26–29 ms. The origin itself
took less than 0.1 ms. Focus on time queued before the first upstream
byte and the handover gap. Across all 14 short and long tests there
were 37 clock changes, nine backward samples, 36,523 namespace TCP
retransmissions and no delay-queue drops.

### Sharing the same POST load across two exits

We repeated the 335-second, 248-call POST test with a two-member group.
The **total** start limit stayed at 1,100/s. This checks continuity
during handover. The load is deliberately too low to pass 1,000/s
per member. Each exit had its own mTLS identity and control and data
connections. The group and pinned runs shared the same Linux VM and
64 MiB automatic TCP ceilings, using a fresh stack in each case.

| Tunnel | Valid / attempted | Group/s | A/s | B/s | p99 | Group seconds at 1,000/s | Lowest second | Uncertain writes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 310,449 / 310,476 | 925.2 | 462.2 | 463.0 | 693 ms | 138 / 335 | 90 | 3 |
| MASQUE HTTP/2, stopped early | 116,265 / 116,398 | 968.1 | 484.1 | 484.0 | 446 ms | 63 / 120 | 304 | 1 |
| MASQUE HTTP/2, repeat | 302,209 / 302,257 | 898.5 | 449.3 | 449.2 | 614 ms | 90 / 335 | 0 | 2 |

In both complete runs, both exits rotated once without a recovery.
The relay admitted all four requests held on WebSocket and the one
held on HTTP/2. In second 294 the groups served 134 and 528 valid
calls respectively. Both pinned runs above had zero in that second.
The first HTTP/2 group attempt ended after 120 seconds with 128 exit
rejections. The repeat had three full seconds with no completions
(95–97), well before rotation. No group here eliminates shared limits
on the relay, its host or the route.

The origins confirmed 728,923 replies across 729,131 attempts.
The 208 failures comprised 188 exit rejections, 14 other requests
that were never dispatched and six interrupted writes. All three
runs passed the final readiness probe. The six writes remain uncertain.

### When the link loses packets

At moderate concurrency, WebSocket and MASQUE HTTP/2 had similar
throughput without injected loss. **With 0.1% random loss, MASQUE
HTTP/2 delivered 37% more small GETs and 47% more 64 KiB POSTs per
second than WebSocket** when comparing the median rates. HTTP/3
held up better on small GETs than on the larger two-way transfers.
Try HTTP/2 MASQUE on a direct path with loss before changing the default on a fleet.

We used the `9ef8a154` release build on Linux, 100 ms per direction,
`small-256`, the original socket defaults and the same four workers as
above. The 256 B GET ran at 48 in flight and at most 280 starts/s. The
64 KiB POST ran at 16 in flight and at most 100 starts/s. Each step
had 12 warm-ups and 18 measured seconds. Three rounds rotated the
transport order. We alternated which condition went first, starting
with the control. For the loss condition we applied `loss random 0.1%`
to the same receiver-side delay queue in both directions.

Counts are totals. Rates, p50 and p99 are medians of the three
per-run measurements. Every step finished. We included the two
control runs with one rejected request each.

| Workload | Tunnel | Configured loss | Valid / attempted | Valid/s | p50 / p99 | Queue drops |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| GET | WebSocket | 0% | 12,365 / 12,365 | 226.8 | 202 / 332 ms | 0 |
| GET | WebSocket | 0.1% | 5,499 / 5,499 | 99.2 | 439 / 765 ms | 78 |
| GET | MASQUE HTTP/2 | 0% | 12,421 / 12,422 | 227.6 | 202 / 307 ms | 0 |
| GET | MASQUE HTTP/2 | 0.1% | 7,131 / 7,131 | 135.8 | 274 / 692 ms | 80 |
| GET | MASQUE HTTP/3 | 0% | 12,313 / 12,313 | 225.7 | 203 / 383 ms | 0 |
| GET | MASQUE HTTP/3 | 0.1% | 6,943 / 6,943 | 128.6 | 342 / 667 ms | 64 |
| POST | WebSocket | 0% | 4,198 / 4,198 | 76.9 | 203 / 213 ms | 0 |
| POST | WebSocket | 0.1% | 1,839 / 1,839 | 33.7 | 418 / 811 ms | 63 |
| POST | MASQUE HTTP/2 | 0% | 4,192 / 4,192 | 76.8 | 204 / 212 ms | 0 |
| POST | MASQUE HTTP/2 | 0.1% | 2,750 / 2,750 | 49.7 | 216 / 664 ms | 63 |
| POST | MASQUE HTTP/3 | 0% | 3,729 / 3,730 | 69.8 | 220 / 425 ms | 0 |
| POST | MASQUE HTTP/3 | 0.1% | 412 / 412 | 7.5 | 1907 / 3246 ms | 49 |

All 49,220 control attempts used an early opening. With loss, 24,456
calls used early data and 118 used the ordinary opening. All 73,792
successful replies matched receipts. There were no unknown POSTs,
including in the 18 loss runs, where all 24,574 attempts succeeded.
The delay queue dropped 397 packets in those runs, versus zero in
the controls. Clock checks recorded 12 changes in the loss runs and
ten in the controls, including two and one backward samples respectively.
The VM reported 502 TCP retransmissions in the loss runs and 56 in
the controls, and no UDP receive-buffer errors in either.

This is a test of these implementations on a virtual network. A
65,535-byte MTU and segmentation offload allow a queued packet to
represent multiple wire packets. The random drop sequence varied
between trials. With a fixed number of active calls,
a slower path also attempts fewer requests. A clean error count under
loss cannot establish comparable capacity. MASQUE delivers tunnel data
in order within one CONNECT stream even over QUIC. Packet loss
can delay unrelated calls queued on that same stream.

#### Packet loss after the renewal change

**These rates favor TCP. Use the [1,500-byte repeat](#packet-loss-with-1500-byte-packets) instead.**
On `0dcfb6aa` with 0.1%
random loss it verified 47% more small GETs and 34% more 64 KiB
POSTs per second than WebSocket. HTTP/3 POSTs fell from 67.3 to 6.7/s.
All 76,532 calls in the 36 trials verified.

| Workload | Tunnel | Configured loss | Valid / attempted | Valid/s | p99 | Queue drops |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| GET | WebSocket | 0% | 12,412 / 12,412 | 228.2 | 322 ms | 0 |
| GET | WebSocket | 0.1% | 5,763 / 5,763 | 103.1 | 709 ms | 78 |
| GET | MASQUE HTTP/2 | 0% | 12,519 / 12,519 | 229.3 | 303 ms | 0 |
| GET | MASQUE HTTP/2 | 0.1% | 8,260 / 8,260 | 151.2 | 551 ms | 103 |
| GET | MASQUE HTTP/3 | 0% | 12,437 / 12,437 | 227.9 | 373 ms | 0 |
| GET | MASQUE HTTP/3 | 0.1% | 7,627 / 7,627 | 135.8 | 564 ms | 63 |
| POST | WebSocket | 0% | 4,200 / 4,200 | 76.9 | 212 ms | 0 |
| POST | WebSocket | 0.1% | 2,165 / 2,165 | 37.1 | 709 ms | 70 |
| POST | MASQUE HTTP/2 | 0% | 4,200 / 4,200 | 76.9 | 210 ms | 0 |
| POST | MASQUE HTTP/2 | 0.1% | 2,767 / 2,767 | 49.5 | 578 ms | 60 |
| POST | MASQUE HTTP/3 | 0% | 3,643 / 3,643 | 67.3 | 413 ms | 0 |
| POST | MASQUE HTTP/3 | 0.1% | 539 / 539 | 6.7 | 3,461 ms | 74 |

**This setup is harder on HTTP/3 than a normal link.** The 65,535-byte
MTU let queued packets average 4,334 bytes on WebSocket and 5,904 on
HTTP/2 in the POST trials with loss. HTTP/3 averaged 1,318. Loss
applies per packet, so HTTP/3 lost 877 packets per GB sent, versus 229
on WebSocket and 155 on HTTP/2. The
[1,500-byte repeat](#packet-loss-with-1500-byte-packets) removed most of
the TCP advantage.

### An exit lost during HTTP/2 recovery

We added test-only counters to `9ef8a154` and repeated the 248-call
GET and 240-call POST cases with the original Linux socket limits.
These separate runs identify where failures occurred. They do not
change the release results above.

* In six GET attempts the caller verified 1,919,312 of 1,920,056
  requests. Exit counters recorded 480 expired authorization windows
  and 23 backward clock events. Expirations accounted for all 480
  exit rejections. We kept both wall and monotonic deadline checks.
* One run finished both handovers and passed its readiness probe,
  but the origin recorded four more GETs than the caller verified.
  Receipt differences alone do not prove a lost connection.
* A different run lost the session at 230.84 seconds. The exit tried
  to construct its retained recovery snapshots and found a stream
  on the relay's list that it did not hold. It stopped and the relay
  saw control close. The caller verified 251,862 of 252,186 GETs.
  The origin recorded 251,932. The earlier 126-second release attempt
  had similar symptoms and lacked the counters needed to establish
  the same cause.
* In three POST attempts the caller verified 7,260 of 8,019 calls.
  There were 530 calls never dispatched, 227 stream-limit responses
  and two deadline failures with uncertain outcomes. The three runs
  stopped sending early and passed the final probe. The origins
  recorded exactly 7,260 receipts. None of the nine attempts saw the
  five-second retirement proof expire.

#### What happened to the missing streams?

We recorded only state flags and sequence counters in a private test
build. In another run the exit refused 13 expired openings before the
planned interruption. All 13 were on the owner's recovery list. The
owner had emitted three frames on each stream, had no acknowledgement
and was still waiting for the exit's admission decision.

We then deliberately interrupted the data connection at 248 concurrent
HTTP/2 MASQUE GETs. When the relay saw the loss first, four runs
recovered. When the exit saw it first, 222 of the 226 streams in the
relay's snapshot had already been refused by the exit. The whole
session failed. The caller verified 2,474 of 2,731 attempts and the
origin recorded 2,478 calls.

The [new order](protocol.md#recovery-control-handshake) lets the
surviving control connection resolve outstanding admissions first.
The relay still freezes new work at loss. It keeps admitted streams,
queues an exact retirement for each refusal, then sends a fixed list.
Four exit-first fault runs on the initial fix all regained readiness.
Their 10,011 verified replies matched 10,011 origin receipts. The
remaining 858 attempts were 688 refusals and 170 calls never dispatched.
There were five recoveries across those four interruptions. The load
driver stopped early on request failures.

We repeated the test on `a79957ed` with private counters and a single
deliberate interruption per run. All eight sessions recovered and
passed a follow-up request. Requests can still fail during handover.

| Side that interrupted the connection | Runs | GET attempts | Verified replies | Origin receipts | Refused | Never dispatched |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Relay | 4 | 10,116 | 9,797 | 9,797 | 0 | 319 |
| Exit | 4 | 10,725 | 9,683 | 9,683 | 886 | 156 |

In a separate run the connection dropped before the injection.
It recovered, with 1,456 verified replies and as many origin receipts
from 1,547 attempts. The table excludes that run. These checks stop
early on request failures and measure recovery only. The original
release failure lacked the counters to attribute it to the same cause.

### Upgrading one end at a time

We paired a `9ef8a154` relay with `add9e6d6` exits, then switched the
versions. The older end already supports slot reclamation and lacks the
control copy of the response ACK. Peers kept the ordinary data ACK.
For each pairing and transport the caller sent 128 GETs and 128 POSTs
through a group at 16 in flight with 200 ms of application delay.
Each exit served 64 requests per step. All 1,536 responses matched the
origin receipts. These short runs check negotiation and delivery across
a rolling upgrade. The delayed-ACK improvement requires both ends.

### Scheduled handovers at 248 requests in flight

We asked the same Linux VM to sustain 1,000 successful GETs/s on
one busy exit for 335 seconds and to rotate both exits. These runs
used the `9ef8a154` release, receiver-side packet delay, the original
TCP and UDP buffer settings, `small-256`, a 256 B reply, 128 warm-ups,
four generator workers and at most 1,120 starts/s. Each transport
went first, second and third once across the three rounds.

**WebSocket averaged 1,080–1,088/s in every round.** Both complete
HTTP/2 runs exceeded 1,000/s. HTTP/3 averaged 871–928/s. Every run
had request errors, so none passed all of the checks.

The rate includes the final drain. The full-second columns include
the first second, count seconds with no replies as zero and omit the
partial drain. Swaps count scheduled replacements only. The next
column counts recoveries of retained sessions. A served the requests,
B stayed idle. The last column counts requests held during a handover
and subsequently admitted. A dash means the final snapshot was unavailable.

| Round | Tunnel | Valid / attempted | Valid/s | p50 / p99 | Seconds at 1,000/s | Lowest second | Swaps A/B | Recoveries A/B | Held/admitted |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | WebSocket | 362,551 / 362,564 | 1,081.6 | 205 / 275 ms | 313 / 335 | 154 | 1/1 | 0/0 | 243/243 |
| 1 | MASQUE HTTP/2 | 355,744 / 355,964 | 1,061.3 | 205 / 385 ms | 311 / 335 | 0 | 0/1 | 1/0 | 0/0 |
| 1 | MASQUE HTTP/3 | 308,278 / 308,337 | 919.6 | 236 / 479 ms | 124 / 335 | 137 | 1/1 | 0/0 | 219/219 |
| 2 | WebSocket | 362,147 / 362,288 | 1,080.4 | 206 / 291 ms | 315 / 335 | 36 | 1/1 | 0/0 | 240/240 |
| 2 | MASQUE HTTP/2 | 364,551 / 364,630 | 1,087.5 | 205 / 257 ms | 324 / 335 | 174 | 1/1 | 0/0 | 246/246 |
| 2 | MASQUE HTTP/3 | 311,238 / 311,260 | 928.4 | 242 / 379 ms | 112 / 335 | 156 | 1/1 | 0/0 | 246/246 |
| 3 | WebSocket | 364,819 / 364,877 | 1,088.4 | 205 / 244 ms | 325 / 335 | 45 | 1/1 | 0/0 | 244/244 |
| 3 | MASQUE HTTP/2 | 136,119 / 136,414 | 1,080.2† | 205 / 259 ms | 120 / 126 | 190 | — | — | — |
| 3 | MASQUE HTTP/3 | 291,871 / 291,973 | 870.7 | 253 / 518 ms | 84 / 335 | 88 | 1/1 | 0/0 | 242/242 |

† The last HTTP/2 run ended at 126.01 seconds, before rotation. Its
rate covers only that time. The caller verified 136,119 replies,
the origin saw 136,169 GETs and the exit failed its readiness check.
The last complete second contained 249 failures. The release report
does not identify the cause. In the first HTTP/2 run, the busy exit
recovered once. Seconds 44 and 45 had no replies.

Across 2,858,307 attempts the caller verified 2,857,318 responses.
The other eight runs reconciled exactly with their origins. All
1,680 observed held calls were admitted. WebSocket reached 1,000/s
in 953 of 1,005 seconds. HTTP/3 reached it in 320 of 1,005 seconds.
The two complete HTTP/2 runs reached it in 635 of 670 seconds.

| Tunnel | Exit rejected | No dispatch | Stream interrupted | Admission limit | Caller HTTP/2 error |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 189 | 19 | 4 | 0 | 0 |
| MASQUE HTTP/2 | 343 | 13 | 237 | 0 | 1 |
| MASQUE HTTP/3 | 162 | 6 | 11 | 4 | 0 |

The delay queue reported zero drops. The VM recorded 79 clock changes,
including 22 backward samples, and 7,173 TCP retransmissions across
the whole namespace, including the caller. The third HTTP/3 run had
216 UDP receive-buffer errors. The first two had none. These totals
span setup and teardown too. The clock samples cannot establish the
cause of individual failures.

### Packet delay after the retained recovery change

On `a79957ed` we repeated the 248-call GET once per transport. We used
the original 4 MiB send and 6 MiB receive TCP ceilings, 100 ms packet
delay in each direction and a ceiling of 1,120 starts/s. Each run
targeted 335 seconds and required a scheduled rotation on both exits.
The table shows the busy exit. A recovery replaces the carrier but
cannot satisfy the scheduled rotation check.

| Tunnel | Verified / attempted | Seconds | Valid/s | p99 | Exit refusals | Scheduled / recovery |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 280,515 / 280,787 | 263.00 | — | 308 ms | 267 | 0 / 0 |
| MASQUE HTTP/2 | 344,177 / 344,287 | 335.20 | 1,026.77 | 362 ms | 92 | 0 / 4 |
| MASQUE HTTP/3 | 297,722 / 297,760 | 335.23 | 888.12 | 485 ms | 36 | 1 / 0 |

**All three runs failed.** WebSocket stopped early. HTTP/2 recovered
four times on one exit and remained available at the final probe. The
idle exit rotated on schedule. HTTP/3 admitted all 243 held calls on
the busy exit but missed the rate and error checks. Of 420 failures,
395 were exit refusals. Another 13 never dispatched, seven streams
were interrupted and five calls hit admission limits. The origins counted
exactly as many requests as the caller verified on each run.

The VM clock moved backwards twice on WebSocket and three times on each
MASQUE transport. One WebSocket adjustment exceeded 200 ms. On HTTP/2
there were no completions in nine one-second intervals. No delay queue
reported drops. The counters in this build cannot distinguish expired
authorization windows from other exit refusals. Keep the
[earlier instrumented evidence](#why-calls-failed-under-pressure)
separate from these observations.

The same VM then ran three 30-second rounds at 240 concurrent 64 KiB
POSTs per exit. Each request had an equal-sized response, a ceiling of
1,100 starts/s and 64 warm-ups. We varied carrier order. This series
kept the original TCP ceilings. Every measured step missed 1,000/s.

| Tunnel | Verified / attempted in timed steps | Valid/s in run order | Errors |
| --- | ---: | --- | --- |
| WebSocket | 10,336 / 10,354 | 160.23, 162.28, — | 18 stream limits in round one. Round three failed during warm-up. |
| MASQUE HTTP/2 | 15,157 / 15,157 | 140.03, 157.52, 133.13 | None during measurement |
| MASQUE HTTP/3 | 7,536 / 7,536 | 72.44, 68.17, 78.75 | None during measurement |

The failed warm-up reported an exit refusal, no health snapshot and a
receipt mismatch. It produced no timed observations. We kept it in the
evidence and did not substitute a zero rate. In the other eight steps
the origin totals matched the caller's verified responses. The kernel
recorded 963 UDP receive-buffer errors in the HTTP/3 rounds. The
[larger TCP buffer tests](#raising-the-tcp-ceilings-in-the-test-container)
used different settings and builds.

### Small GETs across a scheduled rotation with packet delay

With `e2385339` we repeated the [248-call test](#scheduled-handovers-at-248-requests-in-flight)
on the same Linux VM. Each test had 128 warm-ups, four generators,
1,120 starts/s, 100 ms delay each way, the original TCP limits
and a 335-second plan. Each verified GET returned 256 bytes.

| Tunnel | Verified / attempted | Verified/s | p99 ms | Full seconds at 1,000/s | Held and admitted |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 354,780 / 354,843 | 1,058.38 | 359 | 298 / 335 | 231 / 231 |
| MASQUE HTTP/2 | 23,350 / 23,416 | — | — | 19 / 25 | No scheduled rotation |
| MASQUE HTTP/3 | 303,271 / 303,332 | 904.41 | 425 | 102 / 335 | 241 / 241 |

WebSocket and HTTP/3 rotated both exits once. Every call held during
rotation was admitted. Neither transport completed every request.
The exit rejected 36 WebSocket and 58 HTTP/3 openings because the
authorization window expired. Another 25 WebSocket and one HTTP/3
request hit admission limits. Each had two more calls that did
not dispatch. The origin counts matched the verified replies.

HTTP/2 recovered the busy data connection once. The run stopped
after 25.84 seconds with 66 calls that never dispatched. Second 24
had no completions. The origin count matched the 23,350 verified
GETs and postflight succeeded. The earlier interruption with extra
origin receipts remains a [separate incident](#an-exit-lost-during-http2-recovery).

The clock observer logged seven backwards readings across the three
process lifetimes, including setup. The Linux host also recorded
72 UDP receive errors during the HTTP/3 run. Neither observation
identifies the cause of an individual failure. These are single
attempts. The earlier three rounds show variation between runs.

#### Rotation with the duplex relay

We repeated the 335-second plan on `e5a52278`. Each exit had its
own certificate and kept a control connection and a data connection.
We pinned the caller to exit A and counted scheduled replacements
separately from recovery on that exit. A dash withholds rates for an
incomplete run. Duration includes the final drain.

| Round | Transport | Seconds | Verified / attempted | Verified/s | p99 ms | Full seconds at 1,000/s | Admitted / held | Rotations / recoveries |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | WebSocket | 335.21 | 360,787 / 360,869 | 1,076.30 | 301 | 312 / 335 | 243 / 243 | 1 / 0 |
| 1 | MASQUE HTTP/2 | 52.10 | 52,476 / 52,551 | — | — | — | 0 / 0 | 0 / 1 |
| 1 | MASQUE HTTP/3 | 335.28 | 316,317 / 316,418 | 943.45 | 402 | 138 / 335 | 248 / 248 | 1 / 0 |

In round one the origin accepted and finished 729,580 requests
in 729,838 attempts. All 491 requests waiting for a rotation slot
were admitted. The exit refused 185 openings with expired windows.
There were also 62 `NOT_DISPATCHED`, eight `ADMISSION_LIMIT` and
three `HTTP_STREAM_INTERRUPTED` errors. WebSocket and HTTP/3
completed the test. Neither delivered all replies.

The HTTP/2 trial stopped at 52.10 seconds. We saw a 10.324 ms
backward clock step in the VM at 46.06 seconds, 16 expired
openings, 59 other requests never dispatched and one recovery.
The last 242 replies arrived in seconds 51 and 52. The final probe
passed, but the scheduled rotation never started. This is a
separate observation from the [earlier HTTP/2 failure](#scheduled-handovers-at-248-requests-in-flight).

#### Rotation after the renewal change

**WebSocket and HTTP/2 averaged over 1,000/s in all three rounds.
HTTP/3 missed in all three.** On `0dcfb6aa` we repeated the 335-second
plan three times with 248 GETs in flight and 100 ms of packet delay each
way. The caller verified 3,182,631 of 3,182,643 calls.

| Round | Transport | Verified / attempted | Verified/s | p99 ms | Full seconds at 1,000/s | Admitted / held | Failed |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | WebSocket | 371,680 / 371,681 | 1,108.81 | 209 | 329 / 335 | 246 / 246 | 1 |
| 1 | MASQUE HTTP/2 | 370,160 / 370,160 | 1,104.28 | 210 | 328 / 335 | 246 / 246 | 0 |
| 1 | MASQUE HTTP/3 | 313,104 / 313,104 | 934.01 | 397 | 123 / 335 | 243 / 243 | 0 |
| 2 | WebSocket | 371,547 / 371,552 | 1,108.42 | 209 | 329 / 335 | 244 / 244 | 5 |
| 2 | MASQUE HTTP/2 | 367,168 / 367,169 | 1,095.35 | 210 | 324 / 335 | 246 / 246 | 1 |
| 2 | MASQUE HTTP/3 | 322,122 / 322,125 | 960.92 | 368 | 147 / 335 | 247 / 247 | 3 |
| 3 | WebSocket | 371,109 / 371,109 | 1,107.12 | 209 | 329 / 335 | 247 / 247 | 0 |
| 3 | MASQUE HTTP/2 | 371,745 / 371,745 | 1,109.01 | 208 | 329 / 335 | 243 / 243 | 0 |
| 3 | MASQUE HTTP/3 | 323,996 / 323,998 | 966.56 | 353 | 154 / 335 | 181 / 181 | 2 |

Both exits rotated once per trial without recovery. All 2,143 held calls
were admitted. Receipts and finished responses matched the verified
replies. The queues dropped no packets and the VM recorded no UDP receive
errors. Six clock changes were recorded, none of them backwards.

**Twelve GETs failed** across five of the nine trials. The exit rejected
five, four never dispatched and three streams were interrupted. One
failure came within ten seconds of a rotation. The cause is open in
[M6-C807](tasks.md). HTTP/3 fell below 1,000/s in more than half of the
seconds in every round, so the rotation alone does not explain its rate.

### How much of the POST rate depends on TCP buffers?

On `e2385339` we repeated the 30-second Linux tests for 64 KiB each
way with 240 calls in flight, 64 warm-ups, four generators and up to
1,100 starts/s. The link delayed packets 100 ms each way. We then
repeated the TCP cases with higher automatic buffer ceilings in the
isolated network namespace. The host and initial buffer settings
stayed the same. HTTP/3 uses UDP for the tunnel.

| Tunnel | TCP send / receive ceilings | Verified / attempted | Valid/s by round | p99 in ms by round |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 8,672 / 8,770 | —, 106.49, 167.88 | —, 4,927, 3,088 |
| MASQUE HTTP/2 | 4 / 6 MiB | 11,871 / 12,099 | 125.32, —, 156.05 | 7,447, —, 7,209 |
| MASQUE HTTP/3 | unchanged | 7,691 / 7,691 | 53.68, 93.36, 83.23 | 8,880, 3,502, 4,190 |
| WebSocket | 64 / 64 MiB | 72,250 / 72,250 | 933.58, 833.92, 618.29 | 947, 613, 831 |
| MASQUE HTTP/2 | 64 / 64 MiB | 77,260 / 77,265 | 947.85, 902.83, 704.73 | 632, 518, 5,861 |

Dashes mark incomplete trials. Their counts stay in the totals.
All 15 missed the 1,000/s goal. With the original limits the TCP
carriers also missed the 99% early-data check. See [why the
bandwidth-delay product matters](#tcp-buffers-on-the-release-build)
before changing the ceilings. Each busy connection can consume more
memory, and only the tunnel legs of this test carry a network delay.

* **WebSocket with original ceilings.** Round one stopped at 5.181 s
  with 159 of 252 verified. The relay saw eight exit refusals for
  expired authorization windows. Another 61 calls never dispatched
  and 24 interrupted POSTs had uncertain outcomes. The origin counted
  159 receipts, 13 aborted requests and no rejected bodies. The
  receipt check failed. No rotation or recovery occurred. Rounds two
  and three hit the stream limit four times and once respectively.
* **HTTP/2 with original ceilings.** Round two stopped at 29.985 s
  with 228 stream limit failures. No exit refusal counter advanced
  in that run. Neither of the other two runs had request errors.
* **With the higher ceilings.** The second HTTP/2 round had one exit
  refusal for an expired window, one call that never dispatched and
  three interrupted POSTs with uncertain outcomes. All other replies
  verified. Both TCP carriers used early data on every call in their
  fastest run. The first WebSocket round reached 1,000 verified calls
  in 17 individual seconds and the first HTTP/2 round in 13.

The original settings saw 2,396 TCP retransmissions and 964 UDP
receive errors across the namespace. The higher ceilings saw 6,384
retransmissions while handling many more calls. Each set recorded
nine clock changes including two backwards readings, with no drops
reported by the packet delay queue. None of these aggregate counters
can establish the outcome of an individual write. No write was retried.

A separate six-run WebSocket diagnostic with the original limits
verified 30,488 of 30,659. Of the other 171 calls, 122 hit the stream
limit, 25 openings expired and 24 exceeded the retention limit.
None reproduced the original 24 uncertain POSTs. The observer kept
counts and phases only. We exclude instrumented runs from speed
comparisons.

#### Choosing concurrency with the default TCP buffers

We ran [the packaged `post` test](http-load.md#delay-packets-and-acknowledgements-in-docker)
on the same Linux VM. The relay and exit binaries matched the previous
`e2385339` measurements byte for byte. The 4 MiB send and 6 MiB receive
ceilings, 240 calls, 64 warm-ups, four generators and 1,100/s offered
load stayed fixed. These are nine additional 30-second trials.

| Transport | Complete | Verified / attempted | Median verified/s | Median p99 | Stream limits | Waits for journal space |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 3 / 3 | 14,544 / 14,694 | 172.97 | 2,892 ms | 150 | 9,673 |
| MASQUE HTTP/2 | 2 / 3 | 10,724 / 10,775 | — | — | 51 | 103 |
| MASQUE HTTP/3 | 3 / 3 | 6,779 / 6,779 | 61.49 | 5,665 ms | 0 | 0 |

No trial reached 1,000/s. HTTP/2 completed two runs at 181.45/s
and 138.39/s. The second round ended after 9.16 s. Its attempts
count in the totals, and the incomplete set has no median. The
origin counts matched all 32,047 verified replies. All 201 errors
were `STREAM_LIMIT` before dispatch. No exit refused an opening.

The [owner waits up to one second](../crates/tunnel-relay-engine/src/actor.rs)
when it needs capacity before issuing an opening. A wait for journal
space can repeat within the same request. The counters cover the
whole step and cannot say which wait led to which timeout. A cap on
simultaneous requests only helps if it keeps the link busy while
leaving enough room to retire previous streams.

##### Four concurrency levels at 200 ms

We held the body size, network, ceilings and generator settings fixed.
In three rounds we changed the order of the four concurrency limits
and the order of the three transports. Each complete set has three
30-second runs. A dash omits the median when any run stopped early.
Errors and attempts include those early stops.

| Transport | In flight | Full runs | Verified / attempted | Median verified/s | Median p99 ms | Errors | Uncertain POSTs | Journal waits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 24 | 3 / 3 | 10,390 / 10,391 | 115.17 | 244 | 1 | 0 | 0 |
| MASQUE HTTP/2 | 24 | 3 / 3 | 10,330 / 10,330 | 115.03 | 234 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 24 | 3 / 3 | 6,815 / 6,815 | 75.15 | 478 | 0 | 0 | 0 |
| WebSocket | 64 | 3 / 3 | 18,902 / 18,902 | 207.52 | 500 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 64 | 3 / 3 | 16,457 / 16,457 | 180.79 | 1,538 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 64 | 3 / 3 | 6,464 / 6,464 | 67.55 | 1,388 | 0 | 0 | 0 |
| WebSocket | 128 | 3 / 3 | 18,026 / 18,026 | 194.35 | 1,349 | 0 | 0 | 639 |
| MASQUE HTTP/2 | 128 | 3 / 3 | 14,780 / 14,780 | 168.06 | 6,029 | 0 | 0 | 113 |
| MASQUE HTTP/3 | 128 | 3 / 3 | 6,263 / 6,263 | 67.12 | 3,160 | 0 | 0 | 0 |
| WebSocket | 240 | 3 / 3 | 16,510 / 16,590 | 189.46 | 2,554 | 80 | 0 | 9,917 |
| MASQUE HTTP/2 | 240 | 2 / 3 | 10,431 / 10,643 | — | — | 212 | 0 | 2,051 |
| MASQUE HTTP/3 | 240 | 3 / 3 | 7,412 / 7,412 | 75.56 | 4,628 | 0 | 0 | 0 |

At **64 in flight**, WebSocket and HTTP/2 had their best complete
median rates. WebSocket verified all 18,902 calls. At 240 it was 9%
slower, p99 grew fivefold and it lost 80 calls to `STREAM_LIMIT`.
HTTP/2's first run at 240 ended after 8.96 seconds with 212 stream
limits. The other two finished at 120.55/s and 164.31/s. With HTTP/3,
raising the limit from 24 to 240 added less than one verified call
per second to the median and raised p99 from 478 ms to 4,628 ms.

The origin accepted 142,780 requests for 142,780 verified replies in
143,073 attempts. The only other error was one `NOT_DISPATCHED` on
WebSocket at 24. None of the 36 trials reached 1,000 verified calls
in a full second. No rotation, recovery or delay queue drop was
recorded. These results apply to this buffer configuration and link.
Try 64 as a starting point on a similar WebSocket link, then increase
it only if verified throughput improves within the latency budget.
For a larger TCP window, [repeat the test](http-load.md#delay-packets-and-acknowledgements-in-docker)
before choosing the limit.

##### Concurrency after the MASQUE change

We repeated the same 36 trials on `e5a52278`. The relay can now read
an owner-local MASQUE data connection while its writer waits for
credit. The WebSocket path serves as the control. These are 64 KiB
POSTs with 64 KiB replies at 200 ms round trip. The Linux TCP
ceilings remain 4 MiB for sending and 6 MiB for receiving. HTTP/3
runs over UDP. The table includes errors from partial trials and
omits the two medians if any trial stopped early.

| Transport | In flight | Full runs | Verified / attempted | Median verified/s | Median p99 ms | Errors | Uncertain POSTs | Journal waits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 24 | 3 / 3 | 10,412 / 10,426 | 114.83 | 284 | 14 | 0 | 0 |
| MASQUE HTTP/2 | 24 | 3 / 3 | 10,380 / 10,380 | 114.59 | 306 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 24 | 3 / 3 | 5,969 / 5,969 | 65.61 | 503 | 0 | 0 | 0 |
| WebSocket | 64 | 3 / 3 | 19,106 / 19,106 | 209.77 | 492 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 64 | 3 / 3 | 16,866 / 16,866 | 175.39 | 1,780 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 64 | 3 / 3 | 6,710 / 6,710 | 71.22 | 1,369 | 0 | 0 | 0 |
| WebSocket | 128 | 3 / 3 | 14,765 / 14,765 | 189.58 | 2,552 | 0 | 0 | 537 |
| MASQUE HTTP/2 | 128 | 3 / 3 | 17,212 / 17,213 | 200.80 | 2,585 | 1 | 0 | 0 |
| MASQUE HTTP/3 | 128 | 3 / 3 | 6,378 / 6,378 | 75.25 | 2,732 | 0 | 0 | 0 |
| WebSocket | 240 | 3 / 3 | 15,442 / 15,491 | 179.06 | 3,310 | 49 | 0 | 10,428 |
| MASQUE HTTP/2 | 240 | 0 / 3 | 3,615 / 3,926 | — | — | 311 | 0 | 588 |
| MASQUE HTTP/3 | 240 | 3 / 3 | 6,629 / 6,630 | 59.72 | 7,520 | 1 | 1 | 0 |

All three verified **42,682 of 42,682** calls at 64 in flight.
WebSocket delivered 20% more replies per second than HTTP/2 and
nearly three times as many as HTTP/3 there. HTTP/2 peaked at 128,
where median p99 reached 2.59 seconds and one request was refused.
Taking WebSocket from 64 to 240 cut its median rate by 15%, pushed
p99 from 492 ms to 3.31 seconds and cost 49 requests.

Of 133,860 timed attempts, 133,484 had verified replies. The origin
accepted and finished exactly that many. Failures included 340
`STREAM_LIMIT`, eight `NOT_DISPATCHED` and 27 `DEVICE_REJECTED`.
All 27 exit refusals recorded expired authorization windows in
seconds with backward VM clock adjustments of 19 to 62 ms.

HTTP/2 at 240 stopped twice with stream limits after 19.17 and 8.57
seconds. The third trial had a warm-up refusal and no timed traffic.
It also reported a missing health snapshot and a receipt mismatch.
There is no reliable throughput estimate for that cell.

The remaining failure was one `HTTP_STREAM_INTERRUPTED` in the third
HTTP/3 trial at 240. The caller verified 1,992 of 1,993 attempts.
The counters show 1,992 finished origin replies. No rotation, recovery,
renewal error, clock reversal during the timed interval or delay
queue drop explains the interruption. The caller must treat the
POST as uncertain. A successful final probe cannot prove what
happened to that operation. Track it under M6-C791 in [tasks](tasks.md).

##### Concurrency after the exit change

All 36 [concurrency trials](http-load.md#delay-packets-and-acknowledgements-in-docker)
on `18ca9a87` completed. At 64 in flight the caller verified
**38,956 of 38,957** POSTs. Raising concurrency to 240 reduced
WebSocket throughput by 16% and raised p99 from 1.36 to 5.74 seconds.
HTTP/2 MASQUE delivered the highest median at 240, with 80 failures.
Each 30-second trial used a 200 ms round trip, 64 KiB each way and
4 / 6 MiB TCP limits. The rows show medians and combined counts for
three trials. The journal waits count waits for a retired stream slot.

| Transport | In flight | Full runs | Verified / attempted | Median verified/s | Median p99 ms | Errors | Uncertain POSTs | Journal waits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 24 | 3 / 3 | 10,321 / 10,321 | 114.56 | 295 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 24 | 3 / 3 | 10,457 / 10,458 | 115.46 | 241 | 1 | 0 | 0 |
| MASQUE HTTP/3 | 24 | 3 / 3 | 5,803 / 5,803 | 64.30 | 538 | 0 | 0 | 0 |
| WebSocket | 64 | 3 / 3 | 17,955 / 17,955 | 197.62 | 1,365 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 64 | 3 / 3 | 15,248 / 15,248 | 156.52 | 2,497 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 64 | 3 / 3 | 5,753 / 5,754 | 68.51 | 1,804 | 1 | 0 | 0 |
| WebSocket | 128 | 3 / 3 | 17,858 / 17,858 | 192.94 | 1,391 | 0 | 0 | 572 |
| MASQUE HTTP/2 | 128 | 3 / 3 | 13,358 / 13,368 | 150.81 | 3,449 | 10 | 0 | 91 |
| MASQUE HTTP/3 | 128 | 3 / 3 | 7,790 / 7,790 | 74.84 | 2,865 | 0 | 0 | 0 |
| WebSocket | 240 | 3 / 3 | 15,861 / 16,001 | 165.57 | 5,743 | 140 | 0 | 11,986 |
| MASQUE HTTP/2 | 240 | 3 / 3 | 16,937 / 17,017 | 189.19 | 3,652 | 80 | 0 | 9,865 |
| MASQUE HTTP/3 | 240 | 3 / 3 | 7,891 / 7,919 | 80.28 | 4,846 | 28 | 28 | 0 |

Of 145,492 attempts, 145,232 returned a verified reply. The origin
accepted and finished 145,232. There were 220 stream capacity refusals,
nine expired openings and three confirmed non-dispatches. No connection
rotated or recovered. No delay queue dropped packets.

**One HTTP/3 trial had 28 uncertain POSTs.** All 28 failed in second
two with 240 calls in flight. The service finished 2,276 requests
and the caller verified 2,276 of 2,304 attempts. There was no
backward clock reading in that trial. The [separate diagnostic
runs](#when-the-exit-never-saw-the-request-head) also had 28 uncertain
HTTP/3 calls, split across two trials. Those were different requests.
No automatic retry is safe on the strength of matching counts alone.

##### Concurrency after the renewal change

**Start with 64 in flight on a link like this one.** On the Linux VM
with 200 ms of round-trip packet delay and 64 KiB each way, the caller
verified all **41,209 POSTs** at that setting. WebSocket delivered
13% more replies per second than MASQUE over HTTP/2 and 2.66 times
as many as MASQUE over HTTP/3. Its three rates were 209–211/s.
HTTP/2 varied from 114 to 192/s. At 24 in flight HTTP/2 had the
lowest p99. At 128, all three were slower than at 64.

These are release binaries at `0dcfb6aa`, with Small-256, one exit
selected by ID, four HTTP/2 generators and up to 1,100 starts/s.
Both ends had 4 MiB send and 6 MiB receive ceilings for TCP. Each row
combines three 30-second runs, changing transport order each time.
Rates and p99 are medians. The other columns count all attempts.
Journal waits count waits for a retired stream slot.

| Transport | In flight | Full runs | Verified / attempted | Median verified/s | Median p99 ms | Errors | Uncertain POSTs | Journal waits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 24 | 3 / 3 | 10,368 / 10,368 | 114.71 | 404 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 24 | 3 / 3 | 10,393 / 10,393 | 115.52 | 227 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 24 | 3 / 3 | 6,517 / 6,517 | 74.68 | 493 | 0 | 0 | 0 |
| WebSocket | 64 | 3 / 3 | 19,078 / 19,078 | 209.47 | 426 | 0 | 0 | 0 |
| MASQUE HTTP/2 | 64 | 3 / 3 | 14,936 / 14,936 | 186.00 | 3,047 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 64 | 3 / 3 | 7,195 / 7,195 | 78.81 | 1,285 | 0 | 0 | 0 |
| WebSocket | 128 | 3 / 3 | 14,833 / 14,833 | 171.01 | 2,589 | 0 | 0 | 190 |
| MASQUE HTTP/2 | 128 | 3 / 3 | 14,576 / 14,576 | 160.25 | 5,624 | 0 | 0 | 0 |
| MASQUE HTTP/3 | 128 | 3 / 3 | 6,237 / 6,237 | 65.62 | 2,843 | 0 | 0 | 0 |
| WebSocket | 240 | 3 / 3 | 17,254 / 17,291 | 185.87 | 3,308 | 37 | 0 | 10,519 |
| MASQUE HTTP/2 | 240 | 3 / 3 | 15,693 / 15,760 | 160.01 | 6,681 | 67 | 2 | 5,800 |
| MASQUE HTTP/3 | 240 | 3 / 3 | 8,552 / 8,552 | 95.52 | 3,715 | 0 | 0 | 0 |

The caller verified **145,632 of 145,736** responses. Each trial
had matching counts of verified replies, origin receipts and responses
finished at the origin. No full second reached 1,000 verified calls.
There were no shaper drops, rotations or data connection recoveries.

All 104 failures occurred at 240 calls in flight. WebSocket hit 37
stream limits. One HTTP/2 trial verified 5,039 of 5,106. It saw 38
failures in second four and 29 in second eight. The VM clock stepped
backwards by about 15 ms in the first interval. We counted 29 stream
limits, 36 confirmed non-dispatches and two uncertain writes in that
trial. Timing alone cannot establish the cause. The three HTTP/3
runs here completed with no errors. A [separate comparison](#release-results-with-the-renewal-change)
at this load lost an HTTP/3 session.

**Where did the time go?** The first four timings below follow verified
calls from the generator to the service handler, through upload, from
reply preparation to caller headers, and from headers through body
validation. They include time in the queues. Each cell is the median
of three run means, so the columns need not sum to one run's mean.
The service itself prepared a reply in under 0.01 ms by that measure.
CPU is process time per verified reply.

| Transport | In flight | To service ms | Upload ms | To headers ms | Read and check ms | Relay CPU µs | Exit CPU µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 64 | 132.3 | 0.1 | 151.8 | 8.4 | 1,711.5 | 1,712.8 |
| MASQUE HTTP/2 | 64 | 174.3 | 0.1 | 153.4 | 9.9 | 2,338.7 | 1,642.1 |
| MASQUE HTTP/3 | 64 | 297.3 | 0.2 | 437.7 | 10.8 | 5,030.6 | 4,487.5 |
| WebSocket | 240 | 641.1 | 0.6 | 417.0 | 192.1 | 2,058.9 | 2,383.6 |
| MASQUE HTTP/2 | 240 | 926.3 | 6.3 | 298.6 | 152.8 | 2,671.4 | 1,983.1 |
| MASQUE HTTP/3 | 240 | 277.8 | 0.2 | 1,993.1 | 31.2 | 5,837.7 | 4,992.1 |

At 240 in flight HTTP/2 spent about 926 ms reaching the service.
HTTP/3 spent about 1,993 ms returning headers. The latter recorded
8,538 early sends for 8,552 calls. A [one-round-trip opening](#what-one-round-trip-means)
can still take seconds when earlier calls occupy the data connection.
This [MASQUE implementation](device-transports.md) carries the
requests together on a single ordered data stream. Do not generalize
these figures to HTTP/3 clients that open a QUIC stream per request.

#### How long the TCP sender waited

On the same Linux VM, the [tcp suite](http-load.md#delay-packets-and-acknowledgements-in-docker)
sampled both directions of the busiest tunnel connection once per
second. We used 240 simultaneous 64 KiB POSTs and 64 KiB replies for
30 seconds with 200 ms packet RTT. Each pair ran three times in
alternating order. Only the two TCP carriers are in this comparison.
Keep these instrumented results separate from the unprofiled trials.

| Carrier | Send / receive ceilings | Complete | Verified / attempted | Median verified/s | Median p99 | Stream limits | Journal waits |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 3 / 3 | 14,724 / 14,831 | 177.55 | 4,252 ms | 107 | 8,243 |
| MASQUE HTTP/2 | 4 / 6 MiB | 1 / 3 | 6,449 / 6,699 | — | — | 250 | 3,569 |
| WebSocket | 64 / 64 MiB | 3 / 3 | 80,477 / 80,501 | 902.23 | 573 ms | 0 | 53 |
| MASQUE HTTP/2 | 64 / 64 MiB | 3 / 3 | 75,091 / 75,091 | 887.45 | 455 ms | 0 | 0 |

For each sender we divided the time limited by the other end's
advertised receive window and by its own send buffer separately by
[busy sending time](https://codebrowser.dev/linux/linux/include/uapi/linux/tcp.h.html#285).
The shares below pool complete trials with stable connections.
The two shorter HTTP/2 runs (9.47 and 19.18 seconds) contribute to
the attempt counts above only. Values round to one decimal place.

| Carrier | Send / receive ceilings | Relay waiting for exit window | Relay send buffer | Exit waiting for relay window | Exit send buffer |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 40.9% | 18.9% | 49.1% | 20.4% |
| MASQUE HTTP/2 | 4 / 6 MiB | 40.5% | 19.9% | 38.9% | 13.7% |
| WebSocket | 64 / 64 MiB | 0.2% | 0.0% | 0.0% | 0.0% |
| MASQUE HTTP/2 | 64 / 64 MiB | 0.0% | 0.0% | 0.0% | 0.0% |

**Why the difference matters.** At 1,000/s the bodies alone need
12.5 MiB in flight each way for one 200 ms round trip. With the
original ceilings the WebSocket senders typically saw about 3 MiB
of advertised window. After raising both ceilings they saw about
32 MiB. These are medians of the per-run medians. Raising the
ceilings in the isolated namespace allowed TCP to grow the buffers.
It did not preallocate 64 MiB for every exit.

Across all trials, 176,741 accepted requests, local response finishes
and caller verifications agreed. In second 29 of the second
higher-ceiling WebSocket run, eight calls never dispatched and 16
had uncertain outcomes. No additional request was recorded at the
test service. Neither the origin count nor these sampled TCP counters
can resolve those calls for a real caller. No writes were retried.
All 12 trials fell short of 1,000/s over the full run. With higher
ceilings the two carriers came within 2% of each other by median
rate. HTTP/2 had lower p99 in this set and no failed calls.

##### An authorization lapse during the TCP profile

The VM observer saw a 29.8 ms backward wall-clock adjustment about
29.1 seconds after resource measurement began in the WebSocket run
with 16 uncertain calls. The worker schedule starts about 100 ms
after resource measurement begins. That puts the adjustment near
the failures. These aggregate measurements cannot assign a cause
to the original 16 streams.

Six separate WebSocket traces with the higher ceilings verified
153,716 of 153,763 attempts. In the fourth trace the VM observer
recorded a 25.2 ms backward adjustment at about 11.86 seconds. The
caller saw one error in second 11 and 46 in second 12.

* The exit refused 16 openings because their authorization window
  had expired.
* The other 31 matched streams reset with `4006 AUTHORIZATION_STALE`
  after 3 to 22 ms at the exit. Thirty had confirmed their initial
  grant. None had logged a request end or sent any response bytes.
* The caller reported 30 uncertain POSTs and one `NOT_DISPATCHED`
  for those resets. All accepted request and finished reply counts
  matched the successful calls. No tunnel rotated or recovered.

A [grant](../crates/tunnel-exit-node/src/lib.rs) requires both a valid
monotonic deadline and wall time within its interval. Moving wall
time behind its start can invalidate a young grant. This explains
why a stream can reset well before a two-second timeout. We observed
a grant lapse in the repeat. We did not record each grant's clock
readings. Preserve the clock checks and [execution status](protocol.md)
when diagnosing a burst. Do not retry a write solely because of 4006.

#### What if only one TCP ceiling changes?

The [tcp-limits suite](http-load.md#delay-packets-and-acknowledgements-in-docker)
changes the send and receive ceilings independently on both ends of
the same simulated 200 ms link. This does not model changing just
the relay. We ran 24 more profiles on `e2385339`, with 240 POSTs in
flight, 64 KiB each way and the same sampler. Every pair of carriers
used a fresh namespace. The kernel readbacks matched the requested
settings for all 24 trials.

The last two columns show **receive-window / send-buffer** wait
shares of each sender's busy time. Rates and p99 are medians of
three completed trials. Wait shares sum counters across completed
trials with valid samples. All attempts count, including the failed
readiness check's workload.

| Transport | Send / receive ceilings | Complete | Verified / attempted | Verified/s | p99 ms | Uncertain POSTs | Relay sending | Exit sending |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 3 / 3 | 14,333 / 14,353 | 143.93 | 4,432 | 0 | 44.9% / 18.8% | 50.9% / 17.5% |
| MASQUE HTTP/2 | 4 / 6 MiB | 3 / 3 | 13,113 / 13,113 | 129.12 | 6,869 | 0 | 46.5% / 32.0% | 37.2% / 39.2% |
| WebSocket | 64 / 6 MiB | 3 / 3 | 8,400 / 8,400 | 70.11 | 8,831 | 0 | 28.0% / 0.0% | 27.9% / 0.0% |
| MASQUE HTTP/2 | 64 / 6 MiB | 3 / 3 | 9,154 / 9,154 | 85.68 | 9,691 | 0 | 26.9% / 0.0% | 25.6% / 0.0% |
| WebSocket | 4 / 64 MiB | 3 / 3 | 18,436 / 18,490 | 216.42 | 2,132 | 0 | 0.0% / 10.2% | 0.0% / 50.6% |
| MASQUE HTTP/2 | 4 / 64 MiB | 2 / 3 | 10,881 / 11,145 | — | — | 13 | 0.0% / 12.2% | 0.0% / 35.4% |
| WebSocket | 64 / 64 MiB | 3 / 3 | 85,829 / 85,829 | 928.12 | 538 | 0 | 0.2% / 0.0% | 0.0% / 0.0% |
| MASQUE HTTP/2 | 64 / 64 MiB | 3 / 3 | 78,258 / 78,266 | 843.46 | 629 | 0 | 0.2% / 0.0% | 0.0% / 0.0% |

* **Only send raised.** Throughput fell on both carriers. A bigger
  local queue cannot open a peer's receive window. Each WebSocket
  run had at least 13 MiB of unsent data in one direction in a
  sample. The second HTTP/2 run recorded one recovery and one change
  of generation. It verified all 3,272 replies including drain. Its
  stable TCP sample covers only the interior of the timed workload.
* **Only receive raised.** WebSocket improved to 216/s but 54 calls
  hit the stream limit. The exit still spent half its busy sending
  time limited by its own send buffer. On HTTP/2 one trial became
  unresponsive. Its two complete runs reached 211.91/s and 117.77/s.
* **Both raised.** The three WebSocket runs verified 916.45, 996.39
  and 928.12 calls/s without errors. They reached 1,000/s in 39 of
  90 full seconds. HTTP/2 reached 1,000/s in 17 of 90 with seven
  expired authorization windows and one other call that never
  dispatched. The original ceilings also caused 20 WebSocket
  stream-limit errors.

Across the 24 profiles, 238,404 of 238,750 attempts verified.
Accepted bodies and completed origin writes both totaled 238,404.
There were 34 clock adjustments, including ten backward observations,
and no delay queue drops. All trials missed 1,000/s over the full run.
The two 64 / 64 MiB series give different margins between carriers.
They agree that buffering on this link can change the rate more than
the choice of TCP carrier.

##### The stalled HTTP/2 profile

With a 4 MiB send ceiling and 64 MiB receive ceiling, the third
HTTP/2 run verified 775 of 1,039 attempts. The last success arrived
in second 3. The caller reported 251 calls that never dispatched,
12 timeouts and one HTTP deadline. Thirteen writes had uncertain
outcomes. The origin accepted and locally finished 775 requests.
The postflight probe failed. The runner marked the step incomplete
even though time spent draining brought it to 32.78 seconds.

The sampler saw four tunnel sockets, no failed owner renewal,
no journal wait, no recovery and no rotation. The data connection
was busy sending for only 5.29 seconds at the relay and 4.70 seconds
at the exit over a 29.41-second sample. Neither sender recorded a
receive-window limit. The relay sampled up to 16,744,182 bytes of
replay. Those counts alone cannot explain the loss of progress.
Six diagnostic repeats with the same ceilings verified 34,249 of
34,363 POSTs. In the second repeat, 114 requests hit a stream limit.
The origin accepted and finished 34,249 requests across the six runs.
No POST had an uncertain outcome and none of the runs reproduced
the sustained stall. [M6-C785](tasks.md) tracks the investigation.

##### What changed when the relay kept reading?

On `e5a52278` the owner can [process an inbound MASQUE record](device-transports.md#a-full-send-window)
while a previous write waits for transport credit. A serial-send
control timed out on both HTTP/2 and HTTP/3 after 15 seconds. With
the change, both real CONNECT tests passed in 25 successive repeats.
The fix preserves the outbound order and existing queue budget.
It addresses a specific way for the two directions to stall. The
earlier Linux stop did not record which operation was waiting.

We repeated all 24 TCP profiles with the new release relay. Each test
used 240 simultaneous POSTs with 64 KiB in each direction at 200 ms
packet RTT, with 1,100 starts/s for 30 seconds. The last two columns
give the percentages of busy sending time limited by the peer’s
receive window and the local send buffer, in that order. Timing
medians require three complete trials. Counts include early stops.

| Transport | Send / receive ceilings | Complete | Verified / attempted | Verified/s | p99 ms | Uncertain POSTs | Relay sending | Exit sending |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 3 / 3 | 15,938 / 15,965 | 183.97 | 3,166 | 0 | 40.7% / 29.7% | 51.1% / 27.1% |
| MASQUE HTTP/2 | 4 / 6 MiB | 2 / 3 | 12,157 / 12,294 | — | — | 0 | 50.9% / 29.9% | 30.3% / 47.1% |
| WebSocket | 64 / 6 MiB | 3 / 3 | 8,867 / 8,867 | 94.18 | 9,150 | 0 | 20.0% / 0.0% | 21.4% / 0.0% |
| MASQUE HTTP/2 | 64 / 6 MiB | 3 / 3 | 9,884 / 9,884 | 99.01 | 9,822 | 0 | 36.0% / 0.0% | 33.3% / 0.0% |
| WebSocket | 4 / 64 MiB | 3 / 3 | 20,431 / 20,478 | 225.27 | 2,093 | 0 | 0.0% / 12.6% | 0.0% / 64.6% |
| MASQUE HTTP/2 | 4 / 64 MiB | 2 / 3 | 12,981 / 13,178 | — | — | 0 | 0.0% / 12.7% | 0.0% / 28.0% |
| WebSocket | 64 / 64 MiB | 3 / 3 | 66,340 / 66,341 | 828.79 | 762 | 0 | 0.3% / 0.0% | 0.2% / 0.0% |
| MASQUE HTTP/2 | 64 / 64 MiB | 3 / 3 | 79,401 / 79,401 | 871.98 | 741 | 0 | 0.2% / 0.0% | 0.0% / 0.0% |

The origin accepted and finished exactly the 225,999 requests that
the caller verified in 226,408 attempts. All final probes passed.
There were 408 stream-limit errors and one additional request that
never dispatched. No POST had an uncertain outcome. No run averaged
1,000/s.

* The third HTTP/2 run with 4 / 64 MiB ceilings verified 4,667 of 4,864
  POSTs. The owner recorded 2,976 waits for journal space. The caller
  hit 197 stream limits in seconds 24 and 25. There were verified
  replies in seconds 28 and 29, followed by a successful probe. At
  4 / 6 MiB the third HTTP/2 run hit 137 stream limits. Both runs
  ended before 30 seconds. Neither reproduced the sustained stall.
* With both ceilings at 64 MiB, HTTP/2 reached 1,000/s in 21 of 90
  full seconds and WebSocket in nine. The order reversed from the
  previous set. The same WebSocket implementation ranged from
  482.93 to 881.47/s on this build. The three HTTP/2 runs ranged from
  843.77 to 910.88/s. A single comparison cannot establish a speedup.

The slow WebSocket run is a useful example of **where to measure**.
The mean time from caller start to service fell to 122 ms from
134–135 ms in the other two runs. But from the service preparing the
reply to the caller seeing headers, it took 315 ms instead of
111–115 ms. In this direction the sampled data connection recorded
53 retransmissions and a median congestion window of 7.31 MiB.
The other two WebSocket samples recorded zero retransmissions.
A stream sending 1,000 such replies per second needs 12.5 MiB
in flight over 200 ms for bodies alone. The queue reported zero drops,
and the profile requested no random loss. The socket counters cannot
tell us what triggered those retransmissions.

##### Which direction slowed down?

We repeated both the original 4 / 6 MiB profile and the 64 / 64 MiB
profile with 240 simultaneous POSTs using the same build, machine
and simulated link. These are the 12 new results. As before, both
sender columns give receive window / send buffer wait as a share of
busy time across complete trials.

| Transport | Send / receive ceilings | Complete | Verified / attempted | Verified/s | p99 ms | Uncertain POSTs | Relay sending | Exit sending |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 MiB | 3 / 3 | 14,615 / 14,755 | 166.68 | 2,796 | 0 | 39.9% / 19.0% | 54.2% / 14.6% |
| MASQUE HTTP/2 | 4 / 6 MiB | 1 / 3 | 8,721 / 9,096 | — | — | 4 | 37.1% / 29.4% | 46.1% / 29.0% |
| WebSocket | 64 / 64 MiB | 3 / 3 | 72,326 / 72,326 | 927.77 | 588 | 0 | 0.0% / 0.0% | 0.4% / 0.0% |
| MASQUE HTTP/2 | 64 / 64 MiB | 3 / 3 | 82,526 / 82,532 | 936.86 | 675 | 1 | 0.5% / 0.0% | 0.0% / 0.0% |

The service accepted and finished 178,188 requests in 178,709 timed
attempts. All final probes succeeded. There were no recoveries.
We kept all five uncertain POSTs in the failure count.

With **both ceilings at 64 MiB**, the six trials per transport in
the two sets give a more useful comparison. A denotes the earlier
set and B the repeat. Times are means for verified calls. The outbound
leg runs from caller start to the service. The return leg runs from
service readiness to arrival of response headers. Each retransmission
count and median congestion window (cwnd) covers just the corresponding
direction of the sampled TCP data connection.

| Run | Transport | Verified/s | Errors | Outbound ms | Relay retransmits | Relay cwnd MiB | Return ms | Exit retransmits | Exit cwnd MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | WebSocket | 828.79 | 0 | 135 | 0 | 457.32 | 115 | 0 | 464.69 |
| A2 | WebSocket | 881.47 | 1 | 134 | 0 | 458.69 | 111 | 0 | 473.24 |
| A3 | WebSocket | 482.93 | 0 | 122 | 0 | 460.19 | 315 | 53 | 7.31 |
| B1 | WebSocket | 498.74 | 0 | 288 | 66 | 9.68 | 143 | 0 | 37.16 |
| B2 | WebSocket | 927.77 | 0 | 124 | 0 | 459.13 | 109 | 0 | 483.67 |
| B3 | WebSocket | 965.57 | 0 | 116 | 0 | 459.25 | 107 | 0 | 460.63 |
| A1 | MASQUE HTTP/2 | 871.98 | 0 | 133 | 0 | 185.54 | 114 | 0 | 244.30 |
| A2 | MASQUE HTTP/2 | 843.77 | 0 | 135 | 0 | 181.79 | 120 | 0 | 229.75 |
| A3 | MASQUE HTTP/2 | 910.88 | 0 | 127 | 0 | 187.85 | 111 | 0 | 262.79 |
| B1 | MASQUE HTTP/2 | 829.14 | 0 | 135 | 0 | 183.48 | 119 | 0 | 235.37 |
| B2 | MASQUE HTTP/2 | 936.86 | 6 | 121 | 0 | 182.10 | 112 | 0 | 230.75 |
| B3 | MASQUE HTTP/2 | 955.93 | 0 | 119 | 0 | 193.78 | 109 | 0 | 242.49 |

* HTTP/2 verified 161,927 of 161,933 POSTs. Its median rate was
  891.43/s with a median p99 of 717 ms. All six failures occurred
  in second nine of B2. Five openings expired and one POST was
  interrupted with an uncertain outcome.
* WebSocket verified 138,666 of 138,667 POSTs. Its median was
  855.13/s with a median p99 of 759 ms. The single failure occurred
  before dispatch. Its fastest trial reached 965.57/s.
* HTTP/2's 4.2% lead in the medians was smaller than the variation
  within either transport. HTTP/2 met 1,000/s in 49 of 180 full
  seconds and WebSocket in 35. Neither sustained the target.

When WebSocket slowed in B1, **the delay changed direction**. The
outbound leg grew to 288 ms and the relay reported 66 retransmissions.
In A3 the return leg took 315 ms and the exit reported 53. Both
slow directions had a median congestion window below the 12.5 MiB
required for 1,000 bodies/s. In the other four WebSocket trials the
directional counters reported zero retransmissions. Host utilization
was 38–39% in the two slow trials and 73–76% in the other four. That
pattern does not establish CPU saturation. No random loss was
configured and the delay queue reported no drops. These observations
identify where to look on a real link. They do not identify what
caused the retransmissions.

The **original ceilings** also produced an incomplete HTTP/2 run
worth investigating. In the second trial, the last replies before a
long pause arrived in second 24. Seconds 32–34 had 185 requests that
never dispatched and four HTTP deadlines with uncertain outcomes.
Another 51 replies arrived in second 51, outside the requested
30-second window. Among completed calls, the longest time to the
service was 27.23 seconds and the longest response body gap was
26.89 seconds. The previous 4 / 64 MiB trial had a maximum body
gap of 0.82 seconds among its few completed calls. These maxima
describe successful calls and cannot identify an individual failure. The origin accepted and finished 3,902 calls and
the caller verified all 3,902, out of 4,131 attempts. No session
recovery occurred. The 40 earlier stream limits, 89 journal waits
and 14,458,305 peak sampled replay bytes give context. They do not
explain the pause. This case and the [previous stall](#the-stalled-http2-profile)
remain open under M6-C785.

##### When both TCP queues were empty

A fresh round of [24 TCP profiles](http-load.md#delay-packets-and-acknowledgements-in-docker)
on the same `e5a52278` release binaries kept the individual samples
as well as the aggregate. This time we could distinguish a long
pause with data queued at the sender from one with idle sockets.
The caller verified 226,283 of 227,221 POSTs. The origin accepted
and finished 226,283 requests. There were 644 stream limits, 267
requests that never dispatched, ten exit refusals and 17 uncertain
POSTs. No session recovered.

We counted intervals spanning at least two seconds of consecutive
samples with no change in either direction's TCP acknowledged bytes
or busy time. Both sockets also had empty send and receive queues
and no unsent bytes at each observation. This happened in **all six
HTTP/2 MASQUE trials with a 4 MiB send ceiling** and none of the
other 18 trials. The minimum advertised window is the smaller of
the two directions across samples in the longest pause. Times give
the observed span, rounded to 0.01 s, with about one sample per second.

| Send / receive ceilings | Round | Verified / attempted | Pauses | Longest pause (s) | Minimum window (MiB) | Final probe passed |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| 4 / 6 MiB | 1 | 3,837 / 3,837 | 2 | 3.06 | 3.00 | Yes |
| 4 / 6 MiB | 2 | 480 / 743 | 3 | 8.11 | 3.00 | No |
| 4 / 6 MiB | 3 | 2,871 / 3,042 | 1 | 3.04 | 3.00 | Yes |
| 4 / 64 MiB | 1 | 4,876 / 4,884 | 2 | 3.07 | 22.43 | Yes |
| 4 / 64 MiB | 2 | 3,396 / 3,611 | 1 | 4.06 | 25.99 | Yes |
| 4 / 64 MiB | 3 | 2,232 / 2,381 | 2 | 3.04 | 32.00 | Yes |

In the second 4 / 6 MiB trial, all 480 successes arrived by second
three. The three quiet intervals spanned approximately seconds 4–12,
14–22 and 24–31. The last includes the final drain. There were
262 `NOT_DISPATCHED` and one timeout with an uncertain outcome.
The sampled actor queue stayed empty, and the peak retained replay
was 17,254,690 bytes. No failed owner renewal or recovery was recorded.

The other 16 uncertain POSTs occurred on WebSocket with both ceilings
at 64 MiB. That run also had two expired openings and two other
requests that never dispatched. Its TCP samples did not show the
same pauses. The final probe succeeded. In that run a wall-clock
correction of −5.605 ms in an 8.133 ms sampling interval still
left the wall clock moving forward across the two samples. Those
samples cannot establish the time seen by an individual stream.

The TCP observations narrow the HTTP/2 investigation. Raising
only the receive ceiling did not remove the pauses. At the sampled
instants, TCP had room to send and no data queued on the connection.
A larger receive buffer cannot make an application submit more data.
We then sampled the CONNECT driver's send credit and read activity
alongside the tunnel's own grants and acknowledgement queues.

##### Why a Ping could stop a busy exit

On a direct MASQUE exit the receiving task answers a Ping on the same
CONNECT stream that the sending task uses for replies. Both tasks
can advance an unfinished write. The underlying HTTP writer only has to
remember the last task that asked to be woken. If the reader finished
the previous send while answering a Ping, the sender could sleep until
its five-second timer fired. The reverse order could leave the reader
asleep until its 25-second silence check. The connection stayed open.

A separate diagnostic build of `e5a52278` counted operations on both
ends, without recording messages, addresses or credentials. We ran
18 HTTP/2 MASQUE trials on the 200 ms Linux link with 64 KiB in each
direction. The TCP send ceiling was 4 MiB. Each half of the trials used
a different receive ceiling, 6 or 64 MiB. The counts below describe
this instrumented run only.

| Concurrent calls | Trials with a pause | Writer pauses | Reader pauses | Verified / attempted | Uncertain writes |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 128 | 3 of 6 | 3 | 0 | 31,586 / 31,586 | 0 |
| 240 | 12 of 12 | 14 | 2 | 49,855 / 51,062 | 1 |

The exit counted 53 Pings in 52 sample intervals. For each interval
where the Ping count rose, we checked when the exit next polled the
reader and the application flush. We counted a pause after at least two
seconds of unchanged polls. At least one sample in the interval had
to show that the CONNECT write and credit wait had finished.
Writer pauses required a full
outbound queue and pending output. Reader pauses required no read in
progress. The other tasks kept running. Writer pauses measured
4.71–4.98 seconds and reader pauses 24.93–24.94 seconds from the first
sample with the Ping. These sampled intervals understate the exact gap
between polls. Several trials had more than one pause.

The origin recorded 81,441 receipts. The 1,207 failed calls comprised
686 stream limits, 516 pre-dispatch refusals, four exit rejections and
one interrupted POST. The last outcome stays uncertain. Matching
receipt totals do not prove what happened to an individual call.

Two [isolated tests](../crates/tunnel-masque/src/socket/tests.rs)
reproduced both missing notifications. In the
[real mTLS test](../crates/tunnel-masque/tests/device.rs) the fourth
64 KiB message stalled with a full 256 KiB stream. The relay sent a
Ping before it drained the data. Both HTTP/2 and HTTP/3 hit the
12-second deadline with the old socket. On `18ca9a87` both passed
25 consecutive rounds. The relay received the four messages in order,
one Pong, a further message and a Close. Each run also checked the
original Ping at the exit. The adapter now wakes both interested tasks
when the carrier becomes writable or one task completes the write. The
socket, queue, window and timeout limits are unchanged.

We repeated the same 18 instrumented trials on `18ca9a87`, using
identical input scripts and the same counter definitions. **None of
the 54 observed Pings had a matching pause.** All 18 trials finished,
up from 12. At 128 simultaneous calls the exit verified 39,506 of
39,506. At 240 it verified 75,653 of 75,818. The origin accepted
and finished 115,159 in total. No session recovered.

Of the 165 failures, 119 hit stream limits and two hit admission
limits. In one 4 / 64 MiB trial, the exit rejected 31 expired
openings in second eight. The caller then reported 13 interrupted
POSTs with uncertain outcomes in second nine. The socket counters
continued to advance. The VM wall clock stepped back later in the run.
These counts cannot establish a common cause. Neither the higher
number of verified calls nor the timed samples establish the speed
of the release binaries. An initial attempt at this diagnostic used
incompatible counter widths and produced no valid trace. We excluded
it and repeated the complete set.

Earlier trials without these counters cannot establish whether the
same issue caused each stall. The WebSocket path uses a different
adapter.

##### TCP progress after the split socket repair

Using the release binaries from `18ca9a87`, we repeated the
[24-trial packet check](#when-both-tcp-queues-were-empty) without the
extra internal counters. The caller again had up to 240 POSTs in flight,
each with 64 KiB in each direction. Each row covers three 30-second
trials. The two TCP ceilings are send / receive. The rate and p99
are medians of the three results. Rates include the final drain.

| Transport | TCP MiB | Verified / attempted | Verified/s | p99 ms | Full seconds at 1,000/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 | 14,090 / 14,142 | 184 | 2,773 | 0 / 90 |
| MASQUE HTTP/2 | 4 / 6 | 16,625 / 16,646 | 192 | 3,402 | 0 / 90 |
| WebSocket | 64 / 6 | 7,033 / 7,089 | 73 | 11,747 | 0 / 90 |
| MASQUE HTTP/2 | 64 / 6 | 8,856 / 8,856 | 88 | 10,396 | 0 / 90 |
| WebSocket | 4 / 64 | 21,070 / 21,096 | 229 | 1,862 | 0 / 90 |
| MASQUE HTTP/2 | 4 / 64 | 23,160 / 23,175 | 254 | 1,889 | 0 / 90 |
| WebSocket | 64 / 64 | 60,858 / 60,858 | 669 | 847 | 8 / 90 |
| MASQUE HTTP/2 | 64 / 64 | 78,778 / 78,778 | 858 | 1,013 | 17 / 90 |

With the 4 MiB send ceiling, the original HTTP/2 carrier had pauses
with empty TCP queues in **six of six** trials. Only two finished.
The new one finished **six of six** and had **zero** such pauses.
It verified 39,785 of 39,821 calls. There were 35 stream limits and
one pre-dispatch refusal. These tests still missed the rate target.
With both ceilings at 64 MiB, the HTTP/2 median was higher and
WebSocket had a lower median p99. The WebSocket rates ranged from
465 to 874/s. HTTP/2 ranged from 853 to 892/s.

Across all 24 runs the caller verified **230,470 of 230,640** attempts.
The origin received and finished 230,470. There were 113 stream limits,
57 pre-dispatch refusals and no uncertain writes. The TCP sampler
collected 709 timed observations and 40 more during drain. No trial
had the previous two-second silence with both TCP queues empty.

**Increasing only the send ceiling hurt both transports.** In the
third HTTP/2 run with 64 / 6 MiB limits the exit recovered once.
All 3,085 replies verified and the final probe passed. The longest
pause in a response was 8.64 seconds. TCP recorded 222 retransmissions
towards the exit and 188 towards the relay. The data socket changed
during drain. The VM clock stepped back by 33.802 ms during the
run. The evidence does not identify the trigger of that recovery.
A separate diagnostic repeated six HTTP/2 runs at 64 / 6 MiB and
three at 64 / 64 MiB. The data connection changed in one of the
six asymmetric runs. The exit opened its replacement about 33.2 s
after the start, during drain. Both control sockets (one for each
exit) stayed connected. The measured exit verified all 5,207 replies.
The network namespace recorded 622 TCP retransmissions and two TCP
timeouts. These counters cover all its sockets. They cannot tell us
which socket caused the recovery.

Across those nine runs the origin finished 95,751 replies, matching
the verified count. Another 27 openings expired in one 64 / 64 MiB
run. None of 29 observed Pings matched the earlier pause. No POST
had an uncertain outcome. See M6-C796 in the [task tracker](tasks.md).

##### TCP ceilings after the renewal change

**Raising both ceilings mattered more than switching transports.**
With 64 MiB for both sending and receiving, HTTP/2 MASQUE and
WebSocket were within 1% on median throughput. All **151,994 POSTs**
at that setting verified. The [next three runs](#repeating-the-64-mib-comparison)
changed the ranking. Neither sustained 1,000/s.

The [TCP profile](http-load.md#delay-packets-and-acknowledgements-in-docker)
sampled the busy connection once a second. Both hosts in the
test used the same TCP auto-tuning ceilings, in send / receive order.
Each row uses three attempts at 240 concurrent POSTs, 64 KiB in each
direction over 200 ms of packet delay, on `0dcfb6aa`. We changed
which transport went first. A dash means a trial stopped early. Counts
still include the partial trial. Rates and p99 are medians. The last
column counts full seconds with at least 1,000 verified calls.

| Transport | TCP MiB | Full runs | Verified / attempted | Verified/s | p99 ms | Errors | Uncertain POSTs | Seconds at 1,000/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 4 / 6 | 3 / 3 | 14,804 / 14,807 | 177.65 | 2,957 | 3 | 0 | 0 / 90 |
| MASQUE HTTP/2 | 4 / 6 | 2 / 3 | 15,208 / 15,424 | — | — | 216 | 0 | 0 / 82 |
| WebSocket | 64 / 6 | 3 / 3 | 6,696 / 6,754 | 50.21 | 11,993 | 58 | 0 | 0 / 90 |
| MASQUE HTTP/2 | 64 / 6 | 3 / 3 | 6,687 / 6,708 | 68.01 | 12,722 | 21 | 0 | 0 / 90 |
| WebSocket | 4 / 64 | 3 / 3 | 20,654 / 20,691 | 220.70 | 2,107 | 37 | 1 | 0 / 90 |
| MASQUE HTTP/2 | 4 / 64 | 3 / 3 | 22,953 / 22,998 | 247.31 | 1,966 | 45 | 0 | 0 / 90 |
| WebSocket | 64 / 64 | 3 / 3 | 71,912 / 71,912 | 880.07 | 780 | 0 | 0 | 18 / 90 |
| MASQUE HTTP/2 | 64 / 64 | 3 / 3 | 80,082 / 80,082 | 887.81 | 629 | 0 | 0 | 19 / 90 |

* **64 / 6 MiB.** Increasing only the send ceiling produced the
  lowest rates. Across both directions on six data connections the
  samples counted 3,313 retransmissions. The median advertised
  window was about 3 MiB per direction. No shaper drops were
  recorded. Retransmissions alone cannot identify packet loss.
  Two HTTP/2 data connections recovered. One trial verified 2,379
  of 2,379 calls, the other 2,605 of 2,626. Its 21 failed calls
  were confirmed undelivered.
* **4 / 64 MiB.** We observed zero data connection retransmissions.
  The exit sending replies still spent 70% of its busy TCP time
  limited by the send buffer on WebSocket and 33% on HTTP/2.
* **64 / 64 MiB.** Each direction spent less than 0.2% of aggregate
  busy time waiting on either buffer limit. WebSocket ranged from
  562 to 928/s. The slowest trial accounted for all 83 observed
  retransmissions, on the return path. HTTP/2 ranged from 815 to
  915/s. The caller reached the service in 128 ms on WebSocket and
  130 ms on HTTP/2. Reply preparation to headers took 112 and
  113 ms, respectively, using the median of each set of run means.

Across the 24 attempts the caller verified **238,996 of 239,376**.
The service received and finished 238,996. There were 292 stream
limits, eight expired openings, 79 confirmed non-dispatches and one
uncertain write. With 4 / 6 MiB the second HTTP/2 attempt ended at
22.13 seconds with 202 stream limits. The [generator](../scripts/http-load.cjs)
stops scheduling after 24 consecutive errors on a worker. In this run
the exit remained available and there was no connection recovery.
With 4 / 64 MiB, a WebSocket trial saw a 65 ms backward clock
correction, six expired openings and an interrupted POST. Matching
service and caller totals cannot settle an individual write.

These limits applied to the isolated test network. A ceiling is
different from the memory a busy socket actually uses. Measure
both directions and budget for active connections before changing
the limits on a shared relay.

##### Repeating the 64 MiB comparison

A second set of three trials changed the ranking. With all six runs
per transport, **HTTP/2 MASQUE delivered 42% more verified POSTs/s**
at the median. Neither transport sustained 1,000/s. Each trial used
240 concurrent 64 KiB POSTs over a 200 ms round trip, with the send
and receive ceilings both at 64 MiB. The last column counts whole
seconds that reached 1,000 verified replies.

| Transport | Verified / attempted | Median verified/s | Range per second | Median p99 ms | Seconds at 1,000/s |
| --- | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 115,830 / 115,842 | 628.64 | 186.5–928.3 | 868 | 18 / 180 |
| MASQUE HTTP/2 | 159,700 / 159,756 | 893.81 | 814.8–917.2 | 631 | 39 / 180 |

The slowest WebSocket trial had 572 retransmissions towards the
exit and 1,209 towards the relay. These were samples from the two
ends of the data connection. The median congestion window on the
return path was 3.6 MiB. It took 301 ms on average to reach the
service and 883 ms to get headers back after the reply was ready.
The six HTTP/2 trials recorded no data connection retransmissions.

The [12-run TCP repeat](http-load.md#delay-packets-and-acknowledgements-in-docker)
also measured the 4 / 6 MiB setting. It verified 156,899 of 157,155
across both settings. The service received and finished 156,899.
At 4 / 6 MiB, 188 calls hit stream limits. At 64 / 64 MiB, 12
WebSocket and 56 HTTP/2 openings expired. Both affected runs
recorded a backward clock adjustment. No POST had an uncertain
outcome. The observations do not separate transport effects from
the VM's clock and TCP behavior.

##### When the exit never saw the request head

On `18ca9a87` we enabled the existing failure logs on both sides and
matched records by stream within each trial. The fixture retained
bounded counts, timing ranges and fixed status labels. It did not
retain request contents. We ran six trials for each of three settings
that had shown interrupted POSTs. All had 240 calls in flight, 64 KiB
in each direction and a 200 ms packet delay round trip. The settings
differ by transport, so these counts cannot rank their speeds.

| Transport and TCP ceilings | Complete trials | Verified / attempted | Uncertain POSTs |
| --- | ---: | ---: | ---: |
| WebSocket, 64 / 64 MiB | 6 of 6 | 164,857 / 164,871 | 2 |
| MASQUE HTTP/2, 4 / 64 MiB | 5 of 6 | 37,933 / 37,965 | 0 |
| MASQUE HTTP/3, UDP | 6 of 6 | 14,530 / 14,559 | 28 |

**All 30 uncertain calls had matching exit records reporting no
dispatch.** The relay lacked that proof when it answered the caller.

* In the two WebSocket cases, the relay had sent neither a positive
  confirmation nor a request head. The pending streams ended at
  18–31 ms with `AUTHORIZATION_UNAVAILABLE`. A failed catalog read
  or failure to queue the confirmation can produce this code.
* In two HTTP/3 bursts, 13 calls and then 15 calls received one
  confirmation each. The relay had sent each 64 KiB body. The exit
  recorded no contiguous input and no request head before invalidation,
  708–765 ms after stream creation. The relay received reset
  `4006 AUTHORIZATION_STALE`. The [grant clock](protocol.md#reserved-http-openings)
  starts at the offer, before stream creation. A confirmation does
  not restart it. These resets came after a confirmation, when a
  reset alone cannot exclude dispatch.
* In a separate WebSocket burst, five streams expired **before**
  confirmation. The exit reported no dispatch and the caller received
  `NOT_DISPATCHED` for all five. Another seven openings in that burst
  and one on HTTP/3 were rejected as expired. All 32 other failures
  hit stream limits on HTTP/2.

One HTTP/2 trial failed during warm-up when the VM clock stepped back
by 108 ms. It contributed no timed requests. A separate rerun verified
7,931 of 7,931. The original trials verified 217,320 of 217,395.
The origin received and finished 217,320. These diagnostics do not
classify earlier incidents on different builds. Keep the caller's
uncertain result and check the destination's operation record before
submitting a write again.

##### When the first DATA frame reached the exit

We repeated the 64 KiB POSTs using a diagnostic build of `18ca9a87`.
Both processes shared one Linux monotonic clock. We matched the first
request DATA frame on each stream to the control confirmation on that
stream. The only new measurements were fixed event labels, stream
numbers and times. A local send completing means the transport accepted
the message. QUIC can still have data queued or awaiting retransmission.

On 17 complete 30-second trials with a 200 ms round trip, the caller
verified **39,398 of 39,409** timed attempts. In each completed trial the origin's
receipt and completion totals matched the number of verified replies.
Pooled timings below use those verified calls. Values are medians in milliseconds
except for the nearest-rank p95 column.

| In flight | Full runs | Verified / attempted | Relay queue | Local send | Send to exit read | p95 send to read | Read to actor | Control confirmation |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | 3 / 3 | 5,926 / 5,926 | 0.051 | 0.014 | 149.5 | 1,147.4 | 0.060 | 100.2 |
| 128 | 3 / 3 | 6,635 / 6,640 | 0.054 | 0.015 | 259.4 | 2,062.1 | 0.077 | 100.3 |
| 240 | 11 / 12 | 26,837 / 26,843 | 0.053 | 0.014 | 1,972.7 | 3,936.6 | 0.102 | 100.2 |

At 240 in flight the median delay **after the relay finished its local
send** was almost two seconds. The actor usually handled the first
frame within a fraction of a millisecond once the exit read it.
The control confirmation took about 100 ms at the median on all
three workloads. It travels on a separate connection. These measurements
include the transport buffers on both sides, packet delivery and the
exit reader's scheduling. They cannot separate those costs.

Three interrupted POSTs in a single 240-call run had the same sequence.

1. The first frame waited 51.7–53.2 ms in the relay queue. Its local
   send took less than 0.05 ms.
2. The exit accepted one confirmation. It queued no renewal on these
   streams before their grants expired 772–775 ms after confirmation.
3. The first frame reached the exit reader 6.35–6.56 s after the send
   finished, already 4.86–5.07 s past invalidation. The exit processed
   the frame within 0.36 ms of reading it. No request head reached the
   HTTP adapter on any of those streams.

The exit logged no dispatch and the owner received `4006`. The caller
correctly retained three uncertain outcomes. The run had no recorded
clock jump, simulated queue drop or kernel UDP receive-buffer error.
Seven other attempts were refused and one was confirmed undelivered.
An eighteenth trial stopped during warm-up with a 121 ms clock
correction and no timed requests. A separate repeat verified all
2,744 requests at 80.46/s. Keep that result outside the table.

The timing build changes the work per request. Compare throughput on
the [release build](#concurrency-after-the-exit-change). For a busy
direct exit, reduce concurrent POSTs first if the control path is
healthy and the first data frame is arriving seconds later.

##### Renewals on a busy HTTP exit

On a busy exit, many grants can become due at the same 100 ms check.
The control writer has 16 slots. If the next renewal cannot enter
the queue, the exit keeps its challenge. Previously it waited for
another tick. The writer could already have room a fraction of a
millisecond later.

With [Small-256](protocol.md#authorization-deadlines-during-transfer)
the exit can resume the batch when half the slots are free. The
prepared challenge retains its nonce and deadline. Each later stream
must still be eligible on both clocks. A critical reply takes priority.
The next tick replaces the list. All other profiles keep the timer.

Each comparison used 12 pairs of 30-second trials at 200 ms of packet
delay round trip. We alternated which arm ran first. Each trial sent
64 KiB each way with 240 calls in flight and up to 1,100 starts/s on
one HTTP/3 MASQUE exit. A diagnostic build marked the first tick
where a stream needed renewal and its first successful enqueue.
Wait percentiles pool streams with both markers in that
order. Streams whose grants expired before enqueue are absent from
those percentiles and included in the outcome counts.

| Diagnostic build | Schedule | Verified / attempted | Uncertain POSTs | Timed enqueues | Median wait ms | p95 wait ms | Median verified/s | Median p99 ms |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Prototype | Timer | 27,578 / 27,595 | 17 | 10,784 | 200.338 | 799.243 | 70.06 | 5,034 |
| Prototype | Writer capacity | 29,860 / 29,862 | 1 | 10,922 | 0.060 | 0.985 | 74.02 | 5,120 |
| `0dcfb6aa` | Timer | 29,444 / 29,451 | 6 | 15,428 | 300.109 | 799.817 | 76.80 | 5,151 |
| `0dcfb6aa` | Writer capacity | 27,714 / 27,715 | 0 | 14,586 | 0.072 | 1.022 | 72.87 | 5,331 |

The prototype rescanned every stream on a wake. In the timer arm
17 uncertain calls came from two trials. Their renewals were due
for at least 700 ms and never entered the writer. With wakeups one
POST was uncertain and one was confirmed undelivered. Neither had
become due. The first was invalidated 8 ms after confirmation in
a trial with a backward clock step. None of these 19 calls reached the
test service. That observation was available to the diagnostic build.
It does not let a caller replay an uncertain POST.

On `0dcfb6aa` the wake continues only the original sorted batch.
The timer control uses the same binary with the wake disabled.
The first 24 trials verified 25,711 of 25,712 with the timer and
26,420 of 26,421 with wakeups. Timer runs five and eleven stopped
during warm-up before timed requests. We repeated both pairs in
the same order and used the replacements for the balanced table.
In the initial ten complete pairs each schedule led five times.

The six uncertain writes in the balanced table came from the two
timer repeats. No renewal for those calls reached the writer in
the 700–800 ms between first eligibility and invalidation. Their
first DATA arrived 441–1,626 ms after invalidation. Each schedule
also had one rejection. Neither schedule reached 1,000/s in any
run. The wake led seven pairs on rate, but its median across runs
was lower. Median combined relay and exit CPU was 11.33 ms per
reply with wakeups and 11.11 ms with the timer. Median Redis
script counts were 3.69 and 2.89 per verified reply.

The queue wait shrank consistently. The experiment does not
establish that the wake alone prevents failed writes or raises
throughput. The VM recorded UDP receive errors and clock changes
in both arms. Compare release binaries separately.

##### Release results with the renewal change

We then switched between two release builds. The relay binaries
matched byte for byte. Only the exit binary changed. We kept the
same 240 concurrent POSTs, HTTP/3 MASQUE, 200 ms packet delay and
alternating order as in the timing experiment.

**All first attempts count for reliability.** The timer on `18ca9a87`
verified 27,245 of 27,265. Three calls were rejected and 17 writes
had uncertain outcomes. The wake on `0dcfb6aa` verified 27,341 of
27,660. Seven calls were rejected. One session ended early at
26.87 seconds and accounted for the other 312 failures.

In that run the caller verified 597 of 909 POSTs. The relay reported
129 as undelivered. There were 182 interrupted streams and one
caller-side HTTP/2 internal error. The origin received and finished
598 POSTs. At least one operation reached the service without a
verified reply. The caller cannot identify that operation from
aggregate counts. All 183 outcomes remain uncertain. The last
session snapshot was unavailable. There were no recorded shaper
drops or UDP receive buffer errors in that run. We have not
identified the cause. Check the destination before resubmitting
any of these writes.

We repeated the fourth pair in its original order with fresh requests.
The timer verified 2,606 of 2,606 and the wake verified
3,277 of 3,277. The table uses those two runs in place of the
incomplete pair. Counts are totals for 12 complete pairs. The other
columns are medians across trials. CPU sums the relay and the exit
per verified reply.

| Schedule | Verified / attempted | Uncertain POSTs | Verified/s | p99 | CPU per reply | Redis scripts per reply |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Timer | 27,381 / 27,398 | 17 | 68.9 | 5.04 s | 11.35 ms | 3.00 |
| Writer wake | 30,021 / 30,028 | 0 | 71.6 | 5.00 s | 10.91 ms | 2.80 |

The writer wake led on rate in 5 of 12 pairs. Calculating the
percentage change inside each pair first gives a median change of
-1.4% in verified rate and -10.2% in p99. Both arms recorded UDP
receive buffer errors. Neither reached 1,000/s. A shorter renewal
queue wait does not establish an end-to-end throughput gain or
safe operation at this concurrency. Keep the failed trial in the
deployment decision.

##### What limited the QUIC data connection?

In all 18 HTTP/3 trials the slower direction also had more bytes
retained by its sender. At 240 concurrent POSTs, **five runs slowed
on replies and one on requests**. A larger connection window alone
would have left the observed congestion window unchanged.

A local diagnostic build of `0dcfb6aa` recorded Quinn's transport
counters at most once every 100 ms while polling the data connection.
We used six 30-second runs at each concurrency, with 200 ms of packet
delay, 64 KiB each way and a 32 MiB local QUIC send window. We
excluded the first second and the drain from the transport samples.
These timing probes are absent from the release.

| In flight | Sender | Congestion window MiB | Data in flight MiB | Retained MiB | Write credit MiB | Near congestion window | Data queued |
| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 64 | Relay | 1.24 | 0.84 | 2.44 | 27.72 | 59.3% | 82.3% |
| 64 | Exit | 1.12 | 0.84 | 3.09 | 27.31 | 66.8% | 87.2% |
| 128 | Relay | 0.96 | 0.77 | 7.01 | 23.66 | 72.9% | 86.4% |
| 128 | Exit | 0.88 | 0.72 | 1.75 | 27.58 | 61.2% | 88.0% |
| 240 | Relay | 1.55 | 0.75 | 0.84 | 28.76 | 11.0% | 56.0% |
| 240 | Exit | 0.82 | 0.76 | 15.21 | 15.30 | 89.6% | 99.7% |

The byte columns show the median of six run medians. Write credit is
the smaller of remaining peer connection credit and available local
send space. Retained data includes some acknowledged bytes awaiting
reclamation. The last two columns give the median percentages of
samples with at least 95% of the congestion window in flight and with
pending stream data, respectively. They describe active samples.
They cannot measure time spent blocked.

* **Connection credit.** All 10,346 samples had positive write
  credit. The largest observed retained buffer was 17.34 MiB. Brief
  stalls between samples and limits on an individual stream remain
  possible.
* **Congestion and pacing.** The run medians for bytes in flight
  ranged from 0.55 to 1.14 MiB. At 1,000 replies/s, 64 KiB each way
  and 200 ms RTT the bodies alone need 12.5 MiB in flight **each
  way**. The sampled senders encountered both congestion and pacing
  limits. The VM counted 2,954 UDP receive buffer errors and 17 clock
  corrections, four backwards. The delay queues recorded zero drops.
  The counters do not identify which datagram caused a slowdown.
* **Direction.** We compared each sender's median retained bytes to
  the mean time from caller to service or from reply preparation to
  caller headers. In the fourth 240-call run, the exit retained
  15.25 MiB, the relay 0.70 MiB. Headers took 3,865 ms and the
  request took 207 ms to reach the service. In the fifth trial the
  relay retained 15.06 MiB and the exit 0.77 MiB. The request took
  3,827 ms and headers took 105 ms. This association cannot prove
  which buffer or network event caused the delay.

Across the three concurrency levels, the median confirmation time
on the separate control connection stayed near 100 ms. For verified
requests, the median from the relay finishing its local send to the
exit reading the first DATA frame was 183, 894 and 101 ms at 64,
128 and 240 calls. The median queue wait for that frame was below
0.06 ms and its local send below 0.02 ms at each level. These are
pooled per-request measurements. A fast first request frame can
coexist with a long delay on the reply.

The caller verified **39,775 of 39,783** requests. The service accepted
and finished 39,775. We counted seven expired openings and one confirmed
non-dispatch. No uncertain write or data recovery occurred here.
The [interrupted release session](#release-results-with-the-renewal-change)
remains unexplained. Use the [release results](#concurrency-after-the-renewal-change)
for throughput comparisons.

##### Changing only HTTP/3 congestion control

**A controller change helped on this VM. It did not reach 1,000/s.**
At 240 simultaneous POSTs, median verified throughput rose from
69/s to 327/s. Within each pair, we calculated the percentage
change and then took the median across six pairs. At that load
the median rate change was +377%, p99 fell 78%, and combined
CPU per verified reply fell 40%.

For a separate test build of `0dcfb6aa`, we changed one setting in
[the MASQUE transport](../crates/tunnel-masque/src/lib.rs).
We added `.congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()))`
to `quic_config`. This selected Quinn's BBR on the exit and relay
endpoints for setup, control and data. The [shipped default](../vendor/quinn-proto/src/config/transport.rs)
is CUBIC. There is no BBR setting in the production profiles. This
experiment excluded the private HTTP/3 relay link and used no timing
probe. The application, credentials policy, queues, deadlines and
window sizes were unchanged.

The 24 original trials alternated controller order at each concurrency
and interleaved the two loads. A fresh Linux network for each run
delayed packets by 100 ms in each direction. Four generators used
one exit, Small-256, 64 warm-up requests, 64 KiB each way and a
ceiling of 1,100 starts/s for 30 seconds. No loss was injected.

**Keep the failed run.** At 64 in flight the initial CUBIC attempts
verified 14,234 of 14,239. BBR verified 25,275 of 25,413. One BBR
trial stopped at 10.96 seconds. A backward clock adjustment of
40 ms occurred at 9.85 seconds. The next second had 111 expired
openings and 27 interrupted POSTs. All 1,416 verified replies had
matching aggregate service counts. The clock adjustment cannot
establish the cause or settle those 27 uncertain writes. We repeated
both members of that pair in the original order with fresh requests.
BBR verified 5,141 of 5,141 and CUBIC verified 2,313 of 2,313.

The table uses six complete pairs at each load, including the
replacement pair. Rates, p99 and combined CPU time are medians of
per-run values. Other columns are totals. Each row had matching counts
of verified replies, receipts and responses finished at the origin.

| In flight | Controller | Verified / attempted | Verified/s | p99 ms | CPU ms/reply | UDP receive buffer errors |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 64 | CUBIC | 14,178 / 14,183 | 77.4 | 1,227 | 9.61 | 28 |
| 64 | BBR | 29,000 / 29,000 | 155.7 | 923 | 6.20 | 69,379 |
| 240 | CUBIC | 13,453 / 13,455 | 68.6 | 6,158 | 10.69 | 1,202 |
| 240 | BBR | 60,533 / 60,533 | 326.8 | 1,412 | 6.30 | 244,229 |

BBR increased verified throughput and reduced p99 in all 12 complete
pairs. It also had far more UDP receive buffer errors. These counters
cover the entire isolated network including setup. Several datagrams
can carry parts of one call. A buffer error need not cause a failed
request. Both controllers recorded zero drops at the delay queue.

At 64 in flight, the separate release tests of [WebSocket and HTTP/2](#concurrency-after-the-renewal-change)
were still faster. At 240, BBR beat those two rates under the original
TCP limits but fell well short of either with [both ceilings raised](#tcp-ceilings-after-the-renewal-change).
Only the two HTTP/3 builds were paired in this experiment. Keep
CUBIC as the default until the receive pressure, uncertain writes,
loss, long rotations and fairness on a shared link have been tested.

##### Timing checks on the test VM

A diagnostic build recorded separate labels for a failed catalog
read, an unavailable confirmation queue and the start of socket
recovery. In 12 WebSocket runs with 64 / 64 MiB ceilings and six
HTTP/2 runs with 64 / 6 MiB, none of those three events recurred.
The caller verified **258,002 of 258,199** POSTs and the origin
finished 258,002. There were no uncertain writes.

Three WebSocket runs had all 197 failures. During the same seconds,
the VM's wall clock moved backwards by about 10, 97 and 49 ms.
The exit rejected 188 expired openings. The caller received
`NOT_DISPATCHED` for nine more. The 97 ms case stopped after 9.27 s
and contributed 115 of the failures. Keep that count and exclude
the partial run from rate comparisons. A fourth WebSocket run with a
backward correction completed without errors.

[Reserved openings](protocol.md#reserved-http-openings) expire on
either clock. The exit discards offers that are no longer valid
when the wall clock moves backwards. Monitor clock steps on both
hosts and correlate them with opening refusals. These observations
cannot identify the cause of the earlier two unconfirmed writes or
explain the HTTP/3 cases after confirmation.

#### What an origin receipt proves

A separate diagnostic sampled one TCP connection on WebSocket at the
original buffer ceilings and 240 concurrent POSTs. The caller verified
5,049 of 5,068 attempts. **The origin accepted 5,064 request bodies.**
The extra 15 receipts establish that the origin received requests
whose replies the caller could not verify. The receipt counter advances
before the origin writes its response headers. It cannot prove a reply
reached the exit or the caller.

All 15 uncertain outcomes occurred in second 2. The caller recorded
13 interrupted streams and two HTTP/2 internal errors. HTTP/2 was the
caller connection in this WebSocket trial. Four more calls hit the
stream limit in second 7 before dispatch. No exit refused an OPEN and
neither tunnel rotated or recovered. [M6-C779](tasks.md) tracks the
missing replies. These diagnostic calls are excluded from the regular
throughput comparison.

Six additional WebSocket traces at these limits recorded 29,888
verified requests in 30,092 attempts. The synthetic service counted
29,888 accepted requests and 29,888 [responses handed to the OS](http-load.md).
All 204 other attempts hit the stream limit before dispatch. There
were no aborts, drops, client errors, uncertain outcomes or rotations.
The missing replies did not recur. These runs cannot reconstruct the
response stage of the original 15 requests.

#### Increasing concurrency from 240 to 252

We kept the 64 MiB ceilings and all other settings for three
additional rounds. The highest rate rose to 967.25/s on WebSocket,
but that trial refused three calls. All three WebSocket runs had
request errors. The higher concurrency leaves just four of 256 slots
free when every caller has a request outstanding. A slot can stay
occupied after the caller finishes reading.

| Tunnel | Verified / attempted | Valid/s by round | p99 in ms by round | Unknown writes |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 77,630 / 77,653 | 960.61, 967.25, 634.28 | 463, 563, 1,418 | 0 |
| MASQUE HTTP/2 | 68,154 / 68,272 | 665.91, 926.47, 656.96 | 1,664, 559, 754 | 39 |

WebSocket hit the admission limit 19 times and the exit rejected
four expired openings. HTTP/2 hit admission limits four times.
Its second run had 71 expired openings and four other pre-dispatch
errors in one second, followed by 39 interrupted POSTs in the next.
The origin accepted 28,097 requests in that run, matching
the number of verified replies. The aggregate count cannot tell a
caller which requests are safe to repeat.

The observer saw a 59.9 ms backward clock adjustment in that trial.
Across the six runs there were nine clock adjustments, three backward
readings, 6,255 TCP retransmissions and no delay queue drops. The clock
sample alone cannot attribute the individual interruptions.

#### Through one scheduled rotation with the higher TCP ceilings

We ran one 335-second trial per setting on `e2385339`. Only the order
and number of in-flight calls changed across the two TCP comparisons.
The target column counts all 335 scheduled seconds, including the
first and any with no completions. The rate also includes the drain.
Each exit rotated once per trial without recovery.

| Transport | Concurrent | Verified / attempted | Valid/s | p99 ms | Seconds at 1,000/s | Uncertain POSTs | Admitted / held |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 240 | 288,652 / 288,713 | 859.95 | 734 | 76/335 | 0 | 194 / 194 |
| MASQUE HTTP/2 | 240 | 303,375 / 303,417 | 905.00 | 403 | 53/335 | 4 | 240 / 240 |
| MASQUE HTTP/2 | 252 | 313,320 / 313,459 | 934.67 | 437 | 111/335 | 4 | 162 / 162 |
| WebSocket | 252 | 187,372 / 187,407 | 558.97 | 996 | 19/335 | 0 | 234 / 234 |

At 240 in flight HTTP/2 delivered about 5% more verified calls per
second and its p99 was 331 ms lower. At 252, WebSocket delivered
35% fewer calls per second than in its own 240-call run. The shorter
runs also varied widely. Keep some headroom for stream retirement.
A single trial per combination cannot predict the best setting for
a particular exit.

All 830 held calls were admitted. Both 240-call trials had no
completions in second 291. The 252-call HTTP/2 trial had none in
second 288. Across the four trials, 164 authorization windows expired,
85 calls hit an admission limit, 20 others never dispatched and eight
POSTs had uncertain outcomes. The origin total matched the verified
replies in each run. The VM recorded 39 clock changes, 17 backward
readings and 36,898 TCP retransmissions, with no delay queue drops.
None of these four trials met the goal.

##### Rotation with the higher ceilings after the renewal change

**HTTP/2 averaged over 1,000/s at both settings. WebSocket averaged
about half that.** We repeated the four trials on `0dcfb6aa` with
64 MiB send and receive ceilings and 64 KiB each way.

| Transport | Concurrent | Verified / attempted | Valid/s | p99 ms | Seconds at 1,000/s | Uncertain POSTs | Admitted / held |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 240 | 171,874 / 171,874 | 511.85 | 815 | 0/335 | 0 | 240 / 240 |
| MASQUE HTTP/2 | 240 | 344,047 / 344,047 | 1,026.22 | 559 | 291/335 | 0 | 232 / 232 |
| MASQUE HTTP/2 | 252 | 365,028 / 365,028 | 1,088.96 | 224 | 330/335 | 0 | 236 / 236 |
| WebSocket | 252 | 168,208 / 168,225 | 501.81 | 2,255 | 36/335 | 0 | 36 / 53 |

All 1,049,157 verified replies matched service receipts. Each exit
rotated once without recovery. At 252 in flight, 17 WebSocket calls
waited past the hold limit and were refused with `ROTATION_FREEZE`
before dispatch. The WebSocket trials used under 30% of the VM's CPU,
so processing capacity does not explain their rate. The kernel counted
972 and 2,074 TCP retransmissions on WebSocket and 1,015 and 1,002 on
HTTP/2, with no drops at the delay queue.

This is one trial per setting. WebSocket varied between 186.5 and
928.3/s in the [shorter runs](#repeating-the-64-mib-comparison), so
these four trials cannot establish a fixed gap. [M6-C810](tasks.md)
tracks the slow WebSocket trials and the refused calls.

#### An interrupted session with 252 calls in flight

One separate WebSocket diagnostic with the higher ceilings verified
12,109 of 12,348 POSTs. The relay recorded one failed lease renewal
and closed one session. No owner write was marked uncertain.
**198 application writes had uncertain outcomes.** Another 41 calls
found the exit offline. The origin accepted 12,263 request bodies, 154
more than the caller could verify. An absent reply cannot tell a
caller whether a write ran. Reconcile with the destination using an
application operation ID before any retry.

The observer saw a 46.7 ms backward VM clock correction about 40 ms
before the first stream closure. This run did not capture the renewal
error category. The other five diagnostic runs recorded no uncertain
writes. [M6-C767](tasks.md) tracks this incident separately from the
original 24, which had no failed renewal.

**Ten more diagnostics at the same concurrency.** Five WebSocket and
five HTTP/2 runs on `e2385339` recorded no failed renewals, owner
closures or data recoveries. The independent clock observer counted
six backward readings. That tells us a backward reading alone cannot
predict that a session will be lost. All ten runs missed the target.

| Verified / attempted | Expired openings | Admission limit | Not dispatched | Uncertain |
| --- | ---: | ---: | ---: | ---: |
| 513,723 / 513,968 | 164 | 70 | 9 | 2 |

One WebSocket run stopped early. All 142 expired openings and two
other refusals in that run fell in the second with a 152 ms backward
clock adjustment. The two uncertain POSTs occurred in a different
WebSocket run. The relay recorded two authorization failures and the
exit marked three authorizations invalid during that run. The
aggregate counters do not map those observations to an individual
caller outcome. Origin completions matched verified replies in each
of the ten trials. Keep the two uncertain writes in the error count.

### How a 20 Mbit/s exit uplink changes the result

A 20 Mbit/s uplink carries 2.5 million bytes a second from the exit to
the relay. A **response** uses that uplink. A **request** travels the
other way, through the exit's download link. Here we gave it 100 Mbit/s.
At these speeds the bodies alone allow at most 38.15 requests/s with
64 KiB each way, 11.92/s with 1 MiB requests and 0.596/s with 4 MiB
replies. These are arithmetic limits before any framing, acknowledgements,
competing traffic or waiting for credit.

The private Linux VM ran `a79957ed` with the same 100 ms per direction.
The two virtual interfaces had separate rate limits. We verified both
with numbered UDP packets before starting the tunnel. The exit-to-relay
path measured 19.77 Mbit/s and the relay-to-exit path 98.87 Mbit/s.
Unshaped TCP and UDP medians were under 0.1 ms. With shaping they
were 213.5 and 212.0 ms respectively. The setup used a 65,535-byte
virtual MTU. It models queueing and bandwidth on a shared computer,
without physical Wi-Fi, a public edge, or an Internet path.

Each transport took each position once in three 30-second rounds.
The entries are median **verified replies per second**. Parentheses
count failed calls across all three rounds. We included drain time
in the rate and kept failed calls out of the numerator.

| Body | In flight | WebSocket | MASQUE HTTP/2 | MASQUE HTTP/3 |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 232 | 954 (0) | 992 (14) | 917 (44) |
| 64 KiB each way | 16 | 35.36 (0) | 35.44 (1) | 33.36 (0) |
| 1 MiB request | 8 | 7.835 (0) | 7.676 (0) | 6.572 (0) |
| 4 MiB reply | 2 | 0.537 (0) | 0.535 (0) | 0.517 (0) |

A small reply still needs control messages, request and response headers,
authenticated framing and acknowledgements. In the GET trials, the
exit-to-relay queue recorded roughly 2,327, 1,983 and 1,743 bytes per attempt in
the same transport order. Those ratios include connection setup,
warm-ups, checks and retransmissions. We divided each run's byte count by
its warm-up and timed attempts before taking the median. Use those
estimates to size the link. The response body alone understates demand.

All 36 measurement windows finished. None reached 1,000/s. Of
267,813 attempts, 267,754 matched the origins and none had an unknown
write outcome. The caller counted 56 exit refusals and three other
calls that never dispatched. No WebSocket request failed. HTTP/2 had
the highest median GET throughput with 14 failures, and HTTP/3 had
the lowest median GET p99 at 422 ms with 44 failures. The other GET
p99s were 903 ms on WebSocket and 465 ms on HTTP/2.

The delay queues reported zero drops. The kernel reported 3,486 UDP
receive-buffer errors in two of the HTTP/3 upload runs and 1,247 TCP
retransmissions across the suite. The clock observer flagged 49 timing
changes, including 13 backward samples. The counts cover each fixture
process in its network namespace. None attributes a particular failed
request to a timing change or lost packet.

Use `small-256` for the first two workloads and Bulk-64 for the last
two to repeat this comparison. We used 64, 8, 4 and 2 warm-ups and
limits of 1,120, 1,100, 1,200 and 1,200 starts/s. The Linux filters
covered the relay device port in both directions including transport
ACKs. The two queues each held up to 16,384 packets. The unshaped
control used a separate port. We timed 1,250 upstream and 5,000
downstream UDP datagrams of 1,200 bytes, excluding 50 at each end
and counting 28 bytes of IPv4 and UDP headers per packet. Keep
the application delay fixture off when using packet delay.

#### The 20 Mbit/s link after the renewal change

We repeated all 36 trials on `0dcfb6aa`. The calibration measured
19.78 Mbit/s from the exit and 100.0 Mbit/s towards it. Entries are
median verified replies/s, with failed calls across three rounds in
parentheses.

| Body | In flight | WebSocket | MASQUE HTTP/2 | MASQUE HTTP/3 |
| --- | ---: | ---: | ---: | ---: |
| 256 B reply | 232 | 1,009 (0) | 1,040 (0) | 971 (5) |
| 64 KiB each way | 16 | 35.50 (0) | 35.50 (0) | 28.01 (0) |
| 1 MiB request | 8 | 7.709 (0) | 8.212 (0) | 8.422 (2) |
| 4 MiB reply | 2 | 0.538 (0) | 0.535 (0) | 0.515 (0) |

The caller verified 283,844 of 283,851 calls. All seven failures were on
HTTP/3 and no POST had an unknown outcome. Five of the nine small GET
trials averaged over 1,000/s: all three on HTTP/2 and two on WebSocket.
The link cannot carry 1,000/s at the other three sizes.

**Keep one stalled trial in view.** The first HTTP/3 upload verified
30 of 32 calls at 0.854/s. Its two repeats reached 8.644 and 8.422/s,
so the median hides it. The relay held up to 7.95 MB in its queue while
the link carried 40.3 MB in 35 seconds. The network recorded no drops,
UDP receive errors or clock changes, and the VM was 4% busy. A sender
holding back would fit those counts, but the reports do not record
congestion state. [M6-C808](tasks.md) tracks the cause.

## Staying connected through rotation

### Pinned exit after the renewal change

**All 1,913,692 replies verified through scheduled rotation.**
All three transports averaged over 1,000/s on small GETs. Only
WebSocket cleared that average with 64 KiB each way. All six bulk
runs and both MASQUE 64 KiB runs missed the rate target. No test
held 1,000/s for every second.

We ran one 335-second trial per cell on `0dcfb6aa`. The caller selected
exit A by ID. Both exits rotated once in each test, with replacement
connections starting 2.96 to 3.00 seconds apart. No recovery occurred.
The relay admitted all 1,393 held calls on commit and refused none.
The service receipt and completion counts matched the verified replies
for every run.

| Workload | Transport | Verified / attempted | Verified/s | p99 ms | At 1,000/s | Admitted / held | Uncertain POSTs |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | WebSocket | 371,552 / 371,552 | 1,108.44 | 214 | 327 / 335 | 232 / 232 | 0 |
| 256 B reply | MASQUE HTTP/2 | 369,227 / 369,227 | 1,101.51 | 225 | 326 / 335 | 211 / 211 | 0 |
| 256 B reply | MASQUE HTTP/3 | 365,154 / 365,154 | 1,089.36 | 258 | 317 / 335 | 227 / 227 | 0 |
| 64 KiB each way | WebSocket | 362,010 / 362,010 | 1,079.98 | 254 | 322 / 335 | 231 / 231 | 0 |
| 64 KiB each way | MASQUE HTTP/2 | 265,438 / 265,438 | 791.81 | 405 | 0 / 335 | 240 / 240 | 0 |
| 64 KiB each way | MASQUE HTTP/3 | 141,852 / 141,852 | 423.01 | 726 | 0 / 335 | 235 / 235 | 0 |
| 1 MiB upload | WebSocket | 8,416 / 8,416 | 25.08 | 695 | 0 / 335 | 4 / 4 | 0 |
| 1 MiB upload | MASQUE HTTP/2 | 8,701 / 8,701 | 25.93 | 642 | 0 / 335 | 0 / 0 | 0 |
| 1 MiB upload | MASQUE HTTP/3 | 8,468 / 8,468 | 25.23 | 742 | 0 / 335 | 13 / 13 | 0 |
| 4 MiB reply | WebSocket | 4,429 / 4,429 | 13.18 | 1,423 | 0 / 335 | 0 / 0 | 0 |
| 4 MiB reply | MASQUE HTTP/2 | 4,349 / 4,349 | 12.96 | 1,394 | 0 / 335 | 0 / 0 | 0 |
| 4 MiB reply | MASQUE HTTP/3 | 4,096 / 4,096 | 12.21 | 1,827 | 0 / 335 | 0 / 0 | 0 |

The first two workloads used Small-256 with 232 and 240 calls in
flight respectively. The last two used Bulk-64 with 16 in flight.
The target column counts all 335 full seconds including second zero.
Seconds with no completions count as misses. Rates include the drain.
The Mac added 100 ms of delay each way,
keeping TCP acknowledgements local. See the [packet delay comparison](#concurrency-after-the-renewal-change)
for a different view of remote throughput.

**Where did the POSTs wait?** Across 769,300 verified 64 KiB POSTs,
the mean wait from service reply preparation to caller headers was
102 ms on WebSocket, 196 ms on HTTP/2 and 432 ms on HTTP/3. Total
mean latency was 206, 302 and 567 ms respectively. Most of the
difference was on that return path. By contrast, for the 1 MiB
uploads all three spent 310–320 ms getting to the service and
another 205–211 ms delivering the request body.

### Two busy exits after the renewal change

**All 3,651,261 replies verified with both exits busy.** Four of the
twelve trials averaged 1,000/s on each exit. WebSocket did so for
256 B replies and 64 KiB each way. Both MASQUE transports did so for
256 B replies only. No pair held 1,000/s on both exits for all 335
seconds.

We ran one 335-second trial per cell on `0dcfb6aa`. The caller selected
the group and the relay split the calls between A and B. Each exit
rotated once in every trial. There were no recoveries, refused openings
or uncertain POSTs. The relay admitted all 2,620 held calls. Service
receipts and finished responses matched the verified replies on each
exit.

| Workload | Transport | Verified / attempted | A / B verified/s | p99 ms | Both at 1,000/s | Admitted / held | CPU ms/reply |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply | WebSocket | 741,755 / 741,755 | 1,106.44 / 1,106.42 | 219 | 322 / 335 | 443 / 443 | 1.76 |
| 256 B reply | MASQUE HTTP/2 | 747,060 / 747,060 | 1,114.34 / 1,114.34 | 208 | 331 / 335 | 443 / 443 | 2.28 |
| 256 B reply | MASQUE HTTP/3 | 702,659 / 702,659 | 1,048.13 / 1,047.90 | 245 | 324 / 335 | 404 / 404 | 2.65 |
| 64 KiB each way | WebSocket | 732,893 / 732,893 | 1,093.61 / 1,092.80 | 217 | 330 / 335 | 466 / 466 | 2.23 |
| 64 KiB each way | MASQUE HTTP/2 | 448,471 / 448,471 | 669.17 / 668.61 | 401 | 0 / 335 | 417 / 417 | 3.90 |
| 64 KiB each way | MASQUE HTTP/3 | 204,646 / 204,646 | 281.09 / 327.83 | 1,444 | 0 / 335 | 447 / 447 | 6.84 |
| 1 MiB upload | WebSocket | 16,934 / 16,934 | 25.25 / 25.21 | 652 | 0 / 335 | 0 / 0 | 10.76 |
| 1 MiB upload | MASQUE HTTP/2 | 17,396 / 17,396 | 25.92 / 25.92 | 626 | 0 / 335 | 0 / 0 | 14.16 |
| 1 MiB upload | MASQUE HTTP/3 | 15,338 / 15,338 | 22.86 / 22.84 | 1,071 | 0 / 335 | 0 / 0 | 31.53 |
| 4 MiB reply | WebSocket | 8,888 / 8,888 | 13.26 / 13.22 | 1,277 | 0 / 335 | 0 / 0 | 24.00 |
| 4 MiB reply | MASQUE HTTP/2 | 8,964 / 8,964 | 13.33 / 13.35 | 1,251 | 0 / 335 | 0 / 0 | 40.04 |
| 4 MiB reply | MASQUE HTTP/3 | 6,257 / 6,257 | 9.31 / 9.29 | 2,109 | 0 / 335 | 0 / 0 | 118.97 |

The 256 B test used 464 calls in flight across the pair and the 64 KiB
test 480, both on Small-256. The last two sizes used Bulk-64 with 32 in
flight. A second counts only when both exits reached 1,000/s in it.
CPU adds the relay and both exits. The Mac added 100 ms of delay each
way and kept TCP acknowledgements local.

* **The bulk trials could not have met the target.** Each exit had
  about 16 calls in flight. At 200 ms that allows at most 80 calls/s
  even when every call takes one round trip. Test the target at a higher
  concurrency before drawing a conclusion about capacity.
* **These are single trials on a shared Mac.** macOS file syncing used
  about one core during much of the series. Treat small differences
  between transports as noise. A busy pair does not test failover.

### Earlier trial settings

The earlier 335-second macOS trials used 200 ms of added RTT and `small-256`.
Both exits started online. A pinned caller used one exit and four
generator workers. Each steady session has one control and one data
connection. During a swap, one additional data connection carries the
replacement. The full-second counts omit the first second and the
drain. Overall rates include both.

### One scheduled rotation on each transport

On `a79957ed` the same 256-byte GET ran once per carrier with 232 calls
in flight and a ceiling of 1,120 starts/s. We ran the three trials
sequentially. All 1,111,368 replies matched the origins. The relay
admitted all 694 held calls after committing the replacement. Both
exits rotated exactly once in each trial. Neither needed recovery.

| Tunnel | Valid replies | Valid/s | p50 | p99 | Relay CPU/call | Full seconds at 1,000/s | Lowest second |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 372,910 | 1,112.50 | 201 ms | 207 ms | 808 µs | 330 of 334 | 516 |
| MASQUE HTTP/2 | 372,302 | 1,110.68 | 202 ms | 212 ms | 1,313 µs | 330 of 334 | 334 |
| MASQUE HTTP/3 | 366,156 | 1,092.35 | 202 ms | 255 ms | 1,717 µs | 324 of 334 | 326 |

All three met the average target. The slowest complete second was
second 295 or 296 in each trial, during handover. The two replacement
connections started 2.98 to 3.00 seconds apart. Compared with WebSocket,
HTTP/2 spent 62% more relay CPU per reply and HTTP/3 spent 112% more.

On `e2385339`, after extending the hold to negotiated bulk sessions,
the same GET checks verified 1,079,006 of 1,079,006 replies. Both exits
rotated once per trial with no recovery. All 658 held calls went through.
Replacement connections started 2.94 to 3.00 seconds apart.

| Tunnel | Valid replies | Valid/s | p50 | p99 | Relay CPU/call | Full seconds at 1,000/s | Lowest second |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 363,264 | 1,083.72 | 202 ms | 284 ms | 878 µs | 310 of 334 | 516 |
| MASQUE HTTP/2 | 365,298 | 1,089.79 | 202 ms | 261 ms | 1,389 µs | 317 of 334 | 577 |
| MASQUE HTTP/3 | 350,444 | 1,045.47 | 203 ms | 406 ms | 1,750 µs | 283 of 334 | 6 |

The HTTP/2 and WebSocket rates were within 1% of each other. HTTP/2
used about 58% more relay CPU per verified reply. HTTP/3 recorded its
slowest second at 63 seconds, well before the swap. WebSocket recorded
its slowest at 318 seconds, after the swap. Check unrelated pauses
before attributing an entire run’s latency to rotation.

On the earlier `4c7e843e` build, the same three tests returned
1,098,247 verified replies, with rates of 1,103.72, 1,103.70 and
1,068.91/s in table order. Another HTTP/3 trial reported a
335.585-second caller window and a
394.579-second sampler window. We excluded it. The
[clock check](http-load.md#compare-websocket-with-masque) now rejects
that discrepancy for both new runs and offline comparisons.

### WebSocket GET and POST checks

On `a79957ed` the pinned 64 KiB WebSocket POST ran at 240 in flight
and up to 1,100 starts/s. It averaged **1,082.73 verified replies/s**
but failed the check. There were 362,937 verified replies in 362,989
attempts. All 52 interruptions occurred in second 296. Each was reported
as dispatched. The HTTP bridge can enter that state before the final
body and grant checks. The origin recorded no additional accepted,
aborted or rejected requests. Keep those writes **unknown** and reconcile
them before taking further action. [M6-C753](tasks.md) tracks this case.

The owner admitted all 240 holds. The two exits rotated 2.91 seconds
apart without recovery. At p50, p95 and p99 the durations were 203,
211 and 238 ms. The run reached 1,000/s in 324 of 334 complete seconds.
The lowest second had just 70 completions.

A second attempt stopped after 77.61 seconds, before rotation. All
80,087 replies matched the origin. The relay refused 238 identity
lookups, 30 calls found no online exit and two interrupted writes had an
unknown outcome. Redis recorded a 3,517 ms file write. Its peak spans
warm-up and measurement, so this does not date the stall to an individual
request. The postflight check succeeded. Do not include this partial
attempt in a full-duration rate. See [interpreting Redis delays](exit-fleets.md#why-an-average-can-miss-a-pause).

The next two full runs passed. With extra failure counters on the
synthetic service and the existing per-exchange logging switches,
364,218 of 364,218 completed at 1,086.53/s. The service reached 71 open
connections and 25 active requests, with no errors or refusals. With
the original fixture, 363,865 of 363,865 completed at 1,085.12/s, p99
235 ms. That run admitted all 237 held requests and cleared 1,000/s in
325 of 334 full seconds. The lowest second had 482 completions. Neither
repeat explains the earlier unknown outcomes.

#### Separating a slow catalog from handover

A private test delayed the relay's encrypted traffic to a disposable
Redis server in both directions. It held traffic until the end of
each pause, without changing the server's persistence settings, session
timeouts or authorization deadlines. The first pause began six seconds
after launching the driver, then repeated every eight seconds. This
includes the driver's warm-up. Both the relay and exit used their
ordinary release binaries.

| Hold | Extra rotations | Verified / attempted | Outcome |
| --- | ---: | ---: | --- |
| None | 0 | 12,991 / 12,991 | Control |
| 780 ms, six times | 0 | 40,841 / 40,841 | All matched |
| 780 ms, seven times | Four per exit | 46,002 / 46,002 | All matched |
| 3.5 s, once | 0 | 2,340 / 2,646 | Early stop |

The shorter pauses did **not** reproduce the 52 interrupted writes.
The longest pause caused 239 identity refusals, 66 requests that never
dispatched and one interrupted write. The caller could not confirm its
outcome. The exit recorded zero confirmations and no request head for
its single failed exchange. The owner recorded a reset after 2,048 ms
without sending request bytes. Neither exit disconnected in this test
and the postflight probe passed. This shows how a catalog pause can
cause refusals even when both sessions remain up. It cannot explain the
original offline events or establish the cause of the earlier file write.

#### Earlier opening checks

Two earlier tests on `4c7e843e` used the same opening settings.

| WebSocket traffic | In flight | Starts/s limit | Valid replies | Valid/s | p50 | p95 | p99 | Full seconds at 1,000/s |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B GET | 232 | 1,120 | 364,482 | 1,087.36 | 202 ms | 214 ms | 253 ms | 313 of 334 |
| 64 KiB POST and reply | 240 | 1,100 | 356,110 | 1,062.38 | 203 ms | 231 ms | 316 ms | 298 of 334 |

All replies matched the selected exit and the origin receipts. There
were no unknown writes. The relay queued DATA before receiving OPENED on
99.94% and 99.93% of these calls respectively. For the
POST, mean time to reach the origin was 105.7 ms and mean total time
was 209.3 ms.

The two replacements started 2.97 s apart in the GET run and 2.98 s
apart in the POST run. The owner held 230 and 228 admissions respectively.
All were admitted after commit. Neither run had a recovery or a refused
hold. Staggering is local to the relay. The first five-minute rotation
can move up to 15 seconds earlier, targeting three seconds of separation
when possible. See [how ownership affects rotation](cluster.md).

**An average of 1,000/s leaves brief dips.** The slowest complete GET
second had 525 completions during the swap. The slowest POST second had
512 completions outside the swap. The delay fixture also recorded up to
172 ms of late scheduling in that run. A busy laptop can introduce
additional delay. We exclude the first and drain buckets only from the
full-second count. Overall rates include the whole run.

In the GET and POST runs, the relay's sampled resident memory peaked at
46 and 86 MiB, the busy exit at 29 and 70 MiB and the idle exit at 13 and
14 MiB. The idle exit ran in its own process. These totals cannot predict
the cost of 20,000 sessions in one relay process. The older
[EC2 fleet result](exit-fleets.md#20000-online-exits-on-ec2) used a
different workload and build.

### Matched POSTs across a normal rotation

We repeated the 64 KiB POST with the same size reply on all three
transports. Each repeat used `a79957ed`, 240 concurrent requests and
up to 1,100 starts/s. All 714,763 replies matched their origin counts
in the three full repeats below. The owner admitted all 714 waiting
calls, each exit rotated once and no session needed recovery.
Only WebSocket passed the throughput check.

| Tunnel | Valid replies | Valid/s | p99 | Mean reply ready to headers | Relay CPU/call | Lowest full second |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 363,865 | 1,085.12 | 235 ms | 101 ms | 1,219 µs | 482 |
| MASQUE HTTP/2 | 215,718 | 643.49 | 476 ms | 268 ms | 2,423 µs | 392 |
| MASQUE HTTP/3 | 135,180 | 403.21 | 806 ms | 481 ms | 4,061 µs | 2 |

The WebSocket row is the [original-fixture repeat](#websocket-get-and-post-checks)
above. Keep its earlier interruptions in the reliability assessment.
The first HTTP/2 run verified 209,996 replies but recorded a
343.532-second relay sample against a 335.356-second caller CPU
window. We excluded it from timing. The first HTTP/3 run verified all
134,578 replies at 401.42/s and a p99 of 795 ms. Its lowest full
second also had two completions. Neither full HTTP/3 run reproduced
the [earlier recovery](#at-240-concurrent-posts).

### Repeated swaps

A stress test shortened the scheduling interval to 12 seconds, the
handshake timeout to 4 seconds and the overlap to 8 seconds. At 240
concurrent WebSocket POSTs of 64 KiB in each direction, both exits
committed four replacements in 55 seconds. On `a79957ed`, the relay
admitted all 956 held requests and all 56,150 replies matched the origin.
There were no stream-limit errors or recoveries. Average throughput
was 1,013.53/s. The p99 rose to 962 ms, and 46 of 54 complete seconds
reached 1,000/s. This repeat does not explain the earlier interruptions.
Shortening the interval is only for exercising handover.

A diagnostic repeat counted accepted connections, dropped connections,
capacity refusals and client errors at the origin. With unchanged
connection and request limits, both exits rotated nine times in 126
seconds. The busy origin peaked at 98 open connections and 85 active
requests. There were no drops, timeouts, capacity refusals or client
errors. All 127,341 replies matched. This rules out those limits in
the repeat only.

Two separate loopback tests deliberately cut the WebSocket data
connection after 512 KiB of encrypted traffic. Both used `small-256`
without added RTT and recovered once. All twelve 1 MiB uploads and
twelve 4 MiB downloads matched the origin, with no duplicates or unknown
outcomes. A planned handover and recovery after a lost socket exercise
different paths.

### Two active WebSocket exits

The same 335-second test directed 256-byte GETs to a group with 464
requests in flight, six generator workers and a ceiling of 2,240 starts/s.
Each exit used its own ID, certificate and connections. The relay sent
355,033 calls to A and 355,007 to B on `a79957ed`. Their rates were
**1,059.15/s and 1,059.08/s**, with p50 of 204 ms and p99 of 294 ms
across the group. All 710,040 results matched the origins.

During rotation the relay can hold a call for a rotating exit when the
other ready member is full. All 436 held calls were admitted after commit.
The two replacement connections started 2.97 seconds apart. Both exits
cleared 1,000/s in 289 of 334 complete seconds. The slowest member-second
had 520 completions. Serving 1,000/s on both members on average gives no
guarantee that one survivor can carry 2,000/s after a failure.

To exercise a separate catalog hop we repeated the group test with
`--redis-rtt-ms 1`. The relay's Redis connections passed through a
loopback delay fixture. The exit tunnel still had 200 ms of added RTT.
This leaves authorization, Redis persistence and the tunnel unchanged.
A completed 352,348 calls at 1,051.13/s and B completed 352,344 at
1,051.12/s. All 704,692 replies matched. The p50 moved from 204 to
211 ms. The p99 was 247 ms. The owner admitted all 420 holds and both
exits reached the target in 306 of 334 full seconds. The slower member
completed 625 calls in the lowest second. The 0.8% difference in
aggregate throughput between these two trials is too small to isolate
the effect of a 1 ms hop on a shared laptop.

An earlier group run on `ffc10559` recorded three unclassified 5xx
responses out of 709,786 attempts, all in second 83, outside rotation.
The origins recorded only the successful calls. The next two group
trials completed 711,271 and 704,458 calls without a failure. The earlier
cause is still open under [M6-C715](tasks.md). The new diagnostics
classify failures without retrying a potentially dispatched request.

## Larger transfers

Each transport ran three times with 16 concurrent calls, eight
warm-ups and 12 seconds per payload. The [64-slot bulk settings](http-forwarding.md#long-distance-http-profiles)
allow a 1 MiB per-stream ceiling and 32 MiB shared credit per direction.
All 8,363 replies matched the origins. No delay queue filled or recorded a
drop.

### At 16 concurrent POSTs

The 64 KiB POST used the ordinary opening on all 4,128 calls. This test
changes both the concurrency and the opening profile from the
[240-call test](#at-240-concurrent-posts).

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 37.38 | 422 ms | 433 ms | 438 ms | 1,724 µs | 1,379 µs |
| MASQUE HTTP/2 | 37.61 | 424 ms | 435 ms | 438 ms | 3,341 µs | 1,832 µs |
| MASQUE HTTP/3 | 36.12 | 418 ms | 440 ms | 885 ms | 5,794 µs | 4,452 µs |

### One MiB uploads

All 2,795 uploads used the ordinary opening. Each returned a 256-byte
reply. A 1 MiB payload plus its framing exceeds the initial grant.

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 25.28 | 626 ms | 638 ms | 645 ms | 4,507 µs | 4,112 µs |
| MASQUE HTTP/2 | 25.35 | 618 ms | 674 ms | 817 ms | 9,277 µs | 4,811 µs |
| MASQUE HTTP/3 | 24.60 | 622 ms | 891 ms | 984 ms | 17,270 µs | 15,164 µs |

### Four MiB replies

Only 4 of the 1,440 GETs sent early DATA. A long response can outlast
the offer to open a new request even when other streams are busy.

| Transport | Valid requests/s | p50 | p95 | p99 | Relay CPU/call | Exit CPU/call |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| WebSocket | 12.69 | 1,248 ms | 1,295 ms | 1,300 ms | 15,125 µs | 9,875 µs |
| MASQUE HTTP/2 | 12.86 | 1,233 ms | 1,271 ms | 1,296 ms | 27,750 µs | 11,875 µs |
| MASQUE HTTP/3 | 12.52 | 1,240 ms | 1,424 ms | 1,478 ms | 67,938 µs | 51,563 µs |

Receiving and checking the response body alone took 820–853 ms, using
the median of the three run averages for each transport. HTTP/2 delivered
about 1.4% more downloads per second than WebSocket and used 83% more
relay CPU per reply. HTTP/3 used 4.5 times the relay CPU. Returning
credit takes time on all three transports.

### Bulk requests during rotation

At 16 in flight a 12-second run can miss a capacity limit entirely.
We repeated each large transfer on `a79957ed` for 335 seconds with a
normal scheduled rotation. The same owner accepted both exits. The busy
exit used [Bulk-64](http-forwarding.md#long-distance-http-profiles).
The two early stops are failures and have no full-run rate.

| Payload | Transport | Verified / attempted | Valid/s | Held then admitted | Refused before dispatch |
| --- | --- | ---: | ---: | ---: | ---: |
| 1 MiB upload | WebSocket | 8,441 / 8,441 | 25.16 | 0 | 0 |
| 1 MiB upload | MASQUE HTTP/2 | 7,662 / 7,688 | — | 8 | 26 |
| 1 MiB upload | MASQUE HTTP/3 | 8,532 / 8,532 | 25.44 | 7 | 0 |
| 4 MiB reply | WebSocket | 4,304 / 4,304 | 12.80 | 0 | 0 |
| 4 MiB reply | MASQUE HTTP/2 | 4,347 / 4,347 | 12.95 | 8 | 0 |
| 4 MiB reply | MASQUE HTTP/3 | 3,800 / 3,847 | — | 8 | 47 |

Both interrupted runs filled the eight ordinary waiting slots during
the freeze. The owner returned `ROTATION_FREEZE` immediately to later
calls. Even at 16 in flight the generator can start more than 16 calls
in one second because a refusal frees a slot. It never retries a call.
The HTTP/2 upload ended at 297.35 seconds and the HTTP/3 download at
299.36 seconds. Across all six tests the origins counted exactly the
verified calls. No write had an unknown outcome.

We repeated this check with a single WebSocket exit and 48 calls in
flight. Three HTTP/2 caller connections shared a limit of 1,200 starts/s.
The accelerated run set a 12-second rotation interval, a four-second
handshake timeout and eight seconds of overlap. The other run used the
usual five-minute interval. Both uploads ended early. All refused calls
failed before dispatch and all four origin counts reconciled.

| WebSocket on `a79957ed` | 1 MiB uploads verified / attempted | Refused on freeze | 4 MiB replies verified / attempted |
| --- | ---: | ---: | ---: |
| 55 s with accelerated rotation | 480 / 504 | 24 | 1,255 / 1,255 |
| 335 s with ordinary rotation | 15,827 / 15,852 | 25 | 7,904 / 7,904 |

### Bulk requests after the queue change

On `e2385339` the owner can keep up to 64 pending proxy openings for a
local exit that negotiated the full Bulk-64 profile. The limit is lower
when the exit allows fewer streams. Only the opening metadata waits.
The existing 1.5-second deadline, 32 MiB credit pool, tenant and relay
budgets and two steady tunnel connections still apply. The ordinary
limit for a forwarded or unmatched configuration is eight. See the
[profile settings](http-forwarding.md#long-distance-http-profiles).

With 48 concurrent WebSocket transfers and the 12-second interval, all
2,807 uploads and 1,226 downloads completed. Each exit rotated four
times per test. The relay held and then admitted 46 uploads and 15
downloads. That gives 50.10 uploads/s and 21.46 downloads/s. The
previous upload run refused 24 calls and stopped. A larger waiting
queue helps at handover. It leaves the amount of body data that can
cross the link in one round trip unchanged.

**Matched repeat at 16 in flight.** We ran each carrier for 145 seconds
at 200 ms RTT with a 45-second rotation interval, four-second handshake
timeout and eight-second overlap. Both exits completed three rotations
in each test. One exit handled every call. All 16,674 replies matched
the origin. The relay admitted all 93 held calls. No exit needed
recovery and the delay fixture reported no drops. Each row is one run.

| Payload | Tunnel | Verified | Valid/s | p99 | Relay CPU/call | Held |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | WebSocket | 3,701 | 25.42 | 1,109 ms | 4.06 ms | 13 |
| 1 MiB upload | MASQUE HTTP/2 | 3,700 | 25.41 | 1,213 ms | 9.18 ms | 22 |
| 1 MiB upload | MASQUE HTTP/3 | 3,477 | 23.88 | 2,931 ms | 17.57 ms | 25 |
| 4 MiB reply | WebSocket | 2,096 | 14.37 | 1,615 ms | 14.17 ms | 9 |
| 4 MiB reply | MASQUE HTTP/2 | 1,972 | 13.51 | 1,836 ms | 27.60 ms | 24 |
| 4 MiB reply | MASQUE HTTP/3 | 1,728 | 11.86 | 3,627 ms | 66.42 ms | 0 |

**Why use 45 seconds?** At 12 seconds the two TCP modes completed
four swaps per exit. The [UDP delay fixture](http-load.md#compare-websocket-with-masque)
keeps each mapping for 30 seconds after the last datagram. Four live
and two retired mappings filled its six slots. In a separate loopback
check at 12 seconds it dropped all 20 packets to two new source
mappings. After 32 seconds both new sources worked and the four live
sources still received replies.

Both 55-second HTTP/3 profiles recorded 20 dropped datagrams each
(24,000 bytes) and failed `TUNNEL_DELAY_INVALID`. Each exit completed
only two swaps. The download verified 616 of 616 replies. The upload
verified 1,256 of 1,268. The exit rejected 12 OPENs and the callers
received 12 pre-dispatch `ROTATION_FREEZE` errors. The owner admitted
all 29 waiting calls, 17 on commit and 12 on abort. The aggregate
counts cannot match individual refusals to released calls. We retained
both failed profiles and excluded them from clean throughput figures.

**48 calls at the ordinary 300-second interval.** Both WebSocket
tests ran for 335 seconds. Each exit rotated once in each completed
run. The relay admitted all 11 uploads it held. No downloads had to
wait for an opening. Both tests missed the 1,000/s requirement.
The download row is a repeat after the failure below.

| Payload | Verified | Valid/s | p99 | Relay CPU/call | Refused at hold limit |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | 18,043 / 18,043 | 53.71 | 1,206 ms | 4.36 ms | 0 |
| 4 MiB reply, repeat | 7,894 / 7,894 | 23.53 | 2,331 ms | 13.29 ms | 0 |

### A failed 4 MiB response

The first 48-way WebSocket download run on `e2385339` with the ordinary
rotation schedule failed in the first batch. The origin recorded 48
requests. The caller verified 47 replies and confirmed a difference at
payload byte 154,920 in the other one. The exit recovered its data
connection once. The run ended after 5.47 seconds, well before a
scheduled rotation. Neither the failure nor the recovery identifies
which component first saw different bytes.

Four fresh 12-second runs verified all 1,240 downloads with the same
release binaries. For six more runs we used a separate diagnostic
build. It compared the synthetic payload as the exit read the local
origin and as the relay decoded each response. These checks plus the
caller detected a deliberately inserted 260-byte marker at exactly
byte 154,920 in a separate control. All 2,150 downloads in the six
15-second runs verified. No connection recovered in the ten repeats.

With the same checks, we cut the data connection after 128, 512,
4,096, 8,192 and 16,384 KiB of encrypted download traffic in five
independent 48-call bursts at 200 ms RTT. Each recovered once. All
240 downloads matched, without duplicate origin receipts. The host
reported no additional socket memory denials during these repeats or
the cuts. We have no matching counter sample or per-hop checks from
the original failure. The [earlier local origin findings](production-readiness.md#why-the-synthetic-origin-sends-bounded-writes)
do not settle this case.

We also [replayed a synthetic response through the sequence and HTTP readers](../crates/tunnel-http-bridge/tests/retained_response.rs)
with a stale receive position after a carrier change. The last body
record started at byte 154,920. The reader delivered one head, exactly
160,000 body bytes and one end. A current position produced no replay.
Changing a duplicate caused a conflict before delivery.

A [relay test](../crates/tunnel-relay-engine/src/actor_response_handoff_tests.rs)
now puts a full 4 MiB position-dependent body through the owner actor
and HTTP reader. It takes a snapshot before the frame containing byte
154,920, delivers the bytes to the reader and withholds the ACK.
It then replaces the data carrier in the test fixture and injects
the retained frame on generation two. The matching replay yielded
one head, 4 MiB matching the original, one end and a valid FIN.
Changing just byte 154,920 in the duplicate closed the session with
`INVALID_SEQUENCE`. The test uses the actor's normal input and credit
logic. It does not simulate a complete reconnect or establish what was
on the wire in the failed run. [M6-C762](tasks.md) remains open.

### WebSocket recovery at 200 ms

We cut the initial data connection on exit A during 48 simultaneous
1 MiB uploads or 4 MiB downloads. The control connection stayed up.
The [recovery drill](http-load.md#interrupt-one-data-socket-during-a-transfer)
used `85ae36cf` with the ordinary `e2385339` release binaries, Bulk-64,
no retries and one cut per fresh stack. The threshold counts encrypted
bytes across the connection. Each data column is a separate test.
During downloads the test service waited 250 ms before sending the reply.

| Added RTT | Cut after | Upload, cut to 64 KiB | Download, cut to 64 KiB | Longest gap in a download |
| ---: | ---: | ---: | ---: | ---: |
| 0 ms | 8 MiB | 5 ms | 12 ms | 39 ms |
| 200 ms | 128 KiB | 935 ms | 837 ms | 836 ms |
| 200 ms | 512 KiB | 936 ms | 814 ms | 816 ms |
| 200 ms | 8 MiB | 928 ms | 833 ms | 1,286 ms |
| 200 ms | 16 MiB | 946 ms | 727 ms | 1,313 ms |

The middle columns end when the forwarder on A's side saw 64 KiB of
encrypted traffic on the replacement connection in the affected
direction. That includes setup and replay. The last column measures
what a caller saw while reading a reply. The two clocks can differ.

All 480 calls matched the synthetic origins, including 384 at 200 ms.
Every test recorded one recovery on A, none on B and no new session.
The Mac reported 36 system-wide socket memory denials during the 8 MiB
download cut at 200 ms. All 48 replies in that test still verified.
These tests reached neither a scheduled handover nor CloudFront.

### Choosing a profile for 48 transfers

On `a79957ed` choosing the right window profile made a bigger
difference for large transfers than switching the direct transport.
At three HTTP/2 caller connections, Bulk-64 gave **3.15 times the
upload rate** and **1.98 times the download rate** of `small-256`.
Both use a 1 MiB stream ceiling and a 32 MiB limit per direction.
Reserving a minimum for 256 possible calls leaves less room to
grant credit to each active transfer.

The same WebSocket exit handled up to 48 calls in flight. Each row
shows the total number of verified calls and the median rate and
latency statistics from three 60-second runs. The tunnel had 200 ms
of added RTT. The caller, Redis and origins were local. Each trial
had eight warm-ups and a ceiling of 1,200 starts/s. The profile
comparisons ran in separate sets on one laptop.

| Payload | Profile | Caller connections | Verified | Valid/s | p50 | p95 | p99 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB upload | Small-256 | 3 | 3,175 | 16.74 | 2.73 s | 3.47 s | 5.17 s |
| 1 MiB upload | Bulk-64 | 3 | 9,629 | 52.71 | 0.83 s | 1.14 s | 1.60 s |
| 1 MiB upload | Bulk-64 | 8 | 10,189 | 55.76 | 0.82 s | 1.00 s | 1.03 s |
| 4 MiB reply | Small-256 | 3 | 2,230 | 11.67 | 3.96 s | 4.24 s | 8.04 s |
| 4 MiB reply | Bulk-64 | 3 | 4,242 | 23.13 | 2.06 s | 2.25 s | 4.14 s |
| 4 MiB reply | Bulk-64 | 8 | 4,242 | 23.10 | 2.05 s | 2.25 s | 4.15 s |

All 33,707 responses matched their origins. For
the 1 MiB upload, the median across runs of the origin's mean time
reading the body fell from 2,378 to 493 ms. For the 4 MiB reply, the
caller's mean time reading the body fell from 3,701 to 1,691 ms on
the same basis. The exit sent nearly all those downloads with an
initial response window of 256 KiB or less on `small-256`. With
Bulk-64, 4,096 of 4,242 started at 512 KiB.

Eight HTTP/2 caller connections raised Bulk-64 upload throughput
by 5.8% and brought the upload p99 down to 1.03 s. For downloads the
medians were within 0.2%. Both tests used one WebSocket data connection.
Increasing the caller pool does not increase the exit's credit budget.

To repeat a three-connection step with the [release build](http-load.md#compare-websocket-with-masque),
run the following command. Use a separate output directory each time.

```sh
python3 -IB scripts/http-load.py local --connection h2 --selector a \
  --tunnel-transport websocket --path-timing --tunnel-rtt-ms 200 \
  --profiles upload --steps 48 --seconds 60 --rate 1200 \
  --generator-workers 3 --warmup 8 --http-window-kib 1024 \
  --http-window-large-pool --http-open-reservations
```

Repeat with `--profiles download`. For eight caller connections, set
`--generator-workers 8`. For `small-256`, replace the last
three window and reservation options with `--http-open-profile small-256`.
The destination's timeout still applies to slow uploads.

### Contention between uploads on a small-request exit

We also deliberately sent 1 MiB uploads on a WebSocket exit set up
for small calls. The 200 ms RTT and three HTTP/2 generator workers
were unchanged. The original `small-256` allocator in `4c7e843e` gave
95 of 131 calls at most 128 KiB each at 48 in flight. Only 118 completed.
The origin saw 13 aborted bodies. Ten calls were interrupted after
dispatch and three had no confirmation of dispatch. Treat all 13 as
unknown outcomes. The driver stopped before the download steps.

Two repeats added an aggregate count of request timeouts at the
synthetic HTTP origin. With its five-second request limit the first
reported 11 timeouts and 11 aborted uploads, the second seven of each.
All 18 errors came in the first 30-second timeout scan in their
respective runs. The origin reported no idle timeouts or other connection
errors. In the 35-second trial, the origin spent 5.79 seconds reading
the request body on average for the uploads that finished. Changing
only the request deadline to 15 seconds in the diagnostic copies let
all 585 uploads finish. Both trials still had a p95 above eight seconds.
The service in the repository retains its five-second limit.

### Sharing the spare 11 MiB

The original owner divided the **remaining** credit by the number of
active streams. It had already charged those streams. The first change
(`9f2281ba`) helped at 48 in flight but slowed a four-way upload from
6.37/s to 2.89/s. In `52b80413` the owner uses the original surplus for
the fair share and lets one stream spend at most one eighth of what's
still free. The first four streams can each get 1 MiB. Existing streams
keep their credit and the overall budget stays at 32 MiB per direction.

These are one run per point with eight warm-up calls. There were
10 seconds per step at 4, 8 and 16 in flight, 12 seconds at 24 and 48.
After the early upload failure, the original download test ran
separately. All 1,328 replies on the revised allocator matched the
origins. A small change in rate on one laptop can be run-to-run variation.

| Payload | In flight | Initial/s | First change/s | Revised/s | Initial p95 | Revised p95 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB POST | 4 | 6.37 | 2.89 | 6.30 | 0.64 s | 0.66 s |
| 1 MiB POST | 8 | 9.85 | 5.50 | 9.88 | 1.09 s | 1.00 s |
| 1 MiB POST | 16 | 13.94 | 10.72 | 17.71 | 1.57 s | 1.01 s |
| 1 MiB POST | 24 | 14.79 | 15.64 | 22.50 | 2.67 s | 1.50 s |
| 1 MiB POST | 48 | 13 interrupted | 16.44 | 13.40 | — | 5.55 s |
| 4 MiB GET | 4 | 3.16 | 1.02 | 3.17 | 1.28 s | 1.30 s |
| 4 MiB GET | 8 | 4.73 | 1.83 | 4.52 | 2.13 s | 2.12 s |
| 4 MiB GET | 16 | 5.10 | 3.60 | 7.89 | 4.25 s | 2.31 s |
| 4 MiB GET | 24 | 5.28 | 4.94 | 9.09 | 8.02 s | 4.20 s |
| 4 MiB GET | 48 | 5.58 | 11.51 | 10.35 | 14.69 s | 7.96 s |

With 48 concurrent uploads, a separate 35-second run on `52b80413`
completed 622/622 at 16.34/s over three caller connections. With eight
connections it completed 1,189/1,189 at 32.60/s. The p95 fell from
4.63 to 1.65 seconds. The number of WebSockets stayed the same.
An earlier eight-connection control on `4c7e843e` failed the timing
check. Its repeat passed with 642/642 at 16.86/s.

Check service timeouts even when a short sample passes. Some uploads
still take more than five seconds. The 64-slot profile remains the
better starting point for bulk transfers at this latency. In a separate
12-second step with the same 48-way load and three connections,
Bulk-64 completed 610 uploads at 47.17/s and 306 downloads at 22.03/s.

### When the caller is also far away

The other tests on this page delay the exit. Here the caller and the exit
are both 200 ms from the relay, like a caller and an exit in Australia
with the relay in us-east-1. The 200 ms is an assumed value. No reply can
arrive in less than 400 ms.

**One exit completed 1,000 calls/s in every full second of a 60-second
run**, with 64 KiB in each direction. Starts were paced at 1,050/s.

| Pinned exit, 1,050 starts/s | Build | Verified/s | p50 | p99 | Refused |
| --- | --- | ---: | ---: | ---: | ---: |
| 64 KiB each way, WebSocket, 60 s | Current | 1,042 | 403 ms | 417 ms | 4 of 62,927 |
| 64 KiB each way, HTTP/2 MASQUE, 60 s | Current | 1,043 | 403 ms | 408 ms | 0 of 63,000 |
| 64 KiB each way, WebSocket, 15 s | Previous | 497 | 671 ms | 962 ms | 7,840 of 15,747 |
| 64 KiB each way, HTTP/2 MASQUE, 15 s | Previous | 490 | 670 ms | 977 ms | 7,869 of 15,750 |
| 256 B reply, WebSocket, 15 s | Current | 1,023 | 402 ms | 403 ms | 0 of 15,750 |
| 256 B reply, HTTP/2 MASQUE, 15 s | Current | 1,022 | 402 ms | 403 ms | 2 of 15,748 |
| 256 B reply, HTTP/3 MASQUE | Current | Not sustained | 1,113 ms | 1,459 ms | 339 of 621 |

The previous build has none of the changes listed below. The average
includes the partial first and last seconds. Every refusal
was `ADMISSION_LIMIT`, before dispatch. Previous builds could already
carry the 256 B load.

**The caller needs about 415 calls in flight, but the exit does not.** A
call holds one of the exit's 256 slots only while it crosses the tunnel.
The relay held at most 216 streams in these runs. If calls arrive
together instead of spread out, the slots run out and the relay refuses
the rest. Spread the starts, and retry a refusal that was not dispatched.

**Larger transfers save round trips.** Closed-loop runs at fixed
concurrency, two eight-second trials per build in ABBA order:

| Pinned exit | In flight | Previous median | Current median |
| --- | ---: | ---: | ---: |
| 1 MiB upload, WebSocket | 2 | 641 ms | 431 ms |
| 1 MiB upload, HTTP/2 MASQUE | 2 | 643 ms | 432 ms |
| 1 MiB upload, WebSocket | 16 | 1,070 ms | 860 ms |
| 4 MiB reply, WebSocket | 1 | 1,485 ms | 858 ms |

In this table the previous build is `9d22473f`, which already includes the first
three changes below. Before them a 1 MiB upload took 841 ms.
Eight simultaneous 4 MiB replies gained little, from 4.0 to 4.2/s,
because they share one 32 MiB pool.

All runs used the matched `small-256` profile, which sets 1 MiB windows
and a 32 MiB pool. The changes since the previous build are:

* Up to 32 caller HTTP/2 connections each get 8 MiB of upload credit and
  256 requests. Later connections keep 1 MiB and 100 requests. The current
  relay gives 16 connections 16 MiB and up to 1,024 requests each, which no run on
  this page has measured. [Current limits](http-forwarding.md#backpressure-streaming-and-deadlines).
* A 1 MiB transfer window has 64 KiB of extra room for framing.
* MASQUE passes datagrams to the relay's own device endpoint in process
  instead of through a loopback UDP socket.
* A large declared upload starts in the [opening flight](protocol.md).
* One large reply at a time can use up to 4 MiB of credit.
* A repeated access token has its signature checked once per worker
  thread and key set. Expiry, scopes, identity and grants are still
  checked on every request. This saved about 3% of relay CPU on 256 B
  replies.

**Expect less on a real network until the TCP limits are raised.** This
fixture delays application data, so TCP and QUIC never have to grow
their congestion windows over 200 ms. We repeated the 64 KiB test on
Linux with [real packet delay](#packet-delay-on-linux) on the exit side
only, 240 calls in flight and the default 4 / 6 MiB TCP ceilings. Three
30-second rounds per build:

| Tunnel | Current, verified/s by round | Previous, verified/s by round |
| --- | --- | --- |
| WebSocket | 105, 126, stopped | stopped, 121, 181 |
| MASQUE HTTP/2 | 178, 99, 205 | 199, 155, 164 |
| MASQUE HTTP/3 | 88, 62, 62 | 106, 83, 73 |

The rounds overlap, so this shows no gain or loss from the changes. The
network limits the rate here, not relay CPU. The stopped runs hit
`STREAM_LIMIT`. [Raise the TCP ceilings](long-distance-links.md) on both
hosts first. The next section shows the effect.

**The first tables are short local checks.** They ran on an Apple M1 Pro with
application delay and without packet loss, TCP congestion or a scheduled
rotation. The caller, relay, exit and service shared the machine. At
1,042/s the relay used about 1.2 cores and the exit about 1.2. Two busy
exits, 1 MiB uploads and 4 MiB replies were not shown at 1,000/s.

To repeat the 60-second check, use a new output directory:

```sh
python3 -IB scripts/http-load.py local --connection h2 --path-timing \
  --bin-dir target/release --selector a --profiles medium --steps 512 \
  --warmup 48 --seconds 60 --rate 1050 --generator-workers 8 \
  --http-open-profile small-256 --caller-rtt-ms 200 --tunnel-rtt-ms 200 \
  --out target/http-load/both-legs
```

### TCP ceilings for a distant exit

**With 64 MiB ceilings and 1,500-byte packets, HTTP/2 MASQUE held about
1,050 calls/s in all three 30-second runs.** These used the
[Linux packet delay](#packet-delay-on-linux) on `dcaec646`, 200 ms round
trip on the exit side, 64 KiB each way, 240 calls in flight and up to
1,100 starts/s.

| Tunnel | Verified / attempted | Verified/s by round | p99 ms by round | Full seconds at 1,000/s |
| --- | ---: | --- | --- | --- |
| MASQUE HTTP/2 | 95,498 / 95,498 | 1,057, 1,052, 1,053 | 356, 397, 402 | 28, 28, 28 of 30 |
| WebSocket | 82,973 / 82,974 | 1,045, 1,051, 651 | 281, 366, 4,678 | 28, 28, 13 of 30 |

* **The first two seconds are slow.** Each new connection has to grow its
  congestion window. HTTP/2 delivered 65 to 98 calls in the first second
  and 786 to 942 in the second. A data socket that replaces another during
  rotation starts the same way.
* **WebSocket had one slow run.** It needed more than 12 seconds to ramp up
  and counted 201 TCP retransmissions. We do not know what triggered it.
* **One WebSocket POST has an uncertain outcome.** The caller saw
  `HTTP_STREAM_INTERRUPTED`. The service received and finished exactly the
  31,571 verified calls and aborted none, so its counts show no trace of
  that call. [M6-C821](tasks.md) tracks the cause.

A shorter sweep compared ceilings with 15-second runs. Send and receive
used the same value except in the default row.

| Ceiling, MiB | Packet size | WebSocket, verified/s by run | HTTP/2 MASQUE, verified/s by run |
| --- | ---: | --- | --- |
| 4 / 6 (default) | 65,536 | 172, 149 | 204, 202 |
| 16 | 65,536 | 200, 127 | 422, 118 |
| 32 | 65,536 | 548, 595 | 930, 997 |
| 64 | 65,536 | 454, 1,014, 412, 997 | 619, 1,020, 1,026, 1,027 |
| 64 | 1,500 | 1,009, 998 | 1,009, 1,015 |

The sweep had 31 refused calls in total, all at the default ceilings, and
no uncertain writes. The two 64 MiB pairs ran at different times. The
caller had no network delay in these tests, and one laptop ran everything.

**A rotation with packet delay lost no calls on WebSocket or HTTP/2.** At
the default ceilings, 248 small GETs in flight ran for 335 seconds through
one scheduled handover:

| Tunnel | Verified / attempted | Verified/s | p99 | Full seconds at 1,000/s | Slowest second |
| --- | ---: | ---: | ---: | ---: | ---: |
| MASQUE HTTP/2 | 370,618 / 370,618 | 1,106 | 208 ms | 328 of 335 | 134 |
| WebSocket | 369,566 / 369,566 | 1,102 | 209 ms | 326 of 335 | 43 |
| MASQUE HTTP/3 | 309,649 / 309,651 | 924 | 378 ms | 95 of 335 | 114 |

### Packet delay on both legs

**With 200 ms of packet delay on the caller leg and on the exit leg, one exit
held 1,000 calls/s once its connections were warm. A cold start or a
rotation at that load did not hold.** Each call carried 64 KiB each way. The
floor is 400 ms. Both hosts used 64 MiB TCP ceilings and 1,500-byte packets.
These are local Linux runs with no packet loss or bandwidth limit.

Load rose over ten seconds to 1,050 starts/s, with up to 512 in flight.

| Tunnel | Reached 1,000/s | Rate in the 27 steady seconds of each 40 s run that did | Median call |
| --- | ---: | --- | ---: |
| WebSocket | 2 of 3 | 1,000/s or more in all 27, twice | 416–417 ms |
| MASQUE HTTP/2 | 2 of 3 | 1,000/s or more in all 27, twice | 411–412 ms |
| MASQUE HTTP/3, CUBIC | 0 of 3 | — | — |
| MASQUE HTTP/3, BBR | 0 of 3 | — | — |

Eight more WebSocket and HTTP/2 runs of 18 seconds reached the rate seven
times.

**Why some runs stopped.** A new connection sends slowly until several round
trips have passed. Calls then hold their exit slots for seconds, all 256
slots fill and the relay refuses more calls with `ADMISSION_LIMIT` and a
retry hint. The load tool stops after 24 refusals in a row. With no ramp,
all 12 runs stopped this way. No write was uncertain.

**Refusals also occur at the steady rate.** 1,050 calls/s needs about 210 of
the 256 slots, so a short delay can use up the rest. The four 40-second runs
refused 74 to 765 calls each, and most of the WebSocket refusals came after
the ramp. Callers should honor `Retry-After`.

**A rotation at this load stopped the run.** The short wait and the warmed
replacement connection were added later, and [rotations then refused no
calls](cold-connections.md#results). This run came before them. One WebSocket run held 1,000/s or
more in 268 of 270 steady seconds and verified 288,380 of 289,656 calls. Refusals
jumped at 280 seconds and stopped it at 283. The report counted one
rotation, so the likely cause is the cold replacement connection.
The HTTP/2 run stopped during its ramp and never reached a rotation. See
[M6-C824](tasks.md).

Turning off `tcp_slow_start_after_idle` made no clear difference. Seven of
eight runs reached the rate with it on, and seven of eight with it off.

Large bodies on the same two legs, median of three 30-second runs. All
5,758 calls verified:

| Tunnel | 1 MiB uploads/s, 16 in flight | Median upload | 4 MiB replies/s, 4 in flight | Median reply |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | 18.0 | 818–824 ms | 3.2 | 1,042–1,257 ms |
| MASQUE HTTP/2 | 14.8 | 819–903 ms | 3.1 | 1,254–1,284 ms |
| MASQUE HTTP/3, CUBIC | 7.5 | 2,218–2,296 ms | 1.6 | 2,363–2,726 ms |
| MASQUE HTTP/3, BBR | 11.8 | 1,232–1,300 ms | 2.1 | 1,714–1,909 ms |

To repeat these, run the `far`, `far-rotate` and `far-bulk` suites with
`--mtu 1500`.

### HTTP/3 with BBR

**If you use HTTP/3 to a distant exit, try [BBR](device-transports.md#choose-a-congestion-controller).**
It was faster than CUBIC on every workload here. These are 24 paired trials
of 18 seconds with 200 ms on the exit leg only and 1,500-byte packets. Rates
are the median of three.

| Workload | Loss | CUBIC, calls/s | BBR, calls/s | CUBIC p99 | BBR p99 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 256 B GET, 48 in flight | 0% | 227 | 234 | 378 ms | 204 ms |
| 256 B GET, 48 in flight | 0.1% | 120 | 171 | 777 ms | 489 ms |
| 64 KiB each way, 64 in flight | 0% | 86 | 263 | 1,222 ms | 704 ms |
| 64 KiB each way, 64 in flight | 0.1% | 6.5 | 113 | 11,543 ms | 1,119 ms |

All 42,609 BBR calls verified. One CUBIC trial with loss failed 53 of 171
calls and left 10 writes uncertain.

Across one rotation of 335 seconds with 248 small GETs in flight, BBR
verified 374,117 of 374,121 calls at 1,116/s with a 210 ms p99. The other
four were refused. CUBIC reached 924/s in the
[same test](#tcp-ceilings-for-a-distant-exit), with 65,536-byte packets.

**CUBIC stays the default.** Quinn marks its BBR as experimental. We have not
tested how BBR shares a link with other traffic, and it can take more than
its share.

**Larger UDP buffers carried about a quarter more calls.** The kernel dropped
incoming packets in those 64 KiB BBR runs. The relay and the exit now ask for
4 MiB socket buffers, and the kernel grants what its ceiling allows. These are
three alternating rounds per build at the default Linux ceiling, with 200 ms on
the exit leg and no added loss. Rates and p99 are medians. Every call verified.

| 64 KiB each way with BBR | Before, calls/s | After, calls/s | p99 before / after | Dropped packets before / after |
| --- | ---: | ---: | ---: | ---: |
| 64 in flight | 239 | 295 | 777 / 505 ms | 1,141–2,468 / 0–47 |
| 200 in flight | 328 | 421 | 1,042 / 919 ms | 7,993–11,152 / 3,641–5,988 |

Relay CPU per call rose 15% at 64 in flight and did not change at 200. Small
GETs did not change. CUBIC varied too much between rounds to compare. A higher
`net.core.rmem_max` should let the kernel grant the full 4 MiB, but we have not
measured that.

### Packet loss with 1,500-byte packets

**With normal packet sizes, 0.1% random loss cut 64 KiB POSTs to about
10/s on every transport.** The [earlier loss tests](#when-the-link-loses-packets)
packed several TCP segments into each delayed packet, which hid most of
this from WebSocket and HTTP/2. Do not use those to choose a transport for
a lossy link. Here the delayed packets in the lossy POST trials averaged
1,182 bytes on WebSocket, 1,228 on HTTP/2 and 1,320 on HTTP/3.

These are 36 trials of 18 seconds on `dcaec646`, three per row, with 200 ms
round trip on the exit side and the default TCP ceilings. All 71,670 calls
verified and no write was uncertain.

| Workload | Tunnel | No loss, median/s | 0.1% loss, by round | p99 with loss |
| --- | --- | ---: | --- | ---: |
| 256 B GET, 48 in flight | WebSocket | 229 | 111, 102, 103 | 732 ms |
| 256 B GET, 48 in flight | MASQUE HTTP/2 | 229 | 107, 136, 123 | 696 ms |
| 256 B GET, 48 in flight | MASQUE HTTP/3 | 227 | 136, 114, 149 | 594 ms |
| 64 KiB each way, 16 in flight | WebSocket | 77 | 9, 10, 31 | 3,013 ms |
| 64 KiB each way, 16 in flight | MASQUE HTTP/2 | 77 | 34, 8, 10 | 2,090 ms |
| 64 KiB each way, 16 in flight | MASQUE HTTP/3 | 69 | 8, 11, 9 | 2,523 ms |

CUBIC treats each lost packet as congestion and recovers slowly over a
long round trip. Real paths rarely lose packets this evenly, so measure
your own. To repeat this, run the `loss` suite with `--mtu 1500`.

### Caller connection credit

These trials predate the [larger caller credit](#when-the-caller-is-also-far-away).
The public HTTP/2 connection had a separate 1 MiB receive window.
A paused stream could use all of it. To measure the effect, one test build
based on `52b80413` varied the HTTP/2 stream window while keeping the
connection limit and the tunnel settings fixed. These are experimental
settings. The exit used WebSocket and `small-256` at 200 ms RTT.

The serial check sent 1 MiB uploads over one connection with 100 ms of
additional caller RTT for 18 seconds after three warm-up calls. The
48-way check used three connections on loopback and a 35-second window
after eight warm-ups. Each row is a single trial of each workload.

| Per HTTP/2 stream | Serial/s | Serial p95 | 48 in flight/s | 48 in flight p95 |
| --- | ---: | ---: | ---: | ---: |
| 128 KiB | 0.74 | 1,524 ms | 32.14 | 1,707 ms |
| 256 KiB | 1.10 | 1,037 ms | 20.31 | 3,414 ms |
| 512 KiB | 1.36 | 754 ms | 15.98 | 4,592 ms |
| 1,024 KiB | 1.36 | 762 ms | 16.01 | 4,112 ms |

The 128 KiB stream setting doubled throughput in the busy test but
cut the single remote upload rate by 45%. The 512 KiB setting matched
the full stream on single uploads and gave no improvement at 48.
These results support keeping the existing listener policy. For a
busy HTTP/2 caller, try a bounded pool of connections to the relay
and compare the rate and p95 at the same total concurrency. The
eight-connection result above was within 2% of the best three-connection
window experiment. Each HTTP/2 connection still needs caller and relay
resources and can add a TLS handshake. This does not change the
number of tunnels per exit.

To repeat the load shape with the regular release binary, use a new
output directory per run. This example selects the revised `small-256`
profile for the stress test. For the operating comparison, replace
`--http-open-profile small-256` with `--http-window-kib 1024
--http-window-large-pool --http-open-reservations`.

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node --bins \
  --features tunnel-exit-node/masque
for n in 3 8
do
  python3 -IB scripts/http-load.py local --connection h2 --path-timing \
    --bin-dir target/release --selector a --profiles upload --steps 48 \
    --warmup 8 --seconds 35 --generator-workers "$n" --rate 1200 \
    --http-open-profile small-256 --tunnel-rtt-ms 200 \
    --out "target/http-load/shared-$n"
done
```

For the serial control, use `--steps 1 --warmup 3 --seconds 18
--caller-rtt-ms 100 --generator-workers 1` and a different output
path. For the 4, 8 and 16 stream sweep use `--steps 4,8,16 --seconds 10`
and for 24 and 48 use `--steps 24,48 --seconds 12`. Use three workers
and repeat with `--profiles download`. Monitor origin receipts,
aborted requests and credit at the same time.

### Where does the extra work go?

The MASQUE codec now batches a message's capsules for the HTTP writer,
uses bounded growth for reassembly and reuses buffers for its local UDP
handoff. It still sends each fragment through the connected UDP pair
and checks delivery before continuing. The change preserves the wire
format and the 8 KiB fragment limit.

An [allocation profile](http-load.md#locate-cpu-and-allocation-costs) counts the total volume of heap
allocations, including memory freed in the same request. It cannot tell
you how much RAM to provision. Each cell below comes from a separate
16-call check of one process on the same laptop with four concurrent
calls, no warm-up, no added delay and the `small-256` settings. This
includes startup and an ordinary first opening.

| 4 MiB response | Relay MiB/call at `037d70f9` | Relay at `4c7e843e` | Exit MiB/call at `037d70f9` | Exit at `4c7e843e` |
| --- | ---: | ---: | ---: | ---: |
| WebSocket | — | 13.0 | — | 16.9 |
| MASQUE HTTP/2 | 51.4 | 31.2 | 28.9 | 21.0 |
| MASQUE HTTP/3 | 45.7 | 24.0 | 29.4 | 21.4 |

On the same new build the 256-byte response used 200, 212 and 213 KiB
of relay allocations per call, respectively. The large-reply allocation
savings are clearer than the CPU differences between builds. At 16
concurrent downloads and 200 ms, relay CPU per reply on `037d70f9` was
14.2, 30.7 and 69.4 ms respectively. A single trial on a shared laptop
cannot establish a small CPU change between builds. Process CPU time
came from uninstrumented runs. The separate macOS stack profiles measure
wall time across threads, including idle workers. They cannot assign an
exact fraction of processor time to cryptography or networking.

### Allocations by transfer direction

We repeated all 36 [profile checks](http-load.md#locate-cpu-and-allocation-costs)
on `a79957ed` with the same `small-256` build on all three transports.
The 24 allocation checks verified 384 responses. The 12 runs with wall
sampling verified 102,255. Each pair of columns below gives the relay
and busy exit separately. Units change from KiB to MiB for the larger
payloads. The laptop and both network endpoints were local.

| Allocated per call | WS relay | WS exit | H2 relay | H2 exit | H3 relay | H3 exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply, KiB | 202 | 90 | 214 | 95 | 212 | 96 |
| 64 KiB each way, KiB | 876 | 695 | 1,265 | 1,203 | 1,159 | 940 |
| 1 MiB upload, MiB | 7.1 | 2.1 | 8.4 | 7.9 | 8.5 | 5.4 |
| 4 MiB reply, MiB | 13.1 | 17.4 | 31.4 | 20.9 | 24.0 | 21.5 |

On a 4 MiB reply WebSocket, HTTP/2 MASQUE and HTTP/3 MASQUE made
about 3,376, 5,943 and 10,564 allocations per call at the relay.
HTTP/3 made more allocations than HTTP/2 while allocating fewer bytes.
Use the uninstrumented [bulk CPU measurements](#four-mib-replies) to
compare actual processor time.

SHA-256 appeared mostly at the receiver. For example, the WebSocket
4 MiB response profile attributed 346 of the relay's 591 cryptographic
stack samples to SHA-256 and 230 to AES-GCM. On the 1 MiB WebSocket
upload, 332 of 414 cryptographic samples on the exit involved SHA-256.
These counts describe the cryptographic subset of the wall samples.
They cannot establish the fraction of CPU taken by hashing. The
[return path](#matched-posts-across-a-normal-rotation) still deserves
attention even when hashing a small body costs very little.

### Allocation costs after the renewal change

On `0dcfb6aa` a 4 MiB reply used **30.2 MiB of combined allocations**
on WebSocket, 51.9 MiB on MASQUE HTTP/2 and 45.7 MiB on MASQUE
HTTP/3. Those totals include allocations freed while the request
runs. They measure traffic through the allocator. To size memory,
use peak resident memory under the intended load.

| Allocated per call | WS relay | WS exit | H2 relay | H2 exit | H3 relay | H3 exit |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 256 B reply, KiB | 201 | 88 | 213 | 94 | 213 | 94 |
| 64 KiB each way, KiB | 853 | 689 | 1,280 | 1,186 | 1,151 | 923 |
| 1 MiB upload, MiB | 7.2 | 2.1 | 8.3 | 7.7 | 8.5 | 5.4 |
| 4 MiB reply, MiB | 13.1 | 17.1 | 31.1 | 20.8 | 24.0 | 21.6 |

The 24 [allocation checks](http-load.md#locate-cpu-and-allocation-costs)
used one process at a time, four concurrent calls, 16 requests and
no warm-up. The 12 wall profiles used 12 concurrent calls for
12 seconds after 16 warm-up requests. The origin receipt counts matched
all 384 replies in the allocation checks and all 106,065 timed replies.
Both sets used Small-256 and no artificial delay.

**Is SHA-256 the bottleneck?** These profiles show where hashing
runs. For WebSocket downloads the relay had 395 SHA-256 samples
among 625 cryptographic samples and 12,202 total wall samples.
On uploads the exit had 304 among 377 and 10,298 respectively.
Waiting threads count towards these totals, so a wall sample share
cannot establish CPU share or the speedup from changing a digest.

For [4 MiB replies on Bulk-64](#4-mib-replies-on-bulk-64), separate
uninstrumented tests show the relay used 14.1, 27.4 and 70.8 ms of
CPU per verified call in the same transport order. The HTTP/3 relay
issued about 10,549 allocations per download here, compared with
5,894 on HTTP/2 and 3,381 on WebSocket. Compare both the number
of operations and the bytes moved when profiling the data path.

### What changed for bulk WebSocket calls?

The same 200 ms delay fixture ran `8e2be35e` with the original settings
and `33cf9fee` with the bulk settings. Three caller workers offered up to
1,200 requests/s in ten-second steps. Count the last response in elapsed
time even if the generator stopped starting requests earlier.

| Payload | Concurrent | Original valid requests/s | Larger windows, valid requests/s |
| --- | ---: | ---: | ---: |
| 1 MiB POST | 8 | 2.45 | 12.86 |
| 1 MiB POST | 24 | 5.23 | 33.36 |
| 1 MiB POST | 48 | 5.43 | 46.56 |
| 4 MiB GET | 8 | 1.00 | 6.37 |
| 4 MiB GET | 24 | Failed, 8 timeouts in 37 attempts | 16.16 |
| 4 MiB GET | 48 | Skipped after the failed step | 20.98 |

The original 24-call download step did not reconcile with the origins.
The new run completed 194 of 194 downloads at 24 in flight and 248 of
248 at 48. At 48, p95 was still 4.25 seconds.

A longer check on `4c7e843e` held up to 48 calls in flight for 60 seconds
per payload. All 3,183 uploads and 1,414 downloads matched their receipts.
Uploads reached 52.21/s with a 1.14 s p95. Downloads reached 23.05/s with
a 2.26 s p95. For uploads, 3,136 of the 3,183 streams started with 512 KiB.
For downloads it was 1,365 of 1,414. A configured ceiling of 1 MiB does
not give every active stream 1 MiB.

| Mean time on the 48-call path | Start to origin | Request body | Origin work | Back to headers | Response body | Total |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 MiB POST | 307 ms | 501 ms | <1 ms | 102 ms | <1 ms | 911 ms |
| 4 MiB GET | 269 ms | <1 ms | <1 ms | 105 ms | 1,700 ms | 2,073 ms |

The next place to improve large replies is the flow of body credit
and the time the data connection spends moving frames. Eliminating all
origin work would save less than a millisecond here. In separate
[interrupted-transfer checks](http-load.md#interrupt-one-data-socket-during-a-transfer)
without simulated delay, 12 uploads and 12 downloads survived one data
connection loss per test with exactly 12 origin receipts in each case.

**The 1,000/s bulk goal remains open.** At 200 ms, 1,000 one-MiB
uploads per second need at least 200 MiB in flight and 8.39 Gbit/s
towards the exit. Four-MiB downloads need 800 MiB and 33.55 Gbit/s
back to the relay. A 32 MiB credit pool recirculating every 200 ms
could supply at most 160 MiB/s, before overhead and idle slots.
Adding more calls or changing the carrier cannot remove that limit.
Check the [bandwidth calculation](http-load.md#account-for-tunnel-latency)
and the physical link before increasing the memory budget.

## Verification commands

Use Rust 1.100.1, the committed lockfile and the
[local TLS prerequisites](http-load.md#run-from-source-on-a-mac-or-linux-server).
Check the TLS library linked to curl, Python and Redis individually.
The functional gates ran
on macOS with synthetic services and a fresh disposable Redis instance
on a private loopback port per suite. Both `TEST_REDIS_URL` and
`TUNNEL_CATALOG_REDIS_URL` pointed to that process. Use a new empty
directory, `noeviction`, no snapshots and no AOF for that disposable
instance. The restart, durability and load fixtures have their own
storage policies. The commands below use `D` for a private temporary
directory outside the checkout. Saving the MASQUE harness first keeps
it separate from the workspace build with default features.

For M4, [install the pinned framework adapters](m4-adapters-rotation.md)
and use Node 24.22.3 in that command's PATH. The example below assumes
its executable is at `$D/node24/bin/node`. Using the default Node 26
installation causes the framework version check to fail. The independent
HTTP load and reporting runs used Node 26.15.1.

```sh
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=2
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --locked -p tunnel-exit-node -p tunnel-test-harness --features masque --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --workspace --all-targets --locked
cargo test --locked -p tunnel-masque
cargo test --locked -p tunnel-catalog --test redis_cluster -- --ignored --test-threads=1
cargo test --locked -p tunnel-exit-node --features masque --lib
cargo build --locked -p tunnel-test-harness --features masque
cp target/debug/tunnel-test-harness "$D/harness-masque"
cargo build --locked --workspace --bins
python3 -I -B scripts/http-load-retirement.py --bin-dir target/debug
target/debug/tunnel-exit-node config check --config examples/m1-client.toml
target/debug/tunnel-exit-node check-config examples/client.toml
target/debug/tunnel-relay check-config examples/relay.toml
target/debug/tunnel-relay check-serve-config --config examples/m1-relay.toml
python3 -IB scripts/m0-payload-scan.py
python3 -IB scripts/m0-payload-scan.py --harness "$D/harness-masque" \
  --gate verify-cloudfront --gate verify-http-proxy --gate verify-masque \
  --gate verify-masque-split --gate verify-masque-faults
sh scripts/m1-harness-verify.sh
sh scripts/m2-harness-verify.sh accelerated
sh scripts/m2-harness-verify.sh default
"$D/harness-masque" verify-masque-default
sh scripts/m3-harness-verify.sh
PATH="$D/node24/bin:$PATH" sh scripts/m4-harness-verify.sh
sh scripts/m8-harness-verify.sh
bash scripts/m1-redis-restart-verify.sh
bash scripts/m6-redis-restart-verify.sh
sh scripts/m6-reconnect-verify.sh
sh scripts/m7-harness-verify.sh
```

Keep M7 separate from the load generator. For the load driver and
report checks, run the following commands in the repository root.

```sh
for suite in scripts/test_http_load*.py
do
  python3 -I -B "$suite" || exit 1
done
python3 -I -B deploy/aws/test-install-load-fixture.py
python3 -I -B deploy/aws/test-operator.py
node --test scripts/test-http-load*.cjs
python3 -I -B deploy/monitoring/validate.py
```

The [transport matrix](http-load.md#compare-websocket-with-masque),
[long rotation runs](http-load.md#test-a-distant-exit-at-200-ms)
and [interrupted transfers](http-load.md#interrupt-one-data-socket-during-a-transfer)
use release binaries. To repeat the two interruption checks on a busy
profile, use `python3 -IB scripts/http-load.py recovery --payload upload
--concurrency 12 --after-kib 512 --http-open-profile small-256` and
repeat with `--payload download`. Keep each run's output separate.
