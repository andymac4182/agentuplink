# Measure HTTP relay traffic

Use this test to find the point where adding callers stops improving goodput.
Each successful request has to reach an HTTP service through a real relay and
an authenticated exit node. The generator checks the exit label, a sequence
marker, the exact response length and every byte. The service checks upload
length and content before replying.

The local, profiling and fleet fixtures use one reusable buffer per
direction. Beyond the initial 256 bytes the value of each complete 32-bit
word depends on its offset. An earlier block repeated in place of the next
one can now fail even when the marker and length agree. The small probe
and shared CloudFront demo keep their original fixed bytes. The test
origin writes large replies in 64 KiB slices and waits for the socket to
drain under backpressure. Record the script digests when comparing runs.
A change to the origin can affect latency independently of the tunnel.

The [fleet fixture](exit-fleets.md#run-the-disposable-test) measures
one busy exit or a small group in a much larger tenant, with separate
limits for registered and connected exits.
You can [add tunnel delay to the two active exits](exit-fleets.md#delay-only-the-two-active-exits)
and leave the idle SDK exits on loopback. Keep those results separate
from a fleet spread across many distant networks.

## Choose the route

| Command on the prepared operator Mac | Route | What it measures |
| --- | --- | --- |
| `agentuplink-load local` | Local TLS caller → local relay → two outbound mTLS WebSocket exits → two loopback origins | Concurrency, rotation, CPU, memory and queue pressure on one machine |
| `agentuplink-load recovery --payload download` | Local HTTP/2 burst pinned to exit A | Whether the same session finishes each request exactly once at the synthetic origin after a data socket loss |
| `agentuplink-load fleet --connected 32` | Local relay, two CLI exits and 30 connected SDK exits | Busy exit throughput while idle exits renew their leases. Install the [optional worker](../deploy/aws/README.md#operator-load-tests) first. |
| `agentuplink-load capacity` | Same local stack, HTTP/2 caller, 335 seconds per profile | Every exit must average 1,000 validated requests/s and rotate at least once for **each** size |
| `agentuplink-load aws` | Mac → AWS relay on 8443 → hosted exit group → synthetic origins | Both hosted exits and the network from this Mac to AWS |
| `agentuplink-load laptop` | Mac → AWS relay on 8443 → this Mac’s exit → loopback origin | A complete trip to AWS and back to the laptop |

In both live modes the exit opens the control and data WebSockets **outward**
through CloudFront. The caller connects to the relay directly. The relay
checks the caller bearer and tenant grant, selects the configured HTTP
service and sends the request over an existing tunnel. The exit has its own
mTLS identity. Its service chooses the destination. These tests use the
status service directly and bypass the optional Envoy exchange.

The Mac shortcut supplies the installed binaries or private operator bundle.
Run it from a writable directory. It prints the path of a new
`target/http-load/<time>/report.html` and writes `report.json` beside it.
Pass `--out <new-directory>` for a stable name. Existing directories are refused.

### Compare WebSocket with MASQUE

Use the [direct device listener](device-transports.md) on the local
fixture. The normal exit binary omits the optional MASQUE client. Build
one pair of release binaries. Use a new output directory and leave
the host free of other work for the comparison. Keep the computer awake
throughout the run. On macOS, prefix the Python command with `caffeinate -i`
to prevent idle sleep while the test runs.

```sh
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node --bins \
  --features tunnel-exit-node/masque
python3 -IB scripts/http-load-matrix.py target/http-load/transports --rounds 3
```

The matrix tests the same busy exit with an HTTP/2 caller. Each trial
starts a fresh local stack, selects one transport explicitly and waits
for teardown before starting another. The transport order rotates.
Omit `--rounds 3` for one pass. Each pass has 12 trials.

| Directory prefix | Added tunnel RTT | Profile and payload | Concurrent calls | Start limit/s | Timed seconds |
| --- | ---: | --- | ---: | ---: | ---: |
| `loopback` | 0 ms | small-256, 256 B reply | 32 | 10,000 | 20 |
| `distant` | 200 ms | small-256, 256 B reply | 232 | 1,120 | 30 |
| `post` | 200 ms | small-256, 64 KiB each way | 240 | 1,100 | 30 |
| `bulk` | 200 ms | Bulk-64, 64 KiB each way then 1 MiB upload then 4 MiB reply | 16 | 1,200 | 12 per size |

Open `comparison.md` for medians. Each trial keeps its own `report.html`
and `report.json`. The matrix records the two binaries, load drivers and
local setup scripts in `fixture.sha256`. It checks those files again
after each trial, outside the timed interval. Use a separate build
directory if you plan to rebuild while the comparison runs.

The two high-concurrency, delayed workloads require
1,000 valid requests/s and 99% early DATA. A threshold miss keeps the
measurements and returns status 1. An invalid comparison, incomplete
fixture or setup error returns 2. This is a short comparison. Use the
[335-second test](#test-a-distant-exit-at-200-ms) for rotation and the
fixed capacity suite for its separate release criteria.

To run just the delayed 256-byte comparison, use these commands.

```sh
for transport in websocket masque-h2 masque; do
  python3 -I -B scripts/http-load.py local --connection h2 --selector a \
    --tunnel-transport "$transport" --tunnel-rtt-ms 200 --path-timing \
    --profiles small --http-open-profile small-256 --steps 232 --warmup 64 \
    --generator-workers 4 --rate 1120 --seconds 30 \
    --min-early-percent 99 --min-exit-rps 1000 \
    --out "target/http-load/$transport"
done
```

`--connection h2` sets the caller leg. `--tunnel-transport` pins the
exit leg without fallback. Use `--steps 1 --warmup 6 --requests 28`
instead of the timed worker, pacing and threshold options to compare
one warm call at a time. For an occasional GET on a connected exit,
use `--steps 1 --warmup 0 --seconds 15 --rate 1` and remove both
thresholds and `--generator-workers`. Compare `metrics.httpOpenings`
with the warm run. The owning relay can use an offer for less than
500 ms after it arrives, so a call every second should normally need two
round trips. Repeat with `--tunnel-rtt-ms 0` to remove the delay fixture.
For clean loopback 64 KiB POSTs, use `--profiles medium --steps 32`
with `--generator-workers 3 --seconds 20 --rate 10000 --warmup 64`,
`--http-open-profile small-256` and `--tunnel-rtt-ms 0`. Omit both
thresholds. Rotate the order of the transports between trials.
Check each report even if the command fails. A rate miss with all
receipts verified means something different from a failed request.

The direct fixture applies half the requested delay each way. WebSockets
and HTTP/2 use a TCP forwarder. HTTP/3 uses an IPv4 loopback UDP forwarder
with a distinct upstream socket for each association. It caps the number
of live associations at six and the queue in each direction at 64 MiB or
65,536 datagrams across the associations. A reported UDP drop or fewer
than four established forwarding paths fails the profile. Proxy counters
cannot detect kernel packet loss or measure QUIC retransmissions. Treat
high queue delays, CPU saturation and a slow generator as limitations of
the experiment. The [results and interpretation](http-distance.md) cover
the differences between these fixtures. The TCP forwarder acknowledges
bytes on each local TCP connection. It delays application traffic and
HTTP/2 credit updates. The UDP forwarder delays every QUIC packet,
including acknowledgements. To compare congestion control, use
separate hosts with a measured RTT or an isolated test network
with delay on the receiving side for both protocols. Do not combine it
with `--tunnel-rtt-ms`. [The Linux trials](http-distance.md#packet-delay-on-linux)
show why position matters. A delay queue with zero drops can still
coincide with kernel UDP buffer errors or application refusals.

**Allow idle UDP mappings to expire between accelerated rotations.**
Each UDP source port keeps a mapping in the local delay fixture until
it has been quiet for 30 seconds. Two exits use four steady connections.
After both rotate, two retired mappings can occupy the other slots even
when both exits have closed their old data sockets. Another rotation
inside that interval can drop candidate packets with almost empty byte
queues. Keep the normal 300-second interval for acceptance. For the
[accelerated comparison](http-distance.md#bulk-requests-during-rotation)
we allowed 45 seconds between rotations. Exclude profiles marked
`TUNNEL_DELAY_INVALID` from clean throughput comparisons and keep the
failure counts in the report.

To find where more concurrent requests stop helping, [increase the load in
steps](http-distance.md#increasing-the-load-gradually). On the same
exit and transport, watch the last step that still raises verified
throughput without pushing p99 outside your latency budget. A high
rate with interrupted calls is a failed test. For example, increasing
64 KiB POST concurrency from 64 to 128 in the receiver-side VM trial
reduced throughput on all three transports. Compare the [TCP limits](http-distance.md#raising-the-tcp-ceilings-in-the-test-container)
and [UDP receive counters](http-distance.md#does-http3-need-more-udp-receive-space)
before raising session budgets.

Compare either three JSON reports (one of each transport) or nine
(three of each) without sending traffic. Use one workload at a time.
The checker accepts timed `small-256` GETs, timed `small-256` 64 KiB
POSTs or the ordered three-payload Bulk-64 workload above.

```sh
python3 -I -B scripts/http-load-transports.py \
  target/http-load/websocket/report.json \
  target/http-load/masque-h2/report.json \
  target/http-load/masque/report.json
```

Use the paths printed by your runs. The comparison requires matching
binaries, host, runtime, driver, delay and workload. It accepts a missed
rate or early-data floor only when all responses match their receipts
and marks the miss in the table. The summary gives median rates, p50, p95 and p99 latency
and per-process CPU per correct reply. For each payload, check whole-host CPU
use, actual peak concurrency and the worst delay beyond the configured one-way
wait. On the 64 KiB and larger payloads, a writer can pause for credit
and still complete. The tables report those waits. Timeouts invalidate
a comparison at every size. The checker rejects failed requests, duplicate
runs, proxy drops and handovers. Test rotations separately.

Use `--path-timing` for all comparison runs. The caller and sampler use the
same start and end signals. They can read different clocks across sleep.
A sample shorter than the measured requests, or a difference of more than
one second between the two timer windows, invalidates the comparison.
A new local run marks this as `RESOURCE_WINDOW_MISMATCH`. Check for sleep
or CPU contention and repeat the whole affected trial.

Shared AWS and laptop routes through CloudFront, the fixed capacity
test, the fleet test and injected socket cuts retain their WebSocket path.

### Delay packets and acknowledgements in Docker

Use this test when the exit will be far from the relay. It delays
packets on the receiving side by 100 ms each way, including TCP and
QUIC acknowledgements. Compare it with the [application-delay
fixture](#compare-websocket-with-masque), which keeps TCP acknowledgements
local. Both run on one computer. Only the device port sees packet
delay. The HTTP/2 caller, Redis, local UDP handoff and origins stay on
the undelayed path.

From a trusted checkout on a laptop or server, use Python 3.11 or
later and Docker with Buildx and a Linux kernel with `netem`, `veth`,
`u32`, `mirred` and `skbedit`. The build needs network access for its
dependencies. The tests use a separate offline container for each
network configuration. Choose a new output directory for each run.

```sh
python3 -IB scripts/http-load-packets.py smoke --plan
bash deploy/docker/build-source-image.sh --component packet-test --tag agentuplink-packets:local
python3 -IB scripts/http-load-packets.py smoke --out target/packets-smoke
python3 -IB scripts/http-load-packets.py post --out target/packets-post
```

Add `--mtu 1500` to use normal network packet sizes. The default loopback
size packs many TCP segments into one delayed packet, which favors TCP over
HTTP/3 when packets are lost at random.

The smoke test runs a small GET over each direct transport. For the
other suites, replace `post` and the output path. Use `--plan` instead of
`--out` to check every trial in order without starting Docker.

| Suite | Trials | Test |
| --- | ---: | --- |
| `smoke` | 3 | Eight concurrent GETs for three seconds per carrier |
| `smoke-wide`, `smoke-access`, `smoke-loss` | 3 each | Repeat the quick check under the chosen TCP, bandwidth or loss settings |
| `post` | 9 | 240 concurrent 64 KiB POSTs over all three carriers |
| `concurrency` | 36 | Repeat the same POSTs with 24, 64, 128 and 240 in flight, varying trial order |
| `tcp` | 12 | Profile TCP senders with 240 concurrent POSTs over WebSocket and HTTP/2 MASQUE at the original and 64 MiB ceilings |
| `tcp-limits` | 24 | Profile the same TCP senders with all four send and receive ceiling combinations |
| `wide` | 6 | Same POSTs over WebSocket and HTTP/2 MASQUE with 64 MiB TCP buffer ceilings |
| `edge` | 6 | Same higher TCP ceilings with 252 concurrent POSTs |
| `rotate` | 3 | 248 concurrent GETs for 335 seconds with a required rotation |
| `wide-rotate` | 4 | Both TCP concurrency levels for 335 seconds each with a required rotation |
| `access` | 36 | All four payloads at 20 Mbit/s from exit to relay and 100 Mbit/s in the other direction |
| `loss` | 36 | Three paired rounds at 0% and 0.1% random loss for 48 GETs and 16 POSTs in flight |
| `h3` | 24 | HTTP/3 MASQUE with CUBIC and BBR, at 0% and 0.1% random loss |
| `h3-rotate` | 1 | The `rotate` GETs over HTTP/3 MASQUE with BBR |
| `far` | 12 | Up to 512 concurrent 64 KiB POSTs with 200 ms of packet delay on the caller leg and on the exit leg, 64 MiB TCP ceilings and a 10 second ramp |
| `far-bulk` | 24 | The same two delayed legs with 1 MiB uploads and 4 MiB replies |
| `far-rotate` | 2 | The `far` POSTs over WebSocket and HTTP/2 MASQUE for 335 seconds with a required rotation |
| `zstd` | 130 | [Compressed bodies off and on](#compare-compressed-bodies-off-and-on), in five pairs, with no delay, with 2 ms and with 200 ms on both legs |
| `zstd-smoke` | 26 | One short pair of each `zstd` case. It checks the fixture and decides nothing |

**Reading the result.** Open `comparison.md` first. A row includes
all matching trials with one link, payload, concurrency and transport.
If any trial stopped early, the row keeps every attempt and omits the
median performance figures. A complete run can miss its throughput target
or return errors. Check both the passed and complete columns.

In `summary.csv`, compare verified replies, attempts, uncertain writes,
p99 latency and throughput per trial. `journalWaits` counts times
the relay waited for room in the exit's retained stream journal.
It can include multiple waits on one request. `streamLimits` counts
the caller's final stream limit responses. Compare `originReceipts`
with `originFinished` and the [response counters](#what-an-origin-count-means).
Check `httpOpenRefusals`
in the full report for explicit exit refusals. Process CPU time per verified
reply includes work spent on failed calls. A sampled resident memory
peak may miss a short spike between samples.
The first second counts. A missing interval counts as zero and
late completions count toward overall throughput only. Incomplete
runs have empty rate and p99 cells. Each line of
`reports.jsonl` holds the trial name and its full local load report.
Check `packetDelay` for measured echo times, TCP settings, packet
counters, clock changes and input digests. Each clock check's `atMs`
starts at process launch. Compare it with `resourceStartMs` to exclude
setup and warm-up. The parallel generator schedules its first call
about 100 ms after that resource sample. TCP retransmissions and
UDP errors cover the entire namespace. The delay queue alone cannot
measure all losses. The packet reports have zero application delay and
are excluded from `http-load-transports.py`.

Exit status 1 retains results for request or target failures. A
profile can miss 1,000/s even when every response verifies. Status 2
means a setup or measurement problem. Keep any completed results and
check Docker support and calibration before comparing. The
[measured results](http-distance.md#packet-delay-on-linux) include
stopped trials and show why bandwidth and buffer limits matter.

**TCP waits.** Use `tcp` to check whether a sender spent much of
its busy time waiting for its peer's receive window or its own send
buffer. The three rounds alternate which buffer setting and which
carrier runs first. These tests add a sampler. Compare them with
each other. Use `post` and `wide` for unprofiled rates.

Use `tcp-limits` to isolate the two ceilings. Each round tests all four
combinations of a 4 or 64 MiB send ceiling and a 6 or 64 MiB receive
ceiling. We set the same limits at both ends in a fresh network
namespace for each pair of carriers. The runner checks the minimum,
initial and maximum values in `tcp_wmem` and `tcp_rmem` at calibration,
after each step and when reading the report. It leaves host settings
unchanged. A larger ceiling allows growth under load. It also raises
the potential memory cost of many simultaneous busy exits.

Once per second, the unprivileged runner samples
[`ss`](https://man7.org/linux/man-pages/man8/ss.8.html) for established
TCP connections on the isolated device port. For the aggregate, it uses samples
entirely inside the first 30 seconds of the resource interval, excluding the
first 250 ms for worker alignment. The same socket must account for
more than half the acknowledged bytes in both directions. If the set
of connections changes, the counters go backwards or fewer than three
samples qualify, the runner keeps the HTTP results, leaves the TCP
columns blank and exits with status 1. No socket addresses, per-socket
IDs or packet contents appear in the TCP summary.

In `summary.csv`, `toExit` is the relay sending the request and
`toRelay` is the exit sending the response. Each direction reports
acknowledged bytes, retransmissions, peak sampled unsent bytes, median
congestion window in bytes and the median advertised window if
available. The Markdown table sums the
[Linux TCP counters](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h)
across complete trials with valid samples. It divides `ReceiveLimitedMs`
and `SendLimitedMs` separately by `BusyMs`. A share describes the
sender over the sampled interval. It cannot identify why an individual
request failed or how much faster a larger buffer would make it.

**Finding a pause.** For a profiled trial, compare the caller's
one-second completion counts in `steps[0].intervals` with
`packetDelay.tcpProgress` in `reports.jsonl`. A quiet second may
have no caller entry. The two sample lists use the same time origin.
`timed` covers the test. `drain` covers outstanding calls after the
start limit ends. The drain never contributes to the TCP percentages.

* `offsetMs` counts from the start of resource sampling. Allow for
  sample spacing and worker alignment when comparing events.
* Each direction reports acknowledged bytes, retransmissions, busy
  time and both limit times since the **first timed sample**. Subtract
  two samples to examine the intervening gap. Compare those changes
  with the sender's queued and unsent bytes, the peer's unread queue
  and the advertised window at each observation. A missing window
  value means Linux did not report one.
* The sampler keeps at most 220 observations across both phases. A
  sample crossing the boundary belongs to neither. A changed socket
  set, a counter reversal or overlapping samples stop the drain trace.
  `drainStop` reports why or gives `no_sample` if no complete observation
  fits a short drain. The earlier timed aggregate remains available.

For example, list the timed samples and the drain in order for one
HTTP/2 trial. The output shows elapsed milliseconds, bytes acknowledged
toward the relay, bytes queued at the exit and unread bytes at the relay.
Use [Linux socket queue definitions](https://man7.org/linux/man-pages/man8/netstat.8.html)
when interpreting a backlog. TCP progress alone says nothing about
whether the service acted on a POST.

```sh
results=target/packets-tcp  # The --out directory from tcp or tcp-limits
jq -r 'select(.[0] == "tcp-wide-1-masque-h2") |
  .[1].packetDelay.tcpProgress | (.timed[]?, .drain[]?) |
  [.offsetMs, .toRelay.ackedBytes, .toRelay.sendQBytes,
   .toRelay.peerRecvQBytes] | @tsv' "$results/reports.jsonl"
```

**Isolation.** Use only the local test image. The driver resolves its
image ID once. The startup shell uses network administration and UID
and GID changes inside the disposable namespace. It switches to UID
65534 with no effective capabilities before reading the test inputs.
The run uses a read-only image and memory-backed temporary files, no
host volumes, no published ports and no external network. The local
load option `--device-port 26318` reserves the listener number for
the packet filter and rejects simultaneous `--tunnel-rtt-ms` delay.
The TCP ceilings apply only to that namespace. This test exercises
neither durable disk writes nor the public AWS demo.

### Compare compressed bodies off and on

This test shows what [body compression](http-proxy.md#compress-bodies-inside-the-tunnel) saves and what it costs (M6-C867). [What it showed](#what-the-comparison-showed) is below.

```sh
bash deploy/docker/build-source-image.sh --component packet-test --tag agentuplink-packets:local
python3 -IB scripts/http-load-packets.py zstd-smoke --mtu 1500 --out target/packets-zstd-smoke
python3 -IB scripts/http-load-packets.py zstd --mtu 1500 --out target/packets-zstd
```

Keep `--mtu 1500`. The default loopback packet is so large that a new connection carries a whole body at once, which hides the gain on a long link. The timed part of `zstd` takes 35 minutes. With the time to start and stop 130 fixtures it took about 80 minutes here. Allow 10 for `zstd-smoke`. Leave the computer free of other work.

**What differs.** "Off" sets `http_body_zstd = false` at the relay and on both service records. "On" sets nothing, as an operator who installs a relay. Both start 11 seconds after the exits connected, when the relay knows how far away they are. With 2 ms, "on" also sets `http_body_zstd_min_rtt_ms = 0`, so it always compresses. Binaries, payloads, calls in flight, link and TCP limits are the same. Off and on run one after the other as a pair. A fixed seed sets the order of links, cases and arms, so `--plan` lists it.

| Case | Request | Reply | In flight |
| --- | --- | --- | ---: |
| `small` | none | 256 B | 64 |
| `json` | 64 KiB of JSON lines | 64 KiB of JSON lines | 32 |
| `json-1m` | 1 MiB of JSON lines | 1 MiB of JSON lines | 8 |
| `random` | 64 KiB of random bytes | 64 KiB of random bytes | 32 |
| `events` | none | 50 events of 160 B, one every 20 ms | 16 |

Each case runs for 10 seconds with no added delay and for 30 seconds with 200 ms on the caller leg and 200 ms on the exit leg. `json`, `json-1m` and `random` also run for 10 seconds with 2 ms on each leg. That is the shortest distance at which the relay compresses, on a link as fast as the computer, so it is where compression costs most. All use WebSocket.

**The JSON** is synthetic. Each line has an ID, a time, a user, 8 to 35 words, a score and tags. It shrinks **2.87 times** in pieces of 16 KiB with the settings that the tunnel uses. That is a saving of 65%. A unit test checks the ratio. Your own content can shrink more or less. Each call takes a different part of a 4 MiB text, and the parts repeat after more than 10,000 calls. The tunnel compresses each piece alone, so this overlap saves nothing.

**What each trial records** in `summary.csv`:

- `wireToExitBytes`, `wireToRelayBytes`: bytes the kernel sent on all four device connections, control and data, from `ss`. They include TLS records and anything sent again, but no TCP or IP headers. Control counts because it can carry more than data when bodies are small.
- `uploadBodyBytes`, `replyBodyBytes`: original bytes of the verified calls. Both ends check every byte.
- `verifiedRps`, `p50Ms`, `p99Ms`, `failed`, `refused`, and CPU time per call of the relay and exit A.
- `eventP50Ms`, `eventP99Ms`: how long after its due time each event reached the caller.
- `zstd…`: the relay's own counters. In a relay, `compress` is requests and `expand` is replies.

**Proof.** A trial fails with `BODY_ZSTD_MISMATCH` if the counters do not match its arm. "Off" must have no compressed, tried or selected stream. With no delay, "on" must skip every call as `near_exit`. On the other links it must select every call and refuse no record. It must also compress at least half of the JSON bytes each way, and try the random ones. A case with such a trial is not decided.

**Limits.** These were fixed before the first run. Do not change them after reading a result. Each is a ratio of on to off within one pair.

| Case | Link | Wire bytes per call | Calls/s | p50 | p99 | CPU per call, relay and exit |
| --- | --- | --- | --- | --- | --- | --- |
| `json`, `json-1m` | no delay | ≤ 1.02 each way | ≥ 0.95 | ≤ 1.05 | ≤ 1.20 | ≤ 1.10 |
| `json`, `json-1m` | 2 ms twice | ≤ 0.50 each way | ≥ 0.80 | ≤ 1.25 | ≤ 1.50 | ≤ 1.50 |
| `json`, `json-1m` | 200 ms twice | ≤ 0.50 each way | ≥ 0.95 | ≤ 1.05 | ≤ 1.20 | recorded only |
| `small` | all | ≤ 1.02 each way | ≥ 0.95 | ≤ 1.05 | ≤ 1.20 | ≤ 1.10 with no delay |
| `random` | all | ≤ 1.02 each way | ≥ 0.95 | ≤ 1.05 | ≤ 1.20 | ≤ 1.10 with no delay and with 2 ms |
| `events` | all | ≤ 1.02 each way | recorded only | event delay ≤ 1.10 | event delay ≤ 1.25 | ≤ 1.10 with no delay |

Opting in is not free. It adds a marker of about 22 bytes to the message that opens each call, toward the exit. `small` and `events` get nothing back, because their bodies are too short to compress. Their limit toward the exit keeps that cost to 2% of the bytes.

A limit passes if at least four of the five pairs are within it. It fails if at most one is. Anything between is unclear. A case also fails if "on" has more failed calls than "off". `comparison.md` starts with the overall verdict: pass only if every limit passes.

With 1 MiB bodies on the long link a trial has few calls, so its p99 is close to its slowest call.

### What the comparison showed

On 26 December 2026, on one Linux machine with four x86-64 cores and nothing else running. Each figure is with compression on divided by off, as the median of the pairs. In all 244 trials compression was used as asked, and no call failed.

| Case | Link | Bytes to exit / to relay | Calls/s | p50 | p99 | CPU, relay / exit |
| --- | --- | --- | ---: | ---: | ---: | --- |
| JSON, 1 MiB each way | 200 ms twice | 0.35 / 0.36 | **1.76** | **0.60** | 0.57 | 1.02 / 1.11 |
| JSON, 64 KiB each way | 200 ms twice | 0.38 / 0.37 | 1.00 | 1.00 | 0.97 | 1.04 / 1.07 |
| JSON, 1 MiB each way | 2 ms twice | 0.35 / 0.35 | 1.07 | 0.98 | 0.96 | 1.32 / 1.38 |
| JSON, 64 KiB each way | 2 ms twice | 0.38 / 0.37 | 0.98 | 1.01 | 1.05 | 1.15 / 1.18 |
| Random, 64 KiB each way | 200 ms twice | 1.00 / 1.00 | 1.01 | 1.00 | 0.97 | 1.06 / 1.06 |
| Random, 64 KiB each way | 2 ms twice | 1.00 / 1.00 | 1.02 | 1.00 | 0.95 | 1.00 / 1.00 |
| Small, 256 B | 200 ms twice | 1.01 / 1.00 | 0.99 | 1.00 | 1.07 | 1.01 / 1.00 |
| Events, 160 B | 200 ms twice | 1.00 / 1.00 | 1.01 | 1.00 | 0.93 | 0.99 / 1.00 |
| All five cases | no delay, left plain | 1.00 / 1.00 | 0.99 to 1.04 | 0.96 to 1.00 | 0.95 to 1.05 | 0.95 to 1.01 |

- A 1 MiB JSON call over the long link took 487 ms instead of 812, and its first byte came after 445 ms instead of 609.
- Bodies that already fit in one round trip get smaller, not faster.
- The peak memory of the relay and of the exit did not grow.
- **The cost is processor time.** A call with 1 MiB of JSON each way takes the relay about 3 ms more. Where the link is fast and the processor is the limit, a relay with many large JSON uploads serves fewer calls. Replies cost it less: it only expands those, about three times as fast as it compresses.

**The first run failed, and changed the design.** It compressed at every distance. With no delay, 1 MiB JSON calls ran at 0.75 of the speed and took 1.69 (relay) and 1.80 (exit) times the processor time. So the relay now [leaves a near exit alone](http-proxy.md#compress-bodies-inside-the-tunnel). "No delay" checks that this costs nothing, and the 2 ms link took over the limits that "no delay" had.

**The second run was not clear.** No limit failed, but five were unclear. Among them were the exit's processor time for 1 MiB JSON at 2 ms, at 1.498 against 1.50, and the speed of random bodies there. A smaller search table solved both. Two came from the test itself: only one arm waited before it started, and TCP starts slowly after a pause.

**The third run failed one limit, by chance.** The p99 of the delay of events on the long link was above its limit in four of five pairs, though no event is ever compressed. With compression off it also jumps between about 203 and 480 ms, when the connection stalls for a moment. Eight more pairs, each arm first in four of them, gave a median ratio of 0.75. The limits themselves never changed.

In the table, `events` at 200 ms is from the eight pairs. `small`, `json` and `json-1m` at 200 ms, `json-1m` with no delay and everything at 2 ms are from the third run. The rest is from the second. The kernel of that machine has no netem, so a small program delayed the packets by the same times. Not measured: a real distance, a link that loses packets, and Arm processors.
### Compare the TCP slow start setting

`slow-start` compares the opt-in [`until-loss` start](long-distance-links.md#keep-a-cold-connection-ramping-up)
with the default (M6-C846). Each trial gets its own container, so the relay,
the exits, every connection and the kernel's TCP memory are new. The two arms
differ in one value, which is written to the relay and to both exits. The whole
order comes from `--seed` and is saved before the first trial.

```sh
python3 -IB scripts/http-load-packets.py slow-start plan main
python3 -IB scripts/http-load-packets.py slow-start run main --out target/slow-start-main
python3 -IB scripts/http-load-packets.py slow-start report target/slow-start-main
```

| Stage | Trials | Test |
| --- | ---: | --- |
| `smoke` | 15 | Five seconds on every link, to show that it works |
| `main` | 120 | The load of `far-cold` over WebSocket, 60 per arm |
| `main-h2` | 120 | The same over HTTP/2 MASQUE |
| `confirm` | 150 | WebSocket with the setting on |
| `harm` | 560 | 20 pairs on each link below, and 20 over HTTP/2 MASQUE at 200 ms |

[Results so far](long-distance-links.md#what-the-trials-showed): 46 pairs of `main`
and one pair on six links of `harm`. Neither stage is complete, so there is no verdict.

`main` takes about 75 minutes, `confirm` about 95, and each link of `harm`
about 28. Use `--links 100m-deep,1g-deep` to run some links only, each time with a
new `--out`. `--minutes 60` starts no trial after an hour. `--resume` with the
same `--out` continues, and runs again every trial that has no result. It
refuses a changed image or script, so do not edit the scripts in between. Choose
`--blocks` before the first trial, never after seeing results.

Run nothing else on the host. Do not use `--cpus` for a comparison: with
three CPUs the load itself is the limit.

| Link | Shape, the same in both directions |
| --- | --- |
| `far` | The link of the `far` suites: 200 ms on the caller leg and on the exit leg |
| `clean-200`, `clean-100`, `clean-50`, `clean-20`, `clean-5` | That round trip in milliseconds, no limit |
| `100m-shallow`, `100m-deep` | 200 ms, 100 Mbit/s, and a queue of 20 or 200 ms |
| `1g-shallow`, `1g-deep` | The same at 1 Gbit/s |
| `loss-0.1`, `loss-1` | 200 ms and that percentage of random loss, with a lighter load |
| `jitter` | 200 ms plus 5 to 30 ms each way, redrawn every 50 ms. No packet overtakes another |
| `compete` | `100m-deep`, with one other CUBIC flow from relay to exit |

Only the exit's leg is shaped, except on `far`. Every packet is one segment of
at most 1,500 bytes, so each loss and each place in a queue is one real packet.

**What decides.** A trial fails when it refuses more than 1,000 calls. On `far`
it also fails when it needs more than 10 seconds to reach 95% of the asked rate,
because calls that wait for a free slot are slow without being refused. With the
setting on it also fails when it breaks.

- `main` passes with a two-sided Fisher p under 0.05, fewer failures with the
  setting on, and at most one of them.
- `confirm` passes with no failure.
- `harm` passes if no trial with the setting on breaks or loses a session, the
  median rate is at most 5% lower, and the median p99 at most 10% higher.
- On `clean-20` and `clean-5` no socket may switch. The counters of the relay
  and of the exit under load decide this. The relay counts its sockets to the
  idle exit too, but that exit's own counters are not read.
- On `compete` the other flow's rate may also drop by at most 10%, over the
  whole run, before the return to CUBIC and after it.

An `ssthresh` under 2,000 packets is counted on its own. It is the suspected
cause, not a failure. There is no verdict with a missing trial or fewer blocks
than the stage has.

**When a trial goes wrong.** The setting may be the reason, so doubt counts
against it. The run prints `BROKEN` or `VOID` with one of these reasons:

| Reason | Meaning | What happens |
| --- | --- | --- |
| `SETUP` | Docker or the link failed before the relay started | No result. `--resume` runs the trial again |
| `STOPPED`, `TIMEOUT`, `UNREADABLE` | The container started the trial and then gave no usable result | `--resume` runs it again. With the setting on, that case gets no verdict any more |
| `NO_LOAD`, `LOAD_UNFINISHED`, `WARMUP` | An exit was not ready, the load did not finish, or an untimed first call failed | A broken trial. It is not run again |
| `CUT_SHORT` | A fatal error ended the load early | The same |
| `MEASUREMENT`, `FLOW_STOPPED` | The figures could not be read, or the other flow ended early | The same |

A broken trial has no figures in the medians. With the setting off it does not
count as a failure, because that would favour the setting. A `harm` case
leaves out its pair, and allows two such pairs.

A case also gets no verdict if a trial did not test the setting. The run then
prints `UNTESTED`:

- `NO_COUNTERS`, `UNSUPPORTED`: with the setting on, an end had no
  slow-start counters or could not use the setting.
- `NO_RENO`: with the setting on, no socket of one end went to Reno on a link of
  50 ms or more.
- `NOT_OFF`: with the setting off, an end had these counters or used Reno.

**What is saved.** `trials.jsonl` has one line per trial. It holds refused and
other failed calls, answers in each second, p50 and p99, retransmits, queue
and random drops, the four HyStart counters, and both ends' slow-start counters. For
each sender of the data connection it holds the algorithm over time and the
`ssthresh` that ended slow start. `report --trials` prints the main figures as
CSV. The time to 95% of the asked rate is the first second from which the answers of
three seconds average that much.

**Limits.**

- The HyStart, timeout and "every socket" counters cover the whole container,
  including callers and Redis. Use the data connection's own figures for the device link.
- Sockets are sampled five times a second. A shorter change can be missed.
- `ss` prints the last measured round trip. On a quiet control socket it can be old.
- The callers cannot fill 1 Gbit/s. There only the first burst meets the limit.
- Netem and Linux queues are not a real network. They have no ECN, active queue
  management or changing capacity.
- Everything shares one computer's CPU.
- Twenty exits that connect at once, and a rotation under load, are not covered.

### Open saved results offline

To use the current renderer with a previous run, choose a new HTML
file. Run from the repository root with Python and Node.js installed.

```sh
python3 -I -B scripts/http-load.py report /tmp/agentuplink-fleet-20000/report.json \
  --out fleet-review.html
```

This reads a single saved JSON report of up to 32 MiB. It runs no
traffic and needs no operator credentials. A zero exit status means
the HTML was written. Check the **Pass** or **Fail** heading for the
benchmark result. Existing files are never replaced. A newer renderer
cannot recover measurements the original build omitted.

If a local stage missed only a speed or latency target, compare **Mean
time inside the owning relay**, **Redis work per call** and **CPU time
per validated request** under the payload. The report keeps these
measurements when both origins, the per-exit totals and all one-second
counts agree. It leaves the failure in place and omits extrapolated CPU
cores for that stage. A missing receipt, uncertain POST or actual request
error prevents this comparison.

## Decide where to optimize

For a quick comparison, see [which delays changed p95 and where the
slowest calls waited](production-readiness.md#which-delay-changes-the-slowest-requests).
Use the same payload, connection policy, concurrency and route on both
sides of a comparison. A new HTTPS connection per request can hide
improvements to the relay. Compare [reusable HTTP/2 in Rust](sdks.md#reuse-a-connection-for-repeated-http-requests)
or [HTTP/1.1 keep-alive in Node](sdks.md#reuse-node-https-connections).

For changes to the transport itself, compare the [HTTP tunnel designs](http-tunnel-design.md)
and [model the cost of a round trip](https://agentuplink.dev/docs/production#round-trips).

### Which change is worth trying first?

These comparisons used two direct mTLS exits on one M1 Pro. Pick the row
that matches where your request waited. Each row is a separate experiment.
The table reports elapsed time for complete requests.

| Where delay appeared | First change to test | What we measured |
| --- | --- | --- |
| Before the origin sees a small request | Reuse the caller connection and keep the relay close to Redis. Compare a group with one pinned exit. | For [one warm group request at a time](production-readiness.md#how-many-round-trips-does-a-small-reply-need), an extra millisecond of round-trip time added about 6 ms to p50 on the Redis leg, 2 ms on the tunnel and 1 ms on the caller leg. |
| Reading a large reply across a delayed **caller** connection | Check both HTTP/2 receive windows and drain the response promptly. | With 10 ms added between caller and relay, raising [both Node windows](production-readiness.md#which-caller-receive-window-matters) cut 4 MiB p95 from 6,222 to 114 ms. Raising only the stream window left it at 6,169 ms. |
| Uploading or downloading across a delayed **tunnel** | Try a [512 KiB ceiling on both peers](http-forwarding.md#larger-http-windows) and check actual grants and peak memory. | With 10 ms added between relay and exits and [queue limits held fixed](production-readiness.md#which-window-should-i-test-first), 1 MiB upload p95 fell from 160 to 57 ms and 4 MiB reply p95 from 472 to 143 ms. |
| Small calls wait behind bulk transfers | Measure both at the same time on one exit. Keep 128 KiB if small-call latency matters most. | With [10 ms added on a shared tunnel](production-readiness.md#what-happens-when-small-calls-share-a-busy-exit), 512 KiB raised 4 MiB throughput from 25 to 86 replies/s and increased small-call p95 from 27 to 31 ms with matching queue sizes. |
| Latency climbs as more bulk calls overlap | [Compare limits at the caller](production-readiness.md#when-should-i-stop-adding-concurrent-calls) and check the share of full grants. | With 10 ms of tunnel delay and a 512 KiB ceiling, 48 concurrent 4 MiB downloads across two exits gave 387 ms p95 and 78 replies/s on the slower exit. At 96, p95 rose to 1,338 ms and the rate fell to 61/s. |
| Occasional long pauses only when an exit is busy | Trace [when the writer has room and when the exit uses it](production-readiness.md#did-the-exit-use-the-space-as-soon-as-it-opened). Compare full completion time as well as gaps. | With [earlier retries at the exit](production-readiness.md#what-reached-the-caller-under-sustained-load), 4 MiB p95 fell from 491 to 374 ms with 48 calls on one exit at 512 KiB. Other settings had mixed results. |

The caller and tunnel window tests had 12 calls in flight. All tests
used direct connections and excluded CloudFront. The [4 MiB tunnel trace](production-readiness.md#how-the-negotiated-window-changes-the-wait)
found 414 ms blocked at the exit and 2.3 ms hashing at the relay with
128 KiB credit. Those intervals can overlap. A CPU profile alone
cannot show time spent waiting for permission to send.

### Trace a slow request

On the [AWS and laptop routes](production-readiness.md#where-the-two-cloudfront-routes-waited),
start with the caller's time to headers (`ttfbMs`), then time to read
and verify the response (`bodyMs`) and the longest pause in each
response (`maxBodyGapMs`). Compare these distributions separately.
The pause is part of body time. Never subtract one p95 from another to
estimate stage duration. The [relay counters](production-monitoring.md#http-proxy-cloudfront-and-exit-groups)
can narrow down delays before headers without synchronizing host clocks.

For a controlled comparison, run the [local timing test](#follow-a-call-from-the-generator-to-the-origin-and-back).
Check that caller completions agree with origin receipts. Use the largest
mean stage to investigate throughput and the largest increase on the
slowest 5% of calls to investigate tail latency.

| Observation | Change one thing | Code to inspect |
| --- | --- | --- |
| Time to the origin is high before adding delay | Check caller event-loop delay, stream scheduling, TLS setup and connection reuse. Compare with three caller threads at the same total concurrency. | [Caller](../scripts/http-load.cjs), [TLS listener](../crates/tunnel-transport/src/server.rs) |
| Time to the origin grows with Redis delay | Compare the group with one pinned exit at the same concurrency. Compare the sum of identity, selection and grant times with script execution time. | [Group selection](../crates/tunnel-relay-engine/src/http/exit_node_group.rs), [catalog reads](../crates/tunnel-catalog/src/redis.rs) |
| Uploads slow down before the service finishes reading | Vary the tunnel window while keeping the caller's HTTP/2 settings fixed. Check queued bytes and the time spent receiving the upload. | [Relay forwarding](../crates/tunnel-relay-engine/src/http/forward.rs), [exit reads](../crates/tunnel-exit-core/src/m2_http.rs) |
| Most time is between the service reading the last byte and preparing its reply | Use `--delay-ms` to reproduce service work. Time the real service and any Envoy authorization step separately. | [Exit HTTP service](../crates/tunnel-exit-node/src/http_proxy.rs) |
| The reply is ready but headers are late | Add delay to the tunnel, then to the caller alone. Compare the relay's response head time with the time the caller first received headers. | [Response forwarding](../crates/tunnel-relay-engine/src/http/forward.rs), [exit response handling](../crates/tunnel-exit-node/src/http_proxy.rs) |
| A 4 MiB reply pauses between chunks | [Delay each leg separately](#separate-caller-delay-from-tunnel-delay). If caller delay increases the gap, check both HTTP/2 receive windows. If tunnel delay increases it, compare [128, 512 and 1,024 KiB](#measure-larger-http-windows) at the same tunnel RTT and check actual grants. | [Exit writes](../crates/tunnel-exit-core/src/m2_http.rs), [relay credit returns](../crates/tunnel-relay-engine/src/actor_http_stream.rs) |
| A response stalls while other responses keep moving | Hold the window fixed. Compare 12 and 48 calls on one exit. Check the longest body gap alongside time to first byte and verified requests per second. If the gap only appears under load, check the exit writer queue before increasing credit. | [Queued frames and writer wakeups](../crates/tunnel-exit-core/src/m2_runtime/mod.rs), [recovery timing](production-readiness.md#is-the-longest-response-pause-the-time-to-recover) |
| Larger windows stop helping | Compare the [caller without a tunnel](#check-the-caller-without-the-tunnel) and [profiles of all seven processes](#locate-cpu-and-allocation-costs). Check network capacity and CPU per call. | [TLS listener](../crates/tunnel-transport/src/server.rs), [caller](../scripts/http-load.cjs) |
| Only rotation or recovery shows a spike | Compare one-second p95 with the rotation interval, then [cut a data socket](#interrupt-one-data-socket-during-a-transfer) in a disposable test. | [Relay session state](../crates/tunnel-relay-engine/src/actor.rs), [exit session state](../crates/tunnel-exit-core/src/m2_runtime/mod.rs) |

Compare clean, unprofiled builds again after each change. Keep a change
only if it helps the intended workload without hiding errors, removing
backpressure or reissuing a request whose outcome is unknown.

## Run from source on a Mac or Linux server

Use the pinned Rust toolchain and lockfile, Node 26, Python 3.11 or newer,
OpenSSL 3.5 or newer, curl and a TLS-enabled `redis-server`. The Python SSL
module, curl and Redis also need a crypto backend that accepts ML-DSA-65.
On macOS put Homebrew OpenSSL and curl first on `PATH`. The generator
requires TLS 1.3 with `X25519MLKEM768`. The disposable direct listeners
use ML-DSA-65. See [the CloudFront certificate exception](aws-pqc-compatibility.md)
for the separate live path.

```bash
cargo build --release --locked --bins -p tunnel-relay -p tunnel-exit-node
python3 -I -B scripts/http-load.py local
```

Alternatively pass `--bin-dir /absolute/path/to/verified/binaries` to compare a
[verified release](aws-http-production.md#pin-one-verified-build) with a local build.
Each profile gets a new TLS Redis instance, catalog, relay, two exit identities,
two origins and ephemeral credentials. All listeners bind to loopback.
The driver stops the processes it started and removes the temporary bundle.
No running relay, production data, CloudFront deployment or AWS access is
required for `local`.

To run the same workload on a disposable Graviton host, follow the
[isolated EC2 runbook](http-load-ec2.md). The `aws` command below uses
the low-rate shared demo and does not provision a test host.

## Hold the final data acknowledgement

This disposable WebSocket test checks [HTTP terminal
acknowledgements](protocol.md#final-http-response-acknowledgement) using
the same local mTLS, TLS Redis and caller tools as the load fixture.
Run it with matching relay and exit binaries and a curl build that can
verify the local ML-DSA certificate. On macOS both drivers prefer Homebrew
curl. If the readiness check times out with `client a did not connect`,
check the TLS backend reported by `curl --version` as well as the exit.
With an older curl the HTTPS probe can fail after the exit connects.

```sh
cargo build --locked --bins -p tunnel-relay -p tunnel-exit-node
python3 -I -B scripts/http-load-retirement.py --bin-dir target/debug
```

After both warm-up calls retire, the service signals the loopback
forwarder before writing its response. Only data moving from the relay
to exit A pauses. The reverse direction and control remain live. The
test checks the exit's slot release at the relay while the data is still
held. It waits six seconds, releases the original bytes and sends one
more request. Both sessions, their rotation and recovery counts and
exit A's two socket connections must stay unchanged. The service must
have exactly two additional receipts and the relay must count exactly
two additional releases. No TLS data is decrypted by the forwarder.

## Interrupt one data socket during a transfer

Build both executables as above. These checks create their own local stack.
They never connect to the AWS demo.

```bash
python3 -I -B scripts/http-load.py recovery --payload upload
python3 -I -B scripts/http-load.py recovery --payload download \
  --concurrency 48 --after-kib 8192 --http-window-kib 1024
python3 -I -B scripts/http-load.py recovery --payload download \
  --concurrency 48 --after-kib 8192 --tunnel-rtt-ms 200 \
  --http-window-kib 1024 --http-window-large-pool --http-open-reservations
```

The caller sends one request per worker with no warm-up. A loopback
forwarder counts encrypted bytes on A's second connection, the initial
data socket. It cuts both ends once, leaving the control connection up.
It counts from the exit towards the relay for a download and in the
opposite direction for an upload. The threshold is shared by all calls
on that socket and includes TLS overhead. Downloads have a 250 ms origin
delay so the requests can reach the service together.

The last command uses the Bulk-64 settings and adds 100 ms each way
between the exits and the relay. For a matching upload test, change
`--payload download` to `--payload upload`. To isolate the effect of
distance, repeat with `--tunnel-rtt-ms 0` and leave the other settings
alone. The local WebSocket recovery command accepts 0–350 ms. The
fleet recovery command keeps its original loopback path.

The interruption point sits on A's side of the delay. Both exits
use the same delay settings for control and data, including the
replacement data connection. A download crosses the interruption
point before the simulated network, an upload after it. Bytes can
still be in flight when the connection breaks. The recovery timer
starts at the cut. Its first TCP timestamp measures when the exit
connects to the local forwarder. Look at the next byte milestones
and the caller's largest response gap to see how long traffic took
to resume. A successful recovery never counts as a scheduled rotation.

The local delay and interruption forwarders set `TCP_NODELAY` on both
legs. Earlier scripts could delay small credit updates. A [matched
20,000-exit recovery test](exit-fleets.md#20000-online-exits-on-ec2)
showed how much this affected the result. Rerun earlier delay and
interruption measurements before using them to size a deployment.

The default is 12 workers and 512 KiB. Choose 1–48 workers and 128–16,384 KiB,
up to half the total expected payload. Omit `--http-window-kib` to test
the default window. The [larger window tests](#measure-larger-http-windows)
also raise the relay and exit queue budgets.

For a pass, the report must show one cut, three connections on A (control,
original data, replacement data), one recovery on A and none on B. The
driver checks both session IDs and epochs, every reply byte and every
origin receipt. It never resends a request. A reconnect with a new session,
a repeated origin receipt or an ambiguous upload fails the run. Use the
separate capacity test for a sustained rate.

To exercise the same loss with other exits connected, build the
[fleet worker](exit-fleets.md#run-the-disposable-test) and use
`fleet recovery`. Each command starts and stops its own local stack.

```sh
for payload in upload download; do
  python3 -I -B scripts/http-load.py fleet recovery --payload "$payload" \
    --registered 1100 --connected 512 --connect-rate 150 --idle-seconds 3 \
    --concurrency 48 --after-kib 4096 --observe --rebuild-index \
    --out "/tmp/agentuplink-fleet-recovery-$payload"
done
```

Use the [same host limits as a timed fleet](exit-fleets.md#run-the-disposable-test).
Keep the ramp, probes, idle period and burst short enough to finish before
A's first scheduled data rotation. The forwarder tracks A's first data
socket from startup. A rotation that changes the connection count fails
this check. The relay must keep every session and every owner. During
the burst its sampled data socket count may briefly fall by one.
The other exits must show zero recoveries. Before and after the burst
the test also checks every idle exit's lease and probes the group.
The ordinary timed fleet test still rejects any data socket recovery.

If TCP reconnects quickly but the first 1 MiB arrives around 100 ms
later on an upload, check the [replay acknowledgement measurements](production-readiness.md#why-did-an-upload-pause-after-reconnecting).
Compare runs at the same concurrency, interruption threshold and
window. The cut affects all streams on the socket.

The local report also times the replacement connection. Each value in
`steps[0].recoveryTimingMs` starts at the instant the forwarder cuts the
initial data socket. It uses a single monotonic clock.

| Report | JSON field | What the forwarder observed |
| --- | --- | --- |
| Cut to replacement TCP | `replacementTcp` | It accepted the new connection from the exit and opened TCP to the relay. |
| Cut to 64 KiB | `first64KiB` | It read the first 64 KiB on the replacement in the interrupted direction. |
| Cut to 1 MiB | `first1MiB` | It read the first 1 MiB in that direction. A short transfer may finish before reaching this mark. |
| Cut to 4, 16, 32, 64 or 128 MiB | `first4MiB` through `first128MiB` | These later marks show whether a busy replacement sustains its initial transfer rate. |

These are cumulative intervals. They include encrypted bytes for the
handshake and replay across **all** streams on that data socket. An
unreached mark is omitted. A fast TCP replacement followed by slow
transfer points to work after TCP setup. Check the handshake, replay,
flow control and writer queues. A fast transfer with a large
`maxBodyGapMs` calls for a separate comparison under the same load on
a healthy link. The longest pause on one response can occur while
other streams are moving. Only an origin receipt can establish that
the synthetic service saw the request.

## Check 1,000 successful requests per second per exit

On the prepared Mac run `agentuplink-load capacity`. On a dedicated test
machine, such as an EC2 host sized for the relay, both exits, Redis, both
origins and the generator, build the release pair above and run these in
sequence. The commands need no inbound port or AWS credentials.

```bash
python3 -I -B scripts/http-load.py capacity --selector a
python3 -I -B scripts/http-load.py capacity --selector b
python3 -I -B scripts/http-load.py capacity
```

Each command tests **four independent workloads** in order. These are
256 B reads, 64 KiB in each direction, 1 MiB uploads and 4 MiB downloads.
The first two commands pin one exit at a time for 60 seconds per profile
with 16 workers and a ceiling of 1,800 starts/s. The third runs both exits
concurrently through one relay for 335 seconds per profile. It uses
12 workers, up to 2,950 starts/s and requires a completed data-socket
rotation on each exit without a session change for every profile.
All three use HTTP/2 and 64 warm-ups before each measurement. Allow
about 31 minutes plus fixture startup for the three commands together.
The ordinary settings in these commands can hold eight new requests
on each exit during scheduled rotation. Twelve group workers leave headroom in the combined hold if
both exits rotate at once. At higher concurrency or with only one
exit online, monitor `ROTATION_FREEZE` and the hold-full counter.
The [24- and 32-request trials](production-readiness.md#caller-concurrency-during-rotation)
both filled those queues. See [the admission rules](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).

The pass condition is **at least 1,000 validated responses per second
on each selected exit for every profile**, measured over the same elapsed
time including drain. For example, 1,200 on A and 900 on B fails despite
2,100 total. A rate miss leaves the remaining sizes scheduled and fails
the command. No profile can compensate for another profile's shortfall.
Unanswered requests, incorrect payloads, session changes, duplicate
receipts and failed postflight checks also fail the run. Local and
laptop runs compare the exit session and epoch between steps and
after the final health probes. A reconnect can restore service but
still fails the check with `SESSION_CHANGED`. An unreadable snapshot
fails with `SESSION_SNAPSHOT_UNAVAILABLE`. The report keeps identifiers
out of the results and counts only rotations inside each timed step.

Inspect **One-second dips by exit** in the HTML report to see slow periods.
It counts full seconds below the target, including intervals without
a completion, and gives the lowest count and when it occurred. The
diagnostic covers the scheduled interval for a timed run. If it takes
another two seconds to finish requests, those completions and both
seconds count toward the average only. With a fixed number of calls or a
legacy report without a timed plan, it uses each full elapsed second.
A passing average does not guarantee a minimum in every second.
**At target** counts the full seconds that met or exceeded the requested
rate. **Longest dip** counts consecutive seconds under it. For an active
pair, **Slower each second** uses the lower of A and B in each second.
The member with the lower count can change. Use that row to check how
often the two exits met their individual target at the same time.

The test uses the real authenticated direct tunnel on the test machine.
Record the hardware, binary digests, concurrency, round-trip time, payload
and latency distribution with the result. It cannot establish the capacity
of the shared EC2 demo, a fleet across Availability Zones, CloudFront or
an Envoy deployment.

### Check the caller without the tunnel

Before blaming the tunnel for a slow transfer, measure what the caller
and a direct listener can do on the same host. From a source checkout
with the pinned Rust toolchain and Node 26, run the
[caller control](../crates/tunnel-test-harness/examples/caller_capacity.rs)
by itself. The first command is a short setup check.

```bash
cargo run --release --locked -p tunnel-test-harness --example caller_capacity -- --smoke
results=$(mktemp)
cargo run --release --locked -p tunnel-test-harness --example caller_capacity -- --measure > "$results" &&
  python3 -I -B scripts/http-load-summary.py --caller "$results"
```

The example starts a loopback listener with a temporary ML-DSA-65
certificate. The usual HTTP/2 generator uses hybrid TLS 1.3 and checks
the full reply. The listener checks a random fixture token, every upload
byte and each request index. After the first 256 bytes the fixture varies
each complete four-byte word by position, using the same pattern as
the JavaScript origin. The synthetic demo workflow checks both payload
directions against that caller. No real credentials, relay process, Redis,
exit, origin server or AWS access are involved.

The measured run takes about five minutes after compilation. It prints
16 JSON lines in four rounds. Each round changes the order of three
and six caller workers and the two large payloads. Each case has 64
warm-ups, 12 total calls in flight, 16 measured seconds and up to 2,950
starts/s. The summary checks all 16 steps and recomputes total rates
from counts and elapsed times. Compare the range as well as the median.
Repeat wide ranges on a quiet host. `callerCpuMsPerCall` covers measured
traffic and `listenerCpuMsPerCall` includes warm-up and shutdown on
macOS and Linux. `hostBusyPercent` includes other applications.

If the control stops, keep the partial JSON file separate. The failed
stage reports its round, payload and worker count on standard error.
When the caller returned a failure record, check `warmup` and
`warmup_post_unknown` first. The attempted, successful and
`unknown_posts` counts cover the measured calls only. A body mismatch
can include the lowest confirmed offset after the receipt, counted from
zero. `unconfirmed` counts comparisons that failed but showed no
difference when checked again. Both outcomes fail the control. A child
that exits without a readable record leaves the cause unknown.
Repeat the complete set on a quiet host before comparing rates.

For two exits, compare **total** throughput with 2,000/s. If the direct
path already falls short, separate the generator from the service or
add caller capacity before interpreting a tunnel result. See the
[laptop comparison](production-readiness.md#caller-and-tls-listener-without-a-tunnel).
Only the authenticated [capacity test](#check-1000-successful-requests-per-second-per-exit)
can pass the per-exit gate.

### Compare simultaneous and staggered rotations

Start both exits together first. The owner now
[spaces their first replacement sockets](protocol.md#scheduling-the-first-handover)
automatically on the normal five-minute policy. A sparse pair usually
starts a few seconds apart. A long freeze, a busy fleet or different
owners can still produce overlap. The relay prefers a ready authorized
member with a free permit over one in a scheduled freeze. If all ready
members are full, a matched local Bulk-64 or `small-256` exit can hold
the call through its scheduled freeze. If both freeze, each uses its
own [hold](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).
The ordinary limit is eight calls per exit. Negotiated local proxy limits
are up to 64 on Bulk-64 and 256 on `small-256`. Together these two
profiles can hold at most 256 admissions per tenant and 512 per relay.
Stream limits and the original hold deadline still apply. Additional calls can get
`503 ROTATION_FREEZE` before dispatch.

Run these two diagnostics separately on an isolated test machine. Both
exercise 32 concurrent requests, above the ordinary combined hold limit.

```bash
python3 -I -B scripts/http-load.py local --selector group --profiles medium \
  --connection h2 --steps 32 --generator-workers 3 --warmup 64 \
  --rate 2950 --seconds 335 --require-rotation
python3 -I -B scripts/http-load.py local --selector group --profiles medium \
  --connection h2 --steps 32 --generator-workers 3 --warmup 64 \
  --rate 2950 --seconds 335 --require-rotation --exit-start-gap-seconds 10
```

The second command waits ten seconds after a direct readiness probe of A
before launching B. Setup finishes before warm-up and timing. Compare the
one-second counts near 290 and 300 seconds, the two completed rotations,
held calls, refusals, unknown POSTs and origin receipts. Repeat in reverse
order. A reconnect assigns a fresh initial phase. The manual wait
changes when the exits connect, without disabling automatic spacing.

The option accepts 1–30 seconds for a local group with `--require-rotation`.
The JSON report records `exitStartGapSeconds` and the HTML report labels
the wait. The fixed `capacity` command never sets a gap. Its offline summary
rejects reports with the override. The [laptop runs](production-readiness.md#caller-concurrency-during-rotation)
illustrate why the two checks answer different questions.

### Size the group and its failover path

Use the [traffic calculator](https://agentuplink.dev/docs/production#load)
to change the number of online exits, target rate and payload. At 1,000
requests/s on **each** exit, the HTTP body alone requires the following
throughput in each direction on that exit's tunnel.

| Profile | Relay → exit | Exit → relay |
| --- | ---: | ---: |
| 256 B reply | No request body | 2.05 Mbit/s |
| 64 KiB each way | 524.29 Mbit/s | 524.29 Mbit/s |
| 1 MiB upload | 8.39 Gbit/s | 2.05 Mbit/s |
| 4 MiB download | No request body | 33.55 Gbit/s |

Multiply the body size in bytes by eight and by the request rate to get
bits per second. Allow additional bandwidth for headers, TLS, tunnel
framing and retransmissions. The relay also carries the caller connection.

### Account for tunnel latency

The calculator multiplies the body rate in each direction by the
relay-to-exit round trip in seconds. This is the
[bandwidth-delay product](https://www.rfc-editor.org/rfc/rfc6349.html#section-3.3.1)
for the requested payload rate. It estimates how many bytes a sustained
flow has to move during one round trip, before adding protocol overhead.
Enter the tunnel latency, including the edge when using CloudFront.
The caller connection and the origin have their own delays.

At 1,000 calls/s and 50 ms per round trip, each exit has to move
50 calls' worth of bodies per round trip. The table below is the byte
budget for **one** round trip.

| Payload | Toward the exit | Back to the relay |
| --- | ---: | ---: |
| 256 B reply | 0 | 12.5 KiB |
| 64 KiB each way | 3.125 MiB | 3.125 MiB |
| 1 MiB upload | 50 MiB | 12.5 KiB |
| 4 MiB reply | 0 | 200 MiB |

**Count stream slots separately.** Every proxy call needs a fresh grant
even on a warm tunnel. By default the relay sends OPEN, the exit sends its
authorization challenge, the relay confirms the grant and the exit can
return the service reply. With equal one-way delays, these four legs
take at least **two** round trips. See the
[serial measurements](production-readiness.md#how-many-round-trips-does-a-small-reply-need).

With [opening reservations](http-forwarding.md#long-distance-http-profiles)
the exit can offer a slot for a later call to the owner. Each call
still uses a distinct challenge and a fresh grant check. A warm GET or
HEAD can fit in one round trip if the owner has an unused offer and
the reply fits the initial credit. The `small-256` profile also allows
a fixed POST up to 64 KiB. A cold opening, larger upload or request
through another owner still needs the second round trip.

At 50 ms tunnel RTT an ordinary call therefore needs at least 100 ms.
At 1,000 requests/s each exit would need at least 100 simultaneous
streams. The limit of 64 allows at most 640 requests/s per exit under
these assumptions. With 12 active calls shared across two exits the
ceiling is 60 requests/s per exit. At 1,000 requests/s and 64 slots,
32 ms tunnel RTT alone consumes the entire stream budget. Choose a
relay location with a shorter path to the exits. Allow additional time
for the caller, Redis, service work, queueing, transfer and credit.

**Can the exit clear its journal in time?** On a matched `small-256`
session the owner tracks [actual slot releases](protocol.md#http-exit-capacity-feedback).
At 1,000 requests/s, every additional 100 ms before the owner sees the
exit release consumes roughly 100 slots in steady traffic. The 512
slots have to cover active calls as well as cleanup. For example, a
200 ms request plus a further 200 ms for cleanup and feedback occupies
about 400 slots. A burst or a congested data socket can consume the
remainder. Check both admission time and verified completions. A
bounded wait can increase latency while reducing refusals.

**How many grants overlap?** The relay reserves response credit when
it opens a stream, even before any reply arrives. For 1,000 calls/s at
25 ms tunnel RTT, one round trip carries 25 replies. With 64 KiB replies
that is 1.56 MiB. Two round trips keep at least 50 calls active.
Granting all 50 a full 64 KiB at once would require 3.125 MiB. The
planner models consecutive opens on an idle exit, up to 64 streams
normally or 256 on a matching `small-256` exit at the owner.
Under the default settings the 50th gets 16 KiB to start. It can proceed
in smaller pieces as the reader consumes data. Stream turnover, retained
replay and smaller queues can change the grants. Check the initial
response window counters during a representative run.

For comparison, the default [HTTP stream windows](http-forwarding.md#http-windows-on-smaller-relays)
allow at most 2.5 MiB of response credit across an exit. Even 64 requests
with 128 KiB each allow at most 8 MiB of request credit before accounting
for the actual queue and replay limits. At 50 ms the 4 MiB example calls
for 80 times the response credit. A second socket sharing that budget
cannot remove the wait for credit. Additional credit would also require
room for replay, encoded data and queued writes at both ends.

The [planner](https://agentuplink.dev/docs/production#load) shows the
rate represented by one credit allowance per round trip when a payload
exceeds it. Divide the allowance by the bytes per body and by the round
trip in seconds. For example, 2.5 MiB divided by 4 MiB and by 0.05 s
gives 12.5 replies/s per exit. At 30 ms, it gives 20.83. The actual
amount available depends on the active streams and their individual
limits. See [the measured window comparison](production-readiness.md#credit-on-a-delayed-tunnel).

With [larger HTTP windows](http-forwarding.md#larger-http-windows) and
the ordinary pool, the ceiling across 64 slots is 20 MiB per direction, with
at most 1 MiB per stream. At 50 ms that allows
at most 100 replies/s for 4 MiB bodies or 400 uploads/s for 1 MiB bodies
from credit alone. Fewer active streams can have less credit. At
1,000/s, even a full 20 MiB allowance covers only 5 ms for replies or
20 ms for uploads before overhead. Measure the actual network.

The [long-distance profiles](http-forwarding.md#long-distance-http-profiles)
raise this to 32 MiB per direction. At 200 ms that could move up to
160 MiB/s. Even ideally this limits throughput to 160 one-MiB uploads
or 40 four-MiB replies per second. For 1,000 replies/s of 64 KiB each
the body needs just 12.5 MiB in flight. Here a limit of 64 simultaneous
calls matters more. Even one round trip per call would allow only
320/s. The 256-slot profile makes room for those 200 or more calls.

For smaller bodies on an ordinary exit, compare the credit allowance
to the amount that 64 active streams can carry. For example, a 64 KiB reply needs only
one stream, and 64 such replies total 4 MiB. At 50 ms per round trip
the default 2.5 MiB response allowance gives an upper bound of 800
replies/s. With the larger settings the 64 streams limit the estimate
to 1,280 replies/s from credit alone. The two-round-trip limit of
640 calls/s still applies to the full stream lifetime. Use the lower
of these ceilings.

Treat the comparison as a sizing check. Actual throughput depends on
active streams, CPU, receiver progress and link capacity. A small volume
does not guarantee that the service can process the requested call rate.
Use the [independent delay tests](#separate-caller-delay-from-tunnel-delay)
and measure the real path before setting an operating limit.

### Check the remaining exits

Two exits at 1,000 requests/s each serve 2,000 requests/s in total.
If one goes offline and demand is unchanged, the remaining exit needs
to handle 2,000 requests/s. Measure this separately on each pinned exit.
The following test leaves both nodes connected and routes only to A.
Repeat with `--selector b`, then rehearse the [actual failover](aws-http-production.md#decide-whether-to-take-traffic)
in staging. Test writes only against a disposable service.

```bash
agentuplink-load local --profiles small --selector a --connection h2 \
  --steps 16 --seconds 60 --warmup 64 --min-exit-rps 2000
```

## Compare small and large requests

| Profile | HTTP method | Upload | Reply | Default local count | Default shared count |
| --- | --- | ---: | ---: | ---: | ---: |
| `small` | GET | 0 | 256 B | 512 | 32 |
| `medium` | POST | 64 KiB | 64 KiB | 128 | 8 |
| `upload` | POST | 1 MiB | 256 B | 16 | 4 |
| `download` | GET | 0 | 4 MiB | 8 | 4 |

Bodies are opaque test data. They do not show what [body compression](http-proxy.md#compress-bodies-inside-the-tunnel) saves: leave it off for these runs. The local profiles `json`, `json-1m`, `random` and `events` are for that purpose. Use them through [the comparison](#compare-compressed-bodies-off-and-on), or with `--body-zstd off|on` for one run (M6-C867).

Reply sizes exclude a small receipt identifying the exit and request.
Counts apply per profile and concurrency level. The default is at least one
call per worker. Local defaults are 1, 8 and 32 workers. Both shared routes
use 1 and 4 workers for 96 measured requests, plus two warm-ups before each
step. The measured payload totals about 42 MiB per shared route.

```bash
# Short HTTP/2 ramp with many overlapping requests
agentuplink-load local --profiles small --connection h2 \
  --steps 1,4,8,16,32,64,96,128 --requests 1024 --warmup 8

# Use the same concurrency levels to compare upload and download goodput
agentuplink-load local --profiles medium,upload,download \
  --steps 1,4,8,16 --requests 48

# Compare a single exit with the group by repeating this run with --selector group
agentuplink-load local --profiles small --selector a --steps 1,8,32 --requests 512

# Check short and large transfers at the minimum relay queue
agentuplink-load local --connection h2 --selector a --relay-queue-kib 256 \
  --profiles medium,upload,download --steps 1,2,4 --requests 16

# Put the limit on the receiving exit instead
agentuplink-load local --connection h2 --selector a --exit-queue-kib 256 \
  --profiles medium,upload,download --steps 1,2,4 --requests 16

# Constrain both ends across a real data-socket replacement, about 11 minutes
agentuplink-load local --connection h2 --selector group --relay-queue-kib 256 \
  --exit-queue-kib 256 --profiles upload,download --steps 4 --seconds 320 \
  --rate 12 --warmup 2 --require-rotation

# Check a busy exit and the group for session loss on large replies
agentuplink-load local --connection h2 --selector a --profiles download \
  --steps 48 --seconds 30 --generator-workers 3 --rate 2950 --warmup 64
agentuplink-load local --connection h2 --selector group --profiles download \
  --steps 64 --seconds 45 --generator-workers 3 --rate 2950 --warmup 64

# Separate service delay from tunnel delay on otherwise identical fixtures
agentuplink-load local --profiles small,download --steps 1,4 --requests 4 --delay-ms 100
agentuplink-load local --profiles small,download --steps 1,4 --requests 4 --tunnel-rtt-ms 100
```

From source, replace `agentuplink-load` with `python3 -I -B scripts/http-load.py`.
Start with the same binaries, payloads, concurrency and warm-up count on each
machine. Compare three caller modes. `reuse` uses an HTTP/1.1 connection
pool, `fresh` pays a new TLS handshake per request, and `h2` multiplexes
calls over HTTP/2. These modes change the caller connection only. Warm-ups
use the same connection policy as the measured calls. Use `--warmup 0` to
include cold starts. The driver never follows redirects or retries an
interrupted request.

`--relay-queue-kib` sets the per-exit session budget on the temporary local
relay only. It accepts 256 to 65,536 KiB. Leave it out to use the binary's
default of 4,096 KiB. The report records an override as `relayQueueKiB`.
`--exit-queue-kib` independently sets the budget on each temporary exit,
from 256 to 8,192 KiB. The exit default is 8,192 KiB. The report records
an override as `exitQueueKiB`. Set both options to constrain both ends.
They change [tunnel credit](http-forwarding.md#http-windows-on-smaller-relays).
The separate `--h2-window-kib` adjusts the HTTP/2 caller's response window.
For uploads, the relay advertises 1 MiB per HTTP/2 connection, or 16 MiB
with the [large pool](http-forwarding.md#backpressure-streaming-and-deadlines). One stream
can use 1 MiB by default, or 128 KiB when the relay queue is below
1,152 KiB. Compare one and three `--generator-workers` with the same
number of requests in flight to measure the effect of sharing credit.
The fixed capacity check always uses both queue defaults.
The [small-queue rotation check](production-readiness.md#small-queue-rotation)
uses a modest rate to check that byte accounting, receipts and session
continuity survive a socket change. The rate is a ceiling on new starts.

To check the smallest exit queue on a delayed link, repeat the 256 KiB
exit test with `--tunnel-rtt-ms 5 --steps 4 --requests 12` for 4 MiB
downloads. Each trial sends twelve requests, up to four at a time.
With this queue, two responses can have only
[512 B each for replay](http-forwarding.md#http-windows-on-smaller-relays).
In each of three local trials, ten downloads finished and the other two
exceeded 30 seconds on the constrained exit. This also happened
with the older binary. An extended window on another exit cannot speed
up a response that is already in flight. Use the default exit queue for
bulk traffic and test with the largest expected payload.

The HTTP/2 caller advertises 5 MiB per stream. Its connection window is
the stream window times concurrency, capped at 16 MiB. The generator
checks chunks as they arrive. To reproduce a slower caller, compare
`--connection h2 --h2-window-kib 0` (Node defaults) with
`--connection h2 --h2-window-kib 5120`. The supported range is
64 to 8,192 KiB or zero. This changes only the caller receive windows
described in the [Node HTTP/2 API](https://nodejs.org/api/http2.html#http2sessionsetlocalwindowsizewindowsize).
The 30-second per-call timeout, tunnel credit and server limits stay fixed.
When large downloads stall after headers, [check both caller
windows](production-readiness.md#which-caller-receive-window-matters).
Raising just one can leave the sender waiting on the other.

On macOS the relay also requests a [256 KiB TCP send buffer](production-readiness.md#reducing-buffer-pressure-on-a-mac)
for a loopback caller. The exit requests 128 KiB for receiving from a
loopback origin before connecting. These socket hints work independently
of HTTP/2 windows and tunnel credit. If several replies fail together,
compare failures per caller connection with origin receipts and tunnel
recoveries before attributing them to a specific exit.

When simultaneous HTTP/2 uploads would enqueue more than 4 MiB and
each body exceeds 64 KiB, the driver writes 64 KiB chunks and waits for
write capacity. This keeps the Node session from queuing a full 1 MiB
body for every worker. An HTTP/2 reset still counts as a failed request.
The report distinguishes resets, session failures and explicit relay
refusals. Compare `originReceipts` with the completed response counts
before interpreting a failed POST.

On 17 December 2026 UTC the Mac caller measured 24.7 s p95 for four
sequential 4 MiB responses through the hosted group with the Node defaults.
The four-worker warm-up timed out. With 5 MiB per stream the same test
returned all four responses at each level, at 519 ms and 1,328 ms p95
respectively. These are short WAN samples on the shared demo.

The exit can reuse upstream HTTP/1.1 connections within one authenticated
scope. See [connection isolation](http-proxy.md#origin-connection-reuse).
Compare `originConnections` with validated receipts. It counts **new**
connections seen by the local origin during the measured phase. A
connection first used during warm-up can serve many measured calls
without adding to this count. Use `--origin-close` to disable reuse at
the synthetic service and measure the cost of a new TCP socket per call.

### Measure larger HTTP windows

Use two updated binaries on an isolated host. This local comparison
keeps the start-rate cap, caller connections, workload and simulated tunnel
delay fixed. It changes the two session budgets and the requested window
together. Repeat in reverse order and with `--tunnel-rtt-ms 0` to
check how much of the difference depends on latency.

```sh
for kib in 128 512 1024; do
  set --
  if [ "$kib" != 128 ]; then
    set -- --http-window-kib "$kib"
  fi
  agentuplink-load local --connection h2 --selector group --generator-workers 3 \
    --profiles upload,download --steps 12,24 --seconds 15 --rate 2950 \
    --warmup 12 --tunnel-rtt-ms 10 --path-timing --out "target/http-load/window-$kib" "$@"
done
```

Omitting the flag uses the normal settings. `--http-window-kib 512`
and `--http-window-kib 1024` configure both temporary exits and the
relay with [explicit queue limits](http-forwarding.md#larger-http-windows).
To separate the effect of the queues from the window, run
`--match-http-queues` as a fourth case. It sets the relay to 128 KiB
and the exits to 1 MiB. They negotiate the lower ceiling while using
the same 64 MiB relay queue and 128 MiB exit queues as the larger
profiles. Compare this case with the default to measure the effect
of larger queues. Then compare it with `--http-window-kib 1024` to
measure the credit change with queue limits held fixed. This comparison
raises both the stream ceiling and the shared response pool (2.5 to
20 MiB). Compare 512 and 1,024 KiB to change the stream ceiling with
both the queues and the 20 MiB pool fixed. The
[four-pass comparison](production-readiness.md#which-window-should-i-test-first)
shows how uploads and replies responded at two concurrency levels.

Use only one of these options and omit separate queue overrides. The report
records the requested ceiling in `httpWindowKiB` and both configured
queue sizes. The per-step `metrics.httpInitialResponseWindows`
[counters](production-monitoring.md) show the
initial response credit offered by the relay after warm-up. A grant
can be lower than the configured ceiling under load. Compare
the slower exit's validated rate, p95, refusals, unknown outcomes and
peak sampled memory. Repeat across rotation with `--seconds 335
--require-rotation` on a single step. The ordinary `capacity` command
and the shared AWS and laptop checks keep their existing settings.

The **Delayed response credit** table in a local report shows how
many bytes the relay initially could not advertise. It counts them
when the update enters the queue. `metrics.httpDelayedCreditBytes`
splits them by [early retry, later read or maintenance and activation](production-monitoring.md).
Compare the totals with the longest gaps between chunks and p95 at
the same concurrency. A byte count alone cannot tell you how long
the exit waited. Older relays omit this table.

If the gap between body chunks grows as you add callers, check
[how many requests to run at once](#how-many-requests-should-run-at-once)
before increasing the memory limits. The [exit writer measurements](production-readiness.md#when-the-exit-data-writer-is-full)
show how a queue can stall one response while others continue.
A gap at the caller alone cannot identify the queue responsible.

If the relay cannot send a required cancellation, local reports show
**Refused HTTP cancellations**. The four fixed counts in
`metrics.httpCancelRefusals` distinguish encoding, byte budget, a full
control writer and a closed writer. The table stays hidden when the
counts are all zero or unavailable. Match any increases with the
[session close reason](production-monitoring.md) and origin receipts
before interpreting a group of incomplete downloads.

For a repeatable comparison, run the full set from a checkout with
the release binaries. Choose a fresh destination. The second command
rechecks the reports without sending any requests.

```sh
python3 -I -B scripts/http-load-windows.py target/http-load/window-results
python3 -I -B scripts/http-load-windows.py target/http-load/window-results --summary-only
```

To keep the two queue limits fixed across all three ceilings, add
`--match-http-queues` to **both** commands and choose a new directory.
The summary refuses to mix the two types of 128 KiB control.

The comparison uses four passes through all three ceilings with 0,
10 and 30 ms of added tunnel round-trip delay. It swaps the order of
the uploads and replies and the order of 12 and 24 concurrent calls.
Each step measures 15 seconds after 12 warm-ups. The group can start up to
2,950 requests/s. The actual rate can be much lower when all callers are
busy. A higher rate at the same concurrency can come from shorter waits.
Allow at least 36 minutes of traffic plus fixture setup, warm-up and drain time. Keep
other benchmarks off this host. See the [isolated EC2 guide](http-load-ec2.md#run-as-a-dedicated-unprivileged-user)
for a separate binary directory.

The summary checks all 36 reports, including both executable digests,
runtime versions, exit counts, origin receipts and initial grants. Every
timed request must reuse a warm caller connection. The exit may open
more origin connections as concurrency grows. Each row shows the median
of four rates and the median of four
p95 values. The speedup compares the slower exit at each setting to
the slower exit at 128 KiB in the same pass. The grant counts
combine all four passes. A failed step stops the comparison and
preserves the reports so far.

Both this comparison and the serial round-trip test match the six workload
driver hashes against the checkout. To recheck historical data, use the
original driver revision. The summary code checks the recorded workload
and results again each time. The binaries, runtime versions, OS,
architecture and logical CPU count must agree across each set. Those
fields cannot establish that the processor model, Redis version, host load
or hosted runner image stayed the same. For [Linux workflow runs](#run-on-a-clean-linux-runner),
check the job summary for environment differences. Compare paired
trials on one host before drawing conclusions across runs.

To inspect the grants and exercise cancellation, a blocked reader,
rotation, lost ACKs and owner loss, set `TEST_REDIS_URL` to an isolated
test primary and run the [M3 suite](../scripts/m3-harness-verify.sh).
One case cuts the active data socket while a 16 MiB echo is stalled.
It checks that the control socket and session survive, the replacement
is the recorded successor and the full echo arrives in order.
The focused subset is

```sh
cargo test --locked -p tunnel-test-harness --lib negotiated_http_window_ \
  -- --ignored --test-threads=1 --nocapture
```

### How many requests should run at once?

Use the same payload and route when comparing concurrency. Start with
the [lowest tested count](production-readiness.md#when-should-i-stop-adding-concurrent-calls)
that keeps the rate you need, then check
p95 and the time spent moving the body on the slowest calls. A higher
count can shrink the opening grants and increase waiting even when
the overall rate barely changes.

For a short check, compare 12 and 48 concurrent requests on exit A.

```sh
agentuplink-load local --connection h2 --selector a --generator-workers 3 \
  --profiles download --steps 12,48 --seconds 12 --rate 2950 \
  --warmup 12 --http-window-kib 512 --path-timing
```

For the full comparison, use the source checkout and release binaries.
Allow about an hour on a dedicated machine. The second command
rechecks the same 24 reports without sending traffic.

```sh
python3 -I -B scripts/http-load-windows.py target/http-load/concurrency --concurrency
python3 -I -B scripts/http-load-windows.py target/http-load/concurrency --concurrency --summary-only
```

Six passes vary the test order. A single exit gets 3, 6, 12, 24, 36
and 48 concurrent calls. The two-exit group gets twice those limits
in total. Both routes use the same 512 KiB ceiling, 64 MiB relay queue
and 128 MiB exit queue. Compare 1 MiB uploads and 4 MiB downloads
separately at 0 and 10 ms of added tunnel RTT. Each step lasts 12 seconds
after 24 warm-ups, with three HTTP/2 workers and up to 2,950 starts/s.

* **Read across a row.** The rate is the median for the pinned exit
  or the slower group member. p95 covers all successful calls in the
  step. For the slowest 5%, compare mean body transfer and verification
  time with mean total time. The summary takes medians across the six
  passes. The grant percentage is for the **reply**, even on an upload.
* **Compare rows.** Bold marks the smallest tested limit reaching 90%
  of the best median rate in that table. Use it as a starting point.
  Check the latency budget, memory and each exit's rate separately.
  The [capacity test](#check-1000-successful-requests-per-second-per-exit)
  still requires 1,000/s per exit for every size through rotation.
* **Stop on a failed call.** The summary requires all 288 steps, the
  same binaries and workload drivers, verified responses, matching
  origin receipts, warm caller connections and stable tunnels. Keep
  failures with the original reports. A clean rerun cannot explain a
  mismatch or demonstrate that it was fixed.

### Check a burst and the admission limit

Use a single HTTP/2 connection and hold the synthetic origin for 250 ms
so the calls overlap. These local tests send the same 96 requests for
4 MiB replies, first to two exits, then to one.

```sh
agentuplink-load local --connection h2 --selector group --profiles download \
  --steps 96 --requests 96 --warmup 0 --delay-ms 250 --path-timing
agentuplink-load local --connection h2 --selector a --profiles download \
  --steps 96 --requests 96 --warmup 0 --delay-ms 250 --path-timing
```

Expect 48 origin receipts on each exit for the group. In the pinned
test, expect 64 complete replies and 32 HTTP 429 responses with
`ADMISSION_LIMIT`. This deliberately fails the all-requests check.
The refused requests should have no origin receipts. Repeat with
`--http-window-kib 512` or `--http-window-kib 1024` to check that
larger grants still leave room for all 64 slots.

If many replies fail at once, compare `originReceipts`, `errors`,
`rotations`, `recoveries` and `metrics.httpCancelRefusals`. Check for
`CANCEL_UNDELIVERABLE` in the relay's session close events. A refused
cancellation can interrupt several requests on the same exit. A
`REVERSE_CHANNEL_UNAVAILABLE` event with `data_carrier_closed=true`
means the actor found a closed data writer. Compare the closure
times on the exit and relay with the caller's connection errors.
One HTTP/2 connection carries all the replies in this test. Losing
it can interrupt many replies while both exit sessions stay up.
Record [incomplete bursts](production-readiness.md#what-happens-in-a-synchronized-burst)
separately from requests refused before dispatch.

### Test a distant exit at 200 ms

Build the release relay and exit from the same revision. Run each
command separately. The fixture creates a disposable local stack with
two authenticated exits. It adds 100 ms each way to both WebSockets and
their replacements. Caller, Redis and origin connections stay local.
This isolates tunnel distance. It does not model CloudFront, packet
loss, Wi-Fi, or limited uplink bandwidth. For a direct MASQUE rotation
use the [feature-enabled build](#compare-websocket-with-masque) and run
the pinned 335-second check with `--tunnel-transport masque-h2` or
`--tunnel-transport masque`. The caller still uses HTTP/2.

```bash
cargo build --release --locked -p tunnel-relay -p tunnel-exit-node --bins

# Compare cold and warm openings. Repeat with --http-open-reservations. Without
# it the tool turns the relay's default off, so that the two runs differ.
python3 -I -B scripts/http-load.py local --connection h2 --selector a --profiles small \
  --tunnel-rtt-ms 200 --steps 1,16,48,64 --seconds 12 --warmup 8 --rate 1500 --path-timing

# Count validated calls to one exit, including a scheduled handover.
python3 -I -B scripts/http-load.py local --connection h2 --selector a --profiles small \
  --http-open-profile small-256 --tunnel-rtt-ms 200 --steps 232 --seconds 335 \
  --generator-workers 4 --warmup 64 --rate 1120 --require-rotation --path-timing \
  --min-exit-rps 1000 --min-early-percent 99

# Exercise two busy exits at once. Each must satisfy the rate independently.
python3 -I -B scripts/http-load.py local --connection h2 --selector group --profiles small \
  --http-open-profile small-256 --tunnel-rtt-ms 200 --steps 464 --seconds 335 \
  --generator-workers 6 --warmup 128 --rate 2240 --require-rotation --path-timing \
  --min-exit-rps 1000 --min-early-percent 99

# Start both members together. Verify the automatic stagger at the usual cadence.
python3 -I -B scripts/http-load.py local --connection h2 --selector group --profiles small \
  --http-open-reservations --tunnel-rtt-ms 200 --steps 56 --rate 110 --warmup 16 \
  --seconds 335 --require-rotation --min-rps 100 --path-timing

# Measure the bulk profile independently of the high stream count.
python3 -I -B scripts/http-load.py local --connection h2 --selector a \
  --http-window-kib 1024 --http-window-large-pool --http-open-reservations \
  --profiles medium,upload,download --steps 8,24,48 --generator-workers 3 \
  --tunnel-rtt-ms 200 --warmup 8 --seconds 10 --rate 1200 --path-timing

# Check bulk admission across a full rotation. Repeat with --profiles download.
python3 -I -B scripts/http-load.py local --connection h2 --selector a \
  --http-window-kib 1024 --http-window-large-pool --http-open-reservations \
  --profiles upload --steps 16 --warmup 8 --rate 1200 --tunnel-rtt-ms 200 \
  --seconds 335 --require-rotation --path-timing --min-exit-rps 1000
```

To increase pressure during [bulk rotation](http-distance.md#bulk-requests-during-rotation),
change `--steps 16` to `--steps 48 --generator-workers 3`. Both sizes
missed the throughput target here. A rate miss alone returns status 1.
Check `metrics.counters.rotation` in each report. Compare `freezeHoldHeld`
and `freezeHoldAdmitted` with the refusal counts. A full queue can
reject new calls even when every call that entered it was admitted.

`--steps` sets total concurrency across the group. A limit of 256 shared
between two busy exits leaves about 128 per exit. Only the local, matched
`small-256` group, or one exit with `--caller-rtt-ms`, allows up to
512, with at least six HTTP/2 generator
workers above 256. A pinned exit allows up to 256, with at least three
workers above 128. Each paced step must fit within one million starts.
The local origin still limits concurrent handlers, so `--delay-ms 200`
tests a slow service and can produce 429 responses. Use `--tunnel-rtt-ms 200`
to test distance.

At 1,000 calls/s, 200 ms of tunnel RTT requires at least 200 calls in
flight for a warm one-round-trip exchange, or 400 for two. Leave room
for processing and queueing. With `small-256`, repeat the pinned GET check
with `--profiles medium --steps 240 --rate 1100` for the measured 64 KiB
fixed POST and reply. Replace the original values for those options. Run the
bulk ramp again with `--http-open-profile small-256` in place of the
three independent HTTP flags to see the cost of reserving more slots.
Check `httpInitialResponseWindows`, `originAborted` and the request
body timing. A service can time out a slow upload before the caller
gets a response. Compare the [48-stream stress test](http-distance.md#contention-between-uploads-on-a-small-request-exit).
A POST with an uncertain outcome must not be retried automatically.
The [profile guide](http-forwarding.md#long-distance-http-profiles)
lists the queue ceilings and rollout steps. These options are local
diagnostics. The fixed `capacity` gate and shared AWS demo use their
own limits.

Count only valid responses with matching origin receipts. Rates include
the drain after the final start. Check full one-second buckets separately.
On updated relays `metrics.httpReclamation` reports `released` slots,
`batches` that released at least one ID and `waits` at a full exit
journal. Waits include repeated checks by the same caller. Releases
can arrive in a later measurement interval. A zero count can also
mean an older exit did not negotiate capacity feedback. These counts
give no evidence of application success. Compare them with
`originReceipts` and the end-to-end latency distribution.

`httpOpenings` splits ordinary and reserved openings. Its `early_data`
counter counts the subset where the relay queued DATA before OPENED.
`--min-early-percent` subtracts failures before comparing this count with
the number of valid responses. It does not prove that the whole body fit
in one flight. Check the measured time to origin and end-to-end latency.

New relays also expose `metrics.httpOpenRefusals` on local tests. The
[five reason counters](production-monitoring.md#http-proxy-cloudfront-and-exit-groups)
separate authorization expiry from stream, admission and retention
limits. The HTML report shows refusals when present. The direct
transport comparison accepts complete zero counts across all runs
or older reports that all lack this family. It rejects partial
coverage and nonzero counts, even if the caller reported no errors.

In `report.json`, `tunnelDelay.profiles` covers setup, warm-up and the
measured steps. Each delayed socket holds at most 4,096 chunks of up to
64 KiB each and 64 MiB total per direction. Check `fullEvents` and
`maxLateMs` before ascribing delays to the tunnel. Caller and Redis delays retain their separate
32-chunk queues. The first six socket starts are recorded relative to
the first connection. With exactly six sockets, one rotation per exit
and no recovery, compare the last two times to measure the stagger.
A socket opening alone cannot prove a completed rotation.

### Separate caller delay from tunnel delay

Use the same exit, workload and concurrency while moving the delay
from the caller connection to the tunnel. Compare with a third run
without either flag. These local commands use the installed Mac shortcut.

```bash
agentuplink-load local --connection h2 --selector a --profiles upload \
  --steps 1,4 --requests 12 --caller-rtt-ms 50
agentuplink-load local --connection h2 --selector a --profiles upload \
  --steps 1,4 --requests 12 --tunnel-rtt-ms 50
```

Each option adds half its delay in each direction, up to 350 ms round
trip. The fixture forwards encrypted bytes on loopback. It leaves TLS
endpoints, probes and metrics intact. The caller option applies only to
local HTTP/2. The report shows added caller RTT (`callerRttMs`), tunnel
RTT (`tunnelRttMs`) and time spent at the origin (`delayMs`) separately.

Use `--redis-rtt-ms` to simulate a separate Redis host. Compare the
same workload with and without the added round trip. Try both a group
and a pinned exit to see the cost of selecting a member.

```bash
for delay in 0 2; do
  python3 -I -B scripts/http-load.py local --selector group --connection h2 \
    --profiles small --steps 1,12 --requests 128 --path-timing --redis-rtt-ms "$delay"
done
```

The relay's TLS connections to the disposable Redis instance take the
delayed path. Probes and script-counter reads remain direct. The report
shows the configured delay (`redisRttMs`, up to 20 ms). Schedulers and
the forwarding process can add time, especially on a busy laptop. These
options simulate delay without modeling packet loss, bandwidth limits
or managed Valkey. The fixed capacity check excludes all four delays.

### Compare a slow second with Redis

Use two otherwise identical runs. The second opens one additional TLS
connection directly to the temporary Redis instance. It adds a small
amount of work to the host and the server.

```bash
for mode in baseline observed; do
  set --
  if [ "$mode" = observed ]; then set -- --redis-probe; fi
  python3 -I -B scripts/http-load.py local --connection h2 --selector a \
    --profiles small --steps 232 --http-open-profile small-256 \
    --generator-workers 4 --warmup 64 --seconds 30 --rate 1120 \
    --tunnel-rtt-ms 200 --path-timing "$@"
done
```

`--redis-probe` enables path timing and works only on timed local
HTTP/2 caller runs or [timed fleets](exit-fleets.md#why-an-average-can-miss-a-pause).
It is off by default. The driver excludes live targets, packet-delay
experiments, recovery checks and profiles. Compare the same transport
in both runs. The offline transport matrix excludes observed runs.

Find **Redis timing probe** under the measured payload. The two observer
threads start sampling at the caller's first measurement signal.
One waits 50 ms after each PING reply. The other checks how late a
25 ms timer wakes. The PING goes directly to Redis even with
`--redis-rtt-ms`. If a PING is still outstanding at the end signal,
the observer records only the time already waited. A peak from that
sample has `pingLowerBound: true` in JSON and a ≥ in the report.
Each such row can refer to the same wait. This includes no time spent
shutting down and does not assume a reply arrived. Only the observer
socket uses an eight-second read timeout. Application deadlines stay unchanged.
The caller sends one local byte just after reading its start clock.
This bounds the possible start interval even if a worker takes time
to stop. The report stores its width, sample counts and per-second
maxima. It stores no socket addresses or raw clock readings.

Read `steps[].redisProbe.intervals` alongside `steps[].intervals`, joining
by the zero-based `second`. Include every full second up to the planned
duration. A second without completions has zero verified calls. The
observer assigns each PING and late wakeup to every second it could
have overlapped. One long event can therefore appear in several rows.
Expand **Compare low throughput and failures with Redis timing** to see
up to five seconds with the fewest valid calls and up to five with the
most errors. A second without a valid response has no latency percentile.
Twenty milliseconds marks a slow PING or timer for the summary. The
1,000/s comparison is a fixed reference across the selected exits.
It does not change any requested pass threshold.

When a rotation holds requests, the same report shows **Rotation hold
windows**. Each range starts just before a relay metrics poll and ends
just after the following poll. A counter changed somewhere in that
range. The range length includes the polling interval. It cannot tell
how long a particular request waited. Times are relative to the
scheduled caller start. The first range can begin before zero and
the last can extend past the final full second.

The table lists up to eight ranges and compares each with the lowest
verified count and peak PING in the full seconds it touches. The JSON
keeps the full list in `steps[].metrics.rotationWindows`. A poll can
end one range and start the next. Read the counts separately to avoid
counting the same second twice. There is no extra polling. A missing
field means the timing was unavailable. An empty list means neither
counter changed.

When the start uncertainty exceeds 50 ms, coverage is incomplete or
the observer fails during a step, the driver marks
`REDIS_PROBE_UNAVAILABLE`. Look for `redisProbeFailure` on that step.
`alignment` and `coverage` identify clock or sampling problems.
`ping_timeout`, `ping_response`, `timer` and `collector` identify
an observer failure. The driver preserves request failures and reconciles
receipts before stopping. The separate command and file-sync peaks
include warm-up. A peak alone cannot identify the time or cause of a
drop in throughput.

## Follow a call from the generator to the origin and back

Run this on one isolated machine. Use the same binaries, thread count and
concurrency for both routes. A pinned exit still checks the caller and
service grant. The group also checks the eligible members and selects one.

```bash
for route in group a; do
  python3 -I -B scripts/http-load.py local --selector "$route" --connection h2 \
    --profiles small,medium,upload,download --steps 12 --generator-workers 3 \
    --seconds 20 --rate 2950 --warmup 64 --path-timing
done
```

Find **Validated request path timing** under each payload in `report.html`. The
caller and synthetic origins use the same host's monotonic clock. The
origin returns three timestamps in a test-only ETag. The caller rejects
missing, duplicated or out-of-order timestamps, verifies the receipt and
every body byte, then records five successive intervals. A bad timing
header stops the run before the caller finishes checking the body.
[Read the failure code](#read-the-evidence) before attributing the
failure to a transport or service.

| Interval | Where to look if it dominates |
| --- | --- |
| Caller start to origin handler entry | Caller scheduling, authentication, exit selection and stream setup |
| Entry to verified request body | Upload flow control, the exit and origin validation |
| Verified body to reply ready | Service work, including `--delay-ms` |
| Ready to response headers at the caller | Response setup and tunnel and caller latency |
| Headers to validated completion | Response flow control, TLS, body transfer and caller validation |

Read **Mean** to find where an ordinary request spends time. Then check
**Change from mean** to see which stage adds the most time to slow calls.
The report ranks verified requests by their total duration across all
workers. **Slow calls mean** uses the same slowest 5% of requests in every
row, rounding the number of calls up. For 101 successes that gives six
calls. The cutoff is the shortest duration among those six. A stage can
get faster even when the request as a whole is slower.

The means partition total duration. Individual stage percentiles can
come from different calls and cannot be added. Warm-up and failed calls
are excluded. Check errors and origin receipts separately before
comparing rates. The CLI reports the longest mean stage and the largest
increase. The JSON under `pathTiming.slowest` contains only a count, a
cutoff in milliseconds and stage means. The driver temporarily retains
up to 50,000 duration rows per worker and coordinator (2.4 MB of numeric
data each) to select the slowest calls even if they all used one worker.
Individual timings and request identifiers stay out of the report.
The ETag requires a local test origin. Do not enable timing on public
targets, compare clocks across hosts or use these results as a capacity pass.

The relay also counts **local response heads** and cumulative microseconds
for six stages on its private metrics listener. These run from caller
authentication through selection, service checks, owner lookup, stream
registration and receipt of origin headers. This view overlaps the caller
intervals. A local application error can produce a response head. A head
alone cannot establish successful body delivery. The report only divides
the counters when their measured count matches the validated requests.
Remote owners and refusals before an origin head are outside these counters.

In timing mode the driver reads the disposable Redis process's
`INFO commandstats` around the step. Script counts and execution time
include warm-up and background activity. They exclude client queueing and
network time. Compare them with the relay's selection and grant times to
distinguish work inside Redis from time waiting for replies.

**Redis pauses during the step** records the longest server events of
5 ms or more in the disposable local Redis. The driver enables the
latency monitor only in the temporary configuration, clears its event
history before each warm-up and reads the peaks after the step.
These two commands share the existing `INFO` connections outside
the traffic interval. It leaves append-only persistence and synchronous
flushes enabled. No monitor commands run against the hosted demo or
an operator's catalog.

* `redisPeakMs.fsync` and `write` distinguish flushing the append-only
  file from writing it. If a flush approaches the relay's two-second
  command deadline, check storage delay and competing disk work.
* `command` covers ordinary and fast commands. `other` groups the
  remaining event types. The report stores no event names or timestamps.
* Zero means the monitor recorded no event in that category above
  the threshold. An absent field means the reading was unavailable.
  Warm-up and background work count. A peak can overlap another and
  cannot identify a particular request. Peaks remain useful on failed
  steps when a per-call cost would be misleading.

See the [upload interruption](production-readiness.md#what-if-both-exit-sessions-disappear)
for an example of a slow sync and an independent timed-out Redis probe.

### Measure the cost of each round trip

For a small response, start with a single warm connection. Run this
from the checkout on a Mac or an isolated Linux host with the release
binaries and [local prerequisites](#run-from-source-on-a-mac-or-linux-server).
Use a new directory. The command starts disposable loopback stacks and
writes a Markdown comparison to standard output.

```bash
python3 -I -B scripts/http-load-round-trips.py target/http-round-trips
```

The comparison times 6,912 verified 256 B replies across four passes.
It alternates the order of group and pinned calls, varies only one
link at a time and reuses one HTTP/2 connection within each run.
The first table gives elapsed times. The second shows how many
milliseconds of median latency each extra millisecond on that link
cost. Check the paired changes before comparing absolute numbers
between machines. The [sample results](production-readiness.md#how-many-round-trips-does-a-small-reply-need)
show why a long tunnel and a distant catalog need different fixes.

The third table separates the number of Redis script calls from time
spent executing them. Both figures include warm-up and background
scripts. Relay times exclude warm-up. Read **identity + selection**
as a unit when comparing a combined lookup with separate queries.
For a pinned exit, include **grant** too. The relay can read that
grant with the identity. For a group it still rechecks the selected
service and grant after reserving a slot. The last column adds the
three stages for each run before taking the median.
A script can run in parallel with another, so count network waits
from the path and compare them with the second table. Redis execution
is part of relay time. Adding it again would double count work.

To check existing reports without sending traffic, append
`--summary-only`. Missing or inconsistent reports, mixed binaries,
changed workload drivers, a new caller or origin connection during
measurement, unmatched receipts, recovery or rotation invalidate the comparison. Use the
[capacity run](#check-1000-successful-requests-per-second-per-exit)
separately to test sustained throughput.

### Time one pinned call without competing traffic

Compare [single-request latency](production-readiness.md#how-quickly-can-one-pinned-request-finish)
before adding concurrent streams. A high ceiling on starts keeps the
single caller active. The next call waits for the previous response
to finish. The second exit stays connected.

```bash
measure_pinned_transfer() {
  python3 -I -B scripts/http-load.py local --connection h2 --selector a \
    --generator-workers 1 --profiles upload,download --steps 1 --rate 1000 \
    --warmup 3 --seconds 15 --path-timing "$@"
}
measure_pinned_transfer --tunnel-rtt-ms 10
measure_pinned_transfer --tunnel-rtt-ms 10 --http-window-kib 512
measure_pinned_transfer --tunnel-rtt-ms 10 --http-window-kib 1024
```

Repeat with 0 and 30 ms, vary the order of the settings and reverse
the payload order on alternate runs. Check the exit ID, initial
response credit and receipt count for each size before comparing p50
and p95. The [queue control](#isolate-one-delay-at-a-time) helps
separate the cost of larger queues from the credit change.

### Isolate one delay at a time

Repeat the same run, changing one variable. The first pair below adds
delay. The next run raises the queue limits while keeping the 128 KiB
ceiling. The final two raise the ceiling with the same queue limits.
Check **Initial response credit** for the grants the relay actually issued.

```bash
measure_reply() {
  python3 -I -B scripts/http-load.py local --selector group --connection h2 \
    --profiles download --steps 12 --generator-workers 3 --path-timing \
    --seconds 12 --rate 2950 --warmup 24 "$@"
}
measure_reply
measure_reply --tunnel-rtt-ms 10
measure_reply --tunnel-rtt-ms 10 --match-http-queues
measure_reply --tunnel-rtt-ms 10 --http-window-kib 512
measure_reply --tunnel-rtt-ms 10 --http-window-kib 1024
```

For delays before the origin, repeat the group and pinned runs with
`--redis-rtt-ms 2` and compare the relay's selection and grant times.
Use `--delay-ms 10` to isolate service work. To separate the caller's
HTTP/2 receive window from tunnel credit, compare `--caller-rtt-ms 10`
with `--caller-rtt-ms 10 --h2-window-kib 0` (Node defaults). Run pairs
in both orders on a quiet machine. These tests include scheduling and
buffering in the delay fixture.

## Locate CPU and allocation costs

Start with an ordinary timed run. Open the local diagnostics under the
payload in the HTML report. CPU time is measured for the generator,
relay, exits, Redis and origins. One full core reads 100%. The local
process table shows final resident size for the six server processes and
the caller's process high-water mark. Timed runs sample the server CPU
and resident memory peaks roughly once a second. Shorter spikes can
fall between samples.

On macOS and Linux, `--path-timing` and `cpu-path` use two signals on a
private socket to bracket CPU readings. The caller waits for the first
snapshot after warm-up and signals again after the measured calls finish,
before teardown. No signal travels with a request. The parallel caller's
CPU interval includes the 100 ms shared start delay and worker result
collection. The elapsed time used for throughput excludes that delay.
The `cpuWindowMs` field records the caller interval. Each server process
reports `sampleElapsedMs`. Older reports and ordinary load steps can
include connection setup and warm-up in the server and host readings.
Redis script totals always include warm-up and background work.

The separate **Whole host** reading uses the change in total busy and idle
CPU time across the interval. Here 100% means every core
was busy. It includes other applications without collecting their names.
The **Test processes** estimate divides each process's CPU time by its
own sample duration, adds the seven results and divides by the logical
CPU count. For example, a total of two full cores on a ten-core host
is 20%. Counters are read in sequence, so the difference is approximate.
The report omits the estimate unless the intervals are coordinated and
all seven CPU readings are present.
If unrelated work distorts a comparison, keep the results and repeat the
same paired runs on a quiet host.

If a starting or ending snapshot misses a process, the driver takes
one more snapshot outside the timed traffic. It never repeats a request
to recover a sample or merges two partial readings into one snapshot.
An ordinary run can still report validated throughput with unavailable
process readings. The seven-process `cpu-path` profile fails with
`HEALTH_SNAPSHOT_UNAVAILABLE` if any process, including the caller,
lacks a positive CPU delta. Keep the original traffic results and repeat the profile
to measure CPU.

For successful local steps the relay table also gives **Actor commands per
call** and **Actor time per call**. The first counts work submitted to the
shared command loop. The second measures wall time handling those commands,
including maintenance. Both averages include background work during the
measurement interval. Compare the same payload and concurrency across
builds. A change can reduce time in the shared loop by moving work to
another task. Check total process CPU and response time as well.

To find out whether the caller is limiting throughput, repeat an identical
local HTTP/2 workload with more caller threads.

```bash
for workers in 1 3; do
  agentuplink-load local --connection h2 --steps 12 --seconds 30 \
    --profiles small,medium,upload,download --generator-workers "$workers"
done
```

Both runs allow **12 requests in flight total**. Each caller thread uses
its own HTTP/2 session. They share the start time, deadline, rate cap,
warm-up count and receipt IDs. The parallel report merges latency
histograms using Node’s native counters and shows the highest event loop
p99 across threads. The one-second summaries retain two significant digits.
The option accepts 1–8 threads up to the smallest
concurrency step. Multiple threads require a timed local HTTP/2 run or the
`capacity` preset. Changing this count leaves the exit WebSocket count
unchanged.

Next, keep the caller threads fixed and change the number of requests
in flight. This short diagnostic runs below the first scheduled rotation.

```bash
agentuplink-load local --profiles medium,upload,download --steps 12,24,36,48 \
  --seconds 15 --connection h2 --selector group --rate 2950 --warmup 64 \
  --generator-workers 3 --min-exit-rps 1000
```

Compare the per-exit rates and p95 at each step. A rate that stays flat
while latency rises means more concurrency is adding delay. Check CPU,
writer pressure, flow control and origin timing before increasing any
queue. The short run cannot establish capacity through rotation. Keep the
full `capacity` run as the acceptance check.

On a shared host, the relay and each exit also have their own Tokio
worker pool. Compare automatic sizing with a fixed count without
changing the HTTP/2 caller or setting a permanent environment variable.

```bash
env -u TOKIO_WORKER_THREADS agentuplink-load local --connection h2 --selector group \
  --profiles medium --steps 12 --generator-workers 3 --warmup 64 --seconds 335 \
  --rate 2950 --min-exit-rps 1000 --require-rotation
TOKIO_WORKER_THREADS=3 agentuplink-load local --connection h2 --selector group \
  --profiles medium --steps 12 --generator-workers 3 --warmup 64 --seconds 335 \
  --rate 2950 --min-exit-rps 1000 --require-rotation
```

The override applies to **each** Rust process started by the command.
Record the setting with the reports and repeat in reverse order.
[Laptop results](production-readiness.md#rust-worker-counts-on-a-shared-laptop)
varied considerably even with identical settings.
On the [64-core host](production-readiness.md#concurrency-on-64-cores)
the large payloads saw little benefit from increasing concurrency from
24 to 48. Check the tail latency before adding more workers.

For the complete group path, sample the caller, relay, Redis, both exits
and both origins during the same 20-second run. This uses three HTTP/2
generator workers and 12 calls in flight across both exits.

```bash
profiles=$(mktemp -d)
for size in small medium upload download; do
  python3 -I -B scripts/http-load.py profile --mode cpu-path --payload "$size" \
    --out "$profiles/cpu-$size" || break
done
python3 -I -B scripts/http-load-summary.py "$profiles" --cpu-path
```

The last command works offline. It reconciles each profile with both
origins and exits with status 2 if the four reports are missing,
inconsistent or from different builds. Read the tables together.

* Use elapsed time by stage to find where the caller waited. Compare
  CPU per verified request with the CPU samples to locate the work.
  Linux samples show active user-space work. macOS samples include waits.
  The stack profiler starts about two seconds after the caller launches.
  Its short sample can include warm-up on a slow host. The CPU counters
  used for cost per request have their own post-warm-up interval.
* On Linux, compare the receiver's SHA-256 count with its own total,
  then check the share across all seven processes. The second table
  divides summed counts by the total number of user-space CPU samples.
  It includes the load generator and origins. TLS and cryptography
  already include SHA-256 and AES/GCM. Neither percentage measures
  elapsed time saved by a change. macOS omits these pooled shares.
* The relay timing table breaks down work through response headers.
  These times overlap the caller's timeline. Waiting for headers starts
  when the local stream is registered and can include the upload.
* The relay and Redis table shows commands per measured call, the
  minimum fraction of the metrics interval spent in the relay actor,
  and peak sampled queue size. Redis script counts and server time
  include the 64 warm-up requests and background work. Both are divided
  by all requests including warm-up. Network transit is outside script time.
* Compare resident memory by process. The caller reports its high-water
  mark. The other six peaks come from periodic samples and can occur at
  different times. A dash means there was no intermediate sample.
  Use the separate allocation modes below to measure short-lived buffers.
* The last table estimates demand at 1,000 requests/s on each exit.
  Mean requests in flight equal the group rate times the mean duration
  in seconds. The measured rate includes drain time. The projection
  substitutes 2,000 requests/s and holds latency and CPU cost constant.
  The CPU figure covers all seven processes. Each bandwidth figure
  covers payload bytes in one direction on one exit. More concurrency
  can increase latency, so test any change against the full capacity run.

See the [64-core comparison](production-readiness.md#end-to-end-cpu-and-timing-on-64-cores)
and [laptop comparison](production-readiness.md#cpu-across-the-seven-processes).
Run the separate capacity check to test the throughput target and rotation.

For shared processes the report estimates core demand
at 2,000 calls/s in a group and 1,000 calls/s when pinned. Each active exit
and its origin use their own receipt counts and a target of 1,000 calls/s.
This linear estimate assumes the cost of each call stays constant. A
single busy reader, a saturated link or limited credit can set the ceiling
even with free cores.

For the offline group summary, check the two **ms/s** columns under
**Serialized work**. The relay shares a single command loop across
tenants. It has 1,000 ms per second, as does the separate Redis process
in this fixture. The summary scales unrounded command time per measured
call and Redis script time per call including warm-ups to 2,000 calls/s.
Compare the columns separately. A value above 1,000 means the recorded
amount of work would not fit. A lower value leaves other work to account
for, including relay maintenance and Redis commands outside scripts.
See the [64-core example](production-readiness.md#relay-work-and-memory-in-the-64-core-profiles).

Use the following separate runs to investigate one component. On a
checkout, replace `agentuplink-load` with `python3 -I -B scripts/http-load.py`.

```bash
agentuplink-load profile --mode cpu --payload download
agentuplink-load profile --mode alloc-relay --payload download
agentuplink-load profile --mode alloc-exit --payload upload
```

These three modes pin requests to exit A. All four modes start a private
loopback stack.

To compare the direct device carriers, use the same release build with
[MASQUE enabled](#compare-websocket-with-masque) for every trial. The
caller stays on HTTP/2. The profiler accepts the same explicit
`--tunnel-transport` choices and optional `--http-open-profile small-256`
as the local load driver. It keeps its fixed workloads on loopback
without the delay simulator.

```sh
for transport in websocket masque-h2 masque; do
  python3 -I -B scripts/http-load.py profile --mode alloc-relay --payload small \
    --tunnel-transport "$transport" --http-open-profile small-256
done
```

Repeat with `--mode alloc-exit` for exit A and `--mode cpu` to sample
the relay and exit A together. Use the same binary directory and profile
settings on every run. The 16-call allocation trial starts cold. Its
totals include setup and an ordinary first flight.

Only newly launched child processes are eligible. Choose
`small`, `medium`, `upload` or `download`. The commands have no endpoint
or PID option. They cannot profile the AWS guest site or an existing
installation. Run them on a dedicated test machine.

* On macOS, `sample` collects five seconds of wall-clock stacks from the
  selected processes. Its frequently observed top frames include waits.
  Use the process CPU counters to distinguish waiting from work.
* On Linux, `perf` samples user-space CPU for those processes. The host
  must permit process-scoped profiling. The tool leaves kernel settings
  alone. A missing tool or incomplete capture fails the diagnostic.
* On macOS, the two allocation modes enable non-compacting malloc stack
  logging for one child at a time. They count new heap allocations and
  bytes between two snapshots around 16 verified calls, four in flight,
  with no warm-up. Connection setup and incidental runtime work count
  toward these totals. The totals include memory freed during the run.
  The second snapshot must start with the same ordered allocation events.
  Symbol names can resolve later, so only new events are classified.

The reports contain numeric totals grouped by subsystem. Treat attribution
as approximate because optimized builds inline functions. Profiling adds
overhead. Use uninstrumented runs for the per-exit throughput decision.

### What does cryptography cost?

Expand **Optional local diagnostics** and read **Inside TLS and cryptography**.
Each column splits the corresponding total in the samples table. A count
of zero means no samples landed there. Earlier reports have no breakdown.

For a download, the relay decrypts the tunnel records and encrypts the
response for the HTTPS caller. It also computes an XXH3 fingerprint of
each received DATA payload. The receiver keeps a bounded set of these
fingerprints to check duplicates without keeping entire delivered bodies.
For an upload the exit receives the tunnel DATA and does that check.
The last 128 contiguous frames in each stream direction retain their
fingerprints. The receiver also keeps fingerprints for buffered gaps.
Once a frame ages out, its sequence number still prevents a second
delivery. Its old bytes are no longer available for comparison.
This guarantee lasts only while session state survives. A transport
acknowledgement cannot certify that an upstream POST ran successfully.

Why hash the first copy? By the time a duplicate arrives, the receiver
may already have forwarded and released the original bytes. With
[64 KiB maximum payloads](../crates/tunnel-protocol/src/frame.rs),
128 full frames carry 8 MiB. Their 16-byte hashes take 2 KiB, plus
bookkeeping for the frames. This saves memory at the cost of reading every
payload even when there are no duplicates. For 1,000 replies/s of 4 MiB
each, the relay has to fingerprint at least 4,000 MiB/s for each exit.
The sender never needs to include this digest on the wire. Its separate
replay buffer retains unacknowledged data for retransmission.

Use the timing of each operation to interpret the profile. Only the
first row below reads the entire HTTP body.

| When | What Agent Uplink hashes | Why |
| --- | --- | --- |
| Receiving tunnel DATA | [Each frame's payload](../crates/tunnel-protocol/src/sequence.rs) | Detect a changed replay after releasing the original bytes. |
| Opening an HTTP stream | [Service permissions and connection scope](../crates/tunnel-relay-engine/src/wire.rs) | Identify the grant and keep [origin connection reuse](http-proxy.md#origin-connection-reuse) within the same tenant, caller, exit, service, grant revision and session. |
| Processing a control message | [The canonical message](../crates/tunnel-protocol/src/control_journal.rs) | Reject a recent message ID reused with different contents. |
| Attaching a socket | [The one-use ticket](../crates/tunnel-catalog/src/cluster.rs) | Locate its record in Redis. The exit must still present the ticket. |
| Checking an identity | [The certificate's public key information](../crates/tunnel-identity/src/tls.rs) | Compare the presented key to the approved pin. |
| Rotating or recovering a socket | [Stream fences and closure records](../crates/tunnel-protocol/src/rotation_control.rs) | Check that both sides refer to the same handover state. |

The frame fingerprint is local bookkeeping. [TLS 1.3 record
protection](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2)
authenticates and encrypts bytes on the connection. Checksums in the
test report identify the binaries and scripts used for that run.

On macOS, **Where SHA-256 ran** counts the subset of reported SHA-256
samples with a visible `FrameFingerprint::of` caller. The profiler
compares the call tree with the top-of-stack count for each SHA-256
symbol and counts nested functions only once. It omits the attribution
when these counts disagree. Inlining can hide the caller. An unavailable
value means there was no usable breakdown for that process. The Linux
profile records the executing function without its call tree.

Compare `profile --mode cpu --payload download` with
`profile --mode cpu --payload upload`. When SHA-256 follows the receiver
and grows with body size, investigate the duplicate checks. The same hash
also has other callers. A sampled function name alone cannot identify the
caller. AES/GCM or ChaCha samples point to bulk encryption or authentication.
Handshake and certificate work occurs when connections are established.
Check new connections and tunnel rotations before blaming certificate cost.
The CPU profile samples only the two selected processes. Its window can
miss a brief handshake. The JSON field `cryptoGroups` contains fixed
categories and integer counts, with no function names, paths or addresses.

For a separate measurement of the digest alone, run the following on
the target CPU.

```bash
cargo run --locked --release -p tunnel-test-harness --example sha256_capacity
```

This compares the workspace's `sha2` and `aws-lc-rs` implementations of
the same SHA-256 algorithm. It checks known answers and identical digests
on synthetic 16 and 64 KiB buffers, alternates the order over seven runs
and reports MiB/s per thread. Each run hashes 64 MiB per implementation
from a reused buffer. This isolates hashing and excludes TLS, network
and scheduling costs. A 4 MiB download at 1,000 requests/s requires the
receiver to fingerprint 4,000 MiB/s of new payload per exit.

For a broader comparison, hash one frame at a time from a rotating
16 MiB input. Use the following command to print medians and save every
trial as CSV.

```bash
cargo run --locked --release -p tunnel-test-harness \
  --example replay_fingerprint_capacity > fingerprints.csv
```

The example checks known answers before timing SHA-256 and SHA-384
with RustCrypto and AWS-LC, and BLAKE3 with its Rust crate. It measures
256 B, 8 KiB, 16 KiB and 64 KiB frames. A trial hashes 32 MiB for
256 B frames and 64 MiB for the others. After warm-up each implementation
runs ten times, occupying each position twice. Compare the same size on
the same machine. Hardware acceleration differs between processors.
The example changes no relay setting. Confirm any speedup with the
[HTTP capacity test](#check-1000-successful-requests-per-second-per-exit).
On the M1 Pro, AWS-LC hashed 64 KiB frames 12% faster. The
[paired HTTP comparison](production-readiness.md#does-a-faster-sha-256-implementation-help-http)
found a modest reduction in relay CPU per reply and no throughput gain.

### Compare the replay hash with SHA-256 over HTTP

Use the separate `replay` workflow or run the comparison on a test
machine with the [local prerequisites](#run-from-source-on-a-mac-or-linux-server).
Start with a clean checkout, enough space for a temporary Cargo build
and a new output directory.

```bash
python3 -IB scripts/http-load-replay.py ./replay-trials
python3 -IB scripts/http-load-compare.py ./replay-trials
```

The first command exports the committed sources to a temporary directory.
It builds the release pair there, applies a [benchmark-only change](../scripts/http-load-replay.patch)
to that copy and rebuilds. Only the local DATA fingerprint changes: the
relay and the exit use XXH3 since task MPATH-08, and the change puts the
SHA-256 that it replaced back.
Both builds run the protocol tests and keep the same TLS, identity
checks and pinned dependency versions. The experiment never installs
either build. The second command reproduces the table from the reports.

Eight matched pairs alternate build order. Each build runs 1 MiB
uploads and 4 MiB downloads with 12 calls in flight, three HTTP/2
generator threads and two exits. Each measurement lasts 18 seconds
after 64 warm-ups. The profile order changes every two pairs. Compare
receiver CPU per validated call, latency and throughput on the same
machine. The [earlier results with BLAKE3](production-readiness.md#sha-256-and-blake3-over-http)
show why raw hash throughput alone cannot predict HTTP performance.
The short trials measure performance. Use the separate capacity suite
to verify rotation and the per-exit floor.

### Does the replay hash need to change for post-quantum TLS?

No. The hash of this [replay check](https://agentuplink.dev/docs/production#replay-cost)
is XXH3 with a seed that each process draws for itself, and no
cryptographic hash. A retransmission has to match a particular
frame the receiver already accepted. The receiver compares the sequence,
metadata, length and local digest while it still has the fingerprint.
It never sends or signs that digest. Changing it would leave both the
TLS key exchange and certificate signatures unchanged.

There is a separate policy question if a deployment requires a minimum
**collision resistance** for every hash, including cases where someone
can choose both inputs. [NIST's comparison categories](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization/evaluation-criteria/security-%28evaluation-criteria%29)
use SHA-256 collisions as the Category 2 reference and SHA-384 collisions
as the Category 4 reference. [FIPS 204, Table 1](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.204.pdf#page=25)
places ML-DSA-65 in Category 3. Deployments requiring Category 3 or
higher for every collision check would need to review each use in the
table above. A full SHA-384 replay digest would increase the 128-entry
digest storage from 2 to 6 KiB per direction. See the [separate AWS
compatibility notes](aws-pqc-compatibility.md) for actual handshake limits.

### Compare where the receiver hashes DATA

Use two directories of release binaries, each containing `tunnel-relay`
and `tunnel-exit-node`. The following compares an earlier build with
one that fingerprints large frames in the carrier reader. Both check
every DATA frame. The two exits share a relay. Keep the machine free
of other heavy work and use the same load generator for both builds.

```bash
trial=0
for build in earlier reader reader earlier reader earlier earlier reader; do
  trial=$((trial + 1))
  profiles=download,upload
  if (( trial % 2 == 0 )); then
    profiles=upload,download
  fi
  python3 -I -B scripts/http-load.py local --bin-dir "./$build" \
    --connection h2 --profiles "$profiles" --steps 12 --seconds 18 \
    --selector group --rate 2950 --warmup 64 --generator-workers 3 \
    --out "./compare-$trial-$build" || exit 1
done
```

Check `binarySha256` in the JSON and match completed calls to origin
receipts. Compare the median rate and p95 latency for each size with
the relay's **Actor time per call** and process CPU. Use the longer
[capacity test](#check-1000-successful-requests-per-second-per-exit)
to check throughput during rotation.

For a second set of four pairs, reverse the build order at each step
and keep the payload order unchanged. Continue numbering from trial
eight to preserve the earlier reports. For each adjacent pair and size,
divide the candidate's result by the baseline result and subtract one.
Report the median of the eight changes. For CPU time per call, divide
the receiver's average cores in use by completed requests per second.
Use the relay for downloads and sum both exits for group uploads.

## Does another WebSocket help?

Measure transport capacity independently of the HTTP service. Run this on
one machine with other heavy work stopped. Use a new output directory.
The comparison runs three trials in shuffled order by default. It checks
the binary digest before and after the run and writes medians and ranges
to `summary.md`.

```bash
cargo build --locked --release -p tunnel-test-harness --example ws_capacity
python3 -I -B scripts/http-load-sockets.py --out ./socket-results
```

For a shorter comparison, run the two original cases directly.

```bash
target/release/examples/ws_capacity --fingerprint
target/release/examples/ws_capacity
```

Each case transfers 512 MiB. The default series uses one, two and four
loopback data sockets with a shared cap of four 64 KiB frames. Every socket uses direct
ML-DSA-65 mTLS with hybrid TLS 1.3. The HTTP response travels from the
WebSocket client to the relay, so downloads use masked frames. Timing
starts after the handshakes. Each receiver decodes and checks every frame.
`--fingerprint` adds a SHA-256 pass like the duplicate check.

To isolate the cost of reading one WebSocket, hold the socket count at
one and vary the initial read buffer. The example accepts 4, 8, 16, 32,
64 and 128 KiB. It sets the same read size on both peers. The message
limit, payload size, write behavior and shared in-flight cap stay fixed.
Without `--read-kib` the example uses one maximum encoded frame as the
read buffer. Without `--sockets` it runs the three default socket counts.

```bash
for kib in 16 4 128 8 64 32; do
  target/release/examples/ws_capacity --fingerprint --sockets 1 --read-kib "$kib"
done
```

To tell whether the in-flight allowance limits throughput, hold it
constant across socket counts, then repeat the comparison with more
credit. The eight-socket case is opt-in. The example accepts 1, 2, 4,
8, 16 or 32 frames **in total**. One permit covers one full 64 KiB
payload until the receiver has checked the frame and optional digest.
This bound excludes TLS buffers and encoded copies. It does not change
the relay's queue setting or the number of sockets a real exit opens.

```bash
for frames in 4 16; do
  for sockets in 1 2 4 8; do
    target/release/examples/ws_capacity --fingerprint \
      --in-flight-frames "$frames" --sockets "$sockets"
  done
done
```

The original `inline` mode checks each frame in its socket reader. This
gives each socket its own CPU path for decoding and SHA-256. The relay
uses its reader for large DATA and a [shared task](../crates/tunnel-relay-engine/src/actor.rs)
to apply all sequence, credit and replay decisions.
Use `--verification shared` to send the WebSocket bytes to one verifier.
Compare it with `--verification per-socket`, which uses the same handoff
with a separate verifier for each socket. Both cases keep the payload
charged until the verifier has checked the sequence, metadata, every byte
and, with `--fingerprint`, its digest. The control without the digest
still uses mTLS and validates the entire payload.

```bash
for mode in shared per-socket; do
  target/release/examples/ws_capacity --sockets 4 --in-flight-frames 16 \
    --verification "$mode" --fingerprint
done
```

To test parallel verification on **one** WebSocket, run a separate
comparison on the same release build.

```bash
python3 -I -B scripts/http-load-sockets.py --ordered --trials 7 --out ./ordered-results
```

The runner shuffles five settings with 256 KiB or 1 MiB in flight. It
checks each transfer with and without the extra SHA-256 pass. Each trial
verifies 20 GiB across the two directions. The inline and shared modes
are the controls. In `ordered-1`, `ordered-2` and `ordered-4`, a single
reader assigns frames in arrival order to a fixed set of workers. Each
worker checks the exact sequence it expects. A collector releases sender
credit only for a contiguous sequence of verified results. A missing or
invalid frame stops the test. Compare one worker with the shared control
to see the cost of the collector, then compare two and four workers
against one. These modes require explicit `--sockets 1` when running
`ws_capacity` directly.

If the second socket helps only with independent verifiers, investigate
receiver CPU before adding connections. Compare these results with the
pinned and group HTTP tests. The benchmark omits the real relay actor,
catalog, application service, sequence credit, replay and rotation.
It cannot establish HTTP requests/s. Multiple caller threads also leave
the number of exit sockets unchanged.

An exit still maintains one control and one data WebSocket. During rotation
it can briefly open a replacement data socket. Any future multi-socket
protocol needs explicit negotiation, authentication of every socket, one
ordered path per stream, shared memory limits and per-stream fences that
survive a path failure. A transport acknowledgement alone cannot justify
retrying an operation with an unknown result.

### Compare one exit and a group at the same load

Use the HTTP path to see how much the existing active-active setup helps.
Keep the caller, concurrency and payloads identical. Alternate the pinned
and group runs so one route does not always get the first trial.

```bash
for route in a group group b b group group a; do
  agentuplink-load local --selector "$route" --connection h2 \
    --profiles upload,download --generator-workers 3 --steps 12 \
    --seconds 20 --rate 2950 --warmup 64
done
```

Compare median **total** throughput, p95, relay CPU and actor time per
call. Check the individual exit rates separately. Each group member has
its own identity, tunnel, queue budget and exit process. The group shares
one relay. This test measures extra exits on one host. It cannot isolate
the effect of adding a second data socket to a single exit. See the
[full-path experiment](http-tunnel-design.md#parallel-data-sockets)
for a comparison that keeps the exit count fixed. Use the longer
capacity preset for the rotation and per-exit rate requirements.

## Test a rotation and set a regression threshold

```bash
agentuplink-load local --profiles small --steps 16 --seconds 335 \
  --rate 250 --require-rotation

# Example thresholds only. Set them from a baseline on the same hardware.
agentuplink-load local --profiles small --steps 8 --seconds 30 \
  --min-rps 100 --max-p95-ms 100 --max-interval-p95-ms 500
```

The local fixture observes both supervisors around each step. A changed
session or epoch fails the step. `--require-rotation` needs at least 310
seconds and a completed data-socket rotation on **each** exit during
measurement. The JSON field `rotations` retains its original meaning of
all completed replacements. Subtract `recoveries` for that exit to count
ordinary rotations. For example, two replacements and one recovery
count as one rotation. An older supervisor that omits the recovery count
can still run short tests. Its aggregate alone cannot pass a required
rotation check or certify a group capacity result.
It does not test certificate renewal. Read both p95 columns. A short freeze
may barely move the full-run p95 while affecting many calls in one second.

The generator is closed loop. Each worker waits for its response before
starting another call. `--rate` is a ceiling on starts per second across all
workers, up to 10,000 locally. It cannot guarantee a target rate. Timed runs stop issuing new
requests at the deadline and include time to finish outstanding calls.
Reaching the one-million-call local ledger limit before the deadline fails
the timed check. Use `--min-exit-rps` to check each selected exit and
`--min-rps` for the whole group.
The driver records effective concurrency, connection counts and generator
event-loop delay. Compare those before attributing low throughput to the relay.

## Run the shared AWS and laptop checks

Only the prepared operator bundle can run the shared tests. For setup and
rollback see [the demo instructions](../deploy/aws/README.md#operator-load-tests).
The guest website never starts a load test. Close the interactive laptop demo
before using `laptop` so the test can start and stop its own exit and service.

```bash
agentuplink-check
agentuplink-load aws
agentuplink-load laptop
agentuplink-check

# Optional availability and rotation checks. Run one at a time.
agentuplink-load aws --profiles small --connection h2 --seconds 335 --rate 4
agentuplink-load laptop --profiles small --connection h2 --seconds 335 --rate 4 --require-rotation
```

The live caller is fixed to `demo.agentuplink.dev:8443`. A read-only
`/status?detail=1` check verifies the selected route before sending payloads
and after the test. The laptop check can wait for its new tunnel to register.
The live driver allows up to four workers and eight starts per second.
Count-based runs allow at most 256 payload calls and 128 MiB of useful data,
including warm-up. Timed runs allow a single small-response step, up to
360 seconds with connection reuse, at most 2,880 measured starts. A failed
live request stops new work. These examples check availability. Set
`--min-rps` or `--min-exit-rps` to enforce a throughput floor. The
offered rate alone never supplies a pass threshold.
AWS mode observes replies from both exits
over the run. Only local and laptop modes can read the supervisors directly.
There is no public metrics listener or arbitrary destination flag.

## Read the evidence

| Signal | What to investigate |
| --- | --- |
| Goodput flattens as p95 rises | Compare worker concurrency, process CPU, generator scheduling delay, active streams and queue pressure. One fully used core reads 100%. |
| High TLS connect time | Compare `fresh`, `reuse` and `h2`. TLS p95 counts new connections during measurement. A warm connection can have no TLS sample. |
| Low TTFB and slow downloads | Compare p95 body time and longest gap between response chunks. Increase only the simulated tunnel round trip to check sensitivity to flow control. |
| Spikes near 300 seconds | Inspect the timeline, rotations, held requests, admissions and refusal counters. Each interval groups calls by completion second. |
| Many new origin connections or `LOCAL_PORT` | Inspect the caller and exit host socket limits. Slow the ramp, let ports recover and compare on an isolated Linux runner. `--origin-close` asks the synthetic origin to initiate connection close. |
| `ADMISSION_LIMIT` | The ingress ran out of global or per-owner request permits. Compare group and pinned traffic, and check how many calls each exit has in flight. |
| `STREAM_LIMIT` | The chosen owner ran out of stream capacity. Inspect active streams and any slow consumers holding responses open. |
| `CONNECTION_LIMIT` or other explicit refusal | Compare listener and actor pressure. Refusals and unknown execution are counted separately. A failed write may already have reached the service. |
| `AUTHORIZATION_UNAVAILABLE` | On a local run check **Caller identity lookup unavailable** in the relay counters. A positive count means the relay could not check the caller against the catalog. Compare Redis response time and connection errors with `identity` and `grant` refusals. |
| `INVALID_TIMING_HEADER` | The local timing ETag was missing, repeated or malformed. Check the synthetic origin and header path. |
| `INVALID_TIMING_RANGE` | The timestamps were out of order or outside the request interval. Check that both processes share a monotonic clock. |
| `INVALID_PREFIX` or `WRONG_EXIT` | The request marker or exit label did not match. Check the selected route and reconcile with the origin. |
| `SHORT_BODY`, `EXTRA_BODY` or `INVALID_BODY` | The caller saw an early end, excess bytes or a payload mismatch. An interrupted HTTP stream can also report `INCOMPLETE`. |
| Duplicate receipt or changed session | Stop the test and reconcile with the origin. Never treat an ambiguous operation as safe to replay. |

A validation failure stops new calls. The driver reports the first
failed check per request, without storing any response bytes or timing
header values. Older reports combined timing, marker, length and
payload errors under `INVALID_BODY`. Exclude those runs from speed
comparisons. A matching origin count alone cannot establish what the
caller received. The [96-download investigation](production-readiness.md#what-did-the-caller-reject-at-96-downloads)
shows why the two counts matter.

For a measured local `INVALID_BODY` error, the caller checks the failing
chunk again. `bodyMismatches.minOffset` and `maxOffset` are the lowest and
highest **first** differing byte positions across affected replies. Zero
is the first byte after the receipt. Each failed comparison with no
difference on the second check counts toward `unconfirmed`. Both offsets
are null if none could be confirmed. Every original mismatch still fails
the step. A warm-up, live route, older report or interrupted response
may have no offsets.

With local `--path-timing`, `bodyMismatches.repeatedResponseHeads`
counts confirmed mismatches that begin with a complete HTTP/1.1
success header containing that reply's timing ETag, followed by its
own receipt. The caller checks at most 1,024 bytes in the same chunk
and reports only positive counts. A header split across chunks can
go undetected. This pattern [appeared in earlier local origin
reads](production-readiness.md#why-the-synthetic-origin-sends-bounded-writes).
The caller alone cannot tell where the bytes changed.

A catalog lookup can fail before the relay knows which caller is
making the request. On local runs, check
`metrics.counters.requestRefusalsByStage.identity_lookup_unavailable`.
The HTML shows the count when positive and hides incomplete observations.
The counter covers all relay routes during the sampled interval.
Other failures, such as a later grant check, can also produce
`AUTHORIZATION_UNAVAILABLE`. Older drivers rejected the new stage
label as `METRICS_UNAVAILABLE`. A missing sample cannot rule out
a failed lookup. [See the Redis timing checks](production-readiness.md#when-authorization-stalls).

The driver reports these named refusals only when the relay explicitly
reports `not_dispatched`. An HTTP 429 alone cannot establish whether a
service ran the request. Exclude steps marked `INCOMPLETE_RUN` from
capacity comparisons. A local worker pool stops scheduling new calls
after 24 consecutive errors and still accounts for every in-flight call.
For a parallel generator that stops early, elapsed time ends at the
last measured response, including failures and outstanding calls that
finish after the stop. A complete paced run counts the entire planned
window even if its final response arrives early. If calls finish late,
their drain time counts too.

Goodput is validated responses divided by elapsed time. Payload rate is
successful upload plus download bytes per second, excluding TLS, headers,
receipt markers and retransmissions. Percentiles include successful
requests only. With four successes the p95 can be the slowest response.
The separate p95s for TLS, first byte and body cannot be added to reconstruct
an end-to-end percentile.

The JSON records runtime versions and SHA-256 digests of the six test
scripts on the caller. Profile runs also pin `http_load_profile.py`.
The installed scripts can differ from those in a
newer checkout. Reinstall the shortcut before comparing them. Local
SHA-256 digests also identify the executables. Each local origin keeps a
bounded request ledger and reports its independent counts. Local metrics
are sampled before, during and after each step. Gauge peaks can miss brief
spikes. [The CPU intervals](#locate-cpu-and-allocation-costs) depend on the test mode.
Their RSS is measured at the end of the step. Timed loopback tests also
sample CPU and resident memory about once a second. The reported peaks
can miss shorter spikes. The live demo returns synthetic
receipts without a persistent ledger. Reports contain aggregate measurements
and fixed error classes. They omit tokens, request bodies and deployment IDs.
The `unknownPosts` count includes measured POST failures without an explicit
pre-dispatch refusal, including resets and timeouts. A request can reach
the origin even if its response is lost. An uncertain warm-up POST has
the separate failure `WARMUP_POST_UNKNOWN`. No POST is retried.

### What an origin count means

Local reports preserve the number of fully validated requests at each
origin even if another upload stopped early. `originAborted` counts
incomplete requests observed by the origin and `originRejected` counts
rejections. These counters cover the interval between snapshots, including
warm-up and any late events when the origin closes. A nonzero count fails
the check. A request can fail before the origin sees it, so these totals
can differ from the caller's failure count. Missing counters in older
reports mean the measurement was unavailable.

Local `--path-timing` runs also distinguish delivery stages. Each
`originReceipts` entry counts requests after body validation, before
sending a response. Compare it with the same exit in `originResponses`.
These counts cover measured traffic only.

| Field | What happened at the synthetic origin |
| --- | --- |
| `heads` | The origin queued response headers. This includes both finished and interrupted replies. |
| `finished` | [Node handed the reply to the OS](https://nodejs.org/api/http.html#event-finish_1). Only the caller checks that the complete reply arrived. |
| `closedBeforeHead` | The connection ended after a valid request but before response headers. |
| `closedAfterHead` | The connection ended after headers and before the response finished. |

The last three counts are mutually exclusive. After shutdown their
sum must equal the accepted requests per exit. A live snapshot can
still have replies in flight. The local driver rejects a missing or
regressing counter from an instrumented origin. The packet CSV sums
the two exits and leaves unavailable fields blank.

`originClientErrors` counts the HTTP server's client error events.
`originDroppedConnections` counts connections [dropped at the origin's
connection limit](https://nodejs.org/api/net.html#event-drop). Both use
the interval between snapshots, which can include readiness checks,
warm-ups and finalization. A connection event cannot identify a
specific POST. If the origin accepted more bodies than the caller
verified replies, reconcile the operations with the service before
considering any retry.

If setup stops before the first request, the JSON can have an empty
`steps` list. For a local relay setup failure, check the operation in
the terminal, such as `provision-catalog (dry run)` or `set-grant`,
and the exit status or timeout. The launcher omits paths, arguments
and process output. Keep that failed report separate from measured
traffic. A missing step has no throughput or latency sample.

Exit code 0 means every planned step and enabled check passed. A failed
check or incomplete measurement returns 1. Invalid arguments and report
setup errors return 2. Keep the JSON from failed runs as well as successful
ones. The HTML opens offline and has no external dependencies.

## Run on a clean Linux runner

Open [HTTP load test](https://github.com/andymac4182/agentuplink/actions/workflows/http-load.yml)
and choose **Run workflow**. The job summary records the runner image,
kernel, processor, available logical CPUs and Redis, Rust, Python and
Node versions. The image and available resources can change between runs.

Select `throughput`, `rotation`, `latency`,
`path`, `capacity`, `caller`, `http-windows`, `concurrency`, `transports`,
`replay`, `sockets` or `all`. Select `transports` separately to run three
rounds of the [direct comparison](#compare-websocket-with-masque). Only
this suite builds the exit with the optional MASQUE carrier. It keeps
`transports/comparison.md` and the individual HTML and JSON reports.
The `path` suite saves local
timing reports for the group and exit A without requiring `perf` access.
Use `caller` for the [direct control](#check-the-caller-without-the-tunnel)
alone. The `capacity` and `all` suites also save `caller/direct.jsonl`
after the tunnel tests, including when the rate gate fails.
Select `http-windows` separately for the [four-pass window comparison](#measure-larger-http-windows).
The job summary and `windows/comparison.md` include the per-exit rates
and actual grant counts. The archive includes each underlying report.
Select `concurrency` for the [six-level comparison](#how-many-requests-should-run-at-once).
The job checks the 24 reports again before publishing
`concurrency/comparison.md`. Both longer experiments run separately
from `all`. Neither sets a minimum rate.
The [`replay` experiment](#compare-the-replay-hash-with-sha-256-over-http)
runs only when explicitly selected. Its archive includes the two build
identities, 16 paired reports and `comparison.md`. The `latency` and `all`
suites save separate `delayed-caller` and `delayed-tunnel` reports.
Selecting `latency` also runs the [serial comparison](#measure-the-cost-of-each-round-trip)
and saves its 72 reports and `round-trips/comparison.md`. The capacity suite runs both pinned checks and the
group rotation test. A runner that misses the target fails the job and keeps
its reports. Compare the CPU allocation before extrapolating to another host.
The `throughput` and `all` suites check a 256 KiB queue on the relay,
the exit and both together over HTTP/1.1 and HTTP/2. Look for `min-queue`,
`min-exit` and `min-both` in the reports. They also check 4 MiB replies at 48 workers
on exit A and 64 workers on the group. See `busy-pin` and `busy-group`
for session continuity and origin receipts under pressure. These two
diagnostic runs use three caller threads. The optional generator count
applies to the capacity suite. The `sockets` suite saves the reused-buffer
comparison in `sha256.txt`, the five-implementation results in
`fingerprints.csv`, their medians in `fingerprint-summary.md` and three pairs of the transport experiment in
`transport.txt`. See `depth.txt` for the
eight-socket results and the larger shared allowance. `workers.txt` compares
the two queued verification modes with the same 1 MiB limit. The separate
`ordered/ordered.txt` contains the single-socket worker runs. Each directory
includes a `summary.md` and a `ws.sha256`. The workflow checks both suites
used the same binary and prints the measurements in its job summary.

The job summary for `capacity` and `all` shows both per-exit rates,
verified calls, the lowest full second and p95 for each payload.
For each reconciled group workload it also shows how many seconds
each exit spent below 1,000, its lowest count, the first second with
that count and the completions in seconds 299, 300 and 301. Read pairs
as A / B, counting seconds from zero. A dip near the five-minute mark
is a reason to check rotation counters and held requests. The actual
handover can move relative to the start of the measurement.
**Below rate** means the validated calls missed the average rate floor.
A missing measurement, interrupted POST or receipt mismatch is a separate
failure. Download the artifact and reproduce the table locally by pointing
the helper at the directory containing `capacity-a`, `capacity-b` and
`capacity-group`.

```bash
python3 -I -B scripts/http-load-summary.py ./http-load
```

The summary returns 0 for a pass, 1 for a rate miss and 2 for incomplete
or inconsistent evidence. The three runs must share binaries, scripts,
host, runtime and caller thread count. Each includes the final completions
in its average. The lowest full second excludes the drain interval.
The generators emit a bucket only when a call finishes. After reconciling
every completion with origin receipts, the summary counts any planned
second without a bucket as zero. A stall can show up here even if the
average meets the target.

The workflow builds release binaries on an isolated GitHub runner. The artifact
contains the selected reports only. Normal [demo CI](../.github/workflows/demo.yml) also
runs shorter checks against both HTTP versions and a pinned exit.
[The older soak harness](../scripts/m6-soak.py) tests echo and MCP separately.
