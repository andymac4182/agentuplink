# Measure HTTP relay traffic

Use this test to find the point where adding callers stops improving goodput.
Each successful request has to reach an HTTP service through a real relay and
an authenticated exit node. The generator checks the exit label, a sequence
marker, the exact response length and every byte. The service checks upload
length and content before replying.

## Choose the route

| Command on the prepared operator Mac | Route | What it measures |
| --- | --- | --- |
| `agentuplink-load local` | Local TLS caller → local relay → two outbound mTLS WebSocket exits → two loopback origins | Concurrency, rotation, CPU, memory and queue pressure on one machine |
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
The relay can hold eight new requests on each exit during scheduled
rotation. Twelve group workers leave headroom in the combined hold if
both exits rotate at once. At higher concurrency or with only one
exit online, monitor `ROTATION_FREEZE` and the hold-full counter.
See [the admission rules](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).

The pass condition is **at least 1,000 validated responses per second
on each selected exit for every profile**, measured over the same elapsed
time including drain. For example, 1,200 on A and 900 on B fails despite
2,100 total. A rate miss leaves the remaining sizes scheduled and fails
the command. No profile can compensate for another profile's shortfall.
Unanswered requests, incorrect payloads, session changes, duplicate
receipts and failed postflight checks also fail the run. Inspect the
**One-second dips by exit** in the HTML report to see slow periods.
It counts full seconds below the target, including intervals without
a completion, and gives the lowest count and when it occurred.
A passing average does not guarantee a minimum in every second.

The test uses the real authenticated direct tunnel on the test machine.
Record the hardware, binary digests, concurrency, round-trip time, payload
and latency distribution with the result. It cannot establish the capacity
of the shared EC2 demo, a fleet across Availability Zones, CloudFront or
an Envoy deployment.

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

The HTTP/2 caller advertises 5 MiB per stream. Its connection window is
the stream window times concurrency, capped at 16 MiB. The generator
checks chunks as they arrive. To reproduce a slower caller, compare
`--connection h2 --h2-window-kib 0` (Node defaults) with
`--connection h2 --h2-window-kib 5120`. The supported range is
64 to 8,192 KiB or zero. This changes only the caller receive windows
described in the [Node HTTP/2 API](https://nodejs.org/api/http2.html#http2sessionsetlocalwindowsizewindowsize).
The 30-second per-call timeout, tunnel credit and server limits stay fixed.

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

## Locate CPU and allocation costs

Start with an ordinary timed run. Open the local diagnostics under the
payload in the HTML report. CPU time is measured for the generator,
relay, exits, Redis and origins. One full core reads 100%. The local process
table includes warm-up and connection setup. It shows the final resident
size and, for timed runs, the highest CPU and resident memory the sampler
saw at roughly one-second intervals. Shorter spikes can fall between samples.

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

Use the following separate runs to investigate one component. On a
checkout, replace `agentuplink-load` with `python3 -I -B scripts/http-load.py`.

```bash
agentuplink-load profile --mode cpu --payload download
agentuplink-load profile --mode alloc-relay --payload download
agentuplink-load profile --mode alloc-exit --payload upload
```

Each invocation starts a private loopback stack and pins requests to
exit A. Only newly launched child processes are eligible. Choose
`small`, `medium`, `upload` or `download`. The commands have no endpoint
or PID option. They cannot profile the AWS guest site or an existing
installation. Run them on a dedicated test machine.

* On macOS, `sample` collects five seconds of wall-clock stacks from the
  relay and exit A. Its frequently observed top frames include waits.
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
response for the HTTPS caller. It also computes a SHA-256 fingerprint of
each received DATA payload. The receiver keeps a bounded set of these
fingerprints to check duplicates without keeping entire delivered bodies.
For an upload the exit receives the tunnel DATA and does that check.
See [frame fingerprints](../crates/tunnel-protocol/src/sequence.rs)
and [TLS 1.3 record protection](https://www.rfc-editor.org/rfc/rfc8446.html#section-5.2).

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

## Does another WebSocket help?

Measure transport capacity independently of the HTTP service. Run this on
one machine with other heavy work stopped. Repeat each command several
times and compare medians for each direction.

```bash
cargo build --locked --release -p tunnel-test-harness --example ws_capacity
target/release/examples/ws_capacity --fingerprint
target/release/examples/ws_capacity
```

Each case transfers 512 MiB through one, two or four loopback data sockets.
The aggregate cap stays at four 64 KiB frames. Every socket uses direct
ML-DSA-65 mTLS with hybrid TLS 1.3. The HTTP response travels from the
WebSocket client to the relay, so downloads use masked frames. Timing
starts after the handshakes. Each receiver decodes and checks every frame.
`--fingerprint` adds a SHA-256 pass like the duplicate check.

To isolate the cost of reading one WebSocket, hold the socket count at
one and vary the initial read buffer. The example accepts 4, 8, 16, 32,
64 and 128 KiB. It sets the same read size on both peers. The message
limit, payload size, write behavior and shared in-flight cap stay fixed.
Without `--read-kib` the example uses one maximum encoded frame as the
read buffer. Without `--sockets` it runs all three socket counts.

```bash
for kib in 16 4 128 8 64 32; do
  target/release/examples/ws_capacity --fingerprint --sockets 1 --read-kib "$kib"
done
```

If adding a second socket improves throughput here, compare the result
with the pinned and group HTTP tests. This experiment omits the relay
actor, catalog, application service, sequence credit, replay and rotation.
It cannot establish HTTP requests/s. Multiple generator threads also do
not add exit sockets.

An exit still maintains one control and one data WebSocket. During rotation
it can briefly open a replacement data socket. Any future multi-socket
protocol needs explicit negotiation, authentication of every socket, one
ordered path per stream, shared memory limits and per-stream fences that
survive a path failure. A transport acknowledgement alone cannot justify
retrying an operation with an unknown result.

## Test a rotation and set a regression threshold

```bash
agentuplink-load local --profiles small --steps 16 --seconds 335 \
  --rate 250 --require-rotation

# Example thresholds only. Set them from a baseline on the same hardware.
agentuplink-load local --profiles small --steps 8 --seconds 30 \
  --min-rps 100 --max-p95-ms 100 --max-interval-p95-ms 500
```

The local fixture observes both supervisors around each step. A changed
session or epoch fails the step. `--require-rotation` requires a completed
data-socket rotation on each exit. It requires at least 310 seconds.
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
| `CONNECTION_LIMIT` or other explicit refusal | Compare listener and actor pressure. Refusals and unknown execution are counted separately. A failed write may already have reached the service. |
| Mismatched body, label, duplicate receipt or changed session | Stop the test and reconcile with the origin. Never treat an ambiguous operation as safe to replay. |

Goodput is validated responses divided by elapsed time. Payload rate is
successful upload plus download bytes per second, excluding TLS, headers,
receipt markers and retransmissions. Percentiles include successful
requests only. With four successes the p95 can be the slowest response.
The separate p95s for TLS, first byte and body cannot be added to reconstruct
an end-to-end percentile.

The JSON records runtime versions and SHA-256 digests of the six test
scripts on the caller. The installed scripts can differ from those in a
newer checkout. Reinstall the shortcut before comparing them. Local
SHA-256 digests also identify the executables. Each local origin keeps a
bounded request ledger and reports its independent counts. Local metrics
are sampled before, during and after each step. Gauge peaks can miss brief
spikes. CPU for the local child processes includes generator startup and warm-up.
Their RSS is measured at the end of the step. Timed loopback tests also
sample CPU and resident memory about once a second. The reported peaks
can miss shorter spikes. The live demo returns synthetic
receipts without a persistent ledger. Reports contain aggregate measurements
and fixed error classes. They omit tokens, request bodies and deployment IDs.
The `unknownPosts` count includes measured POST failures without an explicit
pre-dispatch refusal, including resets and timeouts. A request can reach
the origin even if its response is lost. An uncertain warm-up POST has
the separate failure `WARMUP_POST_UNKNOWN`. No POST is retried.

Local reports preserve the number of fully validated requests at each
origin even if another upload stopped early. `originAborted` counts
incomplete requests observed by the origin and `originRejected` counts
rejections. These counters cover the interval between snapshots, including
warm-up and any late events when the origin closes. A nonzero count fails
the check. A request can fail before the origin sees it, so these totals
can differ from the caller's failure count. Missing counters in older
reports mean the measurement was unavailable.

Exit code 0 means every planned step and enabled check passed. A failed
check or incomplete measurement returns 1. Invalid arguments and report
setup errors return 2. Keep the JSON from failed runs as well as successful
ones. The HTML opens offline and has no external dependencies.

## Run on a clean Linux runner

Open [HTTP load test](https://github.com/andymac4182/agentuplink/actions/workflows/http-load.yml)
and choose **Run workflow**. Select `throughput`, `rotation`, `latency`,
`capacity`, `sockets` or `all`. The capacity suite runs both pinned checks and the
group rotation test. A runner that misses the target fails the job and keeps
its reports. Compare the CPU allocation before extrapolating to another host.
The optional generator count applies to the capacity suite. The `sockets`
suite saves the digest comparison in `sha256.txt` and three pairs of
the transport experiment in `transport.txt`.
This builds release binaries on an isolated GitHub runner. The artifact
contains the selected reports only. Normal [demo CI](../.github/workflows/demo.yml) also
runs shorter checks against both HTTP versions and a pinned exit.
[The older soak harness](../scripts/m6-soak.py) tests echo and MCP separately.
