# Item 11 · HTTP interruptions in the renewal comparison

**Four of eight calls failed when the test origin had four connection
slots.** It dropped four sockets before recording a request. The four
other POSTs arrived exactly once and their replies verified. With the
normal 256 slots or with the cap removed, all eight verified.

This reproduces the fraction in the 8,000-call report. The direct failure
was TCP `ECONNRESET`, recorded as `CONNECTION_RESET`. There was no HTTP
response on those four sockets. The original `HTTP_STREAM_INTERRUPTED`
results still need attribution. The historical comparison commit contains neither
the command nor the per-run receipts.

## Local evidence

The [socket tests](../scripts/test-http-interruption-controls.cjs) at
`a9bee9ba` used Node 26.15.1 on macOS arm64 and the fixture from `d9e25628`.
They sent 32 synthetic calls over fresh HTTP/1.1 sockets on 127.0.0.1.
They connected the [Node caller](../scripts/http-load.cjs) directly to
the [origin](../scripts/http-load-origin.cjs), substituted local metrics
and omitted relay headers. No relay, exit, TLS or Redis ran.

Each concurrency case held the POST bodies until the server had accepted
or dropped every connection. This keeps an early response from freeing a
slot. Each accepted POST sent 64 KiB and requested 64 KiB plus the receipt.
Each row used a separate origin, with zero warm-up and zero added delay.

| Case | Attempts | TCP drops | Unique receipts | Origin finishes | Verified replies | Caller errors | Uncertain POSTs |
|---|---:|---:|---:|---:|---:|---|---:|
| 4 callers, cap 4 | 4 | 0 | 4 | 4 | 4 | None | 0 |
| 8 callers, cap 4 | 8 | 4 | 4 | 4 | 4 | 4 `CONNECTION_RESET` | 4 |
| 8 callers, default cap 256 | 8 | 0 | 8 | 8 | 8 | None | 0 |
| 8 callers, uncapped | 8 | 0 | 8 | 8 | 8 | None | 0 |
| Caller timer expired at the response head | 1 | 0 | 1 | 1 | 0 | `TIMEOUT` | 1 |
| Response one byte shorter than declared | 1 | 0 | 1 | 1 | 0 | `INCOMPLETE` | 1 |
| Last response byte changed | 1 | 0 | 1 | 1 | 0 | `INVALID_BODY` | 1 |
| Paused reader, 4 MiB GET | 1 | 0 | 1 | 1 | 1 | None | 0 |

There were zero duplicate receipts, rejected requests, aborted uploads or
early origin response closes. Each receipt produced one response head.
The caller stayed live at 29,999 ms of simulated time and timed out at
30,000 ms before reading the body. The paused reader resumed and verified
every byte after 63 service drain events. An origin finish means the server
handed off its writes. Only the caller can verify delivery.

The [offline checks](../scripts/test_http_load.py) at `811ebc4b` passed the
four-drop counts through the [driver](../scripts/http-load.py). It retained
`REQUEST_ERRORS` and four uncertain POSTs. With eight receipts and finishes
but only four complete replies, it also recorded `RECEIPT_MISMATCH`.
The driver rejects a short count without `INCOMPLETE_RUN`. These checks
used numbers only. No POST was retried.

An earlier direct check at `9fc1ca3f` sent eight 256-byte POSTs per case
with a 250 ms origin delay. Two waves of four at cap four verified 8/8.
One wave of eight at cap four verified 4/8 with four drops and four unique
receipts. One wave at the normal cap verified 8/8.

### Repeat the checks

Run from the repository root. Only the first command sends requests.

```sh
node --test --test-concurrency=1 --test-reporter=spec scripts/test-http-interruption-controls.cjs
node --test --test-concurrency=1 --test-reporter=spec --test-name-pattern='^closed plans and upload/download bounds$|^parallel generator mode is bounded to timed local HTTP/2 plans$|^preserves unknown execution' scripts/test-http-load.cjs
python3 -B -m unittest scripts.test_http_load_receipts \
  scripts.test_http_load.Plans.test_fixed_count_does_not_increase_the_concurrency_limit \
  scripts.test_http_load.Plans.test_origin_drops_and_unfinished_downloads_leave_different_receipts
```

The three commands passed 8, 3 and 21 tests respectively. Python was
3.14.5. Workspace formatting passed with `cargo --locked fmt --all -- --check`.
After incorporating `d7223d51`, the offline tests and formatting passed
again. The socket test and both ends of the fixture were unchanged.

## Identify the original fixture before interpreting 8,000

* **Node.** An 8,000-request local count plan accepted 128 callers and
  rejected 129. More require a timed HTTP/2 plan, an expanded profile and
  multiple generators. The local origin normally allows 256 connections.
  Its separate limit of 128 active requests returns HTTP 429. The four-slot
  cap was injected for this test. The origin sets 5 s for incoming headers
  and requests and 15 s for idle sockets. By default 24 consecutive errors stop
  new work, and fatal validation errors stop it immediately. Compare
  `attempted`, `ok`, `failed` and `peakInFlight` with the plan.
* **Rust fleet.** The [driver](../scripts/relay-fleet.py) runs separate
  many-exit and few-exit passes. The [caller](../crates/tunnel-test-harness/examples/relay_fleet/call.rs)
  plans rate × seconds per pass, with 256 workers by default and up to
  32 sharing an initial HTTP/2 connection to the relay. Its 30 s timeout
  starts after waiting for the scheduled slot. It reads a refusal to the
  end and counts that separately from a timeout. A success requires 200,
  the requested length and the correct upload count in the first eight
  bytes. Its [Rust origin](../crates/tunnel-test-harness/examples/relay_fleet/origin.rs)
  has a 5 s request-header timer and no matching Node connection cap.

The fleet example, Node caller and Node origin are identical at `6f9701ef`,
`2f8b6855`, `9fc1ca3f`, `d9e25628` and `d7223d51`. Comparing `2f8b6855` to
its second parent `6f9701ef` isolates shared renewals. The older run's actual
revision is unconfirmed. At `4565a9eb`, the parent of the initial change,
the fleet caller still used POST for an empty upload and discarded the
connection after a fully read refusal. Pin method and reuse when comparing.

## Staged relay smoke

**The four-slot cap also produced four real HTTP 502 responses with code
`HTTP_STREAM_INTERRUPTED`.** The origin counted four dropped connections.
At the normal limit all eight POSTs verified. This establishes one way to
produce the symptom without shared renewals. It does not identify the
cause of the historical 8,000-call results.

The [opt-in driver](../scripts/http-interruption-smoke.py) at `0967e697`
extends the `387a9da2` controls. One 15.1 s run on macOS arm64 used the
staged debug relay from `541b9080` and exit from `9dd7940a` (reported
checked at `0a890a3e`). Both SHA-256 hashes matched the supplied manifest
before and after. These are exploratory builds from different revisions.

One disposable TLS Redis, one relay and two exits ran on loopback. The
Node 26.15.1 caller targeted exit A using fresh HTTPS connections, the
normal device WebSocket path and a local HTTP origin. Each POST uploaded
64 KiB and requested 64 KiB plus a receipt. The origin delayed replies by
1,900 ms. Both comparison waves peaked at eight, with no warm-up or replay.

| Case | Attempts | Verified | Origin drops | Unique receipts | Finishes | 502 dispatched | 502 unknown | Uncertain POSTs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Cap 4 | 8 | 4 | 4 | 4 | 4 | 3 | 1 | 4 |
| Default 256 | 8 | 8 | 0 | 8 | 8 | 0 | 0 | 0 |
| Deliberate close after receipt, cap 256 | 1 | 0 | 0 | 1 | 0 | 1 | 0 | 1 |

All 17 attempts reconcile to 12 verified bodies and five uncertain POSTs.
No origin recorded duplicates, invalid requests, aborted uploads or
rejections. The cap-four wave took 2,961 ms and the normal wave took
2,097 ms. The caller classified the four cap failures as three
`HTTP_INTERRUPTED_AFTER_DISPATCH` and one `HTTP_STREAM_INTERRUPTED`.
The exit recorded handler dispatch for all four. Dispatch alone cannot
prove an origin receipt. The caller lacked dispatch detail for one failure.

The four short unfinished owner streams each reset with `4004`
(`ADAPTER_FAILURE`) in under a second. Three had one confirmation and
one had two. The exit logged one confirmation for each. The separate
control closed the origin 1,500 ms after the upload ended, before the
response head. That stream recorded three challenges and three confirmations
at the owner, and three confirmations at the exit. Its one receipt and
zero finishes show why an interrupted POST must retain an uncertain outcome.
Across the five failures the owner recorded zero writer parks, zero response
bytes delivered and no authorization failure. Sessions, epochs and
rotation and recovery counts were unchanged. These are aggregate counts.
The failure-only traces do not count renewals on every successful stream.

All 49 children were reaped and a separate PID check found none remaining.
The original wrapper printed the session comparison and summarized traces
independently. It did not enforce the joins below. The recorded caller
flag for each failing wave was `REQUEST_ERRORS`. Applying the load driver's
receipt rule to the deliberate close adds `RECEIPT_MISMATCH`, since that
one upload arrived but no reply verified. This is a derived result. The
table above and the original trace totals remain historical evidence.

## Offline smoke checks

At `4ebb6fbf`, Python 3.14.5 and Node 26.15.1 on macOS 27.0 arm64 passed
14 [wrapper tests](../scripts/test_http_interruption_smoke.py), three
socket-free Node tests and 21 existing receipt and planning tests. These
commands use synthetic records and simulated children only.

```sh
python3 -I -B scripts/test_http_interruption_smoke.py
node --check scripts/test-http-interruption-controls.cjs
node --test --test-isolation=none --test-reporter=spec --test-name-pattern='^offline smoke ' scripts/test-http-interruption-controls.cjs
python3 -B -m unittest scripts.test_http_load_receipts \
  scripts.test_http_load.Plans.test_fixed_count_does_not_increase_the_concurrency_limit \
  scripts.test_http_load.Plans.test_origin_drops_and_unfinished_downloads_leave_different_receipts
```

Reordering exit lines preserved the correct matches. Swapping a cap stream
ID with the witness failed both checks. The tests also rejected a mismatched
request END within one wave, missing or repeated phases, `INCOMPLETE_RUN`,
a changed session between waves, repeated POSTs and extra HTTP openings.
Simulated startup and cleanup exceptions still reached all registered
children. A failed kill and a wait timeout left the other children eligible
for cleanup within the same deadline. No live stack ran for this revision.

### Pump joins and delayed diagnostics

On `ceac8b48` a synthetic stream 17 passed with either pump result set to
`None` or its outbound field missing. The same fixture failed if only the
final exchange record had yet to arrive. Injecting termination at the
first fallback kill reached one of three children and skipped all waits.

The [driver](../scripts/http-interruption-smoke.py) at `7a53f6dd` passed
25 wrapper tests, the same three offline Node checks and 21 receipt and
planning tests with the commands above. All 49 passed again on `df8b6240`
after merging `1da52f95`. These checks used the same Python and Node
versions as the previous offline run.

* The [relay](../crates/tunnel-relay/src/http/forward.rs) converts a failed
  task join to `None`. Both directions must report a recognized
  [pump outcome](../crates/tunnel-http-bridge/src/carrier.rs) inside
  `Some(...)`. A completed pump can report a closed carrier. Missing,
  failed, malformed or directionally invalid results rejected the entire
  wave, leaving no streams marked verified.
* A virtual clock delayed only stream 17's final exchange by five seconds.
  The fixture accepted it after three simulated caller launches, 8 + 8 + 1
  attempts. A changed session, duplicate trace, permanent gap or late
  arrival failed. Partial progress on three of four cap exchanges did
  not extend the deadline. Splitting the final line across reads retained
  the byte limit.
* Simulated termination during the first kill or wait propagated after
  all three child handles received a wait. A simulated pending SIGTERM
  was delivered when the prior signal mask was restored. These failure paths
  used simulated children, with no live services or network sockets.

### Witness response ordering and caller deadline

On `3a320c19` a 502 could pass if the deliberate origin close happened
during shutdown. The final close flag did not establish its order relative
to the caller's response headers. Two four-second supervisor reads also
let stream 17's exchange pass 13 seconds after caller completion.

At `f517c361`, including `1da52f95`, all 62 offline checks passed on
macOS 27.0 arm64 with Node 26.15.1 and Python 3.14.5. Run the
[offline commands](#offline-smoke-checks) above plus the two commands
below for 33 wrapper tests, seven Node tests, 22 receipt, planning and
supervisor tests, and the JavaScript syntax checks.

```sh
node --check scripts/http-load-origin.cjs
python3 -B -m unittest scripts.test_http_load.Plans.test_supervisor_status_counters_are_validated_before_subtraction
```

The [Node tests](../scripts/test-http-interruption-controls.cjs) feed
in-memory byte streams through both HTTP parsers, the real upload validator
and the caller's error classifier. The last upload byte arrives at 616 ms
on a virtual clock. The deliberate close is due 1,500 ms later. Each
simulated 502 carries `HTTP_STREAM_INTERRUPTED` with execution `dispatched`.

| Order of events in the witness | Injected at response headers | Final injection flag | Decision |
|---|---|---|---|
| Headers at 1,715 ms, shutdown at 1,716 ms, close during drain by 2,118 ms | No | Yes | Reject |
| Headers at 2,115 ms, close before the body at 2,117 ms | No | Yes | Reject |
| Deliberate close first, then headers in the same 2,116 ms tick | Yes | Yes | Accept |
| Peer closed the origin before the timer fired | No | No | Reject |

Passing each Node witness through the Python driver with synthetic cap
and normal waves accepted only the third row. That simulated comparison
reconciled 17 attempts, 12 verified replies, 13 receipts, four drops, five
uncertain POSTs and five joined streams. Each phase launched once. The
earlier live smoke did not capture this order at the caller.

The six seconds start when the caller returns. When each exit needed four
seconds, the second read timed out after two seconds. When each needed
two seconds, an exchange at five seconds and two 250 ms rechecks passed at
5.5 seconds. Validation, an exchange or a session check completing exactly
at expiry failed. A late verification left the stream uncredited.

## Next bounded control

**Await an explicit smoke slot.** Use one isolated loopback stack and the
driver at `f517c361`. Set `BIN_DIR` to the staged `renewal-smoke-541b`
directory and `NODE_BINARY` to the absolute Node 26.15.1 executable. A
read-only check matched both files and `manifest.sha256` with these pins.

| File | Build | SHA-256 |
|---|---|---|
| `tunnel-relay` | `541b9080` debug | `0d8686cdb624cdfee319a4f4f74945851b42f13aefdac91bcca66cac91e66de0` |
| `tunnel-exit-node` | `9dd7940a` | `360ae3f7d4812556ba5b12608d7cec627ec11d2921e0882f5f61edae600f477f` |

```sh
python3 -I -B scripts/http-interruption-smoke.py "$BIN_DIR" "$NODE_BINARY"
```

The driver checks both pins before and after the run. It creates disposable
TLS Redis, one relay and two WebSocket exits. Credentials stay local and
the Node caller reads its configuration from stdin. Keep shared renewals
off. Run the three rows of the historical table once in order, on exit A,
with fresh HTTPS, 64 KiB each way plus the receipt, a 1,900 ms origin delay
and no warm-up. Exit B has an idle origin to catch any stray connection.

* Require one complete result per wave. Check the plan, peak, intervals,
  path timing counts, verified bodies, fresh connections, ordinary HTTP
  OPENs, errors and uncertain POSTs. The cap-four comparison pins even
  the observed three dispatched and one unknown public errors. A different
  split stops the comparison. Never repeat a POST to obtain a matching run.
* Check the caller's phase and index before sending. Match complete upload
  indexes to successful caller indexes and reconcile both origin ledgers.
  The only exception is the single witness, which closes 1,500 ms after
  upload and requires one receipt, one close before headers and zero finishes.
  Require `injectedAtHead` to be true when Node parses the witness response
  headers. A later close during body delivery or shutdown fails the check.
  The exact reconciled flags are `REQUEST_ERRORS` for the cap, none at
  the default limit and `REQUEST_ERRORS` plus `RECEIPT_MISMATCH` for the witness.
* Check both session IDs, epochs, rotation and recovery counts before and
  after each wave. Separate daemon logs by process. Join each failed owner,
  ingress exchange, pump pair and exit A record once by stream in the same
  session and wave. With no earlier stream calls, the [pinned actor](../crates/tunnel-relay/src/actor.rs)
  allocates streams 1–8, 9–16 and 17. The witness requires a request END
  and at least two confirmations at the exit, including a renewal. Reject
  failed pump joins, duplicate, stale or wrong-exit records and late failures.
* The relay can spend five seconds closing a stream before it logs the
  exchange. Start one six-second deadline at caller return, before result
  validation or either exit status read. Limit each read to the smaller
  of five seconds and the remaining budget. Poll only missing evidence,
  retaining a 1 MiB limit per daemon across reads. Recheck both sessions
  after waiting. Finish all checks strictly before expiry. Never relaunch
  the caller to complete a trace.
* The public error has no stream ID. Compare the four cap executions by
  wave and keep the exit's dispatch evidence separate. Stream order cannot
  identify which caller lacked dispatch detail. Only the one-call witness
  unambiguously associates its failed stream with a specific receipt.

Each one-wave caller has 50 s for its 30 s request deadline, metrics,
startup and drain. The work alarm covers 300 s and the synthetic token
lasts 360 s. Each child PID is registered at spawn. Stack shutdown has
12 s, then all surviving children share a 5 s fallback budget even if
shutdown throws. Defer termination through those kills and waits, then
restore the previous signal mask. Only this run's temporary directory
is removed.

**Keep the 8,000-call comparison on hold.** At width 128 and 1.9 s per
reply, 63 waves need at least 119.7 s before connection and transfer time.
The old 65 s caller limit and 90 s token were both too short. This smoke
driver is fixed at 8 + 8 + 1. For a separately authorized larger run,
review the [count driver](../scripts/http-load.py) with zero warm-up,
its 750 s child timeout and a fresh 780 s token per step. Check the
remaining token lifetime after setup and retain a margin for drain. No
large run or historical attribution follows from this timing calculation.

Record relay admission separately from origin drops, caller deadlines and
renewals. At `541b9080` and `1da52f95` the [standard limits](../crates/tunnel-relay/src/config.rs)
allow 64 active streams per device and up to 32 waiting calls per exit
for one second. At width 128 with 1.9 s replies, admission refusals could
make the [Node caller](../scripts/http-load.cjs) stop scheduling after
24 consecutive errors. The historical limits and error sequence remain unknown.

## What remains for a quiet relay run

The [default exit proxy](../crates/tunnel-exit-node/src/http_proxy.rs)
can fail before a response head. The [device bridge](../crates/tunnel-http-bridge/src/device.rs)
can then emit `HTTP_STREAM_INTERRUPTED` after handler dispatch, even if the
origin never accepted a request. A [bare non-cancellation reset](../crates/tunnel-http-bridge/src/carrier.rs)
also yields that code with execution `unknown`. The Node caller labels a
502 with `dispatched` as `HTTP_INTERRUPTED_AFTER_DISPATCH` and retains
`HTTP_STREAM_INTERRUPTED` for `unknown`. For that same interruption code,
503 with `not_dispatched` maps to `NOT_DISPATCHED`. Keep the HTTP status,
code and execution together. The [gateway](../crates/tunnel-http-bridge/src/status.rs)
maps an upstream deadline to 504 `HTTP_DEADLINE_EXCEEDED`. The caller's
own timer records `TIMEOUT`.

1. Recover the original fixture, versions, method, sizes, delay, rate,
   concurrency, origin limits and aggregate errors. Keep raw logs private.
2. On an isolated loopback stack, start with `9fc1ca3f`. Compare the same
   short controls on `6f9701ef` and `2f8b6855` and check `d7223d51` as well.
   Keep width, limits and caller deadline fixed while holding some requests
   through a confirmed refresh. Use dedicated Redis and no automatic replay.
3. With `AGENT_TUNNEL_HTTP_EXCHANGE_LOG=1` on the exit and relay, correlate
   failed exchanges by stream within each session. Compare challenges,
   confirmations, authorization failure, reset reason, writer parks and
   delivered bytes with origin receipts and caller completion. The usual
   two-second HTTP grant starts refreshing after 500–900 ms. At `2f8b6855`
   only streams with a prior grant use grouped renewals. A failure before
   the first renewal cannot establish a failure in that grouped read.

The revision-matched comparison, strict Clippy and Rust suites remain
deferred under the build hold. No production behavior or renewal default
changed.
