# Shared mesh qualification

`mesh-test-support` provides a small runner contract for deterministic
functional cases that need to be compared across consumers. Implement the
concrete cache, coordination or peer adapter in the consumer's test target and
implement `mesh_test_support::qualification::Scenario` there. The support crate
has no dependency on those product crates, so using the fixture helpers does
not create a production dependency cycle.

Each scenario declares a name, fixture requirements, a wall-clock limit and
its load unit. The runner calls setup, run, correctness checks and teardown in
order. Teardown runs after a returned setup, run or check failure and after
partial setup. A scenario receives a deadline and should check its remaining
time before starting work. The parent process enforces the hard timeout so it
can terminate and reap an adapter that blocks synchronously.

Required fixtures that are unavailable produce a failed record and a nonzero
qualification result. Optional fixtures can be reported as unavailable or
skipped without pretending that their coverage ran. A requested case with a
missing required fixture fails; suites do not silently pass from narrower
coverage.

## Run locally

Install Rust 1.95.0, then run these from the repository root. The target
directory is dedicated to this helper in this worktree.

```sh
cargo +1.95.0 test --locked --manifest-path crates/mesh-test-support/Cargo.toml \
  --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py --case fast \
  --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py --suite --with-socket --seed 741 \
  --target-dir target/mesh-qualification \
  --output /tmp/mesh-qualification.jsonl
```

The fast case runs a seeded synthetic workload. The optional socket case sends
one seeded echo through a real TCP listener on loopback. It needs no Redis,
privileges or external service. `--suite` always records the socket case; when
`--with-socket` is absent, it marks that case skipped with the reason. When it
is requested, failure to provide loopback coverage fails the run.

The smoke command used in CI also injects a correctness failure and stalls a
scenario until the process supervisor times it out:

```sh
python3 -I -B scripts/mesh-qualify.py --smoke \
  --target-dir target/mesh-qualification \
  --output /tmp/mesh-qualification.jsonl
```

The failure probe completes scenario teardown, checks that the socket can be
rebound, checks the scenario scratch directory is gone and observes the child
exit. The timeout probe kills and reaps the direct scenario child, confirms its
loopback port can be rebound, and removes the supervisor-owned temporary root.
Both probes have failed scenario verdicts by design; the command succeeds only
when it observes those failures and all cleanup checks pass. No command starts
an unowned descendant process. Consumer scenarios run in a supervised process
group so the parent can stop their owned child fixtures on timeout.

## Shared cache pressure qualification

The consumer test at
crates/mesh-cache/tests/pressure_qualification.rs runs production MemoryStore,
DiskStore and TierBudget instances through this runner. It checks memory and
disk byte limits, entry limits and combined limits; two independent stores
share each memory budget, and two disk stores race to reserve one shared
budget. Disk cases hold pinned readers while admission and eviction compete,
use an atomic synthetic free-space probe, cancel a staged write, force the
atomic promotion to fail, and reopen a store with one committed record and an
abandoned stage file. The same concurrent offer is repeated with room for both
writes as the unconstrained control. A refused admission under pressure and no
refusals in the control are required for a pass.

Run the focused case with Rust 1.95.0.

    cargo +1.95.0 test --locked -p meshmallow-cache --all-features \
      --test pressure_qualification -- \
      --exact shared_memory_and_disk_pressure_emits_a_reproducible_report --nocapture

The report uses the runner's ScenarioRecord evidence field for admission
totals, charged byte and entry peaks, pending headroom bytes and reservation
count, free-space observations and refusal events, and freed occupancy. Its
accounting is the application's TierBudget reservations; it does not measure
process RSS. Both fixtures are local and synthetic. The runner records scenario
scratch cleanup in its usual cleanup fields.

At `c23103ec` on macOS arm64, Rust 1.95.0 passed 65 crate and doc tests
and strict all-feature all-target Clippy. Ten additional focused runs
each passed all 42 checks and removed their scratch directory. Each run
admitted six of nine memory offers and 13 of 19 disk offers. The
unconstrained control admitted both writes. The peak memory charge was
32 bytes and two entries. The peak disk charge was 181 bytes and two
entries, with 176 pending headroom bytes and two reservations. The
probe observed the configured 128-byte floor and refused the intended
offer once. Cancellation, failed promotion and reopening released every
reservation and left zero partial stage files. Lean checked five
theorems and Kani verified two harnesses with five reached covers.

## Durable Redis restart qualification

`mesh-coordination` implements the `redis-restart` case through the same
`mesh_test_support::qualification::Scenario` and JSONL report contract. Build
its consumer example, then give the resulting binary to the shared supervisor:

```sh
cargo +1.100.1 build --locked \
  --manifest-path crates/mesh-coordination/Cargo.toml \
  --features redis \
  --example redis_restart_qualification \
  --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py \
  --case redis-restart \
  --case-timeout-seconds 45 \
  --binary target/mesh-qualification/debug/examples/redis_restart_qualification \
  --crate-feature redis \
  --seed 741 \
  --rust-toolchain 1.100.1 \
  --target-dir target/mesh-qualification \
  --output /tmp/mesh-redis-restart.jsonl
```

The scenario requires `redis-server` on `PATH` and a POSIX host. It starts an
AOF-enabled Redis primary on loopback with `appendfsync always`, records the
active lease, result and holder advertisement through public coordination
APIs, kills and restarts that exact process with the same data directory, then
reconnects three independent backend clients. It checks the changed Redis
process identity, preserved owner/generation and payload, and decreased TTLs
before allowing a new publication. It observes result expiry separately from
lease expiry, then requires a higher generation. A test proxy holds a reply to
a write that Redis already applied before restart; the reply is delivered only
after successor work is published, which must remain intact.

The lost-history control starts a separate empty AOF Redis instance with the
same synthetic key. It observes that the captured active owner and result are
missing, then stops before `acquire`, `publish` or any other mutation on that
control instance. It does not clear or restore the primary. Observation fields
are recorded under `environment` keys prefixed with `observation.`; these
include process IDs/run IDs, outage and reconnect latency, generations and
before/after TTLs. The supervisor runs the scenario in its own process group
and checks any recorded fixture ports if it must time out the process.

The backend has no public durable-generation checkpoint or rollback detector.
This case proves safe stop when the scenario's captured active owner is absent;
it does not claim detection of every possible rollback after that external
checkpoint is lost.

For an explicitly failing one-off case, pass `--expect-failure` with
`--case`. The command succeeds only when the scenario record is failed, the
child exits nonzero as expected, and the runner still verifies cleanup. This
lets a consumer report an intentionally detected defect without turning the
qualification command into a false green.

### Local Redis restart evidence

At `c8896e28458ee6211c1bc0a64e401943fbaca01a`, Redis 8.10.3 and Rust 1.95.0 passed
all 23 checks on macOS arm64. The AOF Redis restart took
12 ms. Three separately connected clients recovered
the outstanding generation-one holder and publication. Its lease TTL
decreased from 19995 ms to
19959 ms. After expiry the new holder took
generation two, and the old holder's mutations were refused.
The held pre-restart reply arrived after successor publication. The
observer's final read still returned the successor's work. The empty
history control stopped before any mutation. Both Redis processes and
the reply proxy were reaped, both ports were reusable, and the
supervisor and scenario scratch directories were removed.

Strict all-target Clippy, six real Redis coordination companion tests
and the four portable qualification and supervision smoke cases passed.

### Managed Redis Owner restart

At `28b001eafbaf3f9b110d008f0ef9f3b1fc26a849`, the same scenario passed all
23 checks through `RedisBackend::with_managed_owner` with Redis 8.10.3 and Rust
1.95.0 on macOS arm64. AOF recovery took 15 ms and three independent
clients reconnected. The lease advanced from generation one to two after
expiry. The old owner was fenced and its held reply arrived after the
successor published. The observer still read the successor's result. The
empty-history control stopped with zero writes. All eight teardown checks
passed, including both process reaps, both port rebinds and the proxy join.

The six companion tests passed against disposable Redis. The Rust suite
also exercised a refused authority change before mutation, an uncertain
acquire without replay, the original deadline across `NOSCRIPT` fallback,
100 simultaneous managed acquire callers and isolated namespace counters.
Strict all-target Clippy, four coordination Lean theorems, two Kani
harnesses and ten reached covers passed.

## Redis outage qualification

`crates/mesh-cache-distributed/tests/redis_outage_qualification.rs` adds the
consumer-side #355 scenario to the same runner. Its loopback RESP fixture
records a refused dial, holds one connected read silent, and commits an
`INCR` before dropping its reply. Eight safe readers contend against the
configured owner and shared queues; the report includes attempt and dial caps,
outcomes against original deadlines, queue peaks and gauges after recovery,
elapsed recovery and cleanup, and whether the fixture port can be rebound. A later GET
must observe the single committed increment. A verified local cache hit is
allowed without a lease lookup; after a cold miss, a committed-but-unknown
lease acquire that returns no reply must fail before origin access or fenced
publication.

Run the scenario from the repository root with the pinned toolchain:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.100.1 --version)" \
cargo +1.100.1 test --locked -p mesh-cache-distributed \
  --features coordination --test redis_outage_qualification -- \
  --exact redis_owner_outage_qualification_reports_bounded_recovery --nocapture
```

The focused companion suites retain the existing refusal, silence, deadline,
overload, dropped-INCR and fenced-cache controls:

```sh
cargo +1.100.1 test --locked -p redis-transport --test connect --test owner
cargo +1.100.1 test --locked -p mesh-cache-distributed --features coordination --test engine
```

For the Redis coordination adapter's existing committed-acquire/lost-reply
control, run its ignored loopback Redis test when `redis-server` is installed:

```sh
cargo +1.100.1 test --locked -p mesh-coordination --features redis --test redis -- \
  --ignored dropped_redis_reply_reports_unknown_without_replaying_the_acquire
```

On macOS arm64 with Rust 1.95.0, `9668c5710d3f8a9fa92e38505a2343703a19d052` passed
the 11-check outage scenario, strict Clippy and 77 all-feature crate
checks. The preceding candidate with the same outage scenario passed
12 additional repetitions. The refused dial left the caller's command
unsent and used its original 150 ms deadline. Eight callers joined,
six were refused before dispatch, and three safe read attempts stayed
below the bound of four. The configured active and queued peaks were
both 2 of 2 and queued bytes peaked at 50 of 1,024. The counter mutation
committed once, the caller saw an unknown outcome, and a later GET
returned one. After recovery all four gauges were zero and the
fixture listener's port could be reused. The authority control permitted
the verified local hit and performed no origin read or fenced publish
after the unknown acquire.

All 22 Redis owner and connection companion tests passed. Redis 8.10.3
also passed the five opt-in cache checks and the committed-acquire
control. Its observer recovered generation one after the acquire reply
was dropped. These are the bounded-deadline, safe-retry and overload
conditions from [#329](https://github.com/andymac4182/agentuplink/issues/329),
[#331](https://github.com/andymac4182/agentuplink/issues/331) and
[#333](https://github.com/andymac4182/agentuplink/issues/333).

## JSONL report contract

Each output line is one scenario record with schema version `1`:

| Field | Meaning |
| --- | --- |
| `scenario`, `seed`, `revision`, `toolchain`, `features` | Identity and reproducibility inputs |
| `environment` | Operating system, architecture, CI marker, and optional namespaced scenario observations |
| `evidence` | Scenario-defined replay evidence, bounded to 16 fields, 8 KiB per value and 16 KiB total |
| `fixtures` | Each requirement, whether it is required, its availability and any reason |
| `load` | Offered and completed work, concurrency and elapsed milliseconds |
| `units`, `timeout_ms` | Meaning of one load and count, plus the scenario's declared time limit |
| `success_count`, `failure_count`, `verdict` | Correctness totals and `passed`, `failed` or `skipped` |
| `failure` | Useful failure text, or `null` on pass and skip |
| `phases_ms` | Setup, run, check and teardown durations |
| `cleanup` | Teardown completion, scratch removal and scenario-specific probes |
| `execution` | Parent-supervisor status added by the script, including timeout and child exit |

The Rust library emits one compact JSON object per scenario. The Python
supervisor appends its process and timeout evidence using the same fields for
its own timeout record. `--output` writes the records to a JSONL file, and the
same lines are printed to standard output.

The `Scenario::evidence` hook is read after teardown, including when a
scenario failed during setup, run or check. Evidence keys are short ASCII
identifiers; the runner rejects evidence that exceeds its field or byte bounds
and reports that as a scenario failure. Consumers can use this field for
replayable schedules and minimized witnesses while the standard `failure`
field continues to describe why a scenario failed.


This check is functional and portable. It does not set performance limits or
replace the host-specific relay comparisons in
[`relay-mesh-http.md`](relay-mesh-http.md#how-it-was-measured).

## Bounded workload measurements

See the [matched cache, coordination and hedge results](mesh-measurements.md)
for commands, per-window variation and raw samples. The
[abrupt peer loss case](mesh-measurements.md#abrupt-peer-loss) also records
the transfer, checkout and recovery observations for ten process failures.

`mesh_test_support::measurement` adds a dependency-free collector for
end-to-end measurements. Keep the concrete peer, cache and coordination
workloads in their examples or test targets. Each workload supplies one
`LogicalOperation` after its final response is fully validated. Its latency
starts at logical submission and ends at verified completion; queue delay is a
separate optional sample. Duplicate logical IDs are rejected, retries remain
attempts, and useful bytes are credited once per verified operation. Attempted
wire-byte totals are `null` unless the workload accounts for every operation.
Start the collector before warmup. Its submission window begins after warmup,
while `remaining()` and the run deadline include warmup and drain. The collector
records whether the workload returned before the deadline; run adapters inside
the existing `qualification::Scenario` supervisor when a blocked call needs
hard process termination.

The collector retains at most 100,000 operations and 128 attempts per
operation. A plan's wall-clock timeout is capped at one hour. Plans record the
load model, warmup, measurement window, wall-clock timeout, operation and
payload caps, connection count and reuse, impairment, resource limits, fixture
controls, sample floor, seed and revision. Matched
comparisons require equal seeds, fixtures, environment and common load
conditions. They allow the named `fixture_control` values to differ and report
per-repeat ranges and paired deltas.

Latency quantiles use nearest rank and nanoseconds. `p50_ns`, `p95_ns`,
`p99_ns` and `worst_ns` are `null` unless at least the configured minimum
number of verified samples exists. The `status` field is `empty`,
`insufficient` or `sufficient`, so a sparse tail cannot look like a measured
zero. Raw sorted latency and queue-delay samples are included in each JSONL
measurement record.

Run the bounded memory fixture with Rust 1.95.0. It alternates baseline and
candidate order across three repeats, uses the same 64-byte payload and
two-worker closed-loop load, and changes only the fixture's response delay.
Operation ID 0 exercises a corrupt response and a stale warmup response before
a verified retry. The fixture is in-memory; its wire-byte accounting is reported
as unavailable rather than inferred from payload size. It records zero
connections and no connection reuse.

```sh
revision=$(git rev-parse HEAD)
cargo +1.95.0 test --locked --manifest-path crates/mesh-test-support/Cargo.toml \
  --target-dir target/mesh-qualification --jobs 1
cargo +1.95.0 clippy --locked --manifest-path crates/mesh-test-support/Cargo.toml \
  --all-targets --target-dir target/mesh-qualification --jobs 1 -- -D warnings
cargo +1.95.0 run --locked --manifest-path crates/mesh-test-support/Cargo.toml \
  --target-dir target/mesh-qualification --jobs 1 --example mesh_measure -- \
  --revision "$revision" --seed 741 --rounds 3 --operations 64 \
  --payload-bytes 64 --concurrency 2 --warmup-ms 5 --duration-ms 1000 \
  --timeout-ms 30000 --minimum-samples 16 --baseline-delay-ms 0 \
  --candidate-delay-ms 2 --output /tmp/mesh-measurement.jsonl
```

The file contains six measurement records plus a `matched_comparison` JSONL
record. Inspect the raw latency arrays, response/retry counters and paired
throughput/latency ranges before drawing a performance conclusion. This
synthetic case validates the measurement contract; it is not a host-specific
peer, cache or coordination baseline. The real peer call reporting hook below
records the existing `mesh_bench` call path.

## Real peer call reporting

The `mesh_bench` client has an opt-in reporting hook for the existing closed-loop
`call` workload. Add `--measure 1` to the client options. It records calls
submitted in the measurement window from the same `Instant` values used by the
benchmark's current latency path. A call counts as useful work only after the
existing response readback verifies the requested output length. The record
counts configured input plus verified response payload bytes; the benchmark's
envelope and protocol bytes aren't included. Attempted wire bytes stay `null`
because the workload does not account for protocol bytes. A reply whose
readback length differs from the requested output is recorded as a corrupt
response and receives no useful-byte credit.

Each measured `call` load retains its existing JSON fields and adds a nested
`measurement` record. Supply `match`, `variant`, `repeat` and optionally
`min-samples` as comma-separated phase options. Two variants with the same
`match` ID are compared when both appear in one client run. Use `baseline` and
`candidate` as the variant names. Their common conditions must match, while the
recorded `head` and `wait` fixture controls
may differ. The last phase row includes `matched_comparisons` and any
`matched_comparison_errors` without adding output lines to the benchmark
harness. Measurement reporting is capped at 100,000 logical calls and 4,096
configured callers. Each measured call is bounded to 60 seconds, with five
additional seconds in the collector's total drain budget. Open-loop
`rate` phases, bulk, echo, transfer, cache and coordination workloads do not
use this hook yet.

With `mesh_bench` built and an existing disposable peer and certificate
directory configured, run the counterbalanced pair in one client process:

```sh
revision=$(git rev-parse HEAD)
"$MESH_BENCH" client --mode h3 --certs "$CERTS" --node 0 --peer "$PEER" \
  --revision "$revision" --toolchain "$(rustc --version)" --seed 0 --measure 1 \
  --phase "call,c=64,dur=6,warm=1500,min-samples=100,match=peer-call-c64,variant=baseline,repeat=0" \
  --phase "call,c=64,dur=6,warm=1500,head=envelope,wait=0,min-samples=100,match=peer-call-c64,variant=candidate,repeat=0" \
  --phase "call,c=64,dur=6,warm=1500,head=envelope,wait=0,min-samples=100,match=peer-call-c64,variant=candidate,repeat=1" \
  --phase "call,c=64,dur=6,warm=1500,min-samples=100,match=peer-call-c64,variant=baseline,repeat=1"
```

The stdout rows remain one JSON object per phase, so the existing harness can
continue validating them. The nested records describe the calls submitted in
each measurement window; `matched_comparisons` appears on the final phase row.
## Pinned peer wire compatibility

`scripts/mesh-compat-qualify.py` is an opt-in process-level scenario for
`tunnel-transport`'s `peer_compat_fixture` example. It never builds a binary.
Build the example independently from the baseline and candidate source trees,
embedding the full revision, toolchain string and enabled crate features at
compile time. Keep each resulting executable. A single worktree can build both
pins in sequence with its existing target directory.

```sh
MESH_COMPAT_BUILD_REVISION="$(git rev-parse HEAD)" \
MESH_COMPAT_BUILD_TOOLCHAIN="$(rustc +1.100.1 --version)" \
cargo +1.100.1 build --locked -p tunnel-transport --features peer-compat-fixture \
  --example peer_compat_fixture --target-dir target/mesh-compat-baseline
```

Run that command once in each pinned source tree, using a different target
directory and the exact source revision being recorded. The example reports
its selected crate features through `cfg!` and the supplied build toolchain and
revision through `--describe`. Compute each executable's SHA-256 with
`shasum -a 256`, then run:

```sh
python3 -I -B scripts/mesh-compat-qualify.py \
  --baseline-bin /absolute/path/baseline/peer_compat_fixture \
  --baseline-revision BASELINE_COMMIT --baseline-sha256 BASELINE_BINARY_SHA256 \
  --candidate-bin /absolute/path/candidate/peer_compat_fixture \
  --candidate-revision CANDIDATE_COMMIT --candidate-sha256 CANDIDATE_BINARY_SHA256 \
  --seed 741 --output /tmp/mesh-peer-compatibility.jsonl
```

The supervisor checks both executable hashes and embedded revisions before it
opens sockets, and rejects identical binaries or revisions. A baseline without
the fixture CLI, or with a different fixture protocol, produces a failed JSONL
record and starts no endpoint. There is no implicit rebuild, version label
substitution, or “mixed” result from two invocations of one binary.

The fixture generates synthetic ML-DSA peer certificates in its temporary
directory. Both processes authenticate the certificate chain and the other
endpoint's SPKI pin. The matrix uses a 96 KiB deterministic echo in both
directions, baseline-to-baseline and candidate-to-candidate controls, and
separate chunk and stream-timeout limits, with each sender chunk bound at or
below its peer's receive bound. Both peers enable HTTP/3, `http2-plain` and
`http1-plain`. The baseline also enables `http1`, and the candidate also enables
`http2`. The matrix exercises all three common carriers in both directions
and checks the two one-sided carriers against their own versions. A candidate-only carrier request to the
baseline server is made with one selected carrier and no fallback. That request
targets a counted mutation; the before/after handler count must stay unchanged.
Positive same-version mutation controls must each return and retain a count of
one.

The replacement witness admits a read-only echo on the baseline process,
starts its planned drain, then starts the candidate on the same loopback port
and returns the port to the baseline. A second run repeats the transition with
a counted mutation. The baseline's final drain record must show exactly one
accepted mutation. The replacement and rolled-back processes must report
zero. The report includes each call's elapsed time, both endpoint limits, selected
carrier, process exit status, process reaping, socket rebind and temporary
directory cleanup.

This is wire-fixture evidence. It does not enable mixed-version relay
deployments or certify owner routing. The following combinations remain
uncovered and must be reported as such:

- Multi-carrier negotiation across the rolling pair. Each call pins one
  carrier so the report can attribute the observed outcome.
- Redis membership, owner fencing, authorization refresh, protocol-feature
  negotiation, rotation markers, public HTTP/9P streams, or recovery of
  application-side effects across relay replacement.
- Durable application mutation reconciliation when the process or Redis
  owner fails before the result reaches the caller. The fixture uses one
  planned transport drain and in-process counters.
- Historical baseline source trees that predate `peer_compat_fixture`. They
  fail closed until a fixture-compatible build or an audited measurement-only
  overlay exists.

### Local mixed-build result

The original run used local fixture commits. For publicly reachable pins,
see the [published matrix](#published-mixed-version-matrix).

On macOS arm64 with Rust 1.100.1, independently compiled
`peer-compat-fixture` builds passed all 25 checks for seed 741. Both mixed
directions passed byte-exact 96 KiB echoes over HTTP/3, HTTP/2 with inner
TLS, and HTTP/1.1 WebSocket with inner TLS. The same-version controls
exercised TLS HTTP/1.1 and TLS HTTP/2. The one-sided TLS HTTP/2 attempt
was refused before the baseline mutation counter advanced.

| Endpoint | Fixture build revision | Executable SHA-256 |
| --- | --- | --- |
| Baseline | `fb03b38948a7d1ca0aefcca7847110eed0b7d936` | `016d9d073db123110cb23321f88ff4fd5e82174ffbcf3137e24f58e2f66f2db6` |
| Candidate | `4b326b256731e73c4c98dbc843ade717e239d3f0` | `ad8b5cb48df2c907015f4df9454484a9dd5318ddabfdae9896e99b53af93eff4` |

The baseline applies the fixture-only overlay to production revision
`1b1c6975b`; the candidate uses the rebased carrier stack at `06102ea5`.
Both compiled the same fixture source. The planned replacement and rollback
drained a held read and a held mutation. The original process recorded one
mutation. Both successors reported zero. All eight process launches were
reaped, both loopback protocols released their ports, and the fixture
directory was removed.

This pair exercises the application `tunnel-transport` adapter pinned to Rust
1.100.1. It does not qualify the shared adapter directly. Use the profile below
for that boundary; the deployed ownership scenarios remain a separate gate.

### Shared HTTP/3 adapter mixed-version witness

`mesh-compat-qualify.py --adapter mesh-transport-http3` runs the same
process-supervised matrix against `mesh-transport::http3::PeerClient` and
`ServerConnection`. The fixture is an example in the `mesh-transport` package,
so its two executables can be built independently at different source
revisions with Rust 1.95.0. It uses the same generated mTLS CA and peer leaves,
checks the authenticated leaf against the expected certificate, binds only
loopback UDP for HTTP/3, and holds a TCP socket on the same port for the
supervisor's port-reuse check.

Build once in each pinned source tree and retain both executables. Use one
target directory per worktree; do not copy target contents between pins:

```sh
MESH_COMPAT_BUILD_REVISION="$(git rev-parse HEAD)" \
MESH_COMPAT_BUILD_TOOLCHAIN="$(rustc +1.95.0 --version)" \
cargo +1.95.0 build --locked \
  --manifest-path crates/mesh-transport/Cargo.toml \
  --no-default-features --features http3,peer-compat-fixture \
  --example peer_compat_fixture --target-dir target/mesh-compat
```

Run that command in the baseline and candidate source trees, with each
`MESH_COMPAT_BUILD_REVISION` set to the exact checked-out source revision.
Compute each executable SHA-256 and keep the files in place:

```sh
shasum -a 256 /absolute/path/baseline/target/mesh-compat/debug/examples/peer_compat_fixture
shasum -a 256 /absolute/path/candidate/target/mesh-compat/debug/examples/peer_compat_fixture
python3 -I -B scripts/mesh-compat-qualify.py \
  --adapter mesh-transport-http3 \
  --baseline-bin /absolute/path/baseline/target/mesh-compat/debug/examples/peer_compat_fixture \
  --baseline-revision BASELINE_COMMIT --baseline-sha256 BASELINE_BINARY_SHA256 \
  --candidate-bin /absolute/path/candidate/target/mesh-compat/debug/examples/peer_compat_fixture \
  --candidate-revision CANDIDATE_COMMIT --candidate-sha256 CANDIDATE_BINARY_SHA256 \
  --seed 741 --output /tmp/mesh-shared-http3-compatibility.jsonl
```

The baseline must be at or after `69665599` (`Add standalone HTTP/3 server
admission`), which introduced the `ServerConnection` and `PendingRequest`
surface used by the fixture. It must be an older, distinct production source
revision than the candidate. If the chosen baseline predates this fixture
example, apply only the fixture example, its `peer-compat-fixture` feature,
optional `serde_json` dependency and corresponding lockfile entry from the
qualification change. Do not copy `mesh-transport/src` from the candidate into
the baseline. The candidate source revision must include this qualification
fixture and be `4b56bab5` or newer.

The profile verifies an exact 96 KiB echo in both mixed directions, same-build
H3 controls for both pins, different configured chunk and timeout limits, a
planned drain with one admitted read and one admitted mutation, replacement
and rollback on the reused port, and zero duplicate mutation dispatch. It also
records an unsupported HTTP/2 request rejected by the fixture capability
preflight before a network attempt; this profile does not claim an HTTP/2 wire
refusal. The original `tunnel-transport` profile continues to exercise all
five carriers and its real one-sided carrier refusal. These profiles share one
supervisor and report schema; the H3-only profile deliberately omits HTTP/1
and HTTP/2 pairs because the shared adapter does not expose those carriers.

### Published mixed-version matrix

Both profiles used candidate `0f23247365803eb471ab6fe77a0d2f0c3d89ea41`
on macOS arm64. Each row in the linked gzip JSONL contains the two executable
digests, enabled features, carrier lists, limits, per-call results, omitted
combinations and teardown checks. These are local authenticated loopback runs.

| Profile and raw reports | Production baseline | Rust | Seeds | Passing checks |
| --- | --- | --- | --- | --- |
| [Relay](evidence/mesh/peer-wire-compatibility.jsonl.gz) | `1b1c6975bbc033f16440bd6552bf8f170c7e2607` | 1.100.1 | 741–745 | 125 of 125 |
| [Shared HTTP/3](evidence/mesh/shared-http3-peer-wire-compatibility.jsonl.gz) | `69665599f4ac2143f94db360dd47e291f06f0833` | 1.95.0 | 741–743 | 51 of 51 |

Each run admitted the held read and mutation before drain, reused the same
port for replacement and rollback, and reaped all eight server processes.
The original peer counted one mutation and both successors counted zero.
The relay tested refusal on the wire. The standalone HTTP/3 example rejected
HTTP/2 before dispatch. The relay reports also passed the integration gate's
25-case compatibility validator. The separate HTTP/3 reports carry their own
scenario name and do not count as relay results.

Three fixture errors surfaced during qualification. The HTTP/2 server now
consumes the empty request's FIN before dispatch. The shared HTTP/3 example
bounds responses by the smaller of the sender and receiver chunk limits,
and lets the peer finish reading before closing QUIC. The receive limit
travels in a fixture-only header. This exercise does not add a deployed
negotiation protocol or certify a live cluster upgrade.

To reproduce a baseline, set `package` to `tunnel-transport` or
`mesh-transport` and `baseline` to the corresponding full commit above.
From this repository with the evidence files present, prepare an empty
scratch tree and apply only the example declarations and dependencies.

```sh
candidate=0f23247365803eb471ab6fe77a0d2f0c3d89ea41
scratch=$(mktemp -d)
git archive "$baseline" | tar -xf - -C "$scratch"
patch="$PWD/docs/evidence/mesh/$package-fixture.patch"
(cd "$scratch" && git apply --whitespace=error "$patch")
git archive "$candidate" "crates/$package/examples/peer_compat_fixture.rs" |
  tar -xf - -C "$scratch"
```

Both [relay](evidence/mesh/tunnel-transport-fixture.patch) and
[shared](evidence/mesh/mesh-transport-fixture.patch) patches reproduce the
measured manifest and lockfile byte for byte. Leave the baseline's production
source intact. Use the build and run commands above for each profile, setting
the baseline revision explicitly in the archive. Use the same example from
the candidate and compute the hashes of the two new executables locally.
Reject any identical revisions or hashes. Remove the scratch tree after
the peer processes exit.

### Directional peer partitions (#359)

On the same candidate, the 48 `peer_carriers` tests passed. Three serial
repeats of the two directional tests measured QUIC recovery in 25.56–73.70 ms
and replacement identity recovery in 17.88–117.80 ms. The request-side probe
waited for a real dropped datagram and checked exact retransmitted bytes.
On a lost reply after dispatch, the caller received an unknown outcome and
the counted mutation did not repeat on the available fallback. A healthy
third peer remained usable. The retired identity failed on the reused ports.

In one repeat the two directions forwarded 138 and 110 datagrams and dropped
1 and 20 respectively. TCP held 50 request bytes and 32 reply bytes, then
forwarded them on healing without dropping bytes. Both paths reported no
remaining buffers or workers. The fixture distinguishes held bytes from
discarded datagrams and counts partition drops separately from profile loss
and teardown. The 12 automated stall tests and two delay tests passed.
Four opt-in stall probes were excluded.

The [integrated run at `90ab47180`](evidence/mesh/integration-90ab47180.json)
rechecked setup, held TCP traffic, a cut after dispatch, and the owner
boundary against disposable Redis. The two TCP directions held 50 and 32
bytes. Both resumed with zero dropped bytes. QUIC forwarded 121 and 106
datagrams and dropped 3 and 22 respectively. A new call succeeded in
6.51 ms with two active connections. The replacement identity succeeded
in 7.64 ms with one connection and the retired identity was rejected.
Both fault fixtures finished with zero buffered work and zero workers.

Ownership is checked by a separate production scenario in the same gate.
`one_way_recovery_and_owner_fencing` runs `verify-m7-owner-lease-expiry`.
It blocks both directions of the Redis proxy so a stranded relay cannot
renew or release its lease. A direct observer sees expiry. After recovery
a fresh owner must claim a higher epoch and the old token cannot remove
the successor. This exercises the authoritative ownership boundary
separately from the one-way carrier faults.

## Cache cancellation qualification (#360)

`crates/mesh-transport/tests/cache_cancellation_qualification.rs` composes the
authenticated H2 and H3 loopback adapters with
`mesh_cache_distributed::stream::verify_to_stage`,
`mesh_cache_distributed::read::get_from_peers`, and `mesh_http::BodyBudget`.
Each carrier runs three fixed repetitions. The case observes a second open
waiting for the shared `LinkUsage` stream permit, transfers half of a declared upload
and download into private on-disk stages, resets both streams after an actual
4 KiB stage write has been flushed, and checks the typed remote reset. A same-connection
sibling request queues while the download is active and must finish after its
reset. The retained final response buffer keeps its byte charge until the last
clone is dropped. In the two-peer race the fast response waits until the
slow stage has flushed 4 KiB and both private stages hold independent
reservations. The fast file must still be empty. After release, only the
verified winner may remain and be promoted. The H2 and H3 integration tests
for #343 keep their fixtures private. This test shares a generic wrapper over
the same public adapters.
The named `cache_cancellation_qualification` test target is enabled only by
the `cache-cancellation-qualification` feature. That feature enables both
carrier adapters and the cache, fixture-support, and temporary-file
dependencies; the ordinary `mesh-transport` test graph does not include them.

The same loopback connections also run a barrier-controlled flow-control
witness. The server sends bounded 4 KiB response chunks without the client
reading the body until the next send is observed pending. The configured
HTTP/2 stream window is 16 KiB and the HTTP/3 stream window is 32 KiB; the
completed bytes must reach within one chunk of that window before the send
blocks. The H2 sender buffer and both carriers' transport connection windows
stay above their per-stream limits; the H3 connection body budget is 64 KiB.
The first case cancels the pending send without reading response DATA and
requires a typed reset with every measured resource back at baseline. A
second call on the same connection repeats the saturation, drains and drops
received chunks, and verifies that the pending write resumes and the
complete response matches.

`mesh_test_support::cancellation::{ResourceLedger, CancellationEvidence}`
keeps the event trace and bounded named snapshots together. The record reports
stream, queued-send, task, private-file, body-byte and reservation counts at
the observed queue, stage, cancellation, sibling and winner boundaries. Fault
barriers reuse #347's replayable ordered schedule. Socket, transport and hedge
deadlines remain real bounded Tokio deadlines because these adapter APIs do
not accept the support crate's simulated clock.

Run both carriers with Rust 1.95.0.

```sh
cargo +1.95.0 test --locked -p mesh-transport \
  --features cache-cancellation-qualification \
  --test cache_cancellation_qualification -- --nocapture
```

The test prints one `cancellation-evidence` map and the completed byte count
before blocking for each trial. On macOS arm64 at the test and proof revision
`21b530aa`, Rust 1.95.0 passed strict all-feature all-target Clippy and 145
tests across `mesh-transport` and `mesh-test-support`. Five additional
runs exercised 30 carrier repetitions. HTTP/2 completed 16,384 bytes
before blocking and HTTP/3 completed 28,672 bytes. Every cancelled send
reported a typed reset, every drain matched the sent response, and every
repetition ended with zero measured resources and stage files. The
shared fixture proof suite checked four Lean theorems and three Kani
harnesses with five reached covers. Dependency inspection confirmed that
default `mesh-transport` excludes the optional cache qualification dependencies.

The saturated HTTP/2 run revealed that the `h2` DATA-capacity poll can end
before exposing the reset reason. The shared adapter now checks for an
already-observed cancellation when DATA capacity ends. At `e7dea477` the pinned
application workspace passed Rust 1.100.1 formatting, strict all-target
Clippy, and 6,676 tests with 429 ignored. The atomic ledger source at this
revision passed the three targeted Kani harnesses and five covers. The full
formal sweep at `d44f433c` checked 253 Lean theorems and 121 Kani harnesses
with 439 covers. The final atomic API change was checked again under Rust
1.95 and in the production-linked ledger suite.

## Coordinated large objects (#369)

The [reference scenario](../crates/mesh-transport/tests/cache_cancellation_qualification/reference.rs)
uses the same H2 and H3 fixtures as #360. The application supplies a trusted
length of 128 KiB and a SHA-256 digest independently of the peer. The caller chooses the
disk key and the small, length-prefixed object and version reference.
The coordination service still caps the entire publication at 64 KiB.
The ordinary inline adapter is unchanged.

Each carrier must reject a one-byte corruption with no committed record,
accept a matching transfer through the original stream window, then open
and reverify that disk record for a follower with zero source reads. The
last case withholds the response after a 4 KiB prefix reaches disk. Cancelling
must reset the peer, unlink the stage and release the full reservation.
The next read waits for the cancelled lease and reaches the source exactly
once. An independent control delivers the correct bytes followed by a reset
and requires the EOF probe to fail.

Run the carrier command above and the distributed-cache checks below with
a private target. Set `REDIS_TWIN_TEST_ADDRESS` to the address of a disposable
loopback Redis. The independent connection and fencing tests start their
own local processes.

```sh
cargo +1.95.0 test --locked -p mesh-transport -p mesh-test-support --all-features
cargo +1.95.0 test --locked -p mesh-cache-distributed --all-features
cargo +1.95.0 test --locked -p mesh-cache-distributed --all-features --tests -- --ignored --test-threads=1
cargo +1.95.0 clippy --locked -p mesh-cache-distributed -p mesh-transport --all-targets --all-features -- -D warnings
```

At `3ee3b8ec` on macOS arm64, Rust 1.95.0 passed 148 transport and test-support
checks, 116 distributed-cache checks and all eight opt-in Redis checks against
Redis 8.10.3. This includes all 14 reference cases and the combined #363
corruption, fallback and restart witness. The reference tests exercise
lost publication replies, stale leaders, renewal failure during commit,
expired and corrupt follower reads, admission refusal and both sides of
the inline limit. Ten additional runs of the carrier target passed all
50 tests, including 60 carrier cancellation repetitions across
both protocols. The [formal runner](../formal/workspace/README.md) at
`e588677e` checked 19 named Lean theorems and 11 Kani harnesses with 28 covers
across `mesh-cache-distributed`, `mesh-test-support` and `mesh-transport`.
The proofs cover the declared size, ranking, accounting and carrier properties.
The loopback tests supply the I/O and cancellation evidence.
