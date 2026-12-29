# Cache operation budgets

Run from this directory using the worktree's shared `CARGO_TARGET_DIR`. The meter is a separate Cargo workspace. It imports the allocator and macOS instruction counter from the sibling `redis-twin/measure` directory. It uses a current-thread Tokio clock, explicitly polls each cache future and runs no background tasks, sockets or servers.

```sh
cargo test --release --locked
# On Apple silicon, check the instruction ceilings separately.
cargo test --release --locked --features cpu
cargo run --release --locked > allocations.csv
```

Each row warms the same fixture for 256 iterations and measures 16,384 operations per repeat. Setup and CSV output are outside the windows. Checks, result drops, synthetic backend calls and the operations that restore each workload's initial state are inside. The CSV reports medians and a verdict. Wall-clock nanoseconds are informational.

## Allocation checks

All cases except the three below require zero allocations. These ceilings are derived from the objects the implementation constructs, and can be tightened if the implementation changes.

| Case | Maximum allocations per operation | Work included |
| --- | ---: | --- |
| `layered_miss` | 1 | The in-flight entry with an inline key, followed by a backing miss |
| `invalidated_fill` | 2 | The same flight and an empty replacement snapshot during a suspended read |
| `evict_refill` | 6 | The flight, two snapshots, one pointer vector, a row with an inline key and its value |

All rows require zero reallocations and zero positive growth in live requested bytes. Live growth compares the end with the start of a window. It does not measure peak memory. Every zero heap ceiling applies to all three repeats, even if the median is zero. Positive ceilings apply to the median. On macOS arm64, release tests also check requested bytes against [the measured sizes](limits/bytes-apple-arm64.csv) with no margin. For other platforms calibrate with `--mode alloc` and supply the resulting file to `--limits`.

The hit rows use both 64-byte and 16 KiB values. The layered hit must leave the backend call count unchanged. A fill invalidated mid-read can return an observation to its original caller. Each subsequent read must still reach the backing store. Busy rows hold a retired read alive and separately test the per-key and total reader limits, then verify that cancellation returns capacity. Flight probes hold all eight slots, join a match in the last position and reject an unrelated key. The capacity probes acquire and release a real owned charge and check refusal at the byte limit. The short peer list reuses its vector allocation. The placement probe ranks eight and 64 borrowed IDs, including duplicates and ties. Redis command construction is private and is tested through the separate transport integration tests.

Use `cargo run --release --locked -- --diagnose` to isolate the original miss implementation. The reference rows compare copying a key, joining a new flight with or without initializing its Tokio `OnceCell`, constructing or initializing the cell alone and closing a new Tokio semaphore. The diagnostics are separate from the regression gates and do not represent additional production traffic.

The size column records payload bytes for hits and fills, key bytes for misses, held readers for busy cases, slots for flight probes, charged capacity for admission and input length for peer selection.

## Instruction checks

`--features cpu` selects macOS retired process instructions with five repeats and no allocator instrumentation. It requires an optimized build and a working host counter. On macOS arm64 the release test runs the meter with [the instruction ceilings](limits/instructions-apple-arm64.csv). These allow 12% above the largest of six local medians per operation, three each with Rust 1.95.0 and 1.100.1. Running the binary directly without a limits file records reference values. Do not transfer ceilings between hardware, compiler versions or build profiles without measuring those configurations.

Capture several clean runs on a reviewed revision. Use the same machine, Rust toolchain, lockfile and release flags for the candidate. Choose the headroom percentage from the observed spread, then review and retain the resulting file separately from candidate results.

```sh
set -eu
for trial in 1 2 3
do
  cargo run --release --locked --features cpu > "cpu-$trial.csv"
done
python3 calibrate.py --mode cpu --headroom-percent "$HEADROOM_PERCENT" \
  cpu-1.csv cpu-2.csv cpu-3.csv > cpu-limits.csv
cargo run --release --locked --features cpu -- --limits cpu-limits.csv
```

The helper rounds up the largest recorded median for each row after adding the selected percentage. It refuses failed readings and mismatched sample sets. For deterministic allocation bytes, start with zero headroom.

```sh
python3 calibrate.py --mode alloc --headroom-percent 0 allocations.csv > byte-limits.csv
cargo run --release --locked -- --limits byte-limits.csv
```

Limits files must cover exactly the emitted cases and sizes. Missing, extra, malformed and duplicate limits fail the run. Wrong arguments or invalid limits exit with code 1. A measured overrun exits with code 2 and prints the failed metric. `--negative-control` deliberately breaks a real hit ceiling. In allocation mode it introduces one allocation in the first repeat only. In CPU mode it requires zero instructions for the same operation. An unavailable counter, build error or failed workload assertion must also be treated as a failed run.

## Shared mesh allocation scenarios

`mesh-shared-budgets` reuses the allocator window in this standalone
workspace and the schema-version-1 JSONL `ScenarioRecord` from
[`mesh-test-support`](../../mesh-test-support/src/qualification.rs). The
allocator remains in this measurement binary; no product library declares or
installs a counting allocator. The synthetic scenarios use public APIs and do
not start a relay or contact Redis:

| Scenario | Complete measured operation | Retained fixture buffer |
| --- | --- | ---: |
| `warm_cache_hit_64`, `warm_cache_hit_16384` | Read and verify one value from a prefilled `MemoryStore`, then drop the hit | Payload size |
| `peer_body_handoff_64`, `peer_body_handoff_16384` | Receive a body frame, hand off its shared charge, validate it, drop the returned bytes and verify both budgets are clear | Input frame size |
| `coordination_read_published_64` | Read and verify one prepublished value through `InMemoryBackend` | Published payload size |

Cache, budget, backend, and publication setup runs before warmup. The runner
then warms each case for 256 operations and measures three repeats of 16,384
complete operations. Verification and per-operation cleanup stay inside each
measured operation. Report formatting and scenario teardown happen after each
measurement window. Every JSONL record reports the full offered and completed
operation counts, revision, toolchain, target environment, fixtures, phase
times, cleanup, and allocation evidence.

The `evidence` object reports allocations, reallocations, requested bytes,
signed net live-byte change, peak additional live bytes, retained payload
bytes, and per-repeat allocation totals. `peak_extra_live_bytes` is the median
per-repeat high-water increase in outstanding requested heap space above that
repeat's starting live baseline. `peak_extra_live_bytes_by_repeat` preserves
each raw peak, so a short-lived allocation in one repeat remains visible even
when the median is zero. `net_live_delta_bytes_per_operation` is the
ending-minus-starting live requested bytes divided by operation count.
`retained_buffer_bytes` names the known payload buffer the fixture keeps
between windows; it is not the process's total live heap. A temporary
allocation can therefore increase peak usage while net growth remains zero.
Peak tracking is enabled only by the opt-in `peak-allocation` feature. The
existing cache budget command without that feature keeps its prior allocator
accounting path and CSV behavior.

Run from the repository root with the pinned toolchain. Set the source revision
and toolchain explicitly so the JSONL records can be matched later:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
AGENT_UPLINK_VARIANT=candidate \
AGENT_UPLINK_MATCH_ID=mesh-allocation-351 \
cargo +1.95.0 run --release --locked --features peak-allocation \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --target-dir target/mesh-allocation --bin mesh-shared-budgets \
  > /tmp/mesh-allocation-candidate.jsonl
```

Use the same command, host, Rust version, release flags, target settings and
fixture inputs for the baseline. Apply the candidate's measurement-only diff
to a detached checkout of the unchanged baseline first, so both revisions run
the same new probe source against their product libraries. Set
`AGENT_UPLINK_VARIANT=baseline` on that run; keep the same
`AGENT_UPLINK_MATCH_ID`. The standalone cache and shared API source changes
must be the only patch applied to the baseline. Compare all five scenario
names and each allocation evidence field. `AGENT_UPLINK_REVISION` names the
product revision under measurement, not the commit carrying the probe patch.

The deliberate control is:

```sh
AGENT_UPLINK_REVISION="$(git rev-parse HEAD)" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
AGENT_UPLINK_VARIANT=candidate \
AGENT_UPLINK_MATCH_ID=mesh-allocation-351-control \
cargo +1.95.0 run --release --locked --features peak-allocation \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --target-dir target/mesh-allocation --bin mesh-shared-budgets -- \
  --negative-control > /tmp/mesh-allocation-control.jsonl
```

It adds one 64-byte allocation after the first repeat's warm-cache operations.
The command exits successfully only when that row reports the zero-allocation
limit failure; its net live change remains zero and its peak extra live usage
is nonzero. The configured allocation ceilings are zero for warm hits, two
allocations for a peer body handoff, and eight for an in-memory coordination
read. All cases require zero reallocations and zero net live growth.

Run the focused harness tests with the same feature:

```sh
cargo +1.95.0 test --locked --features peak-allocation \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --test shared_budgets
```

The shared probe requires exactly one instrumentation feature. Allocation runs
use `--features peak-allocation`. CPU runs use `--features cpu`, which omits
heap instrumentation. The CPU mode reads macOS process-retired instructions
through `proc_pid_rusage` and records `unsupported` with zero samples on other
targets. The standalone cache CSV still requires macOS for its instruction
counter. Requested-byte values are reported on all allocation targets.
Host-specific requested-byte ceilings for the shared rows still need
calibration from matched release runs before they can be checked in a target
limits file.

### Matched allocation results

On macOS arm64, Rust 1.95.0 release builds compared
`5bd57d27e6afc616f296a0a31b5f585a3874093a` with the measurement overlay
`3899f406012f6768c9e32cdfb30defa3e3944cff` against candidate
`e7c54c004129a538a74f0f952800c012084374ad`. Every row completed three repeats of
16,384 validated operations. Both revisions reported the same allocation
counts, requested bytes, peak live bytes and retained data. Every row
reported zero reallocations and zero net live-byte change.

| Operation | Allocations per operation | Requested bytes per operation | Peak extra live bytes | Retained bytes |
| --- | ---: | ---: | ---: | ---: |
| Warm cache hit, 64 bytes | 0 | 0 | 0 | 64 |
| Warm cache hit, 16 KiB | 0 | 0 | 0 | 16,384 |
| Peer body handoff, 64 bytes | 2 | 96 | 96 | 64 |
| Peer body handoff, 16 KiB | 2 | 16,416 | 16,416 | 16,384 |
| In-memory coordination publication read | 2 | 712 | 712 | 64 |

The one-allocation control failed the 64-byte cache-hit allocation
budget and reported peak extra live bytes of 64 on its first repeat.
The other four rows passed. The default cache meter's four release
tests and all three shared qualification tests passed.

### Shared mesh CPU cost

The shared CPU mode measures the same five synthetic public-API workloads as
the allocation mode: 64-byte and 16 KiB warm cache reads, 64-byte and 16 KiB
peer body handoffs, and a 64-byte in-memory coordination publication read.
Each case runs 256 warmup operations followed by five repeats of 16,384
verified operations. `cpu_total_by_repeat` retains raw counter totals;
`cpu_cost_per_verified_operation_by_repeat` and the min, median and max fields
divide only by verified operations. Latency is not used as a CPU estimate.

The counter is macOS `proc_pid_rusage` `RUSAGE_INFO_V4.ri_instructions`, with
units of retired instructions. The boundary is the one benchmark process:
the client-side operation and synthetic API/fixture work, including payload
verification, are included. Fixture setup, warmup, teardown and report
formatting are excluded. There is no separate server or client process and no
network or Redis work. The JSONL report records the OS, architecture, exact
Rust toolchain, build profile, feature, seed, fixture, workload size and
repeat counts. CPU mode does not compile or install the allocation counter.
Set `AGENT_UPLINK_HOST` to the same stable, privacy-safe machine label for
both sides of a comparison; CPU mode requires it and the comparator checks it
along with the OS and architecture.

Run each revision with the same locked release profile, host, toolchain,
fixture inputs and match ID. The measurement source must be available as a
measurement-only overlay on the baseline revision, as for the allocation
comparison above.

```sh
AGENT_UPLINK_HOST="macos-arm64-lab-01" \
AGENT_UPLINK_REVISION="$BASELINE_REVISION" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
AGENT_UPLINK_VARIANT=baseline \
AGENT_UPLINK_MATCH_ID=mesh-cpu-352 \
cargo +1.95.0 run --release --locked --features cpu \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --target-dir target/mesh-cpu --bin mesh-shared-budgets \
  > /tmp/mesh-cpu-baseline.jsonl

AGENT_UPLINK_HOST="macos-arm64-lab-01" \
AGENT_UPLINK_REVISION="$CANDIDATE_REVISION" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
AGENT_UPLINK_VARIANT=candidate \
AGENT_UPLINK_MATCH_ID=mesh-cpu-352 \
cargo +1.95.0 run --release --locked --features cpu \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --target-dir target/mesh-cpu --bin mesh-shared-budgets \
  > /tmp/mesh-cpu-candidate.jsonl

python3 -I -B crates/mesh-cache-distributed/measure/compare_shared_cpu.py \
  /tmp/mesh-cpu-baseline.jsonl /tmp/mesh-cpu-candidate.jsonl \
  > /tmp/mesh-cpu-comparison.jsonl
```

The comparator pairs repeats by scenario and refuses different host, OS,
architecture, toolchain, build profile, instrumentation, fixture, payload,
warmup, repeat count or operation count. It reports each side's run-to-run
range and the paired candidate-minus-baseline delta and percent change. It
does not apply a performance threshold. Establish a separate calibration for
each host, architecture, compiler and build profile before introducing a
budget; do not copy allocation results or historical CPU results into this
record. The matched measurement below records a calibration candidate for this host and profile.

On non-macOS targets the same synthetic operations are verified and reported,
but every CPU evidence object has `cpu_status=unsupported`, an explicit
reason, zero counter samples and no per-operation cost. The comparator refuses
those records. A supported run with zero or incomplete counter samples is
reported as `no_samples` or `insufficient` and also cannot be compared.

The deliberate CPU control adds a 4,000,000-iteration integer loop to one
repeat of the 64-byte cache case. It passes only when the extra retired
instructions exceed the other repeats; the control does not add allocation
instrumentation.

```sh
AGENT_UPLINK_HOST="macos-arm64-lab-01" \
AGENT_UPLINK_REVISION="$CANDIDATE_REVISION" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)" \
AGENT_UPLINK_VARIANT=candidate \
AGENT_UPLINK_MATCH_ID=mesh-cpu-352-control \
cargo +1.95.0 test --release --locked --features cpu \
  --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml \
  --target-dir target/mesh-cpu --test shared_cpu

python3 -I -B crates/mesh-cache-distributed/measure/tests/test_compare_shared_cpu.py
```


### Matched macOS arm64 measurement

On macOS arm64 with Rust 1.95.0 release code and CPU instrumentation only,
two rounds used opposite variant orders. Each round comprised five repeats
of 16,384 verified operations per case after 256 warmup operations. The
baseline production source was `cf533f98`. Its measurement overlay
(`2024bb40`, local witness) used the identical benchmark sources from
candidate `42d61a62`: the measure directory,
`mesh-test-support/src/measurement.rs`, and `redis-twin/measure/src/meter.rs`.
Both rounds used one host with the same workload bounds and compared every
record with the profile checker.

These are retired instructions per verified operation. Values are the median
and min–max range over ten repeats per revision.

| Workload | Baseline median (range) | Candidate median (range) |
| --- | ---: | ---: |
| Warm cache hit, 64 B | 579.36 (579.35–580.47) | 579.36 (579.36–587.33) |
| Warm cache hit, 16 KiB | 579.36 (579.35–579.68) | 579.36 (579.35–581.11) |
| Peer body handoff, 64 B | 1,325.36 (1,325.35–1,328.80) | 1,292.04 (1,258.36–1,326.69) |
| Peer body handoff, 16 KiB | 4,446.44 (4,440.36–4,460.10) | 4,440.69 (4,440.36–4,442.63) |
| Coordination published read, 64 B | 5,826.44 (5,825.61–5,878.80) | 5,792.12 (5,758.29–5,831.69) |

The paired median for the small handoff moved by about 67 instructions in
the first round and less than one instruction in the reverse-order round.
The deliberate four-million-iteration control increased measured
instructions, with allocation instrumentation disabled. These measurements
record observed variation. The integrated release thresholds are tracked in
[#374](https://github.com/andymac4182/agentuplink/issues/374).
