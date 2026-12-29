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

The shared probe requires `--features peak-allocation` and reports an explicit
error for `--features cpu`, because that mode omits heap counters; the existing
CPU instruction probe still requires macOS and a working `proc_pid_rusage`
counter. Requested-byte values are reported on all allocation targets.
Host-specific requested-byte ceilings for the new shared rows still need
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
