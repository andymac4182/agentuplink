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
