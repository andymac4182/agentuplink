# Redis regression budgets

This standalone Rust 1.95+ executable exercises the public `redis-twin` API. Its Cargo manifest points at the local client crate by relative path. Separate binaries measure successful heap requests and retired CPU instructions. Every client workload checks an explicit limit and prints one CSV row. Reference and diagnostic rows are labelled separately. A budget failure leaves the complete CSV available and exits with code 2. Counter failures and correctness failures stop the run.

## Run the gates

Use a single Cargo target directory for the workspace and run from this directory. The allocation build uses portable Rust on Linux and macOS. The CPU build requires macOS process instruction counters and an optimized release build.

```sh
cargo test --release --locked
cargo run --release --locked > alloc.csv
cargo run --release --locked -- --contention > saturation-alloc.csv
cargo test --release --locked --features cpu
cargo run --release --locked --features cpu > cpu.csv
cargo run --release --locked --features cpu -- --contention > saturation-cpu.csv
python3 -I -B test_compare.py
```

The integration tests launch separate processes to isolate the allocator and CPU counters from the test runner. Two tests exercise the normal and saturated gates. A negative control allocates, grows and retains real buffers under zero budgets. The test requires exit code 2 and a diagnostic for each active metric. Run the negative control directly with `cargo run --release --locked -- --negative-control` to inspect the failure.

A second negative control adds one 1,024-byte allocation per request and additional work on the CPU build to the actual saturated GET case. Both widths must fail their normal ceilings. Use `--negative-contention` to inspect the two failures.

Run `cargo run --release --locked -- --contention-controls` to inspect the fixture itself. The `duplex_control` driver reuses the same persistent workers, barriers, stream and responder. It takes a lease from a one-session pool and projects each response into a stack array. Its steady allocation ceiling is zero. The independent `mpsc_80` case repeatedly fills and drains a Tokio unbounded channel of 80-byte messages. On a 64-bit target Tokio 1.54.2 stores 32 messages and four bookkeeping words in each 2,592-byte block. The channel can recycle some blocks. Actual reuse depends on the send and receive order. These diagnostics can identify allocation sizes and sources. Their timings are unsuitable as a baseline for client throughput. Keep their CSV separate from `compare.py` inputs.

The default `views` feature enables the retained response API and strict warm allocation checks. For historical measurements of a client that predates `Lane::query_view`, use `--no-default-features`. That compatibility mode has different warm allocation ceilings.

### Optional comparisons

Set `BATCHER_SOURCE` to a local Rust module implementing the batch adapter interface in `src/uplink.rs`. Use the `uplink` feature to measure this reference over redis-rs 1.8.5 on a Tokio duplex stream. The module is compiled into the test executable. Use reviewed local Rust code.

```sh
export BATCHER_SOURCE="$PWD/../../tunnel-catalog/src/redis/batch.rs"
cargo run --release --locked --features uplink > paired-alloc.csv
cargo run --release --locked --features uplink,cpu > paired-cpu.csv
python3 -I -B compare.py duplex paired-alloc.csv paired-cpu.csv
```

The optional `competitor` feature uses the public `redis-transport` crate. Supply its local directory in `TRANSPORT_DIR`. The helper generates a companion Cargo manifest only for this comparison, so an absent comparison source never breaks the portable default. Keep the generated `comparison/` directory local. It contains machine-specific paths. Select the same Cargo target directory as the default build.

```sh
python3 -I -B companion.py --views "$TRANSPORT_DIR"
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink > all-alloc.csv
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink,cpu > all-cpu.csv
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink -- --contention > all-saturation-alloc.csv
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink,cpu -- --contention > all-saturation-cpu.csv
python3 -I -B compare.py duplex all-alloc.csv all-cpu.csv
python3 -I -B compare.py duplex all-saturation-alloc.csv all-saturation-cpu.csv
```

Remove `uplink` from the feature lists to run the direct two-client comparison without an external module. `cargo test` accepts the same manifest and feature options. Only the client under test has regression ceilings. CSV rows from the other drivers have verdict `reference`. Use `--client-dir` to select a different local client checkout. Omit `--views` from the companion command for the historical compatibility mode.

## What one sample measures

* `wire_size`, `pack_reuse` and `pack_owned` measure sizing, packing into a retained buffer and the entire size-and-pack operation with a fresh exact buffer. Size is the number of MGET keys. The first two cases have a strict zero-allocation budget. Fresh packing allows exactly one buffer up to the known frame size.
* `borrow_*` parses and visits every item. `owned_*` consumes one reply and drops its fully materialized tree. Decoding excludes input staging. Owned replies permit one allocation per array plus one per nonempty scalar payload, no reallocations and only the exact required payload and element storage. The split cases feed increasingly long 17-byte prefixes of the same reply to exercise incremental scans without a staging copy.
* MGET and null replies contain 1, 8, 32, 64 or 257 entries. The renewal case has 32 nested one-value arrays. The directory cases use 16 or 257 peers, returning a holder and a lease for each. Every lease is present and just the final holder matches. The deep case has 24 array levels and 500 simple strings of 4,096 bytes, for a 2,049,598-byte reply. It exposes repeated subtree scans.
* `session_*` and `pool_*` exercise exclusive command execution or checkout and return of a lease. The borrowed checks verify the bytes before releasing the input. Owned checks return a 256-byte vector. `pool_lease` measures uncontended checkout and return with 1, 8 or 64 available sessions.
* `lane_get` is a wave of 1, 8 or 64 concurrently ready requests on one physical stream. `pipeline_get` sends that many commands in one explicit nontransactional pipeline. Both report per command. Each sample completes 4,096 commands. The server checks exact wire bytes and distinct binary keys and sends a different 256-byte body for each key. The client verifies every answer against the requesting key. The driver, responder, validation, scheduling and memory copies within Tokio duplex are all included. One current-thread runtime and fixed-order polling prevent cross-thread scheduling differences.
* The owned path requires independently retained payloads. A driver exposing a borrowed view copies the bytes to owned vectors for this comparison. For `lane_projected` and `pipeline_projected`, callers only verify the payload while the reply is live. Each driver uses its ordinary owned API when it lacks a borrowed API for that operation. In particular, the client under test currently returns owned pipeline replies. Warm calls allow one allocation of 256 bytes per owned GET, zero per projected GET and at most one response array plus one payload per command in an explicit pipeline. Pipeline limits apply to the whole batch before per-command normalization.
* `--contention` runs `saturated_get` and `saturated_projected` separately. One persistent local Tokio task per caller issues waves of 256 or 512 GETs over one connection. A barrier withholds every response until each query has been polled and returned pending. The larger wave exceeds the default 256 waiting positions plus two 64-command batches, forcing admission waits. Every binary key appears exactly once per wave and receives a distinct 256-byte answer. Four warmup waves precede each set of samples. Samples cover 8,192 requests each and include three barrier waits per caller per wave. Compare only like-for-like cases across drivers. The smaller stack-polled waves exclude task and barrier costs. The default gates for the pinned 64-bit Tokio build allow zero allocations per projected GET and one 256-byte allocation per owned GET, with zero reallocations and no increase in outstanding requested bytes at either width. Instruction ceilings are 14,500 and 16,000 per command respectively. Recheck the allocation behavior when changing target pointer width or Tokio version.
* `idle_warm` holds 1, 8 or 64 idle connections after a verified GET on each. Each setup starts a fresh thread and runtime so local caches from earlier workloads do not hide allocations. Both duplex directions are primed before the sample. Setup, driver state and the first exchange are measured. The positive change in outstanding heap bytes is taken while every connection remains alive, then divided by connection count. This is a Rust heap delta. Native, kernel and allocator bookkeeping memory are excluded. Setup and the first GET together may allocate at most 21 times per lane, request at most 10,240 bytes and retain at most 9,728 bytes under the default features. For one-lane CPU measurements each repetition groups 16 fresh independent setups to reduce noise in the short measurement window.

The allocation hook delegates to System. `alloc_op` includes zeroed allocations. `realloc_op` counts resize calls separately. `bytes_op` charges the full new requested size on every resize. The CPU build omits that hook and calls `proc_pid_rusage` through `counts.c`. Unavailable counters are fatal and inactive CSV fields stay empty. Per-metric medians cover three allocation samples and five CPU samples. Tests compare integer totals before rounding. Elapsed nanoseconds are diagnostic only. The absolute instruction limits in `src/codecs.rs`, `src/duplex.rs` and `src/contention.rs` allow compiler and runtime variation above measured release costs. Recalibrate on a stable machine when changing the compiler or runtime. Retain the old and new CSVs for review.

## Compare saved results

```sh
python3 -I -B compare.py saved --before base-alloc.csv base-cpu.csv --after alloc.csv cpu.csv
python3 -I -B compare.py throughput --by operation,tls,connections --load workers --trial round --driver driver --metric ops_s --baseline uplink --twin twin --min-ratio 0.90 throughput.csv
```

The saved-results gate requires matching client, mode, case, size, unit and operation counts. It checks exact codec allocation budgets and allows small changes in amortized queue costs. It allows 15% growth in instructions for direct cases and 25% for end-to-end lane and idle cases. A failing recorded verdict cannot pass a comparison. Review the absolute gates as well as changes against the saved reference.

The throughput command accepts an independent long-form CSV. Name every fixed workload axis in `--by`, separating fields with commas. Supply the driver, offered load, repetition and throughput column names independently. It pairs rounds at each load, reports the median and range of paired ratios and displays each client's highest median over tested loads. The peak row records both selected loads. The optional minimum ratio applies to every matched load and requires at least three pairs. A peak cannot compensate for a slower workload. Missing, non-finite, duplicate or mismatched samples fail validation.

For external runs with alternating meter and latency lines, use `python3 -I -B compare.py external --baseline au --twin twin --round run1/*.csv --round run2/*.csv --round run3/*.csv`. Each round needs all selected workloads, sizes and drivers. Meter counts are divided by completed commands, including every caller in a wave. Elapsed throughput and latency are compared only in uninstrumented CPU runs. A peak is the best observed median among the tested caller counts for one workload, payload, delay and wave count. The optional `--min-ratio` floor requires three paired runs and applies at each caller count.

Duplex results are local component costs. Real Redis throughput, network delay, TLS, persistence and tail latency require separate measurements.
