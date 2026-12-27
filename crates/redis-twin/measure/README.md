# Redis regression budgets

This standalone Rust 1.95+ executable exercises the public `redis-twin` API. Its Cargo manifest points at the local client crate by relative path. Separate binaries measure successful heap requests and retired CPU instructions. Each gated case checks explicit limits and prints one CSV row. Client comparisons and diagnostic windows without a limit carry the verdict `reference`. A budget failure leaves the complete CSV available and exits with code 2. Counter failures and correctness failures stop the run.

## Run the gates

Use a single Cargo target directory for the workspace and run from this directory. The allocation build uses portable Rust on Linux and macOS. The CPU build requires macOS process instruction counters and an optimized release build.

```sh
cargo test --release --locked
cargo run --release --locked > alloc.csv
cargo run --release --locked -- --contention > saturation-alloc.csv
cargo run --release --locked -- --admission > admission-alloc.csv
cargo test --release --locked --features cpu
cargo run --release --locked --features cpu > cpu.csv
cargo run --release --locked --features cpu -- --contention > saturation-cpu.csv
cargo run --release --locked --features cpu -- --admission > admission-cpu.csv
python3 -I -B test_compare.py
```

The integration tests launch separate processes to isolate the allocator and CPU counters from the test runner. The suite covers direct operations, concurrent callers, constrained admission, realistic commands and allocation-only cold starts. A negative control allocates, grows and retains real buffers under zero budgets. The test requires exit code 2 and a diagnostic for each active metric. Run the negative control directly with `cargo run --release --locked -- --negative-control` to inspect the failure.

Regular cases report medians across three allocation or five CPU repeats. Cold diagnostics report each observed window directly. Each zero heap ceiling applies to every measured repeat, even when other fields in that rule have positive ceilings. A single nonzero total fails the row. The diagnostic identifies the first repeat with the largest offending total and shows its exact count alongside the median. A failed row can therefore show a zero CSV median. Positive heap ceilings and instruction budgets use the median. Elapsed time never decides the verdict.

Use `cargo run --release --locked -- --negative-once` in the allocation build. Each row injects an allocation and a resize into just the repeat named by `size`, then holds that buffer until sampling ends. All six rows must fail with exit code 2 and zero medians. The mixed rule exercises strict resize and retained-growth limits alongside positive ceilings. These short controls run separately from client measurements.

The counters cover the whole process during each window. Optimizer choices, platform allocation behavior and runtime bookkeeping can change the observed calls. Compare identical release profiles, lockfiles, targets and feature sets. Investigate a sporadic failure using its repeat number before revising a budget. A passing sample establishes only what the instrumented process observed during that run.

The negative controls add one 1,024-byte allocation per request plus extra CPU work in instruction builds. `--negative-contention` must reject both default widths. `--negative-admission` must reject the same change with a constrained queue.

Run `cargo run --release --locked -- --contention-controls` to inspect the fixture itself. The `duplex_control` driver reuses the same persistent workers, barriers, stream and responder. It takes a lease from a one-session pool and projects each response into a stack array. Its steady allocation ceiling is zero. The historical size control `mpsc_80` repeatedly fills and drains a Tokio unbounded channel of 80-byte messages. On a 64-bit target Tokio 1.54.2 stores 32 messages and four bookkeeping words in each 2,592-byte block. The current client passes a boxed producer through the queue. The cold control below also measures a channel carrying one machine word. The channel can recycle some blocks. Actual reuse depends on the send and receive order. These diagnostics can identify allocation sizes and sources. Their timings are unsuitable as a baseline for client throughput. Keep their CSV separate from `compare.py` inputs.

The default `views` feature enables the retained response API and strict warm allocation checks. For historical measurements of a client that predates `Lane::query_view`, use `--no-default-features`. That compatibility mode has different warm allocation ceilings and omits the admission and cold diagnostics.

### Namespace admission

For each physical key width of 9, 10, 128, 129 and 4,096 bytes, the fixture holds a PING in a lane with room for one more queued command. The flat and prefixed commands must wait for wire bytes without allocating. A one-byte oversize prefix must be rejected before checkout. Each cancelled waiter must leave the same remaining capacity. These are local admission costs, with no Redis response or network latency included. The instruction ceiling is 2,700 per cancelled wait and 520 per preflight rejection. The widest key measured 2,233 instructions or fewer when waiting and 410 or fewer on rejection over three local release runs.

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
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink -- --admission > all-admission-alloc.csv
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink,cpu -- --contention > all-saturation-cpu.csv
cargo run --release --manifest-path comparison/Cargo.toml --features competitor,uplink,cpu -- --admission > all-admission-cpu.csv
python3 -I -B compare.py duplex all-alloc.csv all-cpu.csv
python3 -I -B compare.py duplex all-saturation-alloc.csv all-saturation-cpu.csv
python3 -I -B compare.py duplex all-admission-alloc.csv all-admission-cpu.csv
```

Remove `uplink` from the feature lists to run the direct two-client comparison without an external module. `cargo test` accepts the same manifest and feature options. Only the client under test has regression ceilings in paired runs. CSV rows from the other drivers have verdict `reference`. Use `--client-dir` to select a different local client checkout. Omit `--views` from the companion command for the historical compatibility mode.

## What one sample measures

* `wire_size`, `pack_reuse` and `pack_owned` measure sizing, packing into a retained buffer and the entire size-and-pack operation with a fresh exact buffer. Size is the number of MGET keys. The first two cases have a strict zero-allocation budget. Fresh packing allows exactly one buffer up to the known frame size. In the allocation build, `binary_pack_reuse` checks a binary GET and MGET pair in one preallocated buffer under zero heap ceilings.
* `borrow_*` parses and visits every item. `owned_*` consumes one reply and drops its fully materialized tree. Decoding excludes input staging. Owned replies permit one allocation per array plus one per nonempty scalar payload, no reallocations and only the exact required payload and element storage. The split cases feed increasingly long 17-byte prefixes of the same reply to exercise incremental scans without a staging copy.
* MGET and null replies contain 1, 8, 32, 64 or 257 entries. The renewal case has 32 nested one-value arrays. The directory cases use 16 or 257 peers, returning a holder and a lease for each. Every lease is present and just the final holder matches. The deep case has 24 array levels and 500 simple strings of 4,096 bytes, for a 2,049,598-byte reply. It exposes repeated subtree scans.
* `session_*` and `pool_*` exercise exclusive command execution or checkout and return of a lease. The borrowed checks verify the bytes before releasing the input. Owned checks return a 256-byte vector. `pool_lease` measures uncontended checkout and return with 1, 8 or 64 available sessions.
* `lane_get` is a wave of 1, 8 or 64 concurrently ready requests on one physical stream. `pipeline_get` sends that many commands in one explicit nontransactional pipeline. Both report per command. Each sample completes 4,096 commands. The server checks exact wire bytes and distinct binary keys and sends a different 256-byte body for each key. The client verifies every answer against the requesting key. The lane first runs 64 unmeasured waves. Each pipeline repeat begins with 64 unmeasured explicit pipelines on the same lane used for the separate requests. The timed window includes the driver, responder, validation, scheduling and memory copies within Tokio duplex. One current-thread runtime and fixed-order polling prevent cross-thread scheduling differences.
* The owned path requires independently retained payloads. A driver exposing a borrowed view copies the bytes to owned vectors for this comparison. For `lane_projected` and `pipeline_projected`, callers only verify the payload while the reply is live. Each driver uses its ordinary owned API when it lacks a borrowed API for that operation. With the default views enabled, warmed projected GETs and projected pipelines allow zero allocations. Owned GETs allow one 256-byte allocation. An owned pipeline allows one response array plus one payload per command. Pipeline limits apply to the whole batch before per-command normalization.
* `--contention` runs `saturated_get` and `saturated_projected` at 256 and 512 callers using each client's defaults. The row names are historical. A default twin lane has 1,024 waiting positions, so these widths alone do not establish admission waiting. This case remains useful for comparing default performance.
* `--admission` runs `admission_get` and `admission_projected` at 512 callers. The queue holds 256 requests and at most two batches of 64 commands each can be in flight. The batch byte limit is 16 KiB. All 512 requests have been polled before the first reply, so the 384 combined positions cannot hold the wave. Twin and transport set the queue and batch limits explicitly, including the transport's distance-dependent batch ceiling. The reviewed Uplink module fixes these values in source. When using another `BATCHER_SOURCE`, check its `QUEUE`, `OUTSTANDING`, `COMMANDS` and `BYTES` constants before comparing. Uplink returns owned replies on both paths. The projected comparison measures the same caller behavior with each adapter's available API.
* Both concurrent cases use persistent local Tokio tasks on one connection. A barrier withholds replies until each caller's initial poll returns pending. The responder checks every binary key exactly once and each caller verifies all 256 reply bytes. Four warmup waves precede each set of samples. Samples cover 8,192 requests each and include three barrier waits per caller per wave. The smaller stack-polled waves exclude those costs. With `views`, twin allows zero allocations per projected GET, one 256-byte allocation per owned GET, zero resizes and zero outstanding heap growth. Both cases apply the same instruction ceilings of 14,500 at width 256 and 16,000 at width 512. Recheck allocation behavior when changing pointer width or Tokio version.
* `idle_warm` holds 1, 8 or 64 idle connections after a verified GET on each. Each setup starts a fresh thread and runtime so local caches from earlier workloads do not hide allocations. Both duplex directions are primed before the sample. Setup, driver state and the first exchange are measured. The positive change in outstanding heap bytes is taken while every connection remains alive, then divided by connection count. This is a Rust heap delta. Native, kernel and allocator bookkeeping memory are excluded. Setup and the first GET together may allocate at most 21 times per lane, request at most 10,240 bytes and retain at most 9,728 bytes under the default features. For one-lane CPU measurements each repetition groups 16 fresh independent setups to reduce noise in the short measurement window.

The allocation hook delegates to System. `alloc_op` includes zeroed allocations. `realloc_op` counts resize calls separately. `bytes_op` charges the full new requested size on every resize. The CPU build omits that hook and calls `proc_pid_rusage` through `counts.c`. Unavailable counters are fatal and inactive CSV fields stay empty. Regular cases use the repeat counts above. Tests compare integer totals before rounding. Elapsed nanoseconds are diagnostic only. The absolute instruction limits in `src/codecs.rs`, `src/duplex.rs`, `src/contention.rs` and `src/workloads.rs` allow compiler and runtime variation above measured release costs. Recalibrate on a stable machine when changing the compiler or runtime. Retain the old and new CSVs for review.

## Cold lane and shape transitions

Use `cargo run --release --locked -- --cold > cold.csv` with the allocation build and `views`. Keep this diagnostic separate from throughput and comparison inputs. Each row is a single observed **whole window** (`n=1`, `repeats=1`). The selected workloads reproduce the serial GET, EVALSHA and MGET cases, then the change from 64 simultaneous GETs to one explicit 64-command pipeline per wave. Two independent Tokio channels pass one message at a time. One carries 80-byte messages and the other carries one machine word to model a reusable boxed producer. On 64-bit Tokio 1.54.2 their 32-message blocks are 2,592 and 288 bytes respectively. Every lane starts on a new thread and current-thread runtime with fixture data and both transport buffers prepared outside the counters. Replies are verified throughout.

* `open` counts client setup. The next five disjoint rows cover waves 1, 2–8, 9–32, 33 and 34–64. These include lazy admission and request/reply buffer growth. Wave 33 isolates the next Tokio block on a serial channel. The 64-wide lane completes 200 separate waves before its pipeline starts on the same driver, as in the original eight-warmup run. The `129_200` window records the remaining separate waves after the two comparison windows. The change of request shape never opens a second lane.
* `held_64` is cumulative from before lane creation through wave 64 of the indicated shape. The pipeline total includes the preceding independent GETs. Use `live_bytes_op` to see the additional outstanding heap while connected. The serial owned GET also records a cumulative sample after a full watchdog interval, then measures the next verified request independently. These snapshots complement the existing one-GET `idle_warm` limit.
* `after_8` and `after_64` overlap. Each spans 4,096 GETs, 2,048 EVALSHAs or 256 MGETs. The latter checks the same total heap ceilings as the normal warm case. Run `cargo run --release --locked -- --cold-baseline > cold-baseline.csv` to enforce both windows. A cost after the eighth warmup can therefore return exit code 2 even when the steady window passes. Both channels provide references in each command.

Do not sum overlapping rows. Elapsed time includes instrumentation, and cumulative idle time includes a real sleep. The live-byte field counts positive net growth in outstanding requested bytes. It does not measure a peak. This isolates first-use costs without subtracting them from any existing limit.

## Scripts, multi-key reads and leases

Run `cargo run --release --locked -- --workloads > workloads-alloc.csv` and add `--features cpu` before the argument separator for the instruction run. The same cases run under `cargo test --release --locked`. The `--negative-workloads` control adds one 64 KiB buffer per operation and scans it in the CPU build. It covers the single-caller owned paths and both renewal scenarios when enabled. The normal limits must reject each measured command shape.

* `evalsha_3x256` models a cached script returning three 256-byte values. Waves have 1, 8 or 64 callers. The 40-byte script name is a fixture. The peer checks encoding and returns predefined replies.
* `mget_128x256` reads 128 distinct 256-byte values per request with 1 or 8 callers. Its 33,798-byte reply exercises the receive buffer above 32 KiB. Binary keys identify callers and rows. The responder checks every request and rejects duplicates. The client inspects every byte of every ordered result.
* The default `views` build without the `competitor` feature adds two 32-row renewal sequences. Each uses a lease, 67 keys, 100 arguments and an ordered projection of all 32 integer replies followed by a checked `WAIT 1 250`. `lease_renew_hit_wait` sends `EVALSHA` and `WAIT`. `lease_renew_miss_wait` receives a synthetic `NOSCRIPT` and also sends `EVAL` on that connection. The fixture measures transport costs with a short sample script. Every sequence includes checkout and return.
* `lease_set_get_wait` acquires one connection, issues `SET key value PX 30000`, `GET key`, then `WAIT 1 250` under one deadline, and returns the connection. Each CSV unit is a three-command sequence including checkout and return. The peer provides a deterministic integer acknowledgement. Actual replication, script execution and network latency remain outside this fixture.

Owned array calls allow one result vector and one exact allocation per payload. A lease may retain an owned two-byte status and 256-byte value. Each workload repeat starts with 64 warmup waves. Projected calls then allow only the forced cache miss to allocate the eight-byte `NOSCRIPT` code. All default cases allow zero reallocations and zero outstanding heap growth.

For the comparisons above, pass `-- --workloads` at the end of the command. A batcher that always returns owned arrays uses those for both reply modes. The shared batcher has no lease interface. To compare a transport release exposing `Leases` and `Factory`, regenerate the companion manifest and add `transport-leases` to its feature list. Its in-memory dialer prepares one connection outside sampling. Replacing it during the measurement fails the run. Use `python3 -I -B compare.py duplex workloads-alloc.csv workloads-cpu.csv` on the combined driver files. Only comparable rows are paired.

## Compare saved results

```sh
python3 -I -B compare.py saved --before base-alloc.csv base-cpu.csv --after alloc.csv cpu.csv
python3 -I -B compare.py throughput --by operation,tls,connections --load workers --trial round --driver driver --metric ops_s --baseline uplink --twin twin --min-ratio 0.90 throughput.csv
```

The saved-results gate requires matching client, mode, case, size, unit and operation counts. It checks exact codec allocation budgets and allows small changes in amortized costs for default lanes, contention and pool cases. The instruction comparison allows 25% growth for default lane, pipeline, idle and contention rows and 15% for other rows, including constrained admission. The independent absolute limits still apply. A failing recorded verdict cannot pass a comparison. Review the absolute gates as well as changes against the saved reference.

The throughput command accepts an independent long-form CSV. Name every fixed workload axis in `--by`, separating fields with commas. Supply the driver, offered load, repetition and throughput column names independently. It pairs rounds at each load, reports the median and range of paired ratios and displays each client's highest median over tested loads. The peak row records both selected loads. The optional minimum ratio applies to every matched load and requires at least three pairs. A peak cannot compensate for a slower workload. Missing, non-finite, duplicate or mismatched samples fail validation.

For external runs with alternating meter and latency lines, use `python3 -I -B compare.py external --baseline au --twin twin --round run1/*.csv --round run2/*.csv --round run3/*.csv`. Each round needs all selected workloads, sizes and drivers. Meter counts are divided by completed commands, including every caller in a wave. Elapsed throughput and latency are compared only in uninstrumented CPU runs. A peak is the best observed median among the tested caller counts for one workload, payload, delay and wave count. The optional `--min-ratio` floor requires three paired runs and applies at each caller count.

Duplex results are local component costs. Real Redis throughput, network delay, TLS, persistence and tail latency require separate measurements.
