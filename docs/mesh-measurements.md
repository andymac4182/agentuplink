# Peer, cache and coordination measurements

The cache, coordination, hedge and crash runs used [source 2e9ad5f3c](https://github.com/andymac4182/agentuplink/commit/2e9ad5f3c9e078524728932d6fdd0cc854c4dd10)
on macOS 27.0 arm64, ten logical cores, Rust 1.95.0, the unoptimized dev
profile with debug information and incremental compilation disabled, and
Redis 8.10.3 for the Redis cases. Other builds used the same host. The
variation between repeats is large enough that these results should not
set a release threshold or change a default.

## Cache reads and coordinated fills

[Download the raw Redis measurements](evidence/mesh/redis-load.jsonl.gz).
The 48 measured windows verified 222,202 logical operations and 910,139,392
useful bytes. Each request used a 4,096-byte seeded value. A cache read
checked its exact bytes. A coordination operation acquired a lease,
completed it and read back the fenced publication. Only a verified result
earned payload credit. No trial reported an error, refusal, retry, corrupt
reply, duplicate or timeout.

Every row summarizes three 1.5-second windows after 500 ms of warmup each.
The two implementations alternated which ran first. Both used a single
disposable primary and two reusable connections with the same queue limits.
Every trial reached the declared number of simultaneous requests, with no
artificial delay. This establishes the offered concurrency. It cannot locate
a Redis throughput ceiling. The adapter exposes neither the internal queue
time nor wire bytes per request, so these fields are empty and unknown
respectively.

The operation count spans all three windows. Rates are medians with the
full range in parentheses. Latencies are the median of the per-window
nearest-rank quantiles, except for the worst column, which is the largest
sample across all three. The clock runs from submission through verification.

| Operation | Concurrent calls | Script | Operations | Operations/s (range) | MiB/s | p50 ms | p95 ms | p99 ms | Worst ms |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cache read | 1 | EVAL | 10352 | 1856.0 (1841.3–3204.0) | 7.25 | 0.229 | 1.722 | 5.022 | 103.723 |
| Cache read | 1 | EVALSHA | 8816 | 1567.3 (1425.3–2884.7) | 6.12 | 0.209 | 2.138 | 6.560 | 53.973 |
| Cache read | 2 | EVAL | 53690 | 8590.7 (6085.3–21117.3) | 33.56 | 0.071 | 0.610 | 2.851 | 101.005 |
| Cache read | 2 | EVALSHA | 17432 | 3624.0 (3378.0–4619.3) | 14.16 | 0.219 | 1.691 | 5.287 | 35.937 |
| Cache read | 4 | EVAL | 25254 | 6035.3 (3302.7–7498.0) | 23.58 | 0.208 | 2.075 | 6.317 | 163.447 |
| Cache read | 4 | EVALSHA | 19125 | 3938.0 (3804.7–5007.3) | 15.38 | 0.221 | 2.729 | 11.007 | 155.397 |
| Cache read | 8 | EVAL | 26588 | 5441.3 (4888.0–7396.0) | 21.26 | 0.618 | 4.999 | 12.406 | 115.781 |
| Cache read | 8 | EVALSHA | 18544 | 4566.0 (3013.3–4783.3) | 17.84 | 0.528 | 6.032 | 26.498 | 139.018 |
| Coordinated fill | 1 | EVAL | 2617 | 559.3 (413.3–772.0) | 2.18 | 0.874 | 4.867 | 15.334 | 96.814 |
| Coordinated fill | 1 | EVALSHA | 1359 | 247.3 (200.0–458.7) | 0.97 | 1.144 | 15.507 | 32.844 | 146.475 |
| Coordinated fill | 2 | EVAL | 5741 | 1080.7 (974.0–1772.7) | 4.22 | 0.680 | 6.821 | 21.059 | 99.186 |
| Coordinated fill | 2 | EVALSHA | 3096 | 720.0 (529.3–814.7) | 2.81 | 1.611 | 8.208 | 19.854 | 59.372 |
| Coordinated fill | 4 | EVAL | 5959 | 1350.0 (1112.7–1510.0) | 5.27 | 1.113 | 10.819 | 37.173 | 123.281 |
| Coordinated fill | 4 | EVALSHA | 4244 | 964.0 (848.0–1017.3) | 3.77 | 1.992 | 13.365 | 29.537 | 132.523 |
| Coordinated fill | 8 | EVAL | 12049 | 3044.0 (1238.7–3750.0) | 11.89 | 1.837 | 7.223 | 22.314 | 110.853 |
| Coordinated fill | 8 | EVALSHA | 7336 | 1404.0 (833.3–2653.3) | 5.48 | 3.460 | 18.066 | 38.067 | 95.091 |

Direct EVAL had the higher median throughput at all eight points in this
run. An earlier full-window run on the same implementation reversed the
ordering at some points. The raw per-window records preserve these host
effects in the measured distribution. Two earlier exploratory trials with
a 40,000-operation cap ended before the full window. They are excluded
from the table.

### Reproduce

Use a disposable loopback Redis as described in the
[driver guide](../crates/mesh-cache-distributed/examples/cache_coordination_load.md).
Keep that process running through all four concurrency points. The example
uses process-specific keys in a dedicated namespace and leaves a generation
counter. The split invocations keep each run below the two-million-slot cap.

```sh
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
export AGENT_UPLINK_REVISION="$(git rev-parse HEAD)"
export AGENT_UPLINK_TOOLCHAIN="$(rustc +1.95.0 --version)"
export REDIS_TWIN_TEST_ADDRESS=127.0.0.1:16379
out="$(mktemp -d)"
for c in 1 2 4 8; do
  cargo +1.95.0 run --locked -p mesh-cache-distributed \
    --features coordination,redis --example cache_coordination_load -- \
    --workload all --connections 2 --queue-commands 128 --queue-bytes 4194304 \
    --payload-bytes 4096 --seed 741 --concurrency "$c" --max-operations 100000 \
    --warmup-ms 500 --duration-ms 1500 --timeout-ms 10000 \
    --minimum-samples 32 --repeats 3 --output "$out/load-$c.jsonl" || exit 1
done
cat "$out"/load-*.jsonl > "$out/redis-load.jsonl"
```

## Hedge latency and waste

[Download the raw hedge measurements](evidence/mesh/hedge.jsonl.gz).
The production peer scheduler and private staging verifier ran against
controlled readers with seed 741, concurrency one and 4,096-byte values.
The primary always started first. For the first-byte case the fixture
delayed the primary by 120 ms. For the midstream case it delayed the first
byte by 1 ms and stalled for 120 ms after the first 1,024 bytes. The hedge
could start after 40 ms. Four matched pairs alternated order with 16
operations per variant per pair. Each table row covers 64 completed reads
and 262,144 useful bytes.

| Primary | Hedge | Median p50 ms | Median p95 ms | Median alternate start ms | Attempts | Discarded bytes per read |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Fast | Off | 0.198 | 2.164 | — | 64 | 0 |
| Fast | On | 0.170 | 3.491 | — | 64 | 0 |
| First-byte stall | Off | 123.032 | 132.445 | — | 64 | 0 |
| First-byte stall | On | 45.105 | 62.023 | 42.344 | 128 | 0 |
| Midstream stall | Off | 126.917 | 155.100 | — | 64 | 0 |
| Midstream stall | On | 45.812 | 66.584 | 42.683 | 128 | 1,024 |

The alternate won all 128 hedged stall cases. The first-byte case paid
for a second request without discarding payload. The midstream case
discarded 65,536 bytes before cancellation. There were zero loser bytes
after cancellation and zero origin calls. Each read used at most two
attempts and two in-flight peers. Every stage was released, and the
slowest verified read took less than 165 ms under a 300 ms read deadline.
These byte counts cover synthetic payload, excluding protocol framing.

With the same Rust and revision environment as above, run the following.

```sh
cargo +1.95.0 run --locked -p mesh-cache-distributed \
  --features hedge-qualification --example hedge_qualification -- \
  --seed 741 --rounds 4 --operations 16 --output "$out/hedge.jsonl"
```

## Abrupt peer loss

[Read the ten process records](evidence/mesh/crash.jsonl).
Each trial ran a private Redis, an unrelated healthy peer and two successive
peer processes. Before killing the first child without a handshake, the
fixture checked a 10-byte staged prefix, a waiting caller, and a live
lease and advertisement with the expected generation. It reaped the
unsuccessful child and attempted checkout on the old route before changing
the route. Each replacement had a new process ID and a higher lease generation.

| Event after initiating the kill | Minimum ms | Median ms | Maximum ms |
| --- | ---: | ---: | ---: |
| Transfer returned and pool observed loss | 0 | 0 | 2 |
| New checkout rejected on the old route | 0 | 1 | 3 |
| Lease and advertisement gone | 780 | 802.5 | 806 |
| Replacement checkout | 793 | 815 | 850 |
| Verified recovery | 809 | 831.5 | 881 |

Times use whole milliseconds, so a zero can represent a sub-millisecond
observation. The lease and advertisement TTLs were 800 ms from renewal,
with 150 ms renewal intervals. The healthy control completed 1,117 requests
without an error. Every trial discarded the partial stage, committed one
verified replacement and observed exactly one uncertain completion. The
caller reconciled by reading the publication, with zero origin calls or
automatic replays. All listeners were reusable and stream capacity returned.

The [process test](../crates/mesh-cache-distributed/tests/process_peer_crash_qualification.rs)
starts and reaps its own fixtures with `redis-server` on `PATH`. Each output
line tagged `MESH_PROCESS_CRASH_QUALIFICATION` contains one result. The
published JSONL adds the revision and repeat number to each record.

```sh
for trial in 1 2 3 4 5 6 7 8 9 10; do
  cargo +1.95.0 test --locked -p mesh-cache-distributed \
    --features coordination,redis --test process_peer_crash_qualification -- \
    --ignored --exact abrupt_peer_process_crash_recovers_bounded_work \
    --nocapture --test-threads=1 || exit 1
done
```

## Forwarded peer calls

At eight callers, the reserved bulk slots sat idle. The partition limited
RPCs to four active streams on each connection, while the shared pool
reached eight. Median queue p99 rose from 0.038 to 28.687 ms on HTTP/2 and
from 0.031 to 29.456 ms on HTTP/3. Both carriers had lower median throughput
with the partition at this load. At lower concurrency the ordering varied.
Builds were running on the same host. This comparison changes the revision
and enables isolation together. See the [same-binary experiment](mesh-mixed-load.md)
for a separate comparison of the setting.

The [64 raw windows](evidence/mesh/rpc-load.jsonl.gz) contain 341,822
verified requests and replies, or 437,532,160 useful bytes. Every call
made one attempt. There were zero errors, rejections, refusals, retries,
duplicate attempts, corrupt responses and timeouts. Wire bytes are unknown.
Each trial measured six seconds of closed-loop submissions after 1.5 s of
warmup. Latency runs from submission through verification, including
admission delay. The nested measurement counts only calls submitted
during the window, including 240 that finished during the bounded drain.
Warmup submissions receive no credit. Every trial reached the requested
number of in-flight callers and stayed below the operation cap.

The shared pool used `6f607d5ecfc482344cdd5b4e80449d9aab465a07` (baseline).
The partition used `40f8da48b008c4d8ee2e28caefbf1e852d1e9d66` (candidate).
Both used identical benchmark and measurement sources with the default
relay adapter, two workers, one reused loopback connection, eight streams,
8,192 queue entries and an 8 MiB connection body limit. The partition
reserved four streams per class. Each request carried 256 bytes and each
response 1,024. No link impairment was configured. The runner at
`ef4e87f0eb057e3569cc74c7602dfe3870a83ea2` recorded the binary hashes and
alternated which variant ran first. The host was an Apple M1 Pro with
ten logical cores and 16 GiB of memory, macOS 27.0 arm64 and Rust 1.100.1.

Counts sum four repeats. Rates and quantiles are medians of the four
per-window values. Parentheses give the rate range. Worst latency,
peak active streams and peak queue depth are maxima. Both latency and
queue delay use nearest rank with at least 100 samples per window.

| Peer | Callers | Build | Calls | Calls/s (range) | MiB/s | p50 ms | p95 ms | p99 ms | Worst ms | Queue p99 ms | Peak active / queued |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| H2 | 1 | baseline | 10598 | 405.1 (385.7–570.5) | 0.49 | 1.096 | 7.718 | 22.586 | 126.357 | 0.037 | 1 / 0 |
| H2 | 1 | candidate | 11784 | 437.3 (288.5–800.8) | 0.53 | 1.168 | 6.698 | 20.254 | 128.859 | 0.069 | 1 / 0 |
| H2 | 2 | baseline | 20234 | 844.4 (710.0–973.5) | 1.03 | 1.640 | 6.471 | 13.933 | 77.886 | 0.045 | 2 / 0 |
| H2 | 2 | candidate | 19127 | 732.6 (597.0–1125.7) | 0.89 | 1.764 | 7.943 | 18.189 | 95.426 | 0.091 | 2 / 1 |
| H2 | 4 | baseline | 26874 | 1031.1 (881.7–1535.2) | 1.26 | 2.315 | 11.221 | 23.073 | 146.996 | 0.052 | 4 / 0 |
| H2 | 4 | candidate | 36226 | 1467.0 (693.7–2410.0) | 1.79 | 1.852 | 8.778 | 18.153 | 138.689 | 0.054 | 4 / 2 |
| H2 | 8 | baseline | 42442 | 1637.8 (1161.8–2636.2) | 2.00 | 3.148 | 15.024 | 29.282 | 154.937 | 0.038 | 8 / 0 |
| H2 | 8 | candidate | 23881 | 952.3 (907.0–1168.5) | 1.16 | 5.318 | 23.188 | 48.649 | 215.779 | 28.687 | 4 / 8 |
| H3 | 1 | baseline | 6953 | 284.2 (242.0–348.5) | 0.35 | 2.374 | 9.747 | 20.872 | 139.822 | 0.036 | 1 / 0 |
| H3 | 1 | candidate | 6186 | 262.4 (182.8–323.3) | 0.32 | 2.504 | 10.815 | 28.942 | 110.717 | 0.143 | 1 / 0 |
| H3 | 2 | baseline | 12031 | 481.7 (405.5–636.3) | 0.59 | 2.670 | 11.454 | 26.594 | 119.264 | 0.048 | 2 / 0 |
| H3 | 2 | candidate | 14903 | 613.7 (418.2–838.3) | 0.75 | 2.206 | 9.277 | 17.425 | 120.950 | 0.074 | 2 / 1 |
| H3 | 4 | baseline | 24343 | 887.8 (730.7–1550.8) | 1.08 | 2.915 | 12.424 | 21.998 | 85.531 | 0.029 | 4 / 0 |
| H3 | 4 | candidate | 26884 | 940.3 (683.3–1916.7) | 1.15 | 2.849 | 13.154 | 26.722 | 88.856 | 0.039 | 4 / 3 |
| H3 | 8 | baseline | 27485 | 1036.5 (571.7–1936.2) | 1.27 | 5.380 | 20.453 | 44.347 | 194.366 | 0.031 | 8 / 0 |
| H3 | 8 | candidate | 31871 | 800.1 (652.7–3059.0) | 0.98 | 7.141 | 25.958 | 49.480 | 148.343 | 29.456 | 4 / 8 |

### Reproduce the paired sweep

The measured baseline predates a rebase. Its benchmark change landed in
`fbd1acd7497d090176fbbba694ddbf6799f37a87` with the same patch ID,
but the workspace manifest, QUIC vendor tree and some other crates had
changed. Keep the original identity on the archived results. A fresh
checkout can recover the measured build inputs from two public commits.

```sh
landed=fbd1acd7497d090176fbbba694ddbf6799f37a87
base=0e96d6190fa24db961583f4b53ab3154465c9cfd
scratch="$(mktemp -d)"
git archive "$landed" | tar -xf - -C "$scratch"
git archive "$base" Cargo.toml vendor/quinn-proto \
  crates/tunnel-catalog/tests/redis_catalog/dates.rs \
  crates/tunnel-exit-core/src/m2_runtime/tests/handover_end.rs \
  crates/tunnel-relay-engine/src/actor/dispatch/data_attach.rs \
  crates/tunnel-relay-engine/src/actor_idle_park.rs \
  crates/tunnel-relay-engine/src/actor_idle_park_tests.rs \
  crates/tunnel-test-harness/examples/relay_fleet/call.rs \
  crates/tunnel-test-harness/examples/relay_fleet/prepare.rs |
  tar -xf - -C "$scratch"
```

The resulting Cargo configuration, toolchain file, root manifest, lock,
crate sources and vendored dependencies match all 1,716 files from the
measured baseline. Documentation and CI files in this scratch directory
come from the landed revision. Use the scratch directory for the baseline
build if the original commit is unavailable.

In each source directory, run the build below and save
the absolute executable paths as `before_binary` and `after_binary`.
Use separate target directories for the two builds.

```sh
CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 \
  cargo +1.100.1 build --locked -p tunnel-transport --features http3 --example mesh_bench
printf '%s/mesh_bench\n' "$(cd "${CARGO_TARGET_DIR:-target}/debug/examples" && pwd)"
```

In the clean runner checkout, use a new directory outside the repository.
The runner starts and stops each synthetic peer pair. Calibration mode
validates the raw measurements without assigning a release threshold.

```sh
before=6f607d5ecfc482344cdd5b4e80449d9aab465a07
after=40f8da48b008c4d8ee2e28caefbf1e852d1e9d66
out="$(mktemp -d)"
for c in 1 2 4 8; do
  mkdir "$out/c$c"
  python3.14 -I -B scripts/mesh-mixed-load.py --link loopback --profile rpc-only \
    --baseline-revision "$before" --candidate-revision "$after" \
    --baseline-binary "$before_binary" --candidate-binary "$after_binary" \
    --baseline-out "$out/c$c/baseline.jsonl" --candidate-out "$out/c$c/candidate.jsonl" \
    --toolchain rustc-1.100.1 --streams 8 --rpc-slots 4 --bulk-slots 4 --workers 2 \
    --call-c "$c" --call-in 256 --call-out 1024 --rounds 4 --warm-ms 1500 \
    --duration-s 6 --seed 741 --min-samples 100 --calibration-only > "$out/c$c.log" || exit 1
  cat "$out/c$c/baseline.jsonl" "$out/c$c/candidate.jsonl" >> "$out/rpc-load.jsonl"
done
```

Use `loads[0].measurement.measurement` for the verified numerator, raw
nanosecond samples and queue distribution. Compare the same mode, round,
concurrency and `match_id` across variants. Run
`cargo +1.95.0 test --locked -p mesh-test-support --lib measurement::tests`
for the known quantile, insufficient samples, delayed reader, retries,
duplicate attempts, corrupt replies and failure accounting fixtures.

### Concurrent admission checks

Four RPC slots should admit two or four simultaneous RPCs without a
queue when the bulk class is idle. The single admission turn queued a
second probe even when there was free capacity. At `c8fcc9ccc` the
immediate probes can run together. A queued request still takes every
turn permit, so later arrivals cannot jump ahead of it.

Both versions ran the sweep above at two and four callers with the same
four RPC and four bulk slots. Each cell is **before / after** for the
partitioned path. Saturation events and verified calls are sums across
four repeats. Queue depth is the maximum and p99 values are medians of
the four per-trial quantiles.

| Carrier | Callers | Saturation events | Peak queue | Call p99 ms | Queue p99 ms | Verified calls |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| H2 | 2 | 23 / 0 | 1 / 0 | 15.547 / 7.610 | 0.059 / 0.027 | 29131 / 42446 |
| H2 | 4 | 65 / 0 | 3 / 0 | 13.318 / 20.322 | 0.050 / 0.042 | 48801 / 31353 |
| H3 | 2 | 16 / 0 | 1 / 0 | 20.271 / 13.431 | 0.054 / 0.038 | 15889 / 26684 |
| H3 | 4 | 24 / 0 | 2 / 0 | 28.623 / 39.137 | 0.062 / 0.069 | 21911 / 23974 |

The 64 trials include an unpartitioned control for each partitioned run.
All 500,434 calls and 640,555,520 application bytes verified with zero
refusals, timeouts, errors, retries or duplicate attempts. The 128
saturations on the older partition disappeared. The host also ran builds,
and the four-caller latency increased on both carriers. These measurements
establish the queue behavior at or below capacity. They do not establish
a general latency gain or cover a stalled bulk transfer.

For the [raw trials](evidence/mesh/admission-probes.jsonl.gz), the
uncompressed SHA-256 is `b0b9cad680ab407f35bb253f31de93d307a1ad41f065e811a0ce2afd838c7e16`. Build
`90ab47180ddcdc322899f1dc5d73cd85c7d47453` and
`c8fcc9ccccb6a0243714c5a55b861aa1163423d4` as above. Use the latter
runner with the same revision and binary for both sides of each invocation.
The runner labels the shared control `baseline` and the partitioned path
`candidate`. Run the earlier binary then the later one at two callers
and reverse that order at four. Keep the same warmup, six-second window,
payloads, stream limits, seed and counterbalanced order within each run.

## Check the records

Each digest is SHA-256 over the uncompressed JSONL bytes.

| Record | SHA-256 |
| --- | --- |
| Forwarded peer calls | `9d664f531608cce93e51eead3248079a325a50cdbff2a08a16db099eaaa7b13f` |
| Redis load | `27573526f472cb194fc37f2978a7fead265ca9c41d4acf885fdfd87b346f0f2f` |
| Hedge | `b620b7d4ed717582cfe0d51c7a7d9e6a37965fe6dafd9e5f9802eb1a41a4050a` |
| Crash | `663bbeb7fea997060f80292fa66734d632f9c5258b4d5e4f7329f51499265037` |
