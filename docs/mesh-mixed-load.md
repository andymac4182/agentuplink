# Small RPCs beside bulk relay traffic

## Six streams with FIFO handoff

**This holdout missed 21 checks.** Twelve were RPC p99 limits and nine
were throughput floors. All 535,554 operations returned the expected bytes
(365,480 calls and 170,074 bulk segments). No holdout run reported an error,
refusal or timeout. Each mixed run used one connection and showed both
kinds of traffic in flight together. The minimum overlap was 472 operations.

The same binary at `40f8da48b008c4d8ee2e28caefbf1e852d1e9d66` ran both
settings on shared macOS arm64 with Rust 1.100.1. The baseline used a
shared six-stream pool. The candidate reserved two slots for calls and four
for bulk transfers. The offered load was two calls and four bulk segments.
A call sent 256 bytes and received 1,024 bytes. A segment held 131,072 bytes.
The paused reader waited 125 ms. Each loopback trial used two workers, a
1.5 s warmup, a 14 s measurement window, seed 741 and at least 100 samples.
Four counterbalanced repeats produced 56 pairs for calibration and 56
fresh pairs for the holdout.

The [frozen policy](evidence/mesh-mixed/fifo-six-calibration.limits.json)
records the calibration medians and median absolute deviations. Three
relative deviations rounded up to five percentage points set each budget,
bounded to 10–25% for p99 growth and 5–20% for throughput loss. The
pre-run policy SHA-256 was
`bb440bb435bcc62a0c4afce60538564301b24262a18fe564f095317ba2440618`.
The [report](evidence/mesh-mixed/fifo-six-report.json) and
[224 trial records](evidence/mesh-mixed/fifo-six-trials.jsonl.gz) retain
both campaigns, queue peaks, charged bytes, resident memory and the
individual misses. The runner checkout changed between campaigns.
Both used the same `scripts/mesh-mixed-load.py` Git blob
`2d8e77f605f0d31b5b80c7098b33e2e25cef75d4` and executable SHA-256
`21c0799811c1d64bfae3de2239713955260562f895aa61b487f2c651301db979`.

Values show the median of four measurements for each setting, shared
pool → partitioned. Every pair must satisfy its own limits.

| Transport and profile | RPC p50 / p95 / p99 (ms) | Useful bulk MiB/s | Allowed p99 growth / minimum throughput ratio | p99 / throughput misses |
| --- | --- | --- | --- | --- |
| H2 `rpc-only` | 1.38 / 7.52 / 19.30 → 0.78 / 3.75 / 9.40 | — | +25% / — | 1 / 0 |
| H2 `bulk-up` | — | 22.72 → 28.25 | — / 0.80 | 0 / 0 |
| H2 `bulk-down` | — | 26.21 → 25.68 | — / 0.80 | 0 / 1 |
| H2 `bulk-down-paused` | — | 3.42 → 3.54 | — / 0.85 | 0 / 0 |
| H2 `mixed-up` | 6.04 / 25.35 / 60.34 → 7.29 / 35.78 / 78.22 | 21.39 → 15.70 | +25% / 0.80 | 2 / 3 |
| H2 `mixed-down` | 4.05 / 16.70 / 38.68 → 4.26 / 14.19 / 24.53 | 33.26 → 32.93 | +25% / 0.80 | 1 / 1 |
| H2 `mixed-down-paused` | 5.49 / 132.41 / 139.14 → 4.41 / 131.97 / 139.66 | 3.43 → 3.37 | +15% / 0.90 | 0 / 0 |
| H3 `rpc-only` | 2.04 / 8.47 / 18.46 → 2.09 / 10.78 / 24.11 | — | +25% / — | 3 / 0 |
| H3 `bulk-up` | — | 16.22 → 19.12 | — / 0.80 | 0 / 0 |
| H3 `bulk-down` | — | 14.58 → 16.92 | — / 0.80 | 0 / 0 |
| H3 `bulk-down-paused` | — | 3.76 → 3.71 | — / 0.95 | 0 / 1 |
| H3 `mixed-up` | 20.11 / 66.69 / 105.70 → 19.83 / 62.58 / 107.53 | 14.00 → 15.33 | +25% / 0.80 | 2 / 1 |
| H3 `mixed-down` | 16.57 / 51.19 / 96.76 → 17.99 / 67.05 / 110.34 | 19.85 → 15.46 | +25% / 0.80 | 1 / 2 |
| H3 `mixed-down-paused` | 2.25 / 11.90 / 25.56 → 2.48 / 13.81 / 29.08 | 3.71 → 3.67 | +25% / 0.95 | 2 / 0 |

HTTP/2 mixed downloads had a lower median p99 with the partition, but
one repeat missed both limits. Four p99 misses occurred without any bulk
traffic, and two throughput misses occurred without any calls. The host
was shared with builds. These runs establish concurrent progress and
correct responses, and leave the cause of the timing differences open.
The earlier five-stream experiment used a different binary and slot
count. It cannot isolate the effect of FIFO handoff. Keep isolation opt-in.

### Reproduce the six-stream run

Use a clean checkout of the executable revision above. Run the scripts from
a clean checkout containing the calibration helper. Keep both output
directories outside the checkout. The runner binds the configuration to
the actual executable digests and host. A local rebuild may require a new
calibration even at the same revision.

```sh
# In the executable checkout
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0
rev=40f8da48b008c4d8ee2e28caefbf1e852d1e9d66
test "$(git rev-parse HEAD)" = "$rev" || exit 1
cargo +1.100.1 build --locked -p tunnel-transport --example mesh_bench || exit 1
binary="$(cd "${CARGO_TARGET_DIR:-target}/debug/examples" && pwd)/mesh_bench"

# In the scripts checkout, in the same shell
out="$(mktemp -d)"
run_six_streams() {
  stage="$1"
  shift
  mkdir "$out/$stage" || return 1
  printf '%s\n' "$out/$stage" > "$out/$stage.outpath"
  python3.14 -I -B scripts/mesh-mixed-load.py --link loopback \
    --baseline-revision "$rev" --candidate-revision "$rev" \
    --baseline-binary "$binary" --candidate-binary "$binary" \
    --baseline-out "$out/$stage/baseline.jsonl" \
    --candidate-out "$out/$stage/candidate.jsonl" \
    --toolchain rustc-1.100.1 --streams 6 --rpc-slots 2 --bulk-slots 4 \
    --call-c 2 --bulk-k 4 --pause-ms 125 --bulk-bytes 131072 \
    --rounds 4 --warm-ms 1500 --duration-s 14 --min-samples 100 \
    "$@" > "$out/$stage.log"
}
run_six_streams calibration --calibration-only || exit 1
python3.14 -I -B scripts/mesh-mixed-calibration.py \
  --calibration "$out/calibration.outpath" --draft "$out/draft.json"
```

The draft uses only baseline samples and has no approval. Check each
median, deviation and limit. Save the approved copy as `$out/reviewed.json`
with `status` set to `reviewed`, a named `reviewed_by` and an ISO 8601
`reviewed_at` timestamp with offset. Freeze its digest before running
fresh pairs. A missed limit returns a nonzero status. Keep the log and
generate the report even when that happens.

```sh
digest="$(shasum -a 256 "$out/reviewed.json" | cut -d' ' -f1)"
status=0
run_six_streams holdout --threshold-policy "$out/reviewed.json" || status=$?
python3.14 -I -B scripts/mesh-mixed-report.py \
  --calibration "$out/calibration.outpath" --holdout "$out/holdout.outpath" \
  --policy "$out/reviewed.json" --expected-policy-sha256 "$digest" \
  --report-json "$out/report.json" --sanitized-evidence "$out/trials.jsonl.gz" || exit 1
test "$status" -eq 0
```

## Five streams before FIFO handoff

**The five-slot partition missed 27 performance checks.** Eight misses
concerned RPC p99 latency and 19 concerned useful bulk throughput. The
[RPC isolation and mixed-load trials](github-issue-acceptance.md#peer-transport)
verified the response bytes and observed concurrent RPC and bulk work in
every mixed holdout run. These local results leave performance acceptance open.

## Five-stream experiment design

The comparison uses two transports, seven profiles, four counterbalanced
repeats and two runtime settings. Each campaign includes 56 pairs, or 112
measurements. The same binary ran with `isolation=0` for the baseline and
`isolation=1` for the candidate. Both campaigns predate FIFO handoff.

| Setting | Value |
| --- | --- |
| Binary source revision | `6f607d5ecfc482344cdd5b4e80449d9aab465a07` |
| Binary SHA-256, both variants | `1324b317338761724a0dacaf9ab47f72c03b952b7eff52026f061eaa6bae4d29` |
| Transport and link | HTTP/2 and HTTP/3 over local loopback |
| Per-run window | 1.5 s warmup, 14 s measurement |
| Connection and streams | one connection, five streams with two RPC slots and three bulk slots |
| RPC load | concurrency 2, 256-byte request, 1,024-byte reply |
| Bulk load | two workers, four 128 KiB segments |
| Stalled-reader load | 125 ms pause on download profiles |
| Rounds | four counterbalanced repeats per transport/profile |
| Threshold policy | frozen SHA-256 `f9584388104d239d05b4661bea26be2b4f8a20d24fafc50ce628415da6de89ad` |

The binary predates the FIFO fix, so these measurements do not describe the
fixed implementation. The run records also name different runner commits for
calibration (`0ac809decb7770cf754e9b79dc37c065a61e8f98`) and holdout
(`21530c02a2728e1e5b92c77206cb378703348a4e`). Their mixed-load script blobs
differ only in loading the loopback helper once at startup; the holdout blob
matches the current pinned validator source. The reporter independently
revalidates both campaigns with that pinned source.

## Frozen per-profile limits

The holdout compares each candidate repeat with its matched baseline repeat.
The RPC limit caps candidate p99 growth; the bulk floor applies to the ratio
of verified useful bytes per second.

| Transport / profile | Maximum RPC p99 regression | Minimum useful bulk throughput ratio |
| --- | ---: | ---: |
| H2 `rpc-only` | 25% | — |
| H2 `bulk-up` | — | 0.80 |
| H2 `bulk-down` | — | 0.80 |
| H2 `bulk-down-paused` | — | 0.95 |
| H2 `mixed-up` | 25% | 0.80 |
| H2 `mixed-down` | 25% | 0.80 |
| H2 `mixed-down-paused` | 10% | 0.85 |
| H3 `rpc-only` | 25% | — |
| H3 `bulk-up` | — | 0.80 |
| H3 `bulk-down` | — | 0.80 |
| H3 `bulk-down-paused` | — | 0.95 |
| H3 `mixed-up` | 15% | 0.80 |
| H3 `mixed-down` | 25% | 0.80 |
| H3 `mixed-down-paused` | 25% | 0.90 |

## Holdout performance

Latency values are medians of the four per-run percentiles, in p50/p95/p99
order. Throughput is useful verified MiB/s, also the median of four runs. A
ratio above 1.00 means the isolated variant moved more useful bulk bytes. The
policy evaluates each matched pair, so an aggregate median can improve while
individual pairs still miss a limit.

| Transport / profile | RPC p50/p95/p99 ms, base → isolated | Useful bulk MiB/s, base → isolated (ratio) | Misses, p99 / throughput | Per-profile reading |
| --- | --- | --- | --- | --- |
| H2 `rpc-only` | 2.16/12.71/32.79 → 1.85/10.78/27.08 | — | 0 / — | RPC-only control; all four p99 checks met. |
| H2 `bulk-up` | — | 18.12 → 28.31 (1.56) | — / 1 | Upload-only; one isolated run missed its throughput floor. |
| H2 `bulk-down` | — | 27.27 → 34.89 (1.28) | — / 0 | Download-only; all throughput checks met. |
| H2 `bulk-down-paused` | — | 3.22 → 2.65 (0.82) | — / 4 | Paused reader; all four isolated runs missed the 0.95 floor. |
| H2 `mixed-up` | 6.39/39.60/89.54 → 4.86/21.50/45.28 | 15.25 → 21.92 (1.44) | 0 / 0 | RPCs beside uploads; all checks met. |
| H2 `mixed-down` | 5.52/25.81/64.47 → 3.65/18.51/40.10 | 21.18 → 29.46 (1.39) | 1 / 1 | RPCs beside downloads; one p99 and one throughput check missed. |
| H2 `mixed-down-paused` | 13.68/142.71/156.44 → 11.78/141.14/151.76 | 2.54 → 2.55 (1.01) | 0 / 0 | RPCs beside a paused download; all checks met. |
| H3 `rpc-only` | 3.47/18.87/41.91 → 3.62/23.86/51.88 | — | 2 / — | RPC-only control; two p99 checks missed despite the median staying within 25%. |
| H3 `bulk-up` | — | 14.93 → 10.60 (0.71) | — / 2 | Upload-only; two throughput checks missed. |
| H3 `bulk-down` | — | 15.79 → 23.35 (1.48) | — / 1 | Download-only; one throughput check missed. |
| H3 `bulk-down-paused` | — | 3.66 → 2.83 (0.77) | — / 4 | Paused reader; all four isolated runs missed the 0.95 floor. |
| H3 `mixed-up` | 17.57/65.15/106.93 → 10.98/47.72/86.17 | 12.29 → 16.38 (1.33) | 1 / 1 | RPCs beside uploads; one p99 and one throughput check missed. |
| H3 `mixed-down` | 20.78/84.74/152.82 → 14.00/53.82/95.82 | 10.61 → 15.97 (1.50) | 1 / 1 | RPCs beside downloads; one p99 and one throughput check missed. |
| H3 `mixed-down-paused` | 1.68/11.47/29.45 → 2.30/16.08/36.77 | 3.52 → 2.71 (0.77) | 3 / 4 | Paused reader; three p99 checks and all four throughput checks missed. |

## Byte and resource checks

The native validator accepted all 112 holdout rows. Each row had exactly one
peer dial. All 48 mixed rows reported positive RPC/bulk overlap. The validator
rechecked request and reply counts and exact byte totals before crediting useful
work.

| Holdout load class | Load rows | Verified operations | Request bytes | Reply bytes | Useful bytes | Errors / timeouts / refusals |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| RPC | 64 | 254,329 | 65,108,224 | 260,432,896 | 325,541,120 | 0 / 0 / 0 |
| Bulk | 96 | 162,978 | 8,996,651,008 | 12,365,201,408 | 21,361,852,416 | 0 / 0 / 0 |

The following resource figures are for the isolated holdout variant. Queue and
user-charged bytes are maxima across the four repeats. RSS is the maximum
`wait4` peak for each process. CPU is the median `wait4` CPU seconds across the
four repeats. Client and server peaks remain separate.

| Transport / profile | Peak queue / charged bytes | Wait4 peak RSS MiB, client / server | Wait4 CPU seconds, client / server |
| --- | --- | --- | --- |
| H2 `rpc-only` | 0 / 4,960 | 11.33 / 11.33 | 2.91 / 3.23 |
| H2 `bulk-up` | 2 / 529,088 | 11.86 / 11.91 | 5.09 / 6.60 |
| H2 `bulk-down` | 2 / 529,088 | 11.69 / 11.52 | 3.73 / 3.58 |
| H2 `bulk-down-paused` | 2 / 396,816 | 11.45 / 11.45 | 0.44 / 0.37 |
| H2 `mixed-up` | 2 / 534,048 | 12.03 / 11.97 | 4.57 / 6.58 |
| H2 `mixed-down` | 2 / 534,048 | 11.61 / 11.64 | 3.39 / 4.67 |
| H2 `mixed-down-paused` | 2 / 401,776 | 11.56 / 11.56 | 0.49 / 0.50 |
| H3 `rpc-only` | 0 / 4,960 | 12.84 / 12.83 | 3.49 / 3.44 |
| H3 `bulk-up` | 2 / 529,088 | 13.45 / 13.17 | 7.16 / 5.56 |
| H3 `bulk-down` | 2 / 396,816 | 14.31 / 13.98 | 6.62 / 8.19 |
| H3 `bulk-down-paused` | 1 / 396,816 | 14.22 / 13.72 | 1.70 / 1.38 |
| H3 `mixed-up` | 2 / 401,776 | 13.31 / 13.56 | 6.55 / 8.58 |
| H3 `mixed-down` | 2 / 534,048 | 13.69 / 14.11 | 5.01 / 6.77 |
| H3 `mixed-down-paused` | 1 / 534,048 | 13.77 / 13.73 | 4.93 / 5.09 |

## Sanitized evidence and regeneration

[`report.json`](evidence/mesh-mixed/report.json) contains policy limits,
calibration and holdout summaries, per-profile interpretations, and SHA-256
digests of the original JSONL and log bytes. The deterministic gzip
[`trials.jsonl.gz`](evidence/mesh-mixed/trials.jsonl.gz) contains 224 selected
per-row measurements (27,840 compressed bytes). It excludes input paths, host
details, credentials, and raw request or reply payloads. The policy file and
source measurements were read without modification.

To report another matched campaign, provide its two `.outpath` files and the
reviewed policy's expected digest. The output paths must be new files.

```sh
python3.14 -I -B scripts/mesh-mixed-report.py \
  --calibration <calibration.outpath> \
  --holdout <paired-holdout.outpath> \
  --policy <reviewed-policy.json> \
  --expected-policy-sha256 <reviewed-policy-sha256> \
  --report-json <new-report.json> \
  --sanitized-evidence <new-trials.jsonl.gz>
```

The reporter runs the bundled `scripts/mesh-mixed-load.py` and records
its SHA-256. The recorded five-slot run used
`7d0ac0311a82a370ac75f4f862804704504782839c58a445fc2919fad9590595`.
No Git history is needed. A successful run reproduces the native validation,
summaries and threshold failures in the runner log. Check
`holdout.log_verdict` and `holdout.threshold_misses_by_kind` for the
performance result.
