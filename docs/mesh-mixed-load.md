# Small RPCs beside bulk relay traffic

This report covers [#344 and #361](github-issue-acceptance.md#peer-transport):
isolating short RPCs from bulk transfers, and measuring small-RPC p99 beside
sustained and stalled bulk work.

**Result: diagnostic local evidence only.** The holdout rows are valid and
byte-verified, and all mixed rows overlap RPC and bulk operations. The frozen
policy still records 27 failed checks: 8 RPC p99 and 19 useful-throughput
checks. This does not pass the performance acceptance for either issue.

## Run shape and provenance

The local loopback comparison has two transports, seven profiles, four
counterbalanced repeats, and two runtime variants. That is 56 baseline/candidate
pairs and 112 rows in each campaign. Baseline runs use `isolation=0`; candidate
runs use `isolation=1`. Both variants use the same binary revision and binary
digest, so this measures the opt-in runtime setting rather than two code
revisions.

| Setting | Value |
| --- | --- |
| Binary source revision | `6f607d5ecfc482344cdd5b4e80449d9aab465a07` |
| Binary SHA-256, both variants | `1324b317338761724a0dacaf9ab47f72c03b952b7eff52026f061eaa6bae4d29` |
| Transport and link | HTTP/2 and HTTP/3 over local loopback |
| Per-run window | 1.5 s warmup, 14 s measurement |
| Connection and streams | one connection, five streams; two RPC slots and three bulk slots |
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
