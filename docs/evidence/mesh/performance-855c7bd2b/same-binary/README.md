# Redis control with one executable

Across eight workloads, a single binary measured against itself produced
median paired p99 ratios of **0.714–1.086** and throughput ratios
of **0.905–1.095**. Reversing the order changed
which label had lower latency in four of eight cases and higher
throughput in two of eight. The [two-revision run](../order-control/README.md)
had six latency reversals and three throughput reversals.

Both labels ran the same dev build of the cache benchmark from
`855c7bd2b`. The SHA-256 of the executable before and after the run was
`3263b30d8ad54000eedcd3c7ff0c41f79899e63e735ee5661f440cc4e0483a21`.
The benchmark verified 1,217,541 operations under A and
1,172,725 under B. All operations completed without errors,
refusals, timeouts or mismatched results.

## Reading the ratios

A and B are the two scheduling labels `baseline` and `candidate`.
Each pair of absolute values shows A then B. Ratios use B divided by A
within each matched repeat, then take the median. A ratio of 1 means
the readings agree. The order columns show the A-first and B-first
medians separately, with four pairs in each group.

| Workload | Callers | Script | p99 (µs) | p99 ratio | By order | Operations/s | Rate ratio | By order |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Read | 1 | EVAL | 116 / 99 | 0.799 | 0.596 / 0.907 | 16,423 / 16,790 | 1.078 | 1.142 / 1.035 |
| Read | 1 | EVALSHA | 123 / 100 | 0.714 | 0.661 / 0.836 | 14,563 / 15,044 | 1.095 | 1.085 / 1.097 |
| Read | 2 | EVAL | 133 / 148 | 1.058 | 1.119 / 1.023 | 26,263 / 24,167 | 0.905 | 0.949 / 0.861 |
| Read | 2 | EVALSHA | 139 / 155 | 1.073 | 0.921 / 1.204 | 24,322 / 22,671 | 0.915 | 1.013 / 0.823 |
| Coordination | 1 | EVAL | 294 / 325 | 1.086 | 0.963 / 1.113 | 4,960 / 4,922 | 1.008 | 1.029 / 0.997 |
| Coordination | 1 | EVALSHA | 518 / 541 | 0.904 | 0.816 / 2.117 | 2,679 / 2,550 | 0.998 | 0.998 / 0.893 |
| Coordination | 2 | EVAL | 404 / 390 | 0.990 | 0.953 / 1.023 | 8,313 / 7,402 | 0.931 | 0.995 / 0.883 |
| Coordination | 2 | EVALSHA | 786 / 635 | 0.861 | 0.819 / 0.869 | 3,714 / 3,967 | 1.048 | 1.100 / 1.017 |

The [sequence](order), workload arguments, two Tokio workers and
ten-core M1 Pro match the [earlier method](../order-control/README.md#method). A fresh disposable server
served all eight processes in this run. The [start snapshots](host-load.json)
show one-minute load averages of 5.56 to 12.17. The first six
snapshots showed no running Rust compiler. The last two showed two
compiler processes each. A start snapshot cannot establish the load throughout each run.

Order and load can affect this comparison even when the code is identical.
The control ran at a different time from the two-revision comparison,
so subtracting its ratios would give a misleading correction. Keep the
[release decision](../README.md#combined-release-decision) unchanged.

## Replay

Run from the repository root. The verifier checks all eight compressed
files, both revision labels, the recorded order and the verified counts.
It recomputes the ratios and the digests of the decompressed records.
Running either dataset through the other revision check fails.

```sh
perf=docs/evidence/mesh/performance-855c7bd2b
python3 -I -B "$perf/order-control/replay.py" "$perf" "$perf/same-binary" --same-candidate |
  cmp - "$perf/same-binary/summary.json"
```
