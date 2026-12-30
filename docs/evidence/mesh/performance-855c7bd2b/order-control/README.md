# Redis comparison with balanced run order

This diagnostic leaves the [original failed decision](../README.md) in
place. The baseline completed and verified 1,150,428 operations
and the candidate completed and verified 1,107,750. Neither
recorded errors, failures, refusals, rejections or timeouts.

The candidate had a higher median paired p99 and lower median paired
throughput in seven of eight workloads. One-caller EVAL reads were the
exception. For two-caller EVAL reads, the median p99 ratio was 1.779
when the baseline went first and 1.036 in the reverse order. For one-caller
EVAL coordination, it moved from 0.953 to 2.160. Reversing order changes
which build looks faster for several cases and leaves other deficits intact.

The cache workload and shared connection request code match between the
two revisions. The production changes in `redis-transport` add exclusive
CLIENT settings. The request classifier changes are tests. Different
executables and background load still prevent attributing these differences
to one code change. The [same-executable control](../same-binary/README.md) measures how much
ratios moved when the build stayed fixed. A repeat with controlled host
load remains necessary before claiming a cause.

## Results

Each row pairs eight observations per revision by block and repeat.
The two absolute columns show the baseline and candidate medians.
The ratios divide the candidate by its paired baseline before taking
the median. A smaller latency ratio and a larger throughput ratio favor
the candidate. The last two columns show the ratios with the baseline
first and with the candidate first, four pairs per group.

| Workload | Callers | Command | p99 (µs) | Operations/s | p99 ratio | Rate ratio | p99 by order | Rate by order |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Read | 1 | EVAL | 141 / 133 | 15,263 / 15,764 | 0.915 | 1.038 | 0.915 / 1.125 | 1.128 / 1.038 |
| Read | 1 | EVALSHA | 126 / 145 | 14,892 / 14,515 | 1.052 | 0.964 | 0.858 / 1.387 | 1.063 / 0.915 |
| Read | 2 | EVAL | 169 / 225 | 26,591 / 25,834 | 1.122 | 0.980 | 1.779 / 1.036 | 0.732 / 0.999 |
| Read | 2 | EVALSHA | 184 / 203 | 24,288 / 22,412 | 1.178 | 0.896 | 0.837 / 1.178 | 1.087 / 0.896 |
| Coordination | 1 | EVAL | 420 / 442 | 4,438 / 4,162 | 1.170 | 0.898 | 0.953 / 2.160 | 0.948 / 0.785 |
| Coordination | 1 | EVALSHA | 565 / 837 | 2,544 / 2,311 | 1.209 | 0.914 | 1.105 / 1.400 | 0.983 / 0.877 |
| Coordination | 2 | EVAL | 532 / 558 | 7,393 / 7,383 | 1.036 | 0.919 | 0.853 / 1.290 | 0.919 / 0.917 |
| Coordination | 2 | EVALSHA | 712 / 879 | 3,511 / 3,434 | 1.100 | 0.981 | 0.965 / 1.569 | 1.030 / 0.976 |

The direction changed between the two orders in 6 of eight
latency comparisons and 3 of eight throughput comparisons.
Both revisions ran on a shared ten-core M1 Pro. The [host snapshots](host-load.json)
at each process start show one-minute load averages of 10.89 to 19.22
and one or two Rust compiler processes outside the stopped state. Other builds and
tests were already running when collection began. These snapshots cannot
describe all contention within each window. Run order, time and changing
host load remain possible explanations for differences between groups.

## Method

The [recorded sequence](order) puts the baseline first in blocks one
and four, and the candidate first in blocks two and three. Each invocation
ran twice per case, reversing EVAL and EVALSHA order for the second repeat. We kept
all observations. This design changes the revision order from the
original campaign and uses two repeats per block. The original verdict
used the worst samples and its reviewed limits still apply.

Both builds used the [original pinned inputs](../comparison.json).
They shared a dedicated loopback Redis instance for all eight runs.
Each process used two Tokio worker threads with the following arguments
and its own output file.

```text
--workload all --connections 2 --queue-commands 128 --queue-bytes 4194304
--payload-bytes 4096 --seed 741 --concurrency 1,2 --max-operations 70000
--warmup-ms 500 --duration-ms 1500 --timeout-ms 10000 --minimum-samples 32 --repeats 2
```

| Dev executable | SHA-256 |
| --- | --- |
| `0d360c80f` | `2dbcb383cee01de9e11cd186b7e358fd9e27c5458472ff5a5c18f98ac2427735` |
| `855c7bd2b` | `3263b30d8ad54000eedcd3c7ff0c41f79899e63e735ee5661f440cc4e0483a21` |

## Replay

The replay rejected four negative controls. They changed the recorded order,
substituted the opposite revision, dropped a row or removed a verified
operation without changing the reported payload total.

From the repository root, validate the eight compressed files and compare
the recomputed ratios, operation counts and uncompressed digests with the
[recorded result](summary.json).

```sh
perf=docs/evidence/mesh/performance-855c7bd2b
python3 -I -B "$perf/order-control/replay.py" "$perf" "$perf/order-control" | cmp - "$perf/order-control/summary.json"
```
