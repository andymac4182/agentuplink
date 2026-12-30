# `redis-budgets` formal coverage

Kani imports `redis-twin/measure/src/budget_policy.rs`, the dependency-free
decision helper used by `meter.rs`. The meter sorts each metric's repeat
totals before it calls this helper. Kani assumes sorted inputs and checks both
the three-sample heap and five-sample CPU policies. The heap harness checks
the allocation-mode worst-repeat rule for a zero ceiling and the median rule
for a positive ceiling. The CPU harness checks that CPU ceilings use the
median even at zero. Both check the same `count / units` allowance calculation
used for per-batch limits. The second harness instantiates the duplex widths (1, 8 and 64) and
the contention widths (256 and 512). It checks the exact threshold and
one above for 1 through 65,535 batches and budgets of 0 through 65,535.
A new width requires another instantiation. Lean covers every positive
unit count.

Lean proves the heap/CPU selection rule, the strict `>` threshold at an exact
allowance, and the relationship between the meter's normalized count and a
complete batch count. Its model treats the sorted median and maximum as inputs.

Both `redis-budgets` and the `mesh-cache-budgets` binary include the shared
meter and call this helper. The cache package's `mesh-shared-budgets` binary
also includes the meter for samples and counter types, but uses its own JSONL
acceptance policy; that path is outside this suite. This suite proves the
common repeat and batch policy once. It does not prove the allocator, CPU
counter, workload correctness, CSV bytes, report lifecycle, or external
benchmark conditions.

The CSV columns and reported values remain unchanged.
