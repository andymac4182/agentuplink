# `mesh-cache-budgets` formal coverage

Kani imports the dependency-free `budget_policy.rs` that the standalone cache
meter calls when it selects requested-byte ceilings. It checks all branches
with a symbolic allocation count in `0..=255` and an arbitrary optional
`u64` calibrated ceiling: zero
allocation rows always keep a zero-byte limit; positive-allocation rows use a
provided ceiling, including zero, or `u64::MAX` when no calibration was given.
The five cover sites include the zero and positive allocation boundaries and
all three ceiling forms.

Lean proves the same rule for natural-number counts and the exact `u64::MAX`
fallback. It does not prove the allocator, measured workloads, instruction
counter, shared report formatting, or the calibrated CSV contents. The cache
meter also uses the shared `mesh-cache-distributed/measure/src/meter.rs`; its per-repeat
selection policy is covered by the `redis-budgets` suite through the same
source file.

The measurement source extraction only names the existing byte-ceiling
decision. It preserves the meter's allocation, reallocation, requested-byte,
live-byte, and CPU limit fields and the existing CSV format.
