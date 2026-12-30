# Redis contract race

This suite checks the paired pass sequencing helpers used by `schedule` in
`tests/redis-transport-contract/race/src/main.rs`. For the three-client case,
Kani proves that each paired cell's initial client position stays in range
and that its first three pair indices visit three distinct starting positions.
It also proves that adjacent even/odd rounds keep the first pass forward and
reverse the second pass. Lean proves the same index bound, three-position
rotation and round parity properties over natural numbers.

Kani checks one, two and three eligible clients over three workloads and
one to six width entries. The single client starts every cell. Two eligible
clients alternate, and the first three pairs rotate all three starting
positions when all clients are eligible. The parity check includes every
pair whose two rounds fit in a `usize`. Lean proves alternation for any
two-client pair. These bounds cover the standard widths. Custom workload
and width lists can be longer.

The suite leaves complete pass construction, equal cell multisets,
connection freshness, client behavior and measured timings to the schedule
tests and runtime comparisons.
