# TCP startup

Kani compiles the production state machine through a Rust path attribute.
The first harness checks the exact no-RTT refusal boundary for every byte
and attempt counter. The second checks the CUBIC handover result and
retry boundary for every pair of 32-bit logical millisecond timestamps
and all handover reasons. The clock fixture implements only saturating
elapsed time, the operation used by those transitions.

Lean proves the corresponding budget and elapsed-time properties over
natural numbers. The Kani assertions independently express the same
conditions in Rust. No tool checks a translation from Rust to Lean.

Linux socket options, the driver around the state machine, clock
granularity below one millisecond, and the sampling and loss-confirmation
transitions require separate coverage.
