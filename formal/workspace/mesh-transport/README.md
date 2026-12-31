# Mesh transport proofs

## Peer silence detection

Kani compiles the production progress classifier and checks two bounded
histories. The first uses the default policy and arbitrary 16-bit
millisecond RTT values, checking the notice boundary without any
follow-up question. The second exercises a shortened policy with
every combination of a follow-up and observed receive progress.
Both use arbitrary 64-bit initial receive and question counters.

Lean proves the decision properties for arbitrary natural time values
and an optional follow-up age. The stateful Rust harness also checks
the timing with which observations become eligible follow-ups. These
checks cover the shared decision. Carrier observations, queue and
socket cleanup and multi-peer isolation are integration obligations.

The Kani suite also includes the production peer-admission capacity arithmetic
and checks that accepted reservations are nonzero, do not overflow and never
exceed the configured maximum. Rejected cases cover zero requests, overflow
and over-limit sums.

## Time to start another carrier

Lean models a head start as the lesser of the caller's cap and an equal
share of the remaining ticks. With a positive budget and a waiting carrier,
the delay is strictly less than that budget. Kani checks the production
`carrier_head_start` for every 32-bit nanosecond budget, one or two waiting
carriers and the relay's one-second cap. This includes the 250 ms regression,
a delay rounded to zero and both capped and uncapped waits. The relay's
paused-clock tests cover the scheduler. Socket tests still decide whether a
connection can finish in the time left.

## Carrier preference backoff

The Lean source states that the retry interval never exceeds twenty times its
initial value, does not shrink during repeated retries, and resets after a
recovered carrier stays healthy beyond the cap. Kani harnesses target the
production `Duration` transition, including saturating arithmetic. Real carrier tests still own dial
ordering, deadline sharing, loser cancellation and the boundary between
connection setup and application dispatch.

## Shared admission arithmetic

The [reservation helper](../../../crates/mesh-transport/src/admission_model.rs)
runs the peer check first. A global refusal returns the exact provisional
peer amount. Kani calls this production helper with the production
`next_used` arithmetic and independent counters. An arbitrary competing
peer reservation can succeed after the first check. A peer refusal skips
the global check. A global refusal preserves both the initial usage and
the competing charge. Success charges each scope once.

The harness reaches peer refusal, global refusal after a competing charge,
global overflow, exact exhaustion of both limits and a successful
`usize::MAX` charge. In separate local copies, deleting the rollback
failed the callback assertion and releasing one unit too little failed
the amount assertion.

Lean uses natural-number counters to prove the two refusal paths and
bounds on success. The model includes a competing addition between
checks. Atomic retries, wakeups, cancellation and buffer lifetime still
need the real adapter tests. The two reservations are separate operations.
Other callers may observe the provisional peer charge.

## RPC and bulk isolation

Kani includes the production [lane transitions and partition check](../../../crates/mesh-transport/src/isolation/kernel.rs).
It checks every machine-word occupancy up to the configured maximum.
An acquisition followed by release returns to the original state, as does
the reverse when both transitions are permitted. An accepted partition
has two positive limits whose sum fits the shared stream cap, including
at the machine-word boundary.

Lean proves that releasing an acquired slot restores capacity, that each
class staying within its limit preserves the aggregate bound and that
bulk saturation leaves the configured RPC capacity available. These are
capacity properties. Demonstrating progress under load requires the
HTTP/2 and HTTP/3 mixed-load runs.

Lean and Kani also check that the number of simultaneous admission
attempts fits the class, semaphore and 32-bit acquisition limits. At
least two attempts fit when both capacities allow them. The [Rust
tests](../../../crates/mesh-transport/src/isolation/tests.rs) exercise
FIFO handoff, cancellation, deadlines and simultaneous probes. Solver
checks cover the arithmetic only. [suite.toml](suite.toml) lists each
property and required cover count.

## HTTP/2 sender window

Both [the production queue](../../../crates/mesh-transport/src/http2/queued.rs)
and Kani call [the same sizing function](../../../crates/mesh-transport/src/http2/sender_window.rs).
For a nonempty DATA write the helper returns its original length for the
body charge. It caps queue permits at the effective sender capacity, the
smaller of the configured chunk size and the semaphore's platform limit.

When `BodyBudget::outbound_chunk_bytes()` falls below `max_chunk_bytes()`,
the queue doubles its permit weight with saturating arithmetic. For each
write of at most half the window, the weight is then twice its size.
Lean and Kani check that any three such writes held together occupy
at most half the window in actual bytes. Larger writes consume the full
queue and carry no such headroom guarantee. The unpressured path charges
one permit per byte up to the queue cap.

The calculation assumes that the caller chose the pressure flag and a
positive capacity representable as a 32-bit permit count. Separate Rust
tests check the budget counters, last-slice release, cancellation, and a
healthy request alongside 127 stalled streams. The arithmetic proofs do
not establish fairness or socket progress.
