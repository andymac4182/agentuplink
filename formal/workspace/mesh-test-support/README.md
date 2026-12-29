# `mesh-test-support` initial formal coverage

This suite checks one-command consumption by the RESP parser and
resource-lease accounting in the cancellation fixture.

## Properties and correspondence

`Proof.rs` imports `crates/mesh-test-support/src/resp.rs` directly. One Kani
harness supplies the fixed `SET k` RESP array with its final byte removed and
checks that parsing returns `None`. The other supplies that complete 20-byte
command followed by a fixed `PING` command; it checks the parsed command and
argument and that the parser returns exactly 20 consumed bytes, leaving the
suffix available. The two harnesses have three cover sites in total.

`Proof.lean` models only the first-command byte length. Its theorems show that
a successful parse consumes that modeled prefix and that a shorter input is
incomplete. The executable Rust harness is the correspondence check for the
fixed wire fixture.

## Bounds and gaps

The complete pipeline fixture is 34 bytes; the parser runs with unwind 40.
Only the 19-byte incomplete prefix and complete 34-byte pipeline are covered.
The RESP proof is limited to the fixed input above.

The cancellation harness imports `cancellation.rs` and exercises the actual
ledger with three symbolic machine-width charges. Two body-byte leases add to
one counter, and dropping the first leaves the second charged. Overflow
leaves the first charge intact. An independent task charge survives both
paths and the final drop restores the whole ledger. The harness reaches both
the admitted and rejected paths. The Lean model proves admission against an
explicit maximum and conservation on release for one counter. The
executable proof uses sequential operations with an unwind bound of eight.
The concurrent loopback fixture exercises real task and stream lifecycles.

## Local evidence

Lean 4.22.0 checked four named theorems. Kani 0.69.0 / CBMC 6.11.0
verified three harnesses and reached all five cover sites.
