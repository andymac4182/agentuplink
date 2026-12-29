# `mesh-test-support` initial formal coverage

This suite checks that the production RESP command parser consumes one
complete command prefix while leaving a following pipelined command unread.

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
Other incomplete prefix lengths, payload bytes, command count, RESP grammar
variations, malformed input, and arbitrary pipelines are not covered. No
other test-support helpers are included.

## Local evidence

Lean 4.22.0 compiled both listed theorems. Kani 0.69.0 / CBMC 6.11.0
completed both listed harnesses and reached all three cover sites.
