# `tunnel-protocol` formal coverage

This suite includes the production data-frame codec from
`crates/tunnel-protocol/src/frame.rs`. The standalone driver uses a
vector alias and panicking stubs for the two buffer operations used only
by `decode_owned`. The harnesses exercise borrowed decoding. Owned
WebSocket allocation reuse and shared-buffer fallback remain covered by
the crate tests. The proofs check:

- DATA header decoding for arbitrary epoch, generation, stream ID, sequence
  and ACK values. The harness assembles a valid 64-byte network-order header
  and checks the decoded fields.
- DATA encode/decode round trip for a one-byte symbolic payload, arbitrary
  epoch, generation and ACK values, with fixed nonzero stream ID and sequence.
  The harness checks the fixed magic, complete header fields, payload, and
  encoded length.
- A `WindowUpdate` with any nonzero cumulative acknowledgement is rejected
  with the kind-specific validation error.
- A DATA frame with sequence zero is rejected with the kind-specific
  validation error.
- `Frame::encoded_len` adds the fixed 64-byte header to a one-byte payload and
  stays within the declared 65,600-byte frame ceiling.

`Proof.lean` proves the general encoded-length ceiling from mirrored codec
constants and the `WindowUpdate` validation contract implemented by
`Frame::validate`. The Lean definition mirrors the validator's complete
five-kind table, while Kani checks the DATA and `WindowUpdate` cases listed
above.

## Bounds and correspondence

The Kani input imports the exact Rust `frame.rs` source by path. The fixed
header setup uses at most eight-byte copies and unwind bound 16. The round-trip
harness uses unwind bound 80 for the production 64-byte header initialization
and the payload copy; the validation and encoded-length harnesses use unwind
bound 1. The suite requests a 300-second per-harness timeout and uses one
solver job. The Lean constants `headerLength` and `maximumPayload` mirror the
production `HEADER_LEN` and `MAX_PAYLOAD_LEN`. The Lean length theorem proves
their arithmetic consequence, while Kani exercises the exact decoder, validator and
encoded-length methods plus a one-byte DATA encode/decode round trip. The
round-trip harness uses unwind bound 80, fixed nonzero stream ID and sequence,
and a one-byte payload. It does not exhaust the codec's 65,536-byte payload
boundary or prove `encode_for_carrier`.

This suite does not formally cover `sequence.rs`, replay fingerprints,
rotation/recovery state machines, control JSON, device-key proofs, or the
optional network module. It does not prove socket authentication, application
delivery, owner fencing, or end-to-end rotation correctness. Those behaviors
remain subject to their Rust tests and integration gates.

## Local evidence

The four original Kani harnesses passed with all four cover sites reached and
zero failed checks; the longest took 9.81 seconds. The added round-trip
harness then passed with Kani 0.69.0 and CBMC 6.11.0 under
`RUSTFLAGS=--edition=2024`, one solver job and a 300-second harness timeout.
It reached its cover, had zero failed checks (9 unreachable checks), and took
176.50 seconds. The workspace runner's Kani report validator accepted its
exported report. Lean 4.22.0 accepted all three named theorems.

## Run

From the repository root, the workspace formal runner should run:

```sh
RUSTFLAGS="--edition=2024" kani-driver -j 1 --target-dir "$CARGO_TARGET_DIR" \
  -Z unstable-options --harness-timeout 300s \
  formal/workspace/tunnel-protocol/Proof.rs
lean formal/workspace/tunnel-protocol/Proof.lean
```

The solver target is private and should be removed after verification.
