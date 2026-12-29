# `tunnel-protocol` formal coverage

This suite includes the exact dependency-free data-frame codec from
`crates/tunnel-protocol/src/frame.rs`. It checks:

- DATA header decoding for arbitrary epoch, generation, stream ID, sequence
  and ACK values. The harness assembles a valid 64-byte network-order header
  and checks the decoded fields.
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
header setup uses at most eight-byte copies and unwind bound 16; the validation
and encoded-length harnesses use unwind bound 1. Kani uses one solver job. The
Lean constants `headerLength` and `maximumPayload` mirror the production
`HEADER_LEN` and `MAX_PAYLOAD_LEN`; the Lean length theorem proves their
arithmetic consequence, while Kani exercises the exact decoder, validator and
encoded-length methods. It does not exhaust the codec's 65,536-byte payload
boundary.

An exact `Frame::encode` to `decode` round-trip proof was measured at 172.14
seconds with one solver job because the encoder's header initialization
generated 4,528 verification conditions. That exceeded the current 60-second
per-harness runner limit, so this suite leaves `encode` and
`encode_for_carrier` outside its claim.

This suite does not formally cover `sequence.rs`, replay fingerprints,
rotation/recovery state machines, control JSON, device-key proofs, or the
optional network module. It does not prove socket authentication, application
delivery, owner fencing, or end-to-end rotation correctness. Those behaviors
remain subject to their Rust tests and integration gates.

## Local evidence

Kani 0.69.0 with CBMC 6.11.0 passed all four harnesses, with all four cover
sites reached and zero failed checks. The longest harness took 9.81 seconds.
Lean 4.22.0 accepted all three named theorems.

## Run

From the repository root, the workspace formal runner should run:

```sh
kani-driver formal/workspace/tunnel-protocol/Proof.rs --target-dir "$CARGO_TARGET_DIR" -j 1
lean formal/workspace/tunnel-protocol/Proof.lean
```

The solver target is private and should be removed after verification.
