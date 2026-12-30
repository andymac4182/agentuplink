# mesh-peer-identity-rotation-qualification

This suite proves the pure decision that the standalone peer-rotation
qualification uses before it accepts an authenticated peer generation. A
decision returns the current trust revision only when the identity has a
current approved revision, its synthetic credential has a generation label,
and that label matches the expected generation. Withdrawal, a missing label,
or a different generation refuses admission.

Kani path-imports the private helper called by require_generation. Its
symbolic cases cover all four decision outcomes and check that an admitted
result preserves the exact trust revision. Lean states the same acceptance
condition and proves withdrawal, missing-label, and mismatch refusal.

The proof does not validate certificate bytes, TLS session resumption,
PinUpdates snapshot publication, protocol adapters, race timing, or the
qualification's no-request-count-on-refusal assertions. Those remain runtime
and integration responsibilities.
