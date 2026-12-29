# ACP export capacity proof

Kani compiles the exact production admission helper in
`crates/tunnel-acp-export/src/capacity.rs`. It checks the global connection
cap and per-principal cap for arbitrary `usize` counts and reaches both
refusal boundaries and the last admitted slot.

Lean proves the corresponding comparisons and the configured 256/32 cap
relationship independently. Registry ownership, child spawning, eviction
behavior, principal derivation, and concurrent admission are outside this
arithmetic proof.
