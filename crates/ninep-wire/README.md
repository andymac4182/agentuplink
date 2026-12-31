# ninep-wire

Allocation-bounded 9P2000.L wire primitives for Rust 1.95 and newer.

Add it with `cargo add ninep-wire`. The Rust import is `ninep_wire`.

The crate provides borrowed decoding and encoding primitives. The caller owns
transport, filesystem policy, and session state.
