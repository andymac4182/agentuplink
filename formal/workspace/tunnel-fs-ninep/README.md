# Filesystem 9P flag policy

Kani compiles the production `flags.rs` and the core `capability.rs` through
Rust path attributes. A small error enum supplies the one session error that
the flag decoder returns. The harnesses check open-mode classification and
`Tsetattr` mask decomposition for symbolic 32-bit flag words, including
unknown-bit refusal and the directory/read-only mutation boundaries.

Lean states the same refusal boundaries over abstract open modes and the three
independent `Tsetattr` primitive classes. No proof is made about the byte codec,
record framing, fid/tag session transitions, or the separately owned
`ninep-wire` crate.
