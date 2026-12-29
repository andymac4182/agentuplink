# Filesystem host policy

Kani compiles the production core `capability.rs` and host `identity.rs` and
`policy.rs` through Rust path attributes. Small local `rustix` and core error
type shims supply symbolic stat fields and file kinds, so the proof exercises
identity classification and hard-link policy without opening a host file or
calling an OS API. The `FileType` shim mirrors Rustix's POSIX `S_IFMT` decode
used by the production call, but the suite does not prove Rustix's ABI-specific
`Stat` layout or the full core error implementation.

The harness checks the exact three size-changing primitives, regular-file
link-count behavior, the default refusal, and the advertised-feature bypass.
Lean proves the same policy shape over abstract primitive, node-kind, link
count and feature inputs. These are separate models, not a translation proof.

This suite does not prove descriptor-relative traversal, syscall race
resistance, mount-boundary checks, or host `stat` interpretation. Those remain
covered by the host integration tests and platform-specific review.
