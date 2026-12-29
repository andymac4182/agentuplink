# Child process phase proof

Kani compiles the exact production transition table in
`crates/tunnel-child-process/src/phase_state.rs`. It checks every finite phase
and event combination, the `stop_requested` and `is_exited` predicates, and
reaches the natural reap, kill-before-reap, post-reap kill, repeated-kill, and
second-reap cases.

Lean states and proves the same transition properties independently. It does
not establish that the Lean model was generated from Rust. The watch channel,
process spawning, process-group signalling, deadman behavior, pipe I/O, and
runtime scheduling are outside this suite.
