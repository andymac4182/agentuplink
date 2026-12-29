# ACP lifecycle proof

Kani compiles the exact production child transition table in
`crates/tunnel-acp/src/lifecycle/child_lifecycle.rs` together with its
payload-free error types in `lifecycle_types.rs`. `lifecycle.rs` reexports
these types at their existing public paths. The harness checks every finite
state/event pair and the admission and terminal predicates, including that
reaping before drain fails the child and that only a draining child can become
stopped.

Lean proves those lifecycle properties independently. Callback table
correlation, permission option validation, deadlines, session limits, HTTP,
SSE, process supervision, and relay behavior are outside this suite.
