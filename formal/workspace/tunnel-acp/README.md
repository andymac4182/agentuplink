# ACP lifecycle and session options proof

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

The session-options Kani harness imports the dependency-free production
decisions in `crates/tunnel-acp/src/session_options_policy.rs`. The runtime
passes the advertisement captured by each `SessionOptions` value to the setup
admission decision. A present `configOptions` value is validated only for that
connection; omission remains allowed. The applied-result selector invokes its
closure only for an advertised connection, and the closure parses the actual
`session/new` response with the pinned schema. It returns no synthesized value
when the agent omits `configOptions`; request values are not an input to this
selector. Kani checks both connections in one harness and uses coverage goals
for admission, refusal, lazy parsing, missing agent values, and distinct
requested versus applied values.

Lean proves the corresponding finite decision table, connection-local
independence, and that applied values are selected exactly when the current
connection advertised support and the agent returned values. Schema parsing,
duplicate-ID validation, and the schema 1.26.1 types remain authoritative in
the Rust runtime and its unit tests; the formal model does not reimplement
those structures.
