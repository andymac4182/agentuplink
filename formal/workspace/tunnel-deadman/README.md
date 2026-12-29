# Deadman pipe decision suite

Kani compiles the exact pure decision functions in
`crates/tunnel-deadman/src/watch_decision.rs`. It ranges over every 0-to-12
byte payload, both watched states, and checks that only the complete
`stand-down\n` token suppresses a signal. Missing, extra, or changed bytes
fire when the process group was pinned; a missing group returns the separate
no-target result. A second harness checks the decision-to-exit-status mapping.

Lean proves exact-token precedence, fail-closed behavior for other payloads,
and the status distinctions independently. The suite does not spawn a
sentinel, read stdin, signal a process group, test pin races, or prove the
kernel process-group lifetime assumptions. Its bounded payload is synthetic.
