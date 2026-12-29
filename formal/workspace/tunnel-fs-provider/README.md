# Filesystem provider authorization recheck

Kani compiles the production `authority.rs` through a Rust path attribute and
checks its pure recheck helper with symbolic revisions, freshness, grants and
primitive outcomes. `Provider::step` calls that helper after the queue wait;
the helper keeps revision-change closure ahead of freshness closure and grant
refusal, and does not evaluate the primitive check for either close case.

Lean proves the same precedence and dispatch condition over booleans. The
proof does not compile the full provider dispatcher, host syscalls, 9P queue,
connector delivery ledger, or `Authority` implementations. Those remain
integration-test and runtime obligations.
