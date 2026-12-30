# mesh-coordination-model-tests

This suite proves the live-owner fence predicate used by
tests/mesh-coordination-model. The model passes only when a live owner exists
and both its token and fencing generation equal the lease being checked.
Replacing an owner with a strictly newer generation therefore makes the old
lease stale, including when the token is unchanged.

Kani path-imports the private helper in the standalone test package. The model
calls this same helper from both lease and advertisement currentness checks.
The Lean theorems state the predicate and its no-owner, token-mismatch,
older-generation, and replacement-generation consequences. Kani checks
arbitrary byte tokens and 64-bit generations and declares covers for no owner,
an exact match, a token mismatch, and both generation orderings.

This proof does not establish that a backend allocates increasing generations,
that a lease is live at a particular clock instant, that a Redis script is
atomic, or that concurrent operations are ordered correctly. Those remain
properties of the qualification traces and backend implementation.
