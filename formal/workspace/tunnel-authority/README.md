# Authority publication transitions

Lean proves that persisted and fresh publications require a strictly higher
confirmation version, and that a fatal persistence failure prevents later
publication. Kani compiles the production transition, checking all phases
and version pairs. A unit value stands in for the monotonic deadline, which
is stored with the accepted version and interpreted by the caller.

The authority tests cover persistence and expiry. The suite verifies state
transitions and version ordering before those external effects.
