# Redis transport Loom words

Kani imports the exact production words.rs that the separate redis-transport
Loom crate also imports. The harnesses call its Taken, Left, and Gone
operations directly. They check joint command and byte admission, capacity
return, the queued-head bypass rule, coalesced wake notices, and the one-shot
decision used by the race between withdrawal and handing a request to the
connection.

The four harnesses require ten reachable covers. Four check shared limits and
re-entry, three check FIFO handoff, one checks notice coalescing, and two check terminal
Gone outcomes. Lean gives an independent transition model for the same
resource and handoff rules.

Kani executes these calls sequentially. The joint admission harness keeps
the full command and byte domains and uses an unwind bound of two for the
compare-exchange loop. Kani checks that bound as an assertion. The result
does not establish progress under contention or atomic memory ordering.
Loom explores concurrent Taken, Left, and Gone schedules. The proofs exclude the transport
actor, socket lifecycle and Redis behavior.

This complements formal/workspace/redis-transport, which covers the RESP2
scanner, protocol modes, subscriptions, tracking, replication and related
transport state but does not import words.rs.
