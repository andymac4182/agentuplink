# Redis Twin bounded admission

The Redis Twin oracle gate jointly reserves one queued request, its encoded
bytes, and one caller slot in a packed atomic word. The Kani suite imports the
pure fixture decision in
`tests/redis-transport-contract/src/capacity_word.rs`; the source check
confirms that `Capacity::commit` uses that decision and retains its
compare-exchange loop.

The one Kani harness compares the fixture decision against a widened
accounting model across the configured queue, byte, inline-slot and wide-slot
ranges. Its nine cover sites target closure, FIFO refusal, full request and
byte budgets, exhausted inline slots, successful inline and wide claims, the
head-of-line exception, and the isolated zero-byte slot claim. Lean models a
positive request as one atomic transition and proves the same capacity and
FIFO properties over natural numbers.

The atomic compare-exchange schedule, spare side-counter reservation and
rollback, waiter registration and wakeup, cancellation, reservation lifetime,
driver staging, and socket behavior remain outside this proof. Existing
Tokio tests and the transport contract suite still cover those runtime paths.
