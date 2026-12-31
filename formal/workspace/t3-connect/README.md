# T3 Connect

## Endpoint ownership

Lean specifies when an existing address may be reused. Kani checks the
production predicate with arbitrary 128-bit device IDs. A managed link can
reuse its assigned ID or adopt an address from the legacy record format.
Released and provisional devices are unavailable. A new link cannot adopt
a device even when the catalog still holds the old address.

The proofs cover the reuse decision. Redis tests exercise the document
comparisons, migration of legacy records and delayed catalog cleanup.

## Machine joins

The unlink transaction deletes a machine association only when its machine
and join generation match the account. Lean checks both directions of
legacy compatibility and the exact-generation rule. Kani exercises the
production predicate with optional 128-bit generations and an arbitrary
machine comparison. The Redis tests check that the batch rejects a join
which changes after the comparison.

## Host request retention

Lean specifies which pending network supplies the eviction candidate when
the address has reached its limit. It checks that the incoming request
counts toward the sender's group and that a smaller network keeps its own
requests when it would still have fewer entries.

Kani compiles the production comparison and checks it for every pair of
machine-size counters, without wrapping at the largest count. The mailbox
owner groups pending requests and selects the oldest entry in the chosen
group. This proof suite covers the count comparison used for that choice.
