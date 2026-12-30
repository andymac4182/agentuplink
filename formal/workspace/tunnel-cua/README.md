# CUA backend endpoints and input lease warnings

Two Kani harnesses compile the production endpoint validator and compare
it with independent integer predicates for arbitrary IPv4 and IPv6
addresses and ports. The covers include native loopback, unspecified and
unbound cases, and allowed and refused IPv4-mapped IPv6 addresses. Lean
proves mapped IPv6 equivalence over the complete 32-bit IPv4 range and
shows that an admitted endpoint has a nonzero port.

The other two harnesses compile the production operation, residue and
lease modules. One selects any listed operation, checks each possible
effect independently and verifies that the restart warning includes it.
The other acquires one lease from a fresh registry on a single fixed
target with arbitrary session and revision values. It checks the recorded
revision and all three warning bits. Its unwind bound of two suffices for
this single insertion. Kani checks unwinding assertions. The covers
include both extreme revisions, a read, a pointer move, a drag, a key
and a partial effect without a held button.

Lean models the eight input operations and three hazards. It proves that
a possible effect survives the union over any history containing that
operation, that the explicit input list is exhaustive and that considering
all inputs warns about every hazard.

The checks use no sockets or desktop. They leave DNS resolution,
backend identity, general registry histories, wire serialization and
actual input state to other checks. See the [guest procedure](../../../docs/demo/cua.md)
and the [lease contract](../../../docs/integrations.md#supervising-the-backend).
