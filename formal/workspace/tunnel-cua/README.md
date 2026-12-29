# CUA backend endpoint policy

The two Kani harnesses compile the production endpoint validator and
compare it with independent integer predicates. They cover arbitrary
IPv4 and IPv6 addresses and port values. The covers include native
loopback, unspecified and unbound cases, and both allowed and refused
IPv4-mapped IPv6 addresses.

Lean proves mapped IPv6 equivalence over the complete 32-bit IPv4
range and shows that an admitted endpoint has a nonzero port.
Neither solver resolves a hostname, opens a socket, or interacts with
a desktop. The suite does not address the DNS list wrapper, backend
identity, input leases or any real backend behavior.
