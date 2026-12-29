# MASQUE target-offer ports

Kani compiles the production port formula and checks every unsigned
16-bit sequence value. It proves that the result lies in the dynamic
port range and differs from the following offer across both the port
range and sequence counter wraps. Lean proves the corresponding modulo
properties over arbitrary natural sequence values.

The proof concerns consecutive sequence numbers. Offers repeat as the
range wraps. The existing production unit test exercises the atomic
sequence and the socket tests cover connection binding, tunnel
authorization and datagram I/O.
