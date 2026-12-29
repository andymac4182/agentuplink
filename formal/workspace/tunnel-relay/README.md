# Relay startup descriptor floor

Lean proves the two TCP listener allowances, the one extra MASQUE socket, and
an exact sum for totals that fit. Kani compiles the production accounting and
checks arbitrary native counters against widened arithmetic, including
saturation both in the listener allowance and in the combined floor.

Application tests derive the inputs from relay configuration and check the
warning at the configured threshold. This suite covers its arithmetic. It
does not model the operating system's reported limit, live socket allocation,
or the separately reserved Redis, peer and metrics connections.
