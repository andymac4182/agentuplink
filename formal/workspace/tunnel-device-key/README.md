# Hardware key reference envelope

Lean proves the segment boundaries and capacity condition for a nonempty
provider reference. Kani compiles the production layout used by both encoder
and decoder and exhausts native length inputs, including exact capacity
and overflow. Every admitted provider length fits the wire's u16 field.

This suite covers the portable envelope's byte counts. Existing tests cover
the version, platform and public-key shape checks. Provider operations and
platform key APIs remain separate verification scopes.
