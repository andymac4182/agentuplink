# Rotation timing configuration

Kani checks every triple of unsigned 64-bit intervals, handshake
deadlines and overlap budgets through the production validator. The
covers require both ends of the valid range and both ordering
boundaries. Lean shows that strict ordering and the configured maxima
characterize valid timings and that they leave positive headroom,
using unbounded natural numbers.

The Lean specification and Rust assertions express the same
constraints independently. The proof does not verify error messages,
configuration deserialization, or adherence to these timings at runtime.
The crate's configuration tests exercise the public parsing path.
