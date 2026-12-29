# TLS handshake slot reservation

The reservation transition chooses the later of the first still usable
slot and the reservation cursor. It rejects an arrival or slot past the
deadline, and advances the cursor by the interval only when the sum fits.

Lean proves the admission rule and successor over natural numbers with an
explicit maximum. Kani compiles the Rust transition used by the handshake
admission loop and checks the rule for every combination of five unsigned
64-bit inputs, including missed deadlines and an unrepresentable successor.

The suite covers one update decision. Atomic retries, time conversion,
adaptive interval changes and live handshake behavior use the Rust tests.
