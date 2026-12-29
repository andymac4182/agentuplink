# Exit admission during rotation

Kani compiles the production admission state machine and checks every
state and event against the two-flag specification. The properties
cover both flags and show that GOAWAY preserves the writer freeze.
The covers exercise GOAWAY while open, GOAWAY while frozen and
a resume after closing.

Lean proves step correspondence and lifts it to arbitrary finite event
traces. The Lean and Rust sides share the stated flag specification,
with the three-state transition table implemented independently.
This checks the admission substate. It does not determine which actor
events actually occur, how frames are retained, or whether the relay
and device agree on a rotation boundary.
