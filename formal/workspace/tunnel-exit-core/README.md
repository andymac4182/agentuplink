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

## Bounded stream status

The status harnesses compile the production cursor policy. With arbitrary
machine-sized counts they check that the prefix contains at most eight
streams and that reported, omitted and actual entry counts agree without
overflow. With arbitrary optional fences, acknowledgements and proof
acceptance flags they check the exact projection and the wire refusal
rule. A confirmed zero is observable separately from an absent proof.

Lean establishes the equivalent prefix rule for any natural limit and
shows when a cursor can appear in a drain acknowledgement. Actor tests
cover roster selection and direction ordering. IPC tests exercise the
serializer, malformed data and response size. These proofs assume the
rotation machine supplies correct acceptance flags.
