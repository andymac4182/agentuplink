# Peer transport

## Refusal log windows

Lean proves the policy for a fresh or continuing window and the bound
on every admitted count. Kani compiles the packed-word transition used
by the production refusal logger. It checks all prior words, all
configured durations, and clock values and bursts within the 40-bit
and 24-bit limits applied by the logger.

This suite checks eligibility and packing for one atomic update. It
does not model concurrent updates, suppression counters or the
fixed-label registry. The logger's Rust tests exercise those callers.

## Planned listener and connection drain

The [production transitions](../../../crates/tunnel-transport/src/peer/drain_state.rs)
have no sockets, clocks or scheduling of their own. Kani imports this exact
module. It uses an opaque `u64` instead of a Tokio instant because the
listener stores and returns its deadline without inspecting it.

Lean proves that admission stays closed and that no suffix of listener
commands changes the published deadline. In the model of accepted connection
events, a planned join requires this exact sequence.

1. Request a planned shutdown.
2. Send GOAWAY.
3. Finish HTTP/3 processing.
4. Return all admitted streams.
5. Join the tasks.

Lean groups all interrupted routes together. Kani keeps each cause, deadline
flag, task outcome and watcher result distinct. It checks the permitted
events and destinations from every phase. It also checks when GOAWAY is
visible, when a cancellation implies a forced close, and when the reported
join is incomplete. A planned route describes ordering. A forced or incomplete
task join can still be reported on that route.

These checks cover the transition functions and report fields. They do not
prove progress of network I/O, the Tokio notification order, or delivery of
GOAWAY to the peer. The [listener tests](../../../crates/tunnel-transport/src/peer/tests.rs)
exercise the watch channel, refusal during shutdown and task supervision.

## Request refusal during a body write

Each opened request pairs its two halves with one
[response record](../../../crates/tunnel-transport/src/peer/refusal.rs).
Only a typed refusal from the first read of that request's response head
can refine a later generic write failure. A successful head, an untyped
read failure or a cancelled read settles the record without a refusal.
Local cancellation keeps its own write outcome.

Lean proves that the first head remains final through any number of
later observations. Kani runs the production record with two arbitrary
observations on one stream, one on a sibling and both cancellation modes.
It checks the writer before the first read and after each publication.
The harness fixes the order of atomic operations. Carrier and stream tests
cover the mapping between protocol errors and these observations.
