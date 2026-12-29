# Client N-API event backlog policy

The suite compiles `crates/client-napi/src/event_queue.rs` directly. The
production `hold` function supplies the current backlog length, the index of
its oldest status event, and the incoming event class to the proved policy,
then applies that one-item result to `VecDeque` and the dropped counter.
Kani checks the capacity and each decision at and below the 64-event backlog
bound. Lean proves the same four cases over natural numbers.

The public `EVENT_QUEUE_CAPACITY` remains the sum of the 32-event supervisor
inbox, 64-event native backlog and 32-event Node threadsafe-function queue.
The final stopped event and end marker are separately reserved. The suite
does not prove `VecDeque` operations, atomic counter behavior, Tokio delivery
scheduling, N-API queue behavior or the JavaScript callback lifecycle; those
remain covered by integration tests and require separate verification.
