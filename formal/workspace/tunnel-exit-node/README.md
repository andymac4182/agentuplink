# Exit-node supervisor shutdown

Kani compiles the production supervisor phase machine. The first
harness checks shutdown from each live phase, including arbitrary
retry and backoff values. The second checks refusal of every event
after shutdown, including a repeated shutdown. The fixture represents
the opaque session snapshot with an eight-bit identity and provides the
projection fields used by the phase module.

Lean separately proves preservation of the attempt and removal of
backoff and session fields when shutdown is accepted. It also proves
that the shutdown state accepts no further events. The suite does not
exercise process lifetime, task joining, IPC delivery or status-file
serialization.
