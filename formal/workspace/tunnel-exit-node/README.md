# Exit-node lifecycle

## Supervisor shutdown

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

## Computer export sessions

Kani compiles the production policy in
[`retention.rs`](../../../crates/tunnel-exit-node/src/cua_export/retention.rs)
with arbitrary optional 64-bit idle time, current lease ownership and
input uncertainty. It checks the five-minute boundary independently of the
production constant. An eligible eviction preserves the idle duration used
to order candidates. The six covers include the one-nanosecond boundary,
both busy cases and the maximum elapsed time.

Lean states the same policy over natural numbers. Its theorems protect
active requests and characterize both eviction eligibility and lease
release in both directions. The fixture tests cover the owner queue, the
monotonic clock, handle lifetime and actual dispatch counts. Neither solver
models scheduling, the backend process or a real desktop.

## Computer backend health

The [production transition](../../../crates/tunnel-exit-node/src/cua_export/monitor.rs)
holds admission after a failed screen-size read. Health can recover after
one failure. A second failure or a known child exit retires the generation.
Kani checks the exact outcome for every state and observation. Lean also
proves that no finite sequence of observations can restore a retired
generation. The owner must create a new one. Probe timing, child restart,
draining and invalidation rely on fixture and guest tests.
