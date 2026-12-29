# Retained relay session storage

AU-IDLE-STATE-01 starts at `79d507dc`. The [relay probe](../crates/tunnel-relay/src/actor_idle_state_tests.rs)
is an ignored library test. **Native results are pending a coordinated build slot.**
The figures below are source calculations. The earlier 3.2 KiB session-table
observation in M6-C930 predates this revision and covers a different boundary.

## Reproduce in a native slot

From the checkout root on the pinned Rust 1.100.1 toolchain, run

```sh
bash crates/tunnel-relay/tests/measure-idle-session.sh
```

The [runner](../crates/tunnel-relay/tests/measure-idle-session.sh) uses one
job and this worktree's `target`. It links the [existing System allocator
counter](../crates/redis-twin/measure/src/meter.rs) only into the locked
relay library test, with the default features. It checks the exact ignored
test name and runs it alone on the current-thread Tokio runtime. The counter
is process-wide. Keep the run stamps and record the target and commit.
An ordinary test build has no counter. Running just the ignored test without
the runner yields layout and capacity information only.

## What counts

The fixture uses a synthetic MemoryCatalog, the actor's forwarded control
registration and data attachment handlers, and two live writer channels.
It drains DATA_READY. The default relay has no cluster fence exchange and
does not select idle parking. There is no network I/O.

Each case starts with a separate session. Measure before any call, after a
one-byte unary echo with the last ACK delayed, after one HTTP GET, and after
16 HTTP streams opened together and finished in order. Require a FORGET per
completed call, no live or terminal streams, no queue charge or occupied
writer permits, and the original active pair with no candidate. Repeat the
fresh case last.

The counter samples live requested bytes around synchronous drops after
removing the boxed session from the actor table. Both ends of each channel
and the last handles to shared state drop together. The parts have to sum
to the full drop. The session box already includes all its inline fields.
The rotation line includes its own box, identifiers and tree allocations.
Never add the nested layouts a second time. Compare each post-call case to
fresh, including the tables, tree roots and channel blocks still retained
after the last message. An empty tree can keep storage after use.

The empty-channel controls vary only element type and permit count. A
separate control reserves the two index tables for 20,000 entries each.
Divide each by its own population. The user index has one entry per active
tenant/user pair. The task key model reproduces the control key and guard,
the data registration, guard and shared carrier key in
[the local socket handlers](../crates/tunnel-relay/src/http.rs). All three
controls are outside the session total.

Exclude TLS, WebSocket, HTTP/2, QUIC and kernel buffers, task frames, waits,
the catalog, global actor queues, diagnostics, allocator rounding and page
residency. This test cannot close [AU-IDLE-02](idle-exit-measurements.md).

## Source checks and limits

These are gross amounts to check against the probe, with 8-byte pointers
and 24-byte string and vector headers where applicable. None establishes a
measured saving.

- **Rotation state.** [M2 registration](../crates/tunnel-relay/src/actor.rs)
  allocates the rotation box immediately. The inactive attempt identity
  contains five string slots and three u64s (144 bytes). The three
  [fence slots](../crates/tunnel-relay/src/actor_rotation_attempt_state.rs)
  hold a string and a vector each (144 bytes). Four phase pins add 96 bytes.
  The [last rotation snapshot](../crates/tunnel-relay/src/runtime.rs) has
  another attempt, three strings, four vectors and eight flags (320 bytes).
  These fields alone model 704 bytes before padding or extra option tags.
  A lazily allocated attempt would still need state, history and an active
  identity, and completed diagnostics may survive rotation.
- **Writer queues.** The two 128-permit channels share a 4,194,304-byte
  charge limit. The limit is a counter. With 32 elements per initial block
  and expected strides of 8 and 16 bytes, element storage would be 256 and
  512 bytes plus channel bookkeeping. Compare actual drops at 1 and 128
  permits before proposing smaller limits. Reducing the limit alone may
  save nothing and would change backpressure.
- **Identifiers.** The default fixture has 43-byte session and data IDs.
  The session, owner, key and active carrier together hold five such
  strings, a 64-byte fingerprint and 8, 11 and 36 bytes of deployment,
  node and boot IDs (334 bytes). The [rotation state](../crates/tunnel-protocol/src/rotation.rs)
  and the runtime's old-connection field add five 43-byte strings and a
  64-byte owner ID (279 bytes), including one connection ID in each of
  two singleton sets. Sharing all repeated session and connection text
  could remove at most 344 of these 613 content bytes before sharing costs.
  The task key model adds eight more 43-byte strings outside the actor.
  It also has a separate Arc allocation.
- **Call tables.** The pending echo, unary tombstone and boxed stream maps
  start with zero buckets. The first two store their values inline. The
  third holds a u64 and a pointer (16 bytes per bucket). Emptying a map
  need not release its allocation. Only the post-call population could
  benefit from shrinking it. Preserve outstanding acknowledgements, FORGET
  evidence and sequence fences, and account for the cost of regrowing it.
