# Peer-wide transport admission

`mesh-transport::admission::AdmissionBudgetDirectory` applies one fixed set of
limits per caller-selected peer key and another set across the whole directory.
`tunnel-transport::PeerAdmissionDirectory` is the peer-client adapter alias.
Keep one directory per authorization and trust domain. A caller can share the
same `Arc<PeerAdmissionDirectory>` between `PeerClient`s and `PeerServer`s to
share the global budget as well as each peer budget.

The outbound peer adapter uses `PeerDestination`'s canonical peer ID when one
is supplied. Production cluster routing copies the verified membership
binding's stable `node_id` into this field. Alternate routes to that relay
therefore share one peer scope, while distinct relays may share a TLS
`server_name` without sharing a peer allowance. A peer ID is only a pool and
resource-accounting key; it does not prove identity or authorize a route. The
existing TLS roots, approved SPKI pins, exact binding checks and owner routing
remain authoritative. Standalone callers that use `PeerDestination::new`
without a peer ID retain the existing `server_name` fallback. Keep the
directory scoped to one authorization/trust domain.

The shared pool already limits link permits per pool, and `LinkUsage` limits
streams per link. `mesh-http::BodyBudget` limits bytes per stream and
connection, while retained chunks keep those byte charges. Those limits do
not compose across several links to one peer. `Pool::checkout_prepared` now
lets the adapter wait for peer/global connection capacity after a dial turn is
granted but before the pool's local link permit is taken.

## Accounted lifetimes

| Resource | Reserved | Returned |
| --- | --- | --- |
| Connection | The first reservation is taken after the pool grants a dial turn and before its local link permit. Each overlapping or retried carrier handshake takes its own reservation. | A winning reservation stays with the connection through drain and replacement overlap. A failed carrier releases its reservation when its handshake ends. A losing carrier is closed and its driver stopped before its reservation is released. |
| Active stream | Before H2/H3 dispatch | When both stream directions are dropped |
| Queued work | While pool checkout or per-connection stream checkout waits | When the dial starts, the stream is dispatched, or checkout is cancelled |
| Charged bytes | When `mesh-http` reserves an inbound or outbound body chunk | When its last retained chunk or send owner is dropped |

Existing per-connection stream, connection-body and chunk ceilings still
apply. Peer-wide and global reservations compose with them. A dropped or
cancelled operation releases partial connection, stream and queue
reservations by RAII. Byte reservation rolls back local and peer counters if
the global byte counter refuses. Retaining a chunk keeps peer and global byte
accounting alive after the stream and connection have gone away. The last
buffer owner returns bytes through the transport's reservation counters,
waking waiters on both scopes. A stream derives its byte policy from its
own admission reservation. Closing the stream releases its slot even if
the application still holds bytes. On the send path the charge travels
with the actual buffer. An HTTP/2 driver may accept DATA before draining
it to the socket. Both request and response bodies remain charged during
that interval, even after the send future returns. Budgeted HTTP/2 writes
share a per-sender queue window of one maximum chunk. Multiple smaller
writes can fill the window. When the body splitter reduces the outbound
chunk to leave room for a reply, the queue counts each outgoing byte twice
toward its window, up to the window size. The body budget continues to
charge only actual bytes. A full window waits for the driver's last DATA
slice to drop, using the same absolute deadline as the write. Returning
capacity wakes that sender only after releasing the body charge.
An aggregate budget refusal still returns immediately after queue admission
and leaves the stream open.

Admission waits use the caller's absolute deadline. A capacity refusal is
`AdmissionError` at the admission API and identifies peer or global scope. A
wait that reaches its deadline is a distinct `Deadline` error. Queued-work
admission is immediate and bounded; it returns `BudgetExceeded` when full
instead of adding another waiter. The transport preserves its existing public
error enums: connection, stream and queue refusals map to `Capacity`, while a
charged-byte refusal maps to `BodyTooLarge`. Callers can sample
`AdmissionBudget::usage` for peer and global counters. Each resource
reports current usage, its high-water mark and the number of failed
reservation attempts. Waiting for capacity can involve several attempts. Connection, stream and
queue refusals occur before request dispatch. A charged-byte refusal can
happen after earlier chunks have already been sent, so it does not strengthen
the certainty of an operation's result. Callers must keep their existing
ambiguous-operation handling.

## Defaults

Each new `PeerClient` creates its own default directory. Its global connection
and byte ceilings match that client's old theoretical pool capacity. Without
spreading, one peer gets one steady connection and, when the pool ceiling
allows it, one bounded handoff slot.
A spreading client may use its full connection ceiling for one peer, including
replacement or carrier failback overlap. Peer stream and body ceilings scale
to that full connection cap, while existing per-connection ceilings still
apply. Queued work is capped at twice active-stream capacity (with minimums of
64 per peer and 128 global). These defaults bound one peer's share without
reducing the configured spread ceiling. Call
`PeerTransportLimits::default_admission_directory` to construct a shareable
copy of the default profile, or construct an explicit `AdmissionBudgetDirectory`
when a deployment needs different limits.

To share global limits across clients, build one directory with explicit
`AdmissionLimits` and pass the same `Arc` to each client's
`with_admission_directory`. The directory bounds retained peer scopes by its
`max_peers`; active connections, streams, queued operations and retained body
buffers keep their scope alive. When no such work remains, the weak directory
entry can be pruned for another peer. The index publishes one snapshot of
the entry count and a set of shared hash maps. An insertion copies only the
affected map and the list of map pointers. At the directory limit it can
reclaim an expired entry from another map. Keys that hash together can
still use the entire directory. Each live peer shares a single allocation
for its counters and the link to the global counters, including all retained
byte charges.

The production relay builds a bidirectional directory from its configured
`PeerTransportLimits`. Its global limits preserve the existing connection,
stream, queue and byte ceilings of both the inbound and outbound directions.
Without spreading, per-peer limits include one steady connection and one
replacement or carrier-failback candidate in each direction when each
direction's ceiling allows it. With spreading,
one peer can use the full configured connection ceiling in each direction,
including those candidates. Startup installs this directory on the outbound
`PeerClient`; `PeerRuntime` passes that same directory to the inbound
`PeerServer` before the listener serves. The public
`default_admission_directory` remains the single-client profile for standalone
callers, while `default_bidirectional_admission_directory` is the relay
profile.

Outbound accounting uses the stable `node_id` from the verified membership
binding. Inbound accounting uses the TLS-authenticated peer role ID returned
by the request policy; the relay runtime checks that ID against the current
signed membership binding before dispatch. The ID only selects a resource
scope and never grants access. An inbound connection charges the shared global
connection budget before TLS reveals its identity, then transfers that same
charge into the authenticated peer scope without a capacity gap. Its
connection charge remains held through drain and teardown. HTTP/3 and TCP
inbound streams use the same peer/global stream, queue and retained-byte
counters as outbound requests.

## Cloned clients and fallback

Installing a different admission directory on a cloned client creates a
distinct pool policy. Reinstalling the same `Arc` preserves reuse. Existing
streams stay charged to their original directory, and the client's outer
connection semaphore still covers clones. Give separate logical relays
distinct stable peer IDs even if they share a TLS name. Keep one ID for
alternate routes to the same relay.

Each physical handshake needs a reservation. The
[shared scheduler](../crates/mesh-transport/src/carrier.rs) divides the
remaining setup time by the number of candidates still to start, including
the current one. Each gets at most a one-second head start. For two carriers
and a 250 ms budget, the second can start after at most 125 ms, or immediately
if the first fails. With room for both reservations, the first handshake
can keep running. When it takes the last peer or global slot, it yields that
slot at the end of its share. All attempts use the original absolute deadline.
Retry backoff for a previously failed carrier stays unchanged.

A connection race only selects a route before dispatch. A lost response
after dispatch leaves the application outcome uncertain and never triggers
a retry on another carrier.

When a new dial finds the local pool full, the relay's 250 ms slot-release
grace period runs alongside shared admission, within the caller's deadline.
If the pool stays full through the grace period, checkout reports capacity
and cancels the pending reservation. If a slot returns first, admission
can keep waiting on the original deadline without holding a local slot.

A retained stream keeps its link charged, including after an error. Drop
the failed stream when its outcome is known. If one link is draining and
a failed stream still holds the other, a new call queues within its deadline.
The waiter can proceed when the caller drops the failed stream. Retaining
only a received body chunk holds the byte charge independently.

## Optional RPC and bulk partition

Applications classify work as `WorkClass::Rpc` or `WorkClass::Bulk`. Share
one `IsolationBudget` for the streams protected by a partition. Each class
has a nonzero stream limit and their sum must fit both the peer and global
active-stream limits. Both classes still share connections, queue capacity
and charged bytes. Unused stream slots remain reserved for their class,
so a single-class workload can lose throughput. This policy is opt-in.

`reserve_until` tries the immediate path before charging a queue entry.
A waiting operation owns a queued-work charge and releases it on admission,
cancellation or timeout. Hold the returned reservation until the stream
finishes. When transferring ownership with `into_parts`, retain both the
ordinary stream reservation and the class permit for that lifetime.

Immediate callers can check separate slots concurrently. Each takes one
semaphore permit while it tries to increment the active stream count.
A waiting caller requests all permits in FIFO order, so a new caller cannot
take a released slot ahead of it. Cancellation or timeout passes the turn
to the next waiter. A separate counter enforces the configured stream cap,
including limits larger than the semaphore can represent. This ordering
covers admission to the class. Network delivery and the peer and global
limits still affect when a stream finishes.

`usage()` exposes two fixed sets of counters for saturation, refusals,
deadlines, cancellation and queue delay. No route or payload determines
the class.

### Classified opens on a live link

Call `PeerConnectionHandle::configure_isolation` with the class limits once
per link. Every handle for that link shares the policy. Repeating those
limits is safe. A different partition, a zero class limit or a sum above
the link, peer or global limit is rejected. The caller chooses a class on
each protected open. Ordinary opens still use the same peer and global
counters and can use slots that an application leaves unclassified.

The order of acquisition matters. An ordinary open can own a local permit
while waiting for shared capacity. When a classified open has a shared
active slot but no local permit, it takes one bounded queue entry and
returns the active slot before parking. It keeps its class turn. Once the
local permit arrives, it reclaims shared capacity under the original
deadline and releases the queue entry on dispatch or exit. Otherwise
two opens could each hold the last permit needed by the other.

Split streams share the class permit and one first-response record.
A typed refusal observed on the first response head can clarify a later
generic write failure on that stream. A successful head or an untyped
failure closes that opportunity. A locally cancelled write never uses
this shortcut. A lost response after owner dispatch still leaves the
application outcome ambiguous.

The [carrier tests](../crates/tunnel-transport/tests/peer_admission/main.rs)
ran on the local revision `4ea7dca73`. The published revision `de6b48ffc`
has identical transport and cluster-runtime sources, workspace manifest
and lockfile. All five cases passed ten consecutive runs over live
HTTP/2 and HTTP/3. They check saturation, deadline rollback, retirement,
ordinary and classified traffic sharing one directory, and first-head
refusals. The two regressions first failed on the old behavior. The
[formal suite](../formal/workspace/tunnel-transport/README.md) covers
the one-stream evidence rule. Queue scheduling and live carrier behavior
are exercised by the Rust tests.

The [write-order regression](../crates/tunnel-transport/tests/peer_admission/refusal.rs)
at `2150b19f9` runs on every carrier. A write that races ahead of reading
the refusal may see a generic reset or a native capacity signal. The reader
must still observe the typed refusal. On a second request the reader goes
first, so its writer must preserve that refusal. A successful sibling head
followed by a reset and a locally cancelled write both keep their original
errors. This test and the planned-stop test passed 20 paired runs.

The [benchmark](../crates/tunnel-transport/examples/mesh_bench/peer_measure.rs)
has an opt-in `--peer-measure 1` client mode. Both sides retain one warmed
connection. The baseline calls the ordinary open method. The candidate
opens by class on the same type of connection. Each run reports actual
admission peaks, leftovers and refusal counters. Peer open latency includes
opening the request on the carrier. The per-class queue delay only counts
time spent in the class admission path. Keep these metrics separate from
the earlier [application-side experiments](mesh-mixed-load.md).

## Verification boundary

Source tests exercise peer isolation, same-name distinct relays, alternate
routes to one relay, replacement accounting, global exhaustion, deadline wake
and timeout, cancellation, rollback, carrier-race high-water tracking,
authenticated inbound identity, shared inbound HTTP/3/TCP byte accounting,
stream return and retained-byte return. The formal workspace checks the
capacity decision, the reservation order and class limits with Kani and Lean. Before the rebase,
`1a365df7e` (same transport sources as `cd0f9a356`) passed 21 shared HTTP,
113 shared transport and 134 relay transport
unit tests. All 49 carrier tests, 12 automated stall cases and the live
`PeerRuntime` forwarded HTTP round trip passed. Four manual stall probes
were excluded. These checks include a 65-entry wake-list fixture, separate
refusal of waiter 65 under the 64-entry default, the one-slot handshake,
terminal stream release and cloned-directory isolation.

The [HTTP body](../formal/workspace/mesh-http/README.md) and
[transport](../formal/workspace/mesh-transport/README.md) suites passed
19 Lean theorems, nine Kani harnesses and 28 cover checks. The two new
native body tests bring the shared HTTP count to 23 and exercise the same
bounded cases with dynamic dispatch. Full workspace and M7 acceptance
remain separate gates.


### Paired reservation verification

The [transport proof suite](../formal/workspace/mesh-transport/README.md#shared-admission-arithmetic)
checked 27 Lean theorems, 12 Kani harnesses and 36 reachable cover
properties after the paired admission update. In particular, one peer
can still hold an unrelated reservation when the provisional charge is
returned after a global refusal. Both the missing-release and short-release
controls failed as expected. The Rust 1.95 build without default features
passed 131 library tests and strict Clippy. Two manual release-mode timing
probes were excluded from this run.
