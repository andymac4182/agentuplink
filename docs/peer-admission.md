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
the application still holds bytes.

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
entry can be pruned for another peer.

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

## Verification boundary

Source tests exercise peer isolation, same-name distinct relays, alternate
routes to one relay, replacement accounting, global exhaustion, deadline wake
and timeout, cancellation, rollback, carrier-race high-water tracking,
authenticated inbound identity, shared inbound HTTP/3/TCP byte accounting,
stream return and retained-byte return. The formal workspace models the pure
capacity decision with Kani and Lean. Production construction now shares one
directory across inbound and outbound adapters. The full issue acceptance
still requires the focused Rust and workspace checks plus the joined M7 relay
admission gate; these have not been run for this source revision.
