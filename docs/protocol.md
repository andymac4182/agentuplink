# Tunnel protocol and data socket rotation

Status: the full rotation and recovery protocol below is the M2 design. M1 implements the bounded codec and the finite echo profile described here; its acceptance result is recorded in [m1-harness.md](m1-harness.md).

## M1 finite echo profile

M1 negotiates `m1-control-data`, `authorization-challenge`, and `echo`. It uses exactly one control and one data socket. Each admitted logical stream starts each direction at sequence 1. A request is one DATA frame followed by FIN; the response contains one or two DATA frames (at most 65,536 request bytes plus a 256-byte device canary), followed by FIN. The relay completes the HTTP result only after receiving the response FIN. ACKs are cumulative transport receipt evidence and cannot acknowledge a sequence not assigned by the sender.

M1 rejects gapped or duplicate DATA/FIN, DATA after FIN, and stale session/generation/context fields. It has no replay, rotation, reconnect, or resume feature. A correctly sequenced RESET can abort an open direction; the finite profile rejects RESET after that direction's FIN. Control CANCEL remains available for a pending operation. A queued-frame authorization deadline failure interrupts the socket pair, since silently dropping an assigned frame would create a sequence gap. A fresh connection establishes new session/stream identities. M2 must implement the richer FIN/RESET, duplicate fingerprint, retained terminal, and replay rules below before generic adapters or rotation use them.

**The finite echo on an M2 session** (task rows M7-C92 and M7-C93). The same one-request exchange also runs over an M2 session, where the connector admits it as a stream and journals its `OPEN` like any other. It is therefore bound by the [OPEN retry horizon](#open-retry-horizon-and-journal-reclamation): its journal entry and terminal stream are released only by the owner's `STREAM_FORGET`, and without one a session serves at most 128 finite echoes. The owner forgets a finite echo under the same rule as any stream. It does so only after the connector's FIN was received in sequence and delivered, and after the connector's cumulative ACK has reached the owner's own FIN. It never forgets while a rotation or recovery holds the roster. Because the owner's direction is exactly DATA at sequence 1 carrying the body and FIN at sequence 2, its final cursor evidence is fixed by the body length, the `OPEN` windows and that ACK. A `REJECTED` answering the `OPEN`'s own message ID is forgotten with the no-stream proof, as for any refused `OPEN`. During a rotation a finite echo is a roster member like any stream. Its owner fence is its FIN once DATA and FIN were queued, and nothing before dispatch. An authorization result that arrives while the writer is frozen is held and applied after COMMITTED or ABORTED, so no DATA or FIN passes the fence. An echo that completes after QUIESCE keeps its fence and drain acknowledgement for that attempt, and its `STREAM_FORGET` follows the attempt.

**Every other exit of a finite echo** (task row M7-C94) -- a connector RESET, a CANCEL, an authorization invalidation from either side, a failed dispatch, a consumer that went away, or the operation timeout -- answers the consumer at once but keeps the exchange in the owner's roster until the same two proofs hold. The owner acknowledges the connector's own terminal, FIN or RESET, as it arrives, and discards response bytes nobody will read. If the owner had already dispatched DATA and FIN, its direction is complete. If it had not, it ends its direction itself with `RESET(CANCELLED)` at sequence 1 once the connector is known to hold a stream (its OPENED or its authorization challenge), and never authorizes that stream. That RESET is a sequenced frame, so it waits for a frozen writer to resume. The exchange is forgotten under the rule above once the connector has acknowledged the owner's terminal. The relay RESET's proof is `last_emitted` 1, zero bytes and a RESET terminal. A REJECTED still takes the no-stream proof. An exchange that still lacks its proofs after 60 s means the peer has stopped making progress: the connector ends an admitted stream by its own deadlines. The owner then closes the session (`UNARY_ABANDON_TIMEOUT`) and does not retain the exchange any longer. The consumer's answer to the operation timeout or to the session ending (its active data carrier lost, or the session closed) is `REVERSE_CHANNEL_INTERRUPTED` with execution `not_dispatched` when the owner never queued the echo's DATA and FIN -- the connector cannot run an echo without them -- and `unknown` once it has, whatever happened afterwards (task row M6-C205). An authorization result that arrives during a rotation freeze is held until the writer resumes; if by then the result's catalog read (valid for 5 s from its start) or the challenge's window has passed, the owner reads the catalog again rather than refusing an unrevoked request. A grant revoked during the freeze is still refused `AUTHORIZATION_REVOKED` by that fresh read; if the fresh read still authorizes but the challenge's window has lapsed, the challenge cannot be confirmed, the connector is sent `AUTHORIZATION_INVALIDATED` "authorization expired" and the consumer gets the retryable `503 ROTATION_FREEZE` `not_dispatched` (task row M6-C207). Outside a freeze, a unary challenge failure that says nothing about the principal's authorization is not answered `AUTHORIZATION_REVOKED` either (task row M6-C211): a catalog error during the challenge read gets the answer admission gives a catalog outage, `503 AUTHORIZATION_UNAVAILABLE` `not_dispatched`, and a challenge window that lapses (a read slower than the window) while the read itself still authorizes gets the same retryable answer, with the connector sent `AUTHORIZATION_INVALIDATED` "authorization expired". A read that shows the grant gone, its revision or permissions moved, the device credential gone or revoked, or a lapse of the consumer's token, the grant snapshot or the device credential is still `AUTHORIZATION_REVOKED`. Ownership is not authorization (task row M6-C214): a challenge read that finds no owner claim (this relay lost the device) and an owner lease inside its safety margin when the challenge is applied answer the retryable `503 PEER_UNAVAILABLE` `not_dispatched` with its retry hint, admission's answer for an owner that is not ready; the connector is told "owner unavailable" or "authorization expired" as before. A bound that passes between the owner's checks and the send of `AUTHORIZATION_CONFIRMED` or the echo's DATA is classified the same way: the consumer's token, grant snapshot or credential `AUTHORIZATION_REVOKED`, the owner lease `PEER_UNAVAILABLE`, and only the challenge window (the dispatch deadline) `AUTHORIZATION_UNAVAILABLE`, or `ROTATION_FREEZE` if a freeze held the result. Before M7-C94 each of these exits dropped the entry. That permanently spent a connector retention slot, and a later connector frame for the stream failed the whole session as `UNKNOWN_STREAM` or `INVALID_RESET`. An exit inside a freeze also dropped a roster member.

## Connection model

A **connector** runs on a computer and opens outbound connections to the **relay**. Each online connector has two sockets in steady state.

1. A control socket for authentication, capability discovery, stream creation, cancellation, heartbeats, configuration and rotation coordination.
2. A binary data socket multiplexing the payloads of all admitted logical streams.

An optional idle park (`idle_data_park_seconds` on the relay, off by default)
lets a negotiated exit retire that data socket after a quiet window. The
control socket stays up, so `CANCEL`, revocation, heartbeats and lease
renewal remain immediate. The next `OPEN` wakes a fresh data socket with a
new attachment ticket. See [Idle-parked data sockets](#idle-parked-data-sockets).

The default carrier is WebSocket over TLS. An opted-in direct mTLS device
can use [MASQUE over HTTP/3 or HTTP/2](device-transports.md#wire-profile)
on both sockets. It carries the same text, binary, ping, pong and close
messages. The wire profile defines the handshake and fragment boundaries.
The session, ticket, sequence and replay rules below apply to both carriers.

Data rotation briefly requires one additional data socket. The maximum is therefore **two steady-state sockets, three during a bounded transition**, per connector. The default rotation interval is five minutes, configurable per connector within relay policy. An exact two-socket maximum would require closing the old data socket before establishing its replacement, producing a delivery pause. That is a different policy and is not the proposed v0 default.

A stream belongs to an authenticated connector session, not to a particular physical data socket. Rotating a socket does not restart an in-flight MCP exchange, a file transfer, or a computer-use operation. Tunnel sessions are internal transport state and do not imply that every MCP protocol version has an MCP session identifier.

Consumer-facing protocols are separate from this internal transport. The planned Axum relay provides authorized MCP, filesystem, computer-use and [ACP HTTP](acp.md) gateways. The [filesystem API](filesystem-api.md) uses authenticated HTTP GET discovery and a 9P2000.L WebSocket data endpoint, with explicit SDK adapters for supported consumers. A native Files SDK HTTP gateway is deferred; HTTP discovery does not imply native compatibility with that SDK. Consumer WebSockets and relay-to-relay HTTP/3 connections are outside the connector's control/data socket count. Consumers do not receive connector credentials or internal data-attachment tickets.

Connectors require no inbound public ports on the controlled computer. A durable per-account cloud environment can host an authorized consumer or the relay, but durability of that environment does not itself make transport or application operations durable.

```mermaid
flowchart LR
  A[Authorized agent / API consumer] --> R[Relay: authenticate and authorize]
  R <-->|Control WebSocket| C[Connector]
  R <-->|Active data WebSocket| C
  R <-.->|Candidate data WebSocket during rotation| C
  C --> M[Allowlisted MCP adapters]
  C --> V[Root-scoped VFS adapter]
  C --> U[Computer-use adapter]
  C --> P[ACP HTTP to local agent bridge]
```

## Identity, ownership and routing

These identifiers have different meanings:

| Identifier | Meaning |
| --- | --- |
| `tenant_id` | Authorization and quota boundary; a personal account may have its own tenant. |
| `principal_id` | Authenticated user or service account acting within a tenant. |
| `connector_id` | Registered computer/connector identity; stable across reconnects. |
| `session_id` | Random identifier for one live connector session. |
| `epoch` | Monotonically increasing per-device ownership fencing value within the deployment incarnation; see the full owner token in [cluster.md](cluster.md). |
| `generation` | Monotonically increasing data attachment attempt within an epoch; failed attempts consume a generation. |
| `connection_id` | Random 128-bit identifier for one physical control or data WebSocket, bound to its session, epoch, role and, for data, generation. |
| `stream_id` | Relay-allocated logical stream identifier, unique within a session and never reused there; stable through data rotation. |
| `direction` | Explicit endpoint role: `relay_to_connector` or `connector_to_relay`; never inferred from which cluster node received a frame. |
| `operation_id` | Application request identity used to track completion and side effects. |

The relay derives tenant and principal from validated credentials. A client-supplied tenant, connector or stream identifier is never sufficient authorization. Every consumer request is authorized for its tenant, target connector, adapter and operation. One user can control several connectors; several users can receive grants to the same connector; unrelated tenants remain isolated. Concurrent consumers have independent stream and operation identities.

Public caller verification is provider-neutral at the relay/catalog boundary.
The default provider remains OIDC. A route policy can name one other verifier
or consume an explicitly trusted host context, but verification never falls
back across providers. The verified actor kind, provider namespace, subject,
delegated user, effective permissions and expiry are separate from catalog
membership and grants. A private owner hop carries only this typed verified
context, bound to the owner fence; it does not carry the caller's bearer or
user-context credential. The owner repeats catalog and route-policy checks.
See [caller authentication](caller-auth.md) for the Rust adapter API.

Only one control owner is active for a connector at a time. A replacement connection with valid reconnect credentials acquires a greater epoch atomically. Frames, tickets and control messages from an earlier epoch are rejected, including messages from a previously partitioned connection that becomes reachable again. An unrelated second process presenting the same connector identity must receive an explicit conflict unless the replacement policy and credentials authorize takeover; it must not silently split ownership.

Cluster ownership is part of the first usable core. Both device sockets route to the same session owner, directly or through authenticated relay peers. [Cluster design](cluster.md) defines HTTP/3 peer mTLS, Redis-distributed server public-key records, ownership leases and fencing. Peer authentication does not grant tenant access or replace stream admission. The owner serializes stream and rotation state; an ingress proxy must not originate independent sequence numbers. Owner process loss ends its in-memory sessions; Redis durable-catalog persistence does not provide transport continuity.

## Idle-parked data sockets

The relay setting `idle_data_park_seconds` is `0` by default. A positive
value selects `idle-data-park-v1` only for an exit that advertised that
feature in `HELLO`. An older exit keeps two sockets. Each successfully attached wake socket starts a fresh
300-second rotation interval. Time parked does not age a new carrier.
Issuing a wake ticket or failing an attachment does not reset the timer.

When `idle_data_park_seconds > 0` and an M2 `HELLO` advertises both
`idle-data-park-v1` and `idle-data-park-lazy-v1`, `WELCOME` lists both
features back and the session starts parked with the control socket only.
The exit does not dial an initial data socket. `WELCOME` still carries a
ticket-shaped `attachment_ticket` so `Welcome::validate()` succeeds; the
relay does not register that unused value as `TicketKind::Initial`. The
first consumer `OPEN` or unary echo triggers `DATA_WAKE` on the existing
wake-ticket path.

An exit that advertised only `idle-data-park-v1` still attaches its
initial data socket and parks after `idle_data_park_seconds`.

After the negotiated idle window with no active streams, no pending
terminals or replay debt, and no rotation or recovery, the owner sends
`DATA_PARK` for the active generation and connection ID. The exit closes
that socket and answers `DATA_PARKED`. A matching physical close is the
same event if the confirmation is lost.

A later consumer `OPEN` on a parked exit does not fail as offline. The
owner issues a fresh attachment ticket, sends `DATA_WAKE` with a greater
generation, and holds the `OPEN` until `DATA_READY`. Concurrent `OPEN`s
share that one dial. If the data socket does not attach before the
handshake budget, or the session is revoked, the held calls fail
`not_dispatched` and the exit stays parked or the session closes. The
first call after idle waits for a new authenticated data connection.

## Bootstrap and attachment

1. The Rust CLI connector establishes the control connection with **mutual TLS**: verify the relay server certificate and present an enrolled device client certificate. Direct TLS verifies the certificate chain, validity and device identity before upgrade. With [CloudFront passthrough](cloudfront.md), CloudFront checks possession and the relay verifies the forwarded viewer chain on each upgrade over a pinned origin connection. Ordinary HTTP headers cannot authenticate a device.
2. `HELLO` advertises supported protocol major/minor versions, connector identity and supported transport features. The relay checks the device identity against the enrolled, active credential in the catalog and negotiates a common version before allocating stream resources.
3. `WELCOME` returns the session, epoch, negotiated limits, heartbeat policy, effective rotation policy and an opaque reconnect credential. It also returns a short-lived, single-use attachment ticket for the initial data generation, except when `idle-data-park-lazy-v1` is selected. That session starts parked with an unused value in the attachment field. Its first usable ticket is the later `DATA_WAKE` ticket.
4. The connector opens every initial, candidate and recovery data connection using mTLS with the same enrolled device identity. An authorization header carries the attachment ticket. The owner consumes it atomically, verifying expiry and binding to tenant, connector, device certificate public-key fingerprint, session, epoch, generation, connection ID and intended data endpoint. The ticket supplements mTLS; neither alone authorizes a data attachment. A lazy-parked session skips the initial data dial.
5. The relay reports `DATA_READY` on the control channel after the attachment is accepted. It accepts streams only once an active data socket is ready. A parked session holds the `OPEN` until that wake attach completes, bounded by the caller's deadline.

Attachment tickets cannot create a control session, select a different tenant or generation, or be reused. A reconnect credential also supplements device mTLS and must match the original active device credential binding; it never bypasses certificate verification or revocation. Tickets and reconnect credentials are redacted from logs. Retry after an ambiguous attachment failure closes the uncertain transport before a fresh attachment attempt with a new ticket, generation and connection ID.

### Key proof in protocol

Mutual TLS proves the device key at the TLS layer, which needs the relay to end the device's TLS connection itself. When a load balancer or a host web server terminates TLS first, no client certificate reaches the relay. For that deployment a second, negotiated profile proves the **same key** against the **same device certificate authority** inside the WebSocket. The rule that holds in both profiles: **every device socket carries a key proof, at the TLS layer or in protocol.** The mTLS listener path is unchanged, and a relay accepts the in-protocol profile only when it is configured for it (an `[embedded]` relay; see [embedding.md](embedding.md)).

1. The device offers `agent-tunnel.control.v1+keyproof` on the control route or `agent-tunnel.data.v1+keyproof` on the data route, over TLS in which it authenticates the server only. A data socket still carries its attachment ticket in `Authorization: Bearer`.
2. The relay accepts the upgrade and sends `DEVICE_PROOF_CHALLENGE {message_id, nonce}`: 32 bytes from the operating system's random generator (256 bits; not assembled from UUIDs, which fix some bits), generated for this socket and accepted for one verification only.
3. The device answers `DEVICE_PROOF {message_id, reply_to, connector_id, relay_hostname, role, protocol_major, certificate_chain, signature_scheme, signature}`. The signature is over the transcript: the domain tag `agent-tunnel device key proof v1\0`, then each of these fields with an unsigned 32-bit big-endian length prefix — the nonce, the device identifier, the relay hostname the device dialled (lower-case, no port), the socket role (`1` control, `2` data), the protocol major (two bytes, big-endian), and the SHA-256 digest of the attachment ticket (empty on a control socket). The relay requires ML-DSA-65 (TLS signature scheme `0x0905`, 3,309 signature bytes) and checks that the chain uses ML-DSA-65 keys and signatures. The CloudFront exception belongs to the separate passthrough listener. It does not change the embedded proof profile.
4. The relay verifies against **its own** value of every signed field: the nonce it issued, a hostname from its configuration (never the `Host` header), the role of the route that was upgraded, its protocol major and the ticket the upgrade carried. The chain must end at the device certificate authority and pass the checks the mTLS listener applies (validity, client usage, device role), and the certificate's device must be the one the proof names.
5. A verified proof is answered `DEVICE_PROOF_ACCEPTED {message_id, reply_to}`; the socket then continues exactly as an mTLS socket does (`HELLO` on control, binary frames on data), with the identity taken from the proven certificate. A socket that ends without an identity is answered with one of the typed closes in the table below. `DEVICE_PROOF_ACCEPTED` says only that the proof verified; the catalog checks that follow (active key, revocation, ownership, the ticket's binding) are the mTLS profile's and refuse with their own codes, so a revoked device is refused `IDENTITY_REJECTED` after a valid proof.

How the exchange can end without an identity, and what the device does with each close. **Only `DEVICE_PROOF_REJECTED` is terminal**; a device treats every other close during the key proof, including one it does not know and a socket that ends with no close frame, as a retryable transport failure and reconnects with its bounded backoff.

| Close | When the relay sends it | Device |
|---|---|---|
| `1008` `DEVICE_PROOF_REJECTED` | A `DEVICE_PROOF` was received, decoded and refused on its merits: it answers another challenge, role, protocol major or hostname, the chain (for a reason other than its validity dates) or signature does not verify, or the certificate's device is not the one named. | **Terminal** credential error (`CREDENTIAL_ERROR`): no retry with the same credentials and relay URL can succeed. |
| `1008` `DEVICE_CERTIFICATE_NOT_CURRENT` | The proof's certificate chain is expired or not yet valid **on the relay's clock** — exactly the verifier results for which the mTLS listener sends the TLS `certificate_expired` alert, and no other chain failure. It is judged before the issuer and the signature, as in the TLS handshake, so it reveals what that alert reveals. | The alert's rule, unchanged: retry with backoff (the clocks differ, or the certificate is not valid yet), unless the certificate is expired on the device's own clock too, which is a terminal `CREDENTIAL_ERROR`. |
| `1008` `DEVICE_PROOF_INCOMPLETE` | No proof was judged: none arrived inside the deadline, the socket failed or was closed first, or the frame that arrived was not a `DEVICE_PROOF` message (text that does not decode as one within the bounds, or a binary frame). | Retry with backoff. A link stall longer than the deadline produces this; it says nothing about the credentials. |
| `1013` `SOCKET_LIMIT` | The proof verified, but the shared socket budget has no slot for this role. Sent in place of `DEVICE_PROOF_ACCEPTED`; it is the post-upgrade form of the `429 SOCKET_LIMIT` an mTLS socket gets before its upgrade. | Retry with backoff. |

**What the device does with anything else it receives in the exchange.** A frame that is not the next message of the exchange -- no `DEVICE_CHALLENGE` where one belongs, a nonce of the wrong length, a `DEVICE_PROOF_ACCEPTED` that does not answer this proof, text that does not decode, a binary frame -- is a retryable transport failure too (`TRANSPORT_ERROR`), not a protocol violation that ends the device: it is what a different service answering on the relay's address produces, and it says nothing about the credentials. Two failures before the exchange are classified on their own. The key-proof profile is TLS 1.3 only, and an endpoint that negotiates less is `TLS_VERSION_UNSUPPORTED`; an endpoint whose certificate does not validate against the profile's `server_ca` is `RELAY_UNTRUSTED`. An embedding host retries both at its maximum backoff delay; `tunnel-exit-node connect` ends on them as `PROTOCOL_ERROR` (exit `1`) and `CREDENTIAL_ERROR` (exit `3`). A `connection.proxy` that answers `CONNECT` with `407` is a terminal `INVALID_CONFIG` for both, since the profile cannot carry proxy authentication. [runtime.md](runtime.md#reconnecting-connect) has the table.

WebSocket Ping and Pong frames are not part of the exchange: either side skips them while it waits, and they do not extend the deadline. The relay's log line for each refusal (`device session refused`, `stage` `control_proof` or `data_proof`) keeps the causes apart under `refusal`: `proof_not_received`, `proof_peer_closed`, `proof_stream_error`, `proof_not_a_proof_message`, `proof_certificate_not_current`, and one label per merit refusal.

**Verified socket budget.** Each embedded ingress has one pool of
`2 × max_devices + 8` permits. A control socket may enter only if at least
eight permits remain after its admission. A data socket can use the remaining
permits because the ingress cannot tell an initial opaque ticket from a
replacement. The owner still checks the ticket, identity, epoch and session,
admits only one candidate, and drains the per-stream fences before cutover.
The eight slots are shared across the ingress. They do not change the
steady state of two sockets per device. The dedicated mTLS listener uses
a separate pool with the same `2 × max_devices + 8` limit. WebSocket and
MASQUE share that pool. A control must leave the eight data slots available.
Capacity refusal still precedes upgrade or CONNECT acceptance and leaves
the attachment ticket unused.

**Pending-proof budget.** A key-proof socket has no identity until its proof verifies, so it does not take a device socket permit at the upgrade as an mTLS socket does. It takes one of 32 pending-proof slots per relay (`MAX_PENDING_DEVICE_PROOFS`), holds it only for the exchange (at most the 10 s proof deadline plus the bounded sends around it), and takes its device socket permit after the proof verifies. A `+keyproof` upgrade that finds no free slot is refused `429 SOCKET_LIMIT` before the upgrade, without touching device capacity. Sockets that offer the profile and then stay silent can therefore never make a relay refuse attached or mTLS devices, and hold at most 32 sockets of unauthenticated state; they are each closed `DEVICE_PROOF_INCOMPLETE` at the deadline. The budget is a fixed number, not a share of `max_devices`, because what it bounds is unauthenticated state: an honest proof occupies a slot for one round trip, so 32 slots admit hundreds of proofs per second, and a device refused for want of a slot retries with backoff. **Known limit:** the budget cannot tell honest sockets from hostile ones. Whoever keeps all 32 slots occupied delays new key-proof upgrades until the deadline frees slots; limiting connections per source belongs to the TLS terminator or host server, which is the only party that sees the source.

Each side waits 10 s for the other's half. Messages are UTF-8 JSON text of at most 28 KiB; a chain is at most four certificates and 16 KiB. The control socket's message limit (`max_control_bytes`, 32 KiB by default) is fixed at the upgrade and bounds the proof too, so a relay that accepts this profile refuses to start with a control limit below 28 KiB instead of applying a wider limit to the proof, which would stay in force for the control messages after it.

What the transcript rules out: replay on another socket (the nonce), on the other socket role, against another deployment (the hostname), across a protocol major, and a data proof reused with another ticket. **Known limit:** the proof is not bound to the TLS channel between the device and the terminator. A party that can read the plaintext behind the terminator can observe a session but could do that under any TLS-terminating design; it cannot mint a proof, because every proof needs a fresh signature over a relay-chosen nonce.

### Gateway credential layer

An exit may separately add one short-lived gateway credential to the HTTPS
upgrade request in `X-Agent-Uplink-Gateway-Credential`. This is an opt-in
client feature for a trusted TLS-terminating gateway; it is not a relay
credential, device identity, or data attachment ticket. The gateway validates
the value and removes this header before forwarding the upgrade to the relay.
It must not forward the header to a local export or another origin.

The exit obtains a fresh value for every control and data handshake, including
data rotation, retained recovery and reconnect. It sends the value only to the
exact configured WSS origin and control/data paths, with no query or fragment.
A callback receives that origin, path and socket role; the CLI file source
rereads an owner-only file for every request. The value must remain valid
through the existing bounded handshake deadline. No provider or gateway
failure falls back to an anonymous upgrade. Provider cancellation drops the
pending future. A gateway-generated `401` or `403` is terminal credential
denial only with
`X-Agent-Uplink-Gateway-Credential-Denial: rejected`; the marker distinguishes
gateway authentication from a relay refusal of the device identity. A failed
data candidate leaves the current carrier to the existing rotation-abort path.

This layer does not alter the proof rule above: each device socket still
presents its mTLS certificate at TLS or proves the same device key in
protocol. A data socket still carries its relay attachment ticket in
`Authorization: Bearer`; the gateway value uses its separate fixed header.
The public broker contract and CLI/API setup are in
[gateway-credentials.md](gateway-credentials.md).

## Control messages

Control messages use bounded UTF-8 JSON WebSocket messages for initial inspectability. Every message has `type`, a unique `message_id`, and, after bootstrap, `session_id` and `epoch`. Request/reply pairs use `reply_to`. Unknown required fields or unsupported message kinds yield a structured protocol error; optional extension fields can be ignored only as negotiated by version policy.

| Message family | Purpose |
| --- | --- |
| `HELLO`, `WELCOME`, `ERROR` | Authentication, version and limit negotiation. |
| `CAPABILITIES` | Advertise adapter identifiers and supported operations, subject to relay authorization. |
| `OPEN`, `OPENED`, `REJECTED` | Admit a stream with its adapter, operation identity, metadata and initial flow-control windows. |
| `STREAM_FORGET` | Owner-ordered reclamation of terminal stream/tombstone state, serialized with drain snapshots. |
| `HTTP_STREAM_FORGET` | Negotiated FIN/FIN variant with the exact HTTP response ACK, serialized at the same point. |
| `STREAM_RECLAIMED` | Negotiated post-barrier notice that releases only the owner's reserved capacity. |
| `CANCEL`, `CANCELLED`, `RESULT_STATUS` | Best-effort cancellation and explicit operation lifecycle status. |
| `PING`, `PONG` | Check control health independently of data traffic. |
| WebSocket Ping/Pong (transport frames, not control messages) | Relay liveness check on the device control socket (M6-C68). The relay sends a WebSocket Ping every 10 s (`DEVICE_CONTROL_PING_INTERVAL`). **Device obligation:** answer each WebSocket Ping with a Pong, or send some other frame, so that at least one inbound frame reaches the relay every 30 s (`DEVICE_CONTROL_IDLE_TIMEOUT`). Otherwise the relay ends the session and records closure cause `liveness_timeout`, releasing the owner slot as a device close does. The relay sends the same Ping on every data socket, a rotation's candidate included. **The device's own bound:** on a control or data socket that has delivered one Ping, no frame of any kind for 25 s (`DEVICE_SOCKET_RECEIVE_TIMEOUT`, two and a half intervals) means the path is dead; the device ends the control socket's session as a retryable transport failure and reconnects, and treats a data socket as closed. A socket that never delivered a Ping is not timed out, so a relay that sends none on data sockets is still served. |
| Authorization challenge/confirmation | Independent, delay-safe device grant freshness with a five-second ceiling; see [cluster.md](cluster.md). |
| Ownership challenge/confirmation | Challenge-bound lease confirmation and connector dispatch permission, as specified in [cluster.md](cluster.md); distinct from a heartbeat. |
| `ROTATE_REQUEST`, `ROTATE_PREPARE`, `DATA_READY` | Request rotation, authorize one candidate and establish its readiness. |
| `DATA_PARK`, `DATA_PARKED`, `DATA_WAKE` | Opt-in idle park: retire a quiet data socket, confirm the close, and attach a fresh data socket with a new ticket. |
| `ROTATE_QUIESCE`, `ROTATE_FROZEN`, `ROTATE_DRAINED` | Freeze stream admission/writers, exchange immutable per-direction fences and prove both old directions drained. |
| `ROTATE_COMMIT`, `ROTATE_COMMITTED` | Select the already-drained replacement and acknowledge activation. |
| `ROTATE_RETIRE`, `ROTATE_RETIRED`, `ROTATE_COMPLETE` | Close the old transport, report closure and finish the attempt. |
| `ROTATE_ABORT`, `ROTATE_ABORTED` | Discard an uncommitted candidate and acknowledge coordinated old-socket resumption. |
| `ROTATE_CANDIDATE_FAILED` | Device to owner, advisory, negotiated (task rows E1-41, E1-51): the connector lost a rotation candidate, so the owner need not wait for its handshake deadline, or for a close that may be stuck, to send `ROTATE_ABORT`. See below. |
| `ROTATE_WARM` | Owner to device, negotiated (task row M6-C824): the device may send filler on this attempt's candidate, to open up the new connection before traffic moves to it. See below. |
| `RESUME`, `RESUMED` | Reconcile retained stream sequence state after a recoverable connection loss. |
| `GOAWAY` | Stop admitting new streams and begin bounded shutdown. |
| `PRINCIPAL_SESSIONS_END` | Owner to device, advisory (task row M3-16): one consumer's authorization for one service ended, so the export ends that consumer's application sessions. See below. |

For a device connected through another relay, the ingress enforces the same
10-second WebSocket Ping and 30-second inbound-silence bound. Owner output never
renews that device deadline. Expiry cancels both peer stream halves before the
bounded WebSocket close, allowing the owner to release its session (M6-C68).
The owner additionally sends protocol `PING` messages through the peer hop at
the shorter of 10 seconds and one third of its configured peer idle timeout
(M6-C229). The device answers with the existing session/epoch-bound `PONG`.
These messages keep a quiet peer stream active across data rotations; they
neither authorize operations nor extend a grant or owner lease. Only inbound
peer records move the owner's absolute receive deadline. Heartbeat writes and
other owner output cannot keep a silent ingress alive.

A forwarded **data** socket has the same problem and no protocol message to
solve it with: the relay's WebSocket Ping on a data socket and the device's
Pong stop at the ingress relay. The ingress therefore sends an empty
`Keepalive` peer record (kind 5) on the forwarded data stream at the same
cadence, and the owner answers each with one of its own
([cluster.md](cluster.md#bounded-resources-cancellation-and-operability)).
The exchange is between the two relays only: the device never sees it, and it
neither authorizes operations nor extends a grant or owner lease. Each relay
keeps one absolute receive deadline that only the other relay's records move.

**`ROTATE_CANDIDATE_FAILED`** (task rows E1-41 and E1-51, approved by the repository owner 2026-12-07) carries `message_id`, the attempt's identity (`session_id`, `epoch`, `owner_id`, `rotation_id`, the old and new generations and the old and new connection IDs: the identity object the other rotation messages carry) and `reason`, one of `refused_before_upgrade` (every dial was answered `429` or `503` before the upgrade and the redials gave up), `dial_failed` (any other dial failure) or `closed` (the socket was upgraded and then closed before its `DATA_READY`). It has no reply, no `reply_to`, no payload, address, status text or credential, and unknown fields or reasons are refused. It is advice: the owner is still the only endpoint that decides `ROTATE_ABORT`, and the handshake deadline on both endpoints is unchanged and remains the fallback when the report is not negotiated, is not sent (a full control queue drops it silently), or is lost.

*Negotiation.* The protocol minor version is not used for this; like `PRINCIPAL_SESSIONS_END` it is a named feature. A connector that can send the report lists `rotate-candidate-failed-v1` in `HELLO.features`; a relay that understands it lists the same name in `WELCOME.supported_features` only when the `HELLO` named it and the session uses the rotation profile; the connector sends the report only when the `WELCOME` listed it. A relay built before the feature ignores the unknown `HELLO` feature name and never lists it, so a new connector never sends it the message (it would otherwise fail to decode and end the control task as a protocol error; read from `http.rs`, not run against an old binary). A connector built before the feature never names it, so a new relay never expects the message; both pairs behave exactly as before the feature. A report on a session that did not negotiate it is a protocol failure, `UNEXPECTED_ROTATE_CANDIDATE_FAILED`, like every other unexpected control message. An owner never sends this message; a connector that receives one treats it as a protocol error.

*Connector.* The report is sent at most once per attempt, only while the attempt is `Preparing`, `Quiescing` or `Draining` at the connector (until it handles `ROTATE_COMMIT`), and for any rotation candidate, whether the owner's policy timer or the connector's own `ROTATE_REQUEST` started the attempt (the loss and the owner's wait are the same in both); a recovery candidate is never reported this way, it has `RECOVERY_CLOSED`. It is sent when the dial task reports its failure, and, because a connector does not otherwise read a candidate before its `DATA_READY`, a connector that negotiated the feature also polls the unattached socket for closure on its 100 ms deadline poll, so a close after the upgrade is noticed within one poll and not at the handshake deadline. Because a relay queues a candidate's `DATA_READY` on the control socket before it attaches the candidate, a candidate that attached and then closed has a `DATA_READY` in flight, and a connector that noticed the close first receives it afterwards. That readiness is late, not foreign: the connector ignores a `DATA_READY` that names the generation and connection of the closure it is holding for the current attempt and answers that attempt's `ROTATE_PREPARE`, and still refuses any other `DATA_READY` with no pending candidate as a protocol error. The same rule covers a dial that failed at the connector after a relay had redeemed its ticket, which could end a session before this message existed. Over real sockets the late readiness is produced by the second episode of `verify-e1-63-candidate-close`, which withholds the owner-to-connector bytes of the control socket until the owner has counted the connector's report; with the rule removed that episode ends the session with `DATA_READY does not bind a known rotation candidate`. The connector counts each one it ignores in `late_candidate_readiness_ignored` of its `connect-status` event and of the supervisor's `session` status (a count only; [runtime.md](runtime.md), "Late candidate readiness ignored"), and that episode requires the count to be exactly 1. Nothing else about the connector's handling of the loss changes: the same paths freeze or keep admission open as described under "Scheduled handover", and it still waits for the owner's `ROTATE_ABORT`. No report is sent when the connector's own handshake deadline expires: the owner's deadline is the same window and its abort is already due.

*Owner.* The owner aborts on a report only when it names the session's current attempt exactly and no abort has been sent for it. If no candidate socket is attached at the owner, the attempt must still be preparing. If one is attached, the attempt may also be quiescing or draining, and the report counts as the loss of that socket: the connector has closed its end, but the close can be stuck behind unread bytes on a stalled path. The owner then sends `ROTATE_ABORT` at once with the same recovery reason a lost candidate transport has, and the old carrier stays active. Every other report (another session or epoch, an earlier or later attempt, a duplicate, one that crosses the owner's own abort, commit or a recovery) changes nothing and is counted. A report cannot name another device's session: it is read on the reporting device's own authenticated control socket and compared with that session's state. At most one report per attempt has any effect, and a report never makes the owner dial or start an attempt. For scheduled rotations a report cannot raise the rate: the abort it brings forward resets the session's rotation timer exactly as a deadline abort does, so the next scheduled attempt is a full rotation interval later. That is not true of attempts the connector asks for: a `ROTATE_REQUEST` starts an attempt whenever the session's rotation is `Active`, with no interval, so a connector can loop request, `ROTATE_PREPARE`, report, `ROTATE_ABORT` at round-trip speed. The bound on that loop is the one that already existed: each aborted attempt holds one of the session's 8 rotation tombstones (`MAX_ROTATION_TOMBSTONES`) until its retention deadline, and a ninth attempt inside the window is rejected. It costs only the reporting device's own session, and the same loop was already possible without the report by attaching each candidate and closing it. The relay's diagnostics count reports as `candidate_failure_reports.accepted` and `.ignored`; neither carries identifiers.

*Measured.* In the single-relay loopback fixture of `verify-m2-faults` (1 s handshake window, 3 s rotation interval), with the candidate's TCP connection dropped at a proxy before any byte was forwarded, the owner counted the report as accepted 7 ms and under 1 ms after the proxy dropped the connection (two runs; polled every 5 ms), and the session, stream and active generation were unchanged. The gate asserts the counter, not the latency. With a connector changed not to send the report the same gate fails: the owner aborts at its deadline and the counter stays at zero. The post-upgrade close over real sockets is measured separately by `verify-e1-63-candidate-close` (under "Scheduled handover" below and in m7-verification.md); no deployment other than these two loopback fixtures was measured.

**`ROTATE_WARM`** (task row M6-C824) carries `message_id`, the attempt's identity (the same object as above) and `bytes_per_second`, the rate at which the device has recently sent data to the relay. It allows filler on that attempt's candidate socket. A new TCP connection sends only about 14 KiB in its first round trip, so without this a busy session slows down each time its data socket is replaced.

*Negotiation.* The feature is `rotate-warm-candidate-v1`, negotiated like `rotate-candidate-failed-v1`: in `HELLO.features`, then in `WELCOME.supported_features` only if the `HELLO` named it and the session uses the rotation profile. Without it nothing changes. The message has no reply, is not journaled and is not sent again. A connector ignores an exact repeat, and one that arrives after the handover began or the candidate closed. One for another attempt, or on a session that did not negotiate it, is a protocol error. A relay that receives one ends the session with `UNEXPECTED_ROTATE_WARM`.

*When.* The owner decides once, when the candidate attaches, and sends `ROTATE_WARM` straight after `DATA_READY`. All of these must hold; otherwise it sends `ROTATE_QUIESCE` at once, as without the feature:

- the candidate is for a rotation, not a recovery, and is a WebSocket that ends at the owner itself (not MASQUE, and not through another relay);
- the session moved at least 1 MiB/s in one direction, measured over at least 50 ms since the attempt started;
- at least 200 ms of warming time is left. The time is half of what remains of the candidate handshake, and at most 4 s;
- fewer than 8 sessions on this relay, and fewer than 2 of this tenant, are warming.

*Filler.* A filler message is one binary WebSocket message on the candidate socket. It is not a tunnel frame: it has no stream, no sequence and no flow-control charge, and it never reaches an adapter. It starts with a 32-byte big-endian header:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `ATWF` |
| 4 | 1 | version, 1 |
| 5 | 1 | kind: 1 `FILL`, 2 `ACK`, 3 `DONE` |
| 6 | 2 | reserved, 0 |
| 8 | 8 | session epoch |
| 16 | 8 | the candidate's generation |
| 24 | 8 | total |

A `FILL` is 33 bytes to 16 KiB in all, and its `total` is the sender's count of `FILL` bytes at the end of the current round, headers included. An `ACK` is only the header and says that the round ending at `total` has arrived in full. A `DONE` is only the header and says that the sender's ramp has finished after `total` bytes. The body has no meaning. It is pseudo-random but repeats, so a compressor on this socket must leave filler alone.

*Ramp.* The connector starts when it has `ROTATE_WARM`; the relay starts on the first valid filler it receives. Each side sends rounds of 12 KiB, then twice as much each time, and starts a round only when the one before is acknowledged. The last round is a quarter of what the path must hold for the measured rate (rate x round trip x 5/4), at least 12 KiB and at most 4 MiB. A larger round caused loss in tests. A ramp also ends when:

- a cold connection would reach that rate in under 200 ms;
- two rounds in a row take more than 1.5 times the shortest round plus 20 ms: the path is filling up. After the first slow round the same size is tried once more, because an `ACK` can wait behind the peer's own filler;
- the next round would bring the ramp over 16 MiB.

A round's time runs from when its last message was written in full, so waiting for room in the sender's own socket buffer does not count.

*Receiver rules.* A round is 4 KiB to 4 MiB and an attempt at most 16 MiB in each direction. Every message of a round has the same `total`, and a round may not run past it. `DONE` comes once, after a whole round, with the right total. An `ACK` must be for the round that is waiting for one. The epoch and generation must be this socket's. Anything else, and any filler on a socket that was not warmed, is handled as a malformed frame and ends the session. Valid filler that arrives late, also after the commit, is read and dropped.

*Stopping.* When the owner's own ramp has finished and the connector's `DONE` has arrived, the owner sends `ROTATE_QUIESCE`. It sends it at the end of the warming time in any case; that never aborts the attempt. Neither side starts filler after that, so the last `ACK` or a `DONE` may never be sent. An abort, the loss of either data socket, recovery, session close and shutdown stop filler too. Real frames, control commands and `ACK`s go before `FILL`, and one filler message is written at a time. A filler write may take 2 s at most. If it is given up, the socket is dropped without a WebSocket Close, since part of a message may have been written.

The relay counts attempts, skips by reason, and filler bytes in `warm_candidates` of its snapshot and [in its metrics](production-monitoring.md#replacement-connections-that-were-warmed). The connector reports `candidate_warm` ([runtime.md](runtime.md)). Neither holds payloads or identities.

*Tested.* Pure tests cover the codec, both state machines and a path with a 200 ms round trip and small send buffers. A test with the real relay and client over a 50 ms loopback path warms a busy session, commits, and keeps its streams. The gain on a real long-distance path has not been measured with this code.

**`PRINCIPAL_SESSIONS_END`** (task row M3-16, applied by default pending owner confirmation, 2026-09-25) carries `message_id`, `session_id`, `epoch` (decimal string), `service_id`, `principal_binding` and `reason` (`AUTHORIZATION_REVOKED`). The binding is the opaque 32-hex-digit value the relay already puts on each of that consumer's requests to a session-keyed export (M3-04, [mcp.md](mcp.md#the-principal-binding)); the message never names an identity. The owner relay records, per device session, each consumer it admitted to such an export (at most 64 per session; one past that keeps working and falls back to the export's idle expiry). It re-reads each one's grant from the catalog about once a second. When the grant is gone, expired or no longer allows `http:invoke`, it sends the message once and stops watching. A catalog read that fails ends nothing. The device ignores a message for another session or epoch, and otherwise ends every session the named export holds for that binding: a stdio session's child process group is killed, and a Streamable HTTP export forgets the backend sessions it bound to it. Nothing else is touched, and a second message ends nothing. The message is **not** the authorization decision, which the relay enforces on every request independently. It is not journaled or replayed, and a device session that ends first takes the watches with it; either way the affected sessions fall back to the export's `session_idle_seconds`. A connector that predates the message would refuse it as an unknown kind and end its whole session. The owner therefore sends it **only** to a connector that advertised `principal-sessions-end-v1` in `HELLO`'s `features` (this repository's M2 connector does). For any other connector the revocation is counted as `principal_sessions_end_unsupported`, and its sessions fall back to idle expiry. On the same revocation, the owner refuses any request of that consumer held across a rotation freeze (M3-15), with `Forbidden`, `not_dispatched`, counted as `refused_on_revocation`, so the request is not admitted after the freeze with the grant it was held with. Watched grants are re-read at most 32 at a time per relay, each about every 1 to 1.5 s (a 1 s interval plus up to 500 ms of jitter).

`OPEN` names an advertised adapter and an allowed operation, not an arbitrary local executable, filesystem root or network URL. The connector independently enforces its local allowlist. Adapter metadata is bounded and validated before work starts.

For `http_forward` the relay can attach the optional `http_pool_scope`
metadata field. It is a SHA-256 digest written as 64 lowercase hex digits.
Hash the ASCII tag `agent-uplink/http-pool-scope/v1`, one zero byte, the
tenant, principal, device and service UUIDs (16 bytes each, in that order),
the grant revision, the length in bytes of the UTF-8 session ID, the session
ID bytes and the epoch. Integers are unsigned 64-bit big-endian values.
The exit trusts the authenticated session owner to compute it and
treats it as an opaque partition for
[idle HTTP connections](http-proxy.md#origin-connection-reuse) after admission.
It grants no authority and never becomes an HTTP header. Absent or malformed
values select a fresh connection. The normal permission digest, key proof,
challenge and grant checks apply to every stream, including on reuse.

Control-plane state changes are idempotent for an identical `message_id` within a bounded retention period. A reused identifier with different contents is a protocol error. The relay is the only rotation coordinator: the connector may request rotation, but cannot independently commit a competing generation.

An identical pending `OPEN` coalesces with the original request and retains its
original operation and authorization deadlines. After admission, an identical
retry replays only the exact retained `OPENED`; a refused request replays its
retained `REJECTED`. Ordinary first admission queues `OPENED` and its independent
authorization challenge atomically. A [reserved opening](#reserved-http-openings)
already has an exact first challenge. Retrying `OPEN` never issues or replays an
authorization challenge and never refreshes a grant. A new message ID cannot
replace an existing stream or reuse a forgotten stream ID.

The connector's OPEN journal is separate from the data replay budget. Its
canonical requests and retained wire replies have explicit byte charges, at
most the smaller of the configured queue budget and 4 MiB; its total active
entries and tombstones are limited to 128 by default or 512 for a negotiated
`small-256` session. Uncompacted journal entries also obey the retained
stream-table limit of twice the negotiated active stream count. Nonterminal streams
separately obey the negotiated active limit. The connector counts a stream
against that limit until it has ended its own direction, which it does only
after processing the owner's terminal frame. That frame travels on the data
socket and the next OPEN on control. So the owner counts a stream against the
device's active limit until it has received the connector's own FIN or RESET,
and an OPEN until OPENED or REJECTED settles it (task row M7-C109). Before
that fix the owner released the slot at its own terminal latch. It could then
upgrade a consumer whose OPEN the connector refused "stream limit reached",
and that consumer saw a 101 and then a bare Close instead of the typed,
retryable `STREAM_LIMIT` refusal before the upgrade. Retained terminal streams cannot
consume a free active slot, and each journal entry reserves its future tombstone slot.
Authenticated, operation-matched `STREAM_FORGET` releases retained reply bytes
after the carrier barriers, including for refused requests with no stream.
Canonical tombstones remain bounded, and are released at the OPEN retry
horizon defined below. The journal
never evicts a known ID to admit a new one; exhaustion requires an explicit
resource-exhausted/fresh-session outcome. A permanent retention failure must
not wait indefinitely as if it were temporary writer backpressure.

### Reserved HTTP openings

An M2 exit advertises `http-open-v1`. The relay selects it only when
configured for reservations and able to preserve the two-second window.
The first eligible OPEN carries `http_read=bodyless-v1`. This hint is
specific to HTTP proxy GET and HEAD requests with input already complete,
at the owner relay or [forwarded by another one](cluster.md). The ordinary `body_length` field describes inline
bytes and is insufficient to make this decision. A matched
`http-open-256-v1` session can instead carry `http_post_bytes` with
one canonical decimal length in 1–65,536 for a configured proxy POST.
Inside that profile, a session that also selects `http-open-upload-v1`
can carry `http_upload_bytes` with the canonical length of a larger
declared POST. The three hints are mutually exclusive. Both POST forms
require at least 84 KiB of initial receive credit at the exit.

1. In the authenticated `OPENED` reply the exit can include
   `http_open_generation`, a decimal string naming the data generation.
   Its random reply ID is an offer for the next 512 higher stream IDs.
   Stream IDs increase and are never reused, so overlapping offers cannot
   make the same stream fresh twice. The exit retains at most 512 offers.
2. The relay accepts only a newer matching reply to a live OPEN. For
   500 ms from receipt it can name that reply in `http_open_reservation`
   on a later eligible OPEN in the same owner session and generation.
   Without a usable offer, send an ordinary OPEN. The relay never retries a
   request whose dispatch is uncertain.
3. Both sides derive a challenge nonce with `tunnel_protocol::http_open::nonce`.
   The transcript binds the owner, epoch, session, generation, stream,
   operation and service, exact windows and sorted metadata, including
   the offer, principal scope, permission digest and revision.
   `AUTHORIZATION_CONFIRMED` answers the offer and names the new OPEN
   as the challenge. The same atomic [catalog check](cluster.md#device-authorization-confirmation)
   and later refresh checks apply. The exit starts its monotonic and wall
   deadlines at offer creation, capped by two seconds and any shorter
   grant lifetime. Neither a delayed confirmation nor a duplicate restarts
   these clocks.
4. The relay can queue up to 16 KiB of ordered request data before the
   matching `OPENED`. At most eight early frames include two places reserved
   for FIN and RESET. A fixed POST on the matched 256-stream profile
   allows 84 KiB across twelve frames including the same two terminal
   slots. The exit charges input arriving before control to a bounded
   holding area keyed by session, generation and stream. The OPEN
   must identify a valid offer. The exit still journals admission, verifies
   the confirmation, current owner, grant, actual method and clean end of
   input before the HTTP handler runs. Reads require an empty body.
   For POST the typed request length, OPEN hint and staged byte count
   must all agree. The exit rechecks both clocks after the final read.
   An upload can send up to its initial receive credit early, across at
   most 128 frames including the two terminal slots. The exit checks its
   method and declared length, waits for the same confirmation and live
   grant, then streams the body to the handler as an ordinary upload does.
   A pending refresh pauses dispatch until confirmation. The handler
   receives the verified bytes once. Cancellation, refusal and expiry
   discard unconsumed data. ACK reports transport state only.
   While bytes are waiting for OPEN, the exit retains all possible
   offers covering the stream ID. An offer created after that first
   input cannot be its source. A rejected ID stays unusable even when
   the exact refusal table fills. The exit folds older IDs into a
   monotonic lower bound for new admissions, preserving exact refusal
   checks for live streams.
5. Freeze, recovery or session change retire unused offers. A late
   pre-freeze reply cannot re-enable them. Already admitted streams keep
   their sequence and replay state. A new-generation request first uses
   ordinary admission to obtain a fresh offer.

#### Offers after the last request

An exit can also advertise `http-open-renew-v1`. The relay selects it
only together with `http-open-v1`. It then can add
`http_open_renew=v1` to the metadata of an eligible OPEN. An exit that
admits such an OPEN sends `HTTP_OPEN_OFFER` on the control socket one
second after its last eligible `OPENED`, and each second after that, for
30 seconds on both its clocks.

| Field | Meaning |
| --- | --- |
| `message_id` | Random. A later OPEN names it in `http_open_reservation`. |
| `session_id`, `epoch` | The control session, as on every message. |
| `generation` | The active data generation, as `http_open_generation`. |
| `stream_id` | The highest stream ID that an OPEN has named. The offer covers the next 512. |

Everything above about an offer holds for this one: its two seconds on
the exit's clocks, the 512 offers kept, one use for each stream ID and
the fresh catalog read. The exit sends none while its writes are frozen,
during a handover or recovery, or when its control queue is full, and it
never makes up for one that it left out. It also leaves out an offer that
waited more than 200 ms for the socket, as after a pause of the computer,
because its owner can't see that wait. An exit that gives a permission
less than two seconds (`grant_timeout_ms`) doesn't advertise the feature.
The relay drops an offer that
names an old generation or a stream from before the last freeze, or that
it did not ask for. It closes a session that sends one without the
feature, or names a stream ID that was never allocated. The exit never
receives this message.

### OPEN retry horizon and journal reclamation

The owner may retry an `OPEN` message ID only while the connector still
retains that request's entry. The horizon is the owner's own authenticated
`STREAM_FORGET` for the stream and operation that message ID named. Issuing it
is the owner's irrevocable assertion that the entry is reclaimed: it carries
final cursor/terminal evidence, the owner holds no drain or replay reference
to the entry, it is serialized with QUIESCE, and the entry is excluded from
every later snapshot. An owner that could still retry the `OPEN` has not
finished with the stream and must not have sent the `STREAM_FORGET`. Epoch
change, owner change and session loss end every message ID's retry window with
the session that scopes the journal. A connector may therefore release a
journal entry — canonical request, retained reply bytes and tombstone — once
the `STREAM_FORGET` naming its stream and operation has completed its carrier
barriers. The owner publishes a stream's `STREAM_FORGET` as soon as the stream's
own close makes it provable (M3-31). For a peer HTTP `AUTHORIZATION_STALE`
RESET that can still carry a [first-grant failure](http-forwarding.md#first-grant-status),
a live reader can have one outstanding proof on control. This delays
eligibility by at most 500 ms from acceptance of the ordered RESET.
Receiving the first correlated detail or reaching the deadline rechecks
the usual ACK, replay, terminal and rotation conditions immediately.
Reclamation is still not ordered before any later
`OPEN`: a sequential client can have its next requests admitted while earlier
entries wait for their FORGET's barriers, so the number of unreclaimed entries
at any instant is a latency, not a count a client's request pattern fixes.
A session's journal is then bounded by its unreclaimed entries
rather than by the number of streams it has ever admitted, which is what makes
"idempotent for an identical `message_id` within a bounded retention period"
an explicit period for `OPEN` rather than the whole session lifetime.

#### HTTP exit capacity feedback

A busy owner can publish `STREAM_FORGET` faster than the exit clears
its journal. When both ends select `http-open-256-v1` and the exit
offers exactly one `http-open-reclaim-v1` in HELLO, the relay echoes
that feature in WELCOME. The ordinary profile and older peers keep
the existing protocol.

1. The owner counts retained streams plus the IDs of admitted HTTP
   streams it has forgotten locally but the exit may still retain.
   Publishing a matched `STREAM_FORGET` transfers one charge to this
   second set. A refused OPEN with no admitted stream has no such charge.
   At 512 the owner stops allocating new stream IDs. Local proxy callers
   can wait using their existing permits and deadline. Group selection
   prefers another ready sibling before holding an undispatched call.
2. Only after checking the exact operation, terminal proof and carrier
   barriers, the exit removes the admitted HTTP stream and journal entry.
   It batches the released IDs on authenticated control. `STREAM_RECLAIMED`
   has `message_id`, `session_id`, decimal-string `epoch` and `stream_ids`,
   an array of 1–32 strictly increasing, nonzero decimal-string IDs.
   IDs need not be contiguous. A short batch goes on the next maintenance
   tick, including on a quiet connection. Writer pressure retains the IDs
   for a bounded retry behind critical traffic.
3. The owner validates the negotiated session and epoch, removes only
   IDs already waiting in that set and wakes blocked admission if it
   released capacity. Duplicates, live IDs, future IDs and gaps convey
   no credit. Changing the data generation preserves these charges.
   A new control session starts empty.

This feedback releases capacity only. It cannot release a live stream,
advance an ACK, authorize a request, change the retry horizon or prove
an application outcome. The 256 active limit, byte budgets, sequence
fences and absolute request deadlines apply independently. There is no
per-request wait for the notice while capacity remains.

Releasing the entry does not weaken the guarantees the journal exists for:

- **No duplicate dispatch.** The predicate is a monotonic per-session
  watermark: the highest stream ID whose reclamation has completed. An `OPEN`
  naming a stream ID at or below that watermark, for which the connector holds
  no live stream and no retained entry, is refused `STREAM_EXISTS` before
  admission and before journaling, whatever message ID it carries. A retry
  after the horizon is therefore refused rather than dispatched a second time.
  The refusal is deliberately **not** journaled: the owner has already
  forgotten that stream and will never forget it again, so a retained entry
  for it could never be released, and a rule-violating owner could otherwise
  leak one entry per refusal until the session wedged at `RESOURCE_EXHAUSTED`.
  A stream ID the session still retains keeps its journaled refusal, which its
  own `STREAM_FORGET` releases.
- **No resurrection.** A new message ID still cannot reuse a forgotten stream
  ID at or below the reclamation watermark, and the owner never reuses a stream
  ID within a session.  An ID refused before it was journaled stays above the
  watermark and is admissible to a later `OPEN`: it was never dispatched, so
  that is a first dispatch rather than a resurrection.
- **No fabricated result.** The refusal is the connector's own typed
  `REJECTED`. The connector never replays or invents an `OPENED` for an entry
  it no longer holds. After the horizon it can no longer distinguish a retry
  from a reused message ID carrying different contents, so it refuses such a
  request instead of reporting a conflict; the owner must not reuse a message
  ID within a session.
- **Reclamation stays owner-ordered.** The connector releases nothing on its
  own timer, and nothing before the barriers that already authorize
  compaction.

A `STREAM_FORGET` is authenticated before anything else is decided about it,
including whether it is benign: a message naming another session or a stale
epoch is a protocol error whatever stream ID it carries. An authenticated
`STREAM_FORGET` is benign and idempotent, with no state change, when it names
a stream the connector has already reclaimed, one it refused without
journaling because its retention was exhausted, or any ID at or below the
reclamation watermark. The watermark is a benign condition in its own right
because the owner allocates stream IDs monotonically within a session and can
consume one without ever naming it in an `OPEN` — a control encode or a full
control queue can discard the message — so an ID below the watermark was
allocated by this owner in this session even when the connector never saw it.
A `STREAM_FORGET` naming an ID **above** the watermark that this session never
retained remains the protocol error it is.

#### A RESET for a reclaimed stream

The owner ignores a frame for a stream it has reclaimed, with one exception,
for exit nodes from before task row T3C-40. When the owner's RESET met an
exchange whose response FIN was already sent, such an exit node acknowledged
that RESET, by which the owner could reclaim the stream, and then sent a RESET
of its own. With that one unacknowledged it could not prove the
`STREAM_FORGET`, and ended its session after five seconds.

For a stream that ended with the owner's RESET and the connector's FIN, the
owner therefore remembers the sequence after that FIN. A RESET with exactly
that sequence is acknowledged once, on the active data carrier. The ACK is
true: everything before it had been received, or the stream would not have been
reclaimed. The RESET changes nothing else, and every other late frame stays
unanswered, so a device cannot draw an answer per frame. A stream ID above the
highest reclaimed one still ends the session.

The record holds at most 256 streams per session, for 10 seconds, and makes
room by dropping the oldest. An ACK that a full or missing carrier cannot take
is tried again until then, also on the carrier a recovery brings.
`tunnel_relay_late_resets_total` counts the answers. When no exit node from
before T3C-40 is left, this can be removed.

Such an exit node still loses its session in these rarer cases:

- The RESET, or the ACK for it, is lost with its data socket. The exit node
  does not send the RESET again, because the recovery's roster no longer names
  the stream.
- A rotation freezes the exit node's writer while the RESET still waits there.
- Both directions ended with a FIN, and a RESET that waited behind other output
  follows. The owner does not record this case: every ordinary exchange ends
  that way, and with `HTTP_STREAM_FORGET` an ACK could not help.

#### Final HTTP response acknowledgement

When a busy data connection carries many request bodies, the last
acknowledgement for a response can sit behind them. A separate control
connection can deliver the retirement proof several seconds earlier.
An owner that received and delivered that response can repeat its actual
acknowledgement on control.

For this extension the exit must advertise exactly one
`http-terminal-ack-v1` alongside the complete [capacity feedback
profile](#http-exit-capacity-feedback). The owner echoes the feature
only when selecting that profile. Absence keeps the original messages.
The exit refuses duplicate selections and a selection without its parents.

* The owner queues the ordinary data ACK as usual. Only after the existing
  checks on both directions, replay, delivery, outstanding ACKs, admission
  and rotation can it publish `HTTP_STREAM_FORGET`. This message takes
  the place of that stream's `STREAM_FORGET` in the same control order.
  It contains `forget`, the complete original proof, and `ack`, with
  decimal-string `generation`, `sequence` and `received_bytes`. The
  generation names the active carrier at publication. The last two
  values are the owner's contiguous, delivered response FIN and the
  cumulative DATA bytes it received. Only admitted HTTP forwarding
  streams with FIN in both directions qualify. A RESET, refusal, echo
  or filesystem stream uses ordinary retirement.
* The exit verifies session, epoch, stream, operation, generation,
  direction and both terminal records before applying a new ACK. The
  response sequence and byte count must exactly match its own sender.
  The owner must independently prove the request direction. Pending
  duplicates must match the entire envelope. An already retired ID can
  never affect another stream. A delayed data ACK adds no credit.
* This ACK can release previously sent response bytes from replay.
  All ordinary proof checks, local debt, immutable rotation fences,
  carrier barriers and post-barrier capacity notices still apply.
  It cannot confirm a side effect, permit a dispatch or make a failed
  write safe to retry. There is no additional exchange on the request path.

#### Incomplete retirement proofs

The control and data sockets are independent, so an owner's `STREAM_FORGET`
can legally overtake the owner's final data-channel ACK for the connector's
terminal. A connector whose proof fails **only** because that ACK (or bounded
carrier-control debt) is still outstanding retains the message for one bounded
revalidation window (5 s, an absolute deadline that neither a duplicate
message nor a barrier retry extends) and revalidates it as data progresses.
The proof is validated before the clock is consulted, so a proof that is
complete when it is examined completes even if its last evidence arrived after
the deadline; the deadline bounds retention, not safety. A proof still
incomplete at the deadline ends the session, and nothing is reclaimed. That
failure is **not** a protocol violation when everything except the owner's
final ACK already holds -- the owner's sender evidence, the receive-side
match, the sequence reconciliation and the owner snapshot's own invariants,
with only the connector sender's pending-ACK state and that ACK's queued
carrier control treated as satisfied. Missing evidence is what a stalled or
lossy device produces: a process stopped (a monotonic clock keeps running
through SIGSTOP, so the deadline has passed when the process resumes and can
fire before the buffered ACK is read), or a data path gone, including a host
suspended long enough for the relay's 30 s idle eviction, after which the ACK
never arrives. (A suspended host's monotonic clock does not advance on macOS
or Linux, so suspend reaches this only through that eviction.) The connector
cannot distinguish missing evidence from a relay that never sent the ACK. It
is a retryable transport failure, and the successor session starts with an
empty journal, so nothing is replayed; the relay answers exchanges that were
still in flight with an explicit unknown execution outcome (task row M6-C105).
Evidence that **contradicts** the proof -- a mismatched cursor, byte count,
terminal or identity -- or an owner snapshot that is invalid in itself stays a
non-retryable protocol error, before or after the window.

An outstanding `AUTHORIZATION_CHALLENGE` is no part of the owner's proof. The
owner publishes `STREAM_FORGET` once both terminals and the final ACKs are in
place, whether or not it has answered the connector's latest challenge for
that stream: the answer may follow the FORGET on control, and a challenge that
reaches the owner after it reclaimed the stream is dropped unanswered. The
connector buffers relay input that arrives while a challenge is outstanding,
so the FORGET can find input still buffered: an HTTP exchange whose response
completed while its request FIN (or unread request bytes and the FIN) waited
behind a refresh. That input is not adapter debt once the FORGET's own
sequence evidence holds -- the owner's terminal received and delivered in
order, the connector's own terminal already sequenced, with only the owner's
final ACK allowed to be outstanding -- because the stream's outcome is already
on the wire and the owner has declared the stream finished. The connector then
drops the buffered input undispatched, invalidates the stream's authorization
without counting a lapse, and validates the FORGET as usual; it sends no
further frame for the stream, and a late answer to the challenge changes
nothing. A FORGET whose evidence does not prove both terminals releases
nothing and remains a protocol error, as does any other undrained adapter
input (task row E1-31; before this, the buffered input failed the proof and
one stream's race ended the device session).

A stream the connector resets for a reason of its own -- a record over the
limit, a request truncated inside a record, a failed HTTP handler, an owner
`CANCEL` for an HTTP or filesystem exchange that has ended but is not settled
-- has nothing left to authorize. Its authorization ends at that RESET without
counting a lapse: the connector sends no further challenge for it,
acknowledges and drops the relay's later frames instead of buffering them, and
ignores the answer to a challenge already in flight, so what the stream counts
does not depend on whether that answer or the owner's `STREAM_FORGET` arrives
first. Every RESET the connector queues also frees a partly reassembled record
(a record of the maximum size spans two DATA frames, and a revocation or an
expiry can land between them), so none is held until the FORGET. For a
filesystem stream every one of these ends -- the connector's own RESET, the
relay's `stream closed` answer, the FORGET-time release -- is published to the
authority its provider reads before each host call at the same step, so no
filesystem operation starts under an authorization the connector has ended.

The connector also keeps a bounded monotonic record of reclaimed stream IDs,
which covers the IDs it refused before journaling them: those can be above the
watermark, since nothing was ever forgotten for them. That record is held as
disjoint ranges. Its range count is **not** bounded by the tracked-entry cap:
a gap can be a stream the session still retains, but it can equally be an ID
the owner allocated and never named in either an `OPEN` or a `STREAM_FORGET`,
so sustained control-queue pressure can open arbitrarily many gaps. The bound
is enforced rather than derived: an implementation that would exceed its range
limit coalesces its lowest gap and counts the coalescence in payload-free
diagnostics. Coalescing can only make the record more permissive about an ID
it never saw, never less, and never permissive about admitting one; every ID
it absorbs is below the watermark and therefore already benign, so the counter
is an observability signal about control-queue pressure and not a safety
condition.

**Known limitation.** Because the refusal predicate is a watermark rather than
an exact set, an `OPEN` that is still waiting in the connector's bounded
admission queue when a *later* stream ID is forgotten is refused
`STREAM_EXISTS` if it reaches admission afterwards, even though it was never
dispatched. The owner sees a typed refusal and no dispatch, so no operation is
duplicated or lost ambiguously; the request is simply refused where it could
have been admitted. This predates journal reclamation and is unchanged by it.

Exhaustion keeps its meaning for genuinely concurrent work. A session whose
live entries reach the tracked-entry cap still refuses admission with
`RESOURCE_EXHAUSTED` and the fresh-session outcome. The connector also
carries that outcome out itself (task row M7-C95). Suppose it refuses an OPEN
because its journal is full or its retained stream table is full. While the
negotiated active limit of streams is live the session is busy, not wedged,
so the clock restarts at every check made at the live limit; it counts from
the last such check. It restarts rather than stops (task row
M6-C196): a session whose retention filled while it was at its live limit
still gives up once those streams end unreclaimed, without waiting for a
later OPEN to be refused.
If no entry is then reclaimed for longer than the rotation overlap deadline
plus one handshake budget plus 5 s, it ends the session with the typed,
retryable `RESOURCE_EXHAUSTED` (`OpenRetentionFull`). The owner withholds
`STREAM_FORGET` only while a rotation holds the roster, and that window is
bounded, so a longer stall is retention the owner will never reclaim. Any
reclamation restarts the clock. The clock counts only time during which the
connector is reading control (task row M6-C148): while back-pressure has
stopped control reads (the critical-control spill lacks headroom, task row
M6-C120), the `STREAM_FORGET`s that would reclaim retention cannot be read,
so the clock is paused, and when reads resume the paused time that fell
inside the exhaustion is credited back. The rule therefore bounds how long
a session may stay exhausted *while reading control*, not its total wall
time. Paused time is bounded separately, per spilled item: every critical
control spilled while reads are stopped carries a 5 s deadline, and one that
expires before the writer takes it ends the session as a retryable transport
failure. A supervisor such as `connect` then starts a
fresh session, whose journal is empty. What no longer exists is a
lifetime ceiling: an unattended long-lived session serves an unbounded number
of sequential streams.

Decoded pending OPEN requests use a separate bounded pool. Each retained
request reserves its parsed strings, metadata tree, authorization clones and
conservative allocation overhead; dropping the pending request releases that
reservation exactly once. Duplicate requests reuse the existing reservation
and deadlines. The pool is capped by the configured queue budget and the
negotiated stream count times a hard per-request estimate. This cap, the
journal cap and the data replay/output cap are separate; the configured queue
value is not a single combined process-memory limit.

Every attempt-bearing rotation phase identifies `rotation_id`, owner, epoch, old/new generation and old/new connection ID. `ROTATE_REQUEST` carries only the currently active session, owner, generation and connection; the owner allocates the candidate attempt identity in `ROTATE_PREPARE`. Acknowledgements apply only to that exact attempt and phase. Encode 64-bit control counters as decimal strings so consumers cannot lose precision through JSON numbers. Bounded tombstones reject stale messages after an attempt finishes; expired context requires explicit recovery, never inference from a reused ID.

For a fresh normal-phase message, `reply_to` must bind the preceding message
below before state changes. Identical message-ID retries use the retained
journal, including after completion; a fresh ID cannot replace an already
accepted phase message. Retain completed attempt context through its original
deadline even when a later attempt begins.

| Message | Required `reply_to` |
| --- | --- |
| Owner QUIESCE | Owner PREPARE |
| Connector FROZEN | Owner QUIESCE |
| Owner FROZEN | Connector FROZEN |
| Connector DRAINED | Owner FROZEN |
| Owner DRAINED | Connector FROZEN |
| Owner COMMIT | Connector DRAINED |
| Connector COMMITTED | Owner COMMIT |
| Owner RETIRE | Connector COMMITTED |
| Connector RETIRED | Owner RETIRE |
| Owner COMPLETE | Connector RETIRED; empty only for a forced completion whose connector RETIRED never arrived (see Retire) |
| Owner ABORT | Empty: unsolicited coordinator decision |
| Connector ABORTED | Owner ABORT |
| Final owner ABORTED | Connector ABORTED |

The owner can measure its local writer fence first, but queues its FROZEN
message only after the connector's FROZEN identity is known. Neither endpoint
waits for peer fences before flushing its own old writer.
One request can produce multiple phase replies over time: the owner's FROZEN
and DRAINED both bind the connector's FROZEN. Its bounded response journal
therefore retains an ordered reply prefix and appends each new reply by its
own message ID. An identical append is idempotent; the same reply ID with
different bytes is a conflict. A request retry replays the retained prefix
without repeating state transitions. Appending never extends the deadline
or evicts an earlier unexpired reply.

## Proposed binary data framing

Each WebSocket binary message contains exactly one tunnel frame. WebSocket-level fragmentation is handled by the WebSocket library before tunnel parsing. Reject text frames and malformed lengths on the data socket. WebSocket compression (`permessage-deflate`) stays disabled: it has uncontrolled decompression costs, and its state is shared between calls. The one compression this protocol allows is per record, inside the HTTP body encoding, with fixed size limits and no shared state: see [compressed HTTP bodies](#compressed-http-bodies-m6-c867).

The proposed v1 header is 64 bytes, with unsigned integers in network byte order:

| Offset | Bytes | Field |
| --- | ---: | --- |
| 0 | 4 | Magic `ATUN` |
| 4 | 1 | Protocol major version |
| 5 | 1 | Frame kind: `DATA`, `FIN`, `ACK`, `WINDOW_UPDATE` or `RESET` |
| 6 | 2 | Negotiated flags |
| 8 | 2 | Header length, initially 64 |
| 10 | 2 | Reserved; zero |
| 12 | 8 | Session epoch |
| 20 | 8 | Data generation |
| 28 | 8 | Stream ID |
| 36 | 8 | Sequence number, or zero for unsequenced housekeeping frames |
| 44 | 8 | Cumulative acknowledgement of the opposite direction |
| 52 | 8 | Absolute cumulative byte limit for the opposite direction; meaningful on `WINDOW_UPDATE` |
| 60 | 4 | Payload length |

The data WebSocket is already bound to a session and connection ID by mTLS and its attachment ticket; no user-provided routing field can change that binding. Header epoch and generation must match the receiving socket's binding. The physical connection ID stays in authenticated attachment/control state and diagnostics rather than expanding every data header.

`DATA`, `FIN` and `RESET` are sequenced independently in each direction of each stream, starting at one. The exact ordered-delivery/deduplication key is **`(session_id, stream_id, direction, sequence)`**. Epoch, data generation and connection ID validate the carrier; they do not create a fresh sequence space. A retained stream's counters never reset during rotation, data recovery or an explicitly supported control resume. Stream 7's sequence 10 has no ordering relationship to stream 8's sequence 10, or to sequence 10 in its opposite direction. There is no global data ordering across streams.

A `FIN` consumes a sequence number and half-closes its direction after all preceding data. The receiver delivers contiguous frames to the adapter only once, holds bounded gaps, and never delivers data after `FIN`. Track `last_emitted`, `peer_acked`, `recv_contiguous` and `delivered_contiguous` separately per stream/direction. Retain sequence metadata through the corresponding drain/replay window. Stream identifiers and counters never wrap; exhaustion produces an explicit scoped error. A duplicate sequence with different content or terminal meaning is a protocol error while its comparison state is retained; a sequence already delivered can never be dispatched again.

`ACK` acknowledges the greatest contiguous sequence retained by the receiver or already handed to the adapter; a reset tombstone can instead acknowledge bytes deliberately discarded under that explicit terminal state. It does **not** acknowledge successful application execution or durable storage. Duplicate/delayed ACKs cannot decrease progress; an ACK of an unsent sequence is a protocol error. `RESET` terminates adapter delivery without undoing a submitted operation. It consumes one sequence, participates in fences/ACK/replay, and may follow FIN solely to reset the stream; no DATA/FIN follows either terminal state. At most one RESET is emitted per direction. FIN has no payload; RESET carries one unsigned 16-bit reason code in network byte order and uses reserved terminal-frame capacity, not application byte credit. Its frame count and bytes still count against hard session limits, so exhausted credit cannot prevent bounded termination or create unlimited RESET traffic.

The shared RESET registry is `tunnel_protocol::reset_reason`: 4001 `AUTHORIZATION_EXPIRED`, 4002 `PROTOCOL`, 4003 `RECORD_LIMIT`, 4004 `ADAPTER_FAILURE`, 4005 `CANCELLED`, and 4006 `AUTHORIZATION_STALE`. A local deadline or challenge-window lapse without a revocation verdict uses 4006. Explicit authorization invalidation and an expired consumer token, grant snapshot or credential retain 4001. A filesystem consumer receives retryable 1011 `SESSION_LOST` for 4006 and terminal 1008 `AUTH_EXPIRED` for 4001. Both end the stream immediately; reconnecting requires full admission again and never automatically replays a mutation with an unknown outcome. Owner-liveness or catalog unavailability keeps its existing retryable session-loss behavior.

Local reset stops adapter work immediately, retains a tombstone and accounts for any pre-reset in-flight peer frames in sequence as terminal discard. Receipt of peer RESET initiates local RESET if none has been emitted/queued; this closes both sequence directions without an endless reset exchange. Local cancellation may stop work before its queued RESET is transmitted. Terminal state and receive cursors remain until both directions' outstanding frames are accounted for. Only the owner initiates reclamation using `STREAM_FORGET`, carrying final cursor/terminal evidence. The connector retains even zero-frame REJECTED tombstones until that ordered message; it validates the evidence before releasing state. The owner serializes FORGET with QUIESCE and excludes an entry from a snapshot only when its FORGET precedes QUIESCE. An active drain/replay reference prohibits reclamation.

`WINDOW_UPDATE` advertises an absolute cumulative DATA payload byte limit, scoped to stream and direction. Only increases extend credit; duplicate and delayed updates are harmless. A sender counts newly sequenced DATA bytes against that limit across all generations, while replay consumes no additional credit and terminal frames use the reserved capacity above. The receiver grants additional credit when adapter consumption releases buffer capacity, within the session-wide budget. Initial limits are exchanged during stream admission. Counters never wrap; exhausting their range closes the stream explicitly.

Application encodings are negotiated by adapter capability. MCP, filesystem and computer-use operations keep their own schemas; large objects use bounded data frames. The filesystem WebSocket profile carries ordered 9P2000.L bytes. ACP's HTTP binding uses [http-forward/1](http-forwarding.md) and the application bridge defined in [acp.md](acp.md), preserving its request bodies and response streams without making application JSON-RPC IDs into tunnel sequence IDs. WebSocket frame boundaries do not imply application message boundaries. Every adapter defines bounded reassembly, request/response correspondence and terminal results.

### Returning HTTP response credit

An ACK confirms the receive cursor. The relay returns credit for a chunk
only when the reader channel accepts that chunk. If the reader goes
away first, the chunk stays at the head of the queue with its original
byte charge. The next reader can still take it. The same rule keeps an
undelivered FIN available. A RESET ordered after a FIN in the same
batch takes precedence and discards unread bytes without granting
more credit. The handoff does not prove the caller saw the response.

The notification that wakes a waiting reader carries no credit. The
actor first applies the ordered batch, then the reader requests the
next chunk or FIN. The exit uses the same acceptance rule for request
bytes. An interrupted upload read leaves the original bytes in order
and charged, even if the reader went away during the handoff.

If the writer is full or an earlier ACK or terminal needs its next
slot, the owner keeps the increase on the stream. The advertised limit
advances only when the writer accepts the update. The owner queues at
most one retry per retained stream, in order of refusal. After a command
for that session, it checks the active writer for room. The early retry
skips frozen sessions. It services owed ACKs first. On a turn with no
ACK debt, it retries refused FINs and RESETs whose own DATA is already
sequenced, then checks at most eight credit updates before retrying
parked writes. Another read or the regular 500 ms retry can settle
the credit first. That removes the stream from the queue, so a later
refusal starts at the back. `STREAM_FORGET` removes the retry with the
stream. Rotation and recovery reissue the cumulative limit on the
successor. A refused reissue also qualifies for an early retry, even
if the limit has not increased since the socket changed.

### Authorization deadlines during transfer

For both an initial grant and a refresh, the exit measures
`AUTHORIZATION_CONFIRMED.remaining_ms` from the start of its
[challenge](cluster.md). A shorter grant can already have expired
while the original challenge is still live. The exit checks the
shortened deadline on both clocks before confirming any adapter or
releasing held input. A lapse on either clock discards that input
and resets the stream with `AUTHORIZATION_STALE`, including when
only a FIN is waiting or no DATA has arrived.

The relay and exit start their timers at different points. The exit
starts before queueing the challenge. The relay has only the time left
on its own challenge clock when it decides to confirm. For a two-second
window and 1.2 seconds inside the relay, the relay has at most 800 ms
left. The exit measures the original span of at most two seconds from
challenge creation, including the time already spent in the relay.
Rounding is downward. The relay caps both intervals by the current
remaining lifetime of the grant, caller token, safe owner lease and
device credential. If any bound has less than a millisecond left, it
refuses the challenge. A delayed answer cannot restart either timer.

For HTTP, the exit spreads refreshes over five 100 ms maintenance ticks.
With a two-second grant, the stream ID selects a target age of 500, 600,
700, 800 or 900 ms. Grants shorter than 1,900 ms keep the usual 1,500 ms
lead. An unusually slow confirmation can arrive with no full tick left.
If it took at least 1,500 ms and is still valid, the exit can immediately
request a fresh check. A short grant on a fast link waits for the usual
poll to avoid a renewal loop.

Delayed replies can leave many streams due on the same tick. The exit
orders due renewals by the smaller of the time remaining on each grant's
monotonic and wall clocks. The lower stream ID wins a tie. When the
control writer is full, the exit retains one prepared challenge with
its original nonce and deadline. It retries that challenge first if
it is still eligible. The stream enters the refreshing state only
when the writer accepts that challenge. Until a matching reply,
the HTTP reader holds queued bytes, their receive credit and any FIN.
Confirmation wakes a waiting reader even if no more frames arrive. A
reset discards the queue and wakes the reader with the reset reason.

On a negotiated `small-256` connection, the exit can resume the current
HTTP batch between ticks. It waits for at least half the control writer
slots and room for a maximum-size challenge. Cancellation, writer
failure, the maintenance timer, inbound control messages and queued
OPEN or critical replies take priority. The exit retries the prepared
challenge first, then checks the remaining due HTTP streams in order.
It skips closed streams, checks both clocks again and stops at a
different operation. A new tick rebuilds the order. This changes
neither the grant lifetime nor the operation deadline.

An [HTTP exit](http-forwarding.md#pinned-in-code-gate-3) can report
`not_dispatched` separately when the **first** grant lapses before
dispatch. A 4006 reset on its own gives no execution guarantee.

### Filesystem profile: 9P2000.L over WebSocket

One authorized consumer filesystem WebSocket maps to one logical, bidirectional tunnel stream and one Rust 9P server session for a selected filesystem export. The tunnel's existing binary header remains unchanged: 9P length-prefixed records are opaque payload bytes that may span tunnel frames. The adapter uses 9P's own little-endian framing inside those payloads; the outer tunnel header remains network byte order. Negotiate and enforce a bounded 9P `msize` before accepting other requests, and bound both record reassembly and the number of outstanding tags. See the [upstream 9P message format](https://9fans.github.io/plan9port/man/man9/intro.html).

The consumer authenticates to the gateway before opening the filesystem stream. The authorized export is selected at admission; a 9P `uname`, `aname` or caller-chosen path cannot confer access to a different tenant or filesystem root. The local Rust server enforces root confinement and operation permissions independently of the relay. File paths, names, attributes and file contents travel on the data channel as 9P records, not as unbounded control messages.

9P fids, request tags and negotiated session state belong to the logical filesystem session and remain intact through scheduled data socket rotation. The relay neither duplicates `Tattach` nor reconstructs fids during cutover. Tunnel sequence deduplication prevents replayed transport frames from dispatching the same 9P record twice within the retained session. An operation's internal identity is separate from a reusable 9P tag.

The first filesystem profile restores no fids across a consumer WebSocket reconnect, control-session reconnect or adapter/connector/relay process restart: terminate that filesystem session, fail pending calls explicitly and create a fresh 9P session. Generic tunnel resume support must not silently opt the filesystem adapter into stronger recovery guarantees. Replacement of a failed data socket may preserve the filesystem session only while the same control owner and all ordered stream state are retained.

`Tflush` requests cancellation of an outstanding request; neither transport cancellation nor a flush response promises to roll back a filesystem mutation that already happened. Honor a normal response that arrives before `Rflush`, including any state changes it confirms, and do not reuse the original request tag until `Rflush` arrives. The server must preserve these [upstream flush ordering semantics](https://9fans.github.io/plan9port/man/man9/flush.html). If a write or rename outcome becomes ambiguous after a transport or process failure, the just-bash adapter reports that ambiguity and does not blindly resubmit the operation in the new session. Compatibility tests must cover flushing in-flight operations, tag reuse, fid lifetime and reads/writes spanning rotations.

## Rotation state machine

Use monotonic time. Initial policy values are a 300-second rotation interval, a 10-second candidate attachment deadline and a 30-second total overlap deadline measured from the start of the candidate WebSocket connection attempt, including its handshake. Configuration must satisfy `0 < handshake_timeout < overlap_timeout < rotation_interval` and relay limits; the negotiated effective values are visible in `WELCOME`. Scheduling jitter, if enabled, is explicit in that policy. Timer-driven rotation, configuration changes and operator requests all enter the same state machine. The repository's initial configuration scaffold validates these values; the state machine described here remains planned implementation work.

**A candidate refused before the upgrade is redialled, and a scheduled rotation may be held back (task row E1-34).** A candidate dial is answered by whichever relay the load balancer chose, and that relay can refuse it before any ticket is read: `503 CLUSTER_UNREADY` from a cluster relay whose peer runtime is not ready at the pre-upgrade gate, and `503` or `429` from a listener, socket or pending-proof limit. Those are the only refusals that come before the upgrade. The data ingress upgrades before it routes, so an owner it cannot reach, or readiness lost after the gate, is **not** answered `503`: the socket is upgraded and then closed without a frame, which is a candidate loss (below). Nothing attached, and where the refusal came before the ticket was read the single-use ticket is unspent; if a ticket was spent on the way, the redial is refused with another status and is a candidate loss as before. The connector does not treat a `429` or `503` answer to the upgrade request as the loss of the candidate. It dials again inside the same attempt with the same ticket: the wait is uniform over the upper half of a ceiling that doubles from 100 ms to 1 s, is never shorter than a delay the answer names, and stops at twelve redials or when the next wait would not leave at least 250 ms of the redial budget to dial in (a redial granted with less could not complete and would only delay the report of the failure). A **recovery** candidate that does not reach a relay at all is dialled again in the same way (task row M7-C260): the TCP connect or the TLS handshake failed or took too long, so the request and its ticket were never sent. That is what a load balancer gives that still leads to a relay it has just lost. A lost relay had thousands of connectors, so this wait is spread wider: from the shortest wait after a refusal to a ceiling that doubles from 500 ms to 2 s. The connect and the TLS handshake together may take 2 s in the first dial and twice as long in each one after it. A TLS alert, a certificate that either side refuses, or any end after the request was sent is not such a case. A scheduled candidate is not dialled again for it, because its old carrier still works and the owner is told at once. The dial budget of an attempt is, for a recovery candidate, the `remaining_ms` of its `ROTATE_PREPARE` bounded by the episode deadline, and for a rotation candidate the sooner of that `remaining_ms` and the connector's own candidate handshake deadline (below). The first dial may take that whole budget; every later dial and wait must also end inside the ticket's lifetime (10 s, `ATTACHMENT_TICKET_TTL_MS`) measured from that `ROTATE_PREPARE`. One attempt therefore makes at most 13 dials and a recovery episode of three attempts at most 39. A shorter budget allows fewer (seven under two seconds, five under one); `tunnel_exit_node::max_candidate_dials(attempt_budget)` is the bound for a given budget, and anything that reasons about sockets per attempt (a socket limit, a balancer, an acceptance gate) should use it and not one. Because each redial is a new connection, a balancer may send it to a different relay than the dial before it: during a one-way partition in which the ingresses are unready and the owner is not, a redial that reaches the owner's own listener attaches without the peer path and the session recovers inside the attempt (measured in the E1-33 held-cut fixture before its fanout schedule was pinned: the eighth socket of the episode was routed to the owner and attached within 24 ms while the cut was held). This applies to a scheduled-rotation candidate and to a recovery candidate alike; the recovery candidate is the one most often refused this way, because the surviving relays answer `503 CLUSTER_UNREADY` for some seconds after another relay stops. The owner may give up first: its `ROTATE_ABORT`, a replacement `RECOVERY_BEGIN` (it replaces a recovery candidate that never attached after one third of the recovery budget), or the session's stop makes the connector abort and join the dial before it does anything else, so a superseded attempt is neither dialling nor waiting when the next begins; the owner withdraws the abandoned ticket, so a request already on the wire is refused when the ticket is presented (after the upgrade; the socket is closed and no candidate is admitted), which is not redialled. The connector then attests the abandoned candidate closed in its next `RECOVERY_CLOSED` exactly as it does when it gives up first. Admission and old writes stay open meanwhile, because the old carrier is still the only one. No message changes; a relay sees the same upgrade request again. Every other dial failure (connect, TLS, any other status, anything after the upgrade) is a candidate loss as described under "Abort, deadline and loss during handover": the connector freezes and the owner decides. **The freeze E1-34 does not remove** is the post-upgrade close: an ingress that upgrades and then cannot route closes the socket without a frame, and the connector, which does not read a candidate before its `DATA_READY`, learns of it only at the candidate deadline (measured: a 1.5 s attempt froze at 1.5 s), then stays frozen until the owner's `ROTATE_ABORT`. That freeze is now shortened where both endpoints negotiated `rotate-candidate-failed-v1` (task rows E1-41 and E1-51, "Control messages" above): the connector polls the unattached socket, notices the close within one 100 ms deadline poll, freezes as before and reports it, and the owner sends `ROTATE_ABORT` on the report; the same report follows any other failed dial and the give-up of refused redials. Proven by connector and relay actor tests, for a dial dropped before any byte by the `candidate_dial_failure` stage of `verify-m2-faults`, and for a close after the upgrade by `verify-e1-63-candidate-close` (task row E1-63): a real CLI on a three-relay cluster, an ingress cut off from the owner before it saw the candidate dial, which upgraded the socket, held it for the 10 s it took its peer open to give up and closed it; the owner counted the report as accepted at most 100 ms after the fixture saw that close and the connector was active again at most 103 ms after it (14 runs, medians 52 and 53 ms; m7-verification.md), against 9 977 ms in one run with a connector changed not to send the report, which is the rest of that fixture's 20 s handshake window. That interval contains the admission freeze and up to one deadline poll before it; the freeze itself is not published and was not measured separately. Without the feature the owner sees no candidate in either case and decides at the candidate handshake deadline. **When the redials give up, admission stays open.** Every dial of a rotation candidate carries its ticket (`Authorization: Bearer`), but each `429` and `503` a relay's data route gives (the cluster-readiness gate, device authentication, the socket limit) is given before the relay redeems a ticket (the socket-limit refusal comes after the header is parsed, and nothing is done with it); redemption happens only after the `101`. So when every dial of a candidate was answered that way, no relay attached it, the owner received no candidate `DATA_READY`, and the owner can send neither `ROTATE_QUIESCE` nor `ROTATE_COMMIT`, which both follow it: no fence exists or is in flight and the old carrier is the only data socket. The connector records its closure for the owner's `ROTATE_ABORT` and, in `Preparing` only, keeps admitting OPENs on the old carrier exactly as it did while the dials were being refused. Any pre-upgrade gate added to that route must keep this property: answer before touching the ticket, or redeem it only after the upgrade. **The dials end at the handshake deadline.** A rotation candidate is dialled and redialled no later than the connector's own candidate handshake deadline, not the `remaining_ms` of its `ROTATE_PREPARE`, which is the overlap budget; past the handshake deadline both endpoints hold the attempt in `Aborting`. A recovery candidate has no handshake phase and keeps its attempt deadline. **The owner aborts at the deadline, or sooner on a report.** An owner that accepted a `ROTATE_CANDIDATE_FAILED` for the attempt has already sent `ROTATE_ABORT`; the deadline is the fallback and is unchanged. The owner, having seen no candidate and no report, sends `ROTATE_ABORT` when its candidate handshake deadline passes: a deadline wake in the relay actor (one entry per session, replaced when re-armed and removed with the session, one timer over the earliest) polls it then, not at the next 500 ms maintenance tick (the same wake polls the unattached recovery candidate's window). Both endpoints measure the same handshake window, the owner from when it prepares the attempt and the connector from when it reads the `ROTATE_PREPARE`, so which deadline passes first depends on the control path's latency and the two schedulers; nothing orders them. **What stays frozen.** From the owner's `ROTATE_ABORT` to its final `ROTATE_ABORTED`, admission and old writes are frozen as for any abort: one control round trip. Three further paths still freeze the connector until that `ROTATE_ABORT`, by design, so the frozen window is that exchange plus at most the skew between the two endpoints' deadlines: its own handshake deadline entering `Aborting` if the `ROTATE_ABORT` is late; the candidate's deadline expiring while the dial task is still running; and any candidate failure that is not a refusal throughout, including a last dial cut at its bound or a close after the upgrade, because a relay may have redeemed the ticket and a `ROTATE_QUIESCE` may be on the wire. With the owner aborting at the deadline each of these lasts until the `ROTATE_ABORT` arrives, not a maintenance tick. Where the candidate-failure report is negotiated the third path is reported when it happens, so its freeze is one report, one `ROTATE_ABORT` and the abort exchange (plus up to one 100 ms poll for a close after the upgrade); the first two are deadline paths, send no report and are unchanged (task row E1-62, item 4). Measured only in the three-relay loopback fixture of `verify-m7-trust-expiry` (16 doomed rotations in 8 runs, 1 s handshake window): the `ROTATE_ABORT` reached the connector 989 to 994 ms after it read the `ROTATE_PREPARE`, each time before its own deadline, and admission was frozen for 1 to 8 ms; no other deployment was measured. **Open question (Fly edge).** The premise above is about the relay's own data route. A proxy in front of the relay that itself answers `503` or `429` to an upgrade gives the connector the same answer; whether such an intermediary can do so after the relay has upgraded and redeemed the ticket has not been examined, and nothing here was tested against the Fly edge. **Accepted (task row E1-62 item 6, 2026-12-12), by reasoning, not measured.** An intermediary's own `503` or `429` sent without reaching the relay leaves the ticket unredeemed, as the relay's does, so the redial is correct. The other case is an intermediary that forwarded the upgrade, lost the upstream connection after the relay redeemed the ticket, and answered `503` itself (Envoy answers an upstream reset that way): the redial then presents a spent ticket and is refused, the candidate is lost, and the attempt ends by the owner's `ROTATE_ABORT` at the handshake deadline, the path that already exists for a candidate that never attaches. The session survives; the cost is one rotation attempt held for at most the handshake window, with admission frozen only as item 4 describes. No intermediary was tested for it. Measured in `verify-m7-trust-expiry` before these three rules (4 failures in 30 runs, none in 30 on the tree without E1-34): a scheduled rotation was started at the deferral ceiling into a still-unready relay, its redials ran past the connector's 1 s handshake deadline, the connector froze there, and the owner's `ROTATE_ABORT` came a maintenance tick late, at 1.5 s; a recovery echo forwarded in between was refused `GOAWAY` and its consumer saw a close after the upgrade.

Two owner-side rules reduce doomed and simultaneous dials; neither is needed for correctness. First, the policy timer starts no scheduled rotation while this relay's own device routes read unready, for at most one candidate handshake window of such readings; after that the rotation is attempted anyway, since the reading is this relay's and the candidate may land on another relay. Only time held for readiness counts towards that ceiling, and a ready reading starts it afresh: a session that waited for a slot under the cap (next) has spent none of it, so it is not started into a relay that has just become unready. Second, no scheduled rotation starts while eight rotations are `Preparing` on the relay, so sessions that became due together (released by the same return of readiness, or attached by the same reconnect) do not all dial on one tick; the rest stay due and start as those attach or abort. The eight are a hard cap that nothing overrides. Waiting sessions are started longest-due first, ties broken by session key, so a session cannot be passed over indefinitely by ones that became due after it; the order does not depend on the relay's session map. The eight are counted over every session in `Preparing`, however its rotation began: a connector-requested rotation is a candidate dial like any other and occupies a slot, although it is itself never held. The count is taken once per policy tick, and the due sessions are sorted once. The readiness reading reaches the actor on a watch installed where the device routes are built, not through the command queue, so it cannot be lost to a busy actor. A held session stays due, reports how long it has been held (`scheduled_rotation_deferred_ms`), and is counted once per episode (`scheduled_rotations_deferred`). A connector-requested rotation and a recovery attachment are never held. Measured before any of this in `verify-m8-acp-cluster` (3 of 40 runs): the owner sent `ROTATE_PREPARE` while unready and refused the candidate dial itself; the connector froze admission; and every OPEN the owner forwarded until its decision was refused `GOAWAY` and answered `503 DEVICE_REJECTED` `not_dispatched`. What remains unchanged: a candidate the connector loses for a reason other than a `429`/`503` upgrade answer before QUIESCE still has its `GOAWAY` reach the consumer as `DEVICE_REJECTED` until the owner's `ROTATE_ABORT`, because the owner treats a `GOAWAY` while the attempt is only preparing as the connector shutting down (task rows M6-C204 and M6-C215).

Both endpoints enforce a local monotonic deadline; the coordinator starts its budget when issuing preparation, conservatively before the dial, and the connector starts no later than beginning its dial. Messages carry remaining budget, never an extension or a wall-clock comparison. Quiescing, draining, committing and the old WebSocket close handshake all share the original overlap budget.

| State | Live sockets | Transition |
| --- | --- | --- |
| `Connecting` | Control plus at most one connecting data socket | Initial `DATA_READY` enters `Active(g)`. |
| `Active(g)` | Control + data `g` | Allocate one fresh generation `n > g`; enter `Preparing(g,n)`. |
| `Preparing(g,n)` | Control + old data + at most one candidate | Old data serves streams; candidate readiness permits quiescing, not payload cutover. With `ROTATE_WARM` the candidate carries filler for at most 4 s before quiescing. |
| `Quiescing(g,n)` | Control + both data sockets | Freeze OPEN admission and both old sequenced-frame writers; exchange immutable stream fences. |
| `Draining(g,n)` | Control + both data sockets | Receive and ACK through every old-socket fence in both directions; candidate carries no sequenced frames. |
| `Committing(g,n)` | Control + both data sockets | Only after both drain proofs, select `n` and obtain its activation acknowledgement. |
| `Retiring(g,n)` | Control + new data + closing old data | New data serves retained streams while the old transport closes within the original deadline. |
| `Active(n)` | Control + data `n` | Old transport is gone and the rotation attempt is complete. |
| `Aborting(g,n)` | Control + old data + closing candidate | A known uncommitted attempt returns to `Active(g)` only after both endpoints release candidate resources. |
| `Recovering` | At most one control and two data transports | Freeze admission, reconcile retained stream state or explicitly fail affected operations. |
| `Closed` | None | Lease expires, authentication fails, shutdown completes or recovery is impossible. |

```mermaid
stateDiagram-v2
  Active --> Preparing: timer or request
  Preparing --> Quiescing: candidate DATA_READY, and warm if ROTATE_WARM was sent
  Quiescing --> Draining: both writers frozen
  Draining --> Committing: both fence sets acknowledged
  Committing --> Retiring: replacement activation acknowledged
  Retiring --> Active: old socket closed
  Preparing --> Aborting: abort decision, old healthy
  Quiescing --> Aborting: abort decision, old healthy
  Draining --> Aborting: abort decision, old healthy
  Aborting --> Active: candidate closure acknowledged
  Aborting --> Recovering: deadline or decision uncertain
  Committing --> Recovering: failure or uncertain commit
  Draining --> Recovering: old transport lost
  Preparing --> Recovering: old transport lost
  Recovering --> Active: retained-state reconciliation
  Recovering --> Closed: state unavailable or deadline
```

### Scheduling the first handover

At the default 300-second cadence, the owner chooses the first due time
from 31 half-second phases, up to 15 seconds early. It compares absolute
deadlines on a fixed ring, aiming for roughly three seconds between a
sparse pair. A reconnect releases the prior assignment. Dense fleets can
share phases. This spreads starts on one owner without guaranteeing a
group-wide gap across relays or eliminating later drift. After the first
handover the normal timer applies. Custom intervals are unchanged.
The scheduler still limits simultaneous preparing candidates to eight.

### Scheduled handover: prepare, fence, drain, commit, retire

The reader tags each event with the physical connection it came from.
The owner first matches the session, epoch, generation and connection ID
against the active socket and any live candidate. Once a socket has
retired, a delayed event from its reader cannot acknowledge data, change
a stream or close the replacement session. This includes decoding errors.
A malformed frame or a mismatched generation **on a live socket** still
fails the session. While the old socket drains, its stream fences still
apply.

1. **Prepare.** The owner issues `ROTATE_PREPARE` with one fresh generation, connection ID and single-use ticket. Repeated requests coalesce. Old data remains active while the candidate completes mTLS, attachment and readiness. Candidate readiness alone never authorizes DATA/FIN/RESET. If the session is busy and negotiated `rotate-warm-candidate-v1`, the owner sends `ROTATE_WARM` after `DATA_READY` and both sides send filler on the candidate for at most 4 s before the next step ([`ROTATE_WARM`](#control-messages)). Old data goes on serving streams in that time.
2. **Quiesce admission.** The owner's session state machine serializes `OPEN` admission with `ROTATE_QUIESCE`. It pauses new OPEN requests and fixes a `snapshot_id` and bounded stream roster containing all live, pending-admission and unreclaimed terminal entries. OPEN already sent is ordered before QUIESCE on control; the connector must account for it even if OPENED is in flight. The connector accounts for every roster entry: a stream it holds is fenced at its emitted sequence, and an entry it does not hold -- an OPEN it refused whose refusal crossed QUIESCE, or an OPEN still waiting in its bounded deferred-admission queue, which it will refuse or admit only after the freeze -- is fenced at zero on its side. Such an entry drains at zero when the owner's fence for it is zero, because nothing was emitted on it (task row M6-C195; see step 4 below). A roster OPEN the connector refuses `GOAWAY` "connector is draining" because QUIESCE stopped its admission never ran, so the owner answers a unary echo refused that way `503 ROTATION_FREEZE` `not_dispatched` with its retry hint, the same answer a new request refused by the same freeze gets, not `DEVICE_REJECTED` (task row M6-C204). A consumer **stream** OPEN (the echo stream, `http-forward/1`, the filesystem upgrade) refused the same way is answered at once, with the same mapping, although its roster entry and no-stream FORGET still wait for the attempt (task row M6-C210): every record the consumer wrote is answered `ROTATION_FREEZE` `not_dispatched`, a local `http-forward/1` request gets the same `503 ROTATION_FREEZE` body and `Retry-After`, and a local echo stream WebSocket, already upgraded because the 101 precedes the connector's admission, closes 1013 (Try Again Later) with reason `ROTATION_FREEZE`. A local filesystem session closes 1013 (Try Again Later, which the filesystem contract maps to the retryable `RESOURCE_EXHAUSTED`) with reason `ROTATION_FREEZE`. A refused stream's answer was measured before M6-C210: the consumer heard nothing until the attempt ended, then each parked record got `REVERSE_CHANNEL_INTERRUPTED` `unknown`, and the echo stream and filesystem sessions closed with no code (1005) while `http-forward/1` answered `502 HTTP_STREAM_INTERRUPTED` `unknown`. A stream OPEN the connector refuses outside a freeze is answered the same way with the unary mapping's code (task row M6-C215): `RESOURCE_EXHAUSTED` (the connector's capacity) is the retryable `503 RESOURCE_EXHAUSTED` `not_dispatched` with its retry hint for `http-forward/1` and a 1013 close with reason `RESOURCE_EXHAUSTED` for an echo stream or filesystem session; every other refusal (`DEVICE_REJECTED`) is `503 DEVICE_REJECTED` `not_dispatched` without a hint, and a 1011 close with reason `DEVICE_REJECTED` (the filesystem contract's `SESSION_LOST`; 1008 would claim an expired credential). Before M6-C215 these answered `502 HTTP_STREAM_INTERRUPTED` `unknown` and closed with no code. A stream that reached the owner through a peer hop gets the same answer on the ingress (task row M6-C213): for an echo stream the owner sends a peer `Close` record carrying the close code and reason before its request ends, and the ingress closes its consumer with exactly that close (any other `Close` body keeps the codeless close); for `http-forward/1` the owner sends a hop `REFUSED` record (tag 6, one byte indexing `ROTATION_FREEZE`, `RESOURCE_EXHAUSTED`, `DEVICE_REJECTED`) before the RESET that ends its direction, only before any DATA, and the ingress answers its consumer as the owner's local route does. Both are backward compatible: a relay built before M6-C213 ends its consumer's socket on any `Close` record with no code and treats an undecodable hop record as a lost hop, which is the answer it gave a refused stream anyway. Measured before M6-C213 through two in-process relays: the ingress's echo stream closed with no code and its `http-forward/1` request answered `502 HTTP_STREAM_INTERRUPTED` `unknown`, for a freeze refusal and a device refusal alike. A stream OPEN forwarded from another relay of a cluster is not yet covered (task row M6-C213). A `GOAWAY` outside a frozen attempt (the connector shutting down) and every other connector refusal stay `DEVICE_REJECTED` (or `RESOURCE_EXHAUSTED` for its capacity refusals, M6-C120) for a unary echo. For a stream refused that way, the owner answers each record the consumer had already written with that code and `not_dispatched`, and releases the stream at once, but the adapters do not yet carry the code to the consumer: an `http-forward/1` request still gets `502 HTTP_STREAM_INTERRUPTED` `unknown` and an echo stream or filesystem session still closes with no code (task row M6-C215). A roster entry the owner fenced above zero that the connector does not hold cannot be proved: the connector withholds its drain proof and the attempt fails at the overlap deadline (recovery or session failure). New requests wait in the owner's bounded admission hold described below; nothing is sent to the connector for them until the freeze ends.

   **Admission hold across the freeze** (task row M3-15; owner decision, 2026-09-25). A new request that reaches the owner while an attempt is frozen (`Quiescing`, `Draining`, `Committing` or `Aborting`) is held by the owner and runs ordinary admission once the freeze ends, so a scheduled rotation is invisible to a consumer that does not retry. Two kinds are held: a consumer stream OPEN (the echo stream, `http-forward/1` and the filesystem upgrade) and a finite unary echo. The hold is a bounded FIFO, not an open-ended queue. It lasts at most 1.5 s, never more than the negotiated rotation handshake budget, and never more than half of any deadline that waits on the held request: the relay's operation timeout, on a cluster relay the peer idle timeout, and for the filesystem upgrade the client's handshake budget (the descriptor's `requestTimeoutSeconds`). The ordinary hold admits at most 8 requests per device (never more than the device's stream limit), 64 per tenant and 256 per relay. A separate budget covers only local proxy requests on the relay that owns the exit. With negotiated reservations, a 1 MiB stream ceiling and a 32 MiB pool, a standard relay can hold metadata for up to the exit's configured stream limit, at most 64 (Bulk-64). A negotiated `small-256` session can hold up to 256. These two profiles **share** the same 256 entries per tenant and 512 per relay. An incomplete `small-256` negotiation, forwarded HTTP and non-proxy calls use ordinary capacity. Both classes use the same FIFO and time, cancellation, session and revocation fences. A held stream OPEN carries no request bytes. A held unary echo carries its body, at most 64 KiB. Those bytes are **not** charged to the session's `queue_budget`: the echo is charged only when it is dispatched. Instead they are bounded by the hold's fixed ceilings, at most 512 KiB per device, 4 MiB per tenant and 16 MiB per relay. Nothing held is in the roster or reaches the device, so the roster fixed at QUIESCE and the two-socket steady state are unchanged. Each held request leaves the hold once, with an explicit outcome:

   After a busy rotation some completed replies can still be waiting for
   FIN and FORGET. On `small-256` a local proxy caller that encounters a
   full active or retained table can wait off the actor for a retirement.
   The original ingress permits bound these waits. A single one-second
   deadline covers repeated wakes. Queuing FORGET wakes the callers
   when there is room. With [exit feedback](#http-exit-capacity-feedback)
   a full journal waits for a matching release. Session replacement
   also wakes the callers and fails the
   original session check. Only the same authorized session can admit a
   request after this wait. No ID, OPEN or body is sent while waiting.

   | End of the hold | Consumer outcome |
   | --- | --- |
   | The attempt commits (`ROTATE_COMMITTED`) | Ordinary admission on the new carrier, in arrival order, after the writes frozen at the fence are flushed |
   | The attempt aborts and the old carrier resumes (final `ROTATE_ABORTED`) | Ordinary admission on the old carrier, after its frozen writes resume |
   | The attempt enters recovery | Ordinary admission, which gives the existing fault refusal (owner-not-ready; `RESOURCE_EXHAUSTED` for a unary echo) |
   | The freeze outlasts the bound | `503 ROTATION_FREEZE`, `not_dispatched`, `retryable`, `retry_after_ms` 250, `Retry-After: 1` (the filesystem endpoint: `503 ROTATION_FREEZE` in its own error body, with `Retry-After`) |
   | The consumer goes away | Dropped; nothing reached the device |
   | The device session ends and the device has no session left, or the relay shuts down | `503 DEVICE_OFFLINE`, `not_dispatched`, for a stream OPEN and a unary echo alike: the answer ordinary admission gives a device with no session (task row M6-C147; the filesystem endpoint: `503 DEVICE_OFFLINE` in its own error body). Before M6-C147 a held stream OPEN got the owner-not-ready refusal here |
   | The device session is replaced by a successor | `not_dispatched`: the owner-not-ready refusal for a stream OPEN, because the device is connected and the request may simply be retried; `DEVICE_OFFLINE` for a unary echo, unchanged. A successor session never inherits a held request |

   An OPEN that arrives while the hold is full gets the same `ROTATION_FREEZE` answer at once. A proxy call that had waited for a slot on a full exit does not pass that answer, or the owner-not-ready one, to its caller at once. The ingress keeps the slot and sends a new OPEN later, until the deadline of that wait (task row M6-C862, [http-proxy.md](http-proxy.md#when-an-exit-is-full)). That code is used only for the scheduled freeze, so a consumer or gateway can retry it without other evidence. The owner-not-ready fault states (no active carrier, an unfenced cluster owner, an unknown owner write, recovery) keep their existing `503 PEER_UNAVAILABLE` body and are never held. On a cluster the owner decides the hold, because only the owner knows its session's rotation phase; a forwarded request's refusal reaches the ingress through its own `rotation_freeze` peer admission marker and the consumer still sees `ROTATION_FREEZE`. The session-ended row is the exception that a forwarded request does not see: the owner has no peer marker for "the device went offline", and none was added (M6-C147 changes no peer message), so it answers the ingress with `owner_not_ready` and that consumer gets the retryable `503 PEER_UNAVAILABLE` `not_dispatched`; its retry finds no live owner and is answered `DEVICE_OFFLINE` ([cluster.md](cluster.md#routing-flows-and-failure-behavior)). The relay snapshot's `rotation_freeze_hold` counts held requests and how each left the hold (commit, abort, recovery, bound, cancellation, session loss, cap), without payloads. Every relay in a cluster must run the same version with the same operation and peer idle timeouts; see [cluster.md](cluster.md#scheduled-data-rotation-and-the-admission-hold).
3. **Freeze each writer.** Each endpoint stops accepting additional old-generation DATA/FIN/RESET into its writer. It finishes already queued old frames and flushes that writer before reporting `ROTATE_FROZEN`; no sequenced frame can be emitted on old after this local barrier unless the coordinator explicitly aborts the attempt. New adapter output, including a later FIN/RESET, stays bounded and applies backpressure until activation or abort. For each roster entry, FROZEN records the local direction's `last_emitted` fence, zero if none, including any emitted FIN/RESET. Both immutable fence sets reference the same snapshot and rotation attempt.

   Both the local data writer and the owner sending through a private HTTP/3 peer complete a one-shot on reaching the barrier in their FIFO queue. Each then tries to wake the relay actor through its bounded mailbox. The actor checks the session, physical carrier and attempt deadline before polling the pending one-shot. The periodic tick also polls it, so a full mailbox cannot block the writer. Only the one-shot confirms local completion. The peer must still prove delivery through its fence, and application outcomes remain separate.
4. **Drain both directions.** Receivers continue accepting old frames through the advertised peer fences. ACKs, credit updates, heartbeats and cancellation remain responsive; they do not extend deadlines. A control FROZEN marker can arrive before old data, so it is not a drain proof. Each receiver sends `ROTATE_DRAINED` only when its contiguous receive cursor reaches every peer fence. A peer fence entry of zero for a stream the receiver holds no state for -- an OPEN in the QUIESCE roster that the receiver refused, whose refusal crossed the peer's FROZEN, or one still waiting in the receiver's deferred-admission queue when FROZEN arrives -- is already reached: its cursor is zero through zero (task row M6-C195). A nonzero entry for a stream the receiver does not hold cannot be proved, and the receiver keeps waiting, bounded by the overlap deadline. DRAINED carries the snapshot/peer-fence reference and corresponding cumulative ACK cursors. The sender validates these against its emitted state. The owner requires both DRAINED proofs and acknowledgement of every sequence through both fence sets. There can be no gap below a fence. Neither endpoint sends sequenced frames on the candidate during drain.
5. **Commit.** The owner records the decision for this attempt in its live session state, enables candidate reception and sends `ROTATE_COMMIT` referencing both drain proofs. The connector validates the phase and proofs, activates candidate reception, sends `ROTATE_COMMITTED`, then resumes its writer on `n` (task row M7-C98: before that fix the connector held its writer until `ROTATE_COMPLETE`). A connector frame on `n` can therefore reach the owner before `ROTATE_COMMITTED`, because the sockets are independent. The owner enabled candidate reception before COMMIT, so it receives that frame in order and acknowledges it on `n`. The connector's FROZEN fence binds only the old carrier. After COMMITTED the owner keeps it for the attempt, but the connector's new sequences on `n` continue above it and are not a fence violation. The relay resumes its writer only after that acknowledgement. New sequences follow the old fences without resetting counters; FIN already emitted remains terminal. A scheduled successful drain requires **no replay** of the drained prefix.

   A receiver can queue an `ACK` or release credit **after** the old
   writer has flushed. Drain proofs cover sequenced frames. They cannot
   establish delivery of either control. On activation both peers repeat
   the cumulative acknowledgements and receive limits needed for the
   next transfer. The owner uses the contiguous sequence actually received
   and includes any outstanding read credit in its absolute limit.
   A full queue leaves one pending acknowledgement and one limit per
   affected stream for bounded retry. Repeating an identical pair
   releases no extra replay space, adds no credit and consumes no
   sequence number. The sender needs both replay space and credit for
   its next chunk (M6-C443, M6-C445).
   After queuing `ROTATE_COMMITTED`, the exit flushes pending output
   and retries any HTTP or 9P write parked behind the freeze. A write
   that still lacks credit or space stays parked with its FIN in order.
   During normal service the exit retries previously refused feedback
   on the active writer before serving unrelated output. It checks up to
   eight streams per turn. An ACK goes before the same stream's window
   update. ACKs deliberately held for coalescing stay held, and the early
   retry never passes a queued prefix on the same stream. The receive
   limit advances only when the writer accepts the update.
   During a socket change, both writers can owe the same receive limit.
   Each keeps an absolute byte offset. A fresh release extends the
   largest outstanding or advertised limit for the stream. Merging
   snapshots takes the maximum. If the replacement advertises the
   increase first, the retiring writer cannot add it again (M6-C561).
   The exit retries up to eight queued output frames in FIFO order per
   actor turn. DATA leaves four slots for feedback. If the writer is full,
   freeing enough slots wakes the actor. If the frame cannot fit in the
   byte budget, a fall in the encoded bytes charged to the writer also
   wakes it. With only replay or other retained state in the way, the
   actor waits for events such as a peer ACK. Every wake rechecks both
   limits. It grants no credit or replay space. Wakes have lower priority
   than control and carrier events and stop during a freeze or recovery.
   The 100 ms maintenance poll remains a fallback (M6-C444, M6-C547,
   M6-C557, M6-C558).
6. **Retire.** The owner sends `ROTATE_RETIRE`. Both sides close the old WebSocket and send `ROTATE_RETIRED` identifying its connection ID only when their old transport is closed. WebSocket Close/Close acknowledgement maps to transport retirement, never to stream FIN or operation completion. `ROTATE_COMPLETE` ends the attempt after retirement evidence; deadline-forced closure is recorded distinctly. Retirement evidence is the connector's own `ROTATE_RETIRED`, which the owner never fabricates, or, only after the absolute overlap deadline has force-closed the old transport, the owner's forced closure itself. The owner waits at most one further handshake budget after that deadline for the connector's attestation; if it has still not arrived, the attempt completes on the forced closure alone with `ROTATE_COMPLETE` marked `forced`, an empty `reply_to`, a distinct missing-retirement reason and a distinct diagnostic record, and any later `ROTATE_RETIRED` for that attempt is stale and ignored. That grace bounds only the wait for a control message, never the old transport's lifetime, and it does not extend any budget. Long-lived streams, fids, HTTP responses and operations continue on `n` without reopening their adapters. No next candidate is admitted while old transport resources remain; after a forced completion the owner's old transport resources are already released, and a connector that still holds its half is required by its own deadline to force-close it before the next attempt.

All stream entries, including cancelled/reset tombstones, stay in the drain roster until that attempt completes. Cancellation can stop adapter delivery while the transport still receives and accounts for old bytes in order. A stream's FIN or cancellation must not remove an unacknowledged prefix from the snapshot. Final-state reclamation requires both directions' outstanding frames to be accounted for and no drain/replay reference; admission stops when the negotiated tracked-entry cap is full. Roster and fence messages must fit both the entry cap and the control-message byte cap. There is no unbounded snapshot pagination.

**Drained means a transport prefix is safely retained, delivered or terminally discarded at the receiver.** It does not require adapter consumption, durable storage, HTTP completion or the end of a long-running operation. Drain moves the transport boundary of an open stream; it does not wait for that stream to close. ACKs and application completion remain separate.

**A phase message that does not fit in the control queue is sent later (M6-C854).** The owner reserves the queue place first and only then records `ROTATE_FROZEN`, `ROTATE_DRAINED`, `ROTATE_COMMIT`, `ROTATE_RETIRE`, `ROTATE_COMPLETE` or its final `ROTATE_ABORTED` as sent. A refused message leaves no trace in the attempt or its journal, and the next maintenance tick tries again. Once `ROTATE_COMMIT` is in the queue its delivery is uncertain and the attempt is never aborted. The owner does not abort one that still waits for a place either: a candidate lost then ends the session. The switch at `ROTATE_COMMITTED` does not wait for `ROTATE_RETIRE`, and no `ROTATE_RETIRE` goes out after the overlap deadline. No new rotation starts while `ROTATE_COMPLETE` or the final `ROTATE_ABORTED` is owed. If the active connection is lost while one is owed, it goes out right before `RECOVERY_BEGIN`: the connector counts the attempt's other connection as open until it has read it, and refuses a recovery before that. A connector that reads the end of a handover after its connection was lost keeps writes frozen until recovery has a new one. It then reports the loss with one `data_loss` `ROTATE_REQUEST`, unless it already did in `Preparing`, because the owner may not have seen it (M6-C858). While the final `ROTATE_ABORTED` is owed the owner holds writes and new `OPEN`s as before, and it ends the session if the attempt's deadline passes first, as the connector does. `ROTATE_COMPLETE` can so go out after the attempt's deadline, as a forced one always does. The connector accepts the first one for its current attempt even then, with the same identity, snapshot and reply checks (M6-C855). A connector from before M6-C855 ends its session instead. `ROTATE_RETIRE` and `ROTATE_RETIRED` can cross that deadline too (M6-C860). The connector takes a late `ROTATE_RETIRE` with the same checks: it closes the old connection if the deadline has not done so, and sends no `ROTATE_RETIRED`. It also drops the answer to a `ROTATE_RETIRE` that still waits at the deadline, because an owner from before M6-C860 ends the session on a late one. The owner then completes the attempt after its grace. The owner takes a late `ROTATE_RETIRED` that answers its `ROTATE_RETIRE` as the closure evidence, and completes without waiting for the grace. The connector keeps such replies in its bounded reply queue, in order.

**Timing.** The owner writes one debug event for each freeze, with `phase="rotation_freeze_ended"`, and adds the parts to [its metrics](production-monitoring.md#how-long-a-rotation-holds-writes). Neither changes when a rotation goes on.

### Abort, deadline and loss during handover

- **Known uncommitted attempt, old healthy:** only the owner chooses `ROTATE_ABORT`. Close the candidate and retain all stream counters/credits. The owner enables old reception before issuing ABORT; ABORT records a decision, not candidate-closure evidence. The connector enables old reception, fully releases its candidate transport resources, replies `ROTATE_ABORTED`, and keeps old writes frozen. After that acknowledgement and its own confirmed candidate closure, the owner sends a final `ROTATE_ABORTED` whose `reply_to` is the connector acknowledgement ID. The owner queues and journals this final confirmation before resuming old writes; the connector resumes old writes only after validating it. Both acknowledgements identify the exact abandoned candidate. Duplicate requests replay their cached response without repeating closure or changing the original deadline. No fresh attachment begins earlier. This explicitly releases the attempt's freeze; bytes already emitted stay in the same sequence space. A later attempt uses a fresh generation/snapshot and newly measured fences. An abort never rewinds cursors or reuses identities, and must complete before the original deadline. If the old transport is lost while the abort is in flight, the abort decision becomes uncertain: the final owner `ROTATE_ABORTED` is never sent (it would resume writes on a carrier that is gone), the candidate is closed, both abandoned connection identifiers enter the recovery closure delta, and the owner enters retained-state recovery with a fresh greater generation exactly as for old-transport loss before drain. The connector therefore keeps its evidence of the candidate's closure until it reads the final `ROTATE_ABORTED`, and names the candidate too when `RECOVERY_BEGIN` comes instead (M6-C857). A connector from before M6-C857 refuses that recovery and ends the session. A `ROTATE_ABORTED` that arrives after the episode began names an attempt the session no longer owns and is ignored.
- **Attempt never published (task row M6-C275):** on a cluster relay the owner reserves an attempt before it can send `ROTATE_PREPARE`, because the attempt's attachment ticket is issued by the catalog first, and the candidate handshake clock runs from the reservation. Until `ROTATE_PREPARE` is queued the connector has never heard of the attempt, and a `ROTATE_ABORT` naming it is a protocol error there that ends the session. The owner therefore retires such an attempt alone when its handshake deadline (or, on a late poll, its overlap deadline) passes with the ticket still being issued: no `ROTATE_ABORT` is sent, no `ROTATE_ABORTED` is awaited, the session stays `Active` on the old carrier with nothing frozen, the generation and connection ID stay consumed as after an abort, and the rotation interval starts afresh as it does after an abort. The ticket result that returns later is ignored and the ticket is never published. A `ROTATE_CANDIDATE_FAILED` naming an unpublished attempt is counted and ignored. No message changes, and an attempt whose `ROTATE_PREPARE` was queued keeps the coordinated abort above. A ticket issue that *fails* while its attempt is still waiting closes the session as before (`ATTACHMENT_TICKET_UNAVAILABLE`). Proven by relay actor tests (`actor_ticket_abort_tests.rs`) and, for the connector's refusal, by a connector actor test; not exercised against a real catalog delay.
- With the relay's opt-in `relay-local-tickets` feature (M6-C980), the owner
queues PREPARE in the same actor turn that reserves the attempt. There is
no pending Redis ticket issuance in that mode. The wire messages, one-use
binding and closure proofs are unchanged.
- **QUIESCE crossing a candidate loss:** the owner sends `ROTATE_QUIESCE` once the candidate is data-ready, so the connector can observe its candidate close (or its dial fail) while that QUIESCE is already in flight. A connector that holds the closure of the exact attempt the QUIESCE names, awaiting the owner's decision, accepts the QUIESCE without applying it: it has no candidate to barrier, and admission and old writes are already frozen. It sends nothing for it; the rotation journal keeps it as a pending entry, so a retransmission is a pending duplicate. The owner's `ROTATE_ABORT` then settles the attempt as above, and if no ABORT arrives the overlap deadline ends the attempt in recovery. A QUIESCE whose attempt matches neither a pending, an installed nor a just-closed candidate is still a protocol error (task row M2-07).
- **Final drain crossing an abort (M6-C454).** The exit can hold both drain proofs while its last proof is still on the way to the relay. The relay may already have chosen `ROTATE_ABORT`. The exit accepts that decision only on the ordered control connection for the same attempt before its overlap deadline and before `ROTATE_COMMIT`. Both sides must confirm candidate closure before old writes resume. A local close or timeout cannot make this decision.
- **Commit uncertain:** a connector timeout is not permission to resume old writes. If COMMIT may be in flight or the control connection is unavailable, remain quiesced and enter recovery. The owner's serialized decision prevents both ABORT and COMMIT for one attempt. A stale message cannot change that decision; an accepted commit is never rolled back to `g`.
- **Old transport fails while preparing:** the attempt is abandoned, also if its candidate is already attached. The candidate is closed, both connection identifiers enter the recovery closure delta, and the owner enters retained-state recovery. The connector reports this loss with a `data_loss` `ROTATE_REQUEST` in `Preparing` as it does in `Active`.
- **Old transport fails before drain completes:** do not declare a successful drain or discard an unacknowledged prefix. Close failed/candidate transports as needed to preserve the socket bound and enter retained-state recovery with a fresh greater generation. The original overlap deadline still retires the abandoned attempt.
- **Committed replacement fails:** retire the old transport within the deadline; never promote it again. Recover with a fresh greater generation and retained stream cursors, or fail explicitly.
- **Absolute overlap deadline:** after commit, forcibly close any old transport still lingering. An unfinished abort or drain cannot resume old at timeout: force-close both attempt data transports and enter retained-state recovery with a fresh greater generation, or fail. No slow stream, retransmission, close handshake or duplicate message extends the budget. A candidate attachment failure before this deadline may still complete a safe coordinated abort.

Retained-state recovery exchanges two fixed `RESUME` messages, one for each logical direction, before enabling payload admission. Under the ordinary profile each message carries at most 128 stream entries with decimal `stream_id`, `last_emitted`, `peer_acked`, `recv_contiguous`, `delivered_contiguous`, `sent_bytes`, `received_bytes`, `send_credit`, `receive_credit`, and compact FIN/RESET terminal evidence. Terminal sequence numbers are derived from `last_emitted` and `recv_contiguous`; a terminal without its corresponding nonzero cursor is invalid. The retained replay floor is derived as `peer_acked + 1` exactly when `last_emitted > peer_acked`, and is absent after all emitted sequences are acknowledged, so a missing retained prefix cannot be hidden by an omitted counter. Receiver progress must not be lower than any ACK the sender has already observed; missing receipt/deduplication state prevents safe resume. Replay **only** the missing range above the reconciled contiguous receive cursor through the sender's last emitted sequence, from retained bounded buffers, using original stream IDs/sequences and the new carrier epoch/generation. Duplicate arrivals never dispatch an adapter record again and replay consumes no new logical credit. Missing retained bytes, conflicting terminal state or exhausted recovery deadlines fail affected streams, with `outcome_unknown` where side effects may have occurred. Both direction messages and every roster entry remain within the 32 KiB control bound; recovery does not use unbounded snapshot pagination.

**Compact rotation records.** Both peers must select `rotation-roster-256-v1`
along with `http-open-256-v1` before using a 256-entry immutable roster.
The default codec remains capped at 128. Larger rosters, fences, ACKs,
resume states and replay ranges use the bounded compact encoding in
`rotation_control.rs`. It validates canonical base64, lengths, ordering,
direction and terminal evidence. Every control message still fits within
32 KiB. Unrelated lists retain their original bounds. A peer cannot
increase a session limit by sending a larger record.

#### Recovery control handshake

The surviving authenticated control socket carries recovery. Control loss ends
the session in M2. Only the relay coordinates recovery; a connector reports
data loss with a current-context ROTATE_REQUEST whose reason is `data_loss`.
The connector sends it only after closing that carrier, so the relay applies a
`data_loss` request naming its still-attached active carrier as that carrier's
close and enters recovery at once; it never starts a scheduled rotation for it.
When a non-owner relay terminates the data carrier, the physical close reaches
the owner through a peer hop and the request can arrive first (task row
M7-C178). A close observed after the request names a carrier the owner already
released and changes nothing.

**An OPEN crossing a loss.** The owner freezes new admissions and
sequenced writes immediately. It starts the absolute episode deadline
and releases the lost carrier and any abandoned candidate. An OPEN on
the surviving control socket can still be waiting for the exit's answer.
Even DATA and FIN can have left the owner by then under a reserved HTTP
opening. Neither transmission nor a missing ACK establishes admission.

Before fixing its first recovery roster the owner waits for those OPENs
to settle. A matching OPENED retains the stream and its exact sequence
state. The ordinary first authorization challenge can also establish
admission. A reservation alone cannot. Only a REJECTED for that session,
epoch, stream, operation and OPEN message permits the owner to queue a
no-stream STREAM_FORGET and remove the refused entry. The consumer gets
the pre-dispatch outcome. That FORGET must precede RECOVERY_BEGIN on the
same control FIFO. Other terminal entries remain frozen. The owner reserves
space for both RECOVERY_BEGIN and RECOVERY_CLOSED before committing the
roster. It does the same later in the episode: `ROTATE_PREPARE`, the SNAPSHOT
pair and the READY pair are recorded as sent only once each has its place in
the control queue, a pair both places or none, and the next maintenance tick
tries again (M6-C855). On a cluster relay a recovery `ROTATE_PREPARE` that is
refused after its ticket was issued still ends the session (M6-C861). Neither a full queue nor a silent peer extends the deadline.
Losing control or running out of time ends the session. Every retry
keeps the same roster and the exit still rejects unknown streams
([M6-C749](tasks.md)).

A final inbound frame can reach the session actor before the message that
reports the same socket's loss. The relay marks that exact data writer
before closing its queue, on both local and peer ingress. For a retained
stream on the active rotating connection, the relay can then owe a cumulative
ACK, reissue unused window credit or keep an unsent terminal in order.
The exit writer marks its carrier failed and closes its command queue
before waiting to post the ordered failure event (M6-C556). The actor
stops admitting frames and barriers to that writer as soon as it observes
the mark. Earlier events still run first. Until the actor handles the
failure, the existing queue limits and deadlines still apply. An unsent
terminal consumes no sequence. Dropping a writer queue proves neither a QUIESCE nor a
`STREAM_FORGET` barrier. An unannounced writer loss still fails closed.
Recovery uses retained stream state and never repeats an HTTP request at
the origin.

1. The relay sends RECOVERY_BEGIN with a fresh attempt, a fixed `episode_id`,
   attempt number 1..3, exact stream roster and remaining budget. One absolute
   30-second episode deadline includes resource closure, attachment, replay and
   readiness. Each endpoint retains its own monotonic deadline; subsequent
   messages can shorten but never restart or extend it.
   A queued RESUME carries the sender's earlier remaining-duration sample.
   Validate that sample as nonzero and within the protocol bound; it does not
   replace the receiver's established absolute episode or candidate deadline.
   ROTATE_PREPARE establishes the candidate deadline, capped by the retained
   episode. An expired candidate rejects RESUME before journal updates or replay,
   even when control input arrives before the maintenance timer runs.
2. Both endpoints freeze admission and application writes and close every
   abandoned data carrier. RECOVERY_CLOSED is sent only after local reader,
   writer and dial tasks have released those resources. Its sorted connection
   list is checked against the prior allocated set. A canonical role-specific
   digest binds the attempt, episode, attempt number and closed IDs. Both sides
   retain both closure records; their fixed-order combined digest binds the
   next attachment. An empty list is valid only when the recorded set is empty.
   The list is a per-attempt closure delta: on attempt 1 it contains the
   currently allocated abandoned carriers; on a retry it contains only the
   newly released candidate since the preceding authenticated closure pair.
   Connection IDs from earlier pairs remain authenticated in the immutable
   recovery fence/history and cannot be reattached, but they are not repeated
   on the next wire list. This keeps each closure message within the physical
   bound while making every retry's failed candidate explicit.
3. Only after both closure records agree does the relay issue ROTATE_PREPARE
   with attachment purpose `RECOVERY`, episode/attempt number and the combined
   closure digest. The one-use ticket record binds that purpose and complete
   attempt as well as the existing session, owner and device mTLS identity.
   `ROTATION_CANDIDATE` is the distinct scheduled purpose. DATA_READY identifies
   the exact prepare message and candidate context; it is not permission for
   new application traffic.
4. The relay sends two RESUME messages with stage `SNAPSHOT`, one per logical
   direction. The connector returns matching RESUMED messages after validating
   the complete pair and exact roster, even when the roster is empty.
   The exit checks the candidate generation and connection ID before
   preparing replay. It checks room in the bounded control queue and
   spill for both replies before sending any replay frames. A full spill
   pauses this step and the final READY exchange under their original
   deadlines. The exit records the exact encoded reply in its journal
   before sending it. A repeated request gets the same reply.
   Both endpoints retain the initial
   emitted fences and derive replay from their sequence state. The candidate
   admits only those retained replay ranges and housekeeping while this round
   runs. Replay never allocates a new operation or new logical credit.
   Each side verifies continuous retained history before recording a
   payload-free range per stream and direction. The exit can announce
   those ranges as soon as the exact candidate is installed. A range
   declaration proves neither delivery nor readiness. Both writers
   send up to 16 retained frames per actor turn, taking one sequence per
   stream in round-robin order. A stream advances only on successful queue
   admission or a cumulative peer ACK. A pressured writer preserves the
   current stream and sequence. Replay leaves up to four writer slots for
   feedback, with room for at least one replay frame on a small writer.
   Inbound candidate frames and the maintenance tick resume replay without
   extending either deadline.
   A new attempt starts with a new pair of snapshots.
   Initial snapshots establish immutable obligations: each local receive
   cursor must cover the peer's emitted fence, and each local emitted fence
   must be acknowledged. The peer's SNAPSHOT receive cursor is itself that
   acknowledgement. Each endpoint applies it as a cumulative ACK once the
   complete SNAPSHOT pair and all replay ranges have reconciled, before
   READY. A conflict on one stream leaves every other stream’s retained
   prefix intact. An ACK for a frame
   received on the failed carrier can die with that carrier, and a peer with
   nothing to replay and frozen writes sends no later frame to carry another
   (M6-C163). Track progress against those fences; do not compare
   an advanced acknowledgement cursor against a stale initial snapshot as if
   it were a new peer assertion. ACKs, window updates and in-range replay must
   remain processable before activation. Replay rides the candidate data socket and the
   peer's RESUMED rides control, so replay can arrive before the snapshot that
   classifies it; the relay holds such frames, bounded and charged with its other
   deferred frames, and classifies them when the snapshot arrives (task row
   M4-48). Credit is not reconciled by the snapshots, so each side reissues its
   whole cumulative receive credit on the successor at activation, and the relay
   retries a refused reissue from its tick until it is queued (M4-50, M4-52).
   Because a credit update rides data while a snapshot rides control, an update
   issued after a snapshot can arrive before it; a peer snapshot advertising
   **less** receive credit than this side already holds is therefore stale, not a
   conflict, and reconciliation accepts it without adopting the lower figure.
   A peer claiming **more** send credit than this side granted is still refused. Final reconciliation uses the fresh
   READY pair and verifies its terminal, credit and cursor evidence.
   During replay, the relay waits for an ACK covering the final
   sequence it emitted on each stream. If the exit's contiguous cursor
   reaches that stream's initial SNAPSHOT fence on DATA, the exit tries
   to send the cumulative ACK immediately on the recovery candidate.
   This avoids waiting for a terminal frame that cannot arrive until
   admission resumes. A gap, a duplicate or an earlier queued output
   on that stream cannot trigger this shortcut. A full writer retains
   the ACK for retry. HTTP receive credit still follows service reads.
   An ACK alone cannot activate the socket or establish an application
   outcome.
5. After its replay and received prefixes are accounted for, the relay sends
   both RESUME messages with stage `READY`. This is the coordinator's decision
   to accept normal candidate reception; it enables reception before sending
   them so data cannot race ahead of control acknowledgements. The connector
   waits for the complete pair and its own reconciled state, enables reception,
   and queues both RESUMED `READY` responses before resuming its writer.
   At activation the connector retries parked HTTP and 9P writes using
   existing credit. A stream with no further ACK or WINDOW_UPDATE can
   therefore make progress before the next maintenance tick. The relay
   resumes its writer only after both responses. READY carries no replay.
   Emitted fences and sender terminal state cannot change from SNAPSHOT.
   Receiver terminal state may advance only consistently with replayed peer
   terminal frames. Message IDs, reply IDs, direction, stage and roster all
   remain bound to the same attempt. Uncertain readiness never permits a return
   to an abandoned generation.

A failed candidate is fully released before the next attempt. The first
attempt is eligible immediately after the closure and attachment barriers. If
it fails, the relay's owned recovery timer waits 100 ms before attempt 2 and
200 ms before attempt 3; those delays are measured from the completed preceding
attempt and cannot extend the immutable episode deadline. M2 permits at most
three physical attempts. Each attempt has fresh generation, connection and
attempt IDs, a new ticket and a new closure binding. The closure list on each
retry remains the per-attempt delta described above; prior authenticated IDs
stay fenced in the retained episode state. Exhaustion fails affected operations
explicitly, including unknown outcomes when necessary. Recovery cannot
accumulate sockets or silently reset the last successful rotation timestamp;
it is not a shortcut around the scheduled drain gate.

Rotation limits socket lifetime; it is not a substitute for authorization expiry or application credential rotation. The limit is the interval plus any time a due rotation is held back (task row E1-34): at most one candidate handshake window while the owner's device routes are unready, plus the wait for one of the relay's eight preparing slots. That second wait is bounded per slot, not per session: a slot is held for at most one handshake window (its rotation attaches or ends by its own handshake deadline), and slots go to the longest-due session first, so a session with `n` due sessions ahead of it on the same relay waits about `n / 8` handshake windows if every candidate ahead of it fails, and far less when they attach. Revoking a user grant, connector credential or capability takes effect independently of the five-minute timer.

A session retains every physical connection identifier it has claimed, including aborted and recovery candidates, in a bounded immutable history of 256 entries; identifiers are never evicted or reused because delayed closure evidence references them. The claim that would exceed that bound, whether for a scheduled candidate or a recovery attempt, is an explicit resource-exhausted outcome: the owner closes the session with the typed reason `CONNECTION_HISTORY_EXHAUSTED`, surfaces the used-history counter and terminal reason in its payload-free diagnostics, and the connector establishes a fresh session rather than continuing on a carrier that can no longer rotate.

## Delivery guarantees and side effects

Transport sequence tracking provides ordered, duplicate-suppressed delivery within a retained live session. It cannot provide exactly-once execution across process crashes or ambiguous application failures.

For example, if the acknowledgement for frame 42 is lost and that frame
arrives again during recovery, the sequence number prevents a second
delivery. For the last 128 contiguous frames in each stream direction,
the receiver also compares the kind, flags, ACK, window, original payload
length and a 128-bit hash of the payload (XXH3, with a seed that each
process picks for itself). A changed replay
produces `DuplicateConflict`. Buffered out-of-order frames keep their
own fingerprints until promotion. Older duplicates outside the retained
history are still suppressed, but their contents can no longer be
compared. This bounded history avoids retaining the delivered bodies for
comparison. The hash authenticates nothing, which is why it need not be a
cryptographic one: neither a repeated nor a changed replay is ever
delivered. It is separate from TLS record protection and peer identity.

The sender transmits no digest. For DATA of 16 KiB or more, the reader
at the [relay](../crates/tunnel-relay-engine/src/actor.rs) or
[exit](../crates/tunnel-exit-core/src/m2_runtime/mod.rs) validates the framing
and [computes the fingerprint](../crates/tunnel-protocol/src/sequence.rs)
before handing the immutable frame to the actor. Smaller DATA is hashed
when the actor processes it.
Both paths use the same hash. The actor still validates the
session, generation, rotation fences, sequence and credit. Computing a
digest cannot advance a cursor or issue an ACK. If memory pressure
requires releasing a payload, its original digest and length stay bound
to the frame for those checks.

Track application operations separately using states such as `accepted`, `running`, `succeeded`, `failed`, `cancelled` and `outcome_unknown`. A terminal result identifies the operation and is retained for a bounded lookup period. An adapter can offer stronger retry guarantees only when it implements durable idempotency or a verifiable reconciliation mechanism.

For example, a click may have happened just before the connector crashed. A filesystem write may have reached disk before its result was lost. A generic MCP tool may have sent an email. The relay must report `outcome_unknown` where appropriate and must not automatically resubmit these operations under a new operation ID. A transport ACK does not resolve that ambiguity.

Read-only calls may be retried according to adapter policy. Non-idempotent calls require explicit application retry authorization or an adapter-specified idempotency key and deduplication guarantee. Cancelling a request is best effort and cannot reverse completed external effects.

## Failure and reconnect behavior

| Failure | Intended behavior |
| --- | --- |
| Candidate fails before commit | Coordinate abort and preserve old stream cursors if the old socket is healthy; uncertain decision enters recovery. |
| Active data socket fails while control is healthy | Stop payload admission, authorize a replacement generation and resume from retained sequence state. |
| Control socket is lost | Stop admitting operations and initiating new side effects; pause delivery from the data channel and fence stale traffic when a new epoch is acquired. Already executing adapter work follows its cancellation policy. |
| Control reconnect succeeds within retention window | With the same owner process and retained state, authenticate, acquire a greater epoch, replace attachments and reconcile bounded sequence/terminal state. Resume only adapters whose explicit contract permits an epoch change; the v0 filesystem mount ends instead. Owner change requires fresh sessions. |
| Lease or resume retention expires | Close data sockets, release bounded transport resources and expose terminal or unknown operation status as available. A later connection creates a fresh session. |
| Connector process restarts | A fresh session is required in v0. Surface unknown outcomes for in-flight side-effecting operations; do not pretend in-memory sequence state survived. |
| Session-owner relay process restarts or loses its fenced lease | Its sessions end; a new owner requires a fresh session. Other owners continue subject to cluster routing/lease health. No cross-owner transport replay is promised. |
| Selected owner is lost before or after admission | The relay never reselects an owner for the request, on any method, admitted or not: the request ends with one typed outcome (`not_dispatched`, `dispatched` or `unknown`) and no second dispatch. A GET, HEAD or OPTIONS shaped request at the POST-only echo route is a typed `405 METHOD_NOT_ALLOWED` / `not_dispatched` before authentication or owner selection. The only bridge across the owner change is a consumer-driven retry of a `not_dispatched` request, which performs a fresh authoritative owner lookup; see [cluster.md](cluster.md). |
| Service label matches more than one active service | Every path that resolves a service (public echo, public stream upgrade, owner-side peer ingress) uses one shared resolver and fails closed with the typed `409 SERVICE_AMBIGUOUS` / `not_dispatched` outcome before owner selection and before any body read. The relay never selects the first match; a consumer addresses one candidate by identifier instead. |
| Duplicate/stale socket attaches | Reject before binding or allocating stream buffers. |
| Malformed/oversized data | Reject before payload allocation where possible; reset the scoped stream or close the connection for framing/authentication violations. |

The recovery handshake above is in-session data-carrier recovery only: it requires the authenticated control socket, the same owner and connector actors, and retained logical stream state. It replaces failed data carriers inside that session/epoch; it does not reconnect the control socket, acquire a new owner, or recreate a session. Whole-session control reconnect, process restart, owner change, and recovery after retention expiry remain separate fresh-session lifecycle work and are not implemented by this retry path. A side-effecting operation that crosses one of those boundaries keeps its known/unknown result rules and is not automatically replayed.

Control recovery must preserve the total socket bound: close the old control transport before establishing its replacement; close any rotation candidate before establishing replacement data sockets. A valid new epoch invalidates old-generation tickets and sockets. Whether to retain an existing operation result is separate from whether its old transport remains authorized.

Heartbeats and timeouts are independent of rotation. Proposed defaults are a control heartbeat every 20 seconds and loss detection after 60 seconds without a valid response. A heartbeat does not renew ownership: the earlier owner-lease/connector dispatch-permission deadline in [cluster.md](cluster.md) fences work even if the socket remains reachable. The maximum retention interval, data replacement deadline and operation deadlines are explicit policy values. A stalled peer cannot keep a session or a privileged operation alive by sending unrelated bytes.

## Flow control and fairness

WebSocket transport backpressure alone is insufficient when many logical streams share one connection. Enforce both per-stream receive credit and a session-wide outstanding byte cap. Charge queued frames, quiesced new writes, reorder buffers and replay buffers to the same bounded memory budget. Candidate sockets do not receive a second full budget. Pausing data admission during drain must not pause reserved bounded capacity for ACKs, cancellation and rotation control. Reserved capacity makes a refused cancellation exceptional, not impossible: if a `CANCEL` for a pending operation still cannot enter the bounded control queue (slot bound reached or control writer gone), the relay fences the session with the typed `CANCEL_UNDELIVERABLE` close instead of discarding the refusal, because a device that never learns of the cancellation would keep executing an operation the consumer already treats as cancelled. The consumer's result stays `CANCELLED` with unknown execution either way; a delivered `CANCEL` leaves the session live and is sent exactly once per pending operation.

"Reserved bounded capacity" above has two separate dimensions, and the distinction was ambiguous until it was measured. Message **slots** are reserved structurally: control and data use separate bounded channels of `max_queue_messages` each, so data frames can never consume a control slot. Reserved **bytes** are carved out of the same `max_queue_bytes` session budget rather than held in a second budget: the relay reserves `4 * 32 KiB = 131,072` bytes (four control messages at the 32 KiB control bound, enough for a rotation's back-to-back pair plus a cancellation and a revocation close) for control-lane charges, and refuses every data-lane charge (pending request bodies, retained replay chunks, encoded data frames and reassembled response payloads) once the total charge would exceed `max_queue_bytes - 131,072`. Control-lane charges are refused only at the full `max_queue_bytes`, so the total bound stays a single explicit number, data admission can never consume the reserved control bytes, and a control message always has at least the reservation available while data is saturated. Data refusals keep their existing typed shape. **Flow-control frames are not data** (task row M4-37): the relay's `ACK`, its `WINDOW_UPDATE` and the `RESET` it sends in answer to a connector `RESET` are charged to the reserved capacity, up to the full `max_queue_bytes`, never to the data lane, because they are what releases data-lane pressure. They may therefore occupy part of the 131,072-byte control reservation -- at most one data channel's worth of 64-byte header-only frames, 8 KiB at the default 128 slots, each released as its socket task takes it -- so the guaranteed control headroom is the reservation less that bound, not four whole 32 KiB messages. If even that refuses one on a **live** carrier -- the full budget reached, or the carrier's bounded channel out of slots -- the frame is **owed, not dropped and not fenced** (task row M6-C160): an `ACK` is cumulative, so the relay keeps the highest refused `ACK` per stream on the carrier it belongs to and retries it before the next `ACK` and on every tick; a refused `WINDOW_UPDATE` is absolute credit and is reissued by the credit redrive (M4-29); a refused `RESET` answer stays the stream's pending terminal and is retried in order. Only when the carrier takes none of the owed `ACK`s for 5 s, or no refused terminal for 5 s, does the relay fence the session with the typed `FLOW_CONTROL_UNDELIVERABLE` (or `TERMINAL_FIN_TIMEOUT`) close, on `CANCEL_UNDELIVERABLE`'s reasoning: an acknowledgement or credit the device never receives can stall a stream forever. The `ACK` window restarts whenever an owed `ACK` reaches the wire; each refused terminal's window runs from that stream's own first refusal, so one stream's progress never extends another's. Every owed entry names a stream the session still retains, so the table is bounded by the session's retention: at most `2 × max_streams_per_device × 2` entries (256 at the defaults; M2 streams and unary echoes each retain at most `max_streams_per_device × 2`), and a session asked to owe more closes `FLOW_CONTROL_OWED_LIMIT`. An entry is dropped when its stream is no longer retained, or when a later `ACK` for the stream at an equal or higher sequence reaches any carrier. At a rotation commit each entry owed on the retired carrier is re-addressed to the activated carrier (new generation, same cumulative sequence) and re-sent there: the drain fence proves sequence cursors, not the connector's view of acknowledgements, so the `ACK` must still arrive. An owed `ACK` whose carrier closes is dropped silently; that is safe because carrier loss is detected and recovered on its own path and the connector replays any frame the relay has not acknowledged. A stream whose `ACK` is still owed is not offered for STREAM_FORGET, because the connector's forget proof needs that `ACK`. Before M6-C160 the first refusal fenced, so a momentarily full 128-slot data channel under consumer load (hosted MCP load at 32 closed-loop workers) ended the device session for every user. `REVERSE_CHANNEL_UNAVAILABLE` is reserved for a carrier whose receiver is gone. Receive credit a consumer read released while no carrier could carry its `WINDOW_UPDATE` is owed, and the owner pays it when a carrier becomes the active writer and on its periodic tick (M4-29). The configured minimum `max_queue_bytes` of 256 KiB is exactly twice the reservation. Before this reservation the state was reachable by arithmetic: with `max_queue_messages = 2 * max_streams_per_device` and one in-flight record per public consumer stream, `max_streams_per_device` concurrent records of 32,732 bytes each charged exactly `max_queue_bytes`, leaving zero control bytes; the same workload now admits 62 records against the `4,063,232`-byte data limit and every control class still enqueues. Session diagnostics expose `control_reserved_bytes`, `data_bytes_limit` and `data_bytes_high_water` (the highest total charge at which a data reservation was admitted) so a gate can prove that `max_queue_bytes - data_bytes_high_water` never fell below the reservation at the data-byte peak. See `verify-m7-queue-saturation` in [testing.md](testing.md).

**Refusals the relay's own backpressure causes outside flow control** (task row M4-47). A connector `FIN` or `RESET` is charged on receipt to the reserved capacity, not the data lane: it ends a stream, its payload is at most a two-byte reason and at most one arrives per stream direction, so it is cancellation, not data. Before, a `RESET` refused by a saturated data lane closed the session `INVALID_SEQUENCE`, naming the connector's valid frame a protocol violation. A unary echo's response `DATA` that is valid and inside its bounds but that the data lane cannot hold no longer fences the session either: on an M2 session the exchange is abandoned (M7-C94) -- its consumer is answered `RESOURCE_EXHAUSTED` with `unknown` execution, because the device already ran it -- and that and every later response frame is acknowledged and discarded; an M1 session, which has no abandon path, keeps the fence. A unary request's `DATA` and `FIN` are queued as a pair: the carrier's free slots and the data-lane charge for both are checked before either is queued, and on an M2 session a refusal from a live carrier refuses only that call, `RESOURCE_EXHAUSTED` with `not_dispatched` (retryable, `503` with `Retry-After`), with the relay's `RESET` for the confirmed stream charged to the reserved capacity and, when even that is refused on a live carrier, retried on the tick within the abandon bound. A closed carrier, a refusal after the `DATA` was queued, or any refusal on an M1 session (whose connector never ends a stream the relay stops using, so a refused call would leak one of its stream slots) still fails the call `REVERSE_CHANNEL_UNAVAILABLE` and disconnects the device. For M2 streams, [M4-47](m4-47-data-boundary.md) likewise confines valid response overload to the affected stream. The receiver still validates sequence, credit and the replay fingerprint. Malformed frames and credit violations still fence the session.

**HTTP initial credit (M6-C350, M6-C355 and M6-C356).** An exit advertising
`http-window-split-v1` in HELLO can split HTTP response records to
fit less than 64 KiB of initial credit. OPEN carries the actual window.
An older relay can ignore the capability. An older exit needs a whole
64 KiB record of response credit. A new stream on an otherwise idle
exit can get up to 128 KiB. Additional readers each get 64 KiB. Before
OPEN the owner counts the unused part of every live grant as well as
current charges, including replay retained after cancellation. When
a reader can free room, the owner allows up to one second before a
`STREAM_LIMIT` refusal with no dispatch.
At the default 4 MiB relay budget, request credit starts at 128 KiB.
With split support, the owner [sizes each response window](http-forwarding.md#http-windows-on-smaller-relays)
against grants still active. The exit applies a local ceiling even when
an earlier owner sends a larger grant. This ceiling changes when a
write can proceed and leaves the advertised credits intact.
Echo and filesystem credit, the control reserve, sequence fences and
cumulative WINDOW_UPDATE semantics are unchanged.

An exit below 4 MiB also advertises one of the optional HELLO features
`http-window-max-8k-v1`, `http-window-max-16k-v1`,
`http-window-max-32k-v1` or `http-window-max-64k-v1`. It chooses the
largest listed window no greater than one thirty-second of its queue
limit. The relay considers these exact identifiers only in combination
with `http-window-split-v1`. The smallest recognized cap can only reduce
initial credit in either direction. A relay without support may ignore
these identifiers.

**Opt-in HTTP credit on rotating sessions.** For [larger HTTP windows](http-forwarding.md#larger-http-windows),
the exit includes `http-window-split-v1` and exactly one of
`http-window-max-512k-v2` or `http-window-max-1024k-v2` in HELLO.
An opted-in owner selects the lower of its ceiling and the offered
ceiling. It sends the split feature and the **selected** maximum in
WELCOME. For example, a 512 KiB owner can select 512 KiB when the
exit offers 1,024 KiB. An absent offer, duplicate or conflicting
ceilings, a v1 small cap or missing split support keeps the owner on
the existing policy. An exit accepts a WELCOME without a v2 selection
at the standard limit. It rejects a conflicting selection, selection
without split support or a maximum above its own ceiling.

The selection lasts for the session. It never increases existing OPEN
credit. Only `http-forward` can use a larger grant. Above 128 KiB,
the two initial windows must be equal and each must be 256, 512 or
1,024 KiB within the selected maximum. The owner reserves at most
20 MiB in each direction across active HTTP grants and accounts for
retained state when sizing new grants. A separate, unambiguous
`http-window-pool-32m-v1` selected by both peers raises that pool to
32 MiB per direction. This requires the extended queues and windows.
The independently selected `http-open-256-v1` profile also requires
the larger pool, 1 MiB ceiling, opening reservations, an expanded
rotation roster and the [explicit admission budgets](http-forwarding.md#long-distance-http-profiles).
Inside that complete profile, an exit can also offer exactly one
`http-window-framing-64k-v1`. An owner that echoes it can replace a
1,024 KiB grant with 1,088 KiB in both directions. The extra 64 KiB lets
a 1 MiB body, its head and its record framing cross without waiting a
round trip for more credit. The pool and every reserved floor stay the
same. An older peer omits the capability and keeps 1,024 KiB. An exit
rejects a duplicate selection or one outside this profile.
The complete profile can also select one `http-response-growth-4m-v1`.
When a local proxy reply declares more than 1 MiB, the owner can raise
that stream's credit once with an ordinary WINDOW_UPDATE. The new window
is at most 4 MiB and the declared length. Growth uses only the pool's
bytes beyond those that let the next stream open with a whole first
window, so usually one reply at a time can grow. Further streams opened
beside it can start with 512 KiB. The exit raises its own replay limit
under the same rule, from the credit beyond acknowledged bytes. The
32 MiB pool, the reserved floors and the 128-frame replay table do not
change. The owner does not raise credit during a freeze or recovery.
Both peers charge the reserved floors and enforce the pool independently. A 256 KiB grant is a possible
share under pressure, not a configuration value. DATA framing,
duplicate checks, control reservations, ACK, WINDOW_UPDATE and
rotation or recovery fences are unchanged.

If an exit cannot retain valid request DATA, it keeps the original wire
length and fingerprint for the normal sequence checks. A matching
duplicate consumes no additional credit. New, valid DATA that cannot be
held cancels just its HTTP exchange. The receiver drops the payload,
retains ordering evidence and issues no further credit for discarded
bytes. The same scoped RESET applies if even one waiting response write
cannot fit. The HTTP result reports unknown execution. The two-byte
RESET reason can use reserved control space.

**HTTP upload backpressure (M6-C335).** Before accepting a DATA chunk,
the relay checks that its retained payload and encoded frame can fit
together. If space is temporarily unavailable, the bridge keeps its
current unaccepted chunk and stops reading further body data. The
original bridge handoff retains the chunk's byte permits. Waiting and
queued payloads together fit its existing 64 KiB allowance per stream.
The waiting subset across a session is further capped at the smaller
of its configured data lane limit and 4 MiB. No carrier, rotation
candidate or stream gets another queue. The session's admitted records,
including frozen writes, stay charged to the shared queue. A parked FIFO
head remains charged and ahead of FIN until the encoding also fits.

When the active socket announces a disconnect, group selection and
new OPEN admission stop using it. On a recoverable ordered stream the
relay can retain an unsequenced HTTP chunk, FIN or RESET for the
successor. A closed writer with no matching signal still fails closed.
After the handover, a retained upload uses the same queue and byte
charge, and must pass the same authorization checks. The relay keeps
a pending FIN behind the data. Cancellation still uses a scoped
control CANCEL when the RESET cannot yet travel on the data socket.

A release signals that the bridge may try admission again. It grants
no credit or authorization. The actor rechecks the stream and operation,
expiry, rotation, replay space and carrier before sequencing the chunk.
Cancellation and exchange deadlines still apply. Only a pre-commit
reply that returns the original unaccepted chunk permits this retry.
A lost reply after dispatch leaves execution unknown. The proxy never
resends the HTTP operation as a result of this wait.

Proposed starting limits, to validate through load testing:

| Resource | Initial limit |
| --- | ---: |
| Data frame payload | 64 KiB |
| Control message | 32 KiB |
| Concurrent streams per connector session | 64 by default, up to 256 for a negotiated local HTTP proxy |
| Tracked stream entries, including pending admission and terminal tombstones | 128 by default, 512 on the 256-stream profile, subject to the separate roster and byte caps |
| Per-stream outstanding payload | 1 MiB; 4 MiB for one negotiated large reply |
| Session-wide outstanding payload across both directions | 8 MiB |
| Simultaneous rotation candidates per connector | 1 |

Also require configurable per-tenant/per-principal connector counts, stream admission and operation rates, aggregate bandwidth, maximum queued bytes, idle lifetimes and global memory limits. Reject excess work with a retryable overload response before starting side effects. Limits have hard ceilings even if a peer advertises larger values.

Schedule stream traffic fairly, with bounded priority for latency-sensitive actions. Large file transfers and screenshots cannot starve MCP replies or cancellation messages. Control queues themselves are bounded and rate-limited so control traffic cannot bypass quotas. A blocked adapter eventually exhausts its stream's credit, not the whole process's memory.

### Compressed HTTP bodies (M6-C867)

The [`BODY_ZSTD` record](http-forwarding.md#compressed-bodies) needs one agreement for the session and one for each stream.

- **Session.** The exit lists `http-body-zstd-v2` once in HELLO. A relay with the feature on lists it once in WELCOME. The relay treats a repeated offer as no offer. The exit refuses the session if WELCOME selects the feature twice or without an offer.
- **Stream.** The owner adds the metadata `http_body_zstd=v1` to the OPEN of an HTTP stream whose service allows it, unless the exit is [so near](http-proxy.md#compress-bodies-inside-the-tunnel) that plain bodies are faster. It covers both directions for the life of the stream. A reserved opening includes it in the nonce, so the two ends cannot disagree about it.

An older exit does not offer the feature and an older relay does not select it. Either way bodies travel as plain `BODY` records. The exit ignores a marker with another value, or on a session that did not select the feature, and counts it. Any `BODY_ZSTD` record on such a stream ends the call.

DATA framing, sequences, fingerprints, credit and replay see only the record bytes. A replayed frame carries the same bytes as before; nothing is compressed again.

## Versioning and observability

Negotiate a common protocol major version during bootstrap; incompatible majors fail before data attachment. Minor versions add explicitly negotiated capabilities and optional fields. Reserved frame fields and unknown required flags are rejected until a version defines them. Keep protocol fixtures under source control and test supported version pairs.

Structured logs identify tenant, connector, owner, session, epoch, generation, connection ID, rotation ID, stream, direction and operation without recording secrets or payloads by default. Emit one event per state transition with its reason, negotiated deadline and outstanding fence/ACK counts. Record quiesce/drain/commit/retirement duration, forced old-socket closures, missing sequence ranges, replay bytes, duplicate frames, credit-blocked time, bounded queue use and unknown outcomes. Keep high-cardinality identifiers in traces/logs, not metric labels. Audit authorization decisions and computer-use/write operations separately. State-machine snapshots expose counters and phase history, never raw file, screenshot or tool content.

## Testable invariants

1. A connected connector has one control and one active data socket in steady state, with no more than one candidate data socket during transition. An opted-in idle park may hold only the control socket until the next stream wake.
2. Overlap never exceeds its configured deadline; repeated rotation requests cannot extend it.
3. Attachment attempt generations and acquired epoch values strictly increase; aborted attempts are not reused and stale owners cannot submit work after fencing.
4. A ticket attaches exactly once to its authorized tenant, connector, device certificate public key, session, epoch, generation and connection ID; it cannot replace mTLS or be exchanged for control access.
5. A frame cannot address a stream belonging to another connector or tenant, even when numerical stream IDs coincide.
6. Each `(session, stream, direction)` has its own persistent sequence space and delivers payloads in order at most once; changing physical sockets or generations cannot reset it or impose cross-stream ordering.
7. A long-lived stream can span multiple successful rotations without reopening the adapter operation or changing its operation ID.
8. Scheduled handover admits no candidate DATA/FIN/RESET before both drain proofs; recovery replays only missing retained ranges without new credit, duplicate delivery or excess memory.
9. Missing ACKs, sequence gaps, a slow receiver and repeated disconnects cannot grow buffers beyond negotiated limits.
10. An old socket cannot be held open by a stalled long-lived stream; bounded recovery produces either continuity or an explicit failure.
11. Transport acknowledgement is never reported as successful application completion; ambiguous side effects produce `outcome_unknown`.
12. Control loss stops new admission, and reconnect cannot create two concurrent owners or duplicate an operation under a new identity.
13. Unsupported versions, malformed frames, expired tickets and unauthorized operations fail before adapter invocation.
14. Many authorized users and connectors can operate concurrently while cross-tenant routing and capability access remain denied.
15. No old DATA/FIN/RESET is emitted after that writer's freeze until an explicit coordinated abort; new sequenced frames remain bounded/backpressured until activation or abort.
16. Commit requires both complete immutable fence sets and cumulative receipt through every fence, including pending-OPEN, half-closed and cancelled/reset entries; a control marker alone is insufficient.
17. Old transport retirement and its WebSocket close acknowledgement do not close logical streams or claim application completion. Drain does not wait for long-lived operations to finish.
18. An uncertain/accepted commit cannot roll back to old. Timeout either coordinates safe abort, retires an already-drained old socket, or enters explicit bounded recovery/failure.
19. The OPEN journal is bounded by its unreclaimed entries, not by the streams a session has ever admitted: sequential open/forget cycles far beyond the tracked-entry cap stay bounded, a retry for a live entry is still deduplicated, a retry after the OPEN retry horizon is refused without a second dispatch and without journaling the refusal, repeated post-horizon retries cannot fill the journal, a `STREAM_FORGET` for a reclaimed stream ID or one at or below the reclamation watermark is benign once it authenticates, and one for an unretained ID above the watermark is still a protocol error.

Validate these with pure state-machine/property tests, parser fuzzing, deterministic clocks, real-WebSocket integration tests and fault injection before/after every state transition. Race OPEN/OPENED, FIN, RESET/CANCEL, duplicate drain messages, ACK loss, candidate failure and control loss against freeze/commit. Delay control and data independently to prove that a FROZEN marker cannot hide a data gap. Test abort after quiesce followed by a new attempt with greater fences, all 128 tracked entries, exhausted queue credit, missing replay buffers, stale connection IDs and lost close acknowledgements.

End-to-end tests keep MCP requests, a checksummed file transfer, a streamed ACP HTTP response and a fake computer-use command stream active across repeated short-interval rotations, then inject stalled reads, duplicate frames, owner loss and process termination. Test each adapter's recovery restrictions separately; transport resume never silently strengthens its guarantees. An instrumented side-effect adapter must prove recovery cannot execute an ambiguous command twice.
