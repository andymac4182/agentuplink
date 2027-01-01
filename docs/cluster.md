# Relay clustering, identity, and owner routing

See [shared mesh components](shared-mesh.md) for the transport limits and test fixtures.

For many independent exits and small groups in one tenant, use the
[fleet sizing and migration guide](exit-fleets.md). Size for surviving
relays after failover. Group membership is a derived index in the durable
catalog. It cannot replace a current owner lease, node fence or signed
peer binding. See the [large-catalog recovery checks](recovery-cli.md#large-catalogs-and-unpublished-group-indexes).

Status note (historical): M7 implementation was in progress on 2026-09-10.
Component and synthetic three-relay tests did not then prove the complete
production routing gate; this document does not imply current hosted
verification. M1 implements Axum consumer HTTPS and strict direct device mTLS
WebSockets; M7 adds signed membership, owner routing/fencing, and the private
HTTP/3 peer path. Automatic Redis promotion, rollback detection, and production
enrollment remain outside the supported profile. See [M7 evidence](m7-verification.md).

The current checkout uses Rust 1.100.1 and the AWS-LC provider; dated test
results below remain historical evidence. The declared M7 gate is locally
verified, while follow-up rows remain open; no hosted verification is claimed.

The current M1 Redis layout keeps owner fields and their expiry in durable device hashes without a Redis TTL. Complete incarnation/run-ID checks and logical expiry make stale owner fields non-authoritative; separate TTL-bound ownership/presence/ticket namespaces below remain M7 work. Ordinary startup only verifies existing authority metadata. Explicit bootstrap/recovery requires operator approval, a new incarnation after a changed Redis run, and external reconciliation of catalog and revocation history. M1 verifies same-dataset AOF restart; it cannot detect arbitrary backup rollback or prove catalog freshness from an incarnation change alone.

## Decisions and deployment boundary

- The public web server is Axum. The direct device listener uses mTLS. It accepts WebSockets by default. [MASQUE](device-transports.md) adds HTTP/3 on UDP and HTTP/2 on TCP at the same device port. Each carrier passes the same authenticated messages to the session owner.
- Direct device and private-peer TLS use the AWS-LC provider, TLS 1.3,
  strict ML-DSA-65 certificate-chain validation, and the
  `X25519MLKEM768` hybrid key exchange only. CloudFront viewer passthrough is
  the explicit classical-mTLS exception: it is the WebSocket/HTTP/1.1
  compatibility profile and does not weaken direct device or peer admission.
- Each relay additionally exposes a private listener for the other relays, with mutual TLS. It takes HTTP/3 over QUIC by default, and HTTP/2 or HTTP/1.1 over TCP where a deployment [configures them](relay-mesh-http.md). It is a separate transport adapter; do not assume Axum's ordinary server listener supplies it.
- The single authoritative Redis deployment is the only shared storage authority. Its durable catalog namespace stores tenants, memberships, identities, grants, device certificate registrations and revocation versions; separate ephemeral namespaces store signed-directory cache state, presence, owner leases and one-use tickets. Redis never carries private keys, file contents, screenshots, MCP/ACP bodies, or tunnel replay buffers.
- Relay serving configuration must use an authenticated `rediss://` Redis URL. The default standalone profile uses a writable primary DNS endpoint with cluster mode disabled (and database 0 where required); `clustercfg`, serverless and read-only ElastiCache endpoints are rejected there. The explicit `[redis_cluster]` partition profile for catalog sharding is in [redis-cluster.md](redis-cluster.md). It does not change owner fencing or prove consensus across Redis failover. The low-level catalog API remains transport-agnostic only so the disposable local Redis harness can use loopback plaintext; `redis://` is not a production relay profile.
- Durable catalog records have no lease TTL and remain independent of deployment incarnation. Ephemeral ownership/presence/ticket records are TTL-bound and incarnation-scoped. There is no second shared storage service or per-node local catalog dependency in the supported profile.
- One relay owns a device connection epoch. Public ingress forwards echo, HTTP services, 9P sessions and device sockets directly to that owner over the relays' private transport. The owner alone pairs control/data attachments, admits streams, and coordinates rotation.
- Multiple relays, users, devices, and consumers are an initial product requirement. A single relay is a development configuration using the same interfaces.
- In the standalone profile, support one authoritative Redis primary without automatic promotion. The Redis Cluster catalog profile supports operator-selected slot partitions, while any uncertain catalog/run identity still requires fail-closed operator recovery. Relay failure is recoverable through fresh device sessions; Redis replication does not prove strongly consistent failover.
- Cluster membership defaults to operator approval. [Redis membership](#redis-membership) delegates admission to writers of the registration namespace. Device enrollment and user/service authorization are separate authorities; a relay certificate cannot enroll a device or substitute for a consumer grant.

In an end-user deployment, the Redis primary, relay/authority and any public
Node server run on controlled server hosts. Each enrolled desktop runs
`tunnel-exit-node` (or `client-napi`) and dials out; its private key never moves
to a relay. The Rust package is named `tunnel-exit-node` and is imported as
`tunnel_exit_node`; `tunnel_core` is only the legacy configuration crate.

```mermaid
flowchart LR
    C[Consumer: echo / MCP / ACP / computer API] -->|HTTPS or WSS| A[Axum ingress A]
    D[Device CLI] -->|mTLS control| B[Axum relay B: owner]
    F[Filesystem consumer] -->|9P over WSS| A
    D -->|mTLS data| E[Axum ingress C]
    A <-->|Private mTLS HTTP/3| B
    E <-->|Private mTLS HTTP/3: forwarded data socket| B
    A --- R[(Single authoritative Redis: signed trust, durable catalog and ephemeral leases)]
    B --- R
    E --- R
```

A can serve discovery and terminate the public 9P WebSocket. It opens a
private stream to B before answering the upgrade. C independently carries
the device's data socket to B. Both paths terminate at the exact owner
named by the lease. See the [crate and data-flow diagram](crate-data-flow.md).

The device still has two steady-state sockets and at most one replacement data socket during bounded rotation. HTTP/3 peer connections are shared infrastructure between servers. They do not add device sockets. Two peer segments can exist in an end-to-end operation, one between each ingress and the owner. Each segment routes directly to the owner. Recursive forwarding is forbidden.

## Identity types and ownership

The relay application enables the `peer-generation` feature of
`tunnel-transport` for Redis-backed membership. Embedders calling
`RotatingPeerIdentity::from_self_signed_peer` must enable that feature too.
Direct users of `StagedPeerIdentity::self_signed_peer` enable
`tunnel-identity/peer-generation`. Loading, verifying and rotating
operator-provisioned identities requires no certificate generator.

| Identity | Meaning and source |
| --- | --- |
| `deployment_id` | Operator-provisioned cluster trust domain; cannot be selected by a request. |
| `deployment_incarnation` | Operator-approved fencing namespace, supplied externally and persisted outside Redis; changes after uncertain coordination-store recovery. Durable catalog records are not incarnation-namespaced. |
| `node_id` | Stable opaque relay identity authorized by a deployment certificate and membership record. |
| `boot_id` | Fresh random identifier for one relay process. It keeps a restarted process's writes distinct from its predecessor's; only the boot the node's boot fence names may take a predecessor's live owner record over ("Node boot fence"). |
| `key_id` | Identifier for an explicitly authorized leaf public key; separate from node identity so keys can rotate. |
| `tenant_id`, `device_id` | Durable device authorization scope from the identity catalog; independent of node membership. |
| `epoch` | Increasing per-device owner generation within one deployment incarnation. |
| `session_id`, `generation` | Live tunnel session and data-socket generation described in the tunnel protocol. |

The full owner token is `(deployment_incarnation, tenant_id, device_id, node_id, boot_id, epoch, session_id)`. The epoch is not a distributed timestamp and must not wrap. Internal envelopes carry the complete owner token; the public binary frame remains bound to its authenticated session and existing epoch field. Consumers never receive private node addresses or registry credentials.

Public consumer admission permits are bounded per `(tenant_id, device_id)` owner scope as well as relay-globally. The scope is the same canonical tenant/device scope the durable catalog keys, the owner token and owner resolution already use: it is exactly the owner an admitted operation targets, its cardinality is bounded by the existing device limits, and a tenant cannot widen its own allowance by minting additional principals. A relay-global-only bound is not tenant isolation, because that permit is held for the whole operation round trip: one tenant's in-flight operations would refuse every other tenant's public request. The two bounds and their defaults are specified in [runtime.md](runtime.md).

The owner actor contains control and data bindings, rotation state, stream authorization, operation dispatch state, sequence/replay state, and quota accounting. An ingress actor can hold a socket and bounded forwarding buffers but cannot manufacture a replacement owner. Durable device records remain present when a lease or socket disappears. User listing is filtered through authorization before returning presence.

## Durable catalog and authorization freshness

Use the single authoritative Redis deployment in the first cluster milestone, accessed through a narrow typed repository interface. Keep the durable catalog, signed membership directory and ephemeral coordination namespaces separate. The durable catalog contains tenants, users and memberships, consumer/device identities, service exports, grants and revocation versions, and device certificate serial/key state. Catalog keys carry tenant/device scope and explicit monotonic revisions; catalog records have no lease TTL and survive a deployment-incarnation change. Ephemeral presence, owner leases and one-use ticket records are TTL-bound, include the current deployment incarnation, and are never used as catalog authorization. Local tests can use an in-process fake; tests claiming cluster behavior must use the single authoritative Redis profile.

In the default mode, an operator-authorized membership publisher can change authorized node keys and advance deployment incarnations. Ordinary relays can read those records but cannot grant themselves that authority. The publisher's signing key, issuing CA keys, and root verification bundle remain outside Redis and normal relay configuration. Redis stores signed authority records, never private keys, and a signed peer key or Redis key presence cannot bootstrap root trust.

Authorization changes commit before acknowledgment. Use tenant-qualified Redis key components, explicit uniqueness/version records, and one bounded atomic script or Redis Function for each cross-record revision update; never implement authorization with check-then-set client round trips. Perform policy evaluation against one consistent catalog revision. A concurrent removal cannot be lost through an unrelated grant edit. Schema/version migrations must support the negotiated rolling-upgrade window without dual authorities.

Planned authorization snapshots have a five-second maximum lifetime measured from the beginning of the authoritative Redis catalog read, never extended by a cache hit. Reconcile active device/consumer grants within that bound, and propagate version invalidations as acceleration hints. On a failed authoritative catalog refresh, stop new admission immediately and stop dispatch when the prior snapshot expires. A known revocation closes affected streams immediately. State this bounded propagation behavior in the public API documentation.

Before dispatch, the device's effective permission is the intersection of the bound grant, an unexpired catalog snapshot, current ownership confirmation, and local allowlists. Transport replay does not bypass a revoked grant. Already executing operations follow adapter-specific cancellation/outcome semantics. Durable catalog availability does not renew a failed ephemeral owner lease, and an ephemeral lease does not authorize work when the catalog policy snapshot expires.

When a session ends, because its device was revoked, its lease was lost or for any other reason, its data sockets write nothing more: not the frames that were queued for the exit before, only the one whose write had begun. The relay releases the owner in Redis after that. If another relay holds the exit's socket, the stream between the two is reset, and what that relay has not read yet is dropped with it. A planned stop of the relay is different: what is queued is still sent, for at most the five seconds that the stop may take.

For a stream addressed to one device, the ingress and the owner each
read that device's visible services from the authenticated principal's
tenant. Redis checks the device index, active tenant and membership, and
current service grants in one script. The complete visible service set on
that device preserves ambiguous-name rejection. Group selection still
reads the eligible devices first. Neither visibility read authorizes a
dispatch. The relay repeats the operation grant and owner checks and the
device enforces its own admission checks.

### Device authorization confirmation

Redis answers each device challenge with one atomic read of the tenant
grant, the current owner and the exit credential. The read uses the same
grant, owner and identity checks as their individual lookups. A missing
grant stops the read before it examines the owner or credential. The
owner key is scoped to the deployment incarnation and fenced by the Redis
run identifier. The relay still compares the snapshot with the live
session and the frozen stream context before confirming. A script cache
miss keeps the original read start and deadline. Embedded catalogs that
implement the individual reads can use the sequential trait default.

A stream that renews its permission has that read repeated if Redis gives no
answer: at most every 100 ms, and only until its present permission or the
window of the challenge ends. Each repeat is a fresh read with the same
checks. An error that is an answer, such as another Redis run, is final. A
new stream's first read and a unary echo's are not repeated (T3C-67,
[redis-gap.md](redis-gap.md)).

On a negotiated [HTTP opening](protocol.md#reserved-http-openings), the exit
can supply the random challenge seed on an earlier authenticated `OPENED`.
The owner still executes this same atomic read for the new stream. It
checks the exact principal, constraints, grant and session before it can
confirm. The exit counts from the original offer, including the time
spent waiting for the new OPEN, and applies the shorter two-second
ceiling. Ownership confirmation, later refresh challenges, failure on an
unavailable catalog and the private HTTP/3 path keep their existing rules.

The device enforces this five-second authorization deadline independently of the longer ownership confirmation. A grant revision alone is insufficient. Each admitted logical stream has one frozen authorization context containing its principal, tenant/device/service, mount or capability scope, effective permission digest, and authorization revision. The initial `OPEN` may allocate a bounded pending context, but the device cannot dispatch an adapter request until that context receives the following confirmation.

1. The device creates `AUTHORIZATION_CHALLENGE` with the current owner token, context ID, frozen permission digest/revision, and a fresh 128-bit nonce. Record local monotonic `challenge_started_at` when creating the challenge, before any control queue wait. Keep at most one outstanding nonce per context; replacement retires the previous nonce permanently.
2. The owner verifies the exact context and current owner, then obtains an authoritative Redis catalog snapshot or an already cached snapshot whose original read-start deadline has not expired. At confirmation construction time, calculate `remaining_ms = max(0, floor((snapshot_valid_until - owner_now) / 1ms))`, where `snapshot_valid_until` is no later than `snapshot_read_started_at + 5s` and may be earlier for credential/grant expiry. A cache lookup, enqueue, or retry cannot reset that timestamp. Refresh the catalog when insufficient lifetime remains; never manufacture a five-second budget from response receipt.
3. Only if the frozen scope, permission digest, and revision still match, return `AUTHORIZATION_CONFIRMED` with that context, nonce, owner token, revision, and `remaining_ms` in `1..=5000`. A denied, changed, expired, failed, or unknown authorization read produces no positive confirmation. A known revocation sends `AUTHORIZATION_INVALIDATED` and closes the affected stream immediately.
4. The device accepts only its latest outstanding nonce for that still-live context and current owner. Compute `authorization_deadline = challenge_started_at + min(remaining_ms, 5000) milliseconds`. Discard a confirmation arriving at or after this deadline; retire the nonce on acceptance so duplicates cannot extend it. Anchoring at challenge creation conservatively includes request/response transit and queue delay, including when the catalog snapshot predates the challenge.
5. Check both authorization and ownership deadlines immediately before each local adapter dispatch, after every await/queue wait, and after any process suspension. This includes every decoded 9P request waiting in a buffer and each subsequent privileged step of a long-running adapter. At authorization expiry, mark the context stale, stop further dispatch, reset the affected stream with `AUTHORIZATION_STALE`, and discard buffered undispatched work. Already executing work is cancelled best effort and keeps an explicit known/unknown outcome. A late confirmation cannot revive the closed stream; reopening requires fresh authorization.

The default relay challenge budget is two seconds. Renew active contexts
before expiry. The exit [staggers HTTP challenges](protocol.md#authorization-deadlines-during-transfer) so streams
opened in a burst can use different maintenance ticks. A positive answer
that is nearly exhausted can trigger an immediate new challenge, with a
new nonce. An unanswered challenge never extends an earlier confirmation.
Renewal runs independently of data rotation and cannot broaden permissions
or change the frozen scope or revision. Any such change closes the stream
and requires a newly authorized `OPEN`. Local policy removal invalidates
the context immediately even if the relay's snapshot remains valid.

**A refresh for a stream the owner has already ended.** The challenge travels on the control socket and the owner's terminal frame on the data socket, so a device can be holding frames behind a challenge for a stream the owner has already made terminal. The device holds every frame that arrives during a refresh round trip behind the outstanding challenge, in order, and dispatches nothing until the answer.

- If the owner ended a record stream with its own FIN (on the wire, or held behind a rotation freeze) because its consumer ended it, had confirmed that stream's authorization at least once, and recorded no authorization failure for it, the challenge is answered **on its merits**: the same authoritative catalog read, owner check, frozen scope/digest/revision comparison and expiry bounds as steps 2 and 3, and `AUTHORIZATION_CONFIRMED` only if every one of them passes. The device then dispatches the held records in order under that confirmation and answers the FIN. Being cleanly closed never makes a refresh succeed that an open stream's refresh would fail: a revoked, expired, changed, unavailable or stale read is refused with the same reason it carries on an open stream. The device treats that refusal as it does on an open stream, whichever of the refusal and the owner's FIN it reads first and whether it holds only the FIN or records and the FIN: it dispatches nothing it held, resets the stream `AUTHORIZATION_EXPIRED` and counts one authorization lapse. That RESET is the explicit outcome for every held record, and a close whose authorization ended inside its last refresh round trip is reported as a lapse, not as a clean FIN. Only `stream closed`, which is not a verdict on the authorization, is answered with a clean FIN when nothing was withheld. Such a refusal changes no owner stream state (the FIN was published normally and owes nothing) and ends the offer for that stream (task row E1-27).
- The offer is bounded and adds no retained state beyond the stream's existing terminal tombstone (at most `2 x max_streams_per_device` entries per session): it ends at the first of the device's own FIN or RESET for the stream, a refused refresh, the tombstone's `STREAM_FORGET`, and the end of the session. At most one catalog read per stream is outstanding, as for an open stream.
- Only a consumer's own close keeps the offer, and the mapping from the close's typed cause is exhaustive in code (`CleanCloseFacts`, a match with no wildcard, so a new cause must be decided before it compiles). It is kept for a close with no typed cause (the consumer closed, or the forwarding ingress cancelled the peer stream because its consumer closed) and for `delayed_credit`, which only records that a later record was still parked at the owner and was failed undispatched. It is withdrawn for `peer_membership_expired`, `queue_exhausted`, `physical_write_timeout`, `admission_lease_expired` and `planned_drain`, and, whatever the cause, for a forwarded stream whose ingress has lost its peer admission for any reason (expired trust, revoked or changed membership, unknown authority, failed persistence or a cancelled runtime). A peer connection that merely closes is not among them: no production path cancels an admission edge on a connection close (the only one that would, the membership runtime's `RemovePeer`, has no production caller), so such a stream keeps the offer until one of the listed invalidations reaches the edge. The offer is decided once, at the close: a forwarding peer that loses its admission after the close, while the offer is active, still gets a merits answer to a refresh, which is the same timing as an open stream whose peer loses admission between two refreshes. Lost cluster trust fails closed: a record such an ingress forwarded gets the explicit RESET it got before this rule, never a new dispatch path. A FIN held behind a rotation freeze keeps the offer only while it can still be published; if the activated carrier refuses it, the offer is withdrawn for good.
- Every other terminal stream -- one the owner RESET, one whose FIN could not be published, one closed for a cause listed above, one ended by an authorization failure or by a consumer token that had expired by the close, one closed before its first confirmation (the owner dispatched nothing on it), one the device ended first, and every `http-forward/1` or filesystem stream -- is answered at once with `AUTHORIZATION_INVALIDATED` reason `stream closed`, without a catalog read. That answer says only that the owner's terminal frame is on its way; it never unlocks dispatch. The device waits for that frame no longer than the refused challenge's deadline, then resets.

Each challenge, confirmation, or invalidation carries exactly one context and fits within 2 KiB of encoded control JSON. The bounded control decoder enforces that tighter limit before per-context allocation; the WebSocket receiver still enforces the overall 32 KiB control-message ceiling. There is no unbounded multi-message snapshot. Limit the roster to the negotiated active-stream ceiling, initially 64 contexts per device, one outstanding challenge per context, and 256 bytes of fixed renewal bookkeeping per entry (16 KiB total). Context descriptors already belong to bounded stream state. Outgoing confirmation/challenge queues hold at most 16 messages/32 KiB each direction; a full queue delays or fails refresh and never extends a deadline. The rate limit must support the 64-context/two-second cadence; enforce a separate bounded renewal class, initially 64 messages per second with a 16-message burst, without starving cancellation or rotation control.

Use monotonic durations on each endpoint; the formula requires no shared wall-clock timestamp. The underlying clocks must include suspend or invalidate all authorization confirmations on resume. Detect unsupported clock behavior and fail closed; bounded clock-rate error must be covered by the platform timing margin. Ordinary wall-clock correction cannot renew the monotonic deadline, and a wall-clock discontinuity affecting credential validity invalidates the context. The five-second authorization ceiling always takes precedence over a still-valid 20-second ownership permission.

## Redis durability, backup, and recovery

The operator recovery commands (`recovery-initialize`, `recovery-observe`, and `recover`) and their fail-closed ordering are specified in [recovery-cli.md](recovery-cli.md).

The initial profile uses one authoritative Redis primary for both durable catalog and ephemeral coordination, with separate key namespaces, retention, and access policies. Durable catalog entries (tenant, membership, device, credential, grant, service and revocation records) have no lease TTL and carry monotonic revisions. Presence, owner leases and one-use tickets are ephemeral, TTL-bound, and scoped by the current deployment_incarnation; they are never restored as authoritative state. The durable catalog namespace is independent of deployment incarnation so a new externally approved incarnation can fence old coordinators without erasing identity or authorization records.

Configure AOF/fsync and backup retention for the deployment's durability objective. The authoritative profile should use appendfsync always, aof-load-truncated no, and maxmemory-policy noeviction, together with tested backups. These are durability choices only: AOF/fsync settings, replica acknowledgments and backup success do not provide consensus, linearizable failover, or permission to promote another writer. Backups must be verified offline and must not mix partial catalog records, signed-directory state or incompatible schema versions. Do not treat ephemeral leases, presence, ticket nonces or replay buffers as recoverable state.

On restart, restore, rollback or any ambiguous primary identity, stop admission, enter fail-closed/unready service state, fence the old writer and relay processes, and do not serve new authorization from local catalog caches. Require operator quiescence and a newly supplied, externally approved deployment_incarnation, persist that approval outside Redis, load and verify the durable catalog and signed checkpoint, and require fresh relay/device sessions. If the old writer cannot be fenced or the restore cannot be verified, remain unavailable. There is no automatic promotion, dual-write compatibility path, or retained alternate storage dependency in this profile. The durable catalog does not make stream buffers persistent.

A single relay without `[cluster]` has a narrower path for one case, an in-place restart of its own Redis (task row M6-C65, [operator.md](operator.md) section 4): the namespace keeps its incarnation and moves its `meta:redis_run_id` binding to the new run, either by the serving relay itself when Redis still holds the last continuity token that relay wrote and Redis acknowledged (`redis_restart_continuity_seconds`; the relay requires `appendonly yes`, `appendfsync always` and `no-appendfsync-on-rewrite no` through `CONFIG GET`), or by `tunnel-relay rebind-redis-run` on the operator's declaration that Redis was not restored or replaced. An empty namespace or an older continuity token stays refused. The token proves only that Redis is not older than that token, so it is no evidence across replica promotion or a restore taken shortly before the loss. A `[cluster]` relay never enables the lane re-binding at all (its catalog refuses every other run, as before), and the recovery above applies unchanged.

## Redis membership

For deployments where the Redis registry controls peer admission, configure
each relay with a unique node ID and the private address its peers can reach.
The embedded and standalone paths use the same bootstrap. This example shows
the membership portion of a relay configuration. Keep the usual device,
caller and catalog settings.

```toml
node_id = "relay-a"

[cluster]
deployment_id = "example"
peer_bind = "0.0.0.0:8788"
peer_transport = "http2"
membership_record_lifetime_seconds = 30
membership_refresh_seconds = 8
membership_reconcile_seconds = 2
tolerated_unreachable_peers = 1

[cluster.endpoint_policy]
allowed_ports = [8788]

[cluster.redis_membership]
advertise = "10.0.0.2:8788"
```

Give the other two nodes distinct IDs and private IPs in the same deployment
incarnation and catalog partition. Restrict this TCP port to relays. Use
loopback only for a local group. No leader, signing service, shared signing
key, CA file, checkpoint URL or local version file is needed for peers.
Mixing the two trust configurations is rejected. Switch a whole group
together. The default operator-managed profile remains available.

**A registry writer can admit a rogue relay.** Such a relay can receive
forwarded traffic and attest to callers. Restrict writes, protect Redis with
TLS and isolate the partition. Use operator-managed trust if registry writers
must be unable to admit peers. Device authentication, current catalog grants
and ownership fences still apply.

Each boot generates a new private key in memory, publishes its self-signed
public certificate and endpoint after binding, and renews its own lease.
Each relay validates the bounded live roster locally, including its own
boot. It signs an in-process snapshot for the existing membership verifier.
These local signatures need no coordination and confer no trust beyond the
Redis snapshot. Private HTTP/2 connections require mutual TLS, the current
exact leaf, its role and key pin, and the advertised IP on the server leaf.

An expired or superseded boot cannot renew or release its replacement.
Ordered shutdown retires the lease after active work. A crash leaves an
expiring entry. Redis remains a dependency. If no current roster can be
verified, admissions fail closed. The revision history in this mode lasts
for the process lifetime. After a rollback of Redis state, reconcile the
catalog and use a new deployment incarnation before serving again.

### Isolated private networks during a cutover

An embedded host can use `catalog.with_peer_lease_scope("green")?` before
sharing the catalog with its relays. Set the scope from trusted deployment
configuration. Give each mutually reachable network one stable, distinct
scope, including on restart. Omission preserves the original keys. Each
scope has its own expiring index and up to 32 peer leases. It does not
change the hash slot, catalog, incarnation, ownership fences, grants, peer
revision sequence or authority checks. Node IDs must remain unique across
the whole catalog. A scope does not isolate Redis writers.

This is for a full cutover between networks. Keep the new fleet closed to
requests until its own routes are ready. Switch ingress, withdraw the old
fleet and let its exits reconnect. An owner in another scope is unreachable
until the old session releases and reconnects. Expect a gap in availability
for that device. Do not split traffic across isolated networks or replay
an operation whose outcome is unknown. Use one scope when cross-network
forwarding is required and connectivity exists.

## Relay trust bootstrap and Redis key distribution

In the default operator-managed profile, a public key in Redis is insufficient evidence that a machine belongs to this deployment or that Redis is the authority root. Redis distributes signed records whose authority was established elsewhere; the operator-installed root/checkpoint must already be trusted before any Redis key is accepted. TLS identity verification still uses normal certificate validation and proof of possession; never accept an arbitrary key merely because a Redis key exists.

The deployment installation provisions a trusted relay CA bundle, a membership-signing verification key, `deployment_id`, and private-network address policy through operator-controlled configuration. An existing issuer provisions each relay's private key/certificate via a protected enrollment workflow. Private keys stay on their node or in its secret store. CA and membership signing private keys are unavailable to normal relay processes.

The `tunnel-relay serve` cluster bootstrap accepts the membership signer trust
file as a bounded JSON document of the form
`{"keys":[{"key_id":"publisher-1","public_key":"..."}]}`. Each
`public_key` is a 64-character hex or unpadded URL-safe base64 encoding of 32
bytes. A direct `membership_signer_public_key_path` contains one such key (it
may also be exactly 32 raw bytes) and requires the matching
`membership_signer_key_id`; a named trust document is preferred when rotating
publishers. These files contain public verification material only and are
loaded before Redis records are considered. The
checkpoint authority trust path remains a PEM CA bundle for the HTTPS
authority and is independent from the Ed25519 membership signer keys.

For an authority requiring mTLS, configure both
`cluster.checkpoint_authority_client_cert_chain` and
`cluster.checkpoint_authority_client_private_key`. The pair identifies this
relay to the HTTPS authority; it contains no membership-signing key. Configured
identity errors fail closed without retrying anonymously. The private key is
loaded with the bounded, no-symlink TLS-file reader and must be owner-readable
and writable with no group/other permissions on Unix (normally mode 0600).
Omitting both paths preserves compatibility with existing external
HTTPS authorities; the planned shipped authority requires mTLS and will reject
such clients. Certificate authentication does not replace the authority's
authorization of a node or the relay's signed-checkpoint verification.

Operator publishers can use `RedisMembershipPublisher::connect_with_tls` with
an explicit Redis CA and optional Redis client identity. This uses the same
verified `rediss://`, bounded PING/INFO and Redis run-identity checks as the
catalog. Give the publisher a separate authenticated Redis ACL restricted to
its membership operator keys. The separate `tunnel-authority serve` command combines the publisher, mandatory-mTLS
checkpoint responder and independent durable version allocators; its explicit
approval and failure contract is in [authority.md](authority.md) (M6-C234).
M6-C22 retains the complete deployment/operator/recovery acceptance.

Certificates must identify the deployment, node, and relay role using a documented SAN profile and appropriate client/server usage. Certificate names, validity, chain constraints, role, and allowed leaf SPKI SHA-256 digest must all match. A device-role certificate fails the peer listener even if it has a chain to another trusted deployment intermediate. Use distinct relay and device intermediates/listeners by default.

An operator-authorized membership publisher signs records using a standard signature implementation and an unambiguous, versioned canonical encoding. It publishes current records to Redis over authenticated TLS with an ACL restricted to the membership namespace. A relay may renew only its scoped presence and owner leases; it cannot authorize a new peer key. Public keys are public data, but unauthorized registry modification is an integrity incident.

**A record version is spent once a publish of it was attempted (M7-C188, M7-C189).** The directory accepts a newer version, treats the same version with the same bytes as idempotent, and refuses the same version with different bytes as a conflict. A publish whose reply is lost after dispatch -- a reply timeout, or a connection severed after the `EVAL` was written -- may still have committed: a command written into a stalled Redis socket is delivered when the stall ends. `RedisMembershipPublisher` therefore reports it as `CatalogError::WriteOutcomeUnknown`, not as a definite `Database` failure, and a publisher that retries must sign a strictly newer version rather than re-sign the one whose outcome it does not know (a fresh `issued_at` makes different bytes, which is a conflict on every retry). Versions may skip; the verifier only requires them to increase. A publisher that reused the version stopped refreshing every node after the first, and those nodes' records lapsed one lifetime later: to the relays that is indistinguishable from the control plane letting those nodes' records expire, so M7-C187 (another node's lapsed record is absent for that node only) and this relay's own lapsed record (`CheckpointExpired`, counting toward M7-C184 while another named record is still valid, so not an M7-C186 shared outage) apply unchanged. The fixture's background re-signer follows this rule; M7-C188 records how its violation made `verify-m7-chaos` fail intermittently.

| Signed membership field | Required interpretation |
| --- | --- |
| `schema_version`, `deployment_id`, `deployment_incarnation` | Exact recognized schema and configured deployment. |
| `node_id`, `record_version` | Authorized node and monotonic membership version within the incarnation. |
| `roles` | Explicit `relay_peer`; additional administrative permissions require separate policy. |
| `peer_endpoint`, `server_name` | Approved private HTTP/3 address and certificate name; never a caller-provided destination. |
| `keys[]` | At most current and next key, each with `key_id`, SPKI digest, activation, expiry, and revocation state. |
| `issued_at`, `not_before`, `expires_at` | Bounded signed validity; Redis TTL cannot extend it. |
| `publisher_key_id`, `signature` | Membership authority signature covering every field, including addresses and keys. |

Proposed limits: 16 KiB per record, 32 authorized nodes, 60-second record lifetime, refresh every 20 seconds, and five-second maximum accepted clock skew (M7-C173; one second before 2026-09-27). The record lifetime, refresh interval and clock skew **are** current `[cluster]` TOML fields (`membership_record_lifetime_seconds`, `membership_refresh_seconds`, `max_clock_skew_seconds`, alongside `membership_reconcile_seconds`, `peer_idle_timeout_seconds`, `peer_drain_timeout_seconds` and `checkpoint_timeout_seconds`), each defaulting to its validated maximum in `crates/tunnel-relay/src/config.rs`; an earlier version of this sentence said none of them were (corrected under M6-02). The per-record size and node-count limits are not TOML fields.

**Clock skew: one five-second bound (M7-C173, coordinator decision under the owner's delegation, 2026-09-27).** Every cluster-internal wall-clock comparison accepts the same skew, `tunnel_catalog::clock::MAX_CLUSTER_CLOCK_SKEW_SECONDS` = 5: signed membership records and checkpoints, signed recovery approvals, the Redis authority's timestamped scripts, the `[cluster]` `max_clock_skew_seconds` ceiling (default 5, `0..=5`), and the clock-offset readiness check below. Nothing else hard-codes a skew. Why five: a record lives at most 60 s and is refreshed every 20 s or sooner, and attachment tickets live 10-30 s; a skew of 30-60 s would roughly double the bounded revocation delay, so five seconds is the limit. What the bound widens, and by how much: the revocation delay under lost updates is the record lifetime plus the skew (65 s); the peer re-key convergence hold defaults to the same 65 s; the recovery quiescence wait is the longest trust lifetime plus the skew (65 s); a signed instant may be up to 5 s in the future or past on arrival. Expiry, precisely: a *key's* expiry and every peer *binding*, trust deadline and pin are enforced exactly at the signed instant; but the verifier (`validate_window`) accepts a *record* or *checkpoint* up to 5 s past its `expires_at`, which is why the revocation delay above is lifetime plus skew. Signed recovery approvals are accepted up to 5 s early or late when verified, but their activation is enforced strictly when consumed, against Redis `TIME` (`crates/tunnel-catalog/src/redis/recovery.rs`). Activation: a key's or record's `not_before` is honoured at most 5 s early (M7-C171, option (a)), everywhere keys are matched, including a successor key during rotation: binding, own-key readiness, re-key approval, and peer route targets and their pin sets, which all use `VerifiedMembership::activated`. The Redis authority accepts a caller timestamp up to 5 s ahead of its clock and up to its 2 s reply deadline plus 5 s behind it (the lag direction includes flight time; it can only shorten a window). Attachment tickets are stamped with the relay's clock and checked against Redis `TIME`, so a relay 5 s behind Redis sees a 10 s ticket last 5 s (shorter, not vacuous), and a relay 5 s *ahead* stamps a 10 s ticket that Redis honours for 15 s. Tickets stay single-use, so the longer window admits no second attachment. Owner leases are likewise stamped on the relay clock and expired by Redis `TIME`, so a lease can outlive a crashed relay by up to 5 s; the relay stops relying on its own lease 9 s early (`OWNER_LEASE_SAFETY_MARGIN` = skew + 4 s, pinned to the skew by a `const` assertion), which at the full 5 s skew still keeps at least 4 s of real safety for ticket issuance, data attachment and dispatch authorization, the relay's own wall-clock guards. The minimum owner lease is 18 s, so the two thirds left after a renewal exceed that margin plus a late renewal (a 500 ms maintenance tick and a 2 s Redis reply). The device-side owner fence is not a data-plane guard: its relative budget bounds only the one-time `OWNER_FENCE` -> `OWNER_FENCED` ownership handshake. The 5 s device authorization lifetime is computed in the caller's own frame and is not shortened by skew. Consumer OIDC tokens are not cluster-internal: they have their own 60 s leeway on `nbf` only, with `exp` strict ([operator.md](operator.md#22-relay-listener-identities), M7-C174).

**Clock-offset health (M7-C175).** Every relay `serve` starts reads the Redis server clock (`TIME`) every 5 s, bounded at 5 s, and estimates its offset as the local clock at the read's midpoint minus the server's answer (uncertain by at most half the round trip, measured on the monotonic clock; a sample whose round trip exceeds 750 ms is discarded as a failure). Readiness changes only after two consecutive samples on the other side of the bound, in either direction. It publishes the offset as the payload-free gauge `tunnel_relay_clock_offset_milliseconds` (positive: this relay is ahead), logs `relay clock offset from Redis is above the warning threshold` at `warn` above 2 s, and above the 5 s bound logs `relay clock offset from Redis exceeds the cluster clock-skew bound; not ready` and answers `/readyz` `503` until a measurement is back within the bound. A failed read changes only a counter: Redis being unavailable is judged by the authority and membership checks, and the last verdict stands. It measures against Redis, the one clock every relay shares; it is not a substitute for NTP on each host, which should keep offsets in the tens of milliseconds.

Reject unsupported algorithms, duplicate fields, excess keys, unknown mandatory fields, and records beyond the validity ceiling before peer admission.

At startup, obtain a fresh nonce-bound signed checkpoint from the membership authority containing the deployment incarnation and a bounded map of authorized node IDs to current minimum record versions. Then load Redis records and verify them against that checkpoint. Persist the highest accepted versions in restricted local state; a lower version, equal version with different signed contents, or old incarnation fails closed. An unavailable checkpoint authority leaves a new process unready. This prevents a restarted verifier from treating an old signed Redis snapshot as fresh membership. A running process is fenced at the same durable values, not only a restarted one (M6-C276): a pass that persisted a checkpoint fence and then failed before it had anything to install (a failed catalog read, or a later failed write) leaves the retained evidence as it was, and every later pass verifies against the retained fences raised to what the store holds. A checkpoint below that is refused as a rollback and one at it as an equal-version conflict; before that fix the first was reported as a failed write (`PersistenceUnavailable`) and the second was accepted.

When local membership persistence is enabled, a version save has a
two-second budget. If it expires, the relay waits for the outstanding
writer before returning a persistence timeout. Even a late successful
save fails that admission pass. Check the warning with
`phase=membership_version_state_save`. It separates time waiting for a
blocking worker and the bounded writer queue from reading the current
fence, writing and syncing the temporary file, renaming it, syncing the
parent directory and scheduling completion. Durations are milliseconds.
A stage with no measurement is omitted. The total includes the wait for
the writer to finish. Compare time in `file_sync_ms` and `parent_sync_ms`
with storage latency and compare scheduling delays with CPU pressure.
The warning omits paths, contents and system error text.

For example, during a three-relay filesystem test on one Mac, three
warnings reported 3,186–3,243 ms each. Reading the current file,
creating and syncing its replacement, renaming it and syncing the
directory accounted for 3,179–3,240 ms. Each writer queue measured
under 1 ms. A separate 4 KiB file replacement on the same volume took
2,817 ms at the same time. All three writes eventually succeeded, but
the relay still rejected each late result. If you see that pattern,
check the volume shared by the relays before tuning the Redis pool.
The [online authority](authority.md#diagnose-a-failed-authority-write)
reports its own state writes separately.

The [Redis lease-expiry drill](m7-edge-cases.md#redis-owner-renewal-bounds-m6-c775)
on `e5a52278` showed the same storage pattern. Two membership saves
took 2,555 and 3,008 ms. Timed local file operations accounted for
2,552 and 3,005 ms respectively. The writer queue measured under
1 ms for both. The relay refused both late results. A stale release
could neither change the successor token nor stop the successor’s echo.
These timings do not measure the cost of a Redis command.
Three independent repeats on fresh Redis instances passed with no
slow membership saves. See [M6-C789](tasks.md) for the rerun details.

Pub/Sub events are invalidation hints, followed by authenticated reads and signature checks. Reconcile all active peers at least every five seconds and revalidate before each new request. Redis Pub/Sub can lose messages, so a missed event cannot indefinitely preserve authorization. [Redis Pub/Sub delivery semantics](https://redis.io/docs/latest/develop/pubsub/)

Do not renew trust freshness simply because a Redis read succeeds. The signed expiry remains the upper bound when the registry is stale or maliciously replaying still-valid records. Clock rollback, excessive skew, and an unreadable local checkpoint mark the node unready and stop new dispatch until verified recovery.

## Certificate and key lifecycle

Relay enrollment requires operator authorization and proof of possession of the requested private key. Never make “insert my public key into Redis” a public enrollment API. Bootstrap, issuance, and membership publication are separate, audited operations.

For planned rotation, authorize the next key before use, publish a signed record containing current and next keys, wait for verification convergence, and switch new handshakes to the next certificate. Retire the previous key after a configured overlap, initially ten minutes. Replace existing peer connections before the old key expires; keep at most one outgoing replacement connection per peer during a 30-second drain budget.

**The relay's half of that procedure is implemented (task rows M8-C28, M8-C45..M8-C49): a relay re-keys its private HTTP/3 peer identity without a restart.** Before it, a relay bound one peer certificate for the life of its process, so the rotating relay could not stay Ready through any rotation. Now:

- **One replaceable identity slot** (`tunnel_transport::RotatingPeerIdentity`) backs both the relay's peer listener and its outbound peer client. Replacing it changes what **new** handshakes present in either direction; an established QUIC connection keeps the identity it negotiated. The private key is held in the process's memory only.
- **Stage.** A successor certificate and key are loaded **locally** -- in `serve`, by `SIGHUP` reading `cluster.peer_tls_next_cert_chain` and `cluster.peer_tls_next_private_key`; in an embedded relay, by the host calling `relay.reloadPeerKeys()`, the same step (`ConfiguredPeerRekey::stage`) -- and validated before anything else: the key must match the certificate, the leaf must be a relay peer certificate for the **same node**, must still cover every DNS/IP name the current one serves, and must verify against `peer_tls_client_ca`. The relay prints the successor's public SPKI digest and nothing else. It never writes a key, public or private, to Redis, and it cannot approve its own key: approval is the membership publisher's signed record, exactly as for any other key.
- **Switch.** Once the verified signed record for this node has approved the staged SPKI **continuously** for the convergence hold, the relay binds readiness to that SPKI and installs it for new handshakes as one step on the membership owner task, which never runs the switch while a reconcile pass is in flight (before 2026-11-18 a reconcile gate lock gave the same exclusion). Losing approval restarts the hold; a staged key the record marks revoked is discarded. The hold defaults to `membership_record_lifetime_seconds + max_clock_skew_seconds` (65 s; 61 s before M7-C173): after that, every peer still Ready must hold a record at least as new as the one that first approved the successor, which is the only convergence a relay can establish without reading its peers' state.
- **Overlap.** The predecessor keeps serving the connections it already carries. The relay's own pooled **outbound** connections under the predecessor are not used for new streams: they move to a drain set bounded at four connections (`MAX_ROTATION_DRAINING_CONNECTIONS`), each closed when its streams finish or at the peer drain budget, and each replaced by one connection under the successor. That is how the relay keeps the four-connection rotation budget above: the outbound replacements are bounded at four, and inbound connections under the predecessor are not replaced by this relay at all (M8-C47), so they add none. When the drain set is full a destination keeps using its predecessor connection, which is still approved.
- **Retire.** When the verified record stops approving the predecessor (the publisher withdrew or revoked it) or `cluster.peer_rekey_overlap_seconds` (default 600) elapses, the relay closes every outbound connection left under it -- with QUIC application code `0x4b52` and reason `local identity retired`, and its local streams report `PeerTransportError::LocalIdentityRetired` -- and returns to one identity. A transient unready state is never read as a withdrawal, and never restarts the convergence hold. A retired key cannot be restaged on the same process (the last eight are remembered); rolling back takes a fresh key. **If the overlap elapses while the signed record still approves the predecessor, the relay stops using it but its peers keep trusting it**: the relay logs a warning and counts `overlap_elapsed_while_approved`. The membership publisher must withdraw the predecessor; the relay cannot.

**Readiness is bound to the served key only.** A staged or merely approved successor never satisfies it, so a relay whose *served* key the newest record no longer approves still fails closed exactly as the next paragraph describes. Two limits are recorded rather than hidden: the relay does not GOAWAY-drain **inbound** connections its peers opened under the predecessor, so a stream riding one is torn down when the predecessor is withdrawn and the dialing relay attributes that to the key (M8-C47); and a restarted relay serves whatever `peer_tls_cert_chain` names, so after a rotation the operator must point it at the successor's files before the next restart (M8-C48). The trigger (`SIGHUP`), the hold and the overlap defaults are applied by default pending owner confirmation (2026-09-25); the evidence is `verify-m8-acp-cluster`'s `genuine-peer-key-rotation` case and the `m8_relay_rekey_process` gate, recorded on M8-C24 and M8-C46.

A serving relay replaces its accepted peer pins from a newer signed record without restarting: the pin snapshot published to the peer transport is derived from verifier-filtered current route targets, so a record that approves both keys admits both certificates, and the replacement-only record retires the old pin for the listener and the outbound pool at the same revision. Two consequences are observable and required. A relay whose *own* key the newest record no longer approves fails closed: it withdraws that route from readiness and refuses new work at once, and it surrenders the device ownership it holds and closes those sessions once the condition is confirmed, rather than continuing to serve behind an unapproved certificate (see *Own served key retired* below). And a retired pin is retired in both directions — the relay refuses an inbound handshake presenting it, and refuses to use it when dialing, opening no request stream toward an endpoint that presents it. `m7_deployment_spki_replacement` is the configured two-process gate for this walk. Its replacement phase requires both relays ready, then attaches a fresh device to replacement B and serves an exact public canary through A. The replacement owner must preserve tenant/device/node/incarnation while changing boot/session and increasing epoch, match the connector identity, and remain unchanged with the device generation across the canary. The device must stop cleanly before the next fault phase. These assertions were added after the 2026-10-31 source review found that an earlier documentation claim had no corresponding committed test; M7-C06 records the new evidence separately from that historical claim. [testing.md](testing.md) records the current evidence and bounded convergence tolerances.

With ML-DSA-65, the dialing relay can authenticate the server and close the
connection before the listener has received the last part of the client's
certificate flight. For a retired pin, the dialer records the rejected
public-key fingerprint and the two UDP ports after it closes the connection,
before creating any HTTP/3 stream. The loopback gate matches that new event
to the listener, requires a failed readiness probe and checks that no
request stream arrived. It counts incomplete handshakes separately and
checks the client fingerprint on every completed handshake. A listener
timeout alone proves nothing about pin rejection.

The membership record lifetime remains 60 seconds during the longer key overlap: the publisher must keep issuing fresh authorization. A key's presence in an older valid overlap record is not a reason to extend a connection past its current trust deadline. A *fresh* record that re-approves the same key is: a successful reconcile re-binds each active admission whose node, boot, key, endpoint and server name are unchanged and whose signed boundary did not shrink, and moves its monotonic deadline to the boundary that evidence supports, exactly as a new admission would get (M7-C80). Nothing else extends it -- not a Redis read, a cache hit, a late response or a clock correction. TLS 1.3 resumption tickets must be tied to the accepted node/key/version and invalidated on retirement or revocation. Disable peer resumption in the first profile if the stack cannot enforce that binding.

Revocation publishes a higher-version signed record removing the key or marking it revoked. Every observing node immediately rejects new requests and closes affected peer connections. With a connected registry, the target propagation interval is five seconds. Under lost updates or registry partitions, trust lasts no longer than the previous signed record's remaining 60-second lifetime plus the allowed five-second clock skew (M7-C173); this is a bounded revocation delay, not instantaneous revocation.

Both relays on a pooled HTTP/3 stream enforce the same signed trust deadline, so either side may reset or end the stream before the other side's invalidation dispatcher runs. Each relay attributes the first terminal cause from its own admission edge: a typed trust-expiry invalidation, or the admission's own monotonic deadline having passed before the peer reset or close was observed. Only the peer reset/close family is reclassified; `GOAWAY`, timeouts, limit and authentication failures keep their own classification, and nothing is reclassified before the deadline. The owner records that cause on a bounded, payload-free per-stream terminal latch (identifiers, owner fencing identity, cursors, carrier generation and a closed cause label; at most 32 entries, first transition only) before `STREAM_FORGET` reclaims the logical stream. A handler dropped immediately at the cancellation edge still enqueues that cause through its cleanup guard; the latch never keeps a stream alive, and a missing stream or session is never itself evidence of expiry.

Clean body EOF is classified on the same positive admission evidence in both peer receive directions (M6-C238), after the bounded record decoder finishes successfully. The classifier reads the admission state at that point: a typed trust-expiry reason or its own passed monotonic deadline yields membership expiry; an earlier explicit different reason takes precedence, and a live or absent admission keeps ordinary EOF. A partial record keeps its typed truncation error and releases its reservation before this classification can run. EOF itself does not establish why the remote side ended the stream, and this receive-only rule does not reclassify successfully decoded records, sends or finishes.

Already executing device actions can outlive transport closure and follow adapter cancellation/outcome rules. A key compromise triggers operator review of affected grants and operation audit records. Removing a Redis key alone is not sufficient revocation because caches and signed records may remain valid.

Root or membership-signer rotation requires an operator-installed overlapping trust bundle and a new verified checkpoint, followed by old-root removal. A root downloaded only from Redis cannot replace a pinned root. Restoring a backup must not reset a locally observed version or deployment incarnation.

## Device CLI mTLS is a separate contract

Both direct control and data handshakes require the CLI's device client certificate. Server certificate verification also remains mandatory. Consumer SDK requests use consumer credentials and grants; they do not need the device's private key. The private relay HTTP/3 certificate cannot authenticate as a device or an SDK consumer.

The first networking implementation can import operator-issued device credentials from an existing PKI and register their public identity in the catalog. It must still verify both WSS handshakes and revocation. The interactive enrollment flow below is planned product behavior; do not create a new custom CA implementation merely to complete the echo fixture.

Device enrollment starts through a distinct server-authenticated HTTPS bootstrap endpoint with an authenticated user's single-use, short-lived enrollment authorization. The CLI creates its private key locally and submits a CSR proving possession; the issuer binds the certificate to the catalog's tenant/device identity and device role. An unenrolled machine cannot already present its future device certificate, so this bootstrap exception is explicit and cannot open tunnels or invoke adapters.

Renewal requires a currently valid device certificate, fresh proof of possession, and a non-revoked device catalog record. Bind any new key to the same durable identity through an explicit rotation operation. Expired or revoked devices repeat the authorized enrollment/recovery workflow; no insecure fallback or automatically trusted replacement key. Certificate validity, serial, key version, and grant revocation are checked independently.

The device catalog, certificate registry, and grant versions are durable authorization state. Redis relay membership does not authorize devices. Revocation invalidates control ownership and all data tickets/streams; apply the five-second authorization snapshot ceiling above rather than depending only on a Pub/Sub event. Test the measured device authorization freshness limit alongside enrollment implementation.

The data attachment ticket additionally binds the validated device SPKI digest, tenant/device, owner token, data generation, audience, one-use nonce, and expiry. A device with a different valid certificate cannot consume it. Existing sessions freeze their authenticated key binding: key renewal requiring a changed SPKI starts a new control session and invalidates previous attachments after the documented handover.

Terminate device mTLS in the Rust device listener in the initial deployment. A public load balancer passes TLS through to that listener. The [CloudFront WebSocket profile](cloudfront.md) terminates viewer TLS at CloudFront. Each receiving relay authenticates the pinned origin key and independently verifies the viewer certificate before each upgrade. Ordinary forwarded headers carry no authority. Separate hostnames/listeners may be needed for ordinary consumer HTTPS and mandatory device mTLS.

Remove stopped relays from the device load balancer's target set. A fresh
session needs two successful connections, one for control and one for
data. They can use different live relays. A session with a surviving
control connection can replace just its data connection. Check both
paths when testing failover. A ready survivor alone cannot restore
service if the load balancer still sends one socket of every new pair
to a stopped listener. Keep the relay's peer checks in place while it
confirms a failed peer is absent.

### Embedded profile: TLS ends before the relay

[embedding.md](embedding.md) describes the reviewed profile for external TLS termination: the relay runs inside a Node web server, opens no public listener, and receives device sockets as plain WebSocket upgrades from a proxy. No client certificate reaches it and no forwarded certificate header is ever read. Each device socket instead proves possession of the device key in protocol ([protocol.md](protocol.md#key-proof-in-protocol)): the relay issues a fresh challenge and verifies a signature over a transcript that binds the relay hostname from its own configuration, the socket role, the protocol major and the attachment ticket. The verified identity then enters exactly the registration, ticket, ownership and revocation path the mTLS listener uses. The profile is off unless `[embedded]` enables it, and the mTLS listener path is unchanged.

Every embedded instance is a full cluster member with its own relay identity, signed membership record, checkpoint authority access, Redis over TLS and private HTTP/3 peer listener. Three consequences were observed in the local harness (task row E1-10) and apply to any cluster, embedded or not:

- **Restart fence (M7-C261).** By default a restart requires a newer publication to advance the persisted fence. With the opt-in Cargo feature `tunnel-relay/rolling-update`, the following rules apply. A relay keeps the highest membership versions it accepted, and beside them, in `<state file>.records`, the SHA-256 of the signed record that each version stood for. A relay that starts again takes a record of an accepted version only when it is that same record, byte for byte; it checks the signature, the validity, the node and the checkpoint as for any other. Another record of the same version is refused as a conflict, and an older one as a rollback. The digests decide nothing else. When that file is missing, damaged, written for another relay, readable by others or of another version than the fence, the version alone decides: every record of that version is refused, and the relay becomes ready only after the authority's next publication (20 seconds at most by default). That is what every restart did before, and what the first start after an update from an older release still does. The fences are written first and the digests after them, each as a whole file, so a relay killed in between finds digests of an older version and waits. The digests are written beside the relay's work, so a slow disk holds up no fence for them, and a failure to write them is logged as a warning once. When the first digest write is interrupted after linking the file, the relay accepts a second name only with the original temporary name and a private, durable publication record matching both the name and the file identity. A UUID-shaped alias alone cannot authorize replacing or retiring a shared file. Fences that are created anew start without the digests of earlier ones. Whoever can write into the state directory can at most choose between two records of one version that the authority itself signed. An embedding host must still retry the start; a bootstrap failure is logged as a warning and is not terminal.
- **A start that is refused leaves the node departed (M7-C262, only with `rolling-update`).** A relay that stops in order leaves a departure marker, and its peers go on without it at once. The next start deletes the marker as its last step before its peer listener accepts, after everything that can refuse the start: its membership, its ports, its device listener. Before, it did so first, and a relay that the restart fence refused a few times took the marker away while it was still gone: its peers then waited for confirmations and were unready for five seconds, all of them at once. A peer that this relay has heard before, and whose beacon now names another process, is asked once more, for two seconds at most, before it counts as unreachable. A peer that stays silent without a new process costs no second question.
- **A confirmed absence removes a peer from the readiness calculation (E1-14).** When a probe finds a peer unreachable, the relay checks its [liveness beacon](#relay-liveness-beacon-and-the-absent-peer-excuse). Two consecutive refresh passes confirming a missing beacon excuse the peer. A running peer that keeps renewing its beacon cannot be excused this way. An excused member stays in the inventory. Its devices cannot be reached through it until it returns and a probe succeeds.
- **A relay can keep serving when a peer stops answering (M7-C225, M7-C243).** By default, `cluster.tolerated_unreachable_peers` is 31. A relay can tolerate up to this many missing peers after probing, provided it can reach at least as many peers as it misses. In a three-relay group, the two that can reach each other keep serving. The isolated relay becomes unready. If only one other peer remains after confirmed absences, losing that peer alone does not stop service. Other readiness checks still apply. A request for a missing peer’s device fails immediately with `PEER_UNAVAILABLE` and `not_dispatched`. A peer whose link has no stream left counts as present while that observation is fresh. Requests for that peer receive a retry hint until a probe finds room. At startup a relay still tries every peer. When a peer is added or changes address or key, requests for it are refused until a probe succeeds. If a relay rapidly loses both other peers in a group of three, it stops admitting work until enough peers return or are confirmed absent. The loss of a route leaves ownership unchanged. Devices can attach elsewhere when their leases expire, typically 25 to 30 seconds after a crash. Set the tolerance to **0** for strict readiness, where even one unreachable required peer makes a relay unready until it recovers or is excused. See [relay link faults](relay-link-faults.md#what-stopping-the-whole-group-protected).
- **Rolling additions in an embedded cluster (opt-in).** With `EmbeddedRedisClusterBuilder::with_peer_join_grace()`, a relay with fresh, usable routes to every existing peer can keep serving while a new pool starts. The first addition starts one 12-second window for the group. The relay refuses routes to new peers until they answer. Losing an established peer, removing a route or changing a pin that invalidates a proof restores the normal readiness rules. Startup, strict readiness, local capacity and ownership checks still apply.
- **Brief peer loss (M7-C263 and M7-C264, opt-in).** With `tunnel-relay/rolling-update`, a relay that tolerates missing peers allows 1.5 seconds for the first probe of a pending route. Strict admission and normal refresh passes retain the five-second timeout. A valid caller can wait for a recently lost route if a peer answered within the previous 12 seconds. Entry checks the bearer before taking a waiting place and authenticates it again on admission. The entry wait and subsequent owner-movement wait share a single two-second deadline starting with the first wait or, if entry was ready, the first OPEN attempt. Time spent on admission consumes that budget. A bodyless GET or HEAD reopened once after the exit explicitly rejected an expired offer keeps the original recovery deadline. The existing queue, admission, group-selection and exchange deadlines still apply separately. At most 512 of 1,024 movement places can go to broken routes. The relay returns its general permit during that wait and leaves the request body unread. A prior owner that has left triggers a fresh owner lookup. After recovery the relay checks readiness, authorization and the owner again. A stopped relay cancels those waits. The additional broken-route wait only accepts a refusal before dialing. An ambiguous outcome is never replayed.
- **A relay that was cut off for a moment comes back within about a second (M7-C244).** A relay tries a route that failed again after 0.1 seconds and then about once a second, instead of with the next refresh pass, up to five seconds later, and beside a silent connection it makes a new one ([relay-link-faults.md](relay-link-faults.md), M7-C242). A try that fails records nothing, so a relay that is really gone is declared absent as slowly as before. Links that were only cut answer within about a third of a second (M7-C237). A device whose data socket was lost to the cut may come back through a relay that cannot reach its owner either. That relay holds the new socket until the owner answers, for eight seconds at most, instead of closing it: owner and device would start another only ten seconds after the first.
- **Several links to each peer (M7-C223, off by default).** Each peer has one connection with 128 request streams, and a relay has room for 16. Every device whose data socket arrived at another relay than its session holds one of those streams. So a cluster of more than 17 relays never becomes ready, and with a load balancer that picks at random three relays carry about 1,300 devices. Set `cluster.peer_links` (16 to 512) to the most connections that a relay may open to all its peers together, and take from them. A second one opens when the first has 120 streams. Every connection keeps the bounds it began with: 128 streams, 256 KiB unread for a stream, 8 MiB for the connection. The readiness probe always goes over the first, which has streams left for it. What it finds there says whether the peer is there, not whether another link has room, and trouble on another link counts for nothing while the first one answers. An eighth of the links is kept for the first one to a peer and for one that replaces a closed one. When none is left, a request is refused at once. A relay takes as many connections as it may open, and there too the last eighth is only for the first one from each other relay: an address that already has one is refused at the handshake, and the relay there answers for want of room. The records of all links, sent and received, take at most 256 MiB of the relay's memory. That is not all that the links can take: below the records, QUIC may hold 8 MiB that peers sent and nobody read for each connection, and 8 MiB that this relay sent and peers did not acknowledge. With 96 connections each way that adds up to 1.5 GiB of each, if every peer stalls at once. The 8 MiB hold from the first byte only once the handshake announces them; until then a new connection starts with QUIC's own larger default. Every relay of a cluster needs the same value, about `devices of the cluster / 400`: 96 for 40,000 devices on three relays, with one relay lost. A device that keeps its two sockets on one relay, as over HTTP/3, takes no stream here. When this relay's own key is replaced, the links move to the new one a sixteenth at a time, also those that are full, each closed after `peer_drain_timeout_seconds`: that takes about 7 minutes of the 10 that both keys are good, with any number of links. The relay that accepts them can't tell a replacement from one link more, so it lets a peer have as many again beyond its share and keeps another sixteenth for the first links of other relays. The links that peers opened to this relay are not moved (M8-C47). They close together when the old key is withdrawn, and with many links that is up to a third of the cluster's devices at once.
- **Data sockets need their own keepalive behind a proxy.** The relay sends a WebSocket Ping on every data socket at the control ping interval (10 seconds), so an idle data socket outlives a proxy idle timeout. It sets no idle deadline on the data socket. When the data socket lands on a host that does not own the session (the common case here, because the load balancer places a device's two sockets independently), the Ping and its Pong stop at that ingress host and never cross the peer mesh. The ingress therefore also sends an empty `Keepalive` peer record on the forwarded data stream, and the owner answers each one with one of its own (see [Bounded resources](#bounded-resources-cancellation-and-operability)). Without that exchange the owner's read of an idle forwarded data stream reached the peer idle timeout and the device had to re-attach its data socket about once a minute.

## Peer topology and HTTP/3 listener

Forwarded device control has separate device-path and peer-path heartbeats
(M6-C68/M6-C229). The ingress sends WebSocket Pings every 10 seconds and expires
30 seconds without device input, cancelling both peer halves to release the
remote owner. WebSocket Pongs terminate at the ingress. To keep a healthy quiet
H3 control stream active, the owner sends the existing protocol `PING` at
`min(10 seconds, peer_idle_timeout / 3)` and the device's protocol `PONG` traverses
the hop. The owner uses one absolute receive deadline, renewed only by inbound
records; neither its ticker nor outbound traffic resets it. Peer admission,
signed-trust expiry, device authorization and owner fencing still apply.

An accepted peer request owns its ongoing-request cleanup entry before header
resolution starts. Planned cancellation, header-read timeout, and capacity
refusal before dispatch reset that request with `H3_REQUEST_REJECTED`, including
when resolution is never polled or is cancelled while headers are incomplete.
They must not finish an empty response or poison an admitted sibling. Dropping
an unresolved request releases its cleanup entry so GOAWAY can complete; normal
resolution transfers that ownership to the stream. Malformed HTTP/3 frames keep
their existing connection-level protocol errors (M6-C246).

Use bounded on-demand direct connections. Relay A opens one outgoing HTTP/3 connection to relay B when A needs to forward work; B may separately open one outgoing connection to A. Reuse each outgoing connection for many HTTP requests, and retire idle connections after 60 seconds. Limit simultaneous connection attempts per destination to one and aggregate attempts globally. Back off with jitter after failures.

At 32 nodes, the steady-state ceiling is 31 outgoing plus 31 incoming peer connections per node. Permit at most four additional key-rotation replacement connections per node across both directions, each subject to the 30-second drain budget; additional work returns overload before allocating payload queues. A fully connected deployment is the maximum observed topology, not a requirement to eagerly dial every peer at startup. There is no gossip routing or transitive trust.

With the default transport, peer deployment requires private UDP reachability to each signed endpoint, initially configurable port 8443, QUIC connection-ID compatible network routing, and suitable stateful firewall/idle timeouts. Public device WSS continues to use TCP. The peer listener negotiates HTTP/3 with ALPN `h3` and TLS 1.3. QUIC uses TLS for authentication and key establishment; do not substitute a custom encryption layer. [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)

Every physical write of a peer record is bounded by one absolute deadline created before the record's first chunk, from the record's own stream budget (five seconds) and, where the stream carries an admission context, the earlier of that budget and the admission's signed trust boundary. The deadline is never recomputed per chunk, so a peer that accepts one chunk at a time cannot extend a write, and a record's cost does not grow with its chunk count. An elapsed deadline resets the send stream and returns a typed timeout, so the owning pump terminates and can be joined rather than being left half open for the connection idle timeout to collect. Queue acceptance is never reported as delivery.

The peer endpoint **and the server name** presented on a peer connection come only from the verified membership record; neither is ever taken from consumer input. The peer listener records the server name each calling relay actually presented, as a bounded, payload-free per-connection diagnostic, so that invariant is observable at the listener rather than inferred.

Disable 0-RTT for all peer requests and device operations. Early application data has replay considerations, and even apparently read-only peer routes can allocate sessions or consume tickets. Admission starts only after handshake authentication completes. [TLS 1.3 early-data security](https://www.rfc-editor.org/rfc/rfc8446.html#section-8)

**Other HTTP versions (M7-C227).** `cluster.peer_transport` chooses what a relay reaches the others over: `http3` (the default), `http2`, `http1`, `http2-plain` or `http1-plain`. `cluster.peer_accept` lists what it takes from them, and is that same one when absent. The rules:

- **No automatic fallback.** A relay dials only its `peer_transport`. A peer that does not accept it is a deployment failure, visible in readiness, and the relay logs which transport failed and how. A network that blocks one therefore cannot push relays onto another.
- **The relays' mutual TLS always runs end to end.** The two `-plain` ones leave the outer HTTP unencrypted, for a platform or proxy that must read it, and carry the same TLS 1.3 connection with the same certificates inside it. Identity, pins, membership, revocation, the one-hop rule and every internal route are the same on all five. The outside is not trusted for anything. The network can see that two relays talk, when and how much, as it can with the others.
- **Same port number.** TCP carriers listen at the TCP port of the signed `peer_endpoint`, so a membership record needs no new field.
- **Changing a running cluster** takes two steps, since there is no negotiation: add the new transport to `peer_accept` on every relay, then change `peer_transport` on each.

The pinned process-level transport fixture in
[`mesh-qualification.md`](mesh-qualification.md#pinned-peer-wire-compatibility)
checks selected carrier behavior between independently built test endpoints.
It does not negotiate internal protocol features, transfer Redis ownership, or
change the current requirement to upgrade a relay cluster as a unit.

How they compare, what each deployment needs and what is not covered are in [relay-mesh-http.md](relay-mesh-http.md). The public consumer API does not require browser HTTP/3 or WebSocket-over-HTTP/3 support.

## Internal request contract

HTTP/3 requests use reliable QUIC streams. Request and response bodies carry bounded, full-duplex framed bytes, with the receiver permitted to send response headers before the request body finishes. One long-lived forwarded public socket or consumer stream uses one HTTP request stream. This requires a real bidirectional streaming compatibility test before selecting the Rust HTTP/3 integration. HTTP/3 DATAGRAM extensions are not needed. [HTTP/3 message and stream mapping](https://www.rfc-editor.org/rfc/rfc9114.html)

| Private route | Purpose |
| --- | --- |
| `GET /internal/v1/health` | [Authenticated reachability probe](../crates/tunnel-cluster-runtime/src/peer_runtime.rs#L562). Success currently has an empty body. |
| `POST /internal/v1/device/control` | Forward an authenticated control socket to its selected owner. |
| `POST /internal/v1/device/data` | Forward one ticket-bound active or candidate data WebSocket. |
| `POST /internal/v1/streams` | Forward echo, HTTP services and [9P sessions](crate-data-flow.md#9p-forwarding) to the owner. |
| `POST /internal/v1/operations/status` | Reserved for scoped outcome lookup. The [current handler](../crates/tunnel-relay-engine/src/http.rs#L4012) returns an empty `200`. It cannot confirm the outcome of a dispatched operation. |

All private requests use envelope schema version 2. The bounded caller
context on `ConsumerStreams` contains the provider-verified actor, optional delegated user,
effective permissions and expiry, bound to the exact owner token. It contains
no public bearer or user-context credential. The owner checks both its
`PeerForwarded` policy and the original public route policy, then repeats the
current identity-to-membership, tenant, scope, grant and owner checks before
allocating the stream. A mismatched or expired context fails before the owner
reads consumer bytes. Version 1 consumer envelopes carried a raw bearer.
The schema check applies to all internal routes. Drain and update the peer
group together, including device-only ingress relays. The public device
protocol is unchanged.

For `fs:connect`, the envelope carries the ASCII bytes `9P/1` followed by the
unsigned 64-bit grant revision in network byte order. The owner must return
`200` and exactly one `x-agent-tunnel-stream-profile: 9P/1` header. The ingress
rechecks the grant and complete owner token before it returns `101`. The
private profile header never comes from the client. Upgrade the cluster as
a unit. An old owner cannot acknowledge this profile, so admission fails
before any 9P request crosses the peer link.

A forwarded HTTP stream can carry [compressed bodies](protocol.md#compressed-http-bodies-m6-c867)
only when both relays agree. The ingress asks with the private header
`x-agent-tunnel-body-zstd: v1`. The owner checks its own catalog record and
device session, and answers `200` with the same header when it adds the marker
to OPEN. The request's head does not wait for that answer. A body that could be
compressed sends at most 16 KiB plain before it, and the rest once the answer
is there. The ingress takes compressed response records only after the owner
has agreed. The owner checks record
headers and original sizes and forwards the record bytes unchanged; it never
expands them. A missing answer means plain bodies, which is what an older relay
on either side gives, so this header needs no lockstep upgrade. An unknown or
repeated value counts as missing and logs a warning. The header never comes
from the client.

The ingress also says what a forwarded proxy request will be, with the private
header `x-agent-tunnel-http-opening`: `read` for a GET or HEAD whose body has
already ended, or `post=` and the declared length in bytes. With `websocket` the
owner only starts it with the [smaller window](public-services.md) that a
WebSocket gets. For the other two the owner can then
open the request on the exit's [offer](protocol.md#reserved-http-openings), as
it does for its own callers, and the permission check needs no second trip to
the exit. The header grants nothing. The owner still checks the caller, the
grant and the ownership first, and the exit still checks the confirmation, the
real method and the whole body before its handler runs, so a wrong value ends
in a refusal. An older relay ignores the header, and a repeated or unknown
value counts as missing. Both give the ordinary opening. The header never
comes from the client.

With such a read the ingress also sends `x-agent-tunnel-http-reopen: v1` when
`http_open_reservations` is on. The owner may then tell it that the exit
refused the call because the offer had ended, with hop refusal code 3. The
ingress opens the call once more without an offer. It got nothing from the
exit before that, and it reads the token, the grant and the owner again.
Without the header, as from an older ingress, the owner says
`DEVICE_REJECTED`. An older owner always does.

These are transport bridge routes, not arbitrary HTTP proxies. The request envelope has a version, request ID, source node/boot identity, destination owner token, tenant/device/service scope, principal and grant version, deadline, remaining hop count, and adapter metadata. Derive source identity from mTLS and compare it to the envelope. Reject a requested destination different from this authenticated owner.

The ingress verifies the original credential. Peer mTLS authenticates the
forwarding relay. The owner checks the [verified caller](caller-auth.md#remote-owners-and-credential-handling)
against its own route policy and current catalog, including the exact tenant,
device, service, operation, grant and local owner state. A new caller provider
must use the same bounded context. Never put bearer or delegation credentials
in peer metadata, diagnostic records or the device protocol. The HTTP bridge
accepts separate [application authorization](http-proxy.md) only through the
service's explicit forwarding contract.

When public device mTLS terminates at an ingress different from the owner, forward an integrity-protected `DeviceAuthenticationContext` bound to that specific peer request: validated certificate identity, serial, SPKI digest, validity, ingress node, destination owner, and short expiry. The owner checks catalog authorization and ticket/key matching again. This delegates TLS identity verification to an authorized relay; it does not claim that the device's TLS handshake reached the owner end to end.

Before upgrade/admission, the ingress checks auth, quotas, and the owner route. Internally frame complete WebSocket messages with the fixed eight-byte prefix defined under resource limits below; preserve text/binary distinctions and close semantics. The complete forwarded binary WebSocket ceiling is 65,600 bytes, including the tunnel's 64-byte header and its 65,536-byte payload. This differs from the 65,536-byte limit for ordinary consumer byte chunks. Do not tunnel an unbounded raw HTTP header block. One successful admission response is followed by streaming frames and one terminal outcome; an HTTP 200 is not completion of an adapter operation.

**Group members moving between relays.** With `rolling-update` and
`exit_group_move`, a call that did not queue for an exit slot first looks
for a free sibling after a proven, pre-dispatch movement refusal. The
[non-dispatch rules](exit-groups-lost-relay.md) also cover a request that
went with its envelope. A call naming a single device stays with it.

**A request for a device that changes relay (M7-C238).** An ingress remembers for at most five seconds that a device is connected to it. Before it uses that memory for a new consumer request it asks its own actor whether the session is still open, and reads the owner again if it is not. A device that leaves one relay is usually at another a third of a second later, so an HTTP forward for it waits. It waits until two seconds after its own first try, however many owners it meets, and until two seconds after this ingress first saw the device gone, whichever is sooner. A call that had waited for a slot does the same. The waiting calls for one device share one look at the owner, at most every 200 ms and about 12 in all, which ends with the last of them. They keep the device's own slots but no relay-wide permit, so devices on their way take no place from others; at most 1,024 calls of a relay wait in this way, and afterwards they leave the last quarter of the permits to new calls. The grant, the service and the owner are read again before each further try. Calls for a device that this ingress did not know, or that has been gone for longer, are answered at once as before; it knows the last 16,384 devices it had calls for. A further try follows only a refusal that proves that nothing was sent. A call that its old owner had taken when the device left (that owner needs about a tenth of a second to let it go) may have run, so it ends with an error and is never sent again.

Each authenticated device control or data handshake reads current ownership
from the catalog, including at an ingress that recently owned the device.
A replacement control socket can obtain a ticket on a different owner while
the former owner still has a cached local route. That cached route cannot
decide where to attach the new data socket. The fresh lookup retains the
generation fence and the same signed peer binding checks. Consumer route
caching is unchanged. See [E1-94](m7-edge-cases.md#device-attachment-after-owner-change-e1-94).

**What a forwarded HTTP request reads and waits for (MPATH-01, MPATH-02).** The entry relay reads the consumer, the visible device, the grant and, for a grant that permits the operation, the owner in one Redis script. The owner relay makes the same read for itself and trusts nothing that the entry relay read. The device challenge is a third read. A credential, scope or grant that is refused brings no owner back, and the owner relay then reads the ownership by itself, so a request for a device that has moved is answered `OWNER_CHANGED` whatever its credential is. A catalog that fails that read is not read again: the request is refused at once, as retryable.

The entry relay sends the request right behind its envelope instead of waiting a round trip for the owner's admission. The owner reads none of it before it has admitted the request, so no byte reaches a device before the owner's checks. Each request may send 16 KiB before that answer. Beyond that, up to the hop's window, all unanswered requests to one relay share 1 MiB, and one that finds it used up waits for its answer. So a full connection of unanswered requests still leaves the admitted ones a quarter of the relay pair's allowance. The owner's refusal is still the consumer's answer. A refusal that says that the device is on its way to another relay (M7-C238) is the exception: the owner read nothing, so the entry relay takes the request back and sends it again as described there. It keeps what it has taken from the consumer's body for that until the owner answers, at most about the hop's window. This trusts a relay of the group to say that it has not processed a request only when that is true. When no answer comes, the outcome is `unknown`, the entry relay records the exchange, and the request is never sent again. One kind of request waits for the admission as before: a call that waited for a slot on a full exit, because it may move to another exit. A body that could be compressed stops at 16 KiB, because the owner's answer decides that. A relay without this change works at either end.

The routing hop budget is exactly one. A peer receiving a request for a different owner returns `OWNER_CHANGED` with bounded authenticated routing metadata to the ingress; it never forwards onward. It answers on the request's own stream (a `503` with the `owner_changed` admission marker, `not_dispatched`, retryable) before reading any body, and the ingress drops its cached route for that device. The consumer gets the public vocabulary's retryable `503 PEER_UNAVAILABLE` with `not_dispatched` and the message "the device's owner relay changed" (task row M7-C110). Consumers never receive `OWNER_CHANGED`. The owner records its refusal with the fault cause `membership`, and only the ingress records `owner_changed`. The owner's other refusals before admission are answered on their own stream in the same way: an expired lease, or an owner, device, grant or consumer catalog read that failed, as owner-not-ready (retryable `PEER_UNAVAILABLE`); a rejected consumer credential (`401`), an invalid envelope, an inactive device credential or a missing grant (`403`) as a non-success status marked `not_dispatched`. An owner that returned without response headers let the transport finish the stream bare. The ingress's HTTP/3 client raised that as a connection error, which took down every other request multiplexed on the same peer connection. The relay never reselects an owner for a request, whether that request was admitted or not and whatever its method: one owner lookup produces one admission attempt, and an owner-admission failure ends the request with its typed outcome (`OWNER_CHANGED`, `PEER_UNAVAILABLE`, `PEER_UNTRUSTED` and so on) plus its execution certainty. This is deliberately stricter than the failure-policy allowance for one bounded safe-method reselection; no automatic reselection path exists in the relay, so nothing has to prove a request was safe to repeat. The only bridge across an owner change is a **consumer-driven** retry of a request whose outcome was `not_dispatched`: the consumer issues a fresh request, which performs a fresh authoritative owner lookup. After payload dispatch or an ambiguous admission response, neither the relay nor a reconnecting consumer can silently reopen a side-effecting operation.

A consumer names a service either by identifier or by service-type label. One shared resolver decides that mapping for every path that resolves a service: the public echo route, the public stream upgrade and the owner-side peer ingress. An identifier resolves only to that exact active echo service. A label resolves only when exactly one active service on the device carries that type; a label matching several active services is the explicit typed `409 SERVICE_AMBIGUOUS` / `not_dispatched` outcome before owner selection and before any request body is read, even when every candidate would be authorized. The listing routes resolve nothing and stay live, so a consumer can see both candidates and address one by identifier. The peer envelope carries only a resolved identifier, and the owner re-runs the same resolver on it, so a duplicate label cannot reach dispatch through any relay.

## Stream identity, ordering, and scheduled rotation

Each logical stream has a unique identity scoped to its device connection/session, plus an independent sequence in each direction. A physical WebSocket, QUIC connection, or HTTP/3 request-stream number is an attachment identity; none replaces the logical stream identity. Persist logical identity and sequence state in the retained owner/device actors through scheduled data-socket rotation. Do not infer a global order across independent streams.

Ingress forwarding preserves complete tunnel frames and their per-stream sequence fields. QUIC's ordered delivery applies only within one QUIC stream; it does not order arrivals across old/replacement data sockets, different peer connections, or consumer streams. The owner and connector apply the tunnel's per-stream sequencing, duplicate suppression, and credit accounting before adapter delivery.

Scheduled data rotation stays under the same owner and follows [protocol.md](protocol.md): prepare the replacement, quiesce each direction at an explicit per-stream watermark, drain and acknowledge old-socket work, commit handover, and retire the old socket within the configured overlap deadline. An ingress queue or peer-stream acknowledgment is not the required adapter-facing transport drain acknowledgment. Instrument which peer queue or stream watermark is preventing drain.

### Scheduled data rotation and the admission hold

**The owner, not the ingress, decides what a new request sees during a rotation freeze** (task row M3-15). Only the owner knows its session's rotation phase. So the owner holds a new request that lands between QUIESCE and COMMIT and admits it after the commit. The ingress just waits for the owner's response head, as it would for any admission. If the freeze outlasts the hold, the owner refuses with the private peer admission marker `rotation_freeze`, which the ingress turns into the consumer's `503 ROTATION_FREEZE` `not_dispatched`. The owner-not-ready fault states keep the `owner_not_ready` marker and the consumer's `503 PEER_UNAVAILABLE`. A proxy call that had [waited for a full exit](http-proxy.md#when-an-exit-is-full) tries again after either marker, until the deadline of that wait. Each try reads the grant and the owner again and has its own request ID. See [protocol.md, "Quiesce admission"](protocol.md#scheduled-handover-prepare-fence-drain-commit-retire).

A forwarded request always uses the ordinary hold on the owner. Only
a caller admitted to the HTTP proxy on that owner can use the larger
[negotiated hold](http-forwarding.md#long-distance-http-profiles).
A group tries a ready member with an available permit before a local
member offering that hold. No body or stream OPEN crosses the tunnel
until the request is admitted.

**This requires every relay in a cluster to run the same version, with identical `operation_timeout` and `cluster.peer_idle_timeout_seconds`.** There is no version negotiation for it, deliberately:

- **Version.** An ingress older than M3-15 does not know the `rotation_freeze` marker. It treats the owner's answer as an unexpected `503` and gives the consumer `503 PEER_UNAVAILABLE` with `execution: unknown`. That is a worse answer than before M3-15, not merely an older one: the request was certainly not dispatched, yet the consumer is told the outcome is unknown. Rolling and mixed-version upgrades are already unsupported in this alpha ([operator.md](operator.md)); this is one more reason.
- **Timeouts.** The owner bounds the hold by half of its own operation timeout and half of its own peer idle timeout, because the ingress waits for a forwarded request's admission under those two deadlines. The owner cannot see the ingress's values. An ingress configured with a shorter one can give up on a held request first and answer the consumer with an unknown or interrupted outcome for a request that was never dispatched. The hold is at most 1.5 s, so this needs an ingress operation timeout or peer idle timeout under 3 s; both default to far more (30 s and 60 s).

Nothing enforces the second requirement at startup. The signed membership record is the only thing every relay reads about its peers. It is issued by the external membership publisher under a versioned canonical encoding, so carrying relay timeouts in it would change the signed schema and the publisher, which is not a cheap check. The durable fix is to carry the ingress's remaining admission deadline in the forwarded peer request and have the owner bound the hold by it. That work is filed as task row M3-37.

The retained M2 carrier-recovery path is narrower than owner or session reconnect. While the authenticated control socket and the same owner/connector actors remain live, it closes failed data carriers, keeps their connection IDs in the retained fence/history, and admits fresh generations under one immutable episode deadline. The first recovery attempt is immediate after its closure barrier; later attempts use the shared 100 ms and 200 ms gaps, with no more than three physical attempts. When the owner's private peer path is cut, a candidate dialled through a non-owner ingress is refused at that ingress and never reaches the owner; the owner replaces such an unattached candidate after one window of `recovery_timeout / 3` (10 s by default) measured from the `ROTATE_PREPARE` it sent for that attempt, never while that candidate's ticket is mid-consume, and provided another attempt fits inside the same episode deadline, instead of closing the session at that attempt's deadline (E1-33). A cut held past the whole episode still ends the session, after three attempts, with the connector's retryable exit. Each `RECOVERY_CLOSED` roster is the newly released per-attempt delta after the preceding authenticated closure pair, so historical IDs are not repeated on the wire even though they remain fenced.

Owner change is a different event: fresh ownership fencing and fresh sessions, with interruption/unknown outcomes as appropriate. Control-socket replacement, connector or relay process restart, owner migration, and recovery after retained-state expiry are also fresh-session boundaries; this in-session carrier path does not implement them. Do not claim that scheduled WebSocket drain or carrier recovery proves live migration of filesystem fids, ACP subprocesses, replay buffers, or other owner state to a new relay. Future migration would require an explicit adapter and ownership protocol.

### Idle identity confirmation

A background `resolve_device` lookup that gets no answer can set a
settled, empty session to `RecheckingIdentity`. No answer is a reply that
comes too late, a connection that is refused or lost, or a Redis that
still loads its data (`LOADING`); any other failure ends the session
(M6-C905). The round's lease renewal may have succeeded, may not have been
sent for one of the same reasons, or may have lost its answer: the owner
read below then tells which lease it left. Both current
sockets must be live. No stream, opening request, recovery, rotation
under way, pending writer or owner fence may require service during the
check. A scheduled rotation that falls due meanwhile, or was put off
before, starts after it.
The current credential and the safe part of the confirmed owner
lease must cover the entire check. The actor blocks echo, stream and
HTTP admission, group selection, attachment and rotation for this
session. A request already addressed to it can fail before dispatch.

The maintenance slot is free again by then. One script reads the device
and its owner for up to 64 held sessions, all over one connection. While
Redis is silent one such group asks for all of them, those whose hold ends
first, each time for two seconds at most. Its first answer lets the others
follow, eight groups at a time, so that a relay's 20,000 are confirmed well
before their leases end, also with a Redis some milliseconds away. The
actor checks the full session key and the deadline of the hold again on
receipt, each session by itself. A timely answer must
confirm the original credential, its validity duration, active device
and identity, owner user, device version, epoch and exact owner token.
Redis projects both credential timestamps onto the reader’s clock on
each lookup. The new projection must be valid now with more than two
seconds remaining. The timestamps can differ between reads.
The returned lease must still be outside the safety margin. The local
lease can only shorten. Traffic still requires normal per-request
authorization. A failed confirmation ends the session, and a late
result cannot unblock a successor.

A session with open streams is held in the same way (M6-C906), with one
rule more. While Redis is silent or the session is held, the relay ends each
stream 0.5 s after its permission ran out. One that never had a permission
ends as soon as the session is held, or after as long as a permission lasts
if the session can't be held. The caller gets the reset reason that lets it
ask again, on the same session. So a device that only this relay can't check keeps an
open stream for at most about 3 s after its last permission was given, or
6 s with the longest `challenge_interval` (5 s). Redis counts as silent
when the last answer about the [device change
number](#the-device-change-number-m6-c900) was asked for more than 1.25 s
ago; a catalog without that number holds no session with streams. A unary
echo needs no permission for its answer, so a session with one is not held.

Some sessions can't be held just then, mostly because their data connection is
being replaced. Such a session goes on, and each tick asks for its device
again while its lease lasts, under the same rule for streams: without a change
number, one with streams ends. One with a unary echo, in a recovery or in an
owner change ends with the first check that gets no answer, as before. No
scheduled rotation starts while Redis is silent. If Redis gives no answer
about the ticket of one that had started, only that attempt ends, which the
connector has not heard of, and the data connection in use stays. At 20,000
exits 67 rotations start each second, so a gap always meets some.

Only an identity read gets this extra check. It never repeats a renewal
or replays an application request. A lost renewal reply uses the
separate owner reconciliation path below.

No session outlives its lease, whatever is under way for it: 30 s after the
last renewal that Redis confirmed, counted from when it was asked for, the next
tick ends the session, and no renewal starts from then on. A device revoked
while its relay hears nothing from Redis can stay connected that long, with no
new request let through and its open streams ended with their permission.

## Atomic leases and device fencing

Each ownership script reads records for the device, its credentials and
the catalog authority. These keys must share one atomic boundary. The
standalone profile uses one primary. The [Redis Cluster profile](redis-cluster.md)
puts the entire configured realm in one slot using the
[`{namespace:partition}` hash tag](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/#hash-tags).
Independent realms can use different slots. Neither a request nor a device
chooses the tag. A primary change requires the signed recovery procedure.

Under the catalog prefix, `coord:epoch:<tenant>:<device>` is durable.
`coord:owner:<incarnation>:<tenant>:<device>`, attachment tickets and their
per-device index expire. The relay beacon and node boot fence also carry the
incarnation and an expiry. The beacon reports liveness. Owner scripts check
the boot fence before accepting writes from a relay process.

The ticket index contains only outstanding digests and their deadlines.
Issuing a shorter ticket keeps the index alive through the longest deadline.
Consumption removes the digest and retains a spent record until its original
expiry. Recovery checks each live digest against the matching ticket deadline
and rejects an indexed spent record. Redis can expire an individual hash before
the next issue prunes its index entry. Recovery accepts such a missing hash
only when its recorded deadline has already passed on that primary.

Acquire, renew, compare-release, and ticket consumption are small atomic Lua scripts or Redis Functions with bounded work. Never implement a check-then-set across client round trips. An acquire observes an absent owner, increments a retained epoch counter, and installs the complete owner token and expiry. A reconnect to an existing owner follows explicit session replacement authorization; another process cannot simply overwrite its lease.

Renewal compares the complete owner token and current deployment incarnation before extending expiry. Release deletes only an exact matching token. A stale node cannot delete its successor's lease. Ticket consumption verifies its owner/key/generation binding and lease before a one-use state transition. Retain spent markers only until ticket expiry and enforce a per-device count cap. Atomic script execution is useful within one authority; it does not make asynchronous failover linearizable. [Redis scripting guarantees](https://redis.io/docs/latest/develop/programmability/eval-intro/)

The relay runs up to 64 maintenance operations at once. On a single
Redis primary, concurrent renewals can share one script invocation on
either of the two maintenance connections. The catalog accepts up to
128 renewals across its queue, collector and active groups. The first
entry starts a 1 ms collection window. A group closes at 32 entries,
or earlier if the window expires. Admission starts before waiting for
capacity, and the earliest remaining two-second admission deadline
applies to the group. The existing separate two-second authority reply
deadline starts at dispatch.

Each renewal still checks the active device, deployment, Redis run,
node fence, full owner token and unexpired lease against Redis time.
Each row has its own result, including stale and fenced outcomes. The
collector never caches a positive answer. Claims, releases, identity
checks and readbacks stay independent. A missing or extra response
row makes every position uncertain. An invalid individual row makes
only that position uncertain. A script error within one row cannot
erase the results for the other rows.

An unknown acquire/renew result leaves the actor unready for dispatch. It can read back its exact token while sufficient verified lease lifetime remains; it must not assume success or acquire a competing token under another identity. Epoch counters are never expired during a deployment incarnation, and the Redis profile caps epochs at its signed 64-bit increment limit rather than wrapping. Exhaustion, missing previously established counters, Redis restart, or evidence of rollback enters coordination recovery.

A dispatched owner claim, renewal or release can commit before a
connection drops, a reply times out or decoding fails. The catalog
returns `CatalogError::WriteOutcomeUnknown` with a payload-free cause
of `connection_lost`, `reply_timeout` or `invalid_reply`. A lost response
for a group leaves every member uncertain. Errors before dispatch and
valid refusals remain definite. The catalog never replays the write.

The relay handles the two owner writes it issues as follows. An unknown claim is refused to the registering device and its armed cleanup reads the owner back and releases only an exact matching token, so a committed claim cannot be orphaned and no second claim is made under another identity. An unknown renewal marks the session `owner_write_unknown`: consumer dispatch answers `OWNER_AUTHORITY_UNKNOWN` (not dispatched) and stream admission answers owner-not-ready, `last_lease_renewal` keeps its pre-write value so the local lease clock never assumes the write committed, and the next maintenance round issues an authoritative `current_owner` read instead of another renewal. The exact token with lease lifetime remaining clears the state and re-anchors the local lease clock on the authority's remaining lifetime; a different or absent owner closes the session `OWNER_FENCED`; a failed read keeps the session unready and re-reads each tick until the last confirmed lease has run out, at which point the session closes `AUTHORITY_UNAVAILABLE`. Maintenance diagnostics carry the `outcome_unknown` category and the session snapshot exposes `owner_write_unknown` with its cause. The Redis half is proven by `redis_authority_lost_reply` (`--ignored`, severing loopback proxy) and the relay half by the `owner_write_tests` actor regressions.

A committed claim is not left fenced by a relay actor that panics or is aborted while a registration is in flight (task rows M6-C170 and M6-C178). The actor parks each registration's owner-claim cleanup guard in a registry, unarmed, before it spawns the registration task; the task arms it in place (claim request, then exact token), and the result command only names it. Dropping the command or aborting the task never drops the guard. The guard leaves the registry only when it is taken: by the actor handling the result; by `close_all`, which hands parked guards to the live cleanup worker only while the worker's bounded queue (`CLEANUP_QUEUE_CAPACITY`, 64) has room, leaves the rest parked, and after the worker has shut down releases them itself against the catalog within the same 5 s shutdown deadline (`CLEANUP_SHUTDOWN_TIMEOUT`, shared with the worker's drain; task row M6-C179), counting whatever does not fit and leaving it to lease expiry; or, once the actor has ended, by its supervisor, which releases each directly against the catalog because the worker ended with the actor. Every path is fenced exactly as the cleanup worker is: a token only while it is still the current owner, a claim request only after a lookup finds that exact identity, never a successor. The supervisor's release has one overall deadline (`CLEANUP_SHUTDOWN_TIMEOUT`, 5 s); whatever does not fit is counted in an error log and left to lease expiry. An aborted supervisor logs the count and hands the same bounded release to the runtime. **Limits:** a claim that commits after its guard was already taken at the actor's end is not seen again and waits for its lease; and a registration task that panics while the actor is alive leaves its guard parked until the relay shuts down, where it was previously released at once (a task panic already shuts the relay down).

Relay shutdown releases every live session's owner token the same way (task row M6-C185). `close_all` closes each live session with no await between them, so each token used to be queued with a synchronous `try_send` on the same 64-slot cleanup queue, and every token past the queue's capacity (up to `max_devices`, default 1024) was refused as `saturated` and left fenced until lease expiry. During `close_all` a token is now queued only while the queue has room; the rest are kept, bounded by the live sessions, and released after the worker has shut down, against the catalog and fenced exactly as the worker releases them (a token only while it is still the current owner), within the same `CLEANUP_SHUTDOWN_TIMEOUT` that covers the worker's drain and the parked-guard release, so the whole shutdown stays inside that one 5 s budget and `RunningRelay::shutdown`'s 10 s bound. What does not fit is counted in an error log and left to lease expiry. The live-session owners are released before the parked guards, so they take the shared budget first; parked guards get only what is left of the same 5 s. They are released at most eight at a time (`OWNER_RELEASE_CONCURRENCY`, task row M6-C187): up to `max_devices` tokens at about 20 ms each against a remote Redis do not fit 5 s one at a time, and the error log counts the releases still in flight at the deadline as abandoned along with those never started.

The same applies while the relay is running (task row M6-C186). The actor's `tick` can close many sessions in one pass with no await in between (for example `AUTHORITY_UNAVAILABLE`, `OWNER_FENCE_TIMEOUT` or `ROTATION_DEADLINE_EXPIRED` across a whole fleet). Each token used to be queued with the synchronous `try_send`, so every token past 64 was refused as `saturated` and left fenced until lease expiry. Because the owner cleanup worker shared the terminal-cleanup overflow flag, that refusal, or any later refusal such as a registration's owner-claim guard dropped while the queue was full, also shut the whole relay down. Now the owner cleanup dispatcher keeps whatever the queue has no room for, session tokens and dropped claim guards alike, in order, in a backlog; a new item queues behind any already kept. The actor offers the backlog back to the worker (`enqueue_if_room`) when the worker signals that it released an item while something is kept, after every command, and on every maintenance tick (500 ms). While the relay runs the backlog is bounded by `max_devices` (at least the queue's 64). An item past that bound is refused: it is logged once, counted, and left to lease expiry. **A refused owner cleanup never shuts the relay down**: the owner worker has its own refusal flag, and only terminal cleanup keeps its fail-fast overflow signal. `close_all` logs the refused count at shutdown. During `close_all` the bound is lifted (the live sessions bound the backlog then), `close_all` offers the backlog to the worker again after joining background tasks, and then releases the rest after the worker has shut down as above. A deadline already passed abandons the whole backlog without starting a release, and the logs report `attempted` plus unsettled (`abandoned`) items: a release that failed or timed out is not a clean release and leaves its owner to lease expiry. Fencing is unchanged: every item, whether queued, kept or released directly, goes through the same fenced release (a token only while it is still the current owner, a claim only after a lookup finds that exact identity), so a token whose session has since been superseded never releases the successor. The backlog is shared with the actor's supervisor, so an actor that panics or is aborted with items kept (at runtime or inside `close_all`) does not drop them: the supervisor releases them before its parked claims, within its one `CLEANUP_SHUTDOWN_TIMEOUT`, and an aborted supervisor logs their count (`owners=`) and hands them to the runtime with the parked claims (task row M6-C187). The supervisor's drain -- or an aborted supervisor's -- seals the backlog in the same step that finds it empty (task row M6-C189): a claim guard dropped after that finds no worker and no drain to come, so it is refused, counted and left to lease expiry instead of being kept where nothing would release it. The numbers the owner-cleanup logs report (`refused`, `attempted` and `abandoned` at shutdown, the supervisor's released and abandoned totals, and an aborted supervisor's `count` and `owners`) are also kept as counters, which the tests assert instead of captured log text.

**Owner release after an authority outage (task rows M6-C302 and M6-C40 option (d); owner decision 2026-12-10).** When Redis is away the relay ends its device sessions `AUTHORITY_UNAVAILABLE`, and the release of each owner record fails with the outage. Before this change the record was then left to lease expiry, so once Redis was back the same relay refused its own devices `OWNER_BUSY` for the rest of the lease: measured on the deployment smoke test, device traffic returned 40 to 52 s after a Redis restart. Now the owner cleanup worker keeps a release the catalog did not settle (an error or a missed 2 s deadline, for a token or for a claim guard's lookup) and tries again every second until the catalog answers or 30 s (`MAX_OWNER_LEASE`) have passed since the first failure, after which the record has lapsed by itself. Measured with the change: 2, 2 and 3 s (three local runs of `deploy/fly/local-proof.sh`, 2026-12-10). **Why this does not weaken the fence.** The session is already over, so nothing extends ownership. The release is the same fenced operation as before: exact token, and for a claim guard a lookup of its exact identity first; it can delete nothing a successor holds, and repeating a release whose first reply was lost is a no-op. The catalog still never replays a command; the retry is a new attempt by the worker. It runs as soon as Redis answers, which can be before the namespace is re-bound to a restarted Redis' new `run_id`: a Redis that came back without the record, or with another owner's, gives the fenced release nothing to delete. **Bounds.** At most `max_devices` items (at least 64); one past that is tried once and left to lease expiry. A pass stops at its first failure, so an outage costs one attempt a second however many are kept. Kept items do not hold relay shutdown open: the worker makes one last pass, and if any release remains unsettled the worker reports an unsuccessful shutdown outcome while the item is left to lease expiry. A successful release or a fenced/no-op answer is settled and permits clean shutdown. **Not covered:** a relay that died; that is the node boot fence, next. Witnesses: `a_release_the_authority_could_not_take_is_retried_until_it_answers`, `a_failed_release_is_given_up_once_its_lease_would_have_lapsed`, `a_retried_release_never_touches_a_successor`, `a_claim_guard_whose_lookup_failed_is_retried_too`, `a_release_waiting_on_the_authority_does_not_hold_relay_shutdown` (`actor_owner_write_tests.rs`).

### Node boot fence (task row M6-C40, option (c); owner decision 2026-12-12)

**The problem.** A relay that dies without releasing its owner records (SIGKILL, a crash, a lost host) left each of its devices refused `OWNER_BUSY` until that record's lease lapsed, by the restarted relay as well: the record named the dead process's `boot_id`, and no script lets one boot write another's record. Measured on the shipped binaries, a device was back 21 to 30 s after the restarted relay was listening.

**The rule: the last process of a node to start wins, and a process writes over another boot's fence only at its own start.**

- **One key for each node:** `coord:fence:{deployment incarnation}:{node id}`, holding a `boot_id`. Before a relay opens a listener or creates its actor, so before it can claim anything, it sets the key to its own `boot_id` with an unconditional `SET` (`establish_node_fence`; three bounded attempts, then the relay does not start). This is the only write that replaces another boot's fence.
- **Take-over.** `claim_owner` may replace a **live** owner record only when the record's incarnation and `node_id` equal the claimant's, its `boot_id` differs, and the fence equals the claimant's `boot_id`. All of it is read and written in the one claim script. The take-over is an ordinary fresh claim: the retained epoch counter is incremented and the whole token replaced. In every other case a live record answers `busy`, as before. A record of another node is never taken over, whatever the fence says.
- **Refusal.** While the fence exists and names another boot, the same scripts refuse that caller's `claim_owner`, `renew_owner` and `release_owner` (`fenced`, surfaced as `CatalogError::Conflict(NODE_FENCED)`), and so do the liveness beacon refresh and the departure marker (a fenced process neither keeps its node looking present nor announces a departure for a node another process runs). A claimant refused this way is told `fenced`, not `busy`, also when the record it wanted belongs to another node: it is not the node's process either way.
- **Refresh.** A running relay refreshes every 5 s (`refresh_node_fence`), in one script: extend the fence when it names this boot, take it when none exists (set-if-absent), report `fenced` and write nothing when it names another boot.
- **A fenced relay fails closed.** It learns it from a refused claim, a refused renewal or a refresh. It ends every device session with the close reason `NODE_FENCED`, answers `/readyz` `503` (so public admission refuses too) and refuses device registrations untyped (the device's reconnect loop retries and reaches the other process). One error log line carries `phase="node_fenced"`, its own `node_id` and `boot_id`, and where it learned it (`evidence`: `claim_refused`, `renew_refused` or `fence_read`); `tunnel_relay_node_fenced` is `1`.
- **It keeps looking, and serves again when the fence is free.** The fenced relay goes on running the same refresh every 5 s. While the fence names another boot the refresh answers `fenced` and writes nothing, so the relay stays exactly as above. When no fence exists the refresh takes it, the relay logs `phase="node_fence_recovered"`, counts `tunnel_relay_node_fence_recoveries_total`, is ready, and admits devices again: new sessions under new claims; it kept nothing from before. Without this a node could be left with no serving relay for good: a second process that took the fence and then crashed, failed its start, or stopped again would leave the first one fenced by a process that no longer exists.
- **The holder gives the fence back when it stops in order.** `RunningRelay::shutdown` deletes the fence if it still names this boot (compare-and-delete in one script; a successor's fence is never deleted), and only on the evidence the departure marker uses (`departure_may_be_published`): the actor answered the shutdown and recorded that it closed every session and that no owner release was abandoned, refused, left unjoined or otherwise unsettled. When the actor's shutdown timed out or failed, or the release was incomplete, the fence is **not** deleted and lapses with its lifetime (60 s): the process may still hold sessions or live owner records, and a sibling it fenced must not be let in beside them. This condition was chosen over "after the actor task is aborted" because an aborted actor proves the process stopped acting but not that its records were released, and because it keeps one rule for both signals a stopping relay sends. The evidence is the actor's own count, not a read of Redis: a release that the cleanup worker attempted and that failed or outlasted its 2 s bound is an incomplete release, so the fence (like the marker) is not given back while that record may still be live until its lease; the sessions are closed by then, and the sibling that takes the fence may take that record over, which is what the fence is for. A successful release or a fenced/no-op answer settles the item. A start that fails after the fence was taken, or whose fence write failed or timed out (it may still have landed), deletes it the same way. Each delete is bounded (2 s) and best effort; what it misses lapses with the key.
- **It does not exit**, under `serve` or embedded. A process that exited would be started again by its service manager, take the fence back as the newest process, and the two would take each other's devices for as long as both ran. Staying up and unready makes the misconfiguration visible and stable, and lets the relay return by itself when the other process is gone. Embedded (`relay-napi`), the host sees `relay.ready()` turn `false`; no stopped event fires, because the relay did not stop.

**Why there are never two owners.** There is one owner record for a device, and it holds one complete token. Every write to it, by old and new code alike, is a single script that compares the complete token (renew, release) or installs a new one under a new epoch (claim). After a take-over the record names the new boot, so the fenced boot's renewal and release fail the token comparison (`stale`) even if the fence were gone; the fence check in those scripts is a second, earlier refusal, and it is what stops a fenced boot from making *new* claims. Take-over needs the fence to name the claimant. A fence is written by a process start, or taken when none exists, and in both cases by one atomic script, so at any moment the fence names at most one boot of a node, and that boot can only take over its own node's records. Two processes that race, at their start or on an absent fence, end with one fence value; the other is refused from then on. A relay that recovers holds no session and no token from before: everything it owns afterwards it claims afresh, through the same script.

**Why two live processes cannot trade the fence back and forth.** Only a start overwrites a fence. A fenced relay's refresh takes the fence only when it is absent, and a live holder extends its own every 5 s against a 60 s lifetime, so a fence is absent only when its holder stopped and deleted it, when its holder's refreshes failed for the fence's whole lifetime (eleven in a row), or when the key was removed from outside. The second case does not imply the holder's leases have lapsed: fence refreshes and owner renewals are separate calls and fail independently, so a holder whose refreshes all failed while its renewals succeeded still has live owner records when a fenced sibling takes the fence. That is safe by the same argument as a restart: the sibling now holds the fence and may take those records over, one script each; the former holder's next renewal of any session is refused `fenced` (or `stale` once the record was taken), which latches it and ends all its sessions, within one renewal interval (a third of the lease, 10 s by default) plus the maintenance tick, and its next refresh that gets through reports the same. The relay does not latch itself merely because its own refreshes fail. Of several processes that find the fence absent together, fenced or starting, the script gives it to exactly one (`m6c40_an_absent_fence_has_exactly_one_taker_and_only_its_holder_deletes_it`: three connections, 96 rounds). A holder that was cut off for longer than the lifetime and comes back to find a sibling holding the fence is fenced in its turn: one change of hands for each such outage, not an oscillation.

**Loss of the fence key** (an operator `DEL`, a restore from a copy without it) is the same single change of hands: whichever process refreshes first takes the absent fence. That can be the fenced sibling, and then the former holder latches at its next refresh or renewal and drops all its sessions, which reconnect to the new holder. One flip, one owner for each record throughout, by the token comparison.

**A second process of the node that crash-loops does trade the fence, once per restart.** Each start sets the fence unconditionally; when that start then fails, it deletes the fence again. Any refresh, claim or renewal of the healthy relay that lands between the two is refused, latches it and ends **all** its sessions; it serves again at its next check (within 5 s), or only after the fence lapses (up to about 67 s) when the failing process's delete did not land or it was killed instead. This repeats at the failing process's restart rate and is not bounded by the relay: it is the two-processes-with-one-`node_id` misconfiguration with a restart policy attached. Look for repeated `phase="node_fenced"` and `phase="node_fence_recovered"` lines on the healthy relay, a rising `tunnel_relay_node_fence_recoveries_total`, and the other process's start failures; stop the other process.

**What the fence does not do: stop the old process at once.** A predecessor that is alive but has not yet looked (partitioned from Redis, stalled, or simply between checks) still holds its device sockets and still believes it owns its sessions. This is the same local-belief window every lease has, and the fence does not lengthen it:

- With Redis reachable it ends at the first of: the fence refresh (at most 5 s, plus its 2 s deadline) or the session's next lease renewal (a third of the lease), each followed by a maintenance tick (500 ms).
- Without Redis the relay ends its sessions `AUTHORITY_UNAVAILABLE` on its own safe deadline, as before: the last confirmed renewal plus the lease, less the safety margin and the accepted clock skew, so before the lease it last confirmed could lapse.

**Inside that window the old and the new owner's tenures overlap**, which they did not before this change (a successor used to wait for the old record to lapse, and the old owner's safe deadline comes first). The record never names two owners, but for those seconds the old process still acts on the token it last confirmed. A device has one control connection: when it reconnects, it does so to the newer process, and the old socket is gone; work in flight on the old session ends with it (`unknown` for a mutation, as for any owner loss). So the overlap is reachable only with **two device daemons holding one credential**, one connected to each process, each relay then dispatching to the daemon connected to it. That is outside the supported contract (one daemon for each device identity); `m6c40_a_second_relay_of_the_node_takes_the_device_and_the_first_fails_closed` uses exactly that arrangement to hold a session open on the fenced process. **Attachment tickets** follow the same window: a ticket the unaware boot issued stays consumable until its owner record is taken over (consumption compares the record's complete token and lease), and the unaware boot can issue further ones until then; after the take-over none of them is. Public requests for the device reach whichever process the load balancer picks; the fenced one answers `503` once it knows.

**Two live processes with one `node_id`** (an operator mistake, or an old process that was not stopped). The one started last serves; the other becomes fenced within the bound above and stays unready for as long as the other holds the fence. Which of two processes started within the same instant wins is decided by Redis' order of the two `SET`s. In cluster mode the pair would also share one peer listener identity; fix the configuration and stop one of them. If the serving one is stopped, the other takes over by itself.

**What remains after the holder dies.** If the process that holds the fence is killed, or loses Redis for good, nothing deletes its fence. A sibling it fenced stays out of service until the fence lapses: at most 60 s after the dead process's last refresh, plus one check (5 s) and that check's deadline (2 s), so **up to about 67 s** (measured below). Until then the node has no serving relay unless something starts one, which takes the fence at once. The same bound covers a fence a stopping relay kept because its shutdown timed out or its owner release was incomplete, a fence left by a start whose release did not land (Redis went away between the two), a late `SET` from a start attempt that had already timed out, and an older fence restored into Redis. In the last two the *running* relay is the one fenced, by a boot that does not exist; it recovers the same way.

**The fence needs a fresh `boot_id` for every process**, which is the default and is mandatory in cluster mode. A single relay whose configuration still sets the legacy fixed `boot_id` writes the same value at every start: a restart is then indistinguishable from the same process, nothing is taken over (same boot), and its dead predecessor's records wait out the lease as before. The shipped example no longer sets one; remove the line from a configuration that does ([operator.md](operator.md), section 3.1).

**Lifetime of the key: 60 s (`NODE_FENCE_TTL`), refreshed every 5 s.** It is ephemeral, incarnation-scoped coordination state like the beacon: classified by the recovery schema, required to carry a TTL, outside the durable snapshot. Safety does not depend on the lifetime: a lapsed fence refuses nothing and permits no take-over until some process holds it again, and a fenced boot's writes to a taken-over record still fail the token comparison. Two bounds decide the number. Below, it must be longer than the largest lease plus the accepted skew, so that a fence cannot lapse while a boot it fenced still holds a live, not yet taken-over record that it could go on renewing, and it must cover several refresh periods so that one late or failed refresh never lets a running relay's fence lapse; the compile-time bound is lease, skew and four refreshes, 55 s. Above, it is the outage of the previous paragraph, which is why it is 60 s and not longer (it was 120 s in the first version of this change, when a fenced relay never recovered and the lifetime cost nothing). A fence that lapsed during a long Redis outage is taken again by the next refresh of the running relay. If two live processes of one node were both cut off from Redis for longer than the lifetime, the first to refresh afterwards holds it, whichever started last; by then every lease either held has lapsed and each has ended its sessions on its own deadline, so there is still one record and one owner. The key is not kept forever, because a decommissioned node id would otherwise leave one behind in every incarnation. A new incarnation starts without fences; its relays set theirs at start.

**A relay that stays dead is not helped.** Its records wait out the lease, because nothing can tell a dead relay from a partitioned one sooner than the lease does. Another node never takes them over early.

**Library callers.** `ListenerSocketOptions::node_boot_fence` is `false` by default; `serve` and the embedded relay set it. A relay started through the library without it never writes a fence and takes nothing over. The catalog still refuses its owner writes while another process of its node holds a fence, so it fails closed and reports not ready in the same way; its periodic check is then a read, and it is ready again once no other boot's fence exists. It learns of the fence only from a refused write: such a relay that has not yet been refused stays ready, and keeps the sessions it has, while another process holds the fence, until its first claim or renewal is refused (for a relay with sessions, within one renewal interval). The four catalog operations (`establish_node_fence`, `refresh_node_fence`, `read_node_fence`, `clear_node_fence`) have no default in the `Catalog` trait: a wrapper must say what it does, so none can drop the fence unnoticed.

**Mixed versions.** A relay from before this change neither writes nor reads the fence; its scripts still compare the complete token. No combination gives two owners; the fast recovery needs the restarting process to be new.

| Restarting process | Record it meets | Result |
| --- | --- | --- |
| New | An old relay's live record for the same node | Taken over at once: the fence names the new boot and the record's boot differs. The old process, if it is still alive, fails its next renewal `stale` (token mismatch) and closes the session `OWNER_FENCED`; it does not know the fence and keeps running, but every claim it makes for a device the new process holds answers `busy`. |
| Old | A new relay's live record for the same node | `busy` until the lease lapses, as before this change. The dead new process's fence is ignored by the old scripts and lapses by itself. |
| Old and new both alive, one `node_id` | Either | The new process takes over the node's devices as they reach it, whichever started last, because the old one writes no fence. The old process is never fenced by name: it loses records by token mismatch, is answered `busy` for devices the new one holds, and can claim a device nobody holds. One record, one owner at a time; not a supported way to run. |
| New, fixed legacy `boot_id` | Its own earlier process's record | `busy` until the lease lapses (same boot, nothing to take over). |
| Old recovery or backup tooling (`tunnel-relay` recovery commands, the snapshot scanner) | A namespace in which a new relay runs, or ran within the last 60 s | **Fails.** The old recovery schema knows `coord:epoch:`, `coord:owner:`, `coord:beacon:`, `coord:ticket:` and `coord:tickets:` and rejects any other `coord:` key as `malformed Redis key`; the scanner returns that as an error and produces no snapshot. Use tooling from the same release as the relays, or stop the new relays (a graceful stop deletes the fence at once; after a kill it lapses within 60 s) before running old tooling, for example after rolling an image back. Read from the old code (`recovery_schema.rs` and `recovery_scanner.rs` at `5514675f`); not run. |

During a rolling upgrade of a cluster, each node's first restart onto the new version already recovers at once (first row).

**Measured** on the shipped binaries, default 30 s lease, `scripts/m6-reconnect-verify.sh` on 2026-12-12 (macOS, local Redis; the client's backoff in that gate is 200 ms to 1 s). Six runs of the first version of this change: after a SIGKILL and a restart in place the client was back 172 to 290 ms after the restarted relay was listening, with no `OWNER_BUSY` refusal (the orderly SIGTERM restart in the same runs: 526 to 869 ms); a second process of the node had the device 16 to 18 ms after it was listening, with the first process's record live; the first process ended its session 5.42 to 5.43 s after the second started, each time on the fence refresh (`evidence=fence_read`), and answered `/readyz` and an echo `503` while the second ran. Five runs of this version: the same figures held (160 to 331 ms; 474 to 793 ms; 17 to 19 ms; 5.42 to 5.44 s, `fence_read` each time); after the second process was stopped with SIGTERM the first had the device ready again 3.5 to 4.0 s later; after a further second process was SIGKILLed the first had the device ready again 60.1 to 64.9 s later.

**Witnesses.** Scripts against real Redis (`crates/tunnel-catalog/tests/redis_cluster.rs`): `m6c40_only_the_fence_holder_reclaims_and_only_its_own_nodes_earlier_boot`, `m6c40_a_fenced_boot_cannot_renew_release_claim_or_retake_the_fence`, `m6c40_a_lapsed_fence_refuses_nothing_and_is_restored_by_a_refresh`, `m6c40_the_fence_swap_is_atomic_with_a_concurrent_claim_renew_and_release`, `m6c40_an_absent_fence_has_exactly_one_taker_and_only_its_holder_deletes_it`; the memory catalog's parity, `memory_node_fence_matches_the_redis_contract` and `memory_node_fence_release_and_take_match_the_redis_contract`. Relay (`crates/tunnel-relay-engine/src/node_fence_tests.rs`): the transition table, the bounded establish, `m6c40_a_restarted_node_takes_its_device_at_once_and_the_earlier_process_fails_closed` (which ends with the holder's orderly stop and the fenced relay serving the device again), `m6c40_a_fenced_relay_stays_fenced_and_writes_nothing_while_another_boot_holds_the_fence`, `m6c40_a_fenced_relay_recovers_once_the_holders_fence_has_lapsed`, `m6c40_a_relay_that_takes_no_fence_recovers_by_reading_and_never_writes_one`, `m6c40_a_refused_renewal_fences_the_relay_and_ends_the_session`, `m6c40_a_refused_claim_fences_the_relay_and_claims_nothing`, `m6c40_a_fenced_release_is_settled_and_releases_nothing`; and on a started relay (`actor_lifecycle_tests.rs`): `m6c40_a_graceful_stop_gives_the_node_fence_back_but_never_a_successors`, `m6c40_a_start_that_fails_after_taking_the_node_fence_leaves_none` (through a test-only failure point right after the fence is taken; the production failure points after it, the peer listener and the device router, are read), `m6c40_a_start_whose_fence_write_landed_but_failed_leaves_no_fence`, `m6c40_a_stopping_relay_keeps_the_node_fence_until_its_owner_releases_have_run` (an owner release held in flight), `m6c40_a_stop_with_an_incomplete_owner_release_keeps_the_node_fence`, `m6c40_a_relay_that_takes_no_fence_is_not_ready_while_another_process_fences_it`. Shipped binaries (`scripts/m6-reconnect-verify.sh`): the SIGKILL and restart case of `m6c23_connect_reconnects_after_the_relay_is_killed_and_after_it_is_stopped`, bounded at 10 s with no `OWNER_BUSY`, and `m6c40_a_second_relay_of_the_node_takes_the_device_and_the_first_fails_closed`, which goes on to stop the second process in order and then to kill a third, with the first serving again each time. Not covered by a test: the mixed-version rows, which are read from the scripts (no old binary is built here), and the embedded addon's `ready()` on a fenced relay, which reads the same readiness decision the `/readyz` test covers.

## The device change number (M6-C900)

A relay has to end a session soon after its device was revoked or its key replaced. It used to read the record of every connected device each two seconds, nearly always to find what it knew: about 10,000 reads a second for 20,000 idle exits, and 2,000 more after their lease renewals. Now it asks one question for all of them each 500 ms.

**What Redis holds.** `meta:catalog_generation` moves by one with every lasting change of the catalog and with every owner claim, as before. Beside it:

- `coord:device_changes:kept` counts the moves that left every known device as it was: a claim, a grant, a new user, device, service or address.
- `coord:device_changes` names the device of each other move, the latest 4,096.

The generation less the count is the **change number**. The script that makes a change writes all of it in that script, so there is no message that could be lost and no save more than before. Both keys lapse ten minutes after their last write.

**What a relay does.** It asks for what came after the number that it knows, together with the active incarnation and the Redis run, in one script (`Catalog::device_changes`).

| Answer | What it reads |
| --- | --- |
| The same number, or every step has a name and none is connected here | Nothing |
| Every step has a name (256 to an answer; it asks again at once for more) | Those devices, before lease renewals in their own time and after late ones |
| A step without a name, more than 4,096 steps, a lower number, another Redis run, the count gone | Every device, a quarter each 500 ms as before this change, the first at once: all within 2 s of the change |
| None for 1.25 s, counted from when the question was asked | The same, until there is an answer again |

A device counts as read only under the number that was known when its read began, so one that changes meanwhile is read again. Each is also read every 45 to 75 s, when its credential runs out, and when its renewal is refused. Leases, claims and the authorization of calls do not use the number.

**In doubt the number moves.** A writer that knows nothing of the count moves the generation alone. That is what an older relay or tool does, and the answer then has a step without a name. So a mixed group is safe, and an older relay's revocation is noticed as soon as it is today. Every join through an older relay also has the others read all their devices: until the last one is upgraded there is no saving. A test in `device_changes.rs` lists every script of the catalog that writes, and fails for a new one until someone says what it does to known devices.

**What it cannot see** is a record that something other than the catalog's scripts changed, and data restored into a Redis that kept running. `tunnel-relay recheck-devices` is for that ([operator.md](operator.md)).

**Older recovery tools** refuse keys that they do not know, these two as well, until they lapse.

## Relay liveness beacon and the absent-peer excuse

The beacon helps distinguish a stopped relay from a broken peer path. An excused peer no longer counts against the configured tolerance for unreachable peers. Membership and trust are unchanged.

**The beacon.** Each cluster relay process keeps one short-lived Redis key, `coord:beacon:{deployment incarnation}:{node id}`, holding its boot identifier. It is written with a 15 second lifetime and refreshed every 5 seconds (`DEFAULT_RELAY_BEACON_TTL`, `DEFAULT_RELAY_BEACON_REFRESH`; the lifetime must cover at least two refresh periods, so one late or failed refresh never lets a running relay's beacon lapse). Writing starts when the private peer listener is bound and continues for as long as the process runs and can reach Redis. It does **not** follow the relay's own readiness: an unready or draining relay is still alive and still says so. A graceful shutdown deletes the beacon, by exact boot identifier, only after the relay has drained and released its ownership; a killed process leaves it to lapse. The write and the read run the same deployment-incarnation and Redis `run_id` checks as every other coordination script, so a beacon from another incarnation or another primary is an error, never "absent". The key is ephemeral coordination state: it is classified by the recovery schema, requires a TTL, and is outside the durable snapshot.

The beacon grants nothing. It is never read for authorization, ownership, routing or trust. A present beacon admits no one; an absent one removes no one from membership.

**The excuse.** On each route refresh pass, a required route whose authenticated probe got no answer the prober can type -- its deadline elapsed, or the QUIC/HTTP/3 layer failed -- has that node's beacon read, with a 2 second deadline. The route is excused (`PeerProbeState::Absent`) only when the read **succeeds** and finds **no** beacon on two consecutive passes (`ABSENT_PEER_CONFIRMATIONS`). An excused route satisfies cluster readiness without per-route capacity for as long as the observation is fresh, with the same 15 second freshness bound as a successful probe, measured when readiness is read.

The following observations determine absence. Whether an unreachable peer prevents the rest of the group from serving also depends on `cluster.tolerated_unreachable_peers`.

| Observation | Result |
| --- | --- |
| Beacon present | The route stays `unreachable` and counts against the tolerance for missing peers. Strict readiness fails. |
| Beacon read fails or exceeds its deadline | Not evidence of absence. Counted (`tunnel_relay_beacon_read_failures_total`); the route stays `unreachable` and the confirmation count restarts. |
| One absent observation | Not enough. |
| Probe answered: capacity exhaustion, GOAWAY, a refusal status, an identity, role or pin mismatch | Never a candidate; the beacon is not read. |
| Probe still pending, or this relay's own membership, pins, listener or capacity not ready | Never excused; an excuse replaces none of this relay's own prerequisites. |
| Beacon reappears while the probe still fails | The route is required again on that pass. |
| Probe succeeds | `reachable`, with its proof, in the ordinary way. |
| Signed pin set for the route changes | Back to `pending`; two fresh confirmations are needed. |
| The absence observation goes stale | Readiness is withdrawn at read time, without waiting for a pass. |

**An absent peer is not routable.** An excused route holds no reachability proof and no admission capacity. A request for a device whose lease the stopped relay still holds is answered at once, without dialling: `503` `PEER_UNAVAILABLE`, `not_dispatched`, retryable, with a 5 second hint. A fresh `absent` route is refused even with strict readiness. A relay that tolerates missing peers can also refuse the route before absence is confirmed. The relay does not reselect an owner; once the lease expires the device establishes a fresh fenced owner on a surviving relay. A refusal for a confirmed absence records the peer fault cause `peer_absent`. It leaves the route and the peer’s transport fault count unchanged. Only the refresh pass notices a returning peer: after it comes back, requests toward it keep this answer until the next pass has probed it, at most one probe interval (5 seconds) plus the probe itself.

**A member that has never started is excused too.** The beacon only says whether a relay process is running. A node that is in signed membership but has not been started has no beacon and answers no probe, so its peers are ready without it after two passes. Relays therefore no longer wait for every inventory member before serving; a rollout that needs all members present before traffic must gate on something else (for example `tunnel_relay_peer_routes_excused == 0`).

**Requests already in flight toward a relay that has just stopped (E1-23).** Until the next refresh pass notices, the stopped relay's route is still `reachable`, and a request for a device it owns is written to the pooled peer connection. Nothing answers. The request ends when the peer connection is declared dead: both ends of every private peer connection send a QUIC keep-alive every 5 seconds, and a connection that has received nothing for the liveness timeout of 15 seconds is closed with every stream on it. The answer is `503` `PEER_UNAVAILABLE` with `execution: unknown`, because the request left this relay. Measured with a killed owner host: 15.0 seconds (it was 60.0 seconds before E1-23, when the QUIC idle timeout was `cluster.peer_idle_timeout_seconds` and no keep-alive was sent). Requests issued after the pass has noticed are answered at once (`CLUSTER_UNREADY` while the survivor is unready, `PEER_UNAVAILABLE` / `not_dispatched` once the peer is excused). The probe pass does not cancel requests that are already in flight; only the connection's own liveness ends them.

**Unless `cluster.tolerated_unreachable_peers` is 0, silence is noticed sooner (M7-C237).** A relay that may go on without a peer does not wait 15 seconds to find out. While a peer owes an answer on a connection and sends nothing at all, not even QUIC's own acknowledgements or, over TCP, the answer to an HTTP/2 PING:

- After **1 second** a request that waits for its response head fails with `PEER_UNAVAILABLE`, `execution: unknown`, and so does every new one on that connection. Nothing is sent a second time. The route is not used any more, so later requests are refused at once, `not_dispatched`.
- After **4 seconds** the next question that stays unanswered ends the connection, and everything on it. A silent peer is asked again at least once a second here (`max_probe_wait` in `vendor/quinn-proto`), so that is about 5 to 6 seconds after the peer went. QUIC alone doubles the wait each time, and a link that was cut for 3 seconds stayed silent for 6.6. Over TCP the kernel sends the question again, also after longer and longer waits, and the end comes about 5 seconds after the peer went.
- The relay that accepted a connection watches for silence in the same way. Its devices may have their data sockets through the lost relay, and those can only come back once it knows. A side that has nothing to say asks after 5 quiet seconds.
- A new connection is waited for **3 seconds** instead of 10.

A peer that was held up, or cut off, for less than 4 seconds keeps its connection and all requests that already had an answer, and a probe that it answers brings the route back. A relay with no free stream or permit of its own says nothing about the peer and leaves the route alone. A device of the lost relay that asks another one for a session is told `OWNER_BUSY`, as it would be by the owner, until the lost relay's claim ends (up to 30 seconds), so it asks again every few seconds: a machine linked to T3 at most every 10 for a minute after its session, and after that, or when it has just been started, at most every 30 as before. Without this it got a close without a reason, took it for an outage, and waited up to a minute between its tries.

**Connection liveness is separate from the quiet-stream allowance.** Three bounds apply to a private peer connection, and E1-23 pulled them apart:

- **Liveness: 15 seconds, keep-alive every 5 seconds** (`PEER_LIVENESS_TIMEOUT`, `PEER_KEEP_ALIVE_INTERVAL` in `tunnel-transport`; constants, not configuration). This is the QUIC idle timeout, and with keep-alive it only ever expires when the other end has stopped answering: a killed process, a lost host, a path that silently drops packets. A graceful stop sends a close and is noticed at once. Both the dialling and the accepting side send keep-alives, so each notices the other vanishing whether or not it has anything to send; the accepting side drops the vanished dialler's handlers in the same bound. Fifteen seconds is the beacon lifetime, so an in-flight request is answered in about the time the rest of the cluster takes to excuse the relay; it is three keep-alive intervals, so a ping and two further intervals of QUIC loss-probe retransmissions must all go unanswered. The liveness timeout is never above `cluster.peer_idle_timeout_seconds`: a deployment that configured less than 15 keeps the shorter value, with the keep-alive at a third of it.
- **Quiet-stream allowance: `cluster.peer_idle_timeout_seconds`** (default and maximum 60). Unchanged: the longest a single transport operation on a stream waits -- the response head, the next body chunk, a send -- when no caller deadline applies. A slow but live owner still gets all of it, because its connection keeps answering keep-alives. The forwarded control heartbeat (`min(10 seconds, peer_idle_timeout / 3)`), the rotation admission hold and the idle close of a forwarded stream that carries no traffic are all derived from this value and are unchanged.
- **Unused pooled connection: `cluster.peer_idle_timeout_seconds`.** Before keep-alive, the QUIC idle timeout closed a pooled connection nobody used. Keep-alive would now hold it open for ever, so the dialling side closes it itself: a pooled connection with no request stream, on which no request has been opened for the idle timeout, is closed between one and one and a quarter idle timeouts after its last use. The accepting side is told and releases it. A connection is in use from the moment the pool hands it out, not from the open: the pool counts the checkout before it hands the connection over, atomically against the eviction's claim, and a handle that is held keeps its connection until its last clone is dropped, however long the caller takes between checkout and open (the relay awaits its binding and admission checks there). A checkout that finds the connection already claimed treats it as unusable and dials a fresh one, so eviction never surfaces as a failed open, which would have marked the route unreachable and withdrawn this relay's cluster readiness until the next refresh pass. In a running cluster the readiness probe opens a stream on every member's connection each refresh pass, so this only reaps connections to destinations that are no longer members. Stream concurrency (128 per connection), the connection count and the destination count are unaffected.

Keep-alive costs one small datagram each way every 5 seconds per peer connection that is otherwise silent, which also keeps a NAT or stateful-firewall mapping on the private path alive. A proxy in front of the relay with a stream timeout at or below 15 seconds can still answer an in-flight request first with its own error.

**Bound on a false excuse.** Excusing a peer that is in fact running needs two independent faults at once: the peer unable to write Redis for a whole beacon lifetime -- in which case it cannot renew its owner leases either, is itself unready, and its leases run out -- *and* the peer unreachable from the excusing relay. A relay that cannot reach Redis itself can excuse no one: every read fails, and its own membership stops being `Ready`, which resets every route to `pending`. A process frozen for longer than the beacon lifetime is indistinguishable from a stopped one and is excused; when it resumes its beacon and its probe return together. The one case the prober cannot tell from a lost connection is a running peer that refuses the probe below the typed layer (a certificate outside the peer CA, or a stream finished without response headers): it is a candidate, and its live beacon is what keeps it required.

**Timing.** After a hard stop the beacon expires within 15 seconds of its last refresh. Two consecutive refresh passes must confirm absence. A pass starts every `min(membership_reconcile_seconds, 5)` seconds and a dead peer can consume the 5-second probe deadline. With default timings, allow about 35 seconds for confirmation. A clean stop can shorten the wait by publishing its departure marker. A strict relay becomes unready when it detects the loss and recovers when absence is confirmed, provided its other checks pass. Relays still within their loss tolerance can continue serving throughout.

**Graceful departure (E1-33).** A relay that stops gracefully announces it, as an extension of the beacon and under the same rules: Redis is the only store, the marker carries the boot identifier only, grants nothing and is never read for authorization, ownership, routing or trust. The marker is the key `coord:beacon:{incarnation}:{node}:departed`, written with the beacon's lifetime (15 s by default, never permanent), in one script that also deletes that exact boot's beacon. `RunningRelay::shutdown` publishes it once the relay actor has finished its `close_all` and recorded that every owner and claim release it had to run settled inside its deadline (none abandoned, refused, unjoined or left as an unsuccessful worker outcome); otherwise nothing is published. That recorded release is the evidence, not which way the actor was stopped: the actor answers the shutdown request `Ok`, or, when the shared shutdown token was cancelled first and it ran the same `close_all` on its own, `Shutdown`, and both publish. A typed failure, an expired shutdown deadline or an incomplete release publishes nothing. `ClusterRelay::shutdown` (the `serve` binary and the embedded relay's `shutdown()`) does not cancel the shared token before it calls `RunningRelay::shutdown`. A stop by drop or abort publishes nothing, and neither does a killed relay: for those the two-confirmation rule above is unchanged and remains the documented window.

**A relay that stops itself also announces, when its release completed (decision, E1-33 review).** The shared token is also cancelled by the relay itself: a public or peer listener task that fails or ends, and an owner-cleanup overflow, stop the relay that way, and the binary and the embedded addon then run the same `ClusterRelay::shutdown`. The actor has by then run `close_all` on the cancellation and answers `Shutdown`; if it recorded a complete owner release, the departure is published exactly as for an operator's stop. This is deliberate: what a survivor needs to know is that the relay owns nothing and will not serve again in this boot, and both are true whoever asked. What never announces is a stop in which that evidence is missing: an actor task that panicked or was aborted (it never ran `close_all`; the request answers a typed failure and no complete release is recorded), a shutdown that ran out of its deadline, a release that was abandoned, refused, unjoined or left as an unsuccessful worker outcome, a process that was killed, and a relay value that was dropped without `shutdown`. For the embedded addon: `relay.shutdown()` announces; a handle that is garbage-collected with the event loop still running takes the same ordered path and announces; a relay task failure takes it too (and `stopped` then reports `failed`); a host process that exits or is killed without `shutdown()` announces nothing. Covered: both answering cases and the refusing rows by `e1_33_departure_is_announced_only_after_a_complete_owner_release`, the aborted actor by `e1_33_an_actor_that_ended_without_close_all_announces_no_departure`, the addon's `shutdown()` and a killed host by `tests/e1_embedded_node.rs`. Read from the code, not run: a real panic inside the actor loop, a maintenance task failing on its own, and the addon's garbage-collected handle.

A survivor's refresh pass reads the member's beacon and marker in one step, whether or not the probe was answered (one extra bounded Redis script call per required route per pass). After an answered probe it only remembers the boot identifier in the beacon, per route, in memory; those reads run together at the end of the pass, after every probe result has been recorded, so a slow or stalled authority delays no reachable result and costs the pass at most one read deadline (2 s). A read that fails records nothing, and the route keeps the boot an earlier pass saw, or none. After an unanswered probe: marker present, beacon absent **and the marker naming the boot this survivor last saw in that member's beacon** excuses the route on that pass, with no second confirmation. Every other combination keeps the rule above exactly:

| Beacon | Marker | Probe unanswered |
| --- | --- | --- |
| absent | present, naming the boot last seen | Excused on this pass (`excused_by_departure_routes`) |
| absent | present, naming another boot, or no boot seen yet | Counted as a plain absence: two consecutive passes, as before |
| present | present or absent | Not excused: a live beacon always wins, so a stale marker never excuses a running relay |
| absent | absent or lapsed | Two consecutive passes, as before |
| read failed | n/a | Not evidence; counted; not excused |

A survivor that has never read the member's beacon (it started after the member stopped, or a membership revision replaced the route with pins that do not carry its proof over, which forgets the remembered boot like the rest of the route's probe evidence) therefore falls back to the two confirmations.

A departed boot never writes its beacon again: the process stops refreshing before it publishes and does not attempt another write while it lives, including after the marker has lapsed, and the authority refuses a refresh by the boot named in a live marker. By default a starting relay clears its marker before binding the peer endpoint. With `rolling-update` it deletes its node's marker **as the last step before its private peer listener accepts** (every port is bound by then, the device UDP port too, but nothing is accepted on them until after the delete). At most three attempts, each bounded by the beacon operation deadline (2 s), with a doubling wait from 250 ms between them. Only a failure another attempt can change is retried (no answer, a connection or command failure, a lost reply; the delete is idempotent); a refusal ends the attempts at once. If no attempt is acknowledged the relay does not start, like any other startup step that needs Redis, and its error names the kind of the last failure and the number of attempts and nothing else (`relay departure marker could not be cleared before startup (cause=database, attempts=3)`). With this feature a start that is refused earlier leaves the marker (M7-C262). Proven through the production start path by `tests/m7_deployment_port_binding.rs`: a marker seeded for the node is still there after the real binary is refused at its peer bind, and gone, by the startup delete, once the binary serves. Its beacon writes also delete a marker of another boot. Once the marker lapses the route stays excused by plain absence.

**What changes for a survivor, and what does not.** After an announced stop a survivor need not fail closed at all: it holds the departed relay's route `absent` (required, excused, never routable: a request for a device that relay still appeared to own is refused `PEER_UNAVAILABLE`, `not_dispatched`, without a dial) and stays or becomes ready. The announced relay had released every owner first, so its devices have no owner and attach to a survivor by themselves. No safety property rested on the unready window after an orderly stop: its purpose was that nothing is admitted while a required member might be running and unreachable, and a relay that announced its departure from a completed owner release is neither. Where that may still be the case the rule is unchanged and still tested: a member whose path is cut (beacon present) is never excused, and a killed member keeps every survivor unready, refusing `503 CLUSTER_UNREADY`, `not_dispatched`, until its beacon has lapsed and two passes have confirmed it (`verify-m7-peer-readiness`, `verify-e1-33-graceful-departure`, `tests/e1_embedded_node.rs` case 5, and the `unreachable-peer` case of `tests/m7_deployment_failures.rs`).

**What a marker can wrongly excuse, and for how long.** A marker left by boot A cannot excuse a restarted boot B on its own: B deleted it before B could be probed, and only a survivor that last saw A's beacon would act on it. The remaining case needs two processes of one node alive at once, which no supported deployment runs: A publishes its marker after B's startup delete, B's beacon is not readable (not yet written, or lapsed because B cannot reach Redis), B does not answer the survivor's probe, and the survivor has not yet read B's beacon. That survivor then excuses the route to B for at most one marker lifetime (15 s by default), and for less if B writes its beacon, which deletes the marker, or answers a probe. This is read from the code; no gate constructs two live boots of one node.

**Letting the exits go first (M7-C266, off by default).** Set `cluster.leave_seconds` between 1 and 30 to allow exits to move before step 1 below. The default of zero closes every exit together. During the extra window, `/readyz` reports unready and the relay stops accepting new device connections. Existing callers and peer probes can still be served. A registration whose ownership claim finishes after draining begins releases its exact owner token without installing a session or issuing a welcome. The relay sends `LET_GO` in the existing session rejection. An exit built with `tunnel-exit-node/rolling-update` shortens its next reconnect delay (M7-C268). Other exits use their ordinary backoff.

- **First half:** the first idle exit can go immediately, even on a relay with one exit. The remaining idle exits leave gradually through the midpoint. A busy exit keeps its original grace period.
- **Third quarter:** an exit goes as soon as nothing is open on it.
- **Last quarter:** the others go too, spread evenly. What is still open on them is cut, as it is without this setting. An exit on which only something from before the stop is open, a WebSocket as a rule, goes before one with a newer call.

The leave window begins before the stop command waits for an actor queue
slot. Exit pacing and the final peer writers use that same clock. If the
relay first observes completion at or after the cutoff, it reports
`all_gone = false` even if the last writer has just left the tracker.

The actor checks for idle exits every 100 ms and after commands that affect
an individual session. It counts an outstanding rotation hold as busy. When
an older HTTP stream finishes and a newer one is still open, one exit at a
time can pause new HTTP admission for up to 250 ms if it is eligible to go.
A new request gets the existing owner-not-ready response before dispatch.
The ingress can retry under its existing movement deadline. A
`rolling-update` ingress whose next backoff would exhaust the 500 ms
unchanged-owner wait can make one last attempt at 480 ms after a typed
owner-not-ready refusal. A caller that waited for an exit slot can make the
same final attempt 20 ms before its own original wait expires. The remaining
time covers permit acquisition, the fresh grant and owner lookup, and OPEN
dispatch. With `rolling-update`, a timeout waiting for an actor queue slot,
peer stream permit or envelope byte budget returns `not_dispatched`. Posting
the actor command or starting a peer envelope write makes a timeout
ambiguous (`unknown`). Only an explicit refusal before OPEN allows another
attempt. Admitted streams keep running, rotation holds retain their rules
and the actor adds no queue.
If the exit stays busy, admission resumes for at least 500 ms before another
pause. The final quarter and the overall stop deadline remain unchanged.

The window ends early once all exits have left and the owner has finished
writing their HTTP responses to peers. This includes requests handed to the
owner before its last exit leaves, even during the first authorization read.
A pending request still gets its own admission decision. An exit can already have seen
FORGET while DATA or FIN is queued for its ingress. Those peer writers get
only the time left in the same window, with their existing terminal timeout.
The `exits_let_go` event reports `peer_responses_pending` and the number
of local `peer_writer_failures` during the window. This counts failures
to send an HTTP admission or typed refusal as well as failures writing an
admitted stream. A handler cancelled before returning also counts once,
even while awaiting its first catalog read. A failed stream writer marks
the owner response aborted. The original
admission decision stands on a refusal. Local finish can still leave the final
packet buffered in QUIC. It does not confirm receipt by the ingress.
A call that stays open does not make the window longer. A second stop signal ends the process at once, as in any other step. The service manager has to allow for this time and about ten seconds more: `TimeoutStopSec` is 45 s for a cluster node in `deploy/aws` and `kill_timeout` 60 s on Fly.

**The order of a graceful stop (task row E1-39; asserted by `verify-e1-33-graceful-departure` and by `actor_shutdown_order_tests.rs`).** The marker is readable before any peer can find the stopping relay's probe unanswered. This used to be a known gap: the private peer listener stopped on the relay's shared shutdown token, which the actor's `close_all` cancels before it closes sessions and releases owners, so the listener was gone for the whole owner release and a peer that probed in that interval read a live beacon beside an unanswered probe and was unready until its next pass. The peer listener now has its own stop signal, and the sequence is:

1. `RunningRelay::shutdown` marks the relay stopping (`Draining`: its own `/readyz` is unready and it admits no public work from here on), closes the two public listening sockets (a separate stop-accepting signal: a new device or consumer connection is refused by the operating system, and connections already accepted are served until step 2) and asks the actor to shut down. An embedded relay has no listening socket; its host stops accepting.
2. The actor's `close_all` cancels the relay's shared shutdown token as its first step, which ends the public listeners and every background task on it, then closes every session with its terminal frame, drains terminals and runs every owner and claim release, each under its own deadline. The private peer listener is not on that token and keeps serving. The beacon is still present and still being refreshed.
3. The actor answers; `RunningRelay::shutdown` publishes the marker and deletes the beacon in one script (one bounded authority call, when the release was complete).
4. Only then does `RunningRelay::shutdown` stop the peer listener, on every path: the marker is written, or it could not be (a failed or timed-out write, an incomplete release, an actor that did not answer). The remaining tasks are joined.

What another relay sees, step by step:

| Step | Its probe of the stopping relay | A request it forwards to the stopping relay |
| --- | --- | --- |
| 1 (stop requested) | Answered. `Draining` withdraws the stopping relay's own readiness; it does not make it refuse an approved peer's probe during an ordered stop (`PeerReadiness::begin_ordered_stop`). | Served as before: the relay still owns its sessions and its actor still takes commands. |
| 2 (sessions ending, owners being released) | Answered. | The owner checks of the request's own route decide, as always. A session already ended has no owner record naming this relay: `OWNER_CHANGED`, typed and retryable, on the request's own stream, and the forwarding relay drops its cached route. A session not yet ended still has its record, but the actor's command queue is closed: a forwarded device control attachment is answered `503`, and a forwarded stream open ends without a response, which is what a request that races the end of its session has always got. No command is accepted after the queue closed, so nothing is dispatched to a device from here on. A stream admitted before this step receives its session's terminal frame over the still-open listener. |
| 3 (marker being written) | Answered. Nothing is owned. | `OWNER_CHANGED`, as above. |
| 4 (peer listener stopped) | Unanswered, with the marker beside it: excused on that pass. | Not routable once excused (`PEER_UNAVAILABLE`, `not_dispatched`, without a dial). |

A probe answered in steps 1 to 3 says what is true, that the process is alive and reachable; it grants nothing, the pin set and the route set that admit it are unchanged, and a trust withdrawal still closes it. A planned listener drain and a dropped relay do not take this path and refuse probes as before.

**Bounds.** The call keeps its bound: the actor is awaited for at most `RUNNING_RELAY_SHUTDOWN_TIMEOUT` (10 s), the publication adds at most one beacon operation deadline (2 s), and every join after it is cut off at the first deadline. The membership runtime ends after the peer listener (MPATH-07). `ClusterRelay::shutdown` used to end it first, and its end withdraws every peer pin and closes every peer connection. So in a relay process the connections closed at step 2, about 70 ms before the marker, and a request that was on its way made its relay unready, whatever the listener did. `verify-e1-33-graceful-departure` could not show it, because its fixture stops the two in the right order. What moved inside the bound is the peer listener's own stop, which used to run during the owner release and now follows the publication. If the marker cannot be written (the authority is away), the write runs into its deadline, the listener is stopped, the stop completes, and survivors fall back to the missed-beacon rule above: unready while the beacon is present, excused by two confirmations once it has lapsed. The listener's stop signal is no longer a child of the shared token, so three things stop it: `RunningRelay::shutdown` (step 4), `Drop` (at once: a dropped relay announces nothing and must not go on answering), and a bound for a relay whose shared token was cancelled and whose owner does neither (12 s, the bound of an ordered stop that began with the cancellation). When the shared token is cancelled by the relay itself (a task that failed), the relay is marked stopping at that instant, as before, and goes on answering probes until the ordered stop that follows has run steps 3 and 4.

**Measured (2026-12-12, macOS arm64, `verify-e1-33-graceful-departure`, ten runs each side; the gate holds the stopping relay between its marker and the rest of its shutdown and samples every survivor's readiness every 5 ms).**

| At the marker | Before (main `5514675f`) | After |
| --- | --- | --- |
| Peer connections the stopping relay still supervised | 0 in 10 of 10 | 2 in 10 of 10 |
| A survivor's fresh probe | unanswered in 10 of 10 | answered in 10 of 10 |
| Survivors that had already excused it | 1 in 10 of 10 (the probing survivor, by the marker) | 0 in 10 of 10 |
| Runs of unready samples on a survivor across the stop | 0 in 10 of 10 | 0 in 10 of 10 |
| Every survivor excused, after the stop returned | 5557 to 5667 ms | 5606 to 5665 ms |

**How often a survivor was actually unready before.** Not once in those ten runs, and not in four further runs of the old order with the owner release held for 2 s. The fixture does not show it: each of its peer paths is a UDP proxy, a probe of a stopped listener behind one runs into its 5 s deadline, and the pass that sent it therefore concludes after any release shorter than about 4 s, by which time the marker is there. Where the stopped listener's refusal reaches the prober at once (no proxy), the pass concludes inside the release and finds a live beacon and no marker. `actor_shutdown_order_tests.rs` constructs exactly that with a real relay, a real mTLS HTTP/3 peer listener and a second relay's real refresh pass, with the owner release held: on the old order the survivor is unready there (route `Unreachable`, "the server refused to accept a new connection"); on the new order its probe is answered and it is ready. So what the fixture measures is the order (the three rows above that changed), and the unready survivor is shown at the relay level.

**What the order does not change.** The time from the stop to the excuse is one refresh period plus however long the first probe after the stop takes to fail. In the fixture every peer path is a UDP proxy that outlives its relay, so that probe runs into its 5 s deadline, before and after; where the dial is refused it is quicker. The survivors are ready for all of that time, because the route's last proof is still fresh, and that is the property that matters to a load balancer. One way a survivor could still be unready after an ordered stop was not closed by the order: a request that uses a route observation cached before the stop (at most 5 s old, `MAX_OWNER_ROUTE_CACHE`) or resolved just before the release, and dials the stopped relay after step 4, fails at the dial and marks the route unreachable. The survivor then refused every caller with `CLUSTER_UNREADY` until its next refresh pass and that pass's probe, up to 10 s. **Since MPATH-07 that request settles it.** Right after the mark, a look for the marker begins, under the rules of a pass: no beacon, and a marker that names the boot whose beacon was last read beside an answered probe. Then the route is excused at once. A marker counts only if nothing was learned about the peer after its read began: an answered probe, another boot, a live beacon beside a failed probe, a reset of all probes, or the route being required anew. A look reads up to six times, with 1.55 s of pauses and at most 2 s for each read, goes on after such news while the route is still withdrawn, and ends as soon as the peer answers a probe. While requests go on failing at a killed relay, another look begins 200 ms after it, so that costs the authority about three reads a second from each relay that still sends there. It reads more than once because a stopping relay of an older release closes its connections shortly before it writes its marker. The owner of the route table applies the result only if the route is still withdrawn and its peer has not answered since the look began, so a marker read just before the peer came back never overrides that. Anything else changes nothing and counts toward no confirmation, so a killed relay, an earlier boot's marker, a live beacon and a failed read leave the survivor unready until its passes decide, as before. Each peer has one look at a time, in a task of its own that starts with the mark, so a caller that leaves does not stop it. In steps 2 and 3 the same request is answered `OWNER_CHANGED` and clears the cached route, which is what the listener staying up buys.

**Diagnostics.** `peer_readiness` reports `excused_routes` beside `reachable_routes`, and per-route state by node identifier includes `absent`. Metrics: `tunnel_relay_peer_routes_required`, `tunnel_relay_peer_routes_reachable`, `tunnel_relay_peer_routes_excused`, `tunnel_relay_peer_routes_excused_by_departure`, `tunnel_relay_departures_published_total`, `tunnel_relay_departure_failures_total`, `tunnel_relay_peer_departures_observed_total`, `tunnel_relay_beacon_writes_total`, `tunnel_relay_beacon_write_failures_total` and `tunnel_relay_beacon_read_failures_total`. A failed beacon write is counted and retried on the next period and never changes this relay's readiness. No endpoint, key or peer boot identifier is exposed. Entering and leaving the excused state is logged at `warn` with the peer's node identifier.

## Rebalancing idle exits after an update

`cluster.even_out_per_second` (M7-C269) defaults to zero. Set it to 1–300
on every relay to let each release up to that many idle exits per second.
This is separate from the planned shutdown window. An exit reconnects through
its normal balancer and may land back on the same relay. Leave capacity for
that outcome and for a full relay loss.

An enabled relay includes its exit count and whole seconds ready in the
optional `x-agent-tunnel-relay-load` header on the existing authenticated
private health response. The relay withholds its count while unready or
leaving and when its local sample is older than two seconds. A peer stores
the sample only after a successful empty response, with the proof for that
signed route. A missing or malformed header does not change health probe
success. Rebalancing pauses unless every other signed relay is reachable,
every count is at most 12 seconds old, and all relays report at least 30
continuous seconds ready. A real loss of local readiness restarts the
30-second interval even after recovery between polls. Sampling, the
load header and queued releases all check the same clock-offset and node
boot-fence states as `/readyz`. A clock warning or one outlier preserves
settling. A confirmed clock fault or a lost boot fence resets it. The membership
publisher checks both signed route sets and rechecks both trust deadlines
as it replaces the directory. If a signed peer key activates or expires
during that check, the publisher evaluates readiness at the change before
replacing the directory. Losing the proven pin resets settling when it
makes the relay unready. A surviving proof or a tolerated loss preserves
the interval. A synchronous read of expired trust also
restarts settling, even if the owner sees renewed evidence at its next sweep.
A catalog outage restarts the interval even if the peer admissions and
proofs survive. An ordinary renewal with usable evidence preserves it.
During recovery the relay withholds pre-interruption counts, including
delayed actor replies.
A failed peer within the configured tolerance cancels the release budget
but preserves local ready time if the relay stayed ready.
A mixed group with a peer that omits this header cannot
rebalance. An older release may reject an unknown configuration field.
Upgrade the binaries before setting it.

Above 125% of the group average a relay begins releasing its oldest eligible
exits, stopping when it measures at most 110% of the average. The count it
may still release before all peers answer again is bounded by its surplus.
The actor applies the 110% stop to its current count and the observed peer
counts, including when other exits left while a decision was queued. It
bounds the batch so no exit is released once this threshold is reached.
Independent departures and partial updates can only reduce that budget.
A change to the signed route set or a gap in the counts cancels it.
A peer that recovers between polls starts a new series of counts. Every
current peer must answer again before another release. Immediately before
each release the actor checks the signed targets, the probe evidence and
the observed counts again. A decision expires after one second or as soon
as its caller cancels. Only exits attached for at least one minute with an
available data carrier, settled ownership and no streams, held opens, queued
acknowledgements or active rotation are eligible. A release uses the existing `LET_GO` control message. The shorter
reconnect delay requires `tunnel-exit-node/rolling-update`. Repeated returns
with little net change trigger a one-hour pause (`exits_come_back`).
Rebalancing cannot recover a cut transfer or resolve an ambiguous side effect.

## Routing flows and failure behavior

Initial control arrival selects the ingress as owner when no lease exists and it has capacity. A different live owner receives the control connection through the direct peer route and decides whether the reconnect is permitted. The new ingress cannot unilaterally take over an unexpired lease. A redirect to a private peer URL is never returned to the CLI.

Data tickets are opaque random values with at least 256 bits of entropy. Their digests address bounded, short-lived registry records under the authenticated device scope; those records hold owner binding and one-use state. Include node ID and boot ID internally without exposing private addresses. Every ingress resolves this locator against verified membership, forwards to that exact owner, and lets the owner consume the ticket. A stale or reused ticket fails before stream-buffer allocation. Rotation candidates follow the same route and remain under the same owner.

**Opt-in relay-local tickets (M6-C980).** Building tunnel-relay with
`--features relay-local-tickets` keeps initial, rotation and recovery tickets
only in the issuing actor. The default cluster build still issues and spends
them in Redis. The feature changes neither the ingress route nor the owner
fence. A restart loses the session and its tickets together. Before attachment,
the owner reserves the ticket against concurrent use and reads the credential
and owner lease together on a Redis maintenance lane. Only an unanswered read
can be retried within the ticket lifetime. Installation rechecks the session,
fence, identity, owner token, lease and expiry. The operator's Redis transport
selection is independent of ticket storage.

A consumer request arriving anywhere authenticates, authorizes its target, and resolves the device owner. The owner repeats the admission check and creates the logical stream. Device control and data may be physically held by different ingress processes, but their state belongs to this one owner actor. Consumer and device ingress failure is therefore also a possible stream interruption; clustering does not make the edge sockets durable.

| Event | Required behavior |
| --- | --- |
| Peer connect fails before admission | Return `PEER_UNAVAILABLE`, `not_dispatched=true`; a bounded consumer-driven retry is allowed. The relay itself does not reselect an owner. |
| The authoritative owner lookup finds no live owner for an authorized consumer's device | `503 DEVICE_OFFLINE`, `not_dispatched`, on the unary echo, the echo stream and `http-forward/1`: the single relay's answer for a device with no session (task row M6-C147; it was `PEER_UNTRUSTED`). The ingress decides it from its own lookup (`OwnerRoutingError::NoLiveOwner`: no owner record, or one whose lease has expired), after it has authenticated the consumer, resolved the service and checked the grant, so an unknown device, an unknown service and a caller without a grant get the same `404`/`403` as before whether or not the device is connected. Every other routing failure keeps its code: a failed catalog read, an owner record for another scope or deployment incarnation, a malformed owner record, expired or mismatched destination trust and an unready membership are still `PEER_UNTRUSTED`; an absent or unreachable owner is still `PEER_UNAVAILABLE`. No peer message or Redis record changed. An owner that holds a live claim but has lost the device's session still answers the ingress `owner_not_ready` (`503 PEER_UNAVAILABLE`, `not_dispatched`, retryable): the ingress cannot tell that from any other owner-not-ready state without new peer information, and the retry is answered `DEVICE_OFFLINE` once the owner has released its claim. |
| Peer stream fails after dispatch | Cancel best effort, retain available outcome, return an explicit interrupted/unknown result. |
| Owner lease renewal times out | Stop new admission immediately; stop dispatch by safe deadline and invalidate tickets. |
| Redis partition persists | Enter unready/draining state; close sessions by safe lease expiry. Cached membership cannot extend ownership. When connectivity returns, the catalog reconnects only to the same verified primary `run_id`, never replays the failed command (the relay's cleanup worker makes a new, fenced attempt to release the owner records of sessions it ended, see "Owner release after an authority outage"), and readiness recovers in place; a changed `run_id` stays fail-closed recovery. |
| Membership verification expires | Reject peer work and close affected connections even if Redis presence is fresh. |
| Membership record re-signed at a higher version (same node and key) | **No interruption from the re-sign itself (M7-C80 in [tasks.md](tasks.md)).** A re-signed record for an unchanged node, boot, key, endpoint and server name, whose signed trust boundary did not shrink, *re-binds* every active peer admission to the new record version instead of invalidating it: the admission keeps its cancellation token, so every in-flight peer stream riding it survives, and its deadline moves to the boundary the fresh evidence supports -- never earlier than it already was. A re-sign that changes the key, endpoint or server name, shrinks the signed boundary, or no longer verifies still invalidates. A re-sign published between a reconcile's checkpoint fetch and its record read used to leave the runtime unready: the record's key window was judged at the earlier checkpoint-receipt instant, so the relay found no active local key, reported `PeerRejected` and revoked every admission. Record, key and re-bind windows are now judged at the record-read instant (M7-C170). A signer whose clock runs ahead of the relay's, inside the skew the verifier accepts, used to produce the same unready moment on a multi-host deployment; key activation now honours the same skew, so it does not (M7-C171, option (a)); a signer ahead by more than the 5 s bound is still refused. Any other re-sign that leaves the runtime momentarily unready still withdraws the pin set until the next refresh tick republishes it (M7-C86, M7-C90 and M7-C91 hold the fixes). `verify-m7-resign-stream` holds one consumer stream through a non-owner ingress across single and back-to-back re-signs. |
| Relay's own served key retired by its signed record | Unready and admission refused at the first `MissingLocalKey` pass; after two consecutive such passes every owned device session closes with `LOCAL_IDENTITY_RETIRED` and its lease is released by exact compare-and-release, so a successor claims at once (M7-C181). Transient reconcile or clock-offset failures only withdraw readiness. |
| Relay owner dies | Consumers receive interruption. Restarted in place (same `node_id`, fresh `boot_id`), the relay takes its earlier boot's owner records over at once (node boot fence); a relay that stays dead leaves each record to lease expiry, after which another relay may claim. No in-memory replay migration. |
| A second process starts with a running relay's `node_id` | The last process to start holds the node boot fence and takes the node's devices as they reach it. The earlier one learns it within 5 s (fence refresh) or at its next owner write, ends its sessions `NODE_FENCED`, answers `/readyz` `503` and refuses devices and public work while the other holds the fence; it does not exit and never writes over the other's fence. It serves again within one check after the other stops in order, and within about 67 s after the other is killed. |
| Relay process stops (killed, or host lost) | A reachable pair in a three-relay group can keep serving by default. Strict peers become unready until two passes confirm the beacon has lapsed or the peer returns. The stopped relay stays in membership (E1-14). |
| Relay is running but unreachable from a peer | Its beacon stays present. The peer counts the missing route against the configured tolerance for as long as the path is broken. |
| Beacon read fails (Redis slow or unreachable from the reader) | Not excused; counted. |
| Device reconnects to a new owner | Reset adapter sessions whose recovery contract excludes owner change, including v0 filesystem fids. |
| Device certificate revoked | Stop ownership/admission and terminate both device connections plus forwarded peer streams. |
| UDP blocked or peer identity mismatches | Fail route readiness explicitly; never disable verification or downgrade transport. A blocked path to a running peer is never excused by the liveness beacon. |
| Local lease expires while action runs | Stop further dispatch; best-effort cancel; completed external effects are not rolled back. |

Typed internal errors include `PEER_UNTRUSTED`, `PEER_UNAVAILABLE`, `OWNER_CHANGED`, `OWNER_EXPIRED`, `REGISTRY_UNAVAILABLE`, `AUTHORIZATION_STALE`, `RESOURCE_EXHAUSTED`, `DEADLINE_EXCEEDED`, and `OUTCOME_UNKNOWN`. Each contains scope, request/operation correlation, a retry hint, and execution certainty (`not_dispatched`, `dispatched`, or `unknown`). Public errors remove internal addresses and unauthorized identifiers.

## Coordination-store recovery limits

Redis replication is asynchronous and acknowledged writes can be lost across failover. `WAIT` improves acknowledgment of replication but does not turn Redis into a strongly consistent coordinator. A larger epoch from a failed primary can disappear, and two partitions can each appear authoritative. Do not describe CAS scripts, Redlock, replica acknowledgments, or Redis Cluster as a complete fencing proof. [Redis consistency limitations](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/), [WAIT guarantees](https://redis.io/docs/latest/commands/wait/)

The initial supported deployment therefore disables automatic Redis promotion for ownership. Persist Redis state and monitor primary process identity/role, but treat restart, restore, promotion, or ambiguous authority as a cluster-wide recovery event. All relay instances stop admitting work, disconnect/fence their device sessions, and become unready. A Redis topology change cannot automatically resume old leases.

The operator fences access to the old primary and quiesces every old relay incarnation before restarting service. Wait at least the maximum owner/device permission and membership trust lifetimes, including allowed clock skew, after fencing. If any old writer/relay cannot be fenced, remain unavailable. Issue a new deployment incarnation through the external membership authority, persist it outside Redis, obtain fresh checkpoints, and require all devices to establish fresh sessions. Restore only a verified durable catalog/signed-directory backup; do not restore live leases, presence, tickets or replay buffers. If the backup is incomplete or its role/incarnation is ambiguous, keep every service unready.

This supports a cluster of web servers while honestly retaining a coordination dependency. Automatic highly available ownership needs a separate design backed by a consensus/transactional fencing authority and device-enforced takeover proof. Redis can continue distributing keys and route caches in that design. That work must pass split-primary, stale-snapshot, and paused-owner tests before the supported topology expands.

## Bounded resources, cancellation, and operability

Each forwarding hop accounts for its own bounded buffers as well as the owner's end-to-end tunnel budget. A peer record has an eight-byte prefix: four-byte unsigned big-endian body length, one-byte record kind, one-byte flags (initially zero), and two reserved zero bytes. Recognized kinds distinguish a complete device data WebSocket message (kind 1), complete device control text message (2), ordinary consumer byte chunk (3), close (4), and keepalive (5). Reject unknown kinds/flags, nonzero reserved fields, and over-limit lengths before body allocation. WebSocket ping/pong handling remains at the ingress transport.

| Peer record kind | Maximum body | Maximum including eight-byte prefix |
| --- | ---: | ---: |
| Complete device data message | 65,600 bytes = 64-byte tunnel header + 65,536-byte payload | 65,608 bytes |
| Complete device control text message | 32,768 bytes | 32,776 bytes |
| Ordinary consumer byte chunk | 65,536 bytes | 65,544 bytes |
| Close message | 125 bytes, including close code and bounded reason | 133 bytes |
| Keepalive | 0 bytes; any body is a frame error | 8 bytes |

**Keepalive (kind 5)** is a record of the forwarded device-data stream only. The ingress relay sends one at the shorter of the 10-second device keepalive interval and one third of its configured peer idle timeout, whether or not the device is idle. The owner answers each one it receives with exactly one keepalive and never sends one unprompted; the ingress does not answer the answer, so the exchange cannot amplify. A keepalive is not device data: it does not enter the owner's session actor and touches no sequence, credit, or device-data counter. It is charged as an eight-byte record against the stream and connection budgets while in flight, and it is outside the control forwarding class. Each send is bounded by the five-second record send budget like any other record; a peer that cannot take eight bytes in that time ends the carrier, as it would for a data record.

Each relay reads a forwarded data stream while it waits to write to it, so two relays whose streams are full both ways never wait for each other (task row MPATH-10).

The peer idle timeout keeps its purpose. Each side of a forwarded data stream holds one absolute receive deadline that only a record from the other relay moves forward: a tick, a device frame, or the owner's own output does not. A relay that hears nothing at all, keepalives included, for the peer idle timeout resets the stream. On every other peer stream (forwarded control, consumer, unary) and in place of the data stream's attachment ticket, a keepalive is an unexpected record and is refused as that stream refuses any other unexpected kind.

Compatibility: kind 5 is new. A relay that predates it rejects the record as an unknown kind, a frame error, and the forwarded data socket closes; a newer owner behind an older ingress receives no keepalives and resets an idle forwarded data stream at the peer idle timeout, as before. Mixed-version clusters are not supported in this alpha ([operator.md](operator.md), upgrade row), so every relay in a cluster must carry this change together.

Keep byte ceilings of 256 KiB (262,144 bytes) per peer stream and 8 MiB (8,388,608 bytes) per peer connection, with at most 128 concurrent request streams per peer. These budgets count encoded prefixes, queued bodies, and any in-progress reassembly reservation across both directions. A stream therefore holds at most three complete maximum-size data records (196,824 bytes); four would need 262,432 bytes and must block. A connection holds at most 127 such records (8,332,216 bytes); 128 would need 8,397,824 bytes and must block. The per-connection limit applies to the sum of all streams, not a full independent allocation for each stream.

What blocks is the one record that finds no room: it waits until room is given back, no longer than the one deadline of its send, and other streams go on (task row M7-C257). A request whose envelope waited in vain was not sent, and its caller is told so. The records that a relay sends leave room for one more of the largest size in each of these budgets, so that what it receives can always go on: with both ends full of records they are sending, neither could read what empties the other. A record that arrives waits for room too, and its stream is not read meanwhile, which HTTP flow control tells the sender. The same holds for the bound of all connections together.

Over the TCP transports the HTTP/2 library also keeps the header of a request that its caller gave up before it was looked at. A connection may have eight times its streams of these before it ends (task row M7-C256): 1,024 at 128 streams, or about 16 MiB of headers in the worst case. That bound grows with the streams of a connection, so whoever raises their number checks it again.

Reserve the complete record's charged size before reading/allocating its body, even when HTTP/3 splits it across many reads. Moving an owned buffer between parser and queue transfers its charge; any extra copy is charged separately. HTTP/3 implementation buffers, request-envelope allocations, task metadata, and socket windows need separate bounded budgets under the deployment-wide memory ceiling. Control forwarding has its own queue/admission class: each stream may hold at most 16 queued records within a 64 KiB encoded-byte ceiling, whichever is reached first; two maximum control records already exceed that byte ceiling. The class is counted for each stream and not for the connection, because every forwarded request begins with a control record, its envelope, and would otherwise be refused for what others hold (task row M7-C255). A request that finds no room for its envelope was not sent, and its caller is told so. Renewal messages retain their tighter 2 KiB limit and 32 KiB directional queue caps above.

Read from an upstream body only when downstream credit and queue space exist. HTTP/3 flow control does not replace per-user/device limits or application credits. Reserve bounded room for terminal errors/cancellation; a saturated file transfer cannot prevent cancellation from being processed. Rate-limit rejected opens and authentication failures so they cannot exhaust tracing or CPU budgets.

Cancellation maps to the protocol's operation cancellation plus HTTP/3 stream cancellation/closure. Releasing buffers and ending an HTTP stream is not proof that a local write, ACP turn, MCP tool, or click stopped. The owner records terminal state when known and preserves the ambiguity when it is not. Do not retry a partially forwarded request body automatically.

Implement explicit state machines for peer trust, peer connection lifecycle, owner lease, forwarded stream, and tunnel rotation. Keep network handlers thin: parse bounded input, authenticate, call typed core operations, map errors. Use one owner actor per device, bounded channels, cancellation tokens, injected clocks/registry interfaces, and a task supervisor that joins children. Avoid shared mutable maps with authorization decisions spread across unrelated handlers.

Structured spans follow `ingress -> peer stream -> owner -> tunnel stream -> adapter operation`. Record deployment/node/boot, owner epoch, socket generation, peer key ID, trace/request/operation IDs, membership version, admission decision, queue bytes, lease remaining time, and closure cause. Hash or restrict tenant/device identifiers where required by audit policy. Never record keys' private material, tokens, certificate PEM bodies, raw paths, file bytes, prompts, screenshots, or arbitrary forwarded headers.

Peer faults are reported as one bounded `(role, stage, cause)` tuple per request on the relay's own snapshot, recorded before the owner state it refers to is unregistered. The stages follow one direct request through the cluster: `validation` (readiness, route and envelope identity on the ingress, or the destination and lease checks on the owner), `pool_connect` (pooled QUIC/HTTP/3 connection and signed-binding recheck), `stream_permit_checkout`, `sender_lock` and `h3_dispatch` (transport request-stream admission, where a planned GOAWAY is observed; since 2026-11-18 requests on one connection are no longer serialised behind a sender lock, so `sender_lock` stays in the vocabulary but is never reported, and time waiting for stream credit is attributed to `h3_dispatch`), `envelope_send`, `head` (waiting for the owner's response head), `body` (forwarding or receiving consumer records on either side), `lease` (the authoritative owner claim re-read before the public stream commits, or a forwarded request whose owner lease has lapsed) and `owner` (the selected owner's own admission decision). Causes are a closed vocabulary derived from the typed runtime error; no error text, payload, credential, endpoint or path is retained. See [runtime.md](runtime.md#debugging-and-deployment-contract) for the snapshot shape and the harness gates that verify it.

Metrics use bounded labels for state, error kind, and adapter. Include lease renewal latency/failure, ownership changes, stale-owner rejection, trust expiry, certificate rotation, peer RTT/reconnects, active streams, credit wait, buffer high-water marks, and unknown outcomes. Put node/device IDs in restricted traces or diagnostic snapshots, not unbounded metric labels.

Planned relay diagnostics expose redacted peer status, certificate fingerprints/expiry, membership freshness, owner counts and lease margin, UDP probe results, and resource limits. Planned client CLI diagnostics expose server certificate validation, device certificate expiry, current epoch/generation, reconnect cause, local exports, and recent operation status. Status commands are read-only and must not trigger desktop actions or mount writes.

## Implementation and acceptance gates

1. Freeze typed identity/envelope/error schemas and pure lease/rotation models. Property-test token comparison, expiry, ticket consumption, deadline handling, and bounded queues with an injected clock. Review the single-authority assumptions explicitly.
2. Build an Axum mTLS device listener and separate private HTTP/3 listener. Prove bidirectional bodies, cancellation, backpressure, handshake client authentication, ALPN, invalid-certificate rejection, and UDP deployment behavior with real sockets. Pin dependencies only after this spike.
3. Implement the membership issuer/publisher integration, signed Redis records, bootstrap checkpoints, least-privilege ACLs, renewal/revocation, and key overlap. Test forged keys, stale versions, equal-version conflicts, wrong deployment/role, publisher loss, expired records, and cache restart.
4. Add owner acquisition/CAS renewal/release and challenge-bound device fencing. Test duplicate daemon identity, stale boot IDs, lost replies, process pauses, clock/resume boundaries, lease partitions, registry restarts, and counter rollback. Fail closed on every uncertain authority path.
5. Connect three relay nodes, three devices across two users, and concurrent consumers. Force control, active data, replacement data, and consumer ingress onto different nodes. Prove direct owner routing, ticket one-use/key binding, isolation, the socket bound, and rotation through at least three generations.
6. Kill owner and ingress processes independently; partition UDP and Redis separately; saturate a file stream while cancelling an ACP/MCP fixture operation. Verify bounded memory, useful traces, explicit interruption, and no automatic replay of unknown side effects.
7. Exercise a staged key rotation, revoke a connected peer/device, miss all Pub/Sub hints, and restart from stale Redis/local snapshots. Measure connected and partitioned revocation bounds. Demonstrate the documented quiesce/incarnation recovery procedure.
8. Run rolling upgrades with negotiated versions, incompatible-peer rejection, `GOAWAY`, and bounded drains. Existing streams may end explicitly; do not require invisible migration of in-memory sessions. Keep the repository private and use only synthetic fixtures/disposable desktop VMs.

Additional boundary tests required before admission of real adapters:

- Forward a legal 65,600-byte data WebSocket message and a 32,768-byte control message byte-for-byte through different ingress and owner nodes. Test ordinary consumer chunks at 65,536 bytes, every eight-byte-prefix split, fragmented body reads, exact limits, limit-plus-one rejection before allocation, invalid record kind/flags, and bounded close reasons. Confirm the three-record stream and 127-record connection ceilings, prefix/copy accounting, and control-queue backpressure without truncating valid messages.
- Keep the Redis ownership confirmation healthy for 20 seconds while partitioning catalog reads or stopping authorization replies. Advance the device clock to the five-second authorization deadline with decoded 9P mutations and an ACP/MCP fixture action queued behind an await. None may begin after expiry; already dispatched work retains its actual/unknown outcome. A late reply must not revive the reset stream.
- Exercise fresh and nearly expired cached catalog snapshots, challenge queue delays, response queue delays, duplicate/stale nonces, out-of-order replies, owner changes, context reuse attempts, grant revision/scope changes, explicit revocation, and suspend/resume. Prove that every accepted deadline is at most challenge start plus returned remaining lifetime, never response receipt plus five seconds, and that refreshing one context cannot refresh another.
- Run all 64 authorization contexts while rotating saturated data sockets. Measure the two-second refresh cadence and bounded roster/control queues; delayed or dropped control traffic must fail closed rather than accumulate snapshot fragments or extend permissions. Verify prompt local-policy invalidation and rejection of oversized/multi-context confirmations before per-context allocation.

**Own served key retired, node removed, or unready too long: ownership is surrendered (task rows M7-C181, M7-C182, M7-C184, M7-C185, M7-C186, M7-C187).** Readiness alone did not give ownership up. Before M7-C181, a relay whose own served key its signed record stopped approving went `Unready(MissingLocalKey)` and refused new admissions, but it kept every device session it owned and its maintenance tick kept renewing their owner leases for as long as its Redis connection lived; the lease was measured still valid 45 s after the relay went unready. `m7_deployment_spki_replacement` passed only because its old Redis proxy cut every forwarded connection after 5 s (M7-C177), which stopped the renewals. The same held for every other unready reason. The behaviour now:

- **What triggers it.** `MembershipRuntime::ownership_surrender_cause` names one of four causes, most specific first; nothing else does.
  - *Own key retired (M7-C181).* The pass concluded `MissingLocalKey`: this relay's own verified record, at or above the checkpoint's minimum version, does not list the served SPKI, or lists it revoked or not yet active. An *expired* local key is `CheckpointExpired` and is not this trigger.
  - *Node removed (M7-C182, case (a)).* The pass concluded `MissingLocalMembership` because a fresh signed checkpoint does not name this node at all. That is a signed removal. The catalog never deletes a removed node's record; that record is skipped (M7-C185, below), so this is exactly what the removed relay itself concludes.
  - *Record below the minimum (M7-C182, case (b)).* The pass concluded `MissingLocalMembership` because the checkpoint names this node but no record for it reaches its minimum version: any record the catalog holds for it is older, and is skipped. That is what a publish race produces -- the authority named a version whose record has not reached Redis yet -- so it is **not** confirmed by passes but by time (below).
  - *Prolonged unready (M7-C184).* Membership has been unready for longer than the bound below, counting only passes that are neither `CatalogUnavailable` (Redis unreachable), `Cancelled` (shutdown), nor a shared control-plane outage (M7-C186, below). This covers `MembershipRejected`, `UnknownAuthority` from a record signed by an unknown key, `CheckpointExpired` with Redis up, `PersistenceUnavailable`, and either case above if its own rule has not fired.
  - Clock-offset health (M7-C175) is not membership state and never triggers a surrender; a single failed pass never does either.
- **Records the checkpoint does not ask for (M7-C185).** The catalog keeps a removed node's record: it never deletes it, and a publish refreshes the whole directory's expiry. Before M7-C185 that record failed verification (`NodeNotInCheckpoint`) and so failed **every** relay's pass as `MembershipRejected` -- with M7-C184, every node removal would have disconnected every device in the cluster at 95 s. Each pass now selects records by their claimed node and version against the checkpoint **before** verification: a record for a node the checkpoint omits is skipped, and a record below its node's minimum is absent for that node only (for this relay's own node, that is case (b) above). Selecting before verification matters because the shape and window check runs first inside verification: a removed record that has also expired would otherwise still fail the pass. Skipped records are never signature-checked; that is harmless, because a skipped record is never retained, bound or routed to. Everything else stays fatal: a bad signature, non-canonical encoding, a rollback, an equal-version conflict, and any unexpired record at or above its node's minimum that fails any check.
- **Another node's lapsed record (M7-C187).** **Coordinator decision under the owner's delegation (2026-09-28).** A publisher that keeps a node in the checkpoint but stops re-signing its record -- a stuck per-node publish, or a node being drained without removal -- used to fail every relay's pass once that one record expired (`Expired` from the window check inside verification), and after M7-C184 the whole cluster surrendered at 95 s. Another node's record whose claimed expiry is more than the accepted clock skew in the past -- the exact instant verification would report `Expired` -- is now absent for that node only: selected before verification like M7-C185, never signature-checked, never retained. That grants nothing and fails closed for routing to it: route targets and peer binding re-check the retained record's own window, so a lapsed peer has no route and no peer admission, and a relay that never saw the record fresh (started or restarted after it lapsed) has nothing for that node at all. **One carve-out, so that "absent" never leaves something routable:** a lapsed record at a version above one this relay retains verified and still inside its window (plus skew) is not skipped. Publishing an already-expired revision is how a publisher withdraws a node's live record (`m7_live_membership` relies on it), and skipping the revision would leave the superseded record routable, so it stays fatal as before. A stuck publisher never reaches the carve-out: its node's last record is the one retained, and with uniform lifetimes any older one lapsed first. The carve-out is bounded: it holds only while the retained record is inside its window plus skew, and that record expires at most one record lifetime after it was issued, so a withdrawal blocks `Ready` for at most record lifetime + skew after it appears (65 s with the defaults), below M7-C184's 95 s. After that the retained record has lapsed too and the revision is absent for that node; without the bound the withdrawal would block `Ready` indefinitely and surrender the cluster. **This relay's own lapsed record is unchanged**: it is still verified, the pass fails on it (`Expired`), readiness reports `CheckpointExpired` once its trust window has lapsed (or `MembershipRejected` for a lapsed record never retained), and it counts toward M7-C184 while any other named record is fresh. Everything else stays fatal: a bad signature, non-canonical encoding, a rollback, an equal-version conflict, and any record still inside its lifetime plus skew that fails a check. The publisher-outage signature of M7-C186 is judged over every record independently of this selection, so every named record lapsed is still a shared outage.
- **Shared control-plane outages (M7-C186).** **Coordinator decision under the owner's delegation (2026-09-27), quoting the owner: "You work through the trade offs and make a decision".** A whole-cluster outage of the checkpoint authority or of the membership publisher leaves every relay equally unready, so surrendering devices would give them nowhere to go and only cause a reconnect storm. Two pass signatures therefore neither accrue prolonged-unready time nor advance the case (b) run: an authority failure every relay sees alike (a transport failure, a deadline, a 5xx, `408`, `429`, or an unusable answer), and a fresh checkpoint with no record for any node it names still inside its signed lifetime. Any other 4xx from the authority -- a `401` or `403` refusing this relay's client certificate -- is about this relay and counts, as does this relay's own invalid authority configuration; exempting those would let a decommissioned relay keep its devices. A TLS-level refusal surfaces as a transport failure and stays shared. The publisher is one operator component that signs every node's record (relays never write their own), so a publisher outage lets every record lapse together; that is the second signature. It is judged from each record's claimed node, version and expiry before verification, and it only decides whether a pass counts, never what is trusted. The trade-off, accepted: a single relay partitioned from the authority, or in a one-node deployment, keeps its sessions -- unready, serving existing streams -- until its leases or the other rules resolve it. One cluster-wide case still counts, recorded rather than hidden: a publisher that starts signing with a key no relay trusts yet makes every relay's pass fail and surrenders the cluster at 95 s. (A publisher that lets one named node's record lapse no longer does: M7-C187, above.) **Operators must distribute a new publisher key to every relay's trust bundle before signing with it.**
- **How long it must persist.** Each rule is confirmed by completed reconcile passes, never by the absence of one, and any pass that concludes differently restarts it, so a surrender can only be later than its bound, never earlier. Between passes the conclusion stands: the trust window of an earlier `Ready` pass lapsing does not replace `MissingLocalKey` or `MissingLocalMembership` with `CheckpointExpired` (M6-C276). Those two are concluded only by a later pass that verified a fresh checkpoint and every record and withdrew every admission, so the older window has nothing left to expire; before that fix a confirmed surrender, and the approval of a staged successor key (M8-C65), went away when the window lapsed and came back at the next pass. Every other readiness still reads `CheckpointExpired` once the window has passed.
  - Own key retired and node removed: `OWN_KEY_SURRENDER_CONFIRMATIONS` = 2 consecutive passes with that conclusion -- the one that first observes it and one independent confirming read. **Coordinator decision under the owner's delegation (2026-09-27):** one pass is never enough, so a single bad read cannot close a fleet of sessions. The confirming pass is simply the next completed one, so the surrender starts *no later than* about one reconcile interval (1 to 5 s by configuration) after the first observation; that is an upper bound, not a guaranteed gap (a pass woken by a membership notification can confirm sooner). No minimum elapsed time is added: each pass fetches its own nonce-bound checkpoint and re-reads the catalog, so the confirmation is independent evidence whatever the gap, and the one case that needs time to settle, the publish race, has its own bound.
  - Record below the minimum: persisted, between the first and the latest pass that each observed it, for one membership record lifetime plus the clock skew -- 65 s at the configured maxima (60 s + 5 s), derived from the running configuration. **Coordinator decision under the owner's delegation (2026-09-27), quoting the owner: "You work through the trade offs and make a decision".** A live publisher re-signs within one record lifetime, so a gap still there after a lifetime plus skew is a publisher that is not going to publish this node, not a race in flight; two passes would surrender on the race itself.
  - Prolonged unready: unready time confirmed by consecutive counted passes longer than the longest owner lease plus that same margin -- 30 s + 65 s = 95 s at the configured maxima. **Coordinator decision under the owner's delegation (2026-09-27).** The lease is the point: a relay that stopped renewing would have lost every device within one lease, so an unready relay that keeps renewing should not hold them much longer. The margin keeps the rule clear of every routine window: a missed re-sign or a publish race heals within a record lifetime plus skew, the default rekey convergence hold is the same 65 s and never makes the relay unready (and M8-C65 removed the one path where it did), and every more specific rule fires first. An interval with an uncounted pass (`CatalogUnavailable`, or a shared outage) at either end adds nothing: the relay cannot renew leases while Redis is unreachable, so they lapse on their own, and neither outage is held against it afterwards. Accrued time also does not surrender while the latest pass is uncounted. A `Ready` pass resets the clock.
- **What it does.** A watcher (`ownership_surrender_loop`, spawned in `start_cluster`, polling retained in-process state every second, never Redis) asks the relay actor to close every owned device session with the cause's typed reason: `LOCAL_IDENTITY_RETIRED` (own key), `LOCAL_MEMBERSHIP_WITHDRAWN` (node removed, record below the minimum) or `MEMBERSHIP_UNREADY_PROLONGED`. **The actor re-evaluates the cause itself, immediately before it collects the sessions**, so a re-sign that restores membership while the request is queued closes nothing (review of #228). Closing removes the session, so its lease is no longer renewed, and queues its exact owner token on the owner cleanup worker, whose atomic compare-and-release deletes only that token (a successor's lease is never touched; the bounded-queue backlog of M6-C186 applies). A successor can claim at once. The watcher repeats while the cause holds, which also closes a registration that was already in flight when the first surrender ran.
- **Admission.** New device and consumer work is already refused from the first unready pass, because public admission is `PeerRuntime::is_ready`, which requires membership `Ready`, and `/readyz` is that call with the E1-43 evidence condition added, so it is never ready while admission refuses.
- **Recovery.** A pass that returns membership to `Ready` resets every count, and the relay may own devices again.
- **Rotation (M8-C65).** A relay mid-rotation whose publisher withdraws the predecessor before the convergence hold elapses goes `MissingLocalKey`. `local_key_approval` answers from the retained evidence in that one unready state (the pass verified a fresh checkpoint and every record; only the *served* key is unapproved), and the rotation switches to the staged successor on its next tick instead of waiting out the hold: nothing the relay serves is approved any more, and peers converging on the same record reject the predecessor too. The switch clears own-key passes counted against the predecessor and requests a reconcile, so the relay is normally `Ready` again before a surrender is confirmed. If the rekey tick and two reconcile passes race at a 1 s interval, the sessions are surrendered once and the relay then recovers; that is the fail-closed outcome, not a deadlock.

The evidence is the actor tests in `crates/tunnel-relay-engine/src/actor_own_key_surrender_tests.rs` (each cause, its controls, the derived bounds, the queued-request re-check, the stale-record acceptance tests of M7-C185, the shared-outage controls of M7-C186 and the lapsed-peer-record tests of M7-C187), the rekey tests in `crates/tunnel-relay/tests/m7_readiness.rs` (`m8c65_*`, and a routine rekey that never demands a surrender), and `m7_deployment_spki_replacement`, which passes with a proxy that keeps established connections.

Cluster readiness requires valid local identity, a fresh membership checkpoint/record, verified coordination authority, enough fresh routes under the configured peer-loss policy (E1-14, M7-C243), and capacity to honor limits. A liveness endpoint may remain healthy during a registry outage while readiness becomes false. The first release must publish measured limits and known interruption cases, not merely a three-process startup demonstration.

**`/readyz` never answers from route evidence a trust change has overtaken (task row E1-43).** The route table is replaced only by a refresh pass, while signed membership is reconciled on its own task. Between a publication and the next pass the table still held the routes of the previous record set, so after a trust change — a peer key withdrawn or retired, a record re-signed with other keys, a member added or moved to another endpoint — a relay answered `/readyz` true, and then, at that pass, reset the affected route to `Pending` and refused public work `503 CLUSTER_UNREADY` until its probe completed: up to `min(membership_reconcile_seconds, 5)` seconds of a readiness answer the relay was about to withdraw. `/readyz` and the readiness metric are now `PeerRuntime::reports_ready`: `is_ready`, and the installed evidence covers the route set signed membership approves at the instant of the read (every required route installed under the same node, endpoint and server name, with its pin set unchanged or the key its last probe authenticated still approved). That is the rule the install itself applies (`RequiredRoute::survives`, M8-C30), so `/readyz` is unready exactly where the next pass would have withdrawn readiness and nowhere else: a record that re-signs the same keys, adds a key (a staged rotation overlap) or retires a key the peer was not presenting changes nothing. The refresh loop also waits on membership publications and runs its pass at once when one leaves the evidence behind, so the interval is the re-probe and no longer waits for the tick; a pass leaves the evidence current whatever its probes find, so one publication starts at most one pass.

**Public admission is unchanged and stays on `PeerRuntime::is_ready`; no public answer changed.** Between the publication and the pass a request is judged on its own route, as before: one for a device owned by a peer whose proven key was withdrawn is refused `503 PEER_UNTRUSTED`, `not_dispatched`, at the peer binding (`ingress`/`pool_connect`/`membership` in the fault stages; `verify-m7-membership-hint-drop` and IN-05 require exactly this), and one for any other route is served. Once the pass has installed the new set the route is `Pending` or unreachable and the answer is `503 CLUSTER_UNREADY`, also as before. **What did change is how long the first of those two answers lasts.** The interval between the publication and the pass was up to `min(membership_reconcile_seconds, 5)` seconds and is now about the time it takes the loop to wake, so in a relay started by `serve` or by the addon a request for a peer still presenting a withdrawn key meets `CLUSTER_UNREADY` almost at once where it could meet `PEER_UNTRUSTED` for some seconds before. Both are `503`, `not_dispatched` and retryable, and `CLUSTER_UNREADY` was already the answer from the pass onward (the failure table's "peer identity mismatches: fail route readiness explicitly"). The in-process production fixture (`tunnel-test-harness`'s own copy of the refresh loop) is deliberately left without the wake: `verify-m7-membership-hint-drop` observes the per-route refusal in that interval, and with the wake the pass wins the race (run 3 of 3 red with it, 3 of 3 green without). A first version of this change put the evidence check into `is_ready` itself; it answered `CLUSTER_UNREADY` where the gate requires `PEER_UNTRUSTED` and was withdrawn for that reason. The statement that readiness and admission are one decision therefore now reads: `/readyz` is never ready while admission refuses; on every other path they withdraw and recover together; and they differ only between a trust change and the pass it starts, when `/readyz` is already unready and admission is still deciding per route. Since M7-C243 a changed peer counts as a missing one, so `/readyz` drops only where a missing peer would make it drop: always with `tolerated_unreachable_peers = 0`. What remains there: `/readyz` drops for the re-probe after such a change (normally milliseconds; a whole refresh interval when the peer is not yet serving an approved key and the probe ends `PeerIdentityMismatch`), a caller that read ready just before the publication can still be refused, explicitly and `not_dispatched`, and a key that leaves its validity window by the clock alone, with no publication, is acted on at the next tick as before. `cluster_unready_refusal` debug lines carry `route_evidence_current`. Evidence: `readiness_is_withheld_where_the_next_install_would_reset_a_route` (the decision table, checked against the install on a copy of the table) and `readiness_is_withheld_from_a_trust_change_until_the_route_is_proven_again` (real QUIC peers: ready after an added key; after the proven key is withdrawn, with no pass run, `/readyz`'s read is unready while admission still admits; after the pass both refuse), both in `crates/tunnel-relay`, and `verify-m7-membership-hint-drop` for the public answer. Not covered by a test: the loop's wake on a publication, which is read from `peer_refresh_loop`, and the measured length of the interval in a cluster.

Reachability is measured independently of the responder's own readiness. `GET /internal/v1/health` is "Authenticated version/readiness metadata, bounded response", so a relay answers an authenticated peer's bounded reachability probe whether or not its own cluster prerequisites currently hold: a route whose purpose is to report readiness cannot require the responder to already be ready. Gating that probe on the receiving relay's readiness makes each relay's route readiness depend on its peer's readiness, so a relay next to a starting, degraded, or flapping peer cannot converge even though the peer is reachable, and it makes "peer starting" indistinguishable from the blocked-UDP case which must "fail route readiness explicitly". Withdrawing readiness therefore drops reachability and capacity evidence and fences the route revision — `/readyz` and public admission fail closed at once — while keeping the verified route and pin set installed as the signed evidence of which peer certificates are approved. **Which unready states keep the installed pin set is a recorded owner decision, but its implementation (M7-C86) is held**, together with the shared pin wiring (M7-C90) and the republication on return to `Ready` (M7-C91) that were built with it: each of those changes, measured on its own and in combination, regressed `verify-m7-trust-expiry` against `origin/main` (base 20 of 20; the wiring without the split 10-18 of 20), so none is in effect. Every unready reason still withdraws the pin set, and the serving relay and the fixture keep their separate wiring. Two readiness reasons were separated and are in effect: `missing_local_membership` also covers a candidate that verified cleanly but holds no record for this relay at or above the checkpoint's minimum version (it used to report `membership_rejected`), and `missing_local_key` names a relay whose own certificate is not an approved key of its own record; both still withdraw the pin set today.

**Attributing a peer-reset close to trust expiry does not depend on the pin set.** This describes existing behaviour, not a mechanism added for it. A relay that observes a peer reset a pooled stream attributes it to trust expiry on positive evidence about the *admission*: its own invalidation dispatcher recorded `TrustExpired` for that edge, or the monotonic deadline it derived at admission from the signed trust window has passed. What the pin set happens to contain is not evidence either way, and an explicit different invalidation reason — revocation, a record replacement — is never reinterpreted as expiry.

When reconcile first observes an admission whose existing monotonic deadline
has already passed, it records `TrustExpired` even if the candidate renews the
record or can no longer bind the expired key (M6-C232). It never renews that
admission. A revocation or replacement already latched before expiry keeps its
first cause. This classification uses the admission's passed deadline; it adds
no expiry inference from a remote close or the contents of the pin set.

A stronger rule was written here and reverted: that attribution should instead key on `VerifiedPeerBinding::valid_until`, the earlier of the record's and the authorising key's expiry. Instrumentation refuted the premise. In the measured configuration the governing signed boundary is the trust/checkpoint window, which the monotonic deadline already carries and which is *earlier* than `valid_until` — 11:42:26.741 against 11:43:21.399 on the same admission — so a `valid_until` arm could only fire later than the arm that already exists. That ordering is not guaranteed in general: `valid_until` is the earlier of the record's and the authorising key's expiry, and a key can leave its own window while the record carrying it stays valid, so a different deployment could order them the other way. See M7-C83 for the samples.

A derivation failure — a malformed digest — fails closed to an empty snapshot. Independently of the M7-C86 proposal, a pin proves only that a certificate was approved when the set was published: the signed record and key windows are enforced at admission (`bind_peer`/`admit_peer`), not by the pin set, which carries no validity of its own, and every forwarded stream checks its admission token against membership. A dial that does meet an empty snapshot is refused with a typed pre-dispatch outcome — nothing is written, so the consumer is told `not_dispatched` with a bounded retry hint rather than an unknown outcome it must not retry. Readiness and public admission are one decision, not two: the public admission gate is a single readiness read and `/readyz` is that same read with one further condition (the E1-43 evidence check, above), so `/readyz` is never ready while admission refuses, they withdraw and recover together on every other path, and they differ only between a trust change and the refresh pass it starts, when `/readyz` is already unready. Route readiness can still recover before a selected owner has finished re-establishing its device session; that owner answers with the documented bounded retry — `PEER_UNAVAILABLE`, `not_dispatched`, with a retry hint — which is a correct typed outcome a consumer may retry, not a readiness failure. Probe admission itself stays fail-closed: completed mTLS against the approved pin set, a relay-role certificate, and a node identifier and SPKI digest matching a currently verified route target. An unverified, wrongly pinned, wrong-role, or unapproved peer is refused, a relay with no installed route set refuses every probe, and the exchange grants one bounded payload-free stream with no owner, ticket, or dispatch state, so it is never a path around admission.
