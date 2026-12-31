# Reusable Agent Uplink crates

Rust hosts can use [OAuth device authorization](device-authorization.md)
and customize [caller authentication](caller-authentication.md),
[trusted ingress](embedded-ingress-policy.md), [fixed HTTP mounts](embedded-http-mounts.md)
and [Redis catalog partitions](redis-partitions.md).

**The default WebSocket client works without the relay’s HTTP/3 stack
or Cargo patches.** Enabling the [MASQUE client](device-transports.md)
or embedding a relay requires [three root overrides](#distribution). To build a smaller endpoint, start with
`tunnel-protocol` and choose the supporting libraries below.

The workspace has 54 members. Ten libraries separate device signing, identity,
authority values, device-side computer-use dispatch, supervised child-process
mechanics, CONNECT-UDP, direct service calling, the relay cluster control plane,
the relay engine and the core M2 device session runtime from the products and
fixtures built on them.
HTTP profiles and filesystem records now live beside their codecs. Existing
imports use re-exports of the same Rust types. The [data-flow diagram](crate-data-flow.md)
shows how these libraries fit together and where each service crosses the
private HTTP/3 link.

## What to depend on today

| Consumer | Smallest useful starting point | Responsibility the caller retains |
| --- | --- | --- |
| A simulator or another tunnel endpoint | [`tunnel-protocol`](../crates/tunnel-protocol/src/lib.rs) for `Frame`, `StreamState`, `control_journal::ControlJournal`, `rotation::RotationState` and device proof transcripts | Authenticate each socket, drive timers and I/O, bind physical generations and commit after drain. |
| A device or operator that needs TLS and key proof | [`tunnel-identity`](../crates/tunnel-identity/src/lib.rs) for PEM, certificate roles, AWS-LC TLS configuration and signing | Direct device/peer APIs enforce the AWS-LC provider and ML-DSA-65 certificate policy; bind keys to the correct socket and enforce enrollment and trust policy. Generic compatibility builders remain available for embedded and CloudFront paths. |
| A host that needs a device-bound signing key | [`tunnel-device-key`](../crates/tunnel-device-key/src/lib.rs) implements `rcgen::RemoteKeyPair` and `rustls::sign::SigningKey` | Store the opaque reference privately. Choose [a storage policy](device-certificate-lifecycle.md#where-the-device-key-lives) and handle device replacement. |
| A catalog, publisher or relay component | [`tunnel-authority-core`](../crates/tunnel-authority-core/src/lib.rs) for identity values, clock bounds and recovery proofs. [`tunnel-cluster`](../crates/tunnel-cluster/src/lib.rs) adds verified membership and peer framing. | Perform online token, grant and ownership checks through the catalog. |
| A gateway or HTTP adapter | [`tunnel-http-forward`](../crates/tunnel-http-forward/src/lib.rs) for `Profile`, records, validation and progress. Add [`tunnel-http-bridge`](../crates/tunnel-http-bridge/src/lib.rs) for asynchronous bodies and carrier pumps. | Choose a trusted profile locally. Supply bounded [`CarrierReader` and `CarrierWriter`](../crates/tunnel-http-bridge/src/carrier.rs) implementations and handle cancellation. |
| A filesystem tool | [`tunnel-fs-core`](../crates/tunnel-fs-core/src/lib.rs) for paths, capabilities, descriptors, limits and outcomes. [`tunnel-fs-ninep`](../crates/tunnel-fs-ninep/src/lib.rs) adds the message and record codecs and session state. | Check negotiated capabilities and supply transport. Only devices serving files need the host adapter. |
| A computer-use device | [`tunnel-cua-device`](../crates/tunnel-cua-device/src/lib.rs) for dispatch, leases and session state. [`tunnel-cua-export`](../crates/tunnel-cua-export/src/lib.rs) manages the backend process over `tunnel-child-process`. | Select a permitted local endpoint, enforce policy and opt in explicitly. |
| A device-side stdio or child supervisor | [`tunnel-child-process`](../crates/tunnel-child-process/src/lib.rs) for `ChildPhase`, `ProcessSpec`, `SupervisedChild`, `StdioChild`, process-group teardown, `tunnel-deadman` arming/stand-down and bounded stdio pipe drivers | Supply command allowlists, line parsers and session state. Group kills and the parent-death sentinel close trigger, not `setsid`/double-fork reach. |
| A direct device transport | [`tunnel-masque`](../crates/tunnel-masque/src/lib.rs) for HTTP/3 and HTTP/2 CONNECT-UDP, bounded capsules and socket adaptation | Supply mTLS identity, role and admission. Use the [client feature](device-transports.md) for transport selection and session management. |
| A server that must not start more TLS handshakes than it can finish | [`tunnel-rush`](../crates/tunnel-rush/src/lib.rs) says when the next may start | Ask it before each handshake, on every listener of the process |
| A minimal embedded M2 device | [`tunnel-exit-core`](../crates/tunnel-exit-core/src/lib.rs) for `SessionConnectOptions`, `SessionConfig`, `ServiceHandlers`, `StreamExporter`, `StatusProjection` and `connect_session` | Supply TLS/key-proof material, local service handlers and cancellation without linking built-in MCP, ACP, 9P, CUA or sealed exporters, `tunnel-deadman` or `tunnel-device-key`. |
| A full or custom device node | [`tunnel-exit-node`](../crates/tunnel-exit-node/src/lib.rs) with [`ClientExtensions`](exit-gateway.md#embed-a-client-in-a-rust-application) and `connect_with_extensions` or `supervisor::run_with_extensions` | Supply a device profile, optional viewer TLS identity, gateway credentials and HTTP export factories. The library handles session setup, rotation and supervised reconnects. |
| Local caching or a bounded mesh cache | [`mesh-cache`](../crates/mesh-cache/README.md) and [`mesh-cache-distributed`](../crates/mesh-cache-distributed/README.md) | Choose byte limits, a store and a maximum local age. Keep versioned names, placement policy and cross-process invalidation in the application. The Redis store is optional. |
| A direct HTTPS service caller | [`tunnel-caller`](../crates/tunnel-caller/src/lib.rs) for bounded origins, service routes, target IDs, authorization and response collection | Choose the origin trust roots, target and service route. For repeated proxy calls, share a [bounded HTTP/2 caller](sdks.md#reuse-a-connection-for-repeated-http-requests) within one tenant. The caller uses AWS-LC server-auth TLS and does not open device sockets or link the relay runtime. |
| A relay cluster control plane | [`tunnel-cluster-runtime`](../crates/tunnel-cluster-runtime/src/lib.rs) for `MembershipRuntime`, `PeerRuntime`, `PeerReadiness`, `routing::OwnerRouter`, `RelayLiveness`, node fencing and recovery workflows | Supply public HTTP/WebSocket listeners, service forwarding routes and the device session actor, or use [`tunnel-relay-engine`](../crates/tunnel-relay-engine/src/lib.rs). |
| A relay program of your own | [`tunnel-relay-engine`](../crates/tunnel-relay-engine/src/lib.rs) for `Relay`, `RelayOptions`, `EmbeddedIngress` and the session actor with its HTTP, WebSocket, MASQUE and 9P ingress | Open the catalog, bootstrap membership and supply listeners, credentials and typed options. Add shared callers and metric families through [`RelayExtension`](../crates/tunnel-relay-engine/src/extension.rs). |
| A server embedding a configured relay | [`tunnel-relay`](../crates/tunnel-relay/src/lib.rs) with `ServeConfig` and the engine's `EmbeddedIngress`, or the [Node bindings](embedding.md) | Supply the cluster, Redis, trust and lifecycle configuration. An embedded relay is a full participant. |
| A relay whose services have public addresses | [`tunnel-public`](../crates/tunnel-public/src/lib.rs) has the tenants, sign-in, joining and edge of [public services](public-services.md) as a service beside a relay. | Lend it consumer and device routers over your relay's actor, as [`tunnel-relay`](../crates/tunnel-relay/src/public.rs) does. Supply Redis, an identity provider, a wildcard name and its certificate. An `Adapter` adds another program's contract. |
| A T3 Connect server or client | [`t3-connect`](../crates/t3-connect/src/lib.rs) is such an adapter. Its `contract` module has T3 Code's wire types, signed tokens and DPoP proofs. | As above. |

[`tunnel-core`](../crates/tunnel-core/src/lib.rs) is a small configuration
library. It holds the rotation settings. The production configurations live with their
runtimes. Adding every shared type to core would force a codec user to carry
TOML parsing and couple unrelated release decisions. For relay or MASQUE builds outside
this workspace, include the [transport patches](#distribution).

### Try the protocol from another Rust project

Use the workspace toolchain, Rust 1.100.1. Start
with a new binary crate next to an `agentuplink` checkout. Add this line
under `[dependencies]` in the binary's `Cargo.toml`.

```toml
tunnel-protocol = { path = "../agentuplink/crates/tunnel-protocol" }
```

Put the following in `src/main.rs`. Run `cargo generate-lockfile` once,
then `cargo run --locked`. The same DATA frame arrives twice and only one
payload becomes ready for delivery. This exercises local sequencing.
Authentication, generation checks and application delivery stay with the caller.

```rust
use tunnel_protocol::{Direction, Frame, ReceiveDisposition, StreamState};

fn main() {
    let direction = Direction::RelayToConnector;
    let mut stream = StreamState::new(1, 128).unwrap();
    let wire = Frame::data(1, 1, 1, 1, 0, vec![7]).encode().unwrap();
    let frame = Frame::decode(&wire).unwrap();
    let first = stream.receive_frame(direction, &frame).unwrap();
    let replay = stream.receive_frame(direction, &frame).unwrap();
    assert_eq!(first, ReceiveDisposition::Accepted);
    assert_eq!(replay, ReceiveDisposition::Duplicate);
    assert_eq!(stream.ready_iter(direction).count(), 1);
}
```

The [frame codec](../crates/tunnel-protocol/src/frame.rs) has no external
imports. A consumer that only reads frames could eventually justify a
smaller crate. For a tunnel endpoint, [sequencing](../crates/tunnel-protocol/src/sequence.rs)
already needs those frame limits and [rotation](../crates/tunnel-protocol/src/rotation.rs)
uses the sequence recovery plan. The control codec and
[rotation messages](../crates/tunnel-protocol/src/rotation_control.rs)
also share private validators in both directions. Splitting them today
would expose internals without removing a runtime dependency.

Keep the [control journal](../crates/tunnel-protocol/src/control_journal.rs)
scoped to one authenticated attempt. The connector's
[owner fence](../crates/tunnel-protocol/src/owner_fencing.rs) uses a digest
and an epoch. Only the catalog and private relay path need the full token.
This keeps the protocol independent of both identity and authority libraries.

## Historical dependency counts

The following snapshot is historical. Its baseline is [`4dc46f03`](https://github.com/andymac4182/agentuplink/tree/4dc46f031ae8c38bebc859b5c676f5a8fb39cc13)
with 27 members. Counts are distinct normal dependency **name and version pairs** below each
root on `aarch64-apple-darwin`, including workspace libraries, with default
features. They measure dependency reach. Build time and binary size were
outside this measurement. The current 54-member workspace and the `tunnel-caller`,
`tunnel-child-process`, `tunnel-cluster-runtime`, `tunnel-relay-engine` and `tunnel-exit-core`
boundaries are checked by the offline script below; they were not part of this
historical count.

| Root | Baseline | Current | Change that matters |
| --- | ---: | ---: | --- |
| `tunnel-mcp` | 34 | 9 | No bridge, Tokio or tunnel session engine |
| `tunnel-cua` | 34 | 12 | Same separation, host restrictions preserved |
| `tunnel-acp` | 107 | 92 | Same separation, pinned protocol dependencies retained |
| `tunnel-exit-node` | 234 | 207 | No Axum, Quinn or H3 in normal dependencies |
| `tunnel-caller` | — | 78 | Direct HTTPS caller; no relay runtime or device transport |
| `client-napi` | 244 | 217 | Inherits the device savings |
| `tunnel-authority` | 188 | 145 | Keeps catalog access, drops the relay listener and H3 |
| `tunnel-cluster` | 114 | 31 | No Redis client, JWT verifier, rustls or Tokio |
| `tunnel-relay` / `relay-napi` | 255 / 265 | 258 / 268 | Replaced the filesystem provider and host and added `tunnel-masque` |

On this target `tunnel-device-key` has 28 dependencies, `tunnel-identity` has 48, `tunnel-authority-core`
has 29 and `tunnel-cua-device` has 26. `tunnel-exit-node` with `--features cua`
has 210 and excludes the synthetic fixture. With `--features masque`
alone it has 219. Standalone `tunnel-masque` has 99. `tunnel-protocol` stays at 21,
`tunnel-fs-ninep` at one, and `tunnel-fs-core` and `tunnel-http-forward` at zero.

The cost is one more normal dependency for each of `tunnel-catalog` and
`tunnel-transport`, and four more for `tunnel-test-harness` (290 total). Dependency
exclusions also held on Intel macOS, x86-64 Windows and both x86-64 and
ARM64 Linux. These are Cargo graph checks. Only Apple silicon macOS ran
the binaries. Reproduce a row by changing the package in this command.
The last step removes the root.

```sh
cargo tree --locked -p tunnel-cluster --edges normal --target aarch64-apple-darwin \
  --prefix none --no-dedupe --format '{p}' \
  | awk '{print $1, $2}' | LC_ALL=C sort -u | awk 'END {print NR - 1}'
```

## Reusable boundaries

Arrows show normal Cargo dependencies. Compatibility re-exports let
callers mix the original and new paths without conversions.

```mermaid
flowchart LR
    profiles["MCP, ACP and CUA profiles"] --> http["tunnel-http-forward"]
    bridge["tunnel-http-bridge"] --> http
    relay["tunnel-relay"] --> engine["tunnel-relay-engine"]
    relay -->|public feature| public["tunnel-public"]
    relay -->|t3-connect feature| t3["t3-connect"]
    engine --> ninep["tunnel-fs-ninep"]
    engine --> bridge
    engine --> clusterRuntime["tunnel-cluster-runtime"]
    clusterRuntime --> cluster["tunnel-cluster"]
    clusterRuntime --> catalog["tunnel-catalog"]
    clusterRuntime --> transport["tunnel-transport"]
    provider["tunnel-fs-provider"] --> ninep
    ninep --> fs["tunnel-fs-core"]
    client["tunnel-exit-node"] --> exitCore["tunnel-exit-core"]
    client --> signer["tunnel-device-key"]
    signer --> providerKey["Secure Enclave / TPM"]
    exitCore --> tls["tunnel-identity"]
    exitCore --> protocol["tunnel-protocol"]
    exitCore --> bridge
    caller["tunnel-caller"] --> http
    caller --> tls
    transport --> tls
    exitCore -->|masque feature| masque["tunnel-masque"]
    engine --> masque
    masque --> tls
    masque --> protocol
    transport --> rush["tunnel-rush"]
    transport --> meshTransport["mesh-transport"]
    masque --> rush
    publisher["tunnel-authority"] --> tls
    cluster --> values["tunnel-authority-core"]
    catalog --> values
    client -->|cua feature| dispatch["tunnel-cua-device"]
    fixture["tunnel-cua-fixture"] --> dispatch
    dispatch --> supervisor["tunnel-cua-export"]
    exports["MCP, ACP and CUA exports"] --> child["tunnel-child-process"]
    child --> deadman["tunnel-deadman"]
```

### 1. Put profile data beside HTTP policy

[`Profile`](../crates/tunnel-http-forward/src/lib.rs) lives next to
`RequestPolicy` and `ResponsePolicy`. [MCP](../crates/tunnel-mcp/src/lib.rs),
[ACP](../crates/tunnel-acp/src/lib.rs) and [CUA](../crates/tunnel-cua/src/lib.rs)
use it directly. ACP uses `tunnel-protocol` only in tests.
The [bridge](../crates/tunnel-http-bridge/src/lib.rs) re-exports `Profile`
and owns asynchronous bodies, deadlines, RESET mapping and exchange outcomes.
The [CUA dependency test](../crates/tunnel-cua/tests/host_untouched.rs)
excludes the bridge and Tokio and retains the host allowlist.

### 2. Give the relay portable filesystem records

[`tunnel-fs-ninep::record`](../crates/tunnel-fs-ninep/src/record.rs) owns the
device record codec. [`tunnel-fs-core`](../crates/tunnel-fs-core/src/lib.rs)
owns `default_limits` and `close_reason`. The provider re-exports all three.
The [relay endpoint](../crates/tunnel-relay-engine/src/http/fs.rs) and
[relay actor](../crates/tunnel-relay-engine/src/actor.rs) can use these without
linking `tunnel-fs-provider` or `tunnel-fs-host`.

Each consumer WebSocket binary message holds one complete 9P message.
Device replies have a five-byte record header, can split or coalesce
across DATA frames and can carry a close code. The owner decodes the
records before forwarding a [response over HTTP/3](crate-data-flow.md#9p-forwarding).
The [mutation runner](../scripts/fs-guard-deletion.py) checks the decoder's
length bound, first-error latch and close-code vocabulary in its new home.

The [device facade](../crates/tunnel-exit-node/src/lib.rs) calls
[`fs_export::intersect`](../crates/tunnel-exit-node/src/fs_export.rs) to limit
grants to local policy before handing the bounded stream exporter to
[`tunnel-exit-core`](../crates/tunnel-exit-core/src/m2_runtime/mod.rs). The provider rechecks authority
after queue waits and owns the mutation ledger. The host confines operations
to the export root. Any ready relay can accept the public upgrade.

### 3. Extract `tunnel-identity` from the transport

[PEM handling](../crates/tunnel-identity/src/pem.rs) and
[TLS and key proof](../crates/tunnel-identity/src/tls.rs) are available
to the [device dialer](../crates/tunnel-exit-core/src/device_transport.rs) and
[operator service](../crates/tunnel-authority/src/online.rs) without a server
or QUIC. `tunnel-transport` re-exports the original names. The core device
runtime only needs `tunnel-transport` for tests that start listeners.

The optional [peer API](../crates/tunnel-identity/src/peer.rs) distinguishes
`PeerCredential::from_pem_at_startup` from `StagedPeerIdentity::from_pem`.
Staging requires a matching private key, peer role and peer CA. The TLS
builders accept rustls resolvers. The [live slot](../crates/tunnel-transport/src/peer_identity.rs)
retains node continuity, server-name coverage and generation publication.
The Axum listener, probes, Quinn configuration and H3 pool remain in
`tunnel-transport`. Membership approval is a separate runtime decision.

The direct-device TLS builders use the AWS-LC provider, TLS 1.3 and the
ML-DSA-65 certificate-chain policy. The strict entry points include
`load_direct_device_client_config_from_pem_with_alpn`,
`load_direct_device_server_config_from_pem_with_alpn`,
`KeyProofSigner::new_ml_dsa_65` and
`KeyProofVerifier::from_ml_dsa_65_client_ca_pem`; callers can preflight the
same policy with `verify_ml_dsa_65_device_certificate_chain_pem` and
`require_ml_dsa_65_root_certificates`. `process_provider_is_aws_lc_rs` is a
diagnostic assertion for the process provider. The generic builders remain
for classical-compatible embedded and CloudFront key-proof flows, so those
paths must not be described as direct ML-DSA deployments.

* The protocol supplies the exact signed bytes. Preserve the nonce, hostname,
  connector, socket role, version and ticket bindings.
* The client pins one credential pair for its supervisor epoch. It retains
  local storage, renewal, proxies and dialing.
* The [relay](../crates/tunnel-relay-engine/src/http/device_proof.rs) verifies each
  device socket by mTLS or protocol proof. It owns challenge consumption,
  ticket admission and catalog checks. Parsing a certificate alone proves
  no identity. Test UUID equivalence and exact signed identifier spelling
  separately before sharing the role parser.
* Peers retain distinct mTLS identities and a verified membership binding.
  Keep one rustls provider and one identity type across re-exports.

### 4. Extract `tunnel-authority-core` underneath catalog and cluster

The [cluster](../crates/tunnel-cluster/src/lib.rs) and catalog share
[values and token metadata](../crates/tunnel-authority-core/src/lib.rs),
[clock bounds](../crates/tunnel-authority-core/src/clock.rs) and
[signed recovery](../crates/tunnel-authority-core/src/recovery.rs).
The catalog re-exports those types. Cluster has no normal dependency on
Tokio or the catalog. Its direct UUID dependency is test-only.

| Owner | Boundary to preserve |
| --- | --- |
| Shared library | Tenant, user, device and service IDs, `AuthenticatedConsumer`, `ValidatedAccessToken`, the full `OwnerToken`, clock policy and offline recovery signatures. A deserialized value never grants access by itself. |
| `tunnel-catalog` | OIDC verification, `Catalog`, grant revisions, atomic Redis authorization, one-use tickets, exact owner comparisons, leases, node fences, durable records and ambiguous write outcomes. |
| `tunnel-cluster` | Membership and checkpoint verification against operator keys, opaque `VerifiedPeerBinding`, bounded envelopes, hop limits, byte charges and retry certainty. |
| `tunnel-authority` | Signing material, durable version reservation, publication and the checkpoint service. A lost publication reply still spends the reserved version. |

The catalog keeps opaque signed bytes distinct from verified records.
Fixture validation still calls Redis-specific code. The in-memory fixture also uses caller time for owner lookup where
[Redis](../crates/tunnel-catalog/src/redis.rs) uses server time. Test expiry,
incarnation and lease bounds against the real authority. Preserve all seven
fence fields together — deployment incarnation, tenant, device, node, boot,
session and epoch. Durable catalog keys must survive an incarnation change.

### 5. Separate computer-use dispatch from the fixture

The opt-in [client export](../crates/tunnel-exit-node/src/cua_export.rs)
uses the [device dispatcher](../crates/tunnel-cua-device/src/client.rs)
and its private [registries](../crates/tunnel-cua-device/src/registries.rs).
The synthetic backend re-exports the client module for compatibility.
Production devices never need the fixture. Process supervision remains in
`tunnel-cua-export`, which has no backend socket of its own.

The client's `cua` feature and the runtime opt-in are both required. Use
synthetic data and dedicated disposable VMs for any real desktop tests.

### 6. Adapt CONNECT-UDP once for both endpoints

[`tunnel-masque`](../crates/tunnel-masque/src/lib.rs) provides HTTP/3 over
UDP and HTTP/2 over TCP. Both share [negotiation](../crates/tunnel-masque/src/handshake.rs),
[bounded DATAGRAM capsules](../crates/tunnel-masque/src/codec.rs) and a
[message socket](../crates/tunnel-masque/src/socket.rs). The association
targets the relay’s own device endpoint. It needs no additional deployment.
`tunnel-protocol` owns the shared control and data protocol identifiers.

The [device](../crates/tunnel-exit-node/src/lib.rs) selects one transport
per session through `tunnel-exit-core`. [Relay admission](../crates/tunnel-relay-engine/src/http/masque.rs)
checks identity and reserves the same permits as the WebSocket path.
Ticket consumption, grant checks, rotation, replay and private peer routing
remain in the existing actors. See the [selection rules](device-transports.md#when-auto-can-switch).

### 7. Share supervised child-process mechanics in `tunnel-child-process`

[`tunnel-child-process`](../crates/tunnel-child-process/src/lib.rs) owns the
protocol-neutral process lifecycle shared by [`tunnel-mcp-export`](../crates/tunnel-mcp-export/src/lib.rs),
[`tunnel-acp-export`](../crates/tunnel-acp-export/src/lib.rs) and
[`tunnel-cua-export`](../crates/tunnel-cua-export/src/lib.rs): the explicit
[`ChildPhase`](../crates/tunnel-child-process/src/phase.rs) transition table,
cleared-environment process-group spawning, synchronous group `SIGKILL` in
[`SupervisedChild`](../crates/tunnel-child-process/src/process.rs) and
`ReapGuard`, [`tunnel-deadman`](../crates/tunnel-deadman/src/lib.rs) arming and
post-reap stand-down, and bounded stdio pipe drivers
([`StdioChild`](../crates/tunnel-child-process/src/stdio.rs)). It carries no
Axum, Hyper, rustls, Quinn, H3 or `tunnel-protocol` dependencies. MCP revision
and SSE rules, ACP prompts and permission callbacks, and CUA leases and backend
health stay in their respective export crates.

### 8. Extract the relay cluster control plane into `tunnel-cluster-runtime`

[`tunnel-cluster-runtime`](../crates/tunnel-cluster-runtime/src/lib.rs) separates
[`MembershipRuntime`](../crates/tunnel-cluster-runtime/src/membership_runtime.rs),
[`PeerRuntime`](../crates/tunnel-cluster-runtime/src/peer_runtime.rs),
[`PeerReadiness`](../crates/tunnel-cluster-runtime/src/peer_readiness.rs),
[`OwnerRouter`](../crates/tunnel-cluster-runtime/src/routing.rs),
[`RelayLiveness`](../crates/tunnel-cluster-runtime/src/relay_beacon.rs),
[`OwnerTask`](../crates/tunnel-cluster-runtime/src/owner_task.rs), node fencing
and operator recovery workflows from [`tunnel-relay`](../crates/tunnel-relay/src/lib.rs).
It depends on `tunnel-cluster`, `tunnel-catalog` and `tunnel-transport` while
excluding `tunnel-http-bridge`, the 9P filesystem crates, `tunnel-public`,
`t3-connect`, `tunnel-relay` and `tunnel-exit-node` (and forbidding `axum` as a
direct dependency; `axum` enters transitively only while `tunnel-transport`
bundles its public listener alongside the HTTP/3 peer driver).

### 9. Separate `tunnel-exit-core` from the full `tunnel-exit-node` facade

[`tunnel-exit-core`](../crates/tunnel-exit-core/src/lib.rs) owns the M2 device
session actor ([`m2_runtime`](../crates/tunnel-exit-core/src/m2_runtime/mod.rs)),
carrier dialing and liveness, [`SessionConfig`](../crates/tunnel-exit-core/src/config.rs),
and the bounded [`ServiceRegistry`](../crates/tunnel-exit-core/src/http_forward.rs),
`StreamExporter` and `StatusProjection` traits. It requires `tunnel-protocol`,
`tunnel-identity` and `tunnel-http-bridge` and builds without Axum, Quinn, H3,
`tunnel-relay`, `tunnel-transport`, built-in MCP/ACP/9P/CUA/sealed exporters,
`tunnel-deadman`, `tunnel-device-key` or `tunnel-masque` (unless the `masque`
feature is enabled). [`tunnel-exit-node`](../crates/tunnel-exit-node/src/lib.rs)
remains the full CLI, credential-lifecycle, supervisor, IPC and built-in
exporter facade and re-exports the core types for compatibility.

### 10. Separate `tunnel-relay-engine` from the `tunnel-relay` product

[`tunnel-relay-engine`](../crates/tunnel-relay-engine/src/lib.rs) owns the
[session actor](../crates/tunnel-relay-engine/src/actor.rs), the
[HTTP, WebSocket, MASQUE and 9P ingress](../crates/tunnel-relay-engine/src/http.rs),
`EmbeddedIngress`, metrics and the typed
[`RelayOptions` and `RelayLimits`](../crates/tunnel-relay-engine/src/config.rs).
It reads no configuration file and opens no catalog. The boundary check forbids
`tunnel-relay`, `tunnel-public`, `t3-connect`, the service profiles only the
product selects, `toml`, `tracing-subscriber`, `rcgen` and every device-side crate.

[`tunnel-relay`](../crates/tunnel-relay/src/lib.rs) is the binary and what puts
a relay together: [`ServeConfig`](../crates/tunnel-relay/src/config.rs),
[startup](../crates/tunnel-relay/src/startup.rs), provisioning, demo
certificates and [public addresses](../crates/tunnel-relay/src/public.rs). It
re-exports the engine, so existing imports name the same types.

The engine asks two things of the program around it, both through
[`RelayExtension`](../crates/tunnel-relay-engine/src/extension.rs) in
`RelayOptions`: which catalog user stands for many clients, and which metric
families to add to a scrape. The default adds nothing. Every start from a
`ServeConfig` attaches the [product's answers](../crates/tunnel-relay/src/extension.rs).
A program that calls `Relay::start` with its own options must set its own.

`relay-napi` still depends on `tunnel-relay`. It starts from the same
`ServeConfig`, membership bootstrap and credential files as the binary, and
those belong to the product.

## Where further splits would pay off

**Consolidate the protocol conversions.** The [client](../crates/tunnel-exit-core/src/m2_runtime/mod.rs)
and [relay](../crates/tunnel-relay-engine/src/actor.rs) both convert resume sequence
snapshots. Keep conversions beside
[`ResumeDirectionState::from_sequence_snapshot`](../crates/tunnel-protocol/src/rotation_control.rs).
Test terminal sequences and zeroed local replay and reorder counters.
Centralize the `owner-fencing-v1` feature and direction indexing. Test the conversion from
configuration seconds to protocol milliseconds. Keep the private rotation
attempt and validators with the transition functions.

**Keep narrowing the relay and transport seams.** `tunnel-cluster-runtime` and
`tunnel-exit-core` split the cluster control plane and M2 device session engine
away from the node facades, while keeping the
[coordinator's recovery](../crates/tunnel-relay-engine/src/actor_recovery_state.rs)
separate from the
[device's different handshake](../crates/tunnel-exit-core/src/m2_runtime/recovery_state.rs).
Keep those state machines as modules with transition-table tests, and preserve
the boundaries below when factoring `tunnel-relay-engine` or `tunnel-transport`
further.

| Relay / cluster code | Interface worth preserving |
| --- | --- |
| [`OwnerRouter`](../crates/tunnel-cluster-runtime/src/routing.rs) and [`PeerBindingProvider`](../crates/tunnel-cluster-runtime/src/peer_runtime.rs) | Resolve the authoritative owner and verify the destination before forwarding. Carry the full owner token in the first charged envelope. Keep membership and routing decisions out of the H3 driver. |
| [`tunnel-transport`](../crates/tunnel-transport/src/lib.rs) listener vs. peer HTTP/3 | Gating or splitting the Axum public listener out of `tunnel-transport` would let `tunnel-cluster-runtime` drop transitive `axum` and WebSocket patch dependencies as well as its direct `axum` exclusion. |
| [Peer pool adapter](../crates/tunnel-transport/src/peer/pool.rs) | The pool itself is [`mesh-transport`'s](shared-mesh.md#peer-connection-pool) and knows no relay types. Keep pins, local identity generations, carriers and error names on this side. |
| [HTTP forwarding](../crates/tunnel-relay-engine/src/http/forward.rs) | Separate profile selection, peer credit and carrier handling behind the existing reader and writer interfaces. Keep a single accounting owner for each hop. |
| [Catalog ticket digest](../crates/tunnel-catalog/src/cluster.rs) and [relay locator](../crates/tunnel-relay-engine/src/runtime.rs) | Give the catalog one digest function used by both callers. A digest locates a ticket. Only atomic consumption of the original ticket authorizes attachment. |
| [`OwnerTask`](../crates/tunnel-cluster-runtime/src/owner_task.rs) and [consumer framing](../crates/tunnel-relay-engine/src/consumer_framing.rs) | `OwnerTask` now lives in `tunnel-cluster-runtime`; keep public echo framing in `tunnel-relay-engine` until another runtime needs it. |

## Where to keep ownership

* The client responds to rotation and the relay coordinates it. Both use the
  same protocol state machines. Keep the two actors separate. They reserve
  different queue capacity for control, recovery and peer traffic. Share a
  byte charge only after proving release on cancellation, overflow and drop.
  Use one writer with bounded queues and payload-free diagnostics.
* Keep two steady device sockets and at most one temporary replacement.
  Drain immutable per-stream, per-direction fences under one absolute
  deadline before committing. Preserve physical flush and ACK checks. An
  ACK cannot settle an application effect. After uncertain dispatch, report
  the unknown outcome and suppress automatic retry.
* Admission remains layered. The ingress and owner independently verify
  authorization, the owner selects the service profile, and the device
  enforces local limits. Keep catalog permission strings distinct from wire
  operation identifiers. Preserve [M7 cases](m7-edge-cases.md) EC-001,
  EC-008, EC-019, EC-026, EC-033, EC-039 and EC-054 through EC-058.
* Keep `client-napi` and `relay-napi` thin. Test their installed Node and
  Electron packages, including shutdown and the unpacked sentinel. Keep the
  independent [TypeScript 9P client](../packages/client/package.json) and
  its four framework subpaths on the cross-language corpus.
* Keep `tunnel-acp-fixture`, `tunnel-mcp-fixture`, `tunnel-cua-fixture`
  and `tunnel-test-harness` on the test side of the boundary. Reuse
  synthetic PKI and OIDC generators through development dependencies if
  needed. The real relay, Redis, fault proxies and process orchestration
  stay in the harness. Preserve its command registry and test-hook isolation.

## Verification

The [boundary check](../scripts/check-crate-boundaries.py) creates eleven
independent Cargo projects covering the default, CUA-enabled and MASQUE-enabled
device builds, service profiles, cluster authority values, relay, direct HTTPS
caller, supervised child-process runtime (`tunnel-child-process`), relay cluster
control plane (`tunnel-cluster-runtime`), relay engine
(`tunnel-relay-engine`) and minimal M2 device runtime
(`tunnel-exit-core`). It copies the repository lock into each temporary root and
checks sources, dependency exclusions and allowed versions offline. The Linux CI
job also compiles those projects and checks compatibility imports. [Task history](tasks.md)
tracks the current workspace, socket and Redis acceptance runs.

### Historical review baseline

The historical review covered all 27 workspace manifests and their Cargo graphs, parsed the 551
workspace Rust files and 105 vendored Rust files, and traced the relevant
runtime, adapter, package, CI and test paths. The counts include test code.
The harness alone accounts for over a third of workspace Rust lines.

The historical Rust 1.95.0 run passed formatting, strict Clippy and the locked workspace suite
passed locally on both the baseline and the trial. Each run had 3,685 tests
pass and 156 ignored. Each proposed change also passed a separate
`cargo check --all-targets --locked` for its affected packages with its own
build directory. Two external Cargo applications with independent lockfiles
and no workspace patches exercised the proposed public APIs.

* One imported ten libraries, exercised frame delivery and duplicates,
  constructed all three service profiles, decoded split close records,
  checked invalid DER, compared clock bounds and charged a peer record.
  Its normal dependencies included no Tokio, Axum, Quinn, H3 or Redis.
* The other registered a custom handler using a service profile and built
  the M2 connection future. It checked cancellation without opening sockets.
* A separate compatibility build checked both directions of assignment for
  19 types through old and new import paths, plus the two filesystem
  function signatures. This checks type identity for those APIs only.
* All six source-anchor suites resolved after the filesystem move. Removing
  the length bound, error latch and close-code check one at a time each
  failed its expected record test. All seven record tests passed after
  each restoration. This sampled three mutations.
* Strict Rustdoc checks found 44 unresolved or private links across the 14
  baseline libraries checked. Moving `SessionErrorCode` out of the provider's
  imports also broke a link. An additional comments-only patch passed
  `cargo doc --locked --no-deps --lib` with `rustdoc::broken_intra_doc_links`
  and `rustdoc::private_intra_doc_links` denied, first on ten reusable
  libraries and then on sixteen including the runtimes. Check both groups
  because peer features can make private paths appear public.

### Local integration evidence

The four code changes ran together against disposable Redis and loopback
peers on Apple silicon macOS. No production credentials or desktop sessions
were used. These runs cover the prototype only.

| Boundary | Local result |
| --- | --- |
| Device transport | The M1 harness and all three M2 modes passed. The default run carried 102,391 records over three real 300-second rotations. All 12 embedded key-proof client tests passed. |
| Services | The M3, M4 and M8 harness scripts passed. M4 exercised the TypeScript client and all four installed adapters through a real 300-second rotation and revocation. The optional CUA client compiled. |
| Authority | All 48 tests in the 11 Redis catalog integration targets passed. The publisher passed its Redis TLS and restricted-ACL test. The online authority published to three configured relays and passed the lifecycle test. |
| Recovery | Four operator workflow tests and the namespace backup rollback test passed. These include an ambiguous reply after Redis committed and preserving revocation across recovery. |
| Multi-relay | Seven M7 harness scenarios passed, covering peer transport, Redis-backed ownership, production relay routing, synthetic rotation, device revocation, key rotation and admission. Separate relay process tests passed for live peer key replacement and recovery with revocation preserved. |

That four-change prototype excluded the complete M7 suite, hosted CI and release verification.

The Node 24.21.0 SDK check passed on rerun with 612 unit tests, 40 peer
tests and a clean package install. An initial failure in the
[truncation test](../packages/client/test/api.test.ts#L709) also reproduced
on the unmodified baseline. An unanswered mutation can be `unknown`, while
an acknowledged truncation followed by a disconnect before write dispatch
is `partial`. A controlled loopback probe reproduced both outcomes.
[M4-78](tasks.md) now checks all three phases with controlled dispatch.

### Reproducing the checks

Run from the workspace root with Rust 1.100.1 (the `rust-toolchain.toml` pin). The fetch step prepares
the offline checks for every target. See [testing.md](testing.md) for
the additional acceptance suites.

```sh
cargo fetch --locked
python3 -P scripts/check-crate-boundaries.py --compile
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo test --locked -p tunnel-exit-node --features cua --lib cua
export RUSTDOCFLAGS='-D rustdoc::broken_intra_doc_links -D rustdoc::private_intra_doc_links'
cargo doc --locked --no-deps --lib --keep-going \
  -p tunnel-protocol -p tunnel-authority-core -p tunnel-device-key -p tunnel-identity \
  -p tunnel-http-forward -p tunnel-fs-core -p tunnel-fs-ninep \
  -p tunnel-cluster -p tunnel-mcp -p tunnel-acp -p tunnel-cua -p tunnel-caller \
  -p tunnel-child-process
cargo doc --locked --no-deps --lib --keep-going \
  -p tunnel-protocol -p tunnel-authority-core -p tunnel-device-key -p tunnel-identity \
  -p tunnel-http-forward -p tunnel-http-bridge -p tunnel-fs-core \
  -p tunnel-fs-ninep -p tunnel-fs-provider -p tunnel-cluster -p tunnel-cluster-runtime \
  -p tunnel-catalog -p tunnel-transport -p tunnel-mcp -p tunnel-acp -p tunnel-cua \
  -p tunnel-child-process -p tunnel-exit-core -p tunnel-exit-node \
  -p tunnel-relay-engine -p tunnel-relay
cargo doc --locked --no-deps --lib --keep-going \
  -p tunnel-cua-device -p tunnel-cua-export -p tunnel-exit-node --features tunnel-exit-node/cua
python3 scripts/test_guard_anchors.py
python3 scripts/m0-payload-scan.py --unit
python3 scripts/m7-evidence-guard.py
```

For networking or authorization work, use a dedicated disposable Redis
instance. Run M1, M2 accelerated, faults and all three real 300-second
rotations, then M7. Rerun affected M3, M4, M5, M8, embedding and packaging
checks. Track local, hosted and release evidence separately.

## Distribution

**The default client works as a path dependency.** The relay and the
optional MASQUE client use the vendored HTTP/3 and QUIC sources. Cargo reads
patches at the consuming workspace root. For a checkout at `../agentuplink`,
put the following in the root manifest of a project using either transport stack.
Keep all three directories at the same revision as the checkout.

```toml
[patch.crates-io]
h3 = { path = "../agentuplink/vendor/h3" }
h3-quinn = { path = "../agentuplink/vendor/h3-quinn" }
quinn-proto = { path = "../agentuplink/vendor/quinn-proto" }
```

For the relay, relay engine, or cluster runtime, also add these entries
to the same table. These consumers reach the patched Redis client
through `tunnel-catalog` and the patched WebSocket implementation through
the transport listener. Keep both directories at the same checkout revision.

```toml
redis = { path = "../agentuplink/vendor/redis" }
tungstenite = { path = "../agentuplink/vendor/tungstenite" }
```

Check the resolved sources as well as compilation. The patches cover
[H3 GOAWAY and rejection](../vendor/h3/UPSTREAM_PATCH.md),
[cancellation](../vendor/h3-quinn/UPSTREAM_PATCH.md) and
[QUIC stream credit](../vendor/quinn-proto/UPSTREAM_PATCH.md). The latter
two also change runtime behavior. Prefer upstream fixes or a supported,
versioned distribution of the patched dependencies before publishing the
relay. The [workspace](../Cargo.toml) disables registry publication today.
Before a release, specify dependency versions, check the public APIs,
verify packaged builds and review licenses and notices. Keep wire and npm
versions independent of these internal moves.
