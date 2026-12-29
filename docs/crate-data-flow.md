# Agent Uplink crates and data flow

**Every service stream that crosses relays uses private HTTP/3.** A consumer
can use any ready relay for echo, HTTP services or a 9P filesystem session.
The relay with the device lease owns the session. A request that reaches
the owner directly stays in process. A different ingress opens one private
stream to the owner. The device's control and data sockets can reach
different relays independently.

The device opens both sockets with **WebSocket over TLS** by default. With
[MASQUE enabled](device-transports.md), it can instead use **HTTP/3 over UDP**
or **HTTP/2 over TCP** on the same relay. The optional `tunnel-masque`
client feature handles CONNECT-UDP. The private link between relays always
uses separate peer identities and a separate listener.

The client can use `tunnel-device-key` for the CSR and each device key proof.
The [key policy](device-certificate-lifecycle.md#where-the-device-key-lives)
selects a hardware provider or a local software key. The relay only needs
the certificate and proof, so it does not link device hardware adapters.

[Follow a request through CloudFront](https://agentuplink.dev/docs/http-proxy)
to see the [HTTP-only profile](http-proxy.md). The device initiates both
sockets. An authorized request travels back over the open data socket.
The [CloudFront listener](cloudfront.md) is independent of the peer link.
Direct HTTPS consumers can use [`tunnel-caller`](../crates/tunnel-caller/src/lib.rs)
for bounded origin, target and response handling; it remains separate from the
device socket runtime.

![Requests descend from the consumer through the session owner to a device export. Replies return along the same path. A separate control socket coordinates the session. Redis supplies authorization and lease state.](crate-data-flow.svg)

[Open the full-size diagram](crate-data-flow.svg) · [Compare Cargo dependencies](reusable-crates.md)

## Follow a 9P read

The **owner** is the relay holding the current lease for this tenant and
device. Only that relay opens logical streams and manages sequence numbers,
credit, bounded replay and rotation. A consumer and the device's two
outbound sockets can all reach different relays. The example uses A for
the consumer, B for the
owner and C for device data. The two private streams terminate at B.

```mermaid
sequenceDiagram
    participant User as Consumer
    participant A as Relay A · ingress
    participant B as Relay B · owner
    participant C as Relay C · data ingress
    participant D as Device · tunnel-exit-node
    D->>B: Control over WSS or MASQUE
    D->>C: Data over the selected transport
    C->>B: Private HTTP/3 · attach data socket
    User->>A: WebSocket upgrade and grant revision
    A->>B: Private HTTP/3 · fs:connect
    B->>B: Check owner, token and grant
    par Public admission
        B-->>A: 200 with 9P/1 profile
        A->>A: Recheck owner and grant
        A-->>User: 101 Switching Protocols
    and Device admission
        B->>D: OPEN fs_9p on control
        D-->>B: OPENED
    end
    Note over User,D: After version negotiation, attach, walk and open
    User->>A: Tread
    A->>B: ConsumerChunk
    B->>C: DATA over HTTP/3
    C->>D: DATA on the data socket
    D->>D: Check policy and read file
    D-->>C: Framed Rread on the data socket
    C-->>B: DATA over HTTP/3
    B->>B: Reassemble the 9P reply
    B-->>A: ConsumerChunk
    A-->>User: Rread with original tag
```

The diagram shows successful delivery. The owner can start `OPEN` during
admission. A public `101` confirms a WebSocket upgrade, and the relay waits
for `OPENED` before sending application data. Neither a `101` nor a transport
ACK confirms a filesystem write. The two private streams above were opened
**toward B**. B sends device-bound bytes on the response half of C's stream.
If a socket already lands on B, its private leg disappears.

**One connection can carry many streams.** When the consumer and the
device data socket land on the same non-owner, both streams can reuse
that relay's [pooled HTTP/3 connection](cluster.md#peer-topology-and-http3-listener)
to B. Keep their admission, budgets and cancellation independent. With
separate ingress relays as shown above, each needs direct UDP reachability
to B. Neither forwards through the other.

## What crosses the private link today

| Traffic | Public side | When the owner is remote |
| --- | --- | --- |
| Echo | HTTPS `/echo` or WSS `/stream` | [Unary and streaming echo](../crates/tunnel-relay-engine/src/http.rs) use the consumer peer route with `echo:invoke`. |
| MCP, ACP, opt-in computer use | HTTPS `/http/…`. ACP and computer use require HTTP/2. | [HTTP forwarding](../crates/tunnel-relay-engine/src/http/forward.rs) carries framed `http-forward/1` records with `http:invoke`. The owner selects the profile independently. |
| Filesystem | HTTPS descriptor and 9P WebSocket on `/fs` | Ingress serves the descriptor. The [owner accepts the 9P profile](../crates/tunnel-relay-engine/src/http/fs/peer.rs) over HTTP/3 before ingress returns `101`. |
| Device control and data | Two outbound [WebSocket or MASQUE](device-transports.md) connections, each with device key proof | [Separate private paths](../crates/tunnel-cluster-runtime/src/peer_runtime.rs) carry complete control text or binary data to the same owner. This already works for a device serving 9P. |

Keep the public consumer HTTPS/WSS and [embedded](embedding.md) contracts. Moving
devices onto the relay-only listener would change enrollment, trust and
proxy requirements. Each device keeps one control and one data socket, with
one extra data socket only during bounded rotation. Private QUIC uses
[approved relay identities and mutual TLS](cluster.md#peer-topology-and-http3-listener).
If the private hop fails, the ingress cannot try a different owner or
transport. Device `auto` selection happens separately, before control admission.

Redis remains authoritative for tenant grants, ownership and coordination.
Relays consult it directly. File bytes, HTTP bodies and device messages
stay on the streams. [Discovery and protected-resource metadata](../crates/tunnel-relay-engine/src/http.rs)
are answered at ingress. Keep [checkpoint authority HTTPS](cluster.md)
and local health endpoints separate. Relays already use
`/internal/v1/health` for authenticated peer probes. The
[private status handler](../crates/tunnel-relay-engine/src/http.rs)
returns an empty success response. It cannot resolve an uncertain write.

## 9P forwarding

1. **Admit the stream.** Ingress resolves the current lease, holds its
   global and per-device permits and opens one bidirectional
   `/internal/v1/streams` request to a remote owner. The
   [admission envelope](../crates/tunnel-cluster/src/envelope.rs) binds
   `fs:connect` to exactly `9P/1` followed by the eight-byte big-endian grant
   revision. The [dispatcher](../crates/tunnel-relay-engine/src/http/peer_ingress.rs) checks the
   operation and profile together. A successful owner response must be
   `200` with one `x-agent-tunnel-stream-profile: 9P/1` header.
2. **Check authority.** The owner verifies peer membership, the complete
   owner token and lease, the bearer, tenant, device, export, grant revision
   and expiry. The grant supplies read, list, write and delete separately.
   Ingress checks the binding again before `101`. A stale grant returns
   `409 CAPABILITIES_CHANGED`. If the owner changed, a fresh session must
   resolve the successor and negotiate its own handles.
3. **Preserve message boundaries.** One validated WebSocket binary message
   maps to one [`ConsumerChunk`](../crates/tunnel-cluster/src/peer_frame.rs)
   in each direction. A maximum 65,536-byte 9P message fits exactly. The owner
   decodes the [five-byte device record header](../crates/tunnel-fs-ninep/src/record.rs)
   before forwarding the reply. Each direction has bounded writes. Byte
   charges follow the message through delivery or cancellation.
4. **Close and report outcomes.** A typed `Close` carries a recognized code
   and reason. Examples include `1008` for expiry or revocation, `1012` for
   device offline and `1011` for lost session. Closing either side releases
   the stream. Preserve tag correlation, `Tflush` and acknowledged prefixes.
   An unanswered mutation after dispatch is **unknown**. Never retry it
   automatically.

Upgrade the cluster together under the [operator policy](operator.md).
An older peer cannot confirm this profile. A mixed cluster can refuse the
upgrade before `101`. There is no alternate transport or second forwarding hop.

## Local trial

On 16 December 2026, the unmodified [real-path test](../crates/tunnel-test-harness/src/production_cluster/fs_real_path.rs)
at `4dc46f03` confirmed that a non-owner returned `503` for a valid
upgrade. The proposed route ran in a disposable copy with loopback Redis,
three Rust relays using mutually authenticated HTTP/3, and a device serving
synthetic files. Both private links carried traffic. In fixture names, the
diagram's ingress A was `relay-c`, owner B was `relay-a` and data ingress C
was `relay-b`.

Four adapted harness scenarios opened the consumer session away from the
owner and checked the socket destinations. Each passed four times during the trial. The
[current contract](filesystem-api.md#pinned-in-code-gate-4) covers both paths.

| Scenario | Observed in the original trial |
| --- | --- |
| [Read and authorization](../crates/tunnel-test-harness/src/production_cluster/fs_real_path.rs) | The upgrade returned `101`. A 393,216-byte read matched its checksum. All 40 directory entries arrived once across five pages. An outdated revision returned `409`. Revocation closed the socket with `1008` and zero later replies. |
| [Write](../crates/tunnel-test-harness/src/production_cluster/fs_write_path.rs) | Seven writes transferred 393,216 bytes. Readback matched. The read-only export stayed unchanged. An interrupted write left at least the acknowledged prefix on disk. |
| [Scheduled rotation](../crates/tunnel-test-harness/src/production_cluster/fs_rotation.rs) | A 1,572,864-byte read completed across rotation with the same file handles and one attach. The device briefly had three sockets. |
| [Data socket failure](../crates/tunnel-test-harness/src/production_cluster/fs_data_recovery.rs) | A replacement data socket delivered the outstanding reply with the original tag. The 1,572,864-byte checksum matched and the owner stayed the same. |

**A lost reply can hide a successful write.** In three further runs the
fixture blocked only encrypted datagrams returning from the owner to the
consumer's relay. After creating a file, the client sent a
single 128-byte `Twrite`. Each time the host file matched all 128 bytes,
the client received no `Rwrite`, and its WebSocket closed with `1011`.
The client has to report the outstanding mutation as **outcome unknown**.
Reopening a session cannot establish the previous result. File content
alone cannot prove how many times a positioned write ran.

**An idle mount can outlive a membership record.** In two more runs the
same file handle worked after 70 seconds of application inactivity.
All three relays advanced from signed record version 1 to at least 5
without changing keys. Each run also opened a fresh session with a
five-second consumer token. It closed with `1008`. Two negative checks
returned `403` when either the route scope or the
[harness-wide scope](../crates/tunnel-test-harness/src/harness.rs)
was missing. The harness adds `echo:invoke` to its verifier configuration.
The [filesystem route](../crates/tunnel-relay-engine/src/http/fs.rs) requires
`fs:connect`.

**Backpressure and other services.** The device also recovered when its
reply was waiting for send credit. The outstanding tag and checksum
matched. The existing [HTTP test](../crates/tunnel-test-harness/src/production_cluster/http_forward_real_path.rs)
echoed 16 MiB through a non-owner with matching hashes. The
[MCP client](../crates/tunnel-test-harness/src/production_cluster/mcp_cloud_client.rs)
and [ACP cluster](../crates/tunnel-test-harness/src/production_cluster/acp_cluster.rs)
tests passed with synthetic agents. Their failover and isolation checks
cover their own protocols. The computer-use path was traced in code.

<details>
<summary>Local verification commands and fixture differences</summary>

The diagram is a selected runtime and support view of the 54-member workspace.
It omits the test harness and the MCP, ACP and computer-use fixtures. In the
current crate layout, the diagram's `tunnel-relay` is the product: it adds
configuration, startup and public addresses to `tunnel-relay-engine`, which
holds the session actor and ingress and delegates cluster membership, peer
readiness, owner routing and recovery to `tunnel-cluster-runtime`;
`tunnel-exit-node` layers CLI, credentials, supervisor and built-in exports over
`tunnel-exit-core`; and `tunnel-mcp-export`, `tunnel-acp-export` and
`tunnel-cua-export` share supervised process-group and `tunnel-deadman`
plumbing through `tunnel-child-process`. The direct HTTPS caller is documented
in [the reusable-crate guide](reusable-crates.md) and does not join the device
socket path. The optional computer-use path links `tunnel-cua-device`.

```sh
cargo metadata --no-deps --locked --format-version 1
xmllint --noout docs/crate-data-flow.svg
```

The [M4 harness](../scripts/m4-harness-verify.sh) needs a disposable Redis
primary. Both `TEST_REDIS_URL` and `TUNNEL_CATALOG_REDIS_URL` pointed to that
primary on loopback. With the locked dependencies cached, the baseline ran
the first command below. The separate prototype used the same command names
with the modified relay and fixtures described above. The current gates require a successful
non-owner upgrade and retain owner-local coverage.

```sh
cargo run --locked --offline -p tunnel-test-harness -- verify-m4-fs-real-path
cargo run --locked --offline -p tunnel-test-harness -- verify-m4-fs-write-path
cargo run --locked --offline -p tunnel-test-harness -- verify-m4-fs-rotation
cargo run --locked --offline -p tunnel-test-harness -- verify-m4-fs-data-recovery
cargo run --locked --offline -p tunnel-test-harness -- verify-m4-fs-data-recovery-lost-ack
```

The first four scenarios used the split listeners. A second write fixture
suppressed replies after create. A longer read fixture enabled same-key
membership re-signing every 15 seconds and stretched the idle interval from
12 to 70 seconds. No application timeout or trust limit was increased.

</details>

### Verification

Run [M4](../scripts/m4-harness-verify.sh) with the pinned SDK dependencies
and disposable Redis, then [M7](../scripts/m7-harness-verify.sh) for the
shared cluster under faults. The [admission gate](../crates/tunnel-test-harness/src/production_cluster/fs_peer_admission.rs)
holds an upgrade while replacing an owner or grant, checks dispatch counters
and verifies a fresh read after each refusal. The [SDK gate](../crates/tunnel-test-harness/src/production_cluster/fs_client_e2e.rs)
checks unanswered writes against the device ledger. See [the tracker](tasks.md)
for the scope and date of each local run. The trial above is historical
evidence and does not establish a hosted deployment result.

## Crate boundaries

`tunnel-relay-engine` handles public Axum/WebSocket admission, grants, service
forwarding, public errors and the device owner actor. `tunnel-relay` is the
binary over it: configuration, startup, provisioning and public addresses. It
answers the engine's questions through `RelayExtension`, so the engine never
depends on it.
`tunnel-cluster-runtime` owns membership reconciliation, peer readiness, owner
routing, relay liveness beacons and recovery workflows. `tunnel-cluster` owns
peer envelopes, record kinds and budgets. `tunnel-transport` owns listener TLS
plumbing plus QUIC and HTTP/3 I/O. Its peer connections are pooled by
[`mesh-transport`](shared-mesh.md#peer-connection-pool), which knows no relay
types. `tunnel-exit-core` owns the M2 device
session runtime, carrier dialing/rotation and bounded exporter traits without
linking built-in exporters, while `tunnel-exit-node` layers the CLI,
credentials, supervisor and built-in MCP, ACP, 9P, CUA and sealed exports on
top. `tunnel-child-process` shares supervised child-process lifecycles,
process-group teardown, `tunnel-deadman` sentinel wiring and bounded stdio
pipes across the device-side exports. `tunnel-fs-ninep` and `tunnel-fs-core`
let the owner decode replies without linking the provider or host filesystem.
`tunnel-identity` and `tunnel-authority-core` supply the shared credential and
authority types. `tunnel-rush` paces the TLS handshakes of all listeners of a
relay. See the [crate guide](reusable-crates.md).
