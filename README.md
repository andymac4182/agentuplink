# Agent Uplink

Agent Uplink connects employees and cloud agents to services on company
desktops and servers. An exit node opens an outbound tunnel to a relay.
The caller presents its own identity and chooses a service. Redis holds
each tenant's users, grants, exit-node identities and ownership records.

```text
Caller ──HTTPS──▶ Relay ──private HTTP/3 when needed──▶ Owning relay
                                                            ▲
                           outbound WebSockets or MASQUE    │
                 private services ◀── optional Envoy ◀── Exit node
```

[Explore the architecture](https://agentuplink.dev/docs/architecture) ·
[Generate a profile](https://agentuplink.dev/docs/configure) ·
[Try the phone demo](https://demo.agentuplink.dev/) ·
[Share the guest guide (PDF)](site/agent-uplink-demo.pdf)

**Running the HTTP proxy on AWS?** Start with the
[small deployment runbook](docs/aws-http-production.md) and its
[launch checklist](https://agentuplink.dev/docs/production). These cover
one relay, CloudFront mTLS, a group of exit nodes and optional Envoy.
The public demo has synthetic services and a shared host.

**Planning a large fleet?** The [exit fleet guide](docs/exit-fleets.md)
covers one tenant with many independent IDs and small active-active groups,
descriptor sizing, the Redis index upgrade and a reproducible load test.

**Measuring performance?** The [HTTP load guide](docs/http-load.md)
covers a disposable two-exit stack, the hosted AWS group and a tunnel back
to the operator laptop. Use the [latency breakdown](docs/http-load.md#decide-where-to-optimize)
to choose between tuning the caller, catalog, tunnel or service.
[Compare WebSocket and MASQUE](https://agentuplink.dev/docs/production#direct-transports)
on a local network and at 200 ms RTT. The [measurement guide](docs/http-distance.md)
shows when overlapping authorization and data saves a round trip.
The [round-trip comparison](docs/http-load.md#measure-the-cost-of-each-round-trip)
measures the cost of caller, tunnel and Redis delays on a warm connection.
For 1 MiB uploads and 4 MiB replies, [compare concurrency levels](docs/http-load.md#how-many-requests-should-run-at-once)
to see when additional requests raise p95 without improving throughput.
The tests save HTML and JSON reports. Run
`python3 -I -B scripts/http-load.py capacity` after a release build to
check for an average of 1,000 validated requests per second **on each
exit for each payload size**. Every profile runs for 335 seconds,
including a data-socket rotation.
The [traffic calculator](https://agentuplink.dev/docs/production#load)
estimates how much bandwidth and failover capacity to test.
For distant laptops or servers, try the [200 ms test](docs/http-load.md#test-a-distant-exit-at-200-ms).
The [opt-in HTTP settings](docs/http-forwarding.md#long-distance-http-profiles)
let a warm GET or HEAD overlap a fresh authorization check with the first
data flight. You can also give bulk transfers more credit or configure a
busy proxy for up to 256 concurrent calls. That profile also accepts a
fixed POST of up to 64 KiB in the first flight. The exit checks the
complete request and current grant before dispatch. The [design review](docs/http-tunnel-design.md)
covers the limits, replay and revocation.

**Upgrade notice.** The former `tunnel-client` binary and crate are now
`tunnel-exit-node` and `tunnel_exit_node` in Rust code. On the dedicated
HTTP proxy, send `X-Service-ID` with either `X-Exit-Node-ID` or
`X-Exit-Node-Group-ID`. Each exit node maps the service ID to a fixed
upstream. See [routing and optional Envoy authorization](docs/http-proxy.md)
and the [demo migration](deploy/aws/README.md) before changing a live group.

**Direct TLS.** Use new ML-DSA-65 private certificate chains with
TLS 1.3 and hybrid `X25519MLKEM768` key exchange for direct tunnels and
private HTTP/3 peers. The CloudFront WebSocket demo has a separate classical
certificate profile. The [AWS compatibility brief](docs/aws-pqc-compatibility.md)
records what each connection supports, including the limits of public HTTPS,
ElastiCache and current P-256 hardware providers.

For a reverse proxy, service credentials, delegated users or a sharded
catalog, start with [Deploying behind a gateway](docs/deployment-extensions.md).
It shows which profiles work together and how to try them locally.
An exit can [present a separate client certificate](docs/gateway-credentials.md#separate-viewer-certificate)
to a gateway that accepts P-256 and still prove its ML-DSA-65 device key
to the relay without a service or staff token.

For a viewer TLS terminator followed by a trusted gateway or sidecar, see the
[protected proxy ingress guide](docs/protected-proxy.md). It documents the
opt-in pinned final-hop profile and a local acceptance fixture that needs no
private CDN account.

**Testers:** to connect your computer to a relay someone already runs, start
with [Join an existing relay](docs/join-relay.md): download a release, get a
device certificate from the operator, `connect`, and call the echo. To run your
own relay, follow [the operator guide](docs/operator.md). Development builds
are published as
[GitHub pre-releases](https://github.com/andymac4182/agentuplink/releases).

**Status: M1, M2 and M7 are locally verified against the gate each declared;
M3, M4, M8, M5 and M6 are not complete. See [the roadmap](docs/roadmap.md) for
the current state, which supersedes the historical figures below.** **Windows is a
client-only, locked-checks target:** `tunnel-exit-node` and `tunnel-deadman` build
and pass the locked checks there, but the relay and `tunnel-exit-node credentials
create`/`import` refuse to run on Windows, so the M1 real-socket acceptance
covers Linux and macOS only (task row M1-04). For an active device, [replace its credential before
expiry](docs/device-certificate-lifecycle.md#renewal-and-revocation) using a
fresh local key, an issuer and an operator-approved handoff. CloudFront exit nodes can
[use hardware-backed P-256 keys](docs/device-certificate-lifecycle.md#where-the-device-key-lives).
After expiry or revocation, enroll a new identity. On
2026-09-09, macOS arm64 with Rust 1.95.0 and Redis 8.4 passed formatting,
strict Clippy, 62 workspace tests, five real Redis integration tests, the
five-client/two-tenant HTTPS/WSS/CLI acceptance harness, the private H3 probe
and the Redis AOF restart check. See [the evidence and repeatable commands](docs/m1-harness.md).
M2 ordered rotation and bounded retained replay are also locally verified: 151 workspace tests, the real-socket fault suite, and three actual 300-second rotations in 903.05 seconds. See [M2 evidence and repeatable commands](docs/m2-verification.md).
M7 adds signed Redis membership, incarnation-scoped ownership/tickets, owner
fencing, dynamic peer pins, private mTLS HTTP/3 routing, cluster startup
wiring, and a reusable three-relay Redis acceptance harness. See [M7 evidence
and repeatable commands](docs/m7-verification.md). M3/M4/M5/M8 adapters and
M6 release packaging remain subsequent milestones.
The repository is public, on the owner's publication decision (task row M6-C01); it is MIT-licensed.

Hosted verification: [CI runs on `main`](https://github.com/andymac4182/agentuplink/actions?query=branch%3Amain) and the [pre-releases](https://github.com/andymac4182/agentuplink/releases) they publish. The M1 CI checks were first recorded on [PR #10](https://github.com/andymac4182/agentuplink/pull/10/checks), from before the repository was renamed.

## What we are building

- An Axum relay cluster serving multiple users, with multiple connected devices and concurrent host/agent consumers per user.
- A Rust exit-node CLI authenticating with mTLS on both connections to the direct device listener. WebSockets are the default. [MASQUE](docs/device-transports.md) adds HTTP/3 over UDP and HTTP/2 over TCP on the same relay, with optional automatic selection.
- A dedicated [HTTP proxy](docs/http-proxy.md) that routes by `X-Service-ID` and either `X-Exit-Node-ID` or `X-Exit-Node-Group-ID`. Each exit node sets its own upstream. [Try active-active routing](https://agentuplink.dev/docs/http-proxy#groups) or [deploy the single-host AWS demo](deploy/aws/README.md).
- One control socket and one data socket per M1 device session. A transport failure closes the pair and requires a fresh session; M1 has no data-socket rotation or retained replay.
- M1 catalog authority uses Redis for tenant, user, membership, device, service, grant, and credential records. Its persistence, restore, and fail-closed behavior are explicit deployment requirements.
- A private HTTP/3 mutual-TLS peer transport with signed Redis membership/key approval, owner routing/fencing, dynamic pins, and a three-relay synthetic acceptance harness. Automatic Redis promotion and HA recovery remain outside the supported profile.
- M2 data connection rotation every **300 seconds by default**, configurable per deployment, with explicit per-stream drain watermarks and acknowledgements before handover.
- A reusable M1 acceptance harness using Redis-backed authority, with fixture PKI, configured JWT public keys, real relay listeners, and an echo export. Its local M1 verification is recorded above; CI results are linked in this document.
- A **9P/WebSocket filesystem API** with native adapters for Files SDK, Mastra, AI SDK, and just-bash; separate MCP and [CUA](https://github.com/trycua/cua) services are planned milestones.
- ACP over HTTP through the tunnel, so an authorized host can interact with an allowlisted agent supervised by the CLI.
- Explicit grants for each device, service, filesystem mount, and computer-use capability.

All authority records formerly assigned to PostgreSQL, including tenant, user,
membership, device, service, grant, and credential records, live in the Redis
catalog. Redis persistence is required for that catalog; relay sockets, queues,
in-flight operations, and other process-local session state remain ephemeral
and are not reconstructed by a Redis restart. The local AOF check proves the
tested single-instance restart behavior, including revocations and a new owner
incarnation; it does not prove HA failover. Redis discovery alone does not
establish relay identity or make failover strongly consistent. M1 uses a bounded
local authority profile; M7 adds signed relay membership/public-key records,
ownership leases, fencing, and explicit recovery. A disposable Redis run is not
evidence of multi-relay recovery. In the narrow M1 Redis profile, the durable
device hash also stores lease fields and expiry; relay lease validation is
logical, the hash has no Redis TTL, and complete `deployment_incarnation` plus
`run_id` guards make stale owner fields non-authoritative. Separate TTL
namespaces remain an M7 design. `connect_for_recovery` and `activate` are
operator-only recovery actions: call them only after an external durable
catalog is available, revocations have been reconciled, and a new approved
incarnation has been established. A new incarnation fences owners but cannot
by itself prove that revocations were not rolled back. The external checkpoint
gate and safe backup/rollback handling remain M7 work; M1 does not claim safe
restoration of arbitrary backups.

## Start here

| Document | Purpose |
| --- | --- |
| [Architecture](docs/architecture.md) | Components, users/devices, routing, trust boundaries, scaling |
| [Crates and data flow](docs/crate-data-flow.md) | Follow requests and replies through the owner, including HTTP/3 forwarding for 9P sessions |
| [Reusable Rust crates](docs/reusable-crates.md) | Which libraries to use today, dependency costs and independent build checks |
| [Relay, exit-node and caller SDKs](docs/sdks.md) | Embed Rust or Node components, or send authenticated HTTP requests |
| [Distroless images](deploy/docker/README.md) | Run the relay and exit node in non-root Linux containers |
| [Tunnel protocol](docs/protocol.md) | Pairing, rotation, replay, failure semantics, limits |
| [T3 Connect](docs/t3-connect.md) | Reach T3 Code on your machines through your own relay, signed in with passkeys or your own identity provider |
| [Cloud machines](docs/cloud-machines.md) | Start and pause machines at a provider for the people of a tenant. First step, with Docker |
| [Join an existing relay](docs/join-relay.md) | Testers: download a release, get a device certificate from an operator, connect, and call the echo |
| [Operator guide](docs/operator.md) | Download, verify, credentials, deployment, readiness and diagnostics, executed by a docs check; what the alpha cannot do yet |
| [Caller verification](docs/caller-verification.md) | Configure a local service verifier, delegated user context, staff policies and pinned gateway handoff |
| [Production deployment goal](docs/production-readiness.md) | Current readiness review, release-blocking work, candidate checks and deployment completion criteria |
| [CloudFront device connections](docs/cloudfront.md) | Authenticate a device over WebSockets through a pinned CloudFront origin |
| [Guided AWS demo](deploy/aws/README.md#try-the-guided-demo) | Try the hosted group, enroll your own computer and test a fixed HTTP service |
| [HTTP proxy](docs/http-proxy.md) | Pass an ordinary path and query to a fixed device service using two routing headers |
| [HTTP load testing](docs/http-load.md) | Compare HTTP/1.1 and HTTP/2, connection reuse, payload size, exit balance and rotation latency |
| [Long-distance links](docs/long-distance-links.md) | Raise the TCP limits that slow a relay and exit on different continents |
| [Links that lose packets](docs/lossy-links.md) | Keep tunnels fast on Wi-Fi and phone links, and across a change of network |
| [Device transports](docs/device-transports.md) | Choose WebSocket, MASQUE over UDP or TCP, or automatic selection |
| [Direct private CA walkthrough](docs/direct-pki.md) | Create and verify disposable ML-DSA-65 issuer, server, peer and exit-node identities |
| [Device certificates](docs/device-certificate-lifecycle.md) | Approve a first device, bind its key to one identity and renew or revoke access |
| [Runtime and client CLI](docs/runtime.md) | Axum listeners, device mTLS, commands, debug surfaces |
| [M1 acceptance harness](docs/m1-harness.md) | Redis-backed real-socket verification, credentials, fixtures, and evidence |
| [M2 verification](docs/m2-verification.md) | Rotation implementation status and required recovery/real-socket evidence |
| [Task tracker](docs/tasks.md) | Stable milestone task IDs, owners, status, acceptance scope, and evidence |
| [Embedding in Node and Electron](docs/embedding.md) | The relay as a native addon inside a Node web server behind a TLS-terminating load balancer, the client inside an Electron app, key proof in protocol |
| [Publishing the embedding libraries to npm](docs/npm-publishing.md) | The two npm packages, the one-time npm and GitHub setup, cutting a release, dry runs, taking a version back |
| [Relay cluster](docs/cluster.md) | HTTP/3 peers, mTLS, Redis key distribution, ownership, recovery |
| [Caller authentication](docs/caller-auth.md) | OIDC default, public provider adapter API, route policy, delegation boundaries and remote-owner checks |
| [Shared mesh release recovery](docs/mesh-release-recovery.md) | Read-only predecessor planning, version withdrawal markers, and rollback safety gates |
| [Redis Cluster catalog partitions](docs/redis-cluster.md) | Explicit one-partition profiles, key placement, provisioning, migration, recovery and rollback |
| [Filesystem API](docs/filesystem-api.md) | Endpoint, authentication, capabilities, paths, byte/operation semantics |
| [SDK adapter contracts](docs/filesystem-adapters.md) | Files SDK, Mastra, AI SDK, just-bash, compatibility gaps and implementation slices |
| [ACP over HTTP](docs/acp.md) | Host-to-CLI-agent sessions, streaming, callbacks, permissions, cancellation |
| [HTTP forwarding](docs/http-forwarding.md) | Bounded request/response records over ordered tunnel streams |
| [MCP compatibility](docs/mcp.md) | Current and legacy protocol profiles, HTTP and stdio bridges |
| [Filesystem and CUA integration](docs/integrations.md) | Upstream contracts, adapters, compatibility spikes |
| [Build roadmap](docs/roadmap.md) | Ordered milestones with acceptance gates |
| [Testing](docs/testing.md) | Contract, isolation, failure, load, and platform testing |
| [Design decisions](docs/decisions.md) | Initial choices and decisions still to validate |
| [Sources](docs/sources.md) | Research provenance and immutable upstream references |

## Embedding in Node and Electron

The relay and the device client are also packaged as native Node addons: `@agentuplink/relay-napi` runs the relay inside your own Node web server behind a TLS-terminating load balancer, and `@agentuplink/client-napi` runs the device client inside an Electron application.

**Start with one Node instance configured as a cluster member and an Electron utility process.** Use [matched tarballs and the locked installer](examples/README.md) until the packages are published. The samples exercise both hosts, consumer expiry, and [same-device key renewal](docs/embedding-guide.md#renew-the-same-device-before-expiry). Any ready relay can accept a filesystem upgrade when all members support the [private 9P profile](docs/crate-data-flow.md#9p-forwarding). The [integration review](docs/electron-node-integration-review.md) records the original failure cases and deployment limits.

- [Integration guide](docs/embedding-guide.md): from nothing to a working deployment, including prerequisites, configuration, cluster mode, load balancer requirements, Electron packaging and signing, troubleshooting and known limits.
- [Reference](docs/embedding.md): handler, lifecycle and event behaviour, and the verification gates.
- Samples: [`examples/node-server`](examples/node-server/) and [`examples/electron-app`](examples/electron-app/).
- [Building and publishing the npm packages](docs/npm-publishing.md).

## Download a release

Use a [published build](https://github.com/andymac4182/agentuplink/releases)
from the same revision on the relay and exit nodes. A successful `main` CI
run starts a separate workflow that builds, checks and attests the archives
before publication. Current targets are `aarch64-apple-darwin`,
`x86_64-apple-darwin`, `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`
and `x86_64-pc-windows-msvc` (exit-node tools only on Windows).

These are development prereleases. Check the archive and checksum file
against their [GitHub attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).
The macOS and Windows executables lack platform code signatures. See
[Join an existing relay](docs/join-relay.md) for the tester steps and
[Pin one verified build](docs/aws-http-production.md#pin-one-verified-build)
for Linux on AWS.

## Run the starter

To build from source instead, install Rust through rustup; the repository pins Rust 1.100.1. From the repository root:

```sh
cargo build --workspace --locked --bins
cargo run --locked -p tunnel-exit-node -- --help
cargo run --locked -p tunnel-exit-node -- config check --config examples/m1-client.toml
cargo run --locked -p tunnel-relay -- check-serve-config --config examples/m1-relay.toml
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

The client `config check` command validates the M1 `RuntimeConfig`. The relay's
`check-serve-config --config PATH` is the dry run for the `ServeConfig` that
`serve --config PATH` itself constructs, including the Redis authority
namespace rule.
These validation commands are read-only: they open no socket, contact no Redis
authority, and read no credential material. The M1 runtime path starts real
HTTPS/WSS listeners only when `serve` or `connect` is run with credentials. The
checked-in M1 relay file is a shape/reference file whose `redis_url`,
`redis_namespace`, `deployment_incarnation`, OIDC JWKS, and TLS paths must be
replaced before `serve`. See [the M1 harness guide](docs/m1-harness.md)
for disposable Redis and the exact acceptance command. Local verification is
recorded above; CI results are linked in this document.

## First implementation goal

The locally verified M1 slice connects five clients across two tenants to a
relay, routes authorized echo streams over the two mTLS sockets, and covers
isolation, bounded memory, authorization, quota, revocation, admission
negative cases, and fresh-session behavior after transport failure. Its private
H3 probe includes success and negative cases for the transport boundary only;
it is not cluster routing. Redis membership recovery, HA failover, ownership,
and expanded fencing wait for M7. M2 adds locally verified ordered rotation
and bounded retained transport replay; remote adapters remain later milestones.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md). Transport and privileged adapters are Rust. A shared TypeScript filesystem client and small native SDK adapters provide the application integration layer. Create device keys and CSRs locally, use an approved external issuer, and import only a matching certificate chain plus explicit server trust bundle. Credentials stay in the runtime secret store, outside this repository.

License: [MIT](LICENSE).
