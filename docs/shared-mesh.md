# Shared mesh components

Agent Uplink owns eight shared workspace crates also usable from mount-rs
with Cargo Git dependencies pinned to an immutable revision. Keep their
manifests independent of workspace inheritance and check the Rust 1.95
consumer before advancing the pin.

Seven shared libraries are available on crates.io. All seven ran together in a standalone
Rust 1.95 application with registry dependencies. The transport enables HTTP/2 by default.
For core only, set `default-features = false`. See [transport features](#transport-features)
for the Git-pinned HTTP/3 profile.

| Package | Verified release |
| --- | --- |
| `meshmallow-cache` | [0.1.1](https://crates.io/crates/meshmallow-cache/0.1.1) |
| `meshmallow-cache-distributed` | [0.1.0](https://crates.io/crates/meshmallow-cache-distributed/0.1.0) |
| `meshmallow-coordination` | [0.1.0](https://crates.io/crates/meshmallow-coordination/0.1.0) |
| `meshmallow-http` | [0.2.0](https://crates.io/crates/meshmallow-http/0.2.0) |
| `meshmallow-transport` | [0.2.0](https://crates.io/crates/meshmallow-transport/0.2.0) |
| `ninep-wire` | [0.1.0](https://crates.io/crates/ninep-wire/0.1.0) |
| `redis-transport` | [0.2.0](https://crates.io/crates/redis-transport/0.2.0) |

Add the crates your deployment uses.

```toml
[dependencies]
meshmallow-cache = "0.1.1"
meshmallow-cache-distributed = "0.1.0"
meshmallow-coordination = "0.1.0"
meshmallow-http = "0.2.0"
meshmallow-transport = "0.2.0"
ninep-wire = "0.1.0"
redis-transport = "0.2.0"
```

Release maintainers run **Publish Rust crates** from the `main` branch in
GitHub Actions. Choose `validate` for the Rust 1.95 tests and package verification, or
`authenticate` to verify the crates.io token exchange without an upload.
Choose `publish` after committing a new version. The `crates-io` GitHub environment uses Trusted
Publishing; the workflow exchanges its GitHub identity for a short-lived
crates.io token. Each published crate's Trusted Publisher settings must name
`andymac4182/agentuplink`, `crates-io-release.yml`, and `crates-io`.
The first release of a new crate still requires a manual upload.

The first three crates landed in `768a63f7`. At Agent Uplink `2a3905c7`
only mount-rs consumed those three, starting at `af25669f`. The Agent
Uplink integration connects the transport, HTTP adapters, public edge and
test fixtures. Relay ownership and Redis queries remain separate. The
owned send API lets a caller supply a bounded buffer. The relay sends its
records that way: each record's reservation lives as long as the bytes
behind it, through the last pending write (MPATH-03). The two 9P adapters use `ninep-wire` from
`5ed7cb5c` (mount-rs `f7214173`).

| Crate | Responsibility |
| --- | --- |
| [`mesh-cache`](../crates/mesh-cache/README.md) | Checked admission, expiry hints, lookup fronts, queued work, shared fills and a bounded in-memory byte store. The optional `disk` feature adds pinned immutable files and recovery. Byte and entry reservations work without filesystem dependencies. |
| [`mesh-cache-distributed`](../crates/mesh-cache-distributed/README.md) | Pluggable cache tiers, optional Redis and fill coordination, adaptive peer reads, verified streaming and bounded background work. |
| [`mesh-coordination`](../crates/mesh-coordination/README.md) | Renewable fenced leases, shared fill results and expiring holder advertisements. Memory for one process and optional Redis for independent processes. |
| `mesh-http` | Remove connection-specific headers, collect a bounded body, slice large owned records and reserve stream and connection bytes together. |
| `mesh-transport` | [Peer connection pool](#peer-connection-pool), ordered carrier preference and failback backoff, listener capacity, timeouts, overload decisions, request and socket counters, atomic pin snapshots, and bounded HTTP/2 and HTTP/3 peer adapters. QUIC credit and HTTP/3 DATA transfers are [optional](#transport-features). |
| `mesh-test-support` | Development fixtures for RESP framing and a loopback UDP path with delay, loss, payload limits and reordering. Its qualification contract runs named scenarios or suites and emits JSONL evidence. The `quic` feature checks initial receive credit. The `listener` feature reads one non-pipelined loopback HTTP/1.1 response at a time. |
| `ninep-wire` | Borrowed reads, little-endian fields, qid and counted string encoding. Each product keeps its own error, name and session policy. |
| `redis-transport` | Bounded RESP2 commands, replies and pipelines with shared, owned and leased connections. |

A frame write can yield while earlier replies are drained. Resume it at
the same offset, even when only the flush remains. The shared code has
no queue or connection policy. Each consumer owns admission, deadlines,
server error handling and the decision about whether an operation may
be repeated. The [client comparison](../tests/redis-transport-contract/race/README.md)
keeps the two experimental clients and the catalog batcher separate.

[`mesh_transport::carrier`](../crates/mesh-transport/src/carrier.rs) stores
the last working index from a caller-approved carrier list and bounds
failback retries. The caller keeps one setup deadline, cancels losing dials,
and decides whether application work may be retried. Carrier selection never
replays a request or turns a lost response into proof of non-execution.

## Agent Uplink registry release

The 24 `agentuplink-*` version 0.1.0 artifacts were staged and package-verified
from `46b0a4324` and published by
[the trusted publisher workflow](https://github.com/andymac4182/agentuplink/actions/runs/52909222506).
The staging patch landed as `0605b3e18` with identical changes outside the task
tracker. The tested revision identifies the published artifacts and the
landed revision identifies the staging change on main.

## Agent Uplink runtime consumers

Locked default-feature dependency trees at `76865805e` and `764e7f25a`
show one version and source of each shared crate per entry point. The relay, exit node and both
Node bindings use workspace `meshmallow-cache` 0.1.1 and `meshmallow-http`
0.2.0. The relay and its Node binding also use workspace `mesh-transport`
0.2.0. The registry's `meshmallow-transport` is a release of that source
with the feature scope described below. To inspect the normal dependency
tree, run `cargo tree --locked -e normal -p` with `tunnel-relay`,
`tunnel-exit-node`, `relay-napi` or `client-napi`.

WebSocket upgrades enable Axum’s WebSocket feature where the upgrade
API is used. The locked normal graphs for `tunnel-transport` and
`tunnel-exit-node` at `345a6c0fe` use Tungstenite 0.30.0, including
with all their features enabled. The relay’s normal graph and the
transport serving tests also use Tungstenite 0.29.0 through Axum’s
upgrade API.

| Shared crate | Agent Uplink use |
| --- | --- |
| Meshmallow Cache | Byte admission in `tunnel-caller` and the exit queue, and expiry hints in `tunnel-rush`. |
| Meshmallow HTTP | Body collection in `tunnel-http-bridge`, header filtering in `tunnel-public`, and peer body budgets in `tunnel-transport` and `tunnel-cluster-runtime`. |
| `mesh-transport` | Peer admission, link pooling, carrier selection, and HTTP/2 and HTTP/3 primitives. `tunnel-transport` supplies Agent Uplink routing and identity integration. |
| `ninep-wire` | Primitive binary readers and writers used by `tunnel-fs-ninep`. The tunnel adapter owns message, service and session policy. |
| `redis-transport` | Catalog lanes, public-address storage and T3 Connect share the bounded Redis client. Catalog scripts and ownership rules remain in `tunnel-catalog`. |

Redis dependencies are confined to the relay and its Node binding.
Both resolve `redis-transport` 0.2.0 as their sole Redis client.
The independent parser and client checks live in the
[Redis contract harness](../tests/redis-transport-contract/README.md).
See [Redis consolidation](redis-transport-switch.md) for migration details.

All ten tracked Cargo lockfiles at `05a49bc5e` resolve one local source
per shared package wherever it appears. They cover the workspace,
standalone benchmarks, concurrency models, peer identity rotation,
Redis contract fixtures and the vendored H3 and QUIC workspaces.
The five locks that contain a Redis client resolve only
`redis-transport` 0.2.0.

Distributed cache and coordination run in the optional transport
qualification example. The normal relay and exit graph has neither crate.
The relay catalog remains responsible for its own tenant authorization,
owner fencing and recovery. Those rules are separate from the generic
coordination crate's fill leases.

## Cache composition

Use immutable, versioned keys and a separate namespace for each trust
boundary. The caller is responsible for authorizing reads and selecting
eligible peers. Verify candidates against trusted metadata before accepting
them. A holder advertisement is a hint. It can outlive an eviction and must
never grant access or prove that a write succeeded.

* Start with `mesh-cache` for local storage. Share a tier budget across
  participating stores to cap aggregate use. Keep filesystem support off
  where the caller has no private cache directory.
* Use `mesh-cache-distributed` for read-through, peer selection and bounded
  placement. Give the maintenance worker its own execution time. Cache hits
  do not have to wait for a remote refresh. The `coordination` feature adds
  a fill adapter and exact immutable-object holder discovery. When the caller
  has trusted content length and SHA-256 metadata, use
  `get_verified_with_metadata`: holder hints only reorder the currently
  approved read peers, under their own time, work and reply-size budgets.
  Missing, stale or unavailable hints fall through to verified approved peers
  and then the origin. Replica placement and replication count remain based
  on rendezvous selection, independent of advertisements. Enable `redis` as
  well to use a shared Redis backend.
* For small objects the fill owner publishes verified bytes under its
  current token and generation. Followers read them with the remaining
  lifetime. A timed-out publication can have succeeded. Reconcile against
  the shared result before repeating work that has side effects.
* For large objects, stream into a private stage using
  [`verify_to_stage`](../crates/mesh-cache-distributed/src/stream.rs).
  The opt-in [reference adapter](../crates/mesh-cache-distributed/src/reference.rs)
  uses the existing fenced cache coordinator and publishes only a small,
  tagged caller reference. The caller provides a trusted version, length and
  verifier plus a ReferenceStore and shared TierBudget. Every leader and
  follower verifies into its own admitted private stage before bytes can be
  served. Inline values retain the existing byte-publication path and the
  reference encoding stays within the 64 KiB backend limit.

The Redis cache store keeps its caller-managed `Shared` constructor and can
opt into a `redis-transport::Owner`. That path applies the owner's bounded
replacement policy only to cache reads, carrying one deadline through owner
admission, connection setup and prepared-script fallback. Returned TTLs are
anchored before those waits. `put` and `invalidate` keep single-dispatch
semantics, so a lost acknowledgement remains an unknown outcome.

The [cache examples](../crates/mesh-cache-distributed/examples/README.md)
show a minimal local cache, a shared custom store, bounded disk admission, and
two independent cache fronts sharing a disposable Redis publication. The
[joined cache scenario](../crates/mesh-cache-distributed/examples/README.md#complete-cache-stack-qualification)
exercises those same production tiers across a loopback peer. The
[HTTP/2-only example](../crates/mesh-transport/examples/README.md) uses the
shared adapter with explicit caller-owned identity policy. It also shows how
a cancellation can leave a completed operation with an unknown reply and
how to avoid an automatic replay.

At published source `4948d62adc572e81d1814f2e4bd569d3b9519c5a`, all
six examples compiled and ran on Rust 1.95.0, including an owned Redis 8.10.3
primary for the Redis cases. The same source passed all 14 locked standalone
consumer profiles and the independent HTTP/2 smoke executable. The HTTP/2-only
normal dependency graph contained no QUIC or HTTP/3 stack.

These APIs are opt-in. Existing relay ownership, catalog data, consumer
dependency pins and network formats are unchanged.

## Ownership and trust

Before the transport integration (including `451e23b1`), Agent Uplink
accepted 64 dynamic peer pins. The shared transport accepts 2,048 for
parity with mount-rs and to allow overlapping keys during rotation. This
is a storage bound. Agent Uplink still limits signed membership to 32
nodes. Rejection leaves the prior set live. Every successful replacement
advances the revision in the same update, including concurrent refreshes.
A pin is only part of authentication. The two consumers
continue to decide membership, identity, route freshness and authorization
independently.

Agent Uplink uses Redis as the authority for leases, grants and fences.
A cached route cannot authorize dispatch. In mount-rs discovery locates a
volume's owner and the owner validates the request. Keep lease renewal,
sentinel failover and ambiguous write handling in the respective products.
A retry after an uncertain write can repeat a side effect.

## Transport features

The `meshmallow-transport` registry package is staged from the checked-in
transport code with authenticated HTTP/2 enabled by default. A consumer
can use `default-features = false` for the transport-independent core.
The `mesh-transport` Git package supplies the HTTP/3 and QUIC profiles
with the existing protocol patches.

`mesh-transport` compiles no QUIC stack unless a feature asks for one.

| Feature | Adds | Dependencies |
| --- | --- | --- |
| none | `pool`, `pins`, `requests`, listener policy, and stream admission in `flow` | none of `quinn`, `quinn-proto`, `h3` or `h3-quinn` |
| `quic` | `flow::PeerWindows` and the window functions | `quinn` |
| `http3` (default) | `h3_body`, `http3::PeerClient`, `http3::ServerConnection`, and `quic` | `h3`, `h3-quinn`, `http`, `quinn`, `rustls`, `aws-lc-rs` |
| `http2` | authenticated HTTP/2 peer streams and caller-owned rustls TLS settings | `h2`, `http`, `rustls`, `tokio-rustls` |
| `pinned-origin` | The origin pin error, independent of the others | none |

`http3` is on by default so that existing pins build as before. A consumer
that only speaks HTTP/2 sets `default-features = false` and enables `http2`.
That build has no QUIC dependencies. Callers supply their own rustls client
and server configurations, including trust roots, certificate identities and
crypto provider. Both protocol adapters clone those configurations, keep the
caller-selected provider and trust policy, set their own ALPN and disable
early data. The HTTP/2 client handshake returns the authenticated peer
certificate chain before request dispatch; its server returns `PendingRequest`,
which withholds the request body until caller policy admits it. Both HTTP/3
sides check the negotiated `h3` ALPN and complete the SETTINGS exchange within
one setup deadline. The client exposes the verified server chain before
opening a request. `http3::ServerConnection::new` exposes the verified client
chain after SETTINGS are ready, and `accept_until` returns a bounded pending
request with the request head and identity but no body handle. The caller can
inspect that pair, then admit the request into shared stream and connection
byte reservations or refuse it before dispatch. The
`http3` feature uses the [patched `h3`, `h3-quinn` and `quinn-proto`](reusable-crates.md#distribution).
The QUIC-only profile uses the Quinn patch. The
[boundary check](../scripts/check-crate-boundaries.py) resolves independent
consumers for the core, HTTP/2 and HTTP/3 builds. The HTTP/3 client and server
expose the same client, stream, send, receive and pending-request roles as
HTTP/2, with explicit absolute deadlines on stream operations. They use shared
request and response heads and the shared body/window helpers. Received HTTP/3
chunks retain their byte charge until their final slice is dropped. The direct
adapter does not yet adapt links to the shared pool.
The [synthetic loopback contract](../crates/mesh-transport/tests/http3_peer.rs)
covers authenticated identity on both sides, streaming, refusal before body
dispatch, incomplete DATA, GOAWAY and sibling progress. It also rejects a
server without HTTP/3 ALPN and enforces setup deadlines on both sides against
a QUIC peer that never sends HTTP/3 SETTINGS. Run it alongside the HTTP/2 suite:

```sh
cargo +1.95.0 test --locked -p mesh-transport --all-features
```

All 95 tests and strict all-target Clippy passed on macOS arm64 with Rust
1.95.0, including five authenticated HTTP/3 loopback tests. The 14 locked
independent consumer profiles also passed. The mesh transport proof suite
checked four Lean theorems and verified two Kani harnesses with five covers. The
HTTP/2-only profile resolved 42 normal package IDs and excluded Quinn
and HTTP/3. The HTTP/3-only and combined profiles resolved 56 and 63 IDs
respectively. With host normal, build and dev edges included, the HTTP/3-only
test owner resolves 68 distinct packages on Rust 1.100.1. Running the
same fixture from `tunnel-transport` would select its 163-package test
graph. The [HTTP/3 loopback comparison](relay-mesh-http.md#http3-loopback-comparison)
covers verified transfers, latency, CPU and memory across the standalone
adapter, relay facade and earlier relay revision. Its six counterbalanced
rounds per comparison used the same peer and body limits.

## Peer connection pool

[`mesh_transport::pool`](../crates/mesh-transport/src/pool.rs) owns checkout,
reuse, the one dial at a time for each link, the drain of replaced links and
idle eviction. One task holds the state and answers over a bounded queue. It
never waits for the network. The relay's peer client is an
[adapter](../crates/tunnel-transport/src/peer/pool.rs) over it, for HTTP/3 and
for its TCP carriers.

A consumer implements three traits and passes a dialer to `Pool::checkout`.

* `PoolAdapter` names a peer by a destination and a **policy**. Put the name
  that the peer has to prove into the destination. Put everything else that
  two callers must agree on into the policy: the local TLS identity, the peer
  namespace and the permitted carriers. Links are never shared between two
  policies. A socket address alone is not an identity.
* `PoolLink` is one established link. Keep the permit from `Dial` in it until
  it is dropped, because that is what bounds live links. Await
  `IdleEviction::claimed` in the task that runs the link and close the link
  when it resolves.
* `Admission` is what one caller trusts at the moment. A pooled link that it
  refuses is replaced and not handed out.

`PoolLimits` bounds link slots, links that are live or being dialed, the line
behind each dial and the links that drain. A dial runs in the task of its
caller. When that caller is dropped the next one in line dials. When the pool
shuts down first, a dial that succeeds late is closed and joined and its
caller gets `Cancelled`. The dialer must observe the deadline it is given and
the pool's cancellation token.

When `Pool::prefer` installs a better carrier, the old link enters this same
bounded drain set before the replacement becomes visible. `LinkUsage` marks
the old link retired without closing its stream semaphore: a stream permit
that won admission before retirement remains valid, while a new or queued open
gets a wakeup and must return its permit with a pre-dispatch refusal. The drain
closes the predecessor when its stream permits return or at the original
`PoolLimits::drain_timeout`. Live identity refusal still closes a link
immediately. Implementations that open streams through a retained handle use
`LinkUsage::try_admit_open` after acquiring a stream permit and wait on
`LinkUsage::wait_retired` while queued.

The pool sets `LinkUsage::drained_by_pool` before closing a retired link
only when it reclaimed all the stream permits. An open can observe this
close between checkout and admission. `PeerConnectionHandle::open_if_current`
returns `Ok(None)` for that local refusal. A peer GOAWAY remains an error.
Never infer the dispatch outcome from a connection closing **after**
admission. The relay refuses the stale application request without replay
and keeps the successor's route evidence. An unsent health probe can
select a new link once, checking the same signed route and deadline.

Membership, owner routing and authorization stay with the caller.

## Peer silence detection

[`mesh_transport::silence`](../crates/mesh-transport/src/silence.rs)
classifies progress observations as answering, silent or gone. An idle
connection stays answering while its adapter supplies no outstanding
question. Receive progress clears suspicion. The default notice is one
second. Closure requires an unanswered question after the four-second
cutoff and an additional answer window. That window is at least two
250 ms steps. The measured round trip can extend both bounds.

The QUIC adapter supplies received datagrams and sent frames that
require acknowledgements. The HTTP/2 adapter supplies read progress
and counts an outstanding PING at each step. Both use delayed ticks so
a local scheduling pause contributes one observation on resumption.
The relay's carrier adapters apply the decision to admission, existing
waiters and connection closure. See [cluster liveness](cluster.md) for
the relay outcomes and retry contract.

On macOS arm64 at `85df3cdd`, the HTTP/3 loopback blackhole notified the
waiter at 1.49 s and closed the connection at 5.26 s. The accepting side
released it by 5.54 s. Across the four TCP carriers, notification took
1.65–1.68 s and closure took 5.43–5.56 s. The TCP fixture also held only
replies for two seconds and completed the original request after progress
resumed. Persistent loss preserved an unrelated peer and reconnection
did not repeat the counted request. The HTTP/3 delayed and impaired
burst fixtures passed with the expected payloads under delay, loss,
packet size limits and reordering. Eight deterministic detector tests
passed on the HTTP/2-only Rust 1.95 profile.

## Reuse after TCP peer test edits

The TCP peer unit tests have their own source file. Cargo can reuse the
production transport library after changes confined to that file.

On macOS arm64 with Rust 1.100.1, the same worktree and warmed target
compiled the locked `m7_peer_goaway` integration test before and after a
comment edit inside the unit tests. The build command in both cases was
`cargo test --locked -p tunnel-transport --test m7_peer_goaway --no-run`.
Cargo's JSON artifact records showed which units it reused.

| Unit test layout | No change | Test-only edit | Units reused after edit |
| --- | ---: | ---: | ---: |
| Inline at `5bd57d27` | 0.77 s | 8.48 s | 185 of 187 |
| Separate file at `43a257d8` | 0.33 s | 0.42 s | 187 of 187 |

In the inline layout Cargo rebuilt the transport library and its GOAWAY
integration binary. The separate file allowed it to reuse both. All 118
transport unit tests passed after the extraction.

## Reusing standalone consumer build artifacts

The boundary checker accepts a persistent `--target-dir` and permits one
gate writer at a time. It records the latest toolchain and build context.
Cargo can retain compatible artifacts when the context changes. The
`--report-build-states` option reports which units were fresh or rebuilt.

The `dirty` array in each timing line records Cargo's invalidation
diagnostics separately. Each entry gives a package name and a category.
For example, `dependency` means Cargo named a dependency as the reason
for another check. The array omits the diagnostic text, which can contain
local paths and environment values. An unfamiliar reason is `other`.
A missing diagnostic gives no information about why a unit ran. Count
work using `fresh`, `checking` and `compiling` only. A single command may
report multiple units for the same package. Timing and diagnostics stay
outside the reproducible graph evidence.

On macOS arm64 at `124910b0`, two Rust 1.95.0 builds checked all 14
standalone profiles and ran the HTTP/2 smoke executable. The 15
measured Cargo commands took a combined 11.62 s on the first invocation
with the existing target and 2.88 s on the immediate repeat. The locked
profile evidence matched byte for byte. On the repeat, Cargo reused
497 reported units and compiled only the temporary smoke executable.
The timing covers the Cargo commands in the report. The two target
writer and context controls passed, and Rust 1.100.1 passed the 14
graph-only boundary profiles.

On Linux, the general consumer checks use the Rust 1.100.1 workspace
target after Clippy finishes. Each consumer still gets its own manifest,
offline lock resolution and dependency tree. To measure local reuse, run
`python3 -P scripts/check-crate-boundaries.py --compile --target-dir target --report-build-states`
after the workspace checks finish.

The Rust 1.95.0 job uses a separate target. Its cache key includes the OS,
architecture, debug and incremental settings, Cargo configuration, lockfile,
manifests and fixture script. A change to the last three inputs allows a
prefix restore under the same compiler and build settings. Cargo then
checks every profile and runs the HTTP/2 smoke test. The gateway examples
use the same dedicated target in sequence. Only a push to main that passes
those checks can save a new exact entry. The job logs report reused and
rebuilt units on hits, partial restores and misses.

At `9ff60d93`, the 15 Cargo commands for 14 standalone profiles took
39.26 s on a local macOS arm64 target following an all-feature test build.
An immediate repeat took 3.72 s, reused 543 reported units, and rebuilt
only the temporary smoke executable. Both runs produced identical locked
evidence. These times cover local Cargo commands.

Two hosted Linux x64 jobs used the same Rust 1.95.0 cache key and ran all
14 profiles. The cache-miss job took 46.09 s from the restore step through
qualification. Cargo reported 400 fresh units, 115 checks and 76 compiles.
The next job restored 87 MiB in 1.80 s and took 20.70 s through
qualification, with 540 fresh units, 47 checks and four compiles. These
are observations from two hosted runs.
[Cache miss and save](https://github.com/andymac4182/agentuplink/actions/runs/52572521970/job/162668386833) ·
[Cache restore](https://github.com/andymac4182/agentuplink/actions/runs/52577642057/job/162686220199).

### Reusing consumer sources

Each consumer uses a checked-in [Rust input](../scripts/crate-consumers)
or one of the public crate examples. Profiles that exercise the same API
share the source file. Each generated manifest names that file as its
binary and has its own offline lock resolution. Only Cargo outputs and
the writer metadata go into the build directory. Reclaiming a target
between dependency inspection and compilation can require a rebuild,
but it cannot remove the source file.

Both matrices still check normal dependency edges and run the authenticated
HTTP/2 exchange. The checker tags a new target as a cache so Cargo can
clean it. Existing directories keep their original cache policy.

The [checked-in source measurements](evidence/mesh/consumer-builds-df394863f.json)
used the local candidate `df394863f` before the next upstream rebase.
The report includes the source, checker and lock digests. The two suites
exercise different consumers. Each runs 14 independent locked checks and
one authenticated HTTP/2 exchange. Repeating a suite produced byte-identical
dependency and feature reports. The separate graph-only checks agreed with
the compiled profiles.

| Consumer suite | Pass | Cargo seconds | Fresh | Checking | Compiling |
| --- | --- | ---: | ---: | ---: | ---: |
| General, 1.100.1 | First | 1,616.595 | 1,271 | 591 | 165 |
| General, 1.100.1 | Unchanged | 143.197 | 1,921 | 103 | 3 |
| Mesh, 1.95.0 | First | 384.023 | 406 | 122 | 78 |
| Mesh, 1.95.0 | Unchanged | 3.674 | 606 | 0 | 0 |

The shared macOS arm64 host used one Cargo job, debug info off and
incremental compilation off. The existing worktree target was reused.
These are sums of check and run times, including scheduling delays.
They exclude graph resolution. The general repeat still checked 31
units for the relay consumer and compiled three for the HTTP/2 exchange.
The logs identify which units ran but omit Cargo's invalidation reasons.
Measure those reasons separately before attributing the remaining work to
a particular dependency or the cache manager.

The earlier measurements below used stable copies in the target. On a
shared Mac, the target manager later reclaimed a copy while the cluster
consumer was being checked. The failed check reported a missing binary
source. This is why the gate now reads Rust directly from the checkout.

The [per-command results](evidence/mesh/consumer-builds-169b9c4bf.json)
cover all 14 profiles and the extra HTTP/2 run on the sources at
`169b9c4bf`. Each row sums 15 Cargo check and run commands on a shared
macOS arm64 host with Rust 1.95.0, one build job, no debug info and
incremental compilation disabled. The initial Rust 1.95 run used a target
that had previously held builds from Rust 1.100.1. All successful runs
produced byte-identical graph evidence. Timings exclude the separate
dependency resolution and graph checks.

| Input | Cargo seconds | Fresh | Checking | Compiling |
| --- | ---: | ---: | ---: | ---: |
| Original checker, first Rust 1.95 run | 308.72 | 406 | 122 | 78 |
| Original checker, unchanged | 14.39 | 591 | 14 | 1 |
| Stable sources, unchanged | 3.51 | 606 | 0 | 0 |
| One HTTP/2 fixture edit | 7.83 | 604 | 1 | 1 |
| Touch `mesh-http/src/lib.rs` | 28.88 | 588 | 15 | 3 |
| Stable sources, final unchanged run | 3.25 | 606 | 0 | 0 |

The single edit appended a comment to the HTTP/2 input. A separate
`compile_error!` control failed in the edited fixture. After restoring
the source, changing only the modification time of the HTTP library
invalidated its checks, the transport variants and their consumers.
Every cache profile stayed fresh. A separate contract test build between
the original and revised measurements changed dependency fingerprints.
The raw file includes the first run after that change and the run after
restoring the fixture. Host load varied, so use the rebuilt units to
identify the effect of the change.

### Batching consumer dependency checks

The [boundary checker](../scripts/check-crate-boundaries.py) asks Cargo
for all normal dependency roots of **one consumer at a time**. Each
consumer still has an independent manifest, feature selection and lockfile.
Repeated `-p` arguments select the roots. `--no-dedupe` preserves each
subtree even when several roots use the same dependency. The checker
rejects missing or duplicate roots. The authority check stays separate.

The [paired measurements](evidence/mesh/consumer-tree-batch-0953d77f8.json)
ran the original and batched scripts against the same sources at
`39c5319da` on a shared arm64 Mac, offline. Each compiler ran the original,
batched, batched and original scripts in that order. All four runs on
each compiler wrote byte-identical dependency evidence for 14 profiles.
Each time below is the mean of two observations, including metadata.

| Rust | Consumer roots | Rendered lines | Original (s) | Batched (s) |
| --- | ---: | ---: | ---: | ---: |
| 1.100.1 | 57 | 1,005,125 | 15.293 | 9.499 |
| 1.95.0 | 32 | 6,147 | 6.806 | 5.012 |

At `0953d77f8`, both 14-profile sets also passed twice with `--compile`
and `--report-build-states`. Each repeat produced the same evidence as
its first compile run. Both compilers used one job, no incremental
compilation, no debug info and an existing managed target. The following
times sum the Cargo build commands and exclude the graph check.

| Rust | Run | Cargo seconds | Fresh | Checking | Compiling |
| --- | --- | ---: | ---: | ---: | ---: |
| 1.100.1 | First | 621.516 | 1,290 | 571 | 166 |
| 1.100.1 | Repeat | 230.653 | 1,873 | 151 | 3 |
| 1.95.0 | First | 227.477 | 401 | 125 | 80 |
| 1.95.0 | Repeat | 13.558 | 585 | 21 | 0 |

On the 1.100.1 repeat Cargo reported one file change in `serde_core`
and 153 dependency invalidations. The 1.95.0 repeat reported 21 dependency
invalidations. The logs do not identify the writer of the changed file.
Concurrent work on this host and the existing cache limit the timing
comparison to the paired graph runs. The compile runs measure local
reuse and leave hosted cache restoration to a separate check.

## Reusing workspace binaries in acceptance

M1 and M2 execute the harness artifact reported by the locked workspace
build. This keeps external binaries and the harness on the same build
graph, including when Cargo uses a custom target directory or target triple.
The dispatch controls check one build, exact artifact selection, M2 pass
markers, and early termination on failure.

Three alternating warm pairs on macOS arm64 used Rust 1.100.1 and the same
locked target at `cd2a577d`. The workspace build plus the separate harness
build took a median of 0.694 s and reported 844 fresh artifacts. The
workspace build alone took a median of 0.365 s and reported 427 fresh
artifacts. These are local Cargo timings. The revised scripts also passed
the real Redis-backed M1 gate and the accelerated and fault M2 gates.

## Buffers and latency

On receive, detach slices from larger buffers and release empty frames
immediately. The shared quota covers payload bytes. Stream counts and
transport windows bound other resources separately.

Use borrowed input for an unbounded source. For owned input, bound and
charge the entire backing allocation until its last slice drops. A pending
HTTP/3 write may retain that allocation past cancellation. Drop the send
half on cancellation. Returning application credit does not prove delivery.

## HTTP/3 under pressure

Use `mesh_transport::flow::PeerWindows` for the initial receive offer
and the live per-stream limits. The peer adapter owns overload decisions,
connection liveness and error classification. The two `h3_body` modules
accept an absolute deadline and one application budget. Dropping a pending
send resets that direction before the reservation is released, even when
the stream itself stays alive. Ending the stream partway through a DATA
frame could otherwise also interrupt unrelated requests.

Keep single-owner inbound charges inline with `mesh_http::ReceivedChunk`.
Transferring a chunk to a shared body promotes the charge to a shared
reservation only if needed. No additional receive credit is acquired.

Apply both windows before the handshake. The default connection keeps
8 MiB plus 3 KiB for control traffic. At 128 bidirectional and 16
unidirectional slots the initial wire window is 50,639 bytes. This leaves
room for a connection credit update even with an older sender. With the
[local Quinn patch](../vendor/quinn-proto/UPSTREAM_PATCH.md) on both
ends, the first request also grants room for the response. The default
sender burst is 256 KiB plus 2 KiB for framing. When the link is crowded,
writers must first show two credit updates' worth of consumption.

The sender uses consumption reported by the reader to bound outstanding
bytes. A paused reader keeps a bounded share. An open stream that has
drained its bytes leaves capacity for new work. The minimum measured RTT
limits read-ahead beyond the configured burst. At 80 ms the target is
half the link budget, subject to the negotiated cap. No new timer or
payload queue is involved. Small calls and bulk throughput can trade off.
Check both against the actual carrier and link load.

Near the last 64 KiB of body allowance a default chunked send halves its
frame size to leave room for a concurrent reply. Every reservation is
still mandatory. A caller retaining chunks can exhaust application space.
An older client with 127 paused uploads can fill all 8 MiB by sending a
64 KiB frame as the reply arrives. Keep one more slot free or limit
pending writes to 32 KiB on those clients until both ends upgrade.

Keep windows and slot counts stable for the connection lifetime. Only a
256 KiB stream body with at least 8 MiB per connection and at most
128 request slots enables this policy. Other profiles use ordinary QUIC
credit. A link with a growing offer
requires separate budgeting even if it first advertises only 128.
Reserve aggregate capacity before adding connections and account for
draining links. Test the vendored library separately from the workspace.

```sh
cargo test --locked --manifest-path vendor/quinn-proto/Cargo.toml --target-dir target --lib
```

The probe uses one deadline for setup and the request and response. Its
silent-response test requires actual admission and checks cleanup on both
sides. The loopback fixture limits delayed traffic to 8,192 packets and
16 MiB of payload and recycles small packet storage.

## Verification

Run the shared tests from this checkout.

```sh
cargo +1.95.0 test --locked --manifest-path crates/mesh-test-support/Cargo.toml --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py --smoke --target-dir target/mesh-qualification --output /tmp/mesh-qualification.jsonl
cargo test --locked -p meshmallow-http -p mesh-transport -p mesh-test-support --all-features
cargo test --locked -p mesh-transport --no-default-features
cargo test --locked -p tunnel-transport --features http3 --test peer_pool_checkout
cargo test --release --locked -p tunnel-transport --features http3 --test peer_pool_checkout -- --ignored --nocapture
cargo test --locked -p redis-transport -p meshmallow-cache -p meshmallow-cache-distributed -p meshmallow-coordination --all-features
cargo test --locked -p meshmallow-cache --no-default-features
cargo test --locked --release --manifest-path crates/mesh-cache-distributed/measure/Cargo.toml
cargo test --locked -p ninep-wire -p tunnel-fs-ninep
cargo test --locked -p tunnel-transport --test m6_listener_capacity --test m6_listener_turnover --test m7_listener_permits
cargo test --locked -p tunnel-transport --features http3 --test peer_stalls
cargo test --release --locked -p tunnel-transport --features http3 --test peer_stalls -- --ignored --nocapture --test-threads=1
cargo test --locked -p tunnel-transport --features http3 --test e1_peer_liveness -- --include-ignored --test-threads=1
```

The standalone consumer matrix builds identical locked dependencies outside
the workspace on Rust 1.95.0. It includes default, minimal, disk, Redis and
coordination cache profiles, and isolated HTTP/2, HTTP/3 and combined
transport profiles. The HTTP/2-only consumer also runs its API smoke check
with the QUIC crates absent from its normal dependency graph.

```sh
python3.11 -P scripts/check-crate-boundaries.py --mesh-msrv --compile \
  --target-dir target/mesh-consumer-msrv \
  --evidence-json /tmp/mesh-consumer-msrv.json \
  --require-profile mesh-transport-http2-consumer \
  --require-profile mesh-transport-http2-http3-consumer
```

### HTTP/2 adapter qualification

On macOS arm64 at `d56cbcc21`, Rust 1.95.0 passed 145 library tests and
all eight authenticated loopback cases with only `http2` enabled. The two
ignored library tests measure host-scale timings. Strict all-target Clippy
passed. The normal dependency graph had 43 distinct package names including
`mesh-transport` itself, with no QUIC or HTTP/3 packages. The
[`authenticated_http2` example](../crates/mesh-transport/examples/authenticated_http2.rs)
verified the caller's mTLS policy and a bounded echo. Cancelling a write
after the server applied it left the outcome unknown to the client and
triggered no automatic replay.

Reproduce from the workspace root with the pinned lockfile.

```sh
set -- --locked -p mesh-transport --no-default-features --features http2
cargo +1.95.0 tree "$@" --edges normal
cargo +1.95.0 test "$@"
cargo +1.95.0 clippy "$@" --all-targets -- -D warnings
cargo +1.95.0 run "$@" --example authenticated_http2
```

At `85df3cdd5f1ed62a0c1d5e82d26b5435224618b2` on macOS arm64,
Rust 1.95.0 passed the 80 library tests and five authenticated loopback
tests with only the `http2` feature enabled. The same profile passed
strict all-target Clippy. The loopback tests exercised independent
caller TLS configurations, a missing client certificate, wrong trust
root, wrong server name and incompatible ALPN. They also verified
concurrent streams, a backpressured sibling, refusal and GOAWAY, and
cancellation before and after request END_STREAM.

The relay passed 43 carrier checks, 12 stream stall checks, 16 liveness
checks and 16 GOAWAY checks with Rust 1.100.1. The two regressions from
the initial integration now pass. A TLS ALPN alert stays a carrier
negotiation failure, so the combined failure can list the attempted
carriers. The standalone adapter exposes typed HTTP/2 cancellation.
The relay still reports ambiguous stream interruption through its
existing peer stream error.

The Rust 1.95.0 external matrix passed all 14 locked profiles. Its HTTP/2
fixture executed with 42 normal package IDs, h2 0.4.21, rustls 0.23.49 and
Tokio 1.55.1. The normal graph excludes QUIC and HTTP/3. An injected Redis
dependency violated the minimal-cache graph check, and a locked
dependency requiring Rust 1.96 was rejected by the 1.95 compiler.

The shared scenario contract, report fields, required-fixture behavior and
repeatable local commands are in the
[mesh qualification guide](mesh-qualification.md). Its smoke check is a
functional gate. Keep host-specific throughput baselines in the separate
[`mesh-bench.py` guide](relay-mesh-http.md#how-it-was-measured).

Each impairment profile runs four waves of eight streams. Check the
connection identifier and cumulative accepted streams after each wave.
Counting one visible connection cannot distinguish reuse from a redial.

When updating the pin, run the transport suites in both consumers, their
delayed and impaired loopback cases and the mount-rs standalone lock checks.
Injected delays are local test conditions. Record actual queue time and
packet effects separately from application timings. Recheck deployment
latency and throughput on separate hosts before sizing a fleet.

### Cache verification

On macOS arm64 at `b0ec9dfafb94`, all 156 cache and coordination tests
passed on both Rust 1.95.0 and 1.100.1 with Redis 8.12.1. One hundred
concurrent cold reads across ten independent Redis connections made one
origin read. A separate singleflight test used 100 independent Redis
clients. Disk checks used temporary directories and simulated headroom.
An external Rust 1.95 project also compiled against the three path
dependencies with disk, coordination and Redis enabled.

Install `redis-server` for the tests that start their own instances. Start
a disposable Redis primary on loopback for the shared tests and set
`REDIS_TWIN_TEST_ADDRESS` to its socket address, such as `127.0.0.1:6379`.

```sh
cargo test --locked -p meshmallow-coordination -p meshmallow-cache -p meshmallow-cache-distributed --all-features --no-fail-fast -- --include-ignored --test-threads=1
cargo +1.95.0 test --locked -p meshmallow-coordination -p meshmallow-cache -p meshmallow-cache-distributed --all-features -- --include-ignored --test-threads=1
cargo test --locked -p meshmallow-coordination -p meshmallow-cache -p mesh-cache-distributed
cargo test --locked -p meshmallow-cache --no-default-features
```

The [standalone meter](../crates/mesh-cache-distributed/measure/README.md)
matched the per-operation allocation, reallocation, byte and live-byte
counts from `1da52f95` in all 19 cases. The local instruction limits passed.
Use the same Apple silicon host and Rust toolchain for both revisions.

```sh
cd crates/mesh-cache-distributed/measure
cargo test --release --locked
cargo run --release --locked
cargo test --release --locked --features cpu
```

These results cover the three crates locally. The parallel workspace run
hit the transport shutdown test tracked in [M7-C222](tasks.md).
It returned `ConnectionClosed` during this run. All 124 tests in the same
transport library binary passed serially. Hosted CI and downstream
adoption remain separate checks.

### CONNECT-UDP

On macOS the default UDP send buffer can reject a valid payload with
`EMSGSIZE`. The connector and local forwarding command request room for
one datagram per socket on Apple platforms. Existing larger buffers are
preserved. A full application queue drops the datagram before copying it.
The test echo target must also have room for its reply.

Run these checks with `TUNNEL_CATALOG_REDIS_URL` set to an isolated
disposable Redis primary for the public relay test.

```sh
cargo test --locked -p tunnel-connector --lib
cargo test --locked -p tunnel-exit-node forward_command
cargo test --locked -p tunnel-relay --test public -- --ignored --exact connect::datagrams_reach_what_the_device_allows
```

## Library versioning

The [workspace inventory](../Cargo.toml) separates supported library releases,
compatibility dependencies, test fixtures and vendored protocol patches. All
three crate groups have explicit package versions. Release consumers take a
coherent set from one immutable Agent Uplink source revision and keep the
appropriate HTTP/3 and QUIC patches at that revision. The registry publication
setting is independent of this version policy.

`redis-transport` provides Redis connection management and outcome tracking.
`mesh-test-support` provides development fixtures.

Before 1.0, each library increments the patch number for backward-compatible
changes and the minor number for an incompatible public Rust API, supported
feature removal, incompatible dependency exposed through public types, or
higher minimum Rust version. Starting at 1.0, use SemVer's patch, minor and
major version meanings. Include migration instructions when a supported
profile breaks. Wire and on-disk compatibility have their own acceptance gates.

A crate that depends on a sibling declares both its local path and its supported
version requirement. A compatible sibling patch leaves callers' versions
unchanged unless they need the newer behavior. Changing a requirement to stop
supporting an earlier compatible release needs a version change in the
dependent. If the change makes that dependent's public API, supported features,
or minimum Rust version incompatible, use its breaking increment. Update the
affected crates and locks together when preparing the next immutable revision.

Run `python3 scripts/check-mesh-versions.py` to validate package metadata and use
Cargo's locked resolver to check requirements. The
[version controls](../scripts/test_mesh_versions.py) exercise a one-crate patch,
an incompatible sibling revision and its coordinated upgrade, and invalid
metadata.

### Source compatibility

Run `scripts/check-mesh-api-compatibility.py` before preparing a shared-mesh
release. It first runs the independent-version and locked dependency check,
then calls `cargo-semver-checks` 0.52.0 with Rust 1.95.0 and an explicit full
baseline commit. Both revisions use the same host target and an isolated
`target/mesh-api-compatibility-1.95` directory. It checks every independently
versioned library. The matrix includes
cache default and minimal profiles, transport's HTTP/2-only, explicit HTTP/3,
and combined default consumer profiles, plus default, minimal, and all-feature
coverage for the other crates
that define features. The tool compiles each side's public API and runs its
available downstream compile witnesses. This source gate does not replace the
separate wire and on-disk compatibility checks.

The baseline argument is required; the script has no default tag or `HEAD`
fallback. It must be a full commit distinct from the clean candidate and an
ancestor of it. `--baseline-review` must name committed JSON under `docs/` that
approves that exact SHA, names its reviewer, gives a timestamp with an explicit
offset, and records the review scope and rationale. The release manifest checks
that review file and its digest against the candidate. An intentional break
before 1.0 needs the prescribed minor increment; after 1.0 it needs a major
increment. The checker requires committed migration notes for a breaking
increment, a removed supported feature, or a raised minimum Rust version.

The review file has this shape; replace every placeholder with the result of a
real review before using it:

```json
{
  "schema": 1,
  "decision": "approved",
  "baseline_commit": "<full 40-character commit ID>",
  "reviewed_by": ["<reviewer>"],
  "reviewed_at": "YYYY-MM-DDTHH:MM:SS+10:00",
  "scope": "Public APIs and supported feature profiles for the shared mesh crates.",
  "rationale": "<why this exact source revision is the supported baseline>"
}
```

```sh
cargo +1.95.0 install --locked --version 0.52.0 cargo-semver-checks
EVIDENCE=$(mktemp -d)
AGENTUPLINK=$(git rev-parse --show-toplevel)
CANDIDATE_COMMIT=$(git rev-parse HEAD)
REVIEWED_BASELINE_COMMIT=33feac3ddb520a01c8e5b4c334cde44a1ec10bfb
python3 -I -B scripts/check-mesh-api-compatibility.py \
  --candidate-commit "$CANDIDATE_COMMIT" \
  --baseline-commit "$REVIEWED_BASELINE_COMMIT" \
  --baseline-review docs/mesh-compatibility-baselines/first-mesh.json \
  --migration-notes docs/mesh-release-notes.md \
  --output "$EVIDENCE/mesh-compatibility.json" \
  --target-dir target/mesh-api-compatibility-1.95
```

Omit `--migration-notes` when the candidate has no breaking version increment.
The comparison JSON records the reviewed baseline, candidate source digests,
tool version, every feature profile and its output. Supply that file to
`mesh-release-manifest.py`; it verifies that the reviewed baseline is the
release's previous commit and that all shared crates and required profiles
passed.

The [first reviewed source baseline](mesh-compatibility-baselines/first-mesh.json)
pins `33feac3d`. This revision includes the independently versioned library
set, both authenticated peer adapters, and runnable consumer examples.
The package list, transport features and patch source identities match
the reviewed candidate. The first local comparison from that baseline to
`c9a85d74b38f4d9cbb7ba604ed971da18503e167` passed all 21 profiles using
Rust 1.95.0 and cargo-semver-checks 0.52.0. All 14 locked standalone profiles
and the standalone smoke executable passed on the same candidate. Additive
and deliberately breaking controls ran the same tool. Removing an export
produced the expected `function_missing` error.

The initial comparison detected three new public Redis replication error
stages on an exhaustive enum. Redis transport retained the typed stages,
made the enum extensible and advanced to 0.2.0 with
[migration guidance](mesh-release-notes.md). Keep the generated comparison
JSON beside its exact candidate when assembling a release bundle. The first
shared-mesh distribution release remains pending.

| Package | Feature profiles passed |
| --- | --- |
| `mesh-cache` | mesh-cache-default-consumer, mesh-cache-minimal-consumer, mesh-cache-all-features |
| `mesh-transport` | mesh-transport-http2-consumer, mesh-transport-http3-consumer, mesh-transport-http2-http3-consumer, mesh-transport-default, mesh-transport-minimal, mesh-transport-all-features |
| `mesh-cache-distributed` | mesh-cache-distributed-default, mesh-cache-distributed-minimal, mesh-cache-distributed-all-features |
| `mesh-coordination` | mesh-coordination-default, mesh-coordination-minimal, mesh-coordination-all-features |
| `mesh-http` | mesh-http-default |
| `mesh-redis` | mesh-redis-default, mesh-redis-minimal, mesh-redis-all-features |
| `ninep-wire` | ninep-wire-default |
| `redis-transport` | redis-transport-default |

#### Candidate check at `855c7bd2b`

All 21 profiles passed against `33feac3dd` under the pre-1.0 version
policy. The [consumer results](evidence/mesh/consumer-checks-855c7bd2b.json)
separate that verdict from a second comparison. A 0.1 to 0.2 change lets
`cargo-semver-checks` skip incompatibility checks. For the eight affected
profiles we also ran `--release-type minor` to force all 208 checks per
profile. That comparison reported the unwind safety changes to five HTTP
body types and `StreamLease`, the HTTP/2 body limit error and the Redis
replication stages on the newly non-exhaustive `Stage` enum. See the
[migration notes](mesh-release-notes.md) before updating a consumer.

At this commit both standalone Rust 1.95 runs covered 14 profiles and a
smoke test using the same target. The first reused 584 of 606 Cargo units.
The repeat reused all 606, with byte-identical evidence. The gateway and
peer identity checks also used this candidate. Released-version testing
still requires a supported distribution and its predecessor.

### Versioned API documentation

See the [local staging guide](mesh-api-docs.md) for the Rustdoc build,
manifest checks and version selector.

### Release manifest

Generate the manifest from a local Git checkout that contains both immutable
commits. Supply the schema 2 source comparison from
[`check-mesh-api-compatibility.py`](../scripts/check-mesh-api-compatibility.py)
and the benchmark JSONL from the same candidate. The first comparison uses
the [reviewed predecessor](mesh-compatibility-baselines/first-mesh.json).
Keep the standalone Rust 1.95 consumer report as separate evidence for the
[candidate gate](mesh-candidate-release.md). Keep the three reports under
their original filenames.

The comparison runner and manifest verifier derive the complete profile
matrix from the candidate's committed package manifests. They cover the five
Git consumer configurations plus the other default, minimal and all-feature
checks listed above. A package with a new feature table also needs the
corresponding minimal and all-feature runs. An omitted, duplicated or
unexpected row fails verification. Each row has to match the package, feature
flags, dependency list, host target, baseline, exact command and successful
compiler result.

```sh
mesh_release_manifest() {
  python3.11 -I -B "$AGENTUPLINK/scripts/mesh-release-manifest.py" \
    --repository "$AGENTUPLINK" \
    --release "$RELEASE" --candidate "$CANDIDATE_COMMIT" \
    --previous-release "$PREVIOUS_RELEASE" --previous-commit "$REVIEWED_BASELINE_COMMIT" \
    --notes docs/mesh-release-notes.md \
    --compatibility "$EVIDENCE/mesh-compatibility.json" \
    --benchmark "$EVIDENCE/benchmark.jsonl" "$@"
}
mesh_release_manifest > "$EVIDENCE/mesh-release.json"
cd "$CLEAN_CONSUMER"
mesh_release_manifest --check "$EVIDENCE/mesh-release.json"
```

Set `RELEASE` and `PREVIOUS_RELEASE` to distinct release identifiers and
`CLEAN_CONSUMER` to the consumer checkout before running these commands.
The example uses the absolute paths from the comparison step, so the consumer
can run the same verifier without copying it. Verification resolves both full
commit IDs, reconstructs the crate versions and coupled protocol patch trees,
and checks the locked
consumer profiles and benchmark report against the candidate. The notes path
names a Markdown file committed in that candidate. The manifest stores
artifact digests and source identities for the separate release gates.

For a read-only withdrawal and rollback plan using the exact predecessor,
locked dependency digest and feature profiles recorded by this manifest, see
the [shared mesh release recovery guide](mesh-release-recovery.md). The
planner leaves release tags, evidence, and consumer repositories untouched.

## Independent gateway consumers

A gateway can opt into either integration on its own. The
[cache fixture](../tests/mesh-gateway-cache/README.md) keeps authorization,
object identity, read verification and authoritative writes in the application.
It moves from direct reads to local caching, peer reads and coordinated fills,
then returns to the direct path. The
[HTTP/2 fixture](../tests/mesh-gateway-http2/README.md) supplies its own TLS
provider, trusted pins, discovery and request policy. It can shut down the
shared pool and return to the original HTTP/2 client independently.

Use Git, Python 3.11 or later, rustup and a dedicated target on the host.
After priming the registry, both consumers can run with local sources alone.

```sh
rustup toolchain install 1.95.0 --profile minimal
cargo +1.100.1 fetch --locked
target=$(mktemp -d)
revision=$(git rev-parse HEAD)
for fixture in cache http2; do
  python3 -I -B scripts/mesh-gateway-qualification.py "$fixture" \
    --candidate "$revision" --target-dir "$target"
done
```

Use `--bundle "$CHECKED_BUNDLE"` in place of `--candidate "$revision"`
to bind the result to a checked release manifest. Add `--previous` to check
the predecessor recorded in that bundle. Make both commits available locally
for the two runs. Use a source the consumer permits. Each invocation creates
a temporary local Git source advertising only the selected revision, including
when the checkout is shallow. It seeds the consumer lock from that commit,
checks the exact source of every mesh package and the checksum of every
registry package, then builds offline with `--locked`. A shared writer lock
protects the target. The application templates live outside the workspace
and do not inherit its feature union.

The runner checks observations before exporting a single JSON report.
It includes the fixture digest, full source commit, selected package versions,
normal graph, and a lock digest that replaces only the verified local Git
URL. A bundle run also records the manifest digest. Linux CI runs both
candidate profiles on Rust 1.95.0 alongside the standalone consumer matrix.

The [local candidate report](evidence/mesh/gateway-ec4d8b1e0.json) at
`ec4d8b1e0` covers 145 cache operations in 12 cases. The application checked
all 145 operations and verified every successful read. A denied read, an
origin outage and a cancelled follower account for the three operations that
did not succeed. In the nine HTTP/2 cases, the blocked bulk stream released
its permit, its sibling met the deadline on the same connection, and a lost
reply after one effect produced an unknown outcome with no replay. Both
fixtures returned to direct access. The cache graph resolved 26 packages
and the HTTP/2 graph resolved 60, including the consumer itself in each case.
Both excluded Redis, QUIC and HTTP/3.

All 36 repetitions per fixture passed. Across two alternating warm builds,
Cargo reported all 32 cache artifacts and all 79 HTTP/2 artifacts fresh each
time. Timings describe this synthetic run on one Mac. Release qualification
still needs a checked package set and its predecessor. Downstream adoption
and production performance require separate evidence.

## Peer carrier retirement and live trust qualification

The pinned application M7 run at `5a36d993` on macOS arm64 passed all 92
stages with an owned Redis 8.10.3 instance. C11 passed eight scoped
diagnostic captures and OG-02 reported ten of ten complete correlations.
The gates exercised actual CLI GOAWAY recovery, planned replacement,
revoked peer keys and a selected-owner transport cut after a counted
effect. The selected owner ran the effect once. The consumer reported
interruption or an unknown outcome, and the operation did not replay.
The candidate's carrier, tunnel relay and formal suite source files
match the tested revision. The published batch also contains the
independently verified Redis client modes, pressure fixture and optional
mixed-version example from intervening main commits.

Pinned Rust 1.100.1 at `cd2a577d` passed formatting, strict workspace
Clippy and 6,654 tests. The owned M1 and M2 checks passed, including three
actual five-minute rotations with 114,187 records and zero replay, and
accelerated rotation fault cases. The assembled application source then
picked up the independently verified HTTP/3 test fixture correction
before the exact M7 run. Standalone Rust 1.95.0 at `1e7feec2` passed
116 transport checks, strict Clippy and all 14 consumer dependency
profiles. The carrier source at `06102ea5` passed eight Lean theorems and
four Kani harnesses with nine covers in `mesh-transport`, and three Lean
theorems and one Kani harness with four covers in `tunnel-transport`.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
sh scripts/m1-harness-verify.sh
sh scripts/m2-harness-verify.sh
sh scripts/m7-harness-verify.sh
```
### Opt-in consumer staging

[`mesh-consumer-update.py`](../scripts/mesh-consumer-update.py) stages one
consumer proposal from the checked #381 bundle. It calls the same bundle and
manifest verifier used by
[`mesh-release-recovery-plan.py`](../scripts/mesh-release-recovery-plan.py),
then reads the consumer's committed `.agentuplink-mesh.toml` declaration at a
chosen base commit. The consumer must set `opt_in = true`, provide a state file
with its exact current release, source commit, package and patch pins, and
declare every dependency file, coupled protocol patch, and affected lockfile.
The workflow supports literal, exactly-once replacements for each declared
reference. If a consumer uses the HTTP/3 patches, it declares the complete
`h3`, `h3-quinn`, and `quinn-proto` set together.

The config also names the consumer's verification command as an argument array,
plus release-specific migration and rollback note paths. The command runs only
with `--stage`, in a detached temporary worktree of the committed consumer base.
It receives the candidate and predecessor identities through
`AGENTUPLINK_MESH_*` environment variables. It must update and check the
consumer-owned lockfiles and exit successfully. Output from the verifier is
suppressed because it may contain consumer-local details. A failed or timed-out
check leaves no proposal branch. The updater rejects verifier changes to the
declared dependency and patch references; the verifier may regenerate only the
declared lockfiles.

Pass each local #382 marker file, or a directory containing the marker files,
through `--withdrawal-marker`. A marker must have the recovery planner's exact
schema, kind, status, policy and identity fields. A marker matching the
candidate release, full source commit and manifest SHA-256 refuses the update;
malformed markers fail closed. A consumer already at that exact release is a
no-op after its state file, reference lines and lockfile digests agree.

By default the command only prints an eligibility preview. `--stage` creates a
local branch named for the release and source revision, runs consumer
verification, and commits only the declared dependency, patch, lockfile, state
and note paths. A dirty caller worktree remains untouched. Migration notes list
package and patch version changes, verified release evidence and consumer
guidance. Rollback notes record the consumer's exact prior source revision and
the manifest predecessor, then tell the consumer to revert and rerun its own
lockfile verification.

The branch and proposal key are deterministic per consumer and release.
A retry reuses a matching local branch. The staging command refuses
conflicting branches and keeps all work local. To reconcile one hosted
pull request, use the separately enabled [consumer proposal
adapter](mesh-consumer-proposal.md) inside the enrolled consumer. It checks
the remote base, exact commit, originating repository and release identity.
The synthetic tests use disposable Git repositories and a simulated host.
Release publication, hosted permissions, downstream builds and deployment
remain separate checks.

```sh
python3 -I -B scripts/mesh-consumer-update.py \
  --source-repository /path/to/agentuplink \
  --release-bundle /path/to/checked-candidate-bundle \
  --consumer-repository /path/to/consumer \
  --config .agentuplink-mesh.toml \
  --withdrawal-marker /path/to/local/mesh-withdrawals \
  --stage
```

The consumer declaration is committed before staging. For example, its
reference entries can use `{current_source_commit}` and
`{current_package:mesh-cache:version}` as exact old values, and
`{source_commit}` and `{package:mesh-cache:version}` as candidate values. A
patch reference uses `{current_patch:quinn-proto:version}` and
`{protocol_patch:quinn-proto:version}`. Review and run the consumer's normal
tests before adopting the branch.

```toml
[mesh_update]
schema = 1
opt_in = true
consumer = "example-consumer"
state_file = ".agentuplink-mesh.json"
migration_notes = "docs/mesh-migration-{release}.md"
rollback_notes = "docs/mesh-rollback-{release}.md"
dependency_files = ["Cargo.toml"]
patch_files = ["Cargo.toml"]
lockfiles = ["Cargo.lock"]
packages = ["mesh-cache"]
protocol_patches = ["h3", "h3-quinn", "quinn-proto"]
verify = ["python3", "-I", "-B", "scripts/verify-shared-mesh.py"]
migration_guidance = "Explain the consumer-specific API changes."
rollback_guidance = "Revert the proposal and rerun consumer verification."

[[mesh_update.references]]
kind = "package"
name = "mesh-cache"
path = "Cargo.toml"
expected = 'mesh-cache = { git = "https://example.invalid/agentuplink", rev = "{current_source_commit}", version = "={current_package:mesh-cache:version}" }'
replacement = 'mesh-cache = { git = "https://example.invalid/agentuplink", rev = "{source_commit}", version = "={package:mesh-cache:version}" }'
```

Repeat the reference entry for every declared package and each patch in the
complete coupled patch set. The initial `.agentuplink-mesh.json` state records
the consumer's exact predecessor release, the corresponding package and patch
tree IDs, and a SHA-256 digest for each declared consumer lockfile. After
verification, the staged state records the candidate pins and refreshed
consumer lockfile digests.

### Mount-rs pin and lock checks

[The mount-rs adapter](../scripts/mesh-mount-pins.py) reads a committed
consumer revision and writes its result to stdout. It leaves the checkout
and branches alone. Run it with Python 3.11 or later and the pinned `tomli`
parser for TOML 1.1. The commands below use the script's inline dependencies.

```sh
base=b74ff395c7ec03119942165b4bacd29878e861bf
mount_pins() {
  uv run --script scripts/mesh-mount-pins.py \
    --consumer-repository "$MOUNT_RS" --consumer-commit "$base" "$@"
}
mount_pins
mount_pins --candidate "$AGENT_UPLINK_COMMIT"
mount_pins --bundle "$CHECKED_BUNDLE" --resolved-diff >"$PROPOSAL"
mount_pins --bundle "$CHECKED_BUNDLE" --check-commit "$UPDATED_MOUNT_COMMIT"
```

Inventory finds literal Git dependencies, aliases, target-specific and
workspace declarations, inherited features, protocol patches and resolutions
in standalone locks. The historical transport fork stays unchanged.
A preliminary `--candidate` checks source inputs only. For an upgrade,
`--bundle` verifies the release and its exact predecessor. The starting pin
must belong to that pair. Enrollment of an older consumer remains a separate
review. Check the release's withdrawal status before adopting any proposal
and run the [consumer staging checks](#opt-in-consumer-staging).

Use `--diff` to inspect only the manifest edits. For a complete proposal,
prime the consumer's Cargo cache with the approved sources first.
`--resolved-diff` exports the committed tree to a temporary directory,
changes only literal Git revisions, then runs offline Cargo metadata for
each affected workspace. A second pass requires `--locked`. It emits one
patch only after checking every resolution. Treat nonzero exit as a failure,
even if a redirected output file exists. A successful repeat on the updated
commit must produce an empty patch. An incompatible local `quinn-proto`
version or tree requires separate qualification before this step.

Use `--check-commit` with the original base and the proposed committed
result. It rejects changes to the reference set, features, fork base, patch
or affected lock set, missing resolutions and incorrect release versions.
For rollback, start from the upgraded commit, add `--rollback` to both
proposal and verification commands, and use the same checked bundle. Rerun
the downstream cache, cluster, vendored transport, remote-client and 9P
checks after each direction. Follow the [recovery plan](mesh-release-recovery.md)
for state compatibility and withdrawal handling.

At the example mount-rs revision the inventory found 17 direct references
in nine manifests and seven affected locks. The active pin was `befa58556`
and the historical fork was `626ba9365`. Checking Agent Uplink `80b49c1d0`
stopped at the local `quinn-proto` 0.11.18 patch, which differs from the
candidate's 0.11.19 tree. The offline tests use local synthetic Git sources
and exercise Cargo lock regeneration, repeated updates and a checked
predecessor. A real downstream release and rollback remain unqualified.

### Standalone peer identity rotation qualification

Issue [#358](https://github.com/andymac4182/agentuplink/issues/358) adds an
independent Rust 1.95 consumer under
[`tests/peer-identity-rotation`](../tests/peer-identity-rotation/README.md).
It drives the shared HTTP/2 and HTTP/3 adapters directly over synthetic
mutual-TLS loopback peers. Each protocol case holds a predecessor request,
crosses an approved overlap with an in-flight successor dial, completes that
request on the successor, then withdraws the predecessor. Warm, resumed and fresh
predecessor access and a dial completed after withdrawal must fail before an
HTTP request is dispatched. The case also checks empty and unrelated pin
scopes and keeps a separate control peer live.

The fixture owns a separate Cargo workspace and lockfile. It does not add
dependencies to Agent Uplink's workspace graph and does not repeat the relay
path already covered for [#339](https://github.com/andymac4182/agentuplink/issues/339)
or [#342](https://github.com/andymac4182/agentuplink/issues/342). The pins
are synthetic leaf-DER values supplied to the generic shared pin publisher;
the fixture does not implement production SPKI derivation, membership or
authorization. For both carriers, one server-side certificate-signing selection
distinguishes a full handshake from a completed session-ticket resumption.
The fixture requires a second full handshake with a fresh client as a control.

Reproduce both protocol cases with:

```sh
cargo +1.95.0 run --locked \
  --manifest-path tests/peer-identity-rotation/Cargo.toml -- \
  --revision "$(git rev-parse HEAD)" --protocol both
```

Rust 1.95.0 strict Clippy passed and ten consecutive runs passed both
carriers, with 200 checks in total. See the
[fixture evidence](../tests/peer-identity-rotation/README.md).
