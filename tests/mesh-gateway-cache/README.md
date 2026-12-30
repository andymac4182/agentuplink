# Synthetic gateway cache consumer

This standalone consumer exercises the public `mesh-cache-distributed`
`Store`, `Layered`, `Engine`, `PeerBackend`, and `CacheCoordinator` APIs at one
pinned Agent Uplink Git revision. `Cargo.toml.in` deliberately has literal
`__AGENTUPLINK_GIT__` and `__AGENTUPLINK_REV__` placeholders. The common graph
driver materializes that template and `src/` in a temporary crate. This folder
has no workspace inheritance or lockfile.

The fixture models an application gateway around a counted synthetic object
store. Every read enters the application boundary first. The gateway checks
tenant identity and object scope, obtains the application's trusted immutable
length and digest, and verifies the returned bytes again before returning
them. The cache key is built only after authorization and includes tenant,
scope, object name, and version. Writes go through the gateway's authoritative
store and commit there before a cache is involved. A successful synthetic
`Store::put` is the model's commit point. This in-memory fixture makes no claim
about disk persistence or production durability.

The executable’s JSONL stream is sanitized and contains fixed case names, counts, actual
elapsed time, latency percentiles, and measured operations per second. Values,
object names, and identities are never printed. The seed controls the
synthetic bytes and the operation count is bounded. A failed correctness check
emits a failed case and makes the process exit nonzero.

Each record contains `schema`, `case`, `status`, `seed`, `operations`,
`successes`, `expected_rejections`, `cancelled`, `coordination_followers`,
`coordination_capacity`, `origin_reads`, `origin_writes`, `origin_failures`,
`peer_reads`, `peer_hits`, `peer_errors`, `peer_writes`,
`corrupt_peer_replies`, `authorization_checks`, `authorization_denials`,
`app_verifications`, `mesh_verifications`, `elapsed_ns`, `latency_p50_ns`,
`latency_p95_ns`, `latency_p99_ns`, `throughput_ops_per_sec`, and `correct`.

Cases compare the direct gateway path, opt-in `Layered` local caching, actual
`Engine` peer reads, and two independent engines sharing a bounded in-memory
`CacheCoordinator`. Additional cases exercise a stale peer owner, corrupt peer
bytes, a cancelled coordinated follower, origin outage, one-entry cache
pressure, tenant isolation, an authoritative write, and switching the local
route back to the original direct path. Peer stores and coordination are
independent in-memory objects. There are no sockets, Redis, credentials,
deployment resources, or real object files.

The application boundary lives in `gateway.rs`. The peer fabric and
coordination adapter live in `engine.rs`. The scenarios in `cases.rs` hold
the origin read until a follower actually joins. They release it after
observing the follower or its cancellation. The follower counter records
admissions, including repeated waits by the same reader. `observations.rs`
records the outcomes and timings.

## Run from the repository root

Install Rust 1.95.0 with rustup, Git and Python 3.11 or later. Populate the
registry from the workspace lock once. Use the same dedicated target for
successive runs, with one writer at a time.

```sh
cargo +1.100.1 fetch --locked
target=$(mktemp -d)
python3 -I -B scripts/mesh-gateway-qualification.py cache \
  --candidate "$(git rev-parse HEAD)" --target-dir "$target"
```

The runner resolves the selected local Git commit, checks the registry
checksums and the normal feature graph, then builds offline with Rust 1.95.0
and a locked standalone manifest. It emits one filtered JSON report on
success. The source and fixture digests identify what was tested. See
[the gateway instructions](../../docs/shared-mesh.md#independent-gateway-consumers)
for release and previous-pin checks. A candidate run establishes only local
compatibility with that commit.

The default qualification uses seed 388 and 32 operations per comparison
case. The executable also accepts `--operations` from 1 through 128 for
diagnostic runs. The runner requires the fixed profile for comparable reports.
Only the `coordination` feature of `mesh-cache-distributed` is enabled.
The cache can be disabled by routing back to the application's direct path.
