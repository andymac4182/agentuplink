# External mesh coordination model tests

This standalone test package checks the public `mesh_coordination::LeaseBackend`
and `HolderAdvertisements` interfaces against a small reference state machine.
The model owns its own lease, publication, expiry, and fencing state; it does not
inspect backend storage or call implementation-specific helpers.

The default target runs a fixed set of bounded seeded traces against
`InMemoryBackend`. Each trace mixes acquire, renew, expiry, publish, complete,
release, dropped callers, delayed owners, advertisement replacement, stale
withdrawal, and an ambiguous completion reply. Across the seed set, the test
double simulates both a committed completion whose reply is lost and an unknown
reply where no mutation was applied. The ambiguity check accepts only the two
atomic states a caller could observe: the completion is fully applied, or the
prior owner and publication remain intact. It then reconciles the model with
that store observation.

An opt-in test starts a disposable loopback `redis-server`, runs two
representative traces through the public Redis backend, and explicitly waits
for and observes lease, publication, and advertisement expiry. It requires the
`redis-server` executable on `PATH`; the default test does not require Redis.

## Reproduce

From the repository root:

```sh
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml --features redis
```

To print the stale-release defect replay detected by the model:

```sh
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml --test reference_model stale_release_test_double_reports_minimal_replay -- --exact --nocapture
```

That test uses a four-operation trace: acquire an old lease, observe its expiry,
acquire a replacement, then release through a deliberately broken test double
that substitutes the current owner. Four operations are necessary to make the
old lease stale and then exercise its mutation. The test passes only when the
model reports that `Applied` violated the stale owner's expected `NotOwner`.

The seed and each operation are printed in trace failures. Copying that printed
sequence into the trace builder reproduces a failure without any scheduler or
other test target. This package does not yet consume the separate #346 scenario
runner or #347 schedule APIs. The #347 barrier scheduler controls concurrent
participants, while these tests drive a sequential public backend contract; its
controlled clock cannot advance backend Tokio expiry or Redis TTL. These traces
use explicit delays and do not claim to cover simultaneous interleavings, Redis
failover, or process-level cancellation races.

For low-footprint local runs, callers may set one dedicated target directory
and disable debug information and incremental compilation:

```sh
CARGO_TARGET_DIR=/private/tmp/mesh-coordination-model-target \
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
CARGO_BUILD_JOBS=1 \
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml
```
