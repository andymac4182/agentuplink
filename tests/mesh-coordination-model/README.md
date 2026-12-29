# External mesh coordination model tests

This standalone test package checks the public `mesh_coordination::LeaseBackend`
and `HolderAdvertisements` interfaces against a small reference state machine.
The model owns its own lease, publication, expiry, and fencing state; it does not
inspect backend storage or call implementation-specific helpers.

The default target runs 16 bounded seeded traces against `InMemoryBackend`.
Each trace mixes acquire, renew, expiry, publish, complete, release, dropped
callers, delayed owners, advertisement replacement, stale withdrawal, and an
ambiguous completion reply. Across the seed set, the test double simulates both
a committed completion whose reply is lost and an unknown reply where no
mutation was applied. The ambiguity check accepts only the two atomic states a
caller could observe: the completion is fully applied, or the prior owner and
publication remain intact. It then reconciles the model with that store
observation.

A separate small interleaving orders public backend calls with
`mesh_test_support::fault_schedule`. It keeps an incumbent lease while a
challenger observes `Busy`, releases it, grants the replacement, then attempts
stale renew, publish, and release calls. The saved schedule is parsed and
replayed against a fresh memory backend; both observed traces must match the
plan and the model.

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
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml --lib reference_model::stale_release_test_double_reports_minimal_replay -- --exact --nocapture
```

That test uses a four-operation trace: acquire an old lease, observe its expiry,
acquire a replacement, then release through a deliberately broken test double
that substitutes the current owner. Four operations are necessary to make the
old lease stale and then exercise its mutation. The test passes only when the
model reports that `Applied` violated the stale owner's expected `NotOwner`.

A trace failure prints its seed and the shortest executed prefix through the
first failing operation. Copying that sequence into the trace builder
reproduces the failure without replaying later planned actions. The qualification runner
also records the generated model trace, the controlled schedule trace, the
stale mutation finding, and the four-step minimal witness in its bounded JSONL
`evidence` field. Its `coordination-replay-failure` case verifies that the
runner preserves evidence, cleans its scratch directory, emits a failed
scenario record, and exits nonzero; pass that case with `--expect-failure` to
make the supervisor treat the observed failure as successful evidence.

Build the consumer scenario and run both qualification records from the
repository root:

```sh
target=/private/tmp/mesh-coordination-model-target
CARGO_TARGET_DIR="$target" CARGO_PROFILE_DEV_DEBUG=0 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 \
  cargo build --locked --manifest-path tests/mesh-coordination-model/Cargo.toml \
  --example mesh_coordination_qualify
python3 -I -B scripts/mesh-qualify.py --case coordination-model \
  --binary "$target/debug/examples/mesh_coordination_qualify" --seed 840 \
  --rust-toolchain 1.100.1 --toolchain-version "$(rustc --version)" \
  --output /tmp/mesh-coordination-model.jsonl
python3 -I -B scripts/mesh-qualify.py --case coordination-replay-failure \
  --expect-failure --binary "$target/debug/examples/mesh_coordination_qualify" \
  --seed 840 --rust-toolchain 1.100.1 --toolchain-version "$(rustc --version)" \
  --output /tmp/mesh-coordination-failure.jsonl
```

Schedule barriers only order public memory-backend calls. The test does not use
the schedule clock to advance backend expiry. Redis traces remain opt-in and
observe real TTL expiry with explicit wall-clock waits. The package does not
claim Redis failover, cancellation races, or broad interleaving coverage.

For low-footprint local runs, callers may set one dedicated target directory
and disable debug information and incremental compilation:

```sh
CARGO_TARGET_DIR=/private/tmp/mesh-coordination-model-target \
CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0 \
CARGO_BUILD_JOBS=1 \
cargo test --locked --manifest-path tests/mesh-coordination-model/Cargo.toml
```
