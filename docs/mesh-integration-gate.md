# Shared mesh integration gate

`scripts/mesh-integration-gate.py` produces the #373 decision consumed by
`scripts/mesh-candidate-release.py`. It binds one clean candidate checkout,
one previous supported peer commit, and one exact candidate feature profile.
It writes `integration.json` and `integration.jsonl` into the requested output
directory. Keep that directory and the input reports outside the source tree.

The gate requires one planned result for each of these scopes:

| Case ID | Required scope |
| --- | --- |
| `issue-348-coordination` | #348 coordination |
| `issue-370-composed-cache` | #370 composed cache |
| `issue-371-relay-forwarding` | #371 relay forwarding |
| `issue-372-opt-in-catalog` | #372 opt-in catalog paths |
| `issue-353-fault` through `issue-360-fault` | #353–#360 fault cases |
| `issue-363-corrupt-cache` | #363 corrupt cache handling |
| `issue-364-budget-pressure` | #364 cache budgets under pressure |
| `identity-isolation` | identity isolation |
| `ownership-fencing` | owner fencing |
| `payload-integrity` | exact payload checks |
| `dispatch-certainty` | dispatch and refusal outcomes |

The compatibility report must include both mixed-version directions, both
same-version controls, the unsupported-carrier refusal, and the admitted-read,
admitted-mutation, replacement, and rollback cases. The gate checks the
candidate and previous executable revisions, executable digests and feature
sets against the requested identities. It checks exact echo bodies, mutation
counts, refusal deadlines and fixture cleanup from the existing
`mesh-compat-qualify.py` schema.

## Run

Run the sections below from one clean candidate checkout. Keep build directories
separate between checkouts and save all reports outside the repository. Use
Python 3.14, Rust 1.100.1, local loopback sockets and a POSIX host with
`redis-server` available. All test data is synthetic.

### Prepare binaries

Build these commands in **both** the candidate and a clean checkout of the
previous supported ancestor. In each checkout set `CARGO_TARGET_DIR` to an
absolute path owned by that checkout and `ARTIFACTS` to a separate, empty
archive directory. Keep those two archive paths as `PRIOR` and `CURRENT`.
Select the previous release explicitly. The gate rejects equal or unrelated
commit IDs.

```sh
set -eu
export RUSTUP_TOOLCHAIN=1.100.1
test -z "$(git status --porcelain --untracked-files=all)"
export MESH_COMPAT_BUILD_REVISION="$(git rev-parse HEAD)"
export MESH_COMPAT_BUILD_TOOLCHAIN="$(rustc --version)"
cargo build --locked -p tunnel-transport --features peer-compat-fixture \
  --example peer_compat_fixture
features=tunnel-relay/rolling-update,tunnel-exit-node/rolling-update
cargo build --locked --bins -p tunnel-relay -p tunnel-authority -p tunnel-exit-node \
  --features "$features"
mkdir -p "$ARTIFACTS"
bin="$CARGO_TARGET_DIR/debug"
cp "$bin/examples/peer_compat_fixture" "$bin/tunnel-relay" "$bin/tunnel-authority" "$ARTIFACTS/"
printf '%s\n' "$MESH_COMPAT_BUILD_REVISION" > "$ARTIFACTS/commit"
(cd "$ARTIFACTS" && shasum -a 256 peer_compat_fixture tunnel-relay tunnel-authority > SHA256SUMS)
```

Build the fleet harness separately in the candidate. This keeps its test
features out of the standalone binaries. Check the archives against their
build records before starting either comparison. A binary digest detects a
substitution after the build. It does not establish who built the artifact.

```sh
export RUSTUP_TOOLCHAIN=1.100.1
export AGENT_UPLINK_REVISION="$(git rev-parse HEAD)"
export AGENT_UPLINK_TOOLCHAIN="$(rustc --version)"
test "$AGENT_UPLINK_REVISION" = "$(cat "$CURRENT/commit")"
previous="$(cat "$PRIOR/commit")"
git merge-base --is-ancestor "$previous" "$AGENT_UPLINK_REVISION"
for d in "$PRIOR" "$CURRENT"; do (cd "$d" && shasum -a 256 -c SHA256SUMS); done
features=tunnel-relay/rolling-update,tunnel-exit-node/rolling-update
cargo build --locked -p tunnel-test-harness --features "fleet,$features" --example relay_groups
bin="$CARGO_TARGET_DIR/debug"
out="$(mktemp -d)"
reports="$out/reports"
mkdir "$reports"
digest() { awk -v file="$2" '$2 == file {print $1}' "$1/SHA256SUMS"; }
python3.14 -I -B scripts/mesh-compat-qualify.py --adapter tunnel-transport \
  --baseline-bin "$PRIOR/peer_compat_fixture" --baseline-revision "$previous" \
  --baseline-sha256 "$(digest "$PRIOR" peer_compat_fixture)" \
  --candidate-bin "$CURRENT/peer_compat_fixture" --candidate-revision "$AGENT_UPLINK_REVISION" \
  --candidate-sha256 "$(digest "$CURRENT" peer_compat_fixture)" \
  --seed 741 --timeout-ms 120000 --output "$reports/compat-25.jsonl"
python3.14 -I -B scripts/mixed-relay-versions.py \
  --harness-bin "$bin/examples/relay_groups" --authority-bin "$CURRENT/tunnel-authority" \
  --prior-relay "$PRIOR/tunnel-relay" --prior-commit "$previous" \
  --prior-sha256 "$(digest "$PRIOR" tunnel-relay)" \
  --candidate-relay "$CURRENT/tunnel-relay" --candidate-commit "$AGENT_UPLINK_REVISION" \
  --candidate-sha256 "$(digest "$CURRENT" tunnel-relay)" > "$reports/mixed-relay-versions.json"
```

The fleet check replaces one of three real relays and rolls it back. Six
load-balanced exits carry uninterrupted calls. Three extra exits stay pinned
to their respective relays so the fixture can select and recheck a live
owner on each binary version. A stopped relay cannot serve an exit with
no alternative route. That was the cause of four pre-dispatch 503s when
the initial control pinned ordinary traffic as well.

The harness requires calls during each restart, all background outcomes
through drain, traffic on every load-balanced exit and exactly one service
receipt per admitted probe. It checks both directions in default, maintenance,
authorization and restored-off modes, plus prior-only probes before the
roll and after rollback. A denied probe must never reach the service.
The check includes the Redis process, authority and relay teardown.

### Produce the seven scenario reports

```sh
cargo build --locked --manifest-path tests/mesh-coordination-model/Cargo.toml \
  --example mesh_coordination_qualify
cargo build --locked -p mesh-cache-distributed --features cache-stack-qualification \
  --example cache_stack_qualification
cargo build --locked -p mesh-coordination --features redis --example redis_restart_qualification
mesh_scenario() {
  scenario="$1" executable="$2" seed="$3" file="$4"
  shift 4
  python3.14 -I -B scripts/mesh-qualify.py --case "$scenario" \
    --binary "$bin/examples/$executable" --seed "$seed" --case-timeout-seconds 165 \
    --rust-toolchain 1.100.1 --toolchain-version "$AGENT_UPLINK_TOOLCHAIN" \
    --output "$reports/$file.jsonl" "$@"
}
mesh_scenario coordination-model mesh_coordination_qualify 840 coordination-model
mesh_scenario complete-cache-stack cache_stack_qualification 741 complete-cache-stack \
  --crate-feature cache-stack-qualification
mesh_scenario redis-restart redis_restart_qualification 741 issue-356-redis-restart --crate-feature redis
mesh_scenario redis-restart redis_restart_qualification 742 ownership-fencing-redis-restart --crate-feature redis
mesh_fixture() {
  python3.14 -I -B scripts/mesh-integration-fixtures.py --case "$1" \
    --revision "$AGENT_UPLINK_REVISION" --target-dir "$CARGO_TARGET_DIR" \
    --timeout-ms 1500000 --output "$reports/$2.jsonl"
}
mesh_fixture issue-354-fault issue-354-hedge
mesh_fixture issue-358-fault issue-358-peer-identity-rotation
mesh_fixture identity-isolation identity-isolation
```

The two [Redis restart runs](mesh-qualification.md) each report 23 checks.
The gate reads the producer's `environment.observation.*` fields. It requires
new process and run IDs, three reconnected clients, lower remaining TTLs,
higher successor generations, independent expiry, a preserved successor
after late delivery, zero lost-history mutations and all cleanup checks.
The second run cannot reuse either Redis run ID from the first. The identity
runs each cover both HTTP/2 and HTTP/3 with independent fixture IDs.
The paired hedge test checks delay from submission, primary ordering,
actual attempts and configured concurrency separately.

## Reproducible plan generator

The generator maps all 18 cases. Seven consume supervised scenario reports
and 11 run 30 exact Rust tests. The catalog case also requires the real
mixed-relay report. The 25 wire cases bring the decision to 43 rows.
The generator and gate share one definition of the required commands.
Each case binds its actual features separately from the candidate's
`peer-compat-fixture` profile.

Use a **disposable loopback Redis primary** for the live catalog and relay
tests. Set `TEST_REDIS_URL` to its numeric address in the form
`redis://127.0.0.1:PORT/`. Do not point this at an existing data store.
Other restart fixtures own their Redis child processes. Building the default
exit again after the rolling test ensures it matches the fixed harness tests.

```sh
: "${TEST_REDIS_URL:?set the dedicated loopback Redis URL}"
export TUNNEL_CATALOG_REDIS_URL="$TEST_REDIS_URL"
address="${TEST_REDIS_URL#redis://}"
export REDIS_TWIN_TEST_ADDRESS="${address%/}"
cargo build --locked -p tunnel-exit-node --bin tunnel-exit-node
export TUNNEL_EXIT_NODE_BIN="$bin/tunnel-exit-node"
python3.14 -I -B scripts/mesh-integration-plan.py \
  --feature peer-compat-fixture --report-dir "$reports" --output "$out/plan.json"
python3.14 -I -B scripts/mesh-integration-gate.py \
  --candidate "$AGENT_UPLINK_REVISION" --previous-commit "$previous" \
  --feature peer-compat-fixture --plan "$out/plan.json" \
  --compat-report "$reports/compat-25.jsonl" --output-dir "$out/decision"
```

Stop the disposable primary and retain the exit status and records. Keep the
raw files private. Captured test output can include local paths and diagnostic
data. Publish only reviewed, sanitized evidence.

## Plan format

Schema 1 contains a `cases` array with each required case ID exactly once.
The gate checks the clean checkout before and after execution. It rejects
unknown commands, scope substitutions, changed timeouts, reordering within
a case, missing invocations, reused source rows and unplanned feature sets.

| Scope | Required checks |
| --- | --- |
| #348, #370 | Seeded coordination model and complete cache stack |
| #371 | Production forwarding, rotation and cancellation plus five carrier cases |
| #372 | Three catalog reconnect tests, three lost-reply tests, the relay restart switch and the rolling binary report |
| #353, #354, #355, #356 | Memory and Redis amplification, matched hedges, owner outage and Redis restart |
| #357, #358, #359, #360 | Process crash, two-carrier identities, three directional carrier cases plus owner lease expiry, both cancellation carriers |
| #363, #364 | Corruption and recovery, memory and disk pressure |
| Identity, ownership, payload, dispatch | Separate identity and Redis runs, a large verified disk transfer, admission before dispatch and owner loss after effect |

A single-test entry carries `argv`, `test_name` and `timeout_ms`. A multi-test
entry carries ordered `test_invocations`. All commands use `--locked` and
`--no-default-features` with the declared feature list. The gate explicitly
selects opted-in live tests using `--ignored`. It requires exactly one
named passing test and zero ignored results per invocation. `--show-output`
keeps observations separate from the test status line even with one test
thread. Each planned scenario path is relative to the plan. The gate requires
one matching record with exact revision and features, completed supervision
and successful cleanup.

## Decision and controls

`integration.json` uses schema 1 and gate name `mesh-integration`, matching the
#381 consumer. It reports the candidate, previous commit, feature profile,
tested peer commits, ten required coverage buckets, required case IDs, control
results, raw result count, errors and SHA-256 of the exact JSONL bytes.
`integration.jsonl` preserves each selected mesh qualification record or
compatibility case under `source_record`; every row also carries the bound
candidate, previous peer, feature profile, coverage bucket and source report
digest. Cargo rows retain the command, exact test result line and summary, and
hashes of both captured streams.

The incompatible-peer control is the executed
`candidate-only-carrier-refused-by-baseline` case from the compatibility
runner. The gate requires a timely client refusal and unchanged server
mutation counts of zero before and after. The missing-result control removes a
required case ID from a copy of the gate inventory and runs the same inventory
validator; it must reject that input. Its result is recorded in
`integration.json`; it is not added to the raw result JSONL. This validator
control does not replace any required integration result.

Run the offline controls with Python 3.14.

```sh
python3.14 -I -B scripts/test_mesh_integration_plan.py
python3.14 -I -B scripts/test_mesh_integration_fixtures.py
python3.14 -I -B scripts/test_mixed_relay_versions.py
python3.14 -I -B scripts/test_mesh_integration_gate.py
```

The controls use synthetic records and temporary repositories. A real
decision still requires all 43 results from the same candidate, the named
previous peer and the live fixtures above.

## Local decision at `855c7bd2b`

The [integration result](evidence/mesh/integration-855c7bd2b.json) passed
at 2026-12-31T00:37:44+10:00 on macOS arm64 with Rust 1.100.1. The
[performance decision](evidence/mesh/performance-855c7bd2b/README.md)
blocked promotion of the same candidate. Both decisions were supplied
together to the [candidate dry run](mesh-candidate-release.md#failed-performance-check-at-855c7bd2b).

The `peer-compat-fixture` profile exercised 25 wire cases against
`33feac3dd` and the candidate, seven supervised scenarios and 30 named
tests across eleven Cargo cases. All 43 cases and ten coverage groups
passed. The gate rejected both an incompatible peer and a missing result.

The rolling run used one candidate relay, two previous relays and one
disposable Redis. Six exits answered 89 calls. Owners recorded ten admitted
service calls and zero denied calls. All three relays returned to the
previous build and its default catalog path. The three relay children,
authority and Redis were reaped. Both directional fault fixtures reported
zero active workers and zero buffered bytes after cleanup.

The linked summary preserves the full commit IDs, per-case results and
digests of the private raw records and rolling report. It omits captured
process output and machine-local paths. A changed candidate needs its own
raw evidence.

## Local decision at `90ab47180`

All 43 required rows passed on macOS arm64 with Rust 1.100.1 at
2026-12-30T17:36:01+10:00. The [sanitized result](evidence/mesh/integration-90ab47180.json)
binds the complete candidate and prior `1b1c6975b` revisions to the
`peer-compat-fixture` profile. The 25 wire cases include both directions and
the same-version controls. Seven supervised scenario rows and 11 Cargo rows
cover the integrated paths. The latter ran 30 named tests, including the
explicitly selected Redis and M7 tests. All ten coverage groups passed.
The unsupported carrier was refused before dispatch. Removing a required
case from the inventory also produced a rejection.

With a candidate relay alongside two prior relays, the rolling fixture
checked traffic in both directions. Six traffic exits answered 93 calls.
Ten authorized service calls reached the selected owners. No denied call
reached an owner. All three prior relays were restored, each confirmed the
default catalog path and all child processes were reaped.

The summary includes the SHA-256 digests of the private JSONL and rolling
report. It omits process output and local paths. Release qualification
still consumes the original gate files and must rerun for a changed
candidate, including later stream admission changes. This run covers
local integration only. The workspace, performance and distribution
checks have independent decisions.
