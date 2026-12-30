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

Generate the shared scenario reports with `scripts/mesh-qualify.py` and the
mixed-peer report with `scripts/mesh-compat-qualify.py`. See
[`mesh-qualification.md`](mesh-qualification.md) for the scenario binary build
and supervisor commands. The gate reads the shared qualification schema for
scenario rows, executes each planned Cargo test itself, and reads the
compatibility schema as one JSONL record. The Cargo adapter does not use a
shell: it requires a locked test command, explicit default-feature behavior,
an exact test selector, and output showing exactly one passing test.

The #355 exact Cargo test also emits its run revision and toolchain in the
captured JSON line. Set `AGENT_UPLINK_REVISION` to the candidate commit and
`AGENT_UPLINK_TOOLCHAIN` to the installed pinned compiler string when invoking
the gate, so that test output does not carry the test's `unreported` fallback.

```sh
AGENT_UPLINK_REVISION="$CANDIDATE_COMMIT" \
AGENT_UPLINK_TOOLCHAIN="$(rustc +1.100.1 --version)" \
python3.14 -I -B scripts/mesh-integration-gate.py \
  --repository . \
  --candidate "$CANDIDATE_COMMIT" \
  --previous-commit "$PREVIOUS_COMMIT" \
  --feature peer-compat-fixture \
  --plan /tmp/mesh-integration-plan.json \
  --compat-report /tmp/mesh-compat-qualify.jsonl \
  --output-dir /tmp/mesh-integration-evidence
```

The candidate commit must equal clean `HEAD`. The previous peer must resolve to
an exact commit that is an ancestor of the candidate. Pass each profile feature
with its own `--feature` option. The output feature list is sorted before it is
recorded.

## Reproducible plan generator

`scripts/mesh-integration-plan.py` writes the fixed plan entries that have an
existing exact test or shared qualification report adapter. Its `--feature`
values are the candidate profile passed to the gate; the per-case
`cargo_features` and `scenario_features` remain the actual feature sets used
by those cases. Keep reports and the plan outside the checkout. For example:

```sh
python3.14 -I -B scripts/mesh-integration-plan.py \
  --feature peer-compat-fixture \
  --report-dir /tmp/mesh-integration/reports \
  --output /tmp/mesh-integration/plan.json
```

The command writes a diagnostic plan with the currently mapped cases and exits
with status 2 while any required scope has no authentic adapter. The gate
rejects that plan before starting Cargo tests or writing decision artifacts.
This is deliberate: a partial plan must not be treated as integration
acceptance. The mapped report paths are `coordination-model.jsonl`,
`complete-cache-stack.jsonl`, `issue-356-redis-restart.jsonl`, and a separately
produced `ownership-fencing-redis-restart.jsonl` under the report directory.
The latter must be its own qualification run and cannot reuse the #356 raw
record.

The current real mappings are:

| Case ID | Existing evidence adapter |
| --- | --- |
| `issue-348-coordination` | `mesh-qualify` scenario `coordination-model`, no scenario features |
| `issue-370-composed-cache` | `mesh-qualify` scenario `complete-cache-stack`, `cache-stack-qualification` |
| `issue-356-fault` | `mesh-qualify` scenario `redis-restart`, `redis` |
| `ownership-fencing` | a separate `redis-restart` run with `redis`, to prevent one raw row being assigned twice |
| `issue-355-fault` | exact test `redis_owner_outage_qualification_reports_bounded_recovery`, target `redis_outage_qualification`, feature `coordination` |
| `issue-363-corrupt-cache` | exact test `corruption::corruption_qualification_joins_faults_fallback_cleanup_and_restart`, target `engine`, feature `disk` |
| `issue-364-budget-pressure` | exact test `shared_memory_and_disk_pressure_emits_a_reproducible_report`, target `pressure_qualification`, explicitly listed crate features `disk`, `pending`, `store`, `tables`, and `turn` (the test report labels this `all-features`) |
| `payload-integrity` | exact test `http3_large_reference_peer_disk_qualification`, target `cache_cancellation_qualification`, feature `cache-cancellation-qualification` |

Every planned Cargo command pins Rust 1.100.1, uses `--locked` and
`--no-default-features`, enables only its listed case features, and selects one
test by exact name. The pressure case spells out all five manifest features
instead of using `--all-features`, which the gate rejects. The candidate
profile feature list is independent of those crate-level feature flags.

## Scopes awaiting authentic adapters

The plan generator lists these scopes as blocked and does not emit substitute
evidence. Each needs a fixed adapter with the stated checks before a complete
gate plan can be generated:

| Case ID | Required adapter work |
| --- | --- |
| `issue-353-fault` | Run and join the memory and Redis cold-read variants; retain the 100-reader runs, one origin fill per backend, zero remaining owners, and cleanup. The current gate allows one exact Cargo test or one shared qualification row per case. |
| `issue-354-fault` | Convert the authentic hedge measurement into a fixed adapter that checks first-byte and midstream failures, verified operations, discarded bytes, cancellation, and cleanup. The custom measurement format is not accepted as a shared qualification row. |
| `issue-357-fault` | The process-crash test is marked ignored. The current gate rejects `--ignored`; add a narrowly allow-listed exact ignored-test adapter or a shared qualification adapter for the real crash case. |
| `issue-358-fault`, `identity-isolation` | Wrap the two-carrier identity-rotation fixture in an adapter that binds the candidate revision and profile and checks H2/H3 withdrawal, resumption, and teardown. Its standalone `cargo run` output is not accepted by the gate. |
| `issue-359-fault` | Join both partition directions and healing with Redis-backed stale-owner refusal, exact side-effect counts, and cleanup. Existing directional measurement output does not cover the full scope. |
| `issue-360-fault` | Run and join the exact H2 and H3 cancellation tests while preserving each carrier's cancellation, sibling progress, winner-only promotion, and resource-ledger result. The gate accepts one exact test per case. |
| `issue-371-relay-forwarding`, `dispatch-certainty` | The production multi-relay path needs a fixed real-relay adapter with exact request/response bytes, per-owner dispatch counts, refusal and no-replay cases, and joined cleanup. The pinned production test is ignored, while the available H3 witness uses a synthetic owner callback and omits full dispatch/send lifecycle coverage. |
| `issue-372-opt-in-catalog` | Add one managed-Redis adapter that covers the relay lanes, a real restart, and two-version rollout plus rollback, with lane, version, fencing, side-effect, and cleanup evidence. The catalog scope remains open. |

Do not pass arbitrary commands, the synthetic H3 witness, a non-crash test, or
one half of a paired scenario as a substitute. Add the adapter's fixed identity
and checks here and to the plan tests before mapping its case ID.

## Plan format

The generated JSON is an executable mapping from the fixed case IDs above to
existing scenario rows or exact Cargo tests. It has schema 1 and exactly these
top-level fields:

```json
{
  "schema": 1,
  "cases": [
    {
      "case_id": "issue-348-coordination",
      "kind": "mesh-qualify",
      "feature_set": ["peer-compat-fixture"],
      "scenario_features": [],
      "report": "mesh-coordination-model.jsonl",
      "scenario": "coordination-model"
    },
    {
      "case_id": "issue-355-fault",
      "kind": "cargo-test",
      "feature_set": ["peer-compat-fixture"],
      "cargo_features": ["coordination"],
      "argv": [
        "cargo", "+1.100.1", "test", "--locked", "--no-default-features",
        "--features", "coordination", "--manifest-path",
        "crates/mesh-cache-distributed/Cargo.toml", "--test",
        "redis_outage_qualification", "--", "--exact",
        "redis_owner_outage_qualification_reports_bounded_recovery"
      ],
      "test_name": "redis_owner_outage_qualification_reports_bounded_recovery",
      "timeout_ms": 300000
    }
  ]
}
```

The example shows the two accepted input kinds; the actual plan must contain
all required case IDs exactly once. `feature_set` binds every case to the
candidate profile passed on the command line. `scenario_features` must match
the qualification record. For `cargo-test`, `cargo_features` must match the
command's exact `--features` arguments; use `--no-default-features` and
`--locked`. The test name after `-- --exact` must equal `test_name`. The gate
runs that command in the candidate checkout and records its exit status,
timeout, output digests, exact passing test line and test summary. Do not put
credentials in a command argument.

`mesh-qualify` report paths are resolved relative to the plan file. Each
referenced scenario must occur exactly once. Its record must carry the
candidate revision, the declared scenario features, a passing verdict, a
successful child exit, available required fixtures, and completed cleanup.
Skipped, timed-out, failed, stale, wrong-feature and duplicate records fail
their case.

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

The focused plan tests check its fixed inventory, exact mapped scenario and
Cargo identities, feature separation, report paths, and fail-closed output for
unmapped scopes:

```sh
python3.14 -I -B scripts/test_mesh_integration_plan.py
```

These tests do not run Redis, relays, compatibility binaries, or the full
cross-feature experiment. A real pass still requires the owner's complete
reports, candidate and previous peer fixture binaries, and concrete plan
entries for every required scope. An incomplete input set cannot produce a
passing decision.
