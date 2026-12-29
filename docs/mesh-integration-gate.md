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

First produce the scenario reports with `scripts/mesh-qualify.py` and the
mixed-peer report with `scripts/mesh-compat-qualify.py`. The gate reads the
shared qualification schema for scenario rows, executes each planned Cargo
test itself, and reads the compatibility schema as one JSONL record. The Cargo
adapter does not use a shell: it requires a locked test command, explicit
default-feature behavior, an exact test selector, and output showing exactly
one passing test.

```sh
python3 -I -B scripts/mesh-integration-gate.py \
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

## Plan

The plan is an executable mapping from the fixed case IDs above to existing
scenario rows or exact Cargo tests. It has schema 1 and exactly these top-level
fields:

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
      "case_id": "issue-370-composed-cache",
      "kind": "cargo-test",
      "feature_set": ["peer-compat-fixture"],
      "cargo_features": ["redis"],
      "argv": [
        "cargo", "+1.100.1", "test", "--locked", "--no-default-features",
        "--features", "redis", "--manifest-path",
        "crates/mesh-cache-distributed/Cargo.toml", "--test",
        "composed_cache_qualification", "--", "--exact",
        "replace-with-the-exact-test-name"
      ],
      "test_name": "replace-with-the-exact-test-name",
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

The implementation and Python fixture tests do not run the Redis, relay,
compatibility or full cross-feature experiment. A real pass still requires the
owner's complete reports, candidate and previous peer fixture binaries, and
the concrete plan entries for every required scope. An incomplete input set
cannot produce a passing decision.
