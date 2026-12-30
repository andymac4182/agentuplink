# Matched shared-mesh performance gate

`scripts/mesh-performance-gate.py` implements the #374 comparison input for the #381 candidate-release contract. It consumes immutable JSONL artifacts from #349, #350, #351, #352 and #361, pairs baseline and candidate observations by workload and repeat, and applies a separately reviewed host budget. The script does not run benchmarks or select budget values.

This gate has two decisions:

- **Portable correctness** checks source identity, fixture readiness and cleanup, complete offered/completed/verified accounting, latency sample integrity, CPU/allocation denominators and zero failure counts.
- **Host-specific performance** checks p99 latency, verified throughput, allocations, CPU cost and mixed work against explicit limits reviewed for the recorded machine profile.

A missing or unmatched sample, changed measurement conditions, incomplete baseline basis, wrong artifact digest, or unreviewed budget blocks comparison. A threshold failure produces a failed report with per-metric and per-case decisions.

## Inputs

### Comparison manifest

Create a JSON manifest with schema `1` and gate `mesh-performance-input`. It must pin full baseline and candidate commit IDs and provide a separate machine profile for each revision. The profiles must match exactly and include `id`, `os`, `arch`, `cpu_model`, `logical_cores` and `memory_bytes`.

For each issue (`349`, `350`, `351`, `352`, `361`), provide a `baseline` and `candidate` object under `sources`. Each object contains:

- `path`: the raw JSONL artifact path, relative to the manifest or absolute.
- `sha256`: lowercase SHA-256 of the complete artifact bytes.
- `source_clean`: `true`, recorded by the runner/owner for the exact revision.
- `exit_status`: `0` from the runner.
- `context`: `topology`, `link`, `connection_limits`, `queue_limits`, `workload_scope` and `recorded_from`. For #349/#350, also include `workload_cases`, mapping each of `integrated_cache` and `integrated_relay` to the exact `scenario` names in that artifact. The observed scenario set must equal the mapped set, so a scope label alone cannot stand in for missing cache or relay samples. For #361, include a `bulk_payload_profile` object whose entries each contain the configured payload `bytes` and SHA-256. The native row does not include those input sizes. Record payload metadata only, never the payload contents.

Each issue's context must match across baseline and candidate. Required scope entries are:

| Issue | Required workload scope |
| --- | --- |
| #349, #350 | `integrated_cache`, `integrated_relay` plus their exact scenario names in `workload_cases` |
| #351, #352 | `shared_cache_api`, `shared_peer_api`, `coordination_api` |
| #361 | `integrated_relay_mixed` plus `bulk_payload_profile` |

The manifest is part of the receipt: its digest is included in the report. Profiles and context belong in the manifest because the native result formats do not all carry a complete host or topology description.

### Native result records

The gate reads the runner's native rows rather than treating a precomputed comparison summary as samples:

- **#349 and #350**: schema-1 measurement JSONL rows. Each selected row must identify the full pinned revision, toolchain, features, scenario, load configuration, variant, match ID and repeat. `samples_ns` must contain one latency observation per verified operation and its p99 must match the raw sample set. Throughput is recomputed from verified operations/useful bytes and elapsed time.
- **#351**: allocation `ScenarioRecord` rows. Exactly the five shared cache/peer/coordination scenarios are required. The gate checks offered/completed/success/failure totals, required fixtures, cleanup, all allocation repeat vectors, repeated payload work, and that the row is not a synthetic negative-control run. The native runner reports allocation count, requested bytes and peak extra live bytes as per-scenario medians; those values stay one summary observation per scenario. Its raw per-repeat allocation and peak arrays remain in the raw result. The gate does not duplicate a summary value to manufacture repeat-level samples.
- **#352**: CPU `ScenarioRecord` rows for the same five scenarios. The gate checks verified operations against the repeat denominator, every CPU repeat total/cost, the measured retired-instructions unit and a non-empty counter identity. Unsupported counters and synthetic negative-control runs are rejected.
- **#361**: mesh-bench outer JSONL rows with nested schema-1 verified call measurements and a concurrent `bulk` phase. The gate checks pinned revision, phase, settings, link, rate, MTU, call verification, bulk progress and errors. Call latency/throughput use verified call operations. Continuous bulk work is compared by bytes per second. `mesh-bench` does not report terminal completion or per-stream verification for its long-lived bulk streams, so the output records those two counters as `null` and reports configured offered streams, transferred bytes and errors separately. It does not invent a stream-completion count.

Across each baseline/candidate pair, the gate requires equal toolchain, feature set, environment, scenario, fixtures, seed, load model, offered rate, concurrency, warmup, duration, timeout, payload, connection count/reuse, measurement limits, topology, link, connection limits and queue limits. Match IDs and repeat keys must pair exactly. For #361 the phase/settings, network rate and MTU are included in the comparison profile. If a runner does not record a condition needed for the comparison, add it to the manifest context; do not infer it from a different sample.

## Reviewed budget file

The budget JSON uses schema `1` and gate `mesh-performance-budgets`. It must contain:

- `status: "reviewed"`, `reviewed_by`, a timezone-qualified ISO-8601 `reviewed_at`, and a rationale.
- The exact baseline and candidate commit IDs, both machine profiles and every input artifact digest from the comparison manifest.
- Exactly the five metrics below. Each metric has a non-empty `basis_method` and a `cases` map whose keys exactly equal the measured case keys printed by `inspect`.
- For each case, `baseline_artifact_sha256` and a `measured_baseline` summary. Each metric field summary contains `count`, `min`, `median` and `max`; the gate recomputes these from the pinned baseline artifact and rejects a mismatch.
- One or more reviewed numeric limit fields listed below. These are the actual host-specific budgets. No default or product budget is embedded in the script.

| Metric | Direction | Required limit fields per case |
| --- | --- | --- |
| `tail_latency` | lower | `max_ns` |
| `verified_throughput` | higher | `min_operations_per_second`, `min_useful_bytes_per_second` |
| `allocations` | lower | `max_allocations_per_operation`, `max_requested_bytes_per_operation`, `max_peak_extra_live_bytes` |
| `cpu` | lower | `max_retired_instructions_per_operation` |
| `mixed_workload` | higher | `min_verified_operations_per_second`, `min_bulk_bytes_per_second` |

Thresholds must be selected from the inspected baseline and its observed variance, for the pinned host and workload. Baseline summaries use the upper middle observation when the count is even, which keeps the summary tied to an observed sample. `basis_method` and the rationale state how the reviewer chose the limits. Copying one host's limits to another profile is not valid. The script cannot establish that a reviewer or threshold is appropriate; it only binds the review declaration to the data and checks the decision.

## Commands

First validate and inventory the actual supplied artifacts. This prints the exact case keys and baseline/candidate summaries needed to prepare the reviewed budget:

```sh
python3 -I -B scripts/mesh-performance-gate.py inspect \
  --comparison /path/to/comparison.json
```

Then compare with the reviewed budget. Both commits must exist in the selected repository and the pinned baseline must be an ancestor of the candidate:

```sh
python3 -I -B scripts/mesh-performance-gate.py compare \
  --comparison /path/to/comparison.json \
  --budgets /path/to/reviewed-budgets.json \
  --repository . \
  --report /path/to/performance.json \
  --benchmark /path/to/benchmark.jsonl
```

Exit status `0` means all portable checks, every per-case budget, and all negative controls passed. Exit status `2` means the gate failed or blocked. Input or comparability failures stop before a passing report is emitted. A measured threshold regression writes the failed report and raw JSONL so the failed metric and case can be inspected.

## Outputs and #381 contract

`performance.json` uses schema `1`, gate `mesh-performance`, full baseline/candidate commits, a single overall status, and a `metrics` object with `tail_latency`, `verified_throughput`, `allocations`, `cpu` and `mixed_workload`. Each metric has `status`, `direction`, normalized `candidate`, `baseline`, `budget` and per-case `comparisons`. For #381, each normalized budget is `1`: lower-is-better metrics report the worst field/repeat as a fraction of its limit; higher-is-better metrics report the weakest field/repeat as a fraction of its floor. A metric passes only if every case and every field passes.

The report also contains distinct `portable_correctness`, baseline and candidate operation counters, per-issue counters, mixed bulk stream/byte/error accounting, exact input hashes, review metadata and negative-control results. Timeouts, rejections, refusals and errors reconcile with failed operations; the separate refusal count cannot exceed rejections. Baseline and candidate counts are both visible. The #381 contract can therefore require zero candidate timeouts/refusals/errors without losing the detailed counts.

`benchmark.jsonl` contains one paired row per matched sample. Each row retains both original JSON records plus their matched profile and counters. Every top-level row is tagged with the candidate's full commit, `source_clean: true`, and a non-empty variant, and `raw_results_sha256` in `performance.json` binds the exact output bytes. These fields match the existing candidate-release manifest check.

The report records four controls: a passing comparison, a deliberately out-of-budget metric sample, a changed-context sample and a removed repeat. The controls must report `passed`, `rejected`, `rejected`, `rejected` respectively for the release gate to pass. The Python tests create temporary synthetic artifacts and Git commits to exercise these controls. Those fixtures are test inputs only; they are not actual measurements or evidence of a reviewed budget, host performance, or release readiness.

## Current evidence boundary

No real measurement artifacts or budget approval are checked in with this gate. The implementation and synthetic controls validate parsing, pairing, accounting and output shape only. An owner must supply real #349–352 and #361 artifacts from both pinned revisions, record matching host/context data, inspect the measured baseline, and create the reviewed budget before the gate can produce a meaningful performance verdict.
