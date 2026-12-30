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

The gate reads native samples and recomputes the measured values. A summary row alone cannot establish a result.

For #349 and #350, supply schema-1 measurement rows with the full revision, toolchain, features, scenario, load, variant, match ID and repeat. Include one raw latency sample per verified operation. The gate recomputes p99, verified operations per second and useful bytes per second. The sample minimum must agree with the declared load. If both metrics use the same input file, each issue receives its own counts and the overall totals count each file digest and line only once.

For the relay RPC-only controls, the native runner includes the repeat
number in each match ID. The gate still pairs by ID and repeat. It groups
the resulting samples by carrier and the complete normalized workload
profile for the budget. Two identical runs with different repeat IDs
contribute to the same baseline spread. A change to the payload size,
feature set or link produces a different profile.

The Redis cache and coordination driver runs both `direct_eval` and `prepared_evalsha` at **each** revision. Keep both records for each scenario, match and repeat, even when a script is slower. The gate pairs each script with itself across revisions. It checks the dedicated loopback fixture, the rejected corrupt-payload control, and the exact useful byte count. The two scripts within a repeat must use the same key prefix. Across processes only the validated PID prefix may vary. The keyspace, address including port, queue limits and remaining profile must match. Both raw prefixes stay in the paired result.

- **#351**: allocation `ScenarioRecord` rows. Exactly the five shared cache/peer/coordination scenarios are required. The gate checks offered/completed/success/failure totals, required fixtures, cleanup, all allocation repeat vectors, repeated payload work, and that the row is not a synthetic negative-control run. The native runner reports allocation count, requested bytes and peak extra live bytes as per-scenario medians; those values stay one summary observation per scenario. Its raw per-repeat allocation and peak arrays remain in the raw result. The gate does not duplicate a summary value to manufacture repeat-level samples.
- **#352**: CPU `ScenarioRecord` rows for the same five scenarios. The gate checks verified operations against the repeat denominator, every CPU repeat total/cost, the measured retired-instructions unit and a non-empty counter identity. Unsupported counters and synthetic negative-control runs are rejected.
For #361 use the mixed profiles from [the native runner](../scripts/mesh-mixed-load.py).
The gate reconstructs the phase and counterbalanced match from the workload settings.
It runs the same checks as the workload driver, including one dial, real overlap,
zero refusals and timeouts, and fully verified request and reply lengths. Keep
the explicit null rate and MTU for unshaped loopback. Supply both values for
shaped links. The checker uses each repeat's match ID to compare the two sides
and groups repeats of the same mode, link, phase and client for the budget.

RPC throughput counts verified calls completed inside the timed window.
Latency follows submissions through drain, so the two counts may differ.
The runner reconciles them with the warmup and drain counters. Bulk
throughput counts only complete exchanges whose request and reply byte
totals match the specified direction and size. The configured concurrency
is a workload parameter. The measured exchange count is reported separately.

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

### Local macOS arm64 comparison policy

The local run compares `0d360c80f` with `855c7bd2b` on a ten-core
Apple M1 Pro with Rust 1.100.1. These limits apply to that machine and
workload only. Fix the following rule before collecting the paired
observations. Calculate limits from baseline values alone, then bind
the reviewed numbers to both sets of raw inputs.

* Use three repeats per Redis script and load. Collect four counterbalanced
  pairs per HTTP/2 and HTTP/3 profile. Keep the RPC-only and bulk-only
  controls alongside the mixed windows.
* For p99 and throughput use the same spread calculation as the
  [mixed-load calibration](../scripts/mesh-mixed-calibration.py). Divide
  three times the median absolute deviation by the median and round the
  percentage up to a multiple of five. Bound the allowance to 10–25% for
  p99 growth and 5–20% for throughput loss. Compare the slowest p99 and
  lowest useful rates to their respective worst baseline values with
  these allowances. Count all failures even if a rate meets its floor.
* Allow no growth in the per-scenario median allocations, requested bytes
  or peak extra live bytes. Repeated work and payload sizes must match.
* For the five process-instruction measurements per scenario, round the
  same relative spread up to one percentage point and bound it to 1–5%.
  Apply that allowance to the highest baseline instruction cost. This
  narrower allowance reflects a count of work, independent of wall time.

An observation outside its budget blocks promotion. Retain a failed
comparison with the inputs, limits and per-case verdicts. Run a new
campaign for changed conditions. Never adjust a limit to fit a candidate.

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

The report also contains distinct `portable_correctness`, baseline and candidate operation counters, per-issue counters, mixed bulk exchange, byte, refusal, timeout and error counts, exact input hashes, review metadata and negative-control results. Timeouts, rejections, refusals and errors reconcile with failed operations; the separate refusal count cannot exceed rejections. Baseline and candidate counts are both visible. The #381 contract can therefore require zero candidate timeouts/refusals/errors without losing the detailed counts.

`benchmark.jsonl` contains one paired row per matched sample. Each row retains both original JSON records plus their matched profile and counters. Every top-level row is tagged with the candidate's full commit, `source_clean: true`, and a non-empty variant, and `raw_results_sha256` in `performance.json` binds the exact output bytes. These fields match the existing candidate-release manifest check.

The gate runs a passing sample exactly at the limits and deliberately
crosses one field at a time across all five metrics. It also changes a
comparison profile and removes a repeat. The controls test the decision
rules independently of the measured result. A failing measurement still
blocks promotion when every control behaves as expected.

## Local checks and outstanding release evidence

The local script tests exercise the comparison and the #381 reader together.
The real Redis driver at `0d360c80f` and `40f8da48b` produced 32 measurements
with 37,544 verified operations and zero failures on one disposable server.
The two revisions also supplied five allocation scenarios and 25 CPU
observations each. Separately, 48 earlier mixed calibration rows passed
the workload and accounting checks. These inputs exercise the parsers.
A release verdict requires a single matched campaign for the selected
baseline and candidate, reviewed host limits and the corresponding
integration report.

## Local decision at 855c7bd2b

**Promotion blocked.** The [matched run and replay instructions](evidence/mesh/performance-855c7bd2b/README.md)
cover both revisions, all 118 paired records and 42 metric cases. The
portable verdict passed. Five latency cases and seven throughput cases
missed their host limits. The biggest p99 miss was a two-caller Redis cache
read. Its worst trial reached 1.256 ms against a 0.378 ms limit. The
two-caller coordination EVAL path fell to 4,108 verified operations/s
against a floor of 6,542.

The [43-case integration run](mesh-integration-gate.md#local-decision-at-855c7bd2b)
passed on this candidate. The candidate-release reader accepted the
integration records, then rejected the performance report. Keep the original
decision when investigating trial order and host contention. A future
qualification must bind its own complete raw samples, reviewed budgets
and [integration result](mesh-integration-gate.md) to the same candidate.
