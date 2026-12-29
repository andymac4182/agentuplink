# Shared mesh qualification

`mesh-test-support` provides a small runner contract for deterministic
functional cases that need to be compared across consumers. Implement the
concrete cache, coordination or peer adapter in the consumer's test target and
implement `mesh_test_support::qualification::Scenario` there. The support crate
has no dependency on those product crates, so using the fixture helpers does
not create a production dependency cycle.

Each scenario declares a name, fixture requirements, a wall-clock limit and
its load unit. The runner calls setup, run, correctness checks and teardown in
order. Teardown runs after a returned setup, run or check failure and after
partial setup. A scenario receives a deadline and should check its remaining
time before starting work. The parent process enforces the hard timeout so it
can terminate and reap an adapter that blocks synchronously.

Required fixtures that are unavailable produce a failed record and a nonzero
qualification result. Optional fixtures can be reported as unavailable or
skipped without pretending that their coverage ran. A requested case with a
missing required fixture fails; suites do not silently pass from narrower
coverage.

## Run locally

Install Rust 1.95.0, then run these from the repository root. The target
directory is dedicated to this helper in this worktree.

```sh
cargo +1.95.0 test --locked --manifest-path crates/mesh-test-support/Cargo.toml \
  --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py --case fast \
  --target-dir target/mesh-qualification
python3 -I -B scripts/mesh-qualify.py --suite --with-socket --seed 741 \
  --target-dir target/mesh-qualification \
  --output /tmp/mesh-qualification.jsonl
```

The fast case runs a seeded synthetic workload. The optional socket case sends
one seeded echo through a real TCP listener on loopback. It needs no Redis,
privileges or external service. `--suite` always records the socket case; when
`--with-socket` is absent, it marks that case skipped with the reason. When it
is requested, failure to provide loopback coverage fails the run.

The smoke command used in CI also injects a correctness failure and stalls a
scenario until the process supervisor times it out:

```sh
python3 -I -B scripts/mesh-qualify.py --smoke \
  --target-dir target/mesh-qualification \
  --output /tmp/mesh-qualification.jsonl
```

The failure probe completes scenario teardown, checks that the socket can be
rebound, checks the scenario scratch directory is gone and observes the child
exit. The timeout probe kills and reaps the direct scenario child, confirms its
loopback port can be rebound, and removes the supervisor-owned temporary root.
Both probes have failed scenario verdicts by design; the command succeeds only
when it observes those failures and all cleanup checks pass. No command starts
a descendant process.

For an explicitly failing one-off case, pass `--expect-failure` with
`--case`. The command succeeds only when the scenario record is failed, the
child exits nonzero as expected, and the runner still verifies cleanup. This
lets a consumer report an intentionally detected defect without turning the
qualification command into a false green.

## JSONL report contract

Each output line is one scenario record with schema version `1`:

| Field | Meaning |
| --- | --- |
| `scenario`, `seed`, `revision`, `toolchain`, `features` | Identity and reproducibility inputs |
| `environment` | Operating system, architecture and CI marker |
| `evidence` | Scenario-defined replay evidence, bounded to 16 fields, 8 KiB per value and 16 KiB total |
| `fixtures` | Each requirement, whether it is required, its availability and any reason |
| `load` | Offered and completed work, concurrency and elapsed milliseconds |
| `units`, `timeout_ms` | Meaning of one load and count, plus the scenario's declared time limit |
| `success_count`, `failure_count`, `verdict` | Correctness totals and `passed`, `failed` or `skipped` |
| `failure` | Useful failure text, or `null` on pass and skip |
| `phases_ms` | Setup, run, check and teardown durations |
| `cleanup` | Teardown completion, scratch removal and scenario-specific probes |
| `execution` | Parent-supervisor status added by the script, including timeout and child exit |

The Rust library emits one compact JSON object per scenario. The Python
supervisor appends its process and timeout evidence using the same fields for
its own timeout record. `--output` writes the records to a JSONL file, and the
same lines are printed to standard output.

The `Scenario::evidence` hook is read after teardown, including when a
scenario failed during setup, run or check. Evidence keys are short ASCII
identifiers; the runner rejects evidence that exceeds its field or byte bounds
and reports that as a scenario failure. Consumers can use this field for
replayable schedules and minimized witnesses while the standard `failure`
field continues to describe why a scenario failed.

This check is functional and portable. It does not set performance limits or
replace the host-specific relay comparisons in
[`relay-mesh-http.md`](relay-mesh-http.md#how-it-was-measured).
