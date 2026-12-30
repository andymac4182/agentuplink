# Workspace formal verification

The inventory reads workspace package manifests. For each checked crate,
the suite lists its precise theorem and harness inventory and documents
which implementation is compiled, what gets modeled and what remains open.

```sh
python3 -I -B formal/workspace/verify.py --inventory
python3 -I -B formal/workspace/verify.py --tools /absolute/path/to/proof-tools
python3 -I -B formal/workspace/verify.py --inventory --require-all
```

Use Python 3.11 or later and the [pinned installer](../redis/catalog/README.md#combined-verification-after-a-solver-slot-is-reserved)
for the solver directory. Pass `--crate NAME` to rerun an individual
workspace suite. On a contended host, `--timeout-multiplier 6` gives
Lean and Kani six times their normal wall-clock allowance. It scales
the existing per-suite limits without changing the theorem list, Kani
checks, unwind bounds or cover requirements. The default is 1.

The [catalog suite](../redis/catalog/README.md) has its own
runner and source audit. The standard workspace run checks the workspace
suites. CI also runs the catalog Rust and Lean comparison with negative
controls, and the positive catalog Kani harnesses. Both steps use the same
pinned solver installation. The strict inventory command fails while any
workspace crate is pending.

`Proof.lean` describes a specification and proves named properties under
Lean's standard axioms. The runner rejects additional axioms, including
`sorryAx`. `Proof.rs` checks stated assertions and reachability on the Rust
implementation with Kani, under the documented inputs and unwinding bounds.
The runner rejects failing, incomplete and vacuous harness results and
unreached cover properties. Each suite declares its theorem names and
expected cover count per harness in `suite.toml`. The runner compiles Rust
with workspace edition 2024. A pinned Rust projection declares
`source_check = true` in its manifest and supplies a `source.py` check
that validates its correspondence before either solver runs.

A suite is scoped to the properties it names. Add properties for code with
other obligations and retain integration tests for scheduling, network I/O,
persistence, and external APIs. [The task tracker](../../docs/tasks.md#crate-factoring)
records the rollout.
