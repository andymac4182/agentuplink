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

## Local verification at `ec4d8b1e0`

The [per-crate counts](../../docs/evidence/mesh/workspace-proofs-ec4d8b1e0.json)
match all 53 ordinary suite manifests. The full local macOS arm64 run checked
296 named Lean theorems, verified 142 Kani harnesses and reached 520 cover
sites. It used `--require-all --timeout-multiplier 10`. The time multiplier
changes wall-clock limits only.

Since the [earlier run](../../docs/evidence/mesh/workspace-proofs-9de677e24.json),
`mesh-transport` gained five named theorems, two harnesses and nine reached
cover sites for concurrent admission and rollback of a rejected reservation.
The count for every other ordinary suite is unchanged.

The 54th crate, `tunnel-catalog`, uses the separate verification procedure.
Its Rust sources and catalog proof directory matched the inputs to the
completed catalog runs byte for byte. Those runs passed 16 Rust comparison
tests, 23 Lean theorems and 15 Kani harnesses with 43 reached covers. They
detected all 11 Lean and 20 Kani mutations. The report parser also checked
60 synthetic reports. The receipt records the audited batch source digest.

These are local results for the named properties. Kani treats supported
concurrency operations sequentially. The fault, scheduling and live network
tests remain necessary for behavior involving concurrent tasks.
