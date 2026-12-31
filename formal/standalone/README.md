# Standalone package and fixture proofs

These suites cover standalone packages and source-only fixtures. Their
benchmark dependencies, model checkers and upstream compatibility tests stay
out of application builds. The [proof runner](../workspace/README.md)
discovers both kinds without running Cargo or merging feature graphs. Use the
package name for package-backed suites and the listed fixture name for
source-only suites. Run from the repository root.

```sh
python3 -I -B formal/workspace/verify.py --inventory --require-all
python3 -I -B formal/workspace/verify.py --tools /absolute/path/to/proof-tools --crate redis-twin
```

The inventory includes tracked and unignored new manifests in Git checkouts.
For source archives it walks the source tree and skips build output,
dependency directories and the top-level scratch directory. Root vendored
dependencies and virtual workspace manifests do not count as first-party
packages. A renamed, missing or misplaced suite fails the strict check.

| Suite | Decision checked |
| --- | --- |
| [mesh-cache-budgets](mesh-cache-budgets/README.md) | Byte ceilings by allocation mode |
| [mesh-coordination-model-tests](mesh-coordination-model-tests/README.md) | Lease fencing in the coordination model |
| [mesh-peer-identity-rotation-qualification](mesh-peer-identity-rotation-qualification/README.md) | Current trust revision and peer generation |
| [redis-budgets](redis-budgets/README.md) | Selection and normalization of sorted measurement totals shared by measurement binaries |
| [redis-contract-probe](redis-contract-probe/README.md) | Dispatch outcomes at exact write cuts |
| [redis-contract-race](redis-contract-race/README.md) | Paired pass ordering for three clients |
| [redis-transport-loom](redis-transport-loom/README.md) | Packed admission limits, waiting callers and dispatch |
| [redis-transport-measure](redis-transport-measure/README.md) | MGET result and payload counts |
| [redis-twin](redis-twin/README.md) | Joint queue, byte and caller admission in the contract oracle |

Each suite specifies its input domain, Lean model and Kani assertions. Live
server trials, concurrent schedules and performance runs provide separate
evidence. A successful inventory only checks the suite declarations.

## Checking standalone packages

Run the [package checks](../../scripts/check-standalone-packages.py)
from the repository root with the pinned Rust toolchain. Fixture-only suites
have no Cargo manifest; verify them with the formal runner above. Use
`--format-only` for a pass without compilation.

```sh
python3 -I -B scripts/test_check_standalone_packages.py
python3 -I -B scripts/check-standalone-packages.py
```

The Linux CI job reuses the workspace target after Clippy exits. Each
package keeps its own lockfile. The checker runs rustfmt once per manifest
and strict `--locked --all-targets --no-deps` Clippy separately for each
profile. The contract fixture selects the independent oracle and Transport in separate runs.
The coordination model also runs with Redis enabled. Both allocation
meters that support peak tracking run with and without that feature.

At `a03646789` an isolated Linux aarch64 run passed all nine formatting
and 13 Clippy invocations. A formatting change and an unused constant
in a disposable copy of Redis Twin each failed the expected check. After
restoring the original source bytes, all 22 commands passed again. The
[Linux test record](../../docs/evidence/mesh/standalone-linux-266c0ba25.json)
uses the same package sources and lockfiles.
