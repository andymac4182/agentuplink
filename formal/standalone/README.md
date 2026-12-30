# Standalone package proofs

These packages keep their own manifests so benchmark dependencies, model
checkers and upstream compatibility fixtures stay out of application builds.
The [proof runner](../workspace/README.md) discovers them without running
Cargo or merging their feature graphs. Use the package name for the suite
directory and for `--crate`. Run from the repository root.

```sh
python3 -I -B formal/workspace/verify.py --inventory --require-all
python3 -I -B formal/workspace/verify.py --tools /absolute/path/to/proof-tools --crate redis-twin
```

The inventory includes tracked and unignored new manifests in Git checkouts.
For source archives it walks the source tree and skips build output,
dependency directories and the top-level scratch directory. Root vendored
dependencies and virtual workspace manifests do not count as first-party
packages. A renamed, missing or misplaced suite fails the strict check.

| Package | Decision checked |
| --- | --- |
| [mesh-cache-budgets](mesh-cache-budgets/README.md) | Byte ceilings by allocation mode |
| [mesh-coordination-model-tests](mesh-coordination-model-tests/README.md) | Lease fencing in the coordination model |
| [mesh-peer-identity-rotation-qualification](mesh-peer-identity-rotation-qualification/README.md) | Current trust revision and peer generation |
| [redis-budgets](redis-budgets/README.md) | Selection and normalization of sorted measurement totals |
| [redis-contract-probe](redis-contract-probe/README.md) | Dispatch outcomes at exact write cuts |
| [redis-contract-race](redis-contract-race/README.md) | Paired pass ordering for three clients |
| [redis-transport-loom](redis-transport-loom/README.md) | Packed admission limits, waiting callers and dispatch |
| [redis-transport-measure](redis-transport-measure/README.md) | MGET result and payload counts |
| [redis-twin](redis-twin/README.md) | Joint queue, byte and caller admission |

Each suite specifies its input domain, Lean model and Kani assertions. Live
server trials, concurrent schedules and performance runs provide separate
evidence. A successful inventory only checks the suite declarations.
