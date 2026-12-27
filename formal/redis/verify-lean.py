"""Check the complete Redis Lean proof inventory and its axiom reports."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


SOURCES = Path(__file__).resolve().parent / "lean"
THEOREMS = {
    "Lifecycle": "deadline oneStep accounting atMostOnce classification terminalStable gateTerminal",
    "Credit": "restore preserve conservation fromEmpty refusedAfterClose",
    "Reuse": "withdrawHint staleHarmless drainBlocksReuse noReadmission",
    "Wire": (
        "expiryPreservesDebt appendAssoc appendEmpty enqueue oneStep fifo closed "
        "unasked drainHead lateCannotReachNext expireLess expireAll addOwner balance "
        "deliveryBound atMostOnce noLateDelivery"
    ),
    "Script": "doneSilent sourceOnce exactFallback neverRetryUnknown",
}


def verify(lean, source, *, reject=None):
    result = subprocess.run(
        [lean, "-j1", "-DwarningAsError=true", source],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False,
    )
    if reject is not None:
        if result.returncode != 1 or reject not in result.stdout:
            raise SystemExit(f"Expected proof failure in {reject}\n{result.stdout}")
        print(f"Expected failure confirmed in {reject}")
        return
    expected = THEOREMS[source.stem].split()
    declarations = re.findall(r"^theorem (\w+)", source.read_text(), re.MULTILINE)
    reports = [
        f"'Redis.{source.stem}.{name}' does not depend on any axioms"
        for name in expected
    ]
    if result.returncode or declarations != expected or result.stdout.splitlines() != reports:
        raise SystemExit(f"Incomplete or invalid proof audit in {source}\n{result.stdout}")
    print(f"{source.name} passed with {len(expected)} axiom-free theorems", flush=True)


def mutation(lean, name, old, new, reject):
    source = (SOURCES / f"{name}.lean").read_text()
    if source.count(old) != 1:
        raise SystemExit(f"Missing or ambiguous mutation site in {name}")
    with tempfile.TemporaryDirectory(prefix="redis-lean-") as temp:
        mutant = Path(temp) / f"{name}.lean"
        mutant.write_text(source.replace(old, new))
        verify(lean, mutant, reject=reject)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="Directory populated by install.sh")
    parser.add_argument("--negative", action="store_true", help="Also require both mutations to fail")
    args = parser.parse_args()
    lean = args.tools.resolve() / "lean/bin/lean"
    os.environ.pop("LEAN_PATH", None)
    os.environ.pop("LEAN_SRC_PATH", None)
    version = subprocess.check_output([lean, "--version"], text=True).strip()
    if not version.startswith("Lean (version 4.22.0,") or "ba2cbbf09d49" not in version:
        raise SystemExit(f"Unexpected Lean distribution: {version}")
    print(version, flush=True)
    if {p.stem for p in SOURCES.glob("*.lean")} != set(THEOREMS):
        raise SystemExit("Lean file inventory has changed")
    for name in THEOREMS:
        verify(lean, SOURCES / f"{name}.lean")
    if args.negative:
        # A connection that requeues an ambiguous write would permit replay.
        mutation(lean, "Lifecycle", "(drainingTimeout, .finish .uncertain)",
                 "(waiting, .finish .uncertain)", "case sent.timeout")
        # Treat a stale hint as authority to remove a fresh live owner.
        mutation(lean, "Reuse", "    | .withdrawn => ⟨s.epoch, retire k⟩",
                 "    | .live | .withdrawn => ⟨s.epoch, retire k⟩", "Event.hint :: rest")
    count = sum(len(names.split()) for names in THEOREMS.values())
    print(f"Lean verified {count} axiom-free theorems "
          f"and detected {2 if args.negative else 0} deliberate mutations")


if __name__ == "__main__":
    main()
