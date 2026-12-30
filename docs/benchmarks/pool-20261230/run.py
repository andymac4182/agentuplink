"""Measure the three pinned link implementations or check their saved results."""

import argparse
import csv
import itertools
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
MODULE = "crates/mesh-transport/src/pool/usage.rs"
VERSIONS = {
    "before": "b396a5e26eeaf17123d4dfc7152684eff12eb67c",
    "retirement": "7d56f6f3d64f1e34698c1f438dc2b2aa97537686",
    "candidate": "7481d107f3da08840a29f2522375f06ff9fe6e5e",
}


def measure(output):
    flags = set()
    tokio = set()
    for item in map(json.loads, sys.stdin):
        if item["reason"] == "compiler-artifact":
            for path in map(Path, item["filenames"]):
                if path.suffix in (".rlib", ".dylib", ".so", ".dll"):
                    flags.add(f"-Ldependency={path.parent}")
                if (
                    item["target"]["name"] == "tokio"
                    and path.suffix == ".rlib"
                    and "test-util" in item["features"]
                ):
                    tokio.add(path)
        flags.update(f"-L{path}" for path in item.get("linked_paths", []))
    if len(tokio) != 1:
        sys.exit("Expected a single Tokio with test-util from the locked peer build.")
    flags.add(f"--extern=tokio={tokio.pop()}")
    output.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        for name, revision in VERSIONS.items():
            code = subprocess.check_output(["git", "show", f"{revision}:{MODULE}"], cwd=ROOT)
            (tmp / f"{name}.rs").write_bytes(code)
        meter = ROOT / "crates/redis-transport/measure/src/live.rs"
        (tmp / "live.rs").write_bytes(meter.read_bytes())
        for name in ("timers", "heap"):
            src = tmp / f"{name}.rs"
            src.write_bytes((HERE / src.name).read_bytes())
            exe = tmp / name
            subprocess.run(
                ["rustc", "--edition=2024", "-Copt-level=3", *sorted(flags), src, "-o", exe],
                cwd=ROOT,
                check=True,
            )
            (output / f"{name}.csv").write_bytes(subprocess.check_output([exe]))


def report(folder):
    with (folder / "timers.csv").open() as file:
        rows = list(csv.DictReader(file))
    with (folder / "heap.csv").open() as file:
        sizes = list(csv.DictReader(file))
    if len(rows) != 18 or [r["version"] for r in sizes] != list(VERSIONS):
        raise ValueError("missing or extra trials")
    orders = {tuple(r["version"] for r in rows[i : i + 3]) for i in range(0, len(rows), 3)}
    if orders != set(itertools.permutations(VERSIONS)):
        raise ValueError("incomplete or repeated trial order")
    for size in sizes:
        name = size["version"]
        group = [r for r in rows if r["version"] == name]
        for row in group:
            if int(row["initial"]) != 20_000 or int(row["polls"]) != (0 if name == "candidate" else 320_000):
                raise ValueError("unexpected timer polling")
            if not 60_000 <= int(row["latest_ms"]) <= 75_004:
                raise ValueError("eviction outside its window")
            if row["usage_bytes"] != size["usage_bytes"]:
                raise ValueError("inconsistent object size")
            for field, number in row.items():
                if field not in ("version", "polls") and not 0 < float(number) < math.inf:
                    raise ValueError("invalid timer measurement")
        if any(int(value) <= 0 for key, value in size.items() if key != "version"):
            raise ValueError("invalid allocation measurement")
        medians = {
            k: statistics.median(float(r[k]) for r in group)
            for k in group[0]
            if k not in ("version", "initial", "usage_bytes")
        }
        print(name, json.dumps({**size, **medians}, sort_keys=True))


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--measure", action="store_true")
    args.add_argument("folder", type=Path)
    options = args.parse_args()
    if options.measure:
        measure(options.folder)
    report(options.folder)
