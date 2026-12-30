"""Build both probes from locked release artifacts on stdin, or verify two saved CSVs."""

import csv
import itertools
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile


def measure(folder):
    source = Path(__file__).resolve().with_name("measure.rs")
    flags = set()
    libraries = {}
    for item in map(json.loads, sys.stdin):
        if item["reason"] == "compiler-artifact":
            name = item["target"]["name"]
            for path in map(Path, item["filenames"]):
                if path.suffix in (".rlib", ".dylib", ".so"):
                    flags.add(f"-Ldependency={path.parent}")
                if name in ("tunnel_cluster", "mesh_http") and path.suffix == ".rlib":
                    libraries[name] = path
        for link in item.get("linked_paths", []):
            flags.add(f"-L{link}")
    if len(libraries) != 2:
        sys.exit("Pipe the complete Cargo JSON build output into this command.")
    flags.update(f"--extern={name}={path}" for name, path in libraries.items())
    folder.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "measure"
        for mode, extra, values in [
            ("counted", ["--cfg", "count_allocations"], ["calls", "bytes"]),
            ("plain", [], ["ns_per_frame"]),
        ]:
            subprocess.run(["rustc", "--edition=2024", "-C", "opt-level=3", *extra,
                            *sorted(flags), source, "-o", exe], check=True)
            data = subprocess.check_output([exe], text=True)
            with (folder / f"{mode}.csv").open("w", newline="") as out:
                columns = ["payload", "run", "index", "variant", "n", *values]
                writer = csv.DictWriter(out, columns, extrasaction="ignore", lineterminator="\n")
                writer.writeheader()
                writer.writerows(csv.DictReader(data.splitlines()))


def read(folder, name):
    with (folder / f"{name}.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    if len(rows) != 72:
        raise ValueError("expected 72 samples")
    return rows


def report(folder):
    counts, times = read(folder, "counted"), read(folder, "plain")
    if [list(row.values())[:5] for row in counts] != [list(row.values())[:5] for row in times]:
        raise ValueError("different workloads in timing and counting runs")
    for offset, payload in enumerate((0, 256, 1024, 16384)):
        samples = [[], [], []]
        allocations = [set(), set(), set()]
        orders = set()
        for run in range(6):
            start = 18 * offset + 3 * run
            order = tuple(int(row["variant"]) for row in counts[start:start + 3])
            orders.add(order)
            if sorted(order) != [0, 1, 2]:
                raise ValueError("invalid order")
            for index, variant in enumerate(order):
                row = counts[start + index]
                n = 20_000 if payload == 16384 else 100_000
                if tuple(int(row[k]) for k in ("payload", "run", "index", "n")) != (payload, run, index, n):
                    raise ValueError("unexpected sample")
                allocations[variant].add((int(row["calls"]) / n, int(row["bytes"]) / n))
                ns = float(times[start + index]["ns_per_frame"])
                if not math.isfinite(ns) or ns <= 0:
                    raise ValueError("invalid timing")
                samples[variant].append(ns)
        if orders != set(itertools.permutations(range(3))) or any(len(a) != 1 for a in allocations):
            raise ValueError("inconsistent allocator totals or missing order")
        medians = [round(statistics.median(column), 1) for column in samples]
        change = statistics.median(b / a - 1 for a, b in zip(samples[0], samples[2]))
        print(payload, [values.pop() for values in allocations], medians, f"{change:+.2%}")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--measure":
        measure(Path(sys.argv[2]))
    elif len(sys.argv) != 2:
        sys.exit("run.py [--measure] DIRECTORY")
    report(Path(sys.argv[-1]))
