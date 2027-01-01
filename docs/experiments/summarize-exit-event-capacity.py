"""Compare the three paired readiness limits over the two fixed workloads."""
import csv
from collections import Counter
from itertools import permutations, product
from pathlib import Path
from statistics import median
import sys

with Path(sys.argv[1]).open() as source:
    rows = list(csv.DictReader(source))
arms = ("default", "split", "flat")
settings = {
    "default": ("default", "same"),
    "split": ("64", "8"),
    "flat": ("64", "same"),
}
sizes = {"32": 16384, "64": 1024}
blocks = tuple(map(str, range(1, 7)))
expected = Counter(product(arms, sizes, blocks))
actual = Counter((r["build"], r["streams"], r["block"]) for r in rows)
if expected != actual:
    raise RuntimeError("incomplete comparison")
for block, ordering in zip(blocks, permutations(arms), strict=True):
    for n in sizes:
        observed = tuple(r["build"] for r in rows if r["block"] == block and r["streams"] == n)
        if observed != ordering:
            raise RuntimeError(f"wrong arm order in block {block}")

lookup = {(r["build"], r["streams"], r["block"]): r for r in rows}
metrics = ("retired_instructions", "switches", "verified_per_second", "p99_ms")
print("streams,payload_bytes,metric,default,split_64_8,flat_64,split_lower_than_flat_pairs")
for n, size in sizes.items():
    values = {}
    for arm, block in product(arms, blocks):
        r = lookup[arm, n, block]
        if (r["idle_events"], r["busy_events"]) != settings[arm]:
            raise RuntimeError("wrong exit event limits")
        count = int(r["count"])
        if r["workers"] != "1" or int(r["size"]) != size or count != int(n) * 512:
            raise RuntimeError("wrong fixture topology")
        values[arm, block] = (
            sum(int(r[f"{side}_instructions"]) for side in ("relay", "exit")) / count,
            sum(int(r[f"{side}_switches"]) for side in ("relay", "exit")) / count,
            count * 1e9 / int(r["elapsed_ns"]),
            int(r["p99_ns"]) / 1e6,
        )
    for dimension, name in enumerate(metrics):
        values_by_arm = [[values[arm, block][dimension] for block in blocks] for arm in arms]
        medians = [f"{median(series):.6f}" for series in values_by_arm]
        lower = sum(split < flat for split, flat in zip(*values_by_arm[1:], strict=True))
        print(",".join((n, str(size), name, *medians, str(lower))))
