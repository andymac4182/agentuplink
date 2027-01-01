"""Attribute matched p99 differences to workload position and build order."""

from collections import defaultdict
import csv
from itertools import groupby
from pathlib import Path
from statistics import median
import sys

samples = defaultdict(list)
with Path(sys.argv[1]).open() as source:
    rows = list(csv.DictReader(source))
for _, block in groupby(rows, key=lambda row: row["block"]):
    by_workload = [(streams, list(group)) for streams, group in groupby(block, key=lambda row: row["streams"])]
    if len(by_workload) != 2:
        raise RuntimeError("missing workload")
    for index, (streams, pair) in enumerate(by_workload, 1):
        if len(pair) != 2 or {r["build"] for r in pair} != {"default", "split"}:
            raise RuntimeError("missing build from matched workload")
        tails = {r["build"]: int(r["p99_ns"]) / 1e6 for r in pair}
        key = (int(streams), index, "first" if pair[0]["build"] == "split" else "second")
        samples[key].append(tails["split"] - tails["default"])
if len(samples) != 8 or any(len(values) != 2 for values in samples.values()):
    raise RuntimeError("incomplete factorial groups")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("streams", "workload_position", "candidate_position", "p99_deltas_ms", "median_p99_delta_ms"))
for key, values in sorted(samples.items()):
    writer.writerow((*key, " ".join(f"{value:.6f}" for value in values), f"{median(values):.6f}"))
