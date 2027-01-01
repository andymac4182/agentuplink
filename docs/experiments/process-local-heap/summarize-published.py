"""Summarize matched instrumented live heap without other resource gates."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
from statistics import median
import sys

rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
sizes = {32: 16384, 64: 1024}
builds = ("control", "candidate")
pairs = range(1, 5)
actual = Counter((row["pair"], row["streams"], row["build"]) for row in rows)
if actual != Counter(product(pairs, sizes, builds)):
    raise RuntimeError("expected four complete pairs per workload")
for row in rows:
    streams = row["streams"]
    if row["size"] != sizes[streams] or row["count"] != streams * 512 or row["workers"] != "1":
        raise RuntimeError("incorrect fixture profile")
    for role in ("relay", "exit"):
        phases = (row[role], row[role]["before_open"], row[role]["after_close"])
        if any(not 0 < p["live_bytes"] <= p["reserved_bytes"] for p in phases):
            raise RuntimeError("invalid allocator live footprint")
lookup = {(row["pair"], row["streams"], row["build"]): row for row in rows}
print("streams,payload_bytes,phase,clean_live_bytes,published_live_bytes,ratio,lower_pairs")
for streams, size in sizes.items():
    for phase, name in (("before_open", "ready"), (None, "open"), ("after_close", "closed")):
        values = {
            build: [
                sum(
                    (row[role][phase] if phase else row[role])["live_bytes"]
                    for role in ("relay", "exit")
                )
                for pair in pairs
                for row in (lookup[pair, streams, build],)
            ]
            for build in builds
        }
        base, candidate = (values[build] for build in builds)
        lower = sum(y < x for x, y in zip(base, candidate, strict=True))
        print(f"{streams},{size},{name},{median(base):.0f},{median(candidate):.0f},{median(base)/median(candidate):.5f},{lower}")
