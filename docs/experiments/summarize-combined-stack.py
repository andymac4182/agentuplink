"""Validate the independent stack fixtures and summarize both process totals."""

from collections import Counter
import csv
from itertools import product
import json
from pathlib import Path
from statistics import median
import sys

rows = list(map(json.loads, Path(sys.argv[1]).read_text().splitlines()))
cases = ((64, 1024), (32, 16384))
labels = ("published", "combined")
pairs = range(1, 5)
expected = Counter(
    (pair, label, *case)
    for pair, label, case in product(pairs, labels, cases)
)
observed = Counter((row["pair"], row["build"], row["streams"], row["size"]) for row in rows)
if observed != expected:
    raise RuntimeError("incomplete matched fixtures")
combined_settings = {
    "AGENTUPLINK_PROFILE_TLS_HELPER": "1",
    "AGENTUPLINK_PROFILE_IO_EVENTS": "512",
    "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS": "32",
    "AGENTUPLINK_PROFILE_EXIT_IO_EVENTS": "64",
    "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS": "8",
}
for row in rows:
    settings = combined_settings if row["build"] == "combined" else {}
    if row["settings"] != settings:
        raise RuntimeError("unexpected profiling flags")
    expected_count = row["streams"] * 512
    if (
        row["workers"] != "1"
        or row["count"] != expected_count
        or row["method"] != "proc_pidinfo stack-tagged region pages"
    ):
        raise RuntimeError("wrong fixture workload or method")
for pair in pairs:
    order = 1 if pair % 2 else -1
    actual = [(row["build"], row["streams"], row["size"]) for row in rows if row["pair"] == pair]
    intended = [(label, *case) for case in cases[::order] for label in labels[::order]]
    if actual != intended:
        raise RuntimeError(f"wrong arm order in pair {pair}")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("streams", "size", "phase", "published_kib", "combined_kib", "combined_lower_pairs"))
for streams, size in cases:
    for phase in ("before_open", "open", "after_close"):
        samples = {}
        for row in rows:
            if (row["streams"], row["size"]) != (streams, size):
                continue
            parents = (row["relay"], row["exit"])
            snapshots = parents if phase == "open" else tuple(server[phase] for server in parents)
            samples[row["build"], row["pair"]] = sum(snapshot["stack_kib"] for snapshot in snapshots)
        values = [[samples[label, pair] for pair in pairs] for label in labels]
        writer.writerow((
            streams, size, phase,
            *(median(arm) for arm in values),
            sum(candidate < control for control, candidate in zip(*values, strict=True)),
        ))
