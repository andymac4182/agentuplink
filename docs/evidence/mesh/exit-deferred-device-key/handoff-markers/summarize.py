"""Validate three alternating pairs and summarize dirtied and swapped stack pages."""
import csv
import json
from pathlib import Path
import sys


def marker_kib(marker):
    touched = [
        region["dirtied_pages"] + region["swapped_out_pages"]
        for region in marker["stack_regions"]
    ]
    if sum(pages > 0 for pages in touched) != 1:
        raise ValueError("expected one touched stack mapping after bootstrap join")
    return sum(touched) * marker["page_bytes"] // 1024


rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
expected = [(1, "base"), (1, "candidate"), (2, "candidate"), (2, "base"),
            (3, "base"), (3, "candidate")]
if [(row["pair"], row["arm"]) for row in rows] != expected:
    raise ValueError("unexpected pair order")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("pair", "arm", "verified_exchanges", "join_kib", "first_poll_entry_kib",
                 "ready_kib", "open_kib", "closed_kib"))
for row in rows:
    if row["exchanges"] != 1024:
        raise ValueError("unexpected exchange count")
    markers = row["instrumented_markers"]
    stages = row["stages"]
    writer.writerow((row["pair"], row["arm"], row["exchanges"],
                     marker_kib(markers["after-bootstrap-join"]),
                     marker_kib(markers["before-first-main-poll"]),
                     *(stages[stage]["exit"]["stack_kib"] for stage in
                       ("authenticated_ready", "open", "closed"))))
