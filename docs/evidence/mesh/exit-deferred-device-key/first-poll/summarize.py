"""Summarize the deferred exit's first serving poll observations."""
import csv
import json
from pathlib import Path
import sys


def stack_kib(marker):
    touched = [
        entry["dirtied_pages"] + entry["swapped_out_pages"]
        for entry in marker["stack_regions"]
    ]
    if sum(pages > 0 for pages in touched) != 1:
        raise ValueError("expected one touched stack mapping across the first poll")
    return sum(touched) * marker["page_bytes"] // 1024


rows = [json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]
if [row["repeat"] for row in rows] != [1, 2, 3]:
    raise ValueError("expected three completed fixture repeats")
writer = csv.writer(sys.stdout, lineterminator="\n")
writer.writerow(("repeat", "verified_exchanges", "join_kib", "first_poll_entry_kib",
                 "first_poll_exit_kib", "before_warmup_kib", "ready_kib", "open_kib", "closed_kib"))
for row in rows:
    if row["exchanges"] != 1024:
        raise ValueError("unexpected exchange count")
    markers = row["instrumented_markers"]
    stages = row["stages"]
    writer.writerow((row["repeat"], row["exchanges"],
                     *(stack_kib(markers[phase]) for phase in
                       ("after-bootstrap-join", "before-first-main-poll",
                        "after-first-connect-task-poll", "authenticated-before-warmup")),
                     *(stages[stage]["exit"]["stack_kib"] for stage in
                       ("authenticated_ready", "open", "closed"))))
