"""Compare the current-thread I/O event capacity using the same release binaries."""

import argparse
import csv
import os
from pathlib import Path
import sys
from unittest.mock import patch

from auth_resource_pair import CASES, row, sample


CAPACITY = "AGENTUPLINK_PROFILE_IO_EVENTS"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--capacity", type=int, default=256)
    args = parser.parse_args()
    if CAPACITY in os.environ:
        parser.error(f"unset {CAPACITY} before running the comparison")
    if not 0 < args.capacity < 1024:
        parser.error("--capacity must be between 1 and 1023")
    builds = (("base", "default"), ("candidate", str(args.capacity)))
    writer = None
    for pair in range(1, 5):
        order = 1 if pair % 2 else -1
        for streams, size in CASES[::order]:
            for label, capacity in builds[::order]:
                setting = {CAPACITY: capacity} if label == "candidate" else {}
                with patch.dict(os.environ, setting):
                    values = row(sample(args.binaries, streams, size), pair, label)
                values["io_events"] = capacity
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=values, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(values)
                sys.stdout.flush()


if __name__ == "__main__":
    main()
