"""Compare stock and both compact TLS read floors in balanced order."""

import argparse
import csv
from itertools import permutations
from pathlib import Path
import sys

from auth_resource_pair import CASES, row, sample


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("compact_1536", type=Path)
    parser.add_argument("compact_3072", type=Path)
    args = parser.parse_args()
    directories = {
        "stock": args.stock.resolve(),
        "compact_1536": args.compact_1536.resolve(),
        "compact_3072": args.compact_3072.resolve(),
    }
    if len(set(directories.values())) != 3:
        parser.error("provide three distinct pinned binary directories")
    writer = None
    orders = list(permutations(directories))
    for block, order in enumerate(orders, 1):
        # Balance case ordering as well as each build position.
        for streams, size in CASES[::1 if block % 2 else -1]:
            for build in order:
                values = row(sample(directories[build], streams, size), block, build)
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=values, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(values)
                sys.stdout.flush()


if __name__ == "__main__":
    main()
