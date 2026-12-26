#!/usr/bin/env python3
"""Build a reviewable, host-specific limits file from complete release runs."""

import argparse
import csv
from decimal import Decimal, ROUND_CEILING
from pathlib import Path
import sys


def read(path, mode, metric):
    rows = {}
    with path.open(newline="", encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            key = (row["case"], int(row["size"]))
            value = Decimal(row[metric])
            if (row["driver"] != "mesh-cache" or row["mode"] != mode
                    or row["unit"] != "operation" or int(row["n"]) <= 0
                    or row["verdict"] not in ("pass", "reference")
                    or key in rows or key[1] <= 0 or not key[0]
                    or not value.is_finite() or value < 0
                    or (mode == "cpu" and value == 0)):
                raise ValueError(f"{path} has an invalid or duplicate row for {key}")
            rows[key] = (int(row["n"]), int(row["repeats"]), value)
    if not rows:
        raise ValueError(f"{path} has no results")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("alloc", "cpu"), required=True)
    parser.add_argument("--headroom-percent", type=int, required=True,
                        help="integer margin above the largest observed median")
    parser.add_argument("runs", nargs="+", type=Path)
    args = parser.parse_args()
    if args.headroom_percent < 0:
        parser.error("headroom must be nonnegative")
    metric = "instructions_op" if args.mode == "cpu" else "bytes_op"
    runs = [read(path, args.mode, metric) for path in args.runs]
    spec = {k: v[:2] for k, v in runs[0].items()}
    if any(spec != {k: v[:2] for k, v in run.items()} for run in runs[1:]):
        parser.error("runs have different cases or sampling parameters")
    output = []
    for key in sorted(spec):
        peak = max(run[key][2] for run in runs)
        cap = (peak * (100 + args.headroom_percent) / 100).to_integral_value(rounding=ROUND_CEILING)
        if cap >= 2**64:
            parser.error(f"ceiling for {key} exceeds u64")
        output.append((*key, int(cap)))
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("case", "size", metric))
    writer.writerows(output)


if __name__ == "__main__":
    main()
