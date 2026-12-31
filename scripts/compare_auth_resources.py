"""Compare complete paired auth_resource_profile CSVs, summing both servers per run."""

import argparse
import csv
import math
from statistics import median


METRICS = ("instructions", "switches", "open_heap_bytes", "open_stack_kib")


def read_runs(rows, builds, pairs, workers, cases):
    """Require the full requested matrix, including pairs absent on both sides."""
    expected = {(build, pair, streams, size, streams * rounds)
                for build in builds for pair in range(1, pairs + 1)
                for streams, size, rounds in cases}
    runs = {}
    for row in rows:
        key = (row["build"], int(row["pair"]), int(row["streams"]),
               int(row["size"]), int(row["count"]))
        if row["workers"] != workers or key not in expected:
            raise ValueError(f"unexpected run {key}, workers={row['workers']}")
        if key in runs:
            raise ValueError(f"duplicate run {key}")
        values = {}
        for metric in METRICS:
            scale = key[-1] if metric in ("instructions", "switches") else 1
            relay, exit_node = (float(row[f"{server}_{metric}"]) for server in ("relay", "exit"))
            minimum = 0 if metric == "switches" else 1
            if not (minimum <= relay < float("inf") and minimum <= exit_node < float("inf")
                    and 0 < relay + exit_node < float("inf")):
                raise ValueError(f"invalid {metric} in {key}")
            values[metric] = ((relay + exit_node) / scale, relay / (relay + exit_node))
        runs[key] = values
    missing = expected.difference(runs)
    if missing:
        raise ValueError(f"missing runs {sorted(missing)}")
    return runs


def compare(runs, builds, pairs, case):
    streams, size, rounds = case
    for metric in METRICS:
        left, right = ([runs[build, pair, streams, size, streams * rounds][metric]
                        for pair in range(1, pairs + 1)] for build in builds)
        base = median(total for total, _ in left)
        candidate = median(total for total, _ in right)
        wins = sum(b < a for (a, _), (b, _) in zip(left, right))
        yield (metric, base, candidate, base / candidate, wins,
               median(share for _, share in right))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv_path")
    parser.add_argument("control")
    parser.add_argument("candidate")
    parser.add_argument("--pairs", type=int, required=True)
    parser.add_argument("--workers", required=True)
    parser.add_argument("--require-ratio", type=float,
                        help="fail if any workload's control/candidate median ratio falls short")
    parser.add_argument("--case", type=int, nargs=3, action="append", required=True,
                        metavar=("STREAMS", "BYTES", "ROUNDS"))
    args = parser.parse_args(argv)
    target = args.require_ratio
    if target is not None and (not math.isfinite(target) or target < 1):
        parser.error("--require-ratio must be finite and at least 1")
    builds = (args.control, args.candidate)
    if args.control == args.candidate or args.pairs < 1 or any(min(c) < 1 for c in args.case):
        parser.error("need distinct builds and positive pair and workload counts")
    with open(args.csv_path, newline="") as source:
        runs = read_runs(csv.DictReader(source), builds, args.pairs, args.workers, args.case)
    failed = False
    for case in args.case:
        print(f"{case[0]} streams, {case[1]} bytes, {case[2]} rounds")
        print("metric                control    candidate   ratio   lower pairs   candidate relay share"
              + (f"   {target:g}x limit   further cut" if target else ""))
        for metric, base, result, ratio, wins, share in compare(runs, builds, args.pairs, case):
            suffix = ""
            if target is not None:
                missed = ratio < target
                failed |= missed
                cut = f"{1 - ratio / target:.2%}" if missed else "pass"
                if cut == "0.00%":
                    cut = "<0.01%"
                suffix = f"   {base / target:11.4f}   {cut:>10}"
            print(f"{metric:17} {base:11.3f} {result:11.3f} {ratio:6.2f}x"
                  f"    {wins}/{args.pairs}             {share:6.1%}{suffix}")
    return int(failed)


if __name__ == "__main__":
    raise SystemExit(main())
