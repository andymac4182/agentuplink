"""Validate saved measurement CSVs, then compare only matching workloads."""

import argparse
import csv
import math
from pathlib import Path
from statistics import median
import sys

WIDTHS = (1, 8, 64)
DUAL = ("lane_get", "pipeline_get", "idle_warm")
PROJECTED = ("lane_projected", "pipeline_projected")
ADMISSION = ("admission_get", "admission_projected")
CONTENDED = ("saturated_get", "saturated_projected")
ARRAYS = {"evalsha_3x256_owned": WIDTHS, "mget_128x256_owned": (1, 8)}
VIEWS = {name.replace("_owned", "_projected"): widths for name, widths in ARRAYS.items()}
LEASES = ("lease_set_get_wait_owned", "lease_set_get_wait_projected")
METRICS = {
    "alloc": ("alloc_op", "realloc_op", "bytes_op", "live_bytes_op"),
    "cpu": ("instructions_op", "ns_op"),
}


def rows(paths, required):
    for path in paths:
        with Path(path).open(newline="", encoding="utf-8") as file:
            data = csv.DictReader(file)
            columns = data.fieldnames or []
            if len(columns) != len(set(columns)) or not set(required) <= set(columns):
                raise ValueError(f"{path} invalid header {columns}")
            number = 0
            for number, row in enumerate(data, 1):
                if None in row or None in row.values():
                    raise ValueError(f"{path} malformed record {number}")
                yield row
            if not number:
                raise ValueError(f"{path} empty result set")


def nonnegative(value, positive=False):
    x = float(value)
    if not math.isfinite(x) or x < 0 or (positive and not x):
        raise ValueError(f"invalid measurement {value}")
    return x


def add_unique(table, key, value):
    if key in table:
        raise ValueError(f"duplicate measurement {key}")
    table[key] = value


def samples(paths):
    table = {}
    required = ["driver", "mode", "case", "size", "unit", "n", "repeats", "verdict"]
    for row in rows(paths, required + list(METRICS["alloc"] + METRICS["cpu"])):
        driver, mode, case, raw_size, unit, n, repeats, verdict = [row[k] for k in required]
        size = int(raw_size)
        if mode not in METRICS or driver not in ("twin", "uplink", "transport"):
            raise ValueError(f"unknown driver or mode {driver}/{mode}")
        if size <= 0 or int(n) <= 0 or int(repeats) != (3 if mode == "alloc" else 5):
            raise ValueError(f"inconsistent sample sizes for {driver}/{case}/{size}")
        if verdict != ("pass" if driver == "twin" else "reference"):
            raise ValueError(f"unsuccessful measurement {driver}/{case}/{size} {verdict}")
        if (mode == "alloc" and row["instructions_op"]) or (
            mode == "cpu" and any(row[k] for k in METRICS["alloc"])
        ):
            raise ValueError(f"incorrect instrument for {driver}/{case}/{size}")
        data = {key: nonnegative(row[key], key in ("instructions_op", "ns_op"))
                for key in METRICS[mode]}
        add_unique(table, (driver, mode, case, size), (unit, int(n), data))
    return table


def paired(a, b):
    if a[:2] != b[:2] or a[2].keys() != b[2].keys():
        raise ValueError(f"measurement units or sample counts differ {a} {b}")
    for metric, old in a[2].items():
        new = b[2][metric]
        change = f"{100*(new/old-1):.3f}" if old else ""
        yield metric, old, new, change


def duplex(args, writer):
    data = samples(args.paths)
    writer.writerow(("case", "size", "unit", "metric", "baseline", "before", "twin", "delta_pct"))
    modes = sorted({mode for _, mode, _, _ in data})
    drivers = sorted({driver for driver, _, _, _ in data} - {"twin"})
    if not drivers:
        raise ValueError("no external batcher included")
    # Default, concurrent and constrained runs can be saved separately or together.
    # Infer the selected suites once, then require every mode and driver in each.
    names = {case for _, _, case, _ in data}
    cases = ()
    if names.intersection(DUAL + PROJECTED):
        cases += DUAL
        if names.intersection(PROJECTED):
            cases += PROJECTED
    if names.intersection(CONTENDED):
        cases += CONTENDED if "saturated_projected" in names else ("saturated_get",)
    suites = {case: ((256, 512) if case in CONTENDED else WIDTHS) for case in cases}
    if names.intersection(ADMISSION):
        suites.update({case: (512,) for case in ADMISSION})
    if names.intersection(ARRAYS) or names.intersection(VIEWS) or names.intersection(LEASES):
        suites.update(ARRAYS)
        if names.intersection(VIEWS):
            suites.update(VIEWS)
        for mode in modes:
            for case in LEASES:
                if data["twin", mode, case, 1][0] != "sequence":
                    raise ValueError(f"bad units for {case}")
        if any(d == "transport" and case in LEASES for d, _, case, _ in data):
            suites.update({case: (1,) for case in LEASES})
    if not suites:
        raise ValueError("no duplex cases")
    for driver in drivers:
        for mode in modes:
            for case, widths in suites.items():
                if case in LEASES and driver != "transport":
                    continue
                for width in widths:
                    old = data[driver, mode, case, width]
                    new = data["twin", mode, case, width]
                    unit = "sequence" if case in LEASES else ("lane" if case == "idle_warm" else "request")
                    if old[0] != unit:
                        raise ValueError(f"bad units for {case}")
                    for metric, before, after, delta in paired(old, new):
                        writer.writerow((case, width, old[0], metric, driver, before, after, delta))
    return True


def saved(args, writer):
    # Same client across revisions. Recheck every case and refuse missing or
    # extra groups. Explicit gates do not depend on a load-sensitive stopwatch.
    base, now = samples(args.before), samples(args.after)
    if base.keys() != now.keys():
        raise ValueError(f"unmatched workloads {sorted(base.keys() ^ now.keys())}")
    writer.writerow(("driver", "case", "size", "unit", "metric", "before", "after", "delta_pct", "check"))
    success = True
    for key, old in sorted(base.items()):
        driver, _, case, width = key
        if driver != "twin":
            continue
        for metric, before, after, delta in paired(old, now[key]):
            check = "observe"
            if metric == "instructions_op":
                slack = 1.25 if case in DUAL + PROJECTED + CONTENDED else 1.15
                check = "pass" if after <= before * slack else "fail"
            elif metric != "ns_op" and (metric != "live_bytes_op" or case == "idle_warm"):
                # Allow a little amortized queue churn and variable task layout.
                noisy = case in DUAL + PROJECTED + CONTENDED or case.startswith("pool_")
                floor = 0.05 if metric in ("alloc_op", "realloc_op") else 32
                extra = max(before * 0.10, floor) if noisy else 0
                check = "pass" if after <= before + extra else "fail"
            success &= check != "fail"
            writer.writerow((driver, case, width, old[0], metric, before, after, delta, check))
    if not any(k[0] == "twin" for k in base):
        raise ValueError("no twin measurements")
    return success


def throughput(args, writer):
    # Preserve every workload axis selected by the caller. Compare repetitions
    # at the same offered load. Only after pairing, report the best median
    # across loads, keeping all other workload axes distinct.
    key_fields = args.by.split(",")
    columns = [*key_fields, args.load, args.driver, args.trial, args.metric]
    if len(set(columns)) != len(columns) or "" in columns:
        raise ValueError("use distinct nonempty CSV column names")
    if args.twin == args.baseline:
        raise ValueError("select two different drivers")
    floor = nonnegative(args.min_ratio or 0)
    measurements = {}
    for row in rows(args.paths, columns):
        driver = row[args.driver]
        if driver not in (args.twin, args.baseline):
            continue
        if any(not row[k].strip() for k in columns):
            raise ValueError(f"empty grouping field {row}")
        key = tuple(row[k] for k in key_fields)
        load = int(row[args.load])
        if load <= 0:
            raise ValueError(f"invalid offered load {load}")
        trials = measurements.setdefault((key, load, driver), {})
        add_unique(trials, row[args.trial], nonnegative(row[args.metric], positive=True))
    if not measurements:
        raise ValueError("no selected drivers")
    best = {}
    for group, load in sorted({(k, width) for k, width, _ in measurements}):
        ref = measurements[group, load, args.baseline]
        new = measurements[group, load, args.twin]
        if ref.keys() != new.keys() or (floor and len(ref) < 3):
            raise ValueError(f"unmatched or insufficient trials {group} at load {load}")
        ratios = [new[r] / ref[r] for r in ref]
        best.setdefault(group, []).append(
            (load, len(ref), median(ref.values()), median(new.values()),
             median(ratios), min(ratios), max(ratios))
        )
    writer.writerow((*key_fields, args.load, "pairs", args.baseline, args.twin,
                     "ratio", "lowest_ratio", "highest_ratio", "check"))
    passed = True
    for group, levels in sorted(best.items()):
        for level in levels:
            verdict = "observe" if not floor else ("pass" if level[4] >= floor else "fail")
            passed &= verdict != "fail"
            writer.writerow((*group, *level, verdict))
        old = max(levels, key=lambda row: row[2])
        new = max(levels, key=lambda row: row[3])
        # The two best loads can differ. This descriptive ceiling is kept
        # separate from the paired regression gate at every matching load.
        writer.writerow((*group, f"peak@{old[0]}/{new[0]}", "", old[2], new[3],
                         new[3]/old[2], "", "", "observe"))
    return passed


def records(stream):
    """Read the alternating meter and latency rows from a single external run."""
    pending = None
    for row in csv.reader(stream):
        if not row:
            continue
        if row[0] == "case" and row[1:2] == ["n"]:
            continue
        if row[0:2] == ["latency", "backend"]:
            continue
        if row[0] != "latency":
            if pending is not None or len(row) != 10:
                raise ValueError(f"expected one 10-field meter record, got {row}")
            pending = row
            continue
        if len(row) != 12 or pending is None or row[3] != pending[0]:
            raise ValueError(f"unpaired latency row {row}")
        _, driver, delay, case, callers, reply, waves, ops, p50, p99, peak, rate = row
        n, alloc, zero, realloc, requested, free, instructions, cycles, ns = map(int, pending[1:])
        delay, callers, reply, waves, ops, p50, p99, peak = map(
            int, (delay, callers, reply, waves, ops, p50, p99, peak))
        if min(alloc, zero, realloc, requested, free, delay, instructions, cycles) < 0:
            raise ValueError(f"negative meter value for {case}")
        if min(waves, callers, reply, ns) <= 0 or n != waves or ops != callers * waves:
            raise ValueError(f"counts differ for {case}")
        if not 0 < p50 <= p99 <= peak:
            raise ValueError(f"incorrect latency ranks for {case}")
        rate = nonnegative(rate, positive=True)
        if instructions:
            if any((alloc, zero, realloc, requested, free)):
                raise ValueError(f"mixed CPU and allocation counters for {case}")
            mode = "cpu"
            metrics = {"instructions_op": instructions / ops, "p50_ns": p50, "p99_ns": p99,
                       "max_ns": peak, "rate_ops_s": rate}
        else:
            if cycles or not any((alloc, zero, realloc, requested, free)):
                raise ValueError(f"missing or invalid counters for {case}")
            mode = "alloc"
            metrics = {"alloc_op": (alloc + zero) / ops, "realloc_op": realloc / ops,
                       "bytes_op": requested / ops}
        # The integer suffix represents caller count on the two fan-out
        # workloads. MGET carries its key count in the case name instead.
        operation = case.removesuffix(f"_{callers}") if case.startswith(("get_", "evalsha_")) else case
        yield (mode, delay, operation, callers, reply, waves), driver, metrics
        pending = None
    if pending is not None:
        raise ValueError(f"incomplete meter pair for {pending[0]}")


def external_pairs(args, writer):
    if args.baseline == args.twin:
        raise ValueError("select distinct clients")
    floor = nonnegative(args.min_ratio or 0)
    if floor and len(args.round) < 3:
        raise ValueError("a throughput gate needs at least three independent paired rounds")
    groups = {}
    for index, paths in enumerate(args.round):
        for path in paths:
            with Path(path).open(encoding="utf-8", newline="") as stream:
                count = 0
                for key, driver, metrics in records(stream):
                    count += 1
                    if driver in (args.baseline, args.twin):
                        add_unique(groups.setdefault(key, {}), (index, driver), metrics)
                if not count:
                    raise ValueError(f"no meter/latency pairs in {path}")
    if not groups or (floor and not any(key[0] == "cpu" for key in groups)):
        raise ValueError("missing selected clients or no uninstrumented throughput")
    writer.writerow(("mode", "delay_ms", "case", "callers", "reply_bytes", "waves", "metric",
                     "pairs", args.baseline, args.twin, "median_ratio", "verdict"))
    peaks = {}
    passed = True
    for key, values in sorted(groups.items()):
        reference = [values[i, args.baseline] for i in range(len(args.round))]
        candidate = [values[i, args.twin] for i in range(len(args.round))]
        for metric in reference[0]:
            old = [r[metric] for r in reference]
            new = [r[metric] for r in candidate]
            ratio = median(b / a for a, b in zip(old, new)) if all(old) else ""
            verdict = "observe"
            if metric == "rate_ops_s":
                mode, delay, operation, size, reply, waves = key
                peaks.setdefault((delay, operation, reply, waves), []).append(
                    (size, median(old), median(new)))
                if floor:
                    verdict = "pass" if ratio >= floor else "fail"
                    passed &= verdict != "fail"
            writer.writerow((*key, metric, len(old), median(old), median(new), ratio, verdict))
    for (delay, operation, reply, waves), levels in sorted(peaks.items()):
        old, new = max(levels, key=lambda v: v[1]), max(levels, key=lambda v: v[2])
        writer.writerow(("cpu", delay, operation, f"peak@{old[0]}/{new[0]}", reply, waves,
                         "rate_ops_s", len(args.round), old[1], new[2], new[2] / old[1], "observe"))
    return passed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(required=True)
    client = sub.add_parser("duplex", help="compare actual batchers on the same duplex")
    client.add_argument("paths", nargs="+")
    client.set_defaults(run=duplex)
    history = sub.add_parser("saved", help="compare two sets of redis-budgets measurements")
    history.add_argument("--before", nargs="+", required=True)
    history.add_argument("--after", nargs="+", required=True)
    history.set_defaults(run=saved)
    external = sub.add_parser("throughput", help="compare independently recorded throughput by load")
    external.add_argument("paths", nargs="+")
    external.add_argument("--baseline", default="uplink")
    external.add_argument("--twin", default="twin")
    external.add_argument("--by", required=True, help="comma-separated workload columns, excluding load")
    external.add_argument("--load", default="workers")
    external.add_argument("--driver", default="driver")
    external.add_argument("--metric", default="ops_s")
    external.add_argument("--trial", default="round")
    external.add_argument("--min-ratio", type=float, help="require a minimum paired median at every load")
    external.set_defaults(run=throughput)
    raw = sub.add_parser("external", help="read alternating meter and latency records")
    raw.add_argument("--baseline", default="au")
    raw.add_argument("--twin", default="twin")
    raw.add_argument("--round", nargs="+", action="append", required=True)
    raw.add_argument("--min-ratio", type=float)
    raw.set_defaults(run=external_pairs)
    args = p.parse_args()
    try:
        return 0 if args.run(args, csv.writer(sys.stdout, lineterminator="\n")) else 2
    except (KeyError, OSError, ValueError, csv.Error) as exc:
        print(f"invalid comparison input {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
