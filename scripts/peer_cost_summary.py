"""Compare alternating connection samples, QUIC event layouts or three peer revisions."""

import itertools
import json
import math
import re
import statistics
import sys


def per_link(one, many):
    """Subtract the matched control before combining samples across runs."""
    extra = many["links"] - 1
    metric = many.get("memory_metric", "footprint")
    unit = "RSS KiB/link" if metric == "rss" else "KiB/link"

    def memory(phase):
        field = f"{phase}_{metric}_kib"
        return (many[field] - one[field]) / extra

    return {
        f"idle {unit}": memory("idle"),
        f"active {unit}": memory("active"),
        "idle CPU us/s/link": (many["idle_cpu_cores"] - one["idle_cpu_cores"]) * 1e6 / extra,
        "active CPU us/echo": many["cpu_us_per_operation"],
        "echoes/s": many["operations_per_second"],
    }


def compare(rows):
    if not rows or len(rows) % 4:
        raise ValueError("expected complete four-process pairs")
    # The original untagged format always used macOS physical footprint.
    metrics = {row.get("memory_metric", "footprint") for row in rows}
    if metrics not in ({"footprint"}, {"rss"}):
        raise ValueError("expected one common memory metric (rss or footprint)")
    if len({(row.get("tokio_worker_threads_env"), row.get("idle_seconds")) for row in rows}) != 1:
        raise ValueError("mismatched worker settings or idle durations")
    for row in rows:
        if row.get("passed", True) is not True:
            raise ValueError("failed binary in paired costs")
        if any(type(row[k]) is not int or row[k] <= 0 for k in ("links", "operations")):
            raise ValueError("expected positive integer links and operations")
        if row["operations_per_second"] <= 0 or row["cpu_us_per_operation"] < 0:
            raise ValueError("invalid throughput or CPU cost")
    before, after = rows[0]["binary"], rows[2]["binary"]
    links = rows[1]["links"]
    if before == after or links < 2:
        raise ValueError("expected two different binaries and a multi-link workload")
    workloads = [(r["links"], r["operations"]) for r in rows[:2]]
    if workloads[0][0] != 1 or any(n % count for count, n in workloads):
        raise ValueError("expected a one-link control and whole rounds")
    pairs = []
    for i in range(0, len(rows), 4):
        group = rows[i:i + 4]
        if i % 8:
            group = group[2:] + group[:2]
        if ([r["binary"] for r in group] != [before, before, after, after]
                or [(r["links"], r["operations"]) for r in group] != workloads * 2):
            raise ValueError(f"mismatched workload or binary order at pair {i // 4 + 1}")
        pair = per_link(*group[:2]), per_link(*group[2:])
        if not all(math.isfinite(v) for side in pair for v in side.values()):
            raise ValueError("non-finite sample")
        pairs.append(pair)
    return pairs


def report(pairs, names=("control", "candidate")):
    print(f"Pairs: {len(pairs)}. {names[0].capitalize()} and {names[1]} in first appearance order.",
          file=sys.stderr)
    print(f"metric,{names[0]} median,{names[1]} median,median paired change,lower,equal,higher")
    for key in pairs[0][0]:
        values = [(a[key], b[key]) for a, b in pairs]
        a, b = zip(*values)
        # Subtracting an idle baseline can produce zero or negative readings.
        # A relative change would be misleading in that case.
        change = "n/a"
        if min(a) > 0 and min(b) > 0:
            change = f"{statistics.median((y / x - 1) * 100 for x, y in values):+.2f}%"
        lower = sum(y < x for x, y in values)
        higher = sum(y > x for x, y in values)
        print(f"{key},{statistics.median(a):.3f},{statistics.median(b):.3f},"
              f"{change},{lower},{len(values) - lower - higher},{higher}")


def revision_metrics(row, *, layout="default"):
    """Validate one complete peer capacity window and its per-pair denominators."""
    counts = row["completed_per_second"]
    if (row["test"] != "sustained_peer_capacity" or row["layout"] != layout
            or row["links"] != 20_000 or row["unique_links"] != row["links"]
            or row["seconds"] != 60 or row["offered_rps"] != 12_000
            or len(counts) != 60 or any(type(n) is not int or n < 10_000 for n in counts)
            or row["minimum_rps"] != min(counts) or sum(counts) != row["operations"]
            or any(type(row[k]) is not int or row[k] < 0
                   for k in ("issued", "unsent", "answered_after_window", "operations", "errors"))
            or row["issued"] + row["unsent"] != 720_000
            or row["operations"] + row["answered_after_window"] != row["issued"]
            or row["errors"] != 0):
        raise ValueError("inconsistent peer capacity or missing replies")
    latency = row["latency_us"]
    if not 0 <= latency["p50"] <= latency["p95"] <= latency["p99"] <= latency["max"]:
        raise ValueError("invalid latency percentiles")
    rate = row["operations"] / row["seconds"]
    costs = {"operations_per_second": rate,
             "cpu_us_per_operation": row["active_cpu_cores"] * 1e6 / rate}
    for phase in ("idle", "active"):
        if type(row[f"{phase}_samples"]) is not int or row[f"{phase}_samples"] < 3:
            raise ValueError("insufficient process samples")
        costs[f"{phase}_rss_kib_per_pair"] = row[f"{phase}_rss_kib"] / row["links"]
        costs[f"{phase}_cpu_us_per_pair_second"] = row[f"{phase}_cpu_cores"] * 1e6 / row["links"]
    if any(not math.isclose(row[key], expected) for key, expected in costs.items()):
        raise ValueError("inconsistent reported costs")
    metrics = dict(setup_seconds=row["setup_seconds"], **costs, p50_us=latency["p50"],
                   p99_us=latency["p99"], minimum_rps=row["minimum_rps"])
    if not all(math.isfinite(v) and v >= 0 for v in (*metrics.values(), latency["max"])):
        raise ValueError("non-finite or negative metric")
    return metrics


def report_events(rows):
    """Match four alternating pairs by layout, executable and workload."""
    if len(rows) != 8 or any(not isinstance(r, dict) or r.get("incomplete")
                             or r.get("passed") is not True for r in rows):
        raise ValueError("expected eight passing event windows")
    layouts = ("default", "compact")
    hashes = [r.get("sha256") for r in rows[:2]]
    if (not all(isinstance(h, str) and re.fullmatch("[0-9a-f]{64}", h) for h in hashes)
            or hashes[0] == hashes[1]):
        raise ValueError("expected distinct default and compact binary digests")
    pairs = []
    for pair in range(1, 5):
        group = rows[2 * (pair - 1):2 * pair]
        if pair % 2 == 0:
            group.reverse()
        for row, digest in zip(group, hashes):
            if (type(row.get("pair")) is not int or row["pair"] != pair
                    or row.get("sha256") != digest):
                raise ValueError(f"mismatched pair or build in pair {pair}")
        pairs.append(tuple(revision_metrics(row, layout=layout) for row, layout in zip(group, layouts)))
    report(pairs, layouts)


def saturation_metrics(row):
    """Validate one uncapped peer run on the fixed 256-link workload."""
    if (row["test"] != "connection_cost" or row["layout"] != "default"
            or row["links"] != 256 or row["operations"] != 128_000
            or row["idle_seconds"] != 6 or row["memory_metric"] != "rss"
            or not math.isfinite(row["seconds"]) or row["seconds"] <= 0):
        raise ValueError("inconsistent saturation workload")
    rate = row["operations"] / row["seconds"]
    costs = {"operations_per_second": rate,
             "cpu_us_per_operation": row["active_cpu_cores"] * 1e6 / rate}
    if any(not math.isclose(row[key], expected) for key, expected in costs.items()):
        raise ValueError("inconsistent saturation rate or CPU cost")
    for phase in ("idle", "active"):
        if row[f"{phase}_samples"] < 3:
            raise ValueError("insufficient process samples")
        costs[f"{phase}_rss_kib"] = row[f"{phase}_rss_kib"]
        costs[f"{phase}_cpu_cores"] = row[f"{phase}_cpu_cores"]
    if not all(math.isfinite(v) and v >= 0 for v in costs.values()):
        raise ValueError("non-finite or negative saturation metric")
    return costs


def report_revisions(rows, metrics=revision_metrics):
    """Pair a candidate with both controls within each run order."""
    if len(rows) != 18 or any(not isinstance(r, dict) or r.get("incomplete")
                              or r.get("passed") is not True for r in rows):
        raise ValueError("expected 18 passing windows")
    revisions = [r["revision"] for r in rows[:3]]
    hashes = [r["sha256"] for r in rows[:3]]
    for values, size in ((revisions, 40), (hashes, 64)):
        if len(set(values)) != 3 or not all(re.fullmatch(f"[0-9a-f]{{{size}}}", v) for v in values):
            raise ValueError("expected three distinct revisions and binary digests")
    columns = [[], [], []]
    for order, sequence in enumerate(itertools.permutations(range(3)), 1):
        for position, index in enumerate(sequence, 1):
            row = rows[3 * (order - 1) + position - 1]
            if (row["order"], row["position"], row["revision"], row["sha256"]) != (
                    order, position, revisions[index], hashes[index]):
                raise ValueError(f"mismatched order or build in group {order}, position {position}")
            columns[index].append(metrics(row))
    names = [rev[:9] for rev in revisions]
    print("metric", *names, f"vs {names[0]}", f"vs {names[1]}", sep=",")
    for key in columns[0][0]:
        values = [[r[key] for r in column] for column in columns]
        changes = []
        for control in values[:2]:
            if min(control) <= 0:
                changes.append("n/a")
            else:
                ratios = [100 * (b / a - 1) for a, b in zip(control, values[2])]
                changes.append(f"{statistics.median(ratios):+.2f}%")
        print(key, *(f"{statistics.median(v):.3f}" for v in values), *changes, sep=",")


if __name__ == "__main__":
    try:
        rows = [json.loads(line) for line in sys.stdin]
        if sys.argv[1:] == ["--revisions"]:
            report_revisions(rows)
        elif sys.argv[1:] == ["--events"]:
            report_events(rows)
        elif sys.argv[1:] == ["--saturation"]:
            report_revisions(rows, saturation_metrics)
        elif not sys.argv[1:]:
            report(compare(rows))
        else:
            sys.exit("usage: peer_cost_summary.py [--events | --revisions | --saturation] < samples.jsonl")
    except (KeyError, TypeError, ValueError, OverflowError) as error:
        sys.exit(f"Invalid paired input: {error}")
