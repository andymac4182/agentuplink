"""Compare two alternating peer-connection-cost.py binaries from JSON lines."""

import json
import math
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


def report(pairs):
    print(f"Pairs: {len(pairs)}. Control and candidate in first appearance order.", file=sys.stderr)
    print("metric,control median,candidate median,median paired change,lower,equal,higher")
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


if __name__ == "__main__":
    try:
        report(compare([json.loads(line) for line in sys.stdin]))
    except (KeyError, TypeError, ValueError) as error:
        sys.exit(f"Invalid paired input: {error}")
