#!/usr/bin/env python3
"""Calculate matched medians and the range of individual paired ratios from the comparison CSV."""
import argparse
from collections import defaultdict
import csv
import math
from statistics import median
import sys

KEYS = ("experiment", "queue", "streams", "payload", "rounds", "allocation_rounds",
        "round_rate", "small_streams", "large_rate", "device_rtt_ms", "pause_after")
MEASURES = ["rps", "MiB_s", "p50", "p95", "p99", "p100", "small_rps", "large_rps",
            "small_p50", "large_p50", "small_p99", "large_p99", "max_delay_lag_ms",
            "max_round_lag_ms", "seconds", "load1"]
for role in ("both", "relay", "exit"):
    for metric in ("idle_rss", "open_rss", "peak_rss", "peak_physical", "lifetime_max_physical",
                   "idle_live_bytes", "open_live_bytes", "paused_live_bytes", "drained_live_bytes",
                   "closed_live_bytes", "retained", "paused_growth", "growth_since_idle",
                   "calls_per_op", "requested_per_op"):
        MEASURES.append(role + "_" + metric)


def matched(rows):
    """Pair within a workload, then take medians over the same trials for each metric."""
    groups = defaultdict(lambda: defaultdict(dict))
    seen = set()
    for row in rows:
        key = tuple(row[k] for k in KEYS)
        pair = int(row["pair"])
        version = row["build"]
        if version not in {"start", "revised"} or pair < 1 or (key, pair, version) in seen:
            raise ValueError("invalid build, pair or duplicate sample")
        seen.add((key, pair, version))
        if row["checked"] != "True" or row["status"] != "ok":
            continue
        row = row.copy()
        for process in ("both", "relay", "exit"):
            for result, end, start in (("paused_growth", "paused", "open"),
                                       ("growth_since_idle", "drained", "idle")):
                a, b = [row.get(f"{process}_{tag}_live_bytes") for tag in (end, start)]
                if a and b:
                    row[f"{process}_{result}"] = int(a) - int(b)
        groups[key][pair][version] = row
    for key, group in sorted(groups.items()):
        valid = [(i, pair["start"], pair["revised"]) for i, pair in sorted(group.items())
                 if len(pair) == 2]
        for _, a, b in valid:
            rounds = int(a["rounds"] or 0) or int(a["allocation_rounds"] or 0)
            if rounds:
                n = rounds * int(a["streams"])
                if not int(a["completed"]) == int(b["completed"]) == n:
                    raise ValueError("unequal fixed work")
            if a["large_rate"] and a["large_count"] != b["large_count"]:
                raise ValueError("unequal paced work")
        for m in MEASURES:
            pairs = [(i, float(a[m]), float(b[m])) for i, a, b in valid
                     if a.get(m) not in (None, "") and b.get(m) not in (None, "")]
            if not pairs:
                continue
            ids, before, after = zip(*pairs)
            if not all(map(math.isfinite, before + after)):
                raise ValueError(f"non-finite measurement for {m}")
            x, y = median(before), median(after)
            ratios = [new / old for i, old, new in pairs if old > 0]
            change = 100 * (y / x - 1) if x > 0 else ""
            yield (*key, m, len(ids), " ".join(map(str, ids)), x, y, change,
                   min(ratios, default=""), median(ratios) if ratios else "", max(ratios, default=""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", help="samples.csv from one echo-compare.py invocation")
    args = parser.parse_args()
    with open(args.samples, newline="") as source:
        results = list(matched(csv.DictReader(source)))
        if not results:
            parser.error("no checked, successful pairs with shared measurements")
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow((*KEYS, "metric", "pair_count", "pair_ids", "start", "revised",
                         "change_pct", "min_ratio", "median_ratio", "max_ratio"))
        writer.writerows(results)


if __name__ == "__main__":
    main()
