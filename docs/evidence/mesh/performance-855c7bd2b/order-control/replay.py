"""Replay the cache order diagnostic using the release gate's record checks.

Run from the repository root with the original performance directory and
the directory of block artifacts. Does not change a release decision.
"""

import argparse
from collections import Counter, defaultdict
from datetime import datetime
import gzip
import hashlib
import json
from pathlib import Path
import runpy
from statistics import median


SIDES = ("baseline", "candidate")
BLOCKS = (SIDES, SIDES[::-1], SIDES[::-1], SIDES)
GATE = runpy.run_path("scripts/mesh-performance-gate.py")
need = GATE["need"]


def checked_order(path):
    order = path.read_text(encoding="ascii").splitlines()
    expected = [(str(i), side) for i, pair in enumerate(BLOCKS, 1) for side in pair]
    starts = []
    actual = []
    for row in order:
        block, side, timestamp = row.split()
        actual.append((block, side))
        starts.append(datetime.strptime(timestamp, "%Y-%m-%dT%H:%M:%SZ"))
    need(actual == expected, "missing or reordered block")
    need(starts == sorted(set(starts)), "block starts must increase")


def cache_context(source):
    context = source["context"]
    return {
        **context,
        "workload_cases": {"integrated_cache": context["workload_cases"]["integrated_cache"]},
        "workload_scope": ["integrated_cache"],
        "topology": "Redis on a dedicated loopback server",
        "recorded_from": "cache_coordination_load all, two repeats per block",
        "connection_limits": {"redis": context["connection_limits"]["redis"]},
        "queue_limits": {"redis_per_connection": context["queue_limits"]["redis_per_connection"]},
    }


def summarize(records, field):
    values = {key: item[field] for key, item in records.items()}
    need(len(values) == 16 and min(values.values()) > 0, f"incomplete or empty {field}")
    by_first = defaultdict(list)
    ratios = []
    for block, pair in enumerate(BLOCKS, 1):
        for repeat in (0, 1):
            ratio = values[block, "candidate", repeat] / values[block, "baseline", repeat]
            by_first[pair[0]].append(ratio)
            ratios.append(ratio)
    return {
        "ratios": ratios,
        "median_paired_ratio": median(ratios),
        **{f"{side}_first": median(by_first[side]) for side in SIDES},
        **{
            f"{side}_median": median(value for (_, current, _), value in values.items() if current == side)
            for side in SIDES
        },
    }


def replay(original, path, *, same_candidate=False):
    campaign = json.loads((original / "comparison.json").read_bytes())
    checked_order(path / "order")
    data = defaultdict(dict)
    verified = Counter()
    digests = {}
    conditions = {}
    # In the A/A control, side labels name schedule positions only.
    # Always validate the raw, unmodified revision in each measurement.
    sources = {side: "candidate" if same_candidate else side for side in SIDES}
    revisions = {side: campaign[f"{source}_commit"] for side, source in sources.items()}
    purpose = "Order sensitivity diagnostic only"
    if same_candidate:
        need(revisions["candidate"] == "855c7bd2bec0e8aa837eb3be72c53a89bae8f669",
             "unexpected A/A candidate")
        purpose = "Same candidate in both positions, schedule diagnostic only"
    for block, sides in enumerate(BLOCKS, 1):
        indexed = {}
        for side in sides:
            name = f"{block}-{side}.jsonl"
            raw = path / name
            contents = raw.read_bytes() if raw.exists() else gzip.decompress((path / f"{name}.gz").read_bytes())
            digests[name] = hashlib.sha256(contents).hexdigest()
            rows = [json.loads(line) for line in contents.splitlines()]
            summaries = [r for r in rows if r.get("record_type") == "matched_comparison"]
            need(len(rows) == 20 and len(summaries) == 4, f"{name}: incomplete workload")
            need(all(s["repeat_count"] == 2 for s in summaries), f"{name}: wrong repeat count")
            source = {
                "context": cache_context(campaign["sources"]["349"][sources[side]]),
                "rows": rows,
                "sha256": digests[name],
            }
            obs, problems = GATE["direct_measurement_observations"](
                "349", side, source, revisions[side], campaign["machine_profiles"][sources[side]]
            )
            need(len(obs) == 16 and not problems, f"{name}: invalid measurements {problems}")
            need({s["match_id"] for s in summaries} == {r["match_id"] for r in obs},
                 f"{name}: workload summaries disagree")
            indexed[side] = obs
            for row in obs:
                counts = row["counts"]
                need(row["repeat"] in (0, 1), f"{name}: invalid repeat")
                need(not any(counts[k] for k in ("errors", "failed", "timeouts", "rejections", "refusals")),
                     f"{name}: unsuccessful operation")
                need(counts["verified"] == counts["completed"] == counts["offered"] > 0,
                     f"{name}: incomplete verification")
                verified[side] += counts["verified"]
                case = row["case_key"]
                need(conditions.setdefault(case, row["profile"]) == row["profile"],
                     f"{name}: workload changed between blocks")
                data[case][block, side, row["repeat"]] = row["values"]
        GATE["compare_observation_profiles"](indexed["baseline"], indexed["candidate"], "349")

    need(len(data) == 8, "expected eight workload variants")
    return {
        "schema": 1,
        "purpose": purpose,
        "revisions": revisions,
        "raw_sha256": digests,
        "verified": verified,
        "cases": {
            case: {field: summarize(records, field) for field in ("p99_ns", "operations_per_second")}
            for case, records in data.items()
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("path", type=Path)
    parser.add_argument("--same-candidate", action="store_true",
                        help="require the published candidate revision in both roles")
    args = parser.parse_args()
    result = replay(args.original, args.path, same_candidate=args.same_candidate)
    print(json.dumps(result, sort_keys=True, indent=2, allow_nan=False))
