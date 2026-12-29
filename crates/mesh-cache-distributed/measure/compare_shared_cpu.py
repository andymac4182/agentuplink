#!/usr/bin/env python3
"""Compare matched shared-mesh CPU JSONL runs without cross-profile gates."""

import argparse
import json
import math
from pathlib import Path
import statistics
import sys


EXPECTED_SCENARIOS = {
    "warm_cache_hit_64",
    "warm_cache_hit_16384",
    "peer_body_handoff_64",
    "peer_body_handoff_16384",
    "coordination_read_published_64",
}


def read_run(path: Path, expected_variant: str) -> dict[str, dict]:
    records = {}
    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, 1):
            try:
                record = json.loads(line)
            except json.JSONDecodeError as error:
                raise ValueError(f"{path}:{line_number}: invalid JSON: {error}") from error
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_number}: expected a JSON object")
            if record.get("schema_version") != 1:
                raise ValueError(f"{path}:{line_number}: expected schema_version 1")
            scenario = record.get("scenario")
            if not isinstance(scenario, str) or not scenario:
                raise ValueError(f"{path}:{line_number}: missing scenario")
            if scenario in records:
                raise ValueError(f"{path}:{line_number}: duplicate scenario {scenario}")
            if record.get("verdict") != "passed":
                raise ValueError(f"{path}:{line_number}: {scenario} did not pass")
            load = record.get("load")
            if not isinstance(load, dict):
                raise ValueError(f"{path}:{line_number}: missing load object")
            if (
                not isinstance(record.get("success_count"), int)
                or isinstance(record.get("success_count"), bool)
                or record.get("success_count") != load.get("completed")
            ):
                raise ValueError(f"{path}:{line_number}: {scenario} operation counts disagree")

            environment = record.get("environment")
            evidence = record.get("evidence")
            features = record.get("features")
            fixtures = record.get("fixtures")
            if (
                not isinstance(environment, dict)
                or not isinstance(evidence, dict)
                or not isinstance(features, list)
                or not isinstance(fixtures, list)
            ):
                raise ValueError(f"{path}:{line_number}: missing environment or evidence object")
            if environment.get("variant") != expected_variant:
                raise ValueError(f"{path}:{line_number}: expected variant {expected_variant}")
            if not environment.get("match_id"):
                raise ValueError(f"{path}:{line_number}: missing match_id")
            if evidence.get("cpu_status") != "measured":
                status = evidence.get("cpu_status", "missing")
                reason = evidence.get("cpu_reason", "no reason supplied")
                raise ValueError(f"{path}:{line_number}: {scenario} CPU status is {status}: {reason}")
            if evidence.get("cpu_unit") != "retired_instructions":
                raise ValueError(f"{path}:{line_number}: {scenario} has an unsupported CPU unit")
            if features != ["cpu"]:
                raise ValueError(f"{path}:{line_number}: {scenario} is not a CPU-only run")
            if not all(
                environment.get(name) for name in ("host", "os", "arch", "build_profile")
            ):
                raise ValueError(f"{path}:{line_number}: {scenario} is missing host or profile metadata")
            if not isinstance(record.get("toolchain"), str) or not isinstance(
                record.get("revision"), str
            ):
                raise ValueError(f"{path}:{line_number}: missing compiler or revision metadata")

            try:
                repeat_count = int(evidence["repeat_count"])
                operations_per_repeat = int(evidence["cpu_operations_per_repeat"])
                verified_operations = int(evidence["cpu_verified_operations"])
                sample_count = int(evidence["cpu_sample_count"])
                totals = [int(value) for value in evidence["cpu_total_by_repeat"].split(",")]
                costs = [float(value) for value in evidence[
                    "cpu_cost_per_verified_operation_by_repeat"
                ].split(",")]
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{path}:{line_number}: malformed CPU evidence: {error}") from error
            if (
                repeat_count <= 0
                or operations_per_repeat <= 0
                or verified_operations != operations_per_repeat * repeat_count
                or sample_count != repeat_count
                or len(totals) != repeat_count
                or len(costs) != repeat_count
                or any(total <= 0 for total in totals)
                or any(not math.isfinite(cost) or cost <= 0 for cost in costs)
            ):
                raise ValueError(f"{path}:{line_number}: {scenario} has incomplete CPU samples")
            if record["success_count"] != verified_operations:
                raise ValueError(f"{path}:{line_number}: CPU denominator is not verified work")

            expected_costs = [total / operations_per_repeat for total in totals]
            if any(abs(actual - expected) > 0.000001 for actual, expected in zip(costs, expected_costs)):
                raise ValueError(f"{path}:{line_number}: CPU cost does not match raw repeat totals")
            try:
                reported_range = {
                    name: float(evidence[f"cpu_cost_{name}_per_verified_operation"])
                    for name in ("min", "median", "max")
                }
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{path}:{line_number}: malformed CPU range: {error}") from error
            actual_range = {
                "min": min(costs),
                "median": statistics.median(costs),
                "max": max(costs),
            }
            if any(abs(reported_range[name] - value) > 0.000001 for name, value in actual_range.items()):
                raise ValueError(f"{path}:{line_number}: CPU range does not match repeat samples")
            records[scenario] = {
                "record": record,
                "repeat_count": repeat_count,
                "operations_per_repeat": operations_per_repeat,
                "costs": costs,
            }
    if not records:
        raise ValueError(f"{path} has no scenario records")
    if records.keys() != EXPECTED_SCENARIOS:
        raise ValueError(f"{path} does not contain all five shared mesh scenarios")
    return records


def profile(record: dict) -> tuple:
    evidence = record["evidence"]
    environment = dict(record["environment"])
    environment.pop("variant", None)
    environment.pop("match_id", None)
    return (
        record["seed"],
        record["toolchain"],
        tuple(record["features"]),
        json.dumps(environment, sort_keys=True),
        json.dumps(record["fixtures"], sort_keys=True),
        evidence.get("cpu_counter"),
        evidence.get("cpu_unit"),
        evidence.get("cpu_boundary"),
        evidence.get("cpu_client_included"),
        evidence.get("cpu_fixture_included"),
        evidence.get("cpu_server_included"),
        evidence.get("payload_bytes"),
        evidence.get("warmup_operations"),
        evidence.get("repeat_count"),
        evidence.get("cpu_operations_per_repeat"),
    )


def describe(values: list[float]) -> dict:
    return {
        "count": len(values),
        "minimum": min(values),
        "median": statistics.median(values),
        "maximum": max(values),
    }


def compare(baseline_path: Path, candidate_path: Path) -> list[dict]:
    baseline = read_run(baseline_path, "baseline")
    candidate = read_run(candidate_path, "candidate")
    if baseline.keys() != candidate.keys():
        raise ValueError("baseline and candidate scenario sets differ")

    match_ids = {
        run["record"]["environment"]["match_id"]
        for run in [*baseline.values(), *candidate.values()]
    }
    if len(match_ids) != 1:
        raise ValueError("baseline and candidate match_id values differ")

    output = []
    for scenario in sorted(baseline):
        base = baseline[scenario]
        cand = candidate[scenario]
        base_record = base["record"]
        cand_record = cand["record"]
        if base_record["revision"] == cand_record["revision"]:
            raise ValueError(f"{scenario} baseline and candidate revisions are identical")
        if profile(base_record) != profile(cand_record):
            raise ValueError(f"{scenario} has unlike host, toolchain, fixture, or CPU conditions")
        if base["repeat_count"] != cand["repeat_count"]:
            raise ValueError(f"{scenario} has unlike repeat counts")
        deltas = [right - left for left, right in zip(base["costs"], cand["costs"])]
        percentages = [
            delta / left * 100.0
            for left, delta in zip(base["costs"], deltas)
            if left > 0
        ]
        output.append({
            "schema_version": 1,
            "record_type": "mesh_cpu_cost_comparison",
            "scenario": scenario,
            "match_id": next(iter(match_ids)),
            "unit": base_record["evidence"]["cpu_unit"] + " per verified operation",
            "counter": base_record["evidence"]["cpu_counter"],
            "host": base_record["environment"].get("host"),
            "architecture": base_record["environment"].get("arch"),
            "build_profile": base_record["environment"].get("build_profile"),
            "toolchain": base_record["toolchain"],
            "operations_per_repeat": base["operations_per_repeat"],
            "repeat_count": base["repeat_count"],
            "baseline_revision": base_record["revision"],
            "candidate_revision": cand_record["revision"],
            "baseline": describe(base["costs"]),
            "candidate": describe(cand["costs"]),
            "paired_delta_candidate_minus_baseline": describe(deltas),
            "paired_change_percent": describe(percentages),
        })
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    try:
        records = compare(args.baseline, args.candidate)
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    for record in records:
        print(json.dumps(record, sort_keys=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
