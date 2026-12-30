#!/usr/bin/env python3
"""Draft mixed-load limits from a complete calibration campaign, without approving them."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
import runpy
from statistics import median
import sys

report = runpy.run_path(str(Path(__file__).with_name("mesh-mixed-report.py")))
ReportError = report["ReportError"]


def allowance(values, metric, floor, ceiling):
    if any(type(value) not in (float, int) or not math.isfinite(value) or value <= 0
           for value in values):
        raise ReportError(f"expected positive finite baseline {metric}")
    middle = median(values)
    deviation = median(abs(value - middle) for value in values)
    percent = 5 * math.ceil(300 * deviation / middle / 5)
    percent = min(ceiling, max(floor, percent))
    basis = f"baseline {metric} median {middle:.5f}, MAD {deviation:.5f}, tolerance {percent}%"
    return percent, basis


def profile_limits(repeats):
    limits = {}
    reasons = []
    if "call" in repeats[0]:
        percent, basis = allowance([item["call"]["p99_ms"] for item in repeats],
                                   "p99_ms", 10, 25)
        limits["max_p99_regression_percent"] = percent
        reasons.append(basis)
    if "bulk" in repeats[0]:
        percent, basis = allowance([item["bulk"]["bytes_per_second"] for item in repeats],
                                   "bytes_per_second", 5, 20)
        limits["min_bulk_throughput_ratio"] = (100 - percent) / 100
        reasons.append(basis)
    if not reasons:
        raise ReportError("calibration contains no measurable load")
    return {**limits, "basis": ". ".join(reasons) + "."}


def draft(campaign, validator):
    checked = report["validate_campaign"](campaign, validator)
    settings = checked["settings"]
    digest = report["sha256"](report["canonical"](settings).encode())
    if digest != checked["log"]["configuration_sha256"]:
        raise ReportError("calibration configuration digest does not match the settings")
    if settings["rounds"] < 4 or settings["rounds"] % 2:
        raise ReportError("use at least four evenly counterbalanced repeats")
    if checked["log"].get("threshold_policy") is not None:
        raise ReportError("cannot refit limits from an evaluated holdout")
    baseline = checked["rows_by_side"]["baseline"]
    limits = {}
    for mode in settings["modes"]:
        for profile in settings["profiles"]:
            rows = [baseline[mode, profile, repeat]["validated"]
                    for repeat in range(1, settings["rounds"] + 1)]
            limits[f"{mode}/{profile}"] = profile_limits(rows)
    return {
        "schema_version": 1, "status": "draft", "reviewed_by": None, "reviewed_at": None,
        "configuration_sha256": digest, "baseline_revision": settings["baseline_revision"],
        "candidate_revision": settings["candidate_revision"], "limits": limits,
        "basis": (
            f'{settings["rounds"]} counterbalanced unpartitioned trials per workload. '
            'Three relative median absolute deviations rounded up to 5 percentage points. '
            'Bound p99 increases to 10–25% and bulk losses to 5–20%. '
            'Every fresh pair must pass. Calibration baseline SHA-256 '
            + campaign["input_sha256"]["baseline_jsonl"]
        ),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--calibration", type=Path, required=True, help="calibration .outpath")
    parser.add_argument("--draft", type=Path, required=True, help="new unapproved policy JSON")
    args = parser.parse_args()
    try:
        campaign = report["load_campaign"](args.calibration, "calibration")
        validator, _, _ = report["load_validator"]()
        policy = draft(campaign, validator)
        report["write_new_file"](args.draft, report["output_bytes"](policy))
    except (OSError, ValueError, ReportError) as error:
        sys.exit(f"mesh-mixed-calibration: {error}")


if __name__ == "__main__":
    main()
