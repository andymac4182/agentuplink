#!/usr/bin/env python3
"""Validate and publish sanitized reports from matched mixed-load trials.

This is an offline consumer of the JSONL and stdout artifacts written by
mesh-mixed-load.py. It reuses that runner's native-row validation, summaries,
and frozen-threshold comparison instead of defining a second gate.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import statistics
import sys
from types import ModuleType
from typing import Any


VALIDATOR = Path(__file__).with_name("mesh-mixed-load.py")
SIDES = ("baseline", "candidate")
SIDE_ISOLATION = {"baseline": 0, "candidate": 1}
WORKLOAD_FIELDS = (
    "call_c",
    "call_in",
    "call_out",
    "bulk_k",
    "bulk_bytes",
    "pause_ms",
    "warm_ms",
    "duration_s",
    "min_samples",
    "streams",
    "rpc_slots",
    "bulk_slots",
    "workers",
    "seed",
)
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


class ReportError(ValueError):
    """The supplied artifacts do not form a trustworthy matched comparison."""


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_object(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ReportError(f"{label} must be a JSON object")
    return value


def require_integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ReportError(f"{label} must be an integer >= {minimum}")
    return value


def require_text(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReportError(f"{label} must be non-empty text")
    return value


def read_regular_file(path: Path, label: str) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise ReportError(f"{label} must be a regular non-symlink file")
    try:
        return path.read_bytes()
    except OSError as error:
        raise ReportError(f"cannot read {label}") from error


def load_json(data: bytes, label: str) -> dict[str, Any]:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as error:
        raise ReportError(f"{label} is not valid UTF-8 JSON") from error
    return require_object(value, label)


def read_outpath(path: Path, label: str) -> tuple[Path, bytes]:
    raw = read_regular_file(path, f"{label} outpath")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise ReportError(f"{label} outpath is not UTF-8") from error
    if len(lines) != 1 or not lines[0].strip():
        raise ReportError(f"{label} outpath must name exactly one output directory")
    directory = Path(lines[0].strip())
    if not directory.is_absolute():
        directory = path.parent / directory
    if directory.is_symlink() or not directory.is_dir():
        raise ReportError(f"{label} output directory is missing or is a symlink")
    return directory.resolve(), raw


def load_jsonl(path: Path, label: str) -> tuple[list[dict[str, Any]], bytes]:
    raw = read_regular_file(path, f"{label} JSONL")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as error:
        raise ReportError(f"{label} JSONL is not UTF-8") from error
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise ReportError(f"{label} JSONL line {line_number} is invalid JSON") from error
        rows.append(require_object(row, f"{label} JSONL line {line_number}"))
    if not rows:
        raise ReportError(f"{label} JSONL contains no rows")
    return rows, raw


def load_campaign(outpath: Path, label: str) -> dict[str, Any]:
    directory, outpath_bytes = read_outpath(outpath, label)
    artifact_paths = {side: directory / f"{side}.jsonl" for side in SIDES}
    rows_by_side: dict[str, list[dict[str, Any]]] = {}
    artifact_hashes: dict[str, str] = {}
    protected_paths = {outpath.resolve()}
    for side, artifact in artifact_paths.items():
        rows, raw = load_jsonl(artifact, f"{label} {side}")
        rows_by_side[side] = rows
        artifact_hashes[side] = sha256(raw)
        protected_paths.add(artifact.resolve())

    log_path = outpath.with_suffix(".log")
    log_bytes = read_regular_file(log_path, f"{label} log")
    log = load_json(log_bytes, f"{label} log")
    logged_artifacts = require_object(log.get("artifacts"), f"{label} log artifacts")
    for side, artifact in artifact_paths.items():
        logged_path = require_text(logged_artifacts.get(side), f"{label} log {side} artifact")
        logged = Path(logged_path)
        if not logged.is_absolute():
            logged = log_path.parent / logged
        if logged.resolve() != artifact.resolve():
            raise ReportError(f"{label} log does not name the supplied {side} JSONL")

    protected_paths.add(log_path.resolve())
    return {
        "label": label,
        "rows_by_side": rows_by_side,
        "log": log,
        "input_sha256": {
            "baseline_jsonl": artifact_hashes["baseline"],
            "candidate_jsonl": artifact_hashes["candidate"],
            "run_log": sha256(log_bytes),
        },
        "protected_paths": protected_paths,
        "outpath_sha256": sha256(outpath_bytes),
    }


def load_validator() -> tuple[ModuleType, str, str]:
    # Hash the actual bytes we execute. A source archive or a shallow checkout
    # is sufficient, even when the experiment predates a rebase.
    source = read_regular_file(VALIDATOR, "mixed-load validator")
    module = ModuleType("mesh_mixed_load_validator")
    module.__file__ = str(VALIDATOR)
    try:
        exec(compile(source, module.__file__, "exec"), module.__dict__)
    except (SyntaxError, TypeError, ValueError) as error:
        raise ReportError("validator source cannot be loaded") from error
    required = (
        "compare_thresholds",
        "counterbalanced_order",
        "inspect_native_row",
        "load_threshold_policy",
        "match_id",
        "phase_parts",
        "summarize",
    )
    if any(not callable(getattr(module, name, None)) for name in required):
        raise ReportError("validator source is missing required mixed-load functions")
    return module, "scripts/" + VALIDATOR.name, sha256(source)


def campaign_settings(campaign: dict[str, Any]) -> dict[str, Any]:
    label = campaign["label"]
    log = campaign["log"]
    if log.get("schema_version") != 1:
        raise ReportError(f"{label} log schema_version must be 1")
    settings = require_object(log.get("experiment_settings"), f"{label} experiment_settings")
    modes = settings.get("modes")
    profiles = settings.get("profiles")
    if (not isinstance(modes, list) or not modes or
            not all(isinstance(mode, str) and mode for mode in modes) or
            len(modes) != len(set(modes))):
        raise ReportError(f"{label} modes must be unique non-empty strings")
    if (not isinstance(profiles, list) or not profiles or
            not all(isinstance(profile, str) and profile for profile in profiles) or
            len(profiles) != len(set(profiles))):
        raise ReportError(f"{label} profiles must be unique non-empty strings")
    require_integer(settings.get("rounds"), f"{label} rounds", minimum=1)
    digest = log.get("configuration_sha256")
    if not isinstance(digest, str) or SHA256_RE.fullmatch(digest) is None:
        raise ReportError(f"{label} configuration_sha256 must be a full SHA-256 digest")
    binary_hashes = require_object(settings.get("binary_sha256"), f"{label} binary_sha256")
    if set(binary_hashes) != set(SIDES):
        raise ReportError(f"{label} binary_sha256 must name baseline and candidate")
    for side in SIDES:
        if not isinstance(binary_hashes[side], str) or SHA256_RE.fullmatch(binary_hashes[side]) is None:
            raise ReportError(f"{label} {side} binary SHA-256 is invalid")
        revision = settings.get(f"{side}_revision")
        if not isinstance(revision, str) or COMMIT_RE.fullmatch(revision) is None:
            raise ReportError(f"{label} {side} revision must be a full immutable commit")
    if settings.get("peer_measure") is True:
        if (settings.get("link") != "loopback" or set(modes) != {"h2", "h3"} or
                settings.get("baseline_revision") != settings.get("candidate_revision") or
                binary_hashes["baseline"] != binary_hashes["candidate"]):
            raise ReportError(f"{label} peer-measure campaign is not same-revision H2/H3 loopback")
        for field in ("queue_slots", "conn_window"):
            require_integer(settings.get(field), f"{label} peer-measure {field}", minimum=1)
        if settings["queue_slots"] > 65_536:
            raise ReportError(f"{label} peer-measure queue_slots exceeds its native bound")
        if not 256 * 1024 <= settings["conn_window"] <= 8 * 1024 * 1024:
            raise ReportError(f"{label} peer-measure conn_window exceeds its native bound")
    elif "peer_measure" in settings and settings["peer_measure"] is not False:
        raise ReportError(f"{label} peer_measure must be a boolean")
    return settings


def expected_workload_settings(settings: dict[str, Any], label: str) -> dict[str, Any]:
    fields = list(WORKLOAD_FIELDS)
    if settings.get("peer_measure") is True:
        fields.extend(("queue_slots", "conn_window", "toolchain"))
    missing = [field for field in fields if field not in settings]
    if missing:
        raise ReportError(f"{label} settings are missing workload fields")
    return {field: settings[field] for field in fields}


def validate_campaign(campaign: dict[str, Any], validator: ModuleType) -> dict[str, Any]:
    label = campaign["label"]
    log = campaign["log"]
    experiment = campaign_settings(campaign)
    modes = experiment["modes"]
    profiles = experiment["profiles"]
    rounds = experiment["rounds"]
    workload = expected_workload_settings(experiment, label)
    rows_by_side = campaign["rows_by_side"]
    expected_keys = {
        (mode, profile, repeat)
        for mode in modes
        for profile in profiles
        for repeat in range(1, rounds + 1)
    }
    combined: list[dict[str, Any]] = []
    indexed: dict[str, dict[tuple[str, str, int], dict[str, Any]]] = {
        side: {} for side in SIDES
    }

    for side in SIDES:
        rows = rows_by_side[side]
        if len(rows) != len(expected_keys):
            raise ReportError(f"{label} {side} JSONL has the wrong row count")
        for index, row in enumerate(rows, 1):
            mode = row.get("mode")
            profile = row.get("profile")
            repeat = row.get("round")
            if mode not in modes or profile not in profiles:
                raise ReportError(f"{label} {side} row {index} has an unexpected mode or profile")
            require_integer(repeat, f"{label} {side} row {index} round", minimum=1)
            key = (mode, profile, repeat)
            if key not in expected_keys or key in indexed[side]:
                raise ReportError(f"{label} {side} rows are duplicated or outside the requested matrix")
            row_workload = {**workload, "repeat": repeat}
            if (type(row.get("repeat")) is not int or row.get("repeat") != repeat or
                    row.get("variant") != side):
                raise ReportError(f"{label} {side} row {index} has mismatched repeat or variant")
            expected_revision = experiment[f"{side}_revision"]
            if row.get("revision") != expected_revision or row.get("source_commit") != expected_revision:
                raise ReportError(f"{label} {side} row {index} has a different binary revision")
            if row.get("binary_sha256") != experiment["binary_sha256"][side]:
                raise ReportError(f"{label} {side} row {index} has a different binary digest")
            if (type(row.get("isolation")) is not int or
                    row.get("isolation") != SIDE_ISOLATION[side]):
                raise ReportError(f"{label} {side} row {index} used the wrong isolation setting")
            if canonical(row.get("workload_settings")) != canonical(row_workload):
                raise ReportError(f"{label} {side} row {index} used different workload settings")
            overlap = row.get("overlapped_operations")
            if type(overlap) is not int or overlap < 0:
                raise ReportError(f"{label} {side} row {index} overlap count is invalid")

            match = validator.match_id(mode, profile, repeat, row_workload)
            pair_order = validator.counterbalanced_order(repeat)
            if (row.get("match_id") != match or row.get("pair_order") != pair_order or
                    type(row.get("trial_order")) is not int or
                    row.get("trial_order") != pair_order.index(side)):
                raise ReportError(f"{label} {side} row {index} is not the expected counterbalanced match")
            expected_phase = validator.phase_parts(
                profile,
                side=side,
                match_id=match,
                repeat=repeat,
                call_c=workload["call_c"],
                call_in=workload["call_in"],
                call_out=workload["call_out"],
                bulk_k=workload["bulk_k"],
                bulk_bytes=workload["bulk_bytes"],
                pause_ms=workload["pause_ms"],
                warm_ms=workload["warm_ms"],
                duration_s=workload["duration_s"],
                min_samples=workload["min_samples"],
                peer_measure=experiment.get("peer_measure") is True,
            )
            if row.get("phase") != expected_phase:
                raise ReportError(f"{label} {side} row {index} phase differs from its match settings")
            if row.get("runner_source_clean") is not True:
                raise ReportError(f"{label} {side} row {index} runner source was not recorded clean")
            source_revision = row.get("runner_source_commit")
            if not isinstance(source_revision, str) or COMMIT_RE.fullmatch(source_revision) is None:
                raise ReportError(f"{label} {side} row {index} runner source revision is invalid")

            metrics, errors = validator.inspect_native_row(
                row,
                mode=mode,
                profile=profile,
                side=side,
                revision=expected_revision,
                match=match,
                expected_phase=expected_phase,
                settings=row_workload,
            )
            if errors:
                raise ReportError(f"{label} {side} row {index} failed native validation: {errors[0]}")
            row["validated"] = metrics
            indexed[side][key] = row
            combined.append(row)

        if set(indexed[side]) != expected_keys:
            raise ReportError(f"{label} {side} rows do not cover the complete workload matrix")

    for key in sorted(expected_keys):
        baseline = indexed["baseline"][key]
        candidate = indexed["candidate"][key]
        for field in ("match_id", "pair_order"):
            if baseline.get(field) != candidate.get(field):
                raise ReportError(f"{label} has an unmatched baseline/candidate pair")
        if baseline.get("trial_order") == candidate.get("trial_order"):
            raise ReportError(f"{label} pair does not counterbalance its side order")

    summaries = validator.summarize(combined)
    if summaries != log.get("summaries"):
        raise ReportError(f"{label} saved summary differs from the pinned mixed-load validator")
    if log.get("threshold_failures") != [] and label == "calibration":
        raise ReportError("calibration log unexpectedly applied a threshold failure")
    if label == "calibration" and log.get("verdict") != "calibration-only":
        raise ReportError("calibration log is not marked calibration-only")
    if any(summary.get("invalid_rows") != 0 for summary in summaries):
        raise ReportError(f"{label} contains native rows marked invalid")

    runner_sources = sorted({row["runner_source_commit"] for row in combined})
    if len(runner_sources) != 1:
        raise ReportError(f"{label} runner source changed within one campaign")
    return {
        "settings": experiment,
        "log": log,
        "rows": combined,
        "rows_by_side": indexed,
        "summaries": summaries,
        "runner_source_commit": runner_sources[0],
    }


def load_policy(
    path: Path,
    expected_sha256: str,
    holdout: dict[str, Any],
    validator: ModuleType,
) -> tuple[dict[str, Any], bytes]:
    if SHA256_RE.fullmatch(expected_sha256) is None:
        raise ReportError("expected policy SHA-256 must be 64 lowercase hexadecimal characters")
    raw = read_regular_file(path, "threshold policy")
    actual = sha256(raw)
    if actual != expected_sha256:
        raise ReportError("threshold policy SHA-256 differs from the requested frozen policy")
    settings = holdout["settings"]
    try:
        policy = validator.load_threshold_policy(
            path,
            settings["modes"],
            settings["profiles"],
            baseline_revision=settings["baseline_revision"],
            candidate_revision=settings["candidate_revision"],
            configuration_sha256=holdout["configuration_sha256"],
        )
    except (OSError, ValueError) as error:
        raise ReportError(f"pinned mixed-load validator rejected the threshold policy: {error}") from error
    logged = holdout["log"].get("threshold_policy")
    if canonical(policy) != canonical(logged):
        raise ReportError("paired log threshold policy differs from the frozen policy file")
    return policy, raw


def number_summary(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    return {
        "min": min(values),
        "median": statistics.median(values),
        "max": max(values),
    }


def process_resource_summary(rows: list[dict[str, Any]], mode: str, profile: str,
                             side: str) -> dict[str, Any]:
    selected = [row for row in rows if row["mode"] == mode and row["profile"] == profile
                and row["variant"] == side]
    result: dict[str, Any] = {"sample_count": len(selected)}
    for process in ("client", "server"):
        usage = []
        for row in selected:
            process_usage = row.get("process_usage")
            usage.append(process_usage.get(process) if isinstance(process_usage, dict) else None)
        cpu_values = [item.get("cpu_s") for item in usage if isinstance(item, dict)]
        rss_values = [item.get("peak_rss_bytes") for item in usage if isinstance(item, dict)]
        if (len(cpu_values) == len(selected) and
                all(type(value) in (int, float) and math.isfinite(value) and value >= 0
                    for value in cpu_values)):
            result[f"{process}_cpu_s"] = number_summary([float(value) for value in cpu_values])
        else:
            result[f"{process}_cpu_s"] = None
        if (len(rss_values) == len(selected) and
                all(type(value) is int and value > 0 for value in rss_values)):
            result[f"{process}_wait4_peak_rss_bytes"] = max(rss_values)
        else:
            result[f"{process}_wait4_peak_rss_bytes"] = None
    return result


def byte_verification(rows: list[dict[str, Any]]) -> dict[str, Any]:
    result: dict[str, dict[str, int]] = {}
    for row in rows:
        for load in row["loads"]:
            name = load["load"]
            metrics = row["validated"][name]
            totals = result.setdefault(name, {
                "load_records": 0,
                "verified_operations": 0,
                "verified_requests": 0,
                "verified_replies": 0,
                "verified_request_bytes": 0,
                "verified_reply_bytes": 0,
                "useful_bytes": 0,
                "errors": 0,
                "timeouts": 0,
                "refusals": 0,
            })
            totals["load_records"] += 1
            totals["verified_operations"] += int(metrics["done"])
            totals["verified_requests"] += int(load["verified_requests"])
            totals["verified_replies"] += int(load["verified_replies"])
            totals["verified_request_bytes"] += int(load["verified_request_bytes"])
            totals["verified_reply_bytes"] += int(load["verified_reply_bytes"])
            totals["useful_bytes"] += int(metrics["useful_bytes"])
            totals["errors"] += int(load["errors"])
            totals["timeouts"] += int(metrics["timeouts"])
            totals["refusals"] += int(metrics["refusals"])
    return result


def overlap_summary(rows: list[dict[str, Any]]) -> dict[str, Any]:
    mixed = [row for row in rows if row["profile"].startswith("mixed-")]
    overlap_values = [row.get("overlapped_operations") for row in mixed]
    return {
        "mixed_row_count": len(mixed),
        "positive_overlap_row_count": sum(
            type(value) is int and value > 0 for value in overlap_values
        ),
        "min_overlapped_operations": min(overlap_values) if overlap_values else None,
        "total_overlapped_operations": sum(overlap_values) if overlap_values else 0,
        "actual_dials_all_one": all(row.get("actual_dials") == 1 for row in rows),
    }


def failure_key_and_kind(failure: str) -> tuple[tuple[str, str, int] | None, str]:
    head, separator, detail = failure.partition(": ")
    parts = head.split("/")
    if len(parts) != 3 or not parts[2].startswith("repeat="):
        return None, "other"
    try:
        key = (parts[0], parts[1], int(parts[2][len("repeat="):]))
    except ValueError:
        return None, "other"
    if "candidate RPC p99" in detail:
        return key, "latency"
    if "useful bulk throughput ratio" in detail:
        return key, "throughput"
    return key, "other"


def failure_counts(failures: list[str]) -> dict[tuple[str, str], dict[str, int]]:
    counts: dict[tuple[str, str], dict[str, int]] = {}
    for failure in failures:
        key, kind = failure_key_and_kind(failure)
        if key is None:
            raise ReportError("threshold validator returned an unrecognized failure record")
        profile_key = (key[0], key[1])
        group = counts.setdefault(profile_key, {"latency": 0, "throughput": 0, "other": 0})
        group[kind] += 1
    return counts


PROFILE_NOTES = {
    "rpc-only": "RPC-only control, with no bulk transfer present.",
    "bulk-up": "Standalone bulk upload control.",
    "bulk-down": "Standalone bulk download control.",
    "bulk-down-paused": "Standalone download while the reader is paused.",
    "mixed-up": "RPCs run beside bulk uploads.",
    "mixed-down": "RPCs run beside bulk downloads.",
    "mixed-down-paused": "RPCs run beside a download with a paused reader.",
}


def build_profile_report(holdout: dict[str, Any], policy: dict[str, Any],
                         failures: list[str]) -> list[dict[str, Any]]:
    settings = holdout["settings"]
    counts = failure_counts(failures)
    summary_index = {
        (item["mode"], item["profile"], item["variant"]): item
        for item in holdout["summaries"]
    }
    output = []
    for mode in settings["modes"]:
        for profile in settings["profiles"]:
            key = (mode, profile)
            missed = counts.get(key, {"latency": 0, "throughput": 0, "other": 0})
            limits = policy["limits"][f"{mode}/{profile}"]
            applies: list[str] = []
            if "max_p99_regression_percent" in limits:
                applies.append(f"RPC p99 misses {missed['latency']}/{settings['rounds']}")
            if "min_bulk_throughput_ratio" in limits:
                applies.append(f"throughput misses {missed['throughput']}/{settings['rounds']}")
            if missed["other"]:
                applies.append(f"unclassified misses {missed['other']}")
            outcome = "all applicable frozen checks met" if not any(missed.values()) else "; ".join(applies)
            output.append({
                "mode": mode,
                "profile": profile,
                "description": PROFILE_NOTES.get(profile, "Mixed-load workload profile."),
                "baseline": summary_index[(mode, profile, "baseline")],
                "candidate": summary_index[(mode, profile, "candidate")],
                "process_resources": {
                    side: process_resource_summary(holdout["rows"], mode, profile, side)
                    for side in SIDES
                },
                "policy_limits": limits,
                "misses": missed,
                "interpretation": f"{PROFILE_NOTES.get(profile, 'Workload profile.')} {outcome}.",
            })
    return output


def sanitized_trial(row: dict[str, Any], campaign: str) -> dict[str, Any]:
    loads = []
    for load in row["loads"]:
        name = load["load"]
        metrics = row["validated"][name]
        item: dict[str, Any] = {
            "load": name,
            "done": metrics.get("done"),
            "errors": load.get("errors"),
            "refusals": metrics.get("refusals"),
            "timeouts": metrics.get("timeouts"),
            "verified_requests": load.get("verified_requests"),
            "verified_replies": load.get("verified_replies"),
            "verified_request_bytes": load.get("verified_request_bytes"),
            "verified_reply_bytes": load.get("verified_reply_bytes"),
            "useful_bytes": metrics.get("useful_bytes"),
            "bytes_per_second": metrics.get("bytes_per_second"),
            "latency_samples": metrics.get("latency_samples"),
            "p50_ms": metrics.get("p50_ms"),
            "p95_ms": metrics.get("p95_ms"),
            "p99_ms": metrics.get("p99_ms"),
            "peak_charged_bytes": metrics.get("peak_charged_bytes"),
            "peak_queue": metrics.get("peak_queue"),
            "queue_delay_total_ms": metrics.get("queue_delay_total_ms"),
            "queue_delay_max_ms": metrics.get("queue_delay_max_ms"),
        }
        loads.append(item)
    process_usage = {}
    raw_usage = row.get("process_usage")
    if not isinstance(raw_usage, dict):
        raw_usage = {}
    for process in ("client", "server"):
        values = raw_usage.get(process)
        if isinstance(values, dict):
            cpu = values.get("cpu_s")
            if type(cpu) not in (int, float) or not math.isfinite(cpu) or cpu < 0:
                cpu = None
            rss = values.get("peak_rss_bytes")
            if type(rss) is not int or rss <= 0:
                rss = None
            process_usage[process] = {
                "cpu_s": cpu,
                "peak_rss_bytes": rss,
            }
    return {
        "campaign": campaign,
        "mode": row["mode"],
        "profile": row["profile"],
        "repeat": row["round"],
        "variant": row["variant"],
        "isolation": row["isolation"],
        "match_id": row["match_id"],
        "pair_order": row["pair_order"],
        "trial_order": row["trial_order"],
        "actual_dials": row["actual_dials"],
        "overlapped_operations": row["overlapped_operations"],
        "binary_revision": row["revision"],
        "binary_sha256": row["binary_sha256"],
        "runner_source_commit": row["runner_source_commit"],
        "runner_source_clean": row["runner_source_clean"],
        "process_usage": process_usage,
        "loads": loads,
    }


def sanitized_evidence_bytes(campaigns: dict[str, dict[str, Any]]) -> bytes:
    records = []
    for campaign_name in ("calibration", "holdout"):
        for row in campaigns[campaign_name]["rows"]:
            records.append(sanitized_trial(row, campaign_name))
    records.sort(key=lambda row: (row["campaign"], row["mode"], row["profile"],
                                  row["repeat"], row["variant"]))
    lines = b"".join(
        (canonical(record) + "\n").encode("utf-8") for record in records
    )
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, filename="", mode="wb", compresslevel=9, mtime=0) as stream:
        stream.write(lines)
    return output.getvalue()


def report_campaign(campaign: dict[str, Any], validated: dict[str, Any]) -> dict[str, Any]:
    return {
        "row_count": len(validated["rows"]),
        "matched_pair_count": len(validated["rows"]) // 2,
        "invalid_row_count": 0,
        "log_verdict": campaign["log"].get("verdict"),
        "runner_source_commit": validated["runner_source_commit"],
        "configuration_sha256": campaign["log"]["configuration_sha256"],
        "input_sha256": campaign["input_sha256"],
        "byte_verification": byte_verification(validated["rows"]),
        "overlap": overlap_summary(validated["rows"]),
        "summaries": validated["summaries"],
    }


def prepare_report(
    calibration: dict[str, Any],
    holdout: dict[str, Any],
    policy_path: Path,
    expected_policy_sha256: str,
    validator: ModuleType,
    validator_source: str,
    validator_source_sha256: str,
) -> tuple[dict[str, Any], bytes, set[Path]]:
    validated_calibration = validate_campaign(calibration, validator)
    validated_holdout = validate_campaign(holdout, validator)
    if (canonical(validated_calibration["settings"]) !=
            canonical(validated_holdout["settings"])):
        raise ReportError("calibration and holdout experiment settings differ")
    if (calibration["log"]["configuration_sha256"] !=
            holdout["log"]["configuration_sha256"]):
        raise ReportError("calibration and holdout configuration digests differ")

    validated_holdout["configuration_sha256"] = holdout["log"]["configuration_sha256"]
    policy, policy_bytes = load_policy(policy_path, expected_policy_sha256,
                                       validated_holdout, validator)
    failures = validator.compare_thresholds(validated_holdout["rows"], policy)
    if failures != holdout["log"].get("threshold_failures"):
        raise ReportError("paired log threshold failures differ from the pinned validator")
    expected_verdict = "failed" if failures else "passed"
    if holdout["log"].get("verdict") != expected_verdict:
        raise ReportError("paired log verdict differs from the frozen threshold comparison")

    failures_by_kind = {"latency": 0, "throughput": 0, "other": 0}
    for counts in failure_counts(failures).values():
        for kind, count in counts.items():
            failures_by_kind[kind] += count
    if failures_by_kind["other"]:
        raise ReportError("threshold validator returned an unclassified threshold failure")

    settings = validated_holdout["settings"]
    common_config = {
        "link": settings.get("link"),
        "modes": settings["modes"],
        "profiles": settings["profiles"],
        "rounds": settings["rounds"],
        "duration_s": settings.get("duration_s"),
        "warm_ms": settings.get("warm_ms"),
        "call_c": settings.get("call_c"),
        "call_request_bytes": settings.get("call_in"),
        "call_reply_bytes": settings.get("call_out"),
        "bulk_workers": settings.get("workers"),
        "bulk_segments": settings.get("bulk_k"),
        "bulk_segment_bytes": settings.get("bulk_bytes"),
        "paused_reader_ms": settings.get("pause_ms"),
        "streams": settings.get("streams"),
        "rpc_slots": settings.get("rpc_slots"),
        "bulk_slots": settings.get("bulk_slots"),
        "seed": settings.get("seed"),
        "toolchain": settings.get("toolchain"),
    }
    source_revisions = {
        "binary_revisions": {
            "baseline": settings["baseline_revision"],
            "candidate": settings["candidate_revision"],
        },
        "binary_sha256": settings["binary_sha256"],
        "benchmark_runner_commits": {
            "calibration": validated_calibration["runner_source_commit"],
            "holdout": validated_holdout["runner_source_commit"],
        },
        "validator_source": validator_source,
        "validator_source_sha256": validator_source_sha256,
    }
    report: dict[str, Any] = {
        "schema_version": 1,
        "scope": {
            "344": "Isolate short RPCs from bulk cache transfers under load.",
            "361": "Measure small-RPC p99 alongside sustained and stalled bulk transfers.",
        },
        "evidence_class": "diagnostic-local-only",
        "source": source_revisions,
        "configuration": common_config,
        "policy": {
            "sha256": sha256(policy_bytes),
            "baseline_revision": policy["baseline_revision"],
            "candidate_revision": policy["candidate_revision"],
            "configuration_sha256": policy["configuration_sha256"],
            "basis": policy["basis"],
            "limits": policy["limits"],
        },
        "calibration": report_campaign(calibration, validated_calibration),
        "holdout": {
            **report_campaign(holdout, validated_holdout),
            "threshold_failure_count": len(failures),
            "threshold_misses_by_kind": failures_by_kind,
            "threshold_failures": failures,
        },
        "profile_interpretations": build_profile_report(validated_holdout, policy, failures),
    }

    evidence = sanitized_evidence_bytes({
        "calibration": validated_calibration,
        "holdout": validated_holdout,
    })
    report["sanitized_evidence"] = {
        "sha256": sha256(evidence),
        "compressed_bytes": len(evidence),
        "record_count": len(validated_calibration["rows"]) + len(validated_holdout["rows"]),
        "format": "deterministic gzip of sanitized JSONL",
    }
    protected_paths = calibration["protected_paths"] | holdout["protected_paths"]
    protected_paths.add(policy_path.resolve())
    return report, evidence, protected_paths


def output_bytes(value: dict[str, Any]) -> bytes:
    return (canonical(value) + "\n").encode("utf-8")


def write_new_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.path.lexists(path):
        raise ReportError("report outputs must be new files")
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    created = False
    try:
        with temporary.open("xb") as stream:
            created = True
            stream.write(data)
        os.replace(temporary, path)
        created = False
    finally:
        if created:
            temporary.unlink(missing_ok=True)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--calibration", type=Path, required=True,
                        help="calibration .outpath file")
    result.add_argument("--holdout", type=Path, required=True,
                        help="paired holdout .outpath file")
    result.add_argument("--policy", type=Path, required=True,
                        help="frozen reviewed mixed-load threshold JSON")
    result.add_argument("--expected-policy-sha256", required=True,
                        help="reviewed policy digest; the reporter never refits or edits it")
    result.add_argument("--report-json", type=Path, required=True,
                        help="new sanitized report JSON path")
    result.add_argument("--sanitized-evidence", type=Path, required=True,
                        help="new deterministic gzip JSONL evidence path")
    return result


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.report_json.resolve() == args.sanitized_evidence.resolve():
            raise ReportError("report and sanitized evidence outputs must differ")
        calibration = load_campaign(args.calibration, "calibration")
        holdout = load_campaign(args.holdout, "holdout")
        validator, validator_source, validator_digest = load_validator()
        report, evidence, protected_paths = prepare_report(
            calibration,
            holdout,
            args.policy,
            args.expected_policy_sha256,
            validator,
            validator_source,
            validator_digest,
        )
        outputs = {args.report_json.resolve(), args.sanitized_evidence.resolve()}
        if outputs & protected_paths:
            raise ReportError("report outputs must not overwrite supplied evidence or policy")
        if any(os.path.lexists(path) for path in (args.report_json, args.sanitized_evidence)):
            raise ReportError("report outputs must be new files")
        write_new_file(args.sanitized_evidence, evidence)
        write_new_file(args.report_json, output_bytes(report))
        print(json.dumps({
            "report_created": True,
            "report_sha256": sha256(output_bytes(report)),
            "sanitized_evidence_sha256": report["sanitized_evidence"]["sha256"],
            "gate_verdict": report["holdout"]["log_verdict"],
            "threshold_misses": report["holdout"]["threshold_misses_by_kind"],
        }, sort_keys=True, separators=(",", ":")))
        return 0
    except (OSError, ValueError, ReportError) as error:
        print(f"mesh-mixed-report: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
