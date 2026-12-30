#!/usr/bin/env python3
"""Run the fixed #373 hedge and authenticated identity fixtures.

Each invocation runs exactly one fixed fixture and writes one schema-1
mesh-qualify record. The child commands and their scenario feature sets are
allow-listed here; this CLI has no shell or free-form command interface.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid


ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
SHA256 = re.compile(r"[0-9a-f]{64}")
TOOLCHAIN = "1.100.1"
DEFAULT_TIMEOUT_MS = 300_000
MAX_TIMEOUT_MS = 3_600_000

CASE_SPECS = {
    "issue-354-fault": {
        "scenario": "paired-hedge-qualification",
        "scenario_features": ["hedge-qualification"],
        "report_filename": "issue-354-hedge.jsonl",
        "scope": "paired-first-byte-and-midstream-hedge",
        "raw_format": "hedge-qualification-jsonl",
        "configuration": {
            "seed": 741,
            "rounds": 4,
            "operations_per_variant": 16,
            "payload_bytes": 4096,
        },
    },
    "issue-358-fault": {
        "scenario": "peer-identity-rotation-both",
        "scenario_features": ["http2", "http3"],
        "report_filename": "issue-358-peer-identity-rotation.jsonl",
        "scope": "two-carrier-peer-identity-rotation",
        "raw_format": "peer-identity-rotation-jsonl",
        "configuration": {"protocols": ["http2", "http3"]},
    },
    "identity-isolation": {
        "scenario": "authenticated-identity-isolation",
        "scenario_features": ["http2", "http3"],
        "report_filename": "identity-isolation.jsonl",
        "scope": "authenticated-peer-identity-isolation",
        "raw_format": "peer-identity-rotation-jsonl",
        "configuration": {"protocols": ["http2", "http3"]},
    },
}

HEDGE_SCENARIOS = {
    "fast-primary-control": {"slow": False},
    "first-byte-stall": {"slow": True},
    "midstream-stall": {"slow": True},
}
IDENTITY_SCENARIOS = {
    "http2": ("peer_identity_rotation_http2", "loopback_tcp"),
    "http3": ("peer_identity_rotation_http3", "loopback_udp"),
}
IDENTITY_EVIDENCE = {
    "predecessor_stream": "completed_during_overlap",
    "overlap_keys": "predecessor,successor",
    "successor_request": "target-successor",
    "inflight_successor_dial": "admitted_after_current_snapshot",
    "stale_predecessor_dial": "refused_after_withdrawal",
    "warm_predecessor": "refused_before_request",
    "fresh_predecessor": "refused_before_request",
    "empty_scope": "refused",
    "unrelated_scope": "refused",
    "unaffected_peer": "control-stable",
    "request_counts": "predecessor:1,successor:1,control:1,refused:0",
    "pin_revisions": "0->1->2",
    "successor_revision": "1",
    "tls_ticket_resumption": "resumed_predecessor_refused_before_request",
}


class FixtureError(ValueError):
    """A fixed fixture or its evidence did not meet the qualification contract."""


def _full_commit(value):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise FixtureError("--revision must be a full lowercase 40-character commit")
    return value


def _positive_timeout(value):
    try:
        timeout_ms = int(value)
    except (TypeError, ValueError) as error:
        raise argparse.ArgumentTypeError("timeout must be an integer number of milliseconds") from error
    if not 1_000 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise argparse.ArgumentTypeError("timeout must be between 1000 and 3600000 milliseconds")
    return timeout_ms


def _git(root, *args):
    result = subprocess.run(
        ["git", "-C", str(root), *args],
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if result.returncode != 0:
        detail = result.stderr.strip()
        raise FixtureError(detail or f"git {' '.join(args)} failed")
    return result.stdout.strip()


def require_clean_revision(root, revision):
    """Require an exact full HEAD revision and a clean checkout before running."""
    revision = _full_commit(revision)
    head = _git(root, "rev-parse", "--verify", "HEAD^{commit}")
    if head != revision:
        raise FixtureError(f"requested revision {revision} does not match checkout HEAD {head}")
    status = _git(root, "status", "--porcelain=v1", "--untracked-files=all")
    if status:
        raise FixtureError("fixture runs require a clean checkout")
    return revision


def external_output_path(path):
    path = Path(path)
    if path.is_symlink():
        raise FixtureError("output must not be a symbolic link")
    resolved = path.resolve()
    if resolved == ROOT or ROOT in resolved.parents:
        raise FixtureError("qualification reports must be outside the candidate checkout")
    return resolved


def target_directory(path):
    """Return the one stable target directory shared by all fixed cases."""
    path = Path(path)
    if path.is_symlink():
        raise FixtureError("Cargo target directory must not be a symbolic link")
    return path.expanduser().resolve()


def fixture_command(case_id, revision, target_dir, raw_output):
    """Return the fixed argument vector for one case, with no shell surface."""
    if case_id not in CASE_SPECS:
        raise FixtureError(f"unsupported fixture case {case_id!r}")
    revision = _full_commit(revision)
    target_dir = Path(target_dir)
    if case_id == "issue-354-fault":
        return [
            "cargo",
            f"+{TOOLCHAIN}",
            "run",
            "--locked",
            "--target-dir",
            str(target_dir),
            "-p",
            "mesh-cache-distributed",
            "--features",
            "hedge-qualification",
            "--example",
            "hedge_qualification",
            "--",
            "--seed",
            "741",
            "--rounds",
            "4",
            "--operations",
            "16",
            "--output",
            str(raw_output),
        ]
    return [
        "cargo",
        f"+{TOOLCHAIN}",
        "run",
        "--locked",
        "--target-dir",
        str(target_dir),
        "--manifest-path",
        "tests/peer-identity-rotation/Cargo.toml",
        "--",
        "--revision",
        revision,
        "--toolchain",
        TOOLCHAIN,
        "--protocol",
        "both",
    ]


def _terminate_process(process):
    if process.poll() is not None:
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=2)
    except (OSError, subprocess.TimeoutExpired):
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def run_fixed_command(argv, *, root, revision, timeout_ms):
    environment = os.environ.copy()
    environment.update(
        {
            "AGENT_UPLINK_REVISION": revision,
            "AGENT_UPLINK_TOOLCHAIN": TOOLCHAIN,
            "CARGO_NET_OFFLINE": "true",
            "CARGO_TERM_COLOR": "never",
        }
    )
    started = time.monotonic()
    process = subprocess.Popen(
        argv,
        cwd=root,
        env=environment,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=(os.name == "posix"),
        shell=False,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout_ms / 1000)
    except subprocess.TimeoutExpired:
        timed_out = True
        _terminate_process(process)
        stdout, stderr = process.communicate()
    elapsed_ms = max(0, int((time.monotonic() - started) * 1000))
    if timed_out:
        raise FixtureError(f"fixed fixture exceeded its {timeout_ms} ms timeout")
    if process.returncode != 0:
        detail = stderr.decode("utf-8", errors="replace").strip()
        if not detail:
            detail = stdout.decode("utf-8", errors="replace").strip()
        detail = detail[-4000:]
        raise FixtureError(
            f"fixed fixture exited with status {process.returncode}"
            + (f": {detail}" if detail else "")
        )
    return stdout, elapsed_ms, process.returncode


def parse_jsonl(raw_bytes, label):
    if not isinstance(raw_bytes, bytes) or not raw_bytes:
        raise FixtureError(f"{label} is empty")
    if not raw_bytes.endswith(b"\n"):
        raise FixtureError(f"{label} does not end with a newline")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise FixtureError(f"{label} is not UTF-8") from error
    records = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            raise FixtureError(f"{label} contains a blank line at {line_number}")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as error:
            raise FixtureError(f"{label} has invalid JSON on line {line_number}") from error
        if not isinstance(record, dict):
            raise FixtureError(f"{label} line {line_number} is not a JSON object")
        verdict = record.get("verdict")
        if verdict is not None and not isinstance(verdict, str):
            raise FixtureError(f"{label} line {line_number} has a malformed verdict")
        if verdict in {"skipped", "failed", "error"}:
            raise FixtureError(f"{label} line {line_number} has verdict {verdict}")
        status = record.get("status")
        if status is not None and not isinstance(status, str):
            raise FixtureError(f"{label} line {line_number} has a malformed status")
        if status in {"skipped", "failed", "error"}:
            raise FixtureError(f"{label} line {line_number} has status {status}")
        records.append(record)
    if not records:
        raise FixtureError(f"{label} contains no JSONL records")
    return records


def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _exact_int(value, expected):
    return _is_int(value) and value == expected


def _identity_record_errors(record, protocol, candidate):
    errors = []
    expected_scenario, expected_fixture = IDENTITY_SCENARIOS[protocol]
    if record.get("schema_version") != 1:
        errors.append(f"{protocol} identity row has the wrong schema")
    if record.get("scenario") != expected_scenario:
        errors.append(f"{protocol} identity row has the wrong scenario")
    if record.get("revision") != candidate:
        errors.append(f"{protocol} identity row has the wrong revision")
    if record.get("toolchain") != TOOLCHAIN:
        errors.append(f"{protocol} identity row has the wrong toolchain")
    if record.get("features") != ["http2", "http3"]:
        errors.append(f"{protocol} identity row has the wrong feature set")
    if record.get("seed") != 1:
        errors.append(f"{protocol} identity row has the wrong seed")
    if record.get("verdict") == "skipped":
        errors.append(f"{protocol} identity row was skipped")
    elif record.get("verdict") != "passed":
        errors.append(f"{protocol} identity row did not pass")
    if not _exact_int(record.get("success_count"), 10):
        errors.append(f"{protocol} identity row has incomplete success checks")
    if not _exact_int(record.get("failure_count"), 0) or record.get("failure") is not None:
        errors.append(f"{protocol} identity row reports a failure")
    if not _exact_int(record.get("timeout_ms"), 40_000):
        errors.append(f"{protocol} identity row has the wrong scenario timeout")

    phases = record.get("phases_ms")
    if not isinstance(phases, dict) or set(phases) != {"setup", "run", "check", "teardown"}:
        errors.append(f"{protocol} identity row has incomplete phases")
    elif any(not _is_int(value) or value < 0 for value in phases.values()):
        errors.append(f"{protocol} identity row has invalid phase timings")

    load = record.get("load")
    if not isinstance(load, dict) or any(
        not _exact_int(load.get(key), expected)
        for key, expected in (("offered", 10), ("completed", 10), ("concurrency", 2))
    ):
        errors.append(f"{protocol} identity row has incomplete load")
    elif not _is_int(load.get("duration_ms")) or load["duration_ms"] < 1:
        errors.append(f"{protocol} identity row has no positive duration")
    if record.get("units") != "rotation checks":
        errors.append(f"{protocol} identity row has the wrong units")

    fixtures = record.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) != 1:
        errors.append(f"{protocol} identity row has incomplete fixture evidence")
    elif (
        not isinstance(fixtures[0], dict)
        or fixtures[0].get("name") != expected_fixture
        or fixtures[0].get("required") is not True
        or fixtures[0].get("status") != "available"
    ):
        errors.append(f"{protocol} identity fixture was unavailable")

    cleanup = record.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("teardown_completed") is not True:
        errors.append(f"{protocol} identity teardown did not complete")
    if not isinstance(cleanup, dict) or cleanup.get("scratch_removed") is not True:
        errors.append(f"{protocol} identity scratch cleanup is incomplete")
    if isinstance(cleanup, dict):
        checks = cleanup.get("checks")
        if not isinstance(checks, dict) or any(value is not True for value in checks.values()):
            errors.append(f"{protocol} identity cleanup checks failed")

    evidence = record.get("evidence")
    if not isinstance(evidence, dict):
        errors.append(f"{protocol} identity evidence is missing")
    else:
        expected = {"protocol": protocol, **IDENTITY_EVIDENCE}
        for key, value in expected.items():
            if evidence.get(key) != value:
                errors.append(f"{protocol} identity evidence has wrong {key}")
    return errors


def _hedge_measurement_errors(record, scenario, variant, repeat, candidate):
    errors = []
    load = record.get("load")
    measurement = record.get("measurement")
    match_id = f"mesh-hedge-354-{scenario}"
    if record.get("schema_version") != 1:
        errors.append("hedge measurement has the wrong schema")
    if record.get("scenario") != scenario:
        errors.append("hedge measurement has the wrong scenario")
    if record.get("revision") != candidate:
        errors.append("hedge measurement has the wrong revision")
    if record.get("toolchain") != TOOLCHAIN:
        errors.append("hedge measurement has the wrong toolchain")
    if record.get("features") != ["hedge-qualification"]:
        errors.append("hedge measurement has the wrong feature set")
    if record.get("seed") != 741:
        errors.append("hedge measurement has the wrong seed")
    if record.get("verdict") == "skipped":
        errors.append("hedge measurement was skipped")
    elif record.get("verdict") != "passed":
        errors.append("hedge measurement did not pass")
    if not _exact_int(record.get("success_count"), 16):
        errors.append("hedge measurement has incomplete successful operations")
    if not _exact_int(record.get("failure_count"), 0) or record.get("failure") is not None:
        errors.append("hedge measurement reports failed operations")
    if record.get("units") != "verified logical operations":
        errors.append("hedge measurement has the wrong units")
    if not isinstance(load, dict):
        errors.append("hedge measurement load is missing")
    else:
        expected = {
            "offered": 16,
            "completed": 16,
            "concurrency": 1,
            "model": "closed_loop",
            "payload_bytes": 4096,
            "match_id": match_id,
            "variant": variant,
            "repeat": repeat,
            "max_attempts_per_operation": 2,
        }
        for key, value in expected.items():
            if load.get(key) != value:
                errors.append(f"hedge measurement has wrong load {key}")
    if not isinstance(measurement, dict):
        errors.append("hedge measurement summary is missing")
    else:
        expected = {
            "verified_operations": 16,
            "failed_operations": 0,
            "useful_bytes": 65_536,
            "deadline_met": True,
            "timeouts": 0,
            "rejections": 0,
            "errors": 0,
            "corrupt_responses": 0,
        }
        for key, value in expected.items():
            if measurement.get(key) != value:
                errors.append(f"hedge measurement has wrong summary {key}")
    fixtures = record.get("fixtures")
    if not isinstance(fixtures, list) or len(fixtures) != 1 or not isinstance(fixtures[0], dict):
        errors.append("hedge measurement has incomplete fixture evidence")
    elif (
        fixtures[0].get("name") != "synthetic_verified_peer_stages"
        or fixtures[0].get("required") is not True
        or fixtures[0].get("status") != "available"
    ):
        errors.append("hedge measurement fixture was unavailable")
    return errors


def _hedge_observation_errors(record, scenario, variant, repeat):
    errors = []
    slow = HEDGE_SCENARIOS[scenario]["slow"]
    starts_alternate = variant == "hedged" and slow
    expected_attempts = 2 if starts_alternate else 1
    expected_loser_before = 1024 if scenario == "midstream-stall" and starts_alternate else 0
    expected_cancelled = 1 if starts_alternate else 0
    match_id = f"mesh-hedge-354-{scenario}"
    if record.get("schema_version") != 1 or record.get("record_type") != "hedge_observation":
        errors.append("hedge observation has the wrong schema or record type")
    for key, value in (
        ("scenario", scenario),
        ("seed", 741),
        ("repeat", repeat),
        ("variant", variant),
        ("match_id", match_id),
        ("load_model", "closed_loop"),
        ("load_concurrency", 1),
        ("hedge_after_ms", 40),
        ("logical_bytes", 65_536),
        ("attempts", expected_attempts * 16),
        ("peer_payload_bytes_received", 65_536 + expected_loser_before * 16),
        ("wasted_peer_payload_bytes", expected_loser_before * 16),
        ("peak_peer_concurrency", expected_attempts),
        ("origin_calls", 0),
        ("loser_bytes_before_cancel", expected_loser_before * 16),
        ("loser_bytes_after_cancel", 0),
        ("canceled_attempts", expected_cancelled * 16),
        ("stages_created", expected_attempts * 16),
        ("stages_dropped", expected_attempts * 16),
        ("stage_cleanup_verified", True),
    ):
        if record.get(key) != value:
            errors.append(f"hedge observation has wrong {key}")
    operations = record.get("operations")
    if not isinstance(operations, list) or len(operations) != 16:
        errors.append("hedge observation does not contain 16 operations")
        return errors
    expected_winner = "alternate" if starts_alternate else "primary"
    for operation_id, operation in enumerate(operations):
        if not isinstance(operation, dict):
            errors.append("hedge observation has a malformed operation")
            break
        expected = {
            "id": operation_id,
            "winner_peer": expected_winner,
            "attempts": expected_attempts,
            "logical_bytes": 4096,
            "loser_bytes_before_cancel": expected_loser_before,
            "loser_bytes_after_cancel": 0,
            "origin_calls": 0,
            "attempt_limit": 2,
            # A fast primary can win before a permitted alternate starts.
            "concurrency_limit": 2 if variant == "hedged" else 1,
            "peak_peer_concurrency": expected_attempts,
            "canceled_attempts": expected_cancelled,
            "stages_created": expected_attempts,
            "stages_dropped": expected_attempts,
            "stage_cleanup_verified": True,
        }
        for key, value in expected.items():
            if operation.get(key) != value:
                errors.append(f"hedge operation {operation_id} has wrong {key}")
        primary_start = operation.get("primary_start_ns")
        alternate_start = operation.get("alternate_start_ns")
        if not _is_int(primary_start) or primary_start < 0:
            errors.append(f"hedge operation {operation_id} has no primary start")
        if starts_alternate:
            if not _is_int(alternate_start) or not _is_int(primary_start):
                errors.append(f"hedge operation {operation_id} has no alternate start")
            # Both peer timestamps use request submission as zero. The
            # scheduler arms its timer before the primary task is polled.
            elif alternate_start < primary_start:
                errors.append(f"hedge operation {operation_id} started before the primary")
            elif alternate_start < 40_000_000:
                errors.append(f"hedge operation {operation_id} started before the 40 ms hedge")
        elif alternate_start is not None:
            errors.append(f"hedge operation {operation_id} unexpectedly started an alternate")
        start_order = operation.get("start_order")
        expected_order = ["primary", "alternate"] if starts_alternate else ["primary"]
        if start_order != expected_order:
            errors.append(f"hedge operation {operation_id} has the wrong start order")
    return errors


def _hedge_errors(records, candidate):
    errors = []
    expected_measurements = {}
    expected_observations = {}
    comparisons = {}
    tradeoffs = {}
    for record in records:
        record_type = record.get("record_type", "measurement")
        if record_type == "measurement":
            scenario = record.get("scenario")
            load = record.get("load")
            if not isinstance(load, dict):
                errors.append("hedge measurement load is missing")
                continue
            variant, repeat = load.get("variant"), load.get("repeat")
            if (
                not isinstance(scenario, str)
                or scenario not in HEDGE_SCENARIOS
                or not isinstance(variant, str)
                or variant not in {"unhedged", "hedged"}
                or not _is_int(repeat)
            ):
                errors.append("hedge measurement has an unexpected scenario, variant, or repeat")
                continue
            key = (scenario, variant, repeat)
            if key in expected_measurements:
                errors.append("hedge measurement has a duplicate pair row")
            expected_measurements[key] = record
            errors.extend(_hedge_measurement_errors(record, scenario, variant, repeat, candidate))
        elif record_type == "hedge_observation":
            scenario, variant, repeat = record.get("scenario"), record.get("variant"), record.get("repeat")
            if (
                not isinstance(scenario, str)
                or scenario not in HEDGE_SCENARIOS
                or not isinstance(variant, str)
                or variant not in {"unhedged", "hedged"}
                or not _is_int(repeat)
            ):
                errors.append("hedge observation has an unexpected scenario, variant, or repeat")
                continue
            key = (scenario, variant, repeat)
            if key in expected_observations:
                errors.append("hedge observation has a duplicate pair row")
            expected_observations[key] = record
            errors.extend(_hedge_observation_errors(record, scenario, variant, repeat))
        elif record_type == "matched_comparison":
            match_id = record.get("match_id")
            if not isinstance(match_id, str):
                errors.append("hedge report has a malformed matched comparison id")
                continue
            if match_id in comparisons:
                errors.append("hedge report has a duplicate matched comparison")
            comparisons[match_id] = record
        elif record_type == "hedge_latency_waste_tradeoff":
            scenario = record.get("scenario")
            if not isinstance(scenario, str):
                errors.append("hedge report has a malformed tradeoff scenario")
                continue
            if scenario in tradeoffs:
                errors.append("hedge report has a duplicate latency/waste tradeoff")
            tradeoffs[scenario] = record
        else:
            errors.append(f"hedge report has unexpected record type {record_type!r}")

    expected_keys = {
        (scenario, variant, repeat)
        for scenario in HEDGE_SCENARIOS
        for variant in ("unhedged", "hedged")
        for repeat in range(4)
    }
    if set(expected_measurements) != expected_keys:
        errors.append("hedge report has missing or unexpected measurement pairs")
    if set(expected_observations) != expected_keys:
        errors.append("hedge report has missing or unexpected operation observations")
    expected_match_ids = {f"mesh-hedge-354-{scenario}" for scenario in HEDGE_SCENARIOS}
    if set(comparisons) != expected_match_ids:
        errors.append("hedge report has missing or unexpected matched comparisons")
    if set(tradeoffs) != set(HEDGE_SCENARIOS):
        errors.append("hedge report has missing or unexpected tradeoff scenarios")

    for scenario, contract in HEDGE_SCENARIOS.items():
        match_id = f"mesh-hedge-354-{scenario}"
        comparison = comparisons.get(match_id)
        if comparison is not None:
            if (
                comparison.get("schema_version") != 1
                or comparison.get("baseline_variant") != "unhedged"
                or comparison.get("candidate_variant") != "hedged"
                or comparison.get("repeat_count") != 4
            ):
                errors.append(f"{scenario} matched comparison is incomplete")
        tradeoff = tradeoffs.get(scenario)
        if tradeoff is not None:
            if (
                tradeoff.get("schema_version") != 1
                or tradeoff.get("seed") != 741
                or tradeoff.get("match_id") != match_id
                or tradeoff.get("load_model") != "closed_loop"
                or tradeoff.get("load_concurrency") != 1
                or tradeoff.get("operations_per_repeat") != 16
            ):
                errors.append(f"{scenario} tradeoff has the wrong scope or conditions")
            pairs = tradeoff.get("pairs")
            if not isinstance(pairs, list) or len(pairs) != 4:
                errors.append(f"{scenario} tradeoff does not contain four matched pairs")
            else:
                seen_repeats = set()
                for pair in pairs:
                    if not isinstance(pair, dict):
                        errors.append(f"{scenario} tradeoff has a malformed pair")
                        continue
                    repeat = pair.get("repeat")
                    if not _is_int(repeat) or repeat not in range(4) or repeat in seen_repeats:
                        errors.append(f"{scenario} tradeoff has an invalid repeat")
                        continue
                    seen_repeats.add(repeat)
                    slow = contract["slow"]
                    if slow:
                        base = pair.get("unhedged_p50_latency_ns")
                        hedged = pair.get("hedged_p50_latency_ns")
                        if not _is_int(base) or not _is_int(hedged) or hedged >= base:
                            errors.append(f"{scenario} hedge did not improve paired p50 latency")
                    expected_loser_bytes = 16 * 1024 if scenario == "midstream-stall" else 0
                    expected_duplicate_attempts = 16 if slow else 0
                    expected_values = {
                        "hedged_wasted_peer_payload_bytes": expected_loser_bytes,
                        "hedged_loser_bytes_before_cancel": expected_loser_bytes,
                        "hedged_loser_bytes_after_cancel": 0,
                        "unhedged_duplicate_attempts": 0,
                        "hedged_duplicate_attempts": expected_duplicate_attempts,
                        "unhedged_origin_calls": 0,
                        "hedged_origin_calls": 0,
                    }
                    for key, value in expected_values.items():
                        if pair.get(key) != value:
                            errors.append(f"{scenario} tradeoff has wrong {key}")
                if seen_repeats != set(range(4)):
                    errors.append(f"{scenario} tradeoff omitted a repeat")
    return errors


def case_evidence_errors(row, case_id, candidate=None):
    """Return normative evidence errors for one case-specific qualification row.

    The integration gate can call this after validate_qualification_record:
    ``errors.extend(case_evidence_errors(source_record, case_id, candidate))``.
    It returns an empty list only when the report contains the exact fixed
    fixture scope, source digest, complete rows, and scenario-specific checks.
    """
    errors = []
    spec = CASE_SPECS.get(case_id)
    if spec is None:
        return [f"unknown fixed fixture case {case_id!r}"]
    if not isinstance(row, dict):
        return ["qualification row is not an object"]
    if row.get("scenario") != spec["scenario"]:
        errors.append("qualification row has the wrong case scenario")
    if row.get("toolchain") != f"rustc {TOOLCHAIN}":
        errors.append("qualification row has the wrong toolchain")
    if row.get("features") != spec["scenario_features"]:
        errors.append("qualification row has the wrong scenario feature set")
    if candidate is not None and row.get("revision") != candidate:
        errors.append("qualification row has the wrong candidate revision")
    evidence = row.get("evidence")
    if not isinstance(evidence, dict):
        return errors + ["fixed fixture evidence is missing"]
    if evidence.get("case_id") != case_id:
        errors.append("fixed fixture evidence has the wrong case_id")
    if evidence.get("scope") != spec["scope"]:
        errors.append("fixed fixture evidence has the wrong scope")
    if evidence.get("scenario_features") != spec["scenario_features"]:
        errors.append("fixed fixture evidence has the wrong feature set")
    if evidence.get("raw_format") != spec["raw_format"]:
        errors.append("fixed fixture evidence has the wrong raw format")
    if evidence.get("configuration") != spec["configuration"]:
        errors.append("fixed fixture evidence has the wrong fixed configuration")
    if not isinstance(evidence.get("run_id"), str) or not re.fullmatch(r"[0-9a-f]{32}", evidence["run_id"]):
        errors.append("fixed fixture evidence has no unique run_id")
    raw_jsonl = evidence.get("raw_jsonl")
    if not isinstance(raw_jsonl, str):
        return errors + ["fixed fixture raw JSONL is missing"]
    raw_bytes = raw_jsonl.encode("utf-8")
    actual_digest = hashlib.sha256(raw_bytes).hexdigest()
    if evidence.get("raw_sha256") != actual_digest or not SHA256.fullmatch(str(evidence.get("raw_sha256", ""))):
        errors.append("fixed fixture raw digest does not match the embedded JSONL")
    try:
        records = parse_jsonl(raw_bytes, "embedded fixed fixture JSONL")
    except FixtureError as error:
        return errors + [str(error)]
    if evidence.get("raw_record_count") != len(records):
        errors.append("fixed fixture raw record count is wrong")

    cleanup = row.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("teardown_completed") is not True:
        errors.append("adapter teardown did not complete")
    if not isinstance(cleanup, dict) or cleanup.get("scratch_removed") is not True:
        errors.append("adapter scratch directory was not removed")
    checks = cleanup.get("checks") if isinstance(cleanup, dict) else None
    if not isinstance(checks, dict) or not checks or any(value is not True for value in checks.values()):
        errors.append("adapter cleanup checks are incomplete")
    execution = row.get("execution")
    if not isinstance(execution, dict) or execution.get("temporary_directory_removed") is not True:
        errors.append("adapter temporary directory cleanup is incomplete")

    if case_id == "issue-354-fault":
        errors.extend(_hedge_errors(records, candidate if candidate is not None else row.get("revision")))
    else:
        by_protocol = {}
        for record in records:
            protocol = record.get("evidence", {}).get("protocol") if isinstance(record.get("evidence"), dict) else None
            if protocol not in IDENTITY_SCENARIOS:
                errors.append("identity fixture has an unknown or missing carrier row")
                continue
            if protocol in by_protocol:
                errors.append(f"identity fixture has duplicate {protocol} rows")
            by_protocol[protocol] = record
        if set(by_protocol) != set(IDENTITY_SCENARIOS):
            errors.append("identity fixture omitted one of the HTTP/2 and HTTP/3 carriers")
        for protocol, record in by_protocol.items():
            errors.extend(
                _identity_record_errors(
                    record,
                    protocol,
                    candidate if candidate is not None else row.get("revision"),
                )
            )
    return errors


def _identity_child_records(raw_bytes, revision):
    records = parse_jsonl(raw_bytes, "peer identity rotation output")
    by_protocol = {}
    for record in records:
        evidence = record.get("evidence")
        protocol = evidence.get("protocol") if isinstance(evidence, dict) else None
        if not isinstance(protocol, str) or protocol not in IDENTITY_SCENARIOS:
            raise FixtureError("peer identity output has an unknown carrier row")
        if protocol in by_protocol:
            raise FixtureError(f"peer identity output duplicated {protocol}")
        by_protocol[protocol] = record
    if set(by_protocol) != set(IDENTITY_SCENARIOS):
        raise FixtureError("peer identity output must contain both HTTP/2 and HTTP/3")
    for protocol, record in by_protocol.items():
        errors = _identity_record_errors(record, protocol, revision)
        if errors:
            raise FixtureError("; ".join(errors))
    return records


def _hedge_child_records(raw_bytes, revision):
    records = parse_jsonl(raw_bytes, "hedge qualification output")
    errors = _hedge_errors(records, revision)
    if errors:
        raise FixtureError("; ".join(errors[:8]))
    return records


def _case_load(case_id):
    if case_id == "issue-354-fault":
        return 384, 384
    return 20, 20


def _cleanup_checks(case_id):
    checks = {
        "fixture_process_reaped": True,
        "raw_fixture_output_validated": True,
        "temporary_workspace_removed": True,
    }
    if case_id == "issue-354-fault":
        checks["all_private_stages_released"] = True
    else:
        checks["http2_fixture_scratch_removed"] = True
        checks["http3_fixture_scratch_removed"] = True
    return checks


def build_qualification_record(case_id, revision, raw_bytes, *, timeout_ms, elapsed_ms, run_id):
    spec = CASE_SPECS[case_id]
    if case_id == "issue-354-fault":
        raw_records = _hedge_child_records(raw_bytes, revision)
        fixture_records = [
            {"name": "synthetic_verified_peer_stages", "required": True, "status": "available"}
        ]
    else:
        raw_records = _identity_child_records(raw_bytes, revision)
        fixture_records = [
            {"name": "loopback_tcp", "required": True, "status": "available"},
            {"name": "loopback_udp", "required": True, "status": "available"},
        ]
    offered, completed = _case_load(case_id)
    raw_jsonl = raw_bytes.decode("utf-8")
    row = {
        "schema_version": 1,
        "scenario": spec["scenario"],
        "seed": 741 if case_id == "issue-354-fault" else 1,
        "revision": revision,
        "toolchain": f"rustc {TOOLCHAIN}",
        "features": list(spec["scenario_features"]),
        "environment": {"os": platform.system().lower(), "arch": platform.machine()},
        "evidence": {
            "case_id": case_id,
            "scope": spec["scope"],
            "scenario_features": list(spec["scenario_features"]),
            "raw_format": spec["raw_format"],
            "configuration": spec["configuration"],
            "raw_sha256": hashlib.sha256(raw_bytes).hexdigest(),
            "raw_record_count": len(raw_records),
            "raw_jsonl": raw_jsonl,
            "run_id": run_id,
        },
        "fixtures": fixture_records,
        "load": {"offered": offered, "completed": completed, "concurrency": 1, "duration_ms": elapsed_ms},
        "units": "verified fixture checks",
        "timeout_ms": timeout_ms,
        "success_count": completed,
        "failure_count": 0,
        "verdict": "passed",
        "failure": None,
        "phases_ms": {"setup": 0, "run": elapsed_ms, "check": 0, "teardown": 0},
        "cleanup": {
            "teardown_completed": True,
            "scratch_removed": True,
            "checks": _cleanup_checks(case_id),
        },
        "execution": {
            "kind": "scenario",
            "timed_out": False,
            "process_started": True,
            "process_exited": True,
            "child_exit_status": 0,
            "process_status_matches": True,
            "expected_verdict": "passed",
            "observed": True,
            "temporary_directory_removed": True,
        },
    }
    errors = case_evidence_errors(row, case_id, revision)
    if errors:
        raise FixtureError("constructed qualification record failed validation: " + "; ".join(errors))
    return row


def write_record(output, record):
    output = Path(output)
    if output.exists() or output.is_symlink():
        raise FixtureError("output report already exists; refusing to reuse or overwrite a run")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(f".{output.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary.write_text(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
        os.replace(temporary, output)
    finally:
        if temporary.exists():
            temporary.unlink()


def run_case(case_id, revision, output, *, target_dir=None, timeout_ms=DEFAULT_TIMEOUT_MS):
    if case_id not in CASE_SPECS:
        raise FixtureError(f"unsupported fixture case {case_id!r}")
    revision = require_clean_revision(ROOT, revision)
    output = external_output_path(output)
    if output.name != CASE_SPECS[case_id]["report_filename"]:
        raise FixtureError(
            f"{case_id} output filename must be {CASE_SPECS[case_id]['report_filename']}"
        )
    if output.exists():
        raise FixtureError("output report already exists; refusing to reuse or overwrite a run")
    if not _is_int(timeout_ms) or not 1_000 <= timeout_ms <= MAX_TIMEOUT_MS:
        raise FixtureError("timeout must be between 1000 and 3600000 milliseconds")
    target_dir = target_directory(target_dir or ROOT / "target" / "mesh-integration-fixtures")
    run_id = uuid.uuid4().hex
    raw_output = None
    if case_id == "issue-354-fault":
        temporary_root = Path(tempfile.mkdtemp(prefix="mesh-integration-fixture-"))
        raw_output = temporary_root / "hedge.jsonl"
    else:
        temporary_root = Path(tempfile.mkdtemp(prefix="mesh-integration-fixture-"))
    elapsed_ms = 0
    process_started = False
    process_exited = False
    child_status = None
    try:
        command = fixture_command(case_id, revision, target_dir, raw_output)
        process_started = True
        stdout, elapsed_ms, child_status = run_fixed_command(
            command,
            root=ROOT,
            revision=revision,
            timeout_ms=timeout_ms,
        )
        process_exited = True
        if case_id == "issue-354-fault":
            if not raw_output.is_file() or raw_output.is_symlink():
                raise FixtureError("hedge fixture did not create its required JSONL output")
            raw_bytes = raw_output.read_bytes()
        else:
            raw_bytes = stdout
        record = build_qualification_record(
            case_id,
            revision,
            raw_bytes,
            timeout_ms=timeout_ms,
            elapsed_ms=elapsed_ms,
            run_id=run_id,
        )
    finally:
        shutil.rmtree(temporary_root, ignore_errors=False)
    if temporary_root.exists():
        raise FixtureError("temporary fixture directory was not removed")
    record["execution"].update(
        {
            "process_started": process_started,
            "process_exited": process_exited,
            "child_exit_status": child_status,
            "process_status_matches": child_status == 0,
            "temporary_directory_removed": True,
        }
    )
    errors = case_evidence_errors(record, case_id, revision)
    if errors:
        raise FixtureError("final qualification record failed validation: " + "; ".join(errors))
    write_record(output, record)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", choices=tuple(CASE_SPECS), required=True)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout-ms", type=_positive_timeout, default=DEFAULT_TIMEOUT_MS)
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=ROOT / "target" / "mesh-integration-fixtures",
        help="shared Cargo target directory reused by every fixed fixture (default: %(default)s)",
    )
    args = parser.parse_args(argv)
    try:
        run_case(
            args.case,
            args.revision,
            args.output,
            target_dir=args.target_dir,
            timeout_ms=args.timeout_ms,
        )
    except (FixtureError, OSError) as error:
        print(f"mesh integration fixture failed: {error}", file=sys.stderr)
        return 2
    print(f"wrote {args.case} qualification record to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
