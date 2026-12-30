#!/usr/bin/env python3
"""Compare matched shared-mesh measurements against reviewed host budgets."""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


MIXED = runpy.run_path(str(Path(__file__).with_name("mesh-mixed-load.py")))
ISSUES = ("349", "350", "351", "352", "361")
METRICS = ("tail_latency", "verified_throughput", "allocations", "cpu", "mixed_workload")
SHARED_SCENARIOS = {
    "warm_cache_hit_64",
    "warm_cache_hit_16384",
    "peer_body_handoff_64",
    "peer_body_handoff_16384",
    "coordination_read_published_64",
}
REDIS_WORKLOADS = {
    "redis-cache-get": "cache_get_verified",
    "redis-coordination-complete-read": "lease_complete_read_verified",
}
REDIS_SCRIPTS = {"direct_eval", "prepared_evalsha"}
SCOPE_BY_ISSUE = {
    "349": {"integrated_cache", "integrated_relay"},
    "350": {"integrated_cache", "integrated_relay"},
    "351": {"shared_cache_api", "shared_peer_api", "coordination_api"},
    "352": {"shared_cache_api", "shared_peer_api", "coordination_api"},
    "361": {"integrated_relay_mixed"},
}
COMMIT_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


class GateError(ValueError):
    """Input evidence is missing, malformed, stale, or incomparable."""


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def need(condition: bool, message: str) -> None:
    if not condition:
        raise GateError(message)


def number(value: object, label: str, *, minimum: float | None = None) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise GateError(f"{label} must be a finite number")
    result = float(value)
    if minimum is not None and result < minimum:
        raise GateError(f"{label} must be at least {minimum}")
    return result


def integer(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise GateError(f"{label} must be an integer at least {minimum}")
    return value


def evidence_number(value: object, label: str, *, minimum: float | None = None) -> float:
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError as error:
            raise GateError(f"{label} must be a numeric evidence string") from error
    return number(value, label, minimum=minimum)


def evidence_integer(value: object, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, str) and re.fullmatch(r"[0-9]+", value):
        value = int(value)
    return integer(value, label, minimum=minimum)


def required_object(value: object, label: str) -> dict:
    if not isinstance(value, dict):
        raise GateError(f"{label} must be an object")
    return value


def required_text(value: object, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GateError(f"{label} must be non-empty text")
    return value


def finite_equal(left: object, right: object, label: str, tolerance: float = 1e-6) -> None:
    lhs = number(left, f"{label} (reported)")
    rhs = number(right, f"{label} (recomputed)")
    if abs(lhs - rhs) > tolerance * max(1.0, abs(rhs)):
        raise GateError(f"{label} does not agree with the raw operation counts")


def median_upper(values: list[float]) -> float:
    ordered = sorted(values)
    return ordered[len(ordered) // 2]


def summary(values: list[float]) -> dict:
    if not values:
        raise GateError("a metric has no observations")
    return {
        "count": len(values),
        "min": min(values),
        "median": median_upper(values),
        "max": max(values),
    }


def is_record(value: object) -> bool:
    return isinstance(value, dict)


def source_context(value: object, issue: str, side: str) -> dict:
    label = f"#{issue} {side} run context"
    context = required_object(value, label)
    for key in ("topology", "link", "connection_limits", "queue_limits"):
        field = context.get(key)
        if isinstance(field, (dict, list)):
            need(bool(field), f"{label} is missing {key}")
        else:
            required_text(field, f"{label}.{key}")
    scope = context.get("workload_scope")
    need(
        isinstance(scope, list)
        and bool(scope)
        and all(isinstance(item, str) and item for item in scope)
        and len(scope) == len(set(scope)),
        f"{label}.workload_scope must list unique named workloads",
    )
    need(SCOPE_BY_ISSUE[issue].issubset(set(scope)), f"{label} omits required workload scope")
    if issue in ("349", "350"):
        cases = required_object(context.get("workload_cases"), f"{label}.workload_cases")
        need(set(cases) == SCOPE_BY_ISSUE[issue],
             f"{label}.workload_cases must map integrated cache and relay to their recorded scenario names")
        scenario_names = []
        for workload, values in cases.items():
            need(isinstance(values, list) and bool(values)
                 and all(isinstance(item, str) and item.strip() for item in values)
                 and len(values) == len(set(values)),
                 f"{label}.workload_cases.{workload} must list unique scenario names")
            scenario_names.extend(values)
        need(len(scenario_names) == len(set(scenario_names)),
             f"{label}.workload_cases assigns one scenario to multiple workloads")
    if issue == "361":
        payload_profile = required_object(context.get("bulk_payload_profile"),
                                          f"{label}.bulk_payload_profile")
        need(bool(payload_profile), f"{label}.bulk_payload_profile must not be empty")
        for name, descriptor in payload_profile.items():
            required_text(name, f"{label}.bulk_payload_profile entry name")
            descriptor = required_object(descriptor, f"{label}.bulk_payload_profile.{name}")
            integer(descriptor.get("bytes"), f"{label}.bulk_payload_profile.{name}.bytes", minimum=1)
            digest = descriptor.get("sha256")
            need(isinstance(digest, str) and DIGEST_RE.fullmatch(digest) is not None,
                 f"{label}.bulk_payload_profile.{name}.sha256 must identify the exact payload bytes")
    required_text(context.get("recorded_from"), f"{label}.recorded_from")
    return context


def machine_profile(value: object, side: str) -> dict:
    label = f"{side} machine profile"
    profile = required_object(value, label)
    for key in ("id", "os", "arch", "cpu_model"):
        required_text(profile.get(key), f"{label}.{key}")
    integer(profile.get("logical_cores"), f"{label}.logical_cores", minimum=1)
    integer(profile.get("memory_bytes"), f"{label}.memory_bytes", minimum=1)
    return profile


def load_json(path: Path, label: str) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        raise GateError(f"{label} is missing or invalid JSON: {error}") from error
    return required_object(value, label)


def load_jsonl(path: Path, label: str) -> tuple[list[dict], bytes]:
    if path.is_symlink() or not path.is_file():
        raise GateError(f"{label} must be a regular non-symlink file")
    try:
        data = path.read_bytes()
        text = data.decode("utf-8")
    except (OSError, UnicodeError) as error:
        raise GateError(f"{label} cannot be read as UTF-8 JSONL: {error}") from error
    rows = []
    for line_number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            raise GateError(f"{label}:{line_number}: invalid JSON: {error}") from error
        if not is_record(row):
            raise GateError(f"{label}:{line_number}: expected a JSON object")
        rows.append(row)
    if not rows:
        raise GateError(f"{label} contains no sample records")
    return rows, data


def load_input_manifest(path: Path) -> tuple[dict, dict[str, dict]]:
    manifest = load_json(path, "comparison manifest")
    need(manifest.get("schema") == 1, "comparison manifest schema must be 1")
    need(manifest.get("gate") == "mesh-performance-input", "comparison manifest has the wrong gate")
    baseline = required_text(manifest.get("baseline_commit"), "baseline_commit")
    candidate = required_text(manifest.get("candidate_commit"), "candidate_commit")
    need(COMMIT_RE.fullmatch(baseline) is not None, "baseline_commit must be a full immutable commit")
    need(COMMIT_RE.fullmatch(candidate) is not None, "candidate_commit must be a full immutable commit")
    need(baseline != candidate, "baseline and candidate commits must be distinct")

    profiles = required_object(manifest.get("machine_profiles"), "machine_profiles")
    need(set(profiles) == {"baseline", "candidate"}, "machine_profiles must name both revisions")
    profiles = {side: machine_profile(profiles[side], side) for side in ("baseline", "candidate")}
    need(canonical(profiles["baseline"]) == canonical(profiles["candidate"]),
         "baseline and candidate machine profiles differ")

    sources = required_object(manifest.get("sources"), "sources")
    need(set(sources) == set(ISSUES), "sources must contain exactly #349, #350, #351, #352, and #361")
    resolved = {}
    for issue in ISSUES:
        issue_sources = required_object(sources[issue], f"sources.{issue}")
        need(set(issue_sources) == {"baseline", "candidate"}, f"sources.{issue} must name both revisions")
        sides = {}
        for side in ("baseline", "candidate"):
            item = required_object(issue_sources[side], f"sources.{issue}.{side}")
            artifact_name = required_text(item.get("path"), f"sources.{issue}.{side}.path")
            digest = item.get("sha256")
            need(isinstance(digest, str) and DIGEST_RE.fullmatch(digest) is not None,
                 f"sources.{issue}.{side}.sha256 must be a full SHA-256 digest")
            need(item.get("source_clean") is True, f"#{issue} {side} source must be recorded clean")
            need(item.get("exit_status") == 0 and not isinstance(item.get("exit_status"), bool),
                 f"#{issue} {side} runner must have exited successfully")
            artifact = Path(artifact_name)
            if not artifact.is_absolute():
                artifact = path.resolve().parent / artifact
            rows, raw_bytes = load_jsonl(artifact, f"#{issue} {side} raw results")
            actual_digest = sha256(raw_bytes)
            need(actual_digest == digest, f"#{issue} {side} raw-results digest does not match the manifest")
            context = source_context(item.get("context"), issue, side)
            sides[side] = {
                "path": artifact,
                "display_path": artifact_name,
                "sha256": actual_digest,
                "rows": rows,
                "context": context,
            }
        need(canonical(sides["baseline"]["context"]) == canonical(sides["candidate"]["context"]),
             f"#{issue} topology, link, connection, queue, or workload context differs")
        resolved[issue] = sides
    return manifest, {"profiles": profiles, "sources": resolved}


def normalize_revision(raw: dict, expected: str, label: str, *, outer: bool = False) -> None:
    field = "source_commit" if outer else "revision"
    actual = raw.get(field)
    need(actual == expected, f"{label} names {field} {actual!r}, expected the pinned revision")
    if "source_commit" in raw:
        need(raw["source_commit"] == expected, f"{label} source_commit does not match the pinned revision")
    if "source_clean" in raw:
        need(raw["source_clean"] is True, f"{label} reports a dirty source checkout")


def required_fixtures(record: dict, label: str) -> bool:
    fixtures = record.get("fixtures")
    need(isinstance(fixtures, list), f"{label} has no fixture list")
    for fixture in fixtures:
        need(is_record(fixture), f"{label} contains an invalid fixture record")
        if fixture.get("required") is True and fixture.get("status") != "available":
            return False
    return True


def count_fields(record: dict, load: dict, measurement: dict, label: str) -> tuple[dict, list[str]]:
    offered = integer(load.get("offered"), f"{label}.load.offered")
    completed = integer(load.get("completed"), f"{label}.load.completed")
    verified = integer(measurement.get("verified_operations"), f"{label}.measurement.verified_operations")
    failed = integer(measurement.get("failed_operations"), f"{label}.measurement.failed_operations")
    timeouts = integer(measurement.get("timeouts"), f"{label}.measurement.timeouts")
    rejections = integer(measurement.get("rejections"), f"{label}.measurement.rejections")
    refusals = integer(measurement.get("refusals"), f"{label}.measurement.refusals")
    errors = integer(measurement.get("errors"), f"{label}.measurement.errors")
    need(record.get("success_count") == completed == verified,
         f"{label} offered/completed/verified totals disagree")
    need(record.get("failure_count") == failed, f"{label} failure total disagrees with measurement evidence")
    need(offered == completed + failed, f"{label} offered work does not equal completed plus failed work")
    need(timeouts + rejections + errors == failed,
         f"{label} timeout, refusal/rejection, and error counts do not reconcile")
    need(refusals <= rejections, f"{label} refusal count exceeds rejected operations")
    attempts = integer(measurement.get("attempted_operations"), f"{label}.measurement.attempted_operations")
    without_attempts = integer(measurement.get("operations_without_attempts"),
                               f"{label}.measurement.operations_without_attempts")
    retries = integer(measurement.get("retries"), f"{label}.measurement.retries")
    need(attempts + without_attempts == offered + retries,
         f"{label} attempt/retry accounting does not reconcile with offered work")
    need(record.get("verdict") in ("passed", "failed"), f"{label} has an unsupported verdict")
    reasons = []
    if offered != completed or completed != verified or failed or timeouts or refusals or errors:
        reasons.append(f"{label}: offered={offered}, completed={completed}, verified={verified}, "
                       f"timeouts={timeouts}, refusals={refusals}, errors={errors}")
    if record.get("verdict") != "passed":
        reasons.append(f"{label}: source runner verdict is {record.get('verdict')}")
    return {
        "offered": offered,
        "completed": completed,
        "verified": verified,
        "failed": failed,
        "timeouts": timeouts,
        "rejections": rejections,
        "refusals": refusals,
        "errors": errors,
    }, reasons


def measurement_profile(record: dict, context: dict, label: str, *, measured_load: dict | None = None) -> dict:
    load = measured_load if measured_load is not None else record.get("load")
    need(is_record(load), f"{label} has no load object")
    features = record.get("features")
    need(isinstance(features, list) and all(isinstance(item, str) for item in features),
         f"{label} features must be an explicit string array")
    need(len(features) == len(set(features)), f"{label} features contain duplicates")
    toolchain = required_text(record.get("toolchain"), f"{label}.toolchain")
    environment = required_object(record.get("environment"), f"{label}.environment")
    required_text(environment.get("os"), f"{label}.environment.os")
    required_text(environment.get("arch"), f"{label}.environment.arch")
    if "variant" in environment and environment["variant"] not in (None, "unmatched"):
        environment = {key: value for key, value in environment.items() if key != "variant"}
    environment = {key: value for key, value in environment.items() if key != "match_id"}
    load_profile = {
        key: value for key, value in load.items()
        if key not in {"offered", "completed", "variant", "match_id", "repeat"}
    }
    if measured_load is not None:
        for field in ("model", "duration_ms", "warmup_ms", "payload_bytes", "connection_count",
                      "connection_reuse", "minimum_latency_samples", "timeout_ms"):
            if field not in load_profile or load_profile[field] is None:
                raise GateError(f"{label}.load.{field} is missing")
    profile = {
        "toolchain": toolchain,
        "features": sorted(features),
        "environment": environment,
        "seed": record.get("seed"),
        "scenario": record.get("scenario"),
        "fixtures": record.get("fixtures"),
        "operation_class": record.get("measurement", {}).get("operation_class")
            if is_record(record.get("measurement")) else None,
        "load": load_profile,
        "timeout_ms": record.get("timeout_ms"),
        "context": context,
    }
    need(profile["seed"] is not None, f"{label} has no seed")
    need(isinstance(profile["scenario"], str) and profile["scenario"], f"{label} has no scenario")
    return profile


def validate_environment_machine(record: dict, profile: dict, label: str) -> None:
    environment = record.get("environment")
    if not isinstance(environment, dict):
        return
    for key in ("os", "arch"):
        if key in environment:
            need(str(environment[key]).lower() == str(profile[key]).lower(),
                 f"{label} {key} differs from its separate machine profile")
    if "host" in environment:
        need(environment["host"] == profile["id"], f"{label} host label differs from its machine profile")


def match_metadata(record: dict, load: dict, evidence: dict | None, expected_variant: str, label: str,
                   *, require_repeat: bool = True) -> tuple[str, str, int | None]:
    environment = record.get("environment", {})
    variant = load.get("variant") if isinstance(load, dict) else None
    if not variant and isinstance(environment, dict):
        variant = environment.get("variant")
    if not variant and isinstance(evidence, dict):
        variant = evidence.get("variant")
    need(variant == expected_variant,
         f"{label} variant is {variant!r}, expected {expected_variant}")
    if is_record(environment) and environment.get("variant") not in (None, "unmatched"):
        need(environment["variant"] == expected_variant, f"{label} conflicting environment variant")
    match_id = load.get("match_id") if isinstance(load, dict) else None
    if not match_id and isinstance(environment, dict):
        match_id = environment.get("match_id")
    if not match_id and isinstance(evidence, dict):
        match_id = evidence.get("match_id")
    match_id = required_text(match_id, f"{label}.match_id")
    repeat = load.get("repeat") if isinstance(load, dict) else None
    if repeat is None and isinstance(evidence, dict):
        repeat = evidence.get("repeat")
    if repeat is None and not require_repeat:
        return variant, match_id, None
    return variant, match_id, integer(repeat, f"{label}.repeat")


def operation_metrics(record: dict, measurement: dict, label: str) -> tuple[dict, list[str]]:
    elapsed_ns = integer(measurement.get("elapsed_ns"), f"{label}.measurement.elapsed_ns", minimum=1)
    latency = required_object(measurement.get("latency"), f"{label}.measurement.latency")
    samples = latency.get("samples_ns")
    need(isinstance(samples, list) and all(isinstance(value, int) and not isinstance(value, bool)
                                           and value >= 0 for value in samples),
         f"{label} latency samples are missing or invalid")
    verified = integer(measurement.get("verified_operations"), f"{label}.verified_operations")
    need(len(samples) == verified and latency.get("sample_count") == verified,
         f"{label} latency sample count does not equal verified operations")
    minimum = integer(latency.get("minimum_sample_count"), f"{label}.latency.minimum_sample_count", minimum=1)
    need(minimum == integer(record["load"].get("minimum_latency_samples"),
                            f"{label}.load.minimum_latency_samples", minimum=1),
         f"{label} measurement and declared sample minimum differ")
    need(latency.get("status") == "sufficient" and len(samples) >= minimum,
         f"{label} latency samples are missing or insufficient")
    ordered = sorted(samples)
    p99 = ordered[(99 * len(ordered) + 99) // 100 - 1]
    need(latency.get("p99_ns") == p99, f"{label} p99 does not match its raw latency samples")
    ops_per_second = verified * 1_000_000_000 / elapsed_ns
    reported_rate = measurement.get("operations_per_second")
    if reported_rate is not None:
        finite_equal(reported_rate, ops_per_second, f"{label} verified operations per second")
    useful_bytes = integer(measurement.get("useful_bytes"), f"{label}.measurement.useful_bytes")
    bytes_rate = useful_bytes * 1_000_000_000 / elapsed_ns
    reported_bytes_rate = measurement.get("useful_bytes_per_second")
    if reported_bytes_rate is not None:
        finite_equal(reported_bytes_rate, bytes_rate, f"{label} verified useful bytes per second")
    return {
        "p99_ns": float(p99),
        "operations_per_second": ops_per_second,
        "useful_bytes_per_second": bytes_rate,
    }, []


def redis_script(record: dict, context: dict, label: str) -> str:
    """The Redis driver runs both scripts at each revision in alternating order."""
    case = record["scenario"]
    need(case in context["workload_cases"]["integrated_cache"],
         f"{label} Redis workload must belong to the integrated cache")
    script = required_text(record["load"].get("variant"), f"{label}.load.variant")
    need(script in REDIS_SCRIPTS, f"{label} must identify the native Redis script")
    need(record["measurement"].get("operation_class") == REDIS_WORKLOADS[case],
         f"{label} Redis operation class differs from its workload")
    need(isinstance(record.get("fixtures"), list), f"{label} needs a fixture list")
    required = {f.get("name") for f in record["fixtures"]
                if is_record(f) and f.get("required") is True and isinstance(f.get("name"), str)}
    need({"dedicated_loopback_redis", "known_size_negative_control"} <= required,
         f"{label} lacks the required Redis server or payload control")
    payload = integer(record["load"].get("payload_bytes"), f"{label}.payload_bytes", minimum=1)
    verified = integer(record["measurement"].get("verified_operations"), f"{label}.verified_operations")
    need(record["measurement"].get("useful_bytes") == payload * verified,
         f"{label} Redis useful bytes differ from verified payloads")
    control = required_object(record["load"].get("fixture_control"), f"{label}.fixture_control")
    env = required_object(record.get("environment"), f"{label}.environment")
    need(control.get("redis_fixture") == "dedicated_loopback"
         and control.get("same_length_corrupt_negative_control") == "rejected_before_run"
         and control.get("known_size_bytes") == str(payload)
         and env.get("redis_keyspace") == "mesh-cache-load-qualification",
         f"{label} needs the dedicated Redis load fixture")
    address = required_text(env.get("redis_address"), f"{label}.redis_address")
    endpoint = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([0-9]{1,5})", address)
    need(endpoint is not None and 0 < int(endpoint[1]) <= 65535,
         f"{label} requires a loopback Redis endpoint")
    prefix = required_text(env.get("fixture_key_prefix"), f"{label}.fixture_key_prefix")
    need(re.fullmatch(r"p[1-9][0-9]*", prefix) is not None,
         f"{label} requires the driver's process-specific Redis key prefix")
    return script


def direct_measurement_observations(issue: str, side: str, source: dict, expected_revision: str,
                                    profile: dict) -> tuple[list[dict], list[str]]:
    observations, reasons = [], []
    seen = set()
    seen_scenarios = set()
    redis_pairs = {}
    for line_number, record in enumerate(source["rows"], 1):
        if record.get("record_type") == "matched_comparison":
            continue
        label = f"#{issue} {side} line {line_number}"
        need(record.get("schema_version") == 1, f"{label} must use schema_version 1")
        normalize_revision(record, expected_revision, label)
        measurement = required_object(record.get("measurement"), f"{label}.measurement")
        load = required_object(record.get("load"), f"{label}.load")
        case = required_text(record.get("scenario"), f"{label}.scenario")
        seen_scenarios.add(case)
        script = redis_script(record, source["context"], label) if case in REDIS_WORKLOADS else None
        _, match_id, repeat = match_metadata(record, load, None, script or side, label)
        case_key = f"{issue}/{case}/match={match_id}"
        if script:
            case_key += f"/script={script}"
        pair_key = (case_key, repeat)
        need(pair_key not in seen, f"{label} duplicates case/repeat {pair_key}")
        seen.add(pair_key)
        portable_counts, row_reasons = count_fields(record, load, measurement, label)
        reasons.extend(row_reasons)
        if not required_fixtures(record, label):
            reasons.append(f"{label}: a required fixture was unavailable")
        if measurement.get("deadline_met") is not True:
            reasons.append(f"{label}: measurement missed its deadline")
        native_profile = measurement_profile(record, source["context"], label, measured_load=load)
        if script:
            # Fresh processes isolate their keys by PID. Preserve this value in
            # the raw record and match every other field, including the port.
            pair = redis_pairs.setdefault((case, match_id, repeat), {})
            pair[script] = canonical(native_profile)
            native_profile["environment"].pop("fixture_key_prefix")
            native_profile["redis_script"] = script
        elif case == "mesh-bench-call":
            # The RPC-only runner incorporates the repeat into its match ID.
            # Budget repeated observations of an identical workload together.
            # Pairing still checks the original match ID on each repeat.
            mode = required_text(native_profile["environment"].get("mode"), f"{label}.environment.mode")
            fingerprint = sha256(canonical(native_profile).encode("utf-8"))
            case_key = f"{issue}/{case}/{mode}/profile={fingerprint}"
        validate_environment_machine(record, profile, label)
        values, _ = operation_metrics(record, measurement, label)
        observations.append({
            "issue": issue,
            "side": side,
            "case_key": case_key,
            "case": case,
            "match_id": match_id,
            "repeat": repeat,
            "profile": native_profile,
            "values": values,
            "counts": portable_counts,
            "raw": record,
            "artifact_sha256": source["sha256"],
            "line": line_number,
        })
    need(observations, f"#{issue} {side} has no measurement records")
    for key, pair in redis_pairs.items():
        need(set(pair) == REDIS_SCRIPTS and len(set(pair.values())) == 1,
             f"#{issue} {side} requires both Redis scripts under matching conditions for {key}")
    if issue in ("349", "350"):
        expected_scenarios = {
            scenario
            for values in source["context"]["workload_cases"].values()
            for scenario in values
        }
        need(seen_scenarios == expected_scenarios,
             f"#{issue} {side} observed scenarios do not cover the explicit integrated cache/relay case map")
    return observations, reasons


def csv_numbers(value: object, label: str, *, integer_values: bool = False) -> list[float]:
    need(isinstance(value, str) and value, f"{label} is missing")
    parts = value.split(",")
    result = []
    for part in parts:
        try:
            parsed = float(part)
        except ValueError as error:
            raise GateError(f"{label} contains an invalid number") from error
        number(parsed, label, minimum=0)
        if integer_values:
            need(parsed.is_integer(), f"{label} must contain integer samples")
        result.append(parsed)
    return result


def shared_observations(issue: str, side: str, source: dict, expected_revision: str,
                        profile: dict) -> tuple[list[dict], list[str]]:
    observations, reasons = [], []
    seen_scenarios = set()
    for line_number, record in enumerate(source["rows"], 1):
        label = f"#{issue} {side} line {line_number}"
        need(record.get("schema_version") == 1, f"{label} must use schema_version 1")
        normalize_revision(record, expected_revision, label)
        case = required_text(record.get("scenario"), f"{label}.scenario")
        need(case in SHARED_SCENARIOS, f"{label} has an unexpected shared-mesh scenario {case}")
        need(case not in seen_scenarios, f"#{issue} {side} duplicates scenario {case}")
        seen_scenarios.add(case)
        evidence = required_object(record.get("evidence"), f"{label}.evidence")
        load = required_object(record.get("load"), f"{label}.load")
        _, match_id, _ = match_metadata(record, load, evidence, side, label, require_repeat=False)
        offered = integer(load.get("offered"), f"{label}.load.offered")
        completed = integer(load.get("completed"), f"{label}.load.completed")
        success = integer(record.get("success_count"), f"{label}.success_count")
        failure = integer(record.get("failure_count"), f"{label}.failure_count")
        need(offered == completed + failure and success == completed,
             f"{label} offered/completed/verified totals do not reconcile")
        reasons_for_row = []
        if offered != completed or failure or record.get("verdict") != "passed":
            reasons_for_row.append(f"{label}: offered={offered}, completed={completed}, verified={success}, "
                                   f"failures={failure}, verdict={record.get('verdict')}")
        if not required_fixtures(record, label):
            reasons_for_row.append(f"{label}: a required fixture was unavailable")
        cleanup = required_object(record.get("cleanup"), f"{label}.cleanup")
        if cleanup.get("teardown_completed") is not True or cleanup.get("scratch_removed") is not True:
            reasons_for_row.append(f"{label}: fixture teardown or scratch cleanup did not complete")

        if issue == "351":
            need(record.get("verdict") == "passed", f"{label} allocation runner did not pass")
            need(evidence.get("negative_control") == "none",
                 f"{label} allocation sample includes a synthetic negative control")
            operations = evidence_integer(evidence.get("operations_per_repeat"),
                                          f"{label}.operations_per_repeat", minimum=1)
            repeats = evidence_integer(evidence.get("repeats"), f"{label}.repeats", minimum=1)
            need(offered == operations * repeats, f"{label} operation count differs from allocation repeats")
            allocations = csv_numbers(evidence.get("allocations_by_repeat"), f"{label}.allocations_by_repeat",
                                      integer_values=True)
            peaks = csv_numbers(evidence.get("peak_extra_live_bytes_by_repeat"),
                                f"{label}.peak_extra_live_bytes_by_repeat", integer_values=True)
            need(len(allocations) == repeats and len(peaks) == repeats,
                 f"{label} allocation repeat samples are incomplete")
            values = {
                "allocations_per_operation": evidence_number(evidence.get("allocations_per_operation"),
                                                              f"{label}.allocations_per_operation", minimum=0),
                "requested_bytes_per_operation": evidence_number(evidence.get("requested_bytes_per_operation"),
                                                                  f"{label}.requested_bytes_per_operation", minimum=0),
                "peak_extra_live_bytes": evidence_number(evidence.get("peak_extra_live_bytes"),
                                                          f"{label}.peak_extra_live_bytes", minimum=0),
            }
            finite_equal(values["allocations_per_operation"], median_upper([v / operations for v in allocations]),
                         f"{label} allocations per operation")
            finite_equal(values["peak_extra_live_bytes"], median_upper(peaks), f"{label} peak extra live bytes")
            reallocations = evidence_number(evidence.get("reallocations_per_operation"),
                                            f"{label}.reallocations_per_operation", minimum=0)
            net_live = evidence_number(evidence.get("net_live_delta_bytes_per_operation"),
                                       f"{label}.net_live_delta_bytes_per_operation")
            if reallocations != 0 or net_live != 0:
                reasons_for_row.append(f"{label}: portable allocation invariants failed")
            # The runner emits the allocation metrics as per-scenario medians;
            # only allocation count and peak arrays are also present per repeat.
            # Keep one honest summary observation instead of cloning the
            # median requested-byte value into artificial repeat samples.
            repeat_ids = ["summary"]
            profiles_extra = {"operations_per_repeat": operations, "repeats": repeats,
                              "payload_bytes": evidence_integer(evidence.get("retained_buffer_bytes"),
                                                                 f"{label}.retained_buffer_bytes", minimum=1),
                              "warmup_operations": 256, "meter_feature": "peak-allocation"}
        else:
            need(record.get("verdict") == "passed", f"{label} CPU runner did not pass")
            need(evidence.get("negative_control") == "none",
                 f"{label} CPU sample includes a synthetic negative control")
            need(evidence.get("cpu_status") == "measured", f"{label} CPU counter is missing or unsupported")
            need(evidence.get("cpu_unit") == "retired_instructions", f"{label} CPU unit is unsupported")
            cpu_counter = required_text(evidence.get("cpu_counter"), f"{label}.cpu_counter")
            operations = evidence_integer(evidence.get("cpu_operations_per_repeat"),
                                          f"{label}.cpu_operations_per_repeat", minimum=1)
            repeats = evidence_integer(evidence.get("cpu_sample_count"), f"{label}.cpu_sample_count", minimum=1)
            totals = csv_numbers(evidence.get("cpu_total_by_repeat"), f"{label}.cpu_total_by_repeat",
                                 integer_values=True)
            costs = csv_numbers(evidence.get("cpu_cost_per_verified_operation_by_repeat"),
                                f"{label}.cpu_cost_per_verified_operation_by_repeat")
            need(len(totals) == repeats == len(costs) and all(total > 0 for total in totals),
                 f"{label} CPU counter repeats are incomplete")
            verified = evidence_integer(evidence.get("cpu_verified_operations"),
                                        f"{label}.cpu_verified_operations")
            need(verified == offered == operations * repeats,
                 f"{label} CPU denominator does not equal verified operations")
            for index, (total, cost) in enumerate(zip(totals, costs)):
                finite_equal(cost, total / operations, f"{label} CPU repeat {index} cost")
            values = {"retired_instructions_per_operation": evidence_number(
                evidence.get("cpu_cost_median_per_verified_operation"),
                f"{label}.cpu_cost_median_per_verified_operation", minimum=0,
            )}
            finite_equal(values["retired_instructions_per_operation"], median_upper(costs),
                         f"{label} CPU median")
            repeat_ids = list(range(repeats))
            profiles_extra = {"operations_per_repeat": operations, "repeats": repeats,
                              "payload_bytes": evidence_integer(evidence.get("payload_bytes"),
                                                                 f"{label}.payload_bytes", minimum=1),
                              "warmup_operations": evidence_integer(evidence.get("warmup_operations"),
                                                                    f"{label}.warmup_operations"),
                              "meter_feature": "cpu", "cpu_counter": cpu_counter}
            values_by_repeat = costs

        native_profile = measurement_profile(record, source["context"], label)
        native_profile["load"].pop("duration_ms", None)
        native_profile["shared_meter"] = profiles_extra
        validate_environment_machine(record, profile, label)
        if issue == "351":
            observations_for_case = [
                (repeat, {
                    "allocations_per_operation": values["allocations_per_operation"],
                    "requested_bytes_per_operation": values["requested_bytes_per_operation"],
                    "peak_extra_live_bytes": values["peak_extra_live_bytes"],
                })
                for repeat in repeat_ids
            ]
        else:
            observations_for_case = [
                (repeat, {"retired_instructions_per_operation": values_by_repeat[index]})
                for index, repeat in enumerate(repeat_ids)
            ]
        case_key = f"{issue}/{case}/match={match_id}"
        for repeat, metric_values in observations_for_case:
            observations.append({
                "issue": issue,
                "side": side,
                "case_key": case_key,
                "case": case,
                "match_id": match_id,
                "repeat": repeat,
                "profile": native_profile,
                "values": metric_values,
                "counts": {
                    "offered": offered,
                    "completed": completed,
                    "verified": success,
                    "failed": failure,
                    "timeouts": 0,
                    "rejections": 0,
                    "refusals": 0,
                    "errors": 0,
                },
                "raw": record,
                "artifact_sha256": source["sha256"],
                "line": line_number,
                "portable_reasons": reasons_for_row,
            })
        reasons.extend(reasons_for_row)
    need(seen_scenarios == SHARED_SCENARIOS,
         f"#{issue} {side} must contain exactly the five shared cache/peer/coordination scenarios")
    return observations, reasons


def mixed_sample(record: dict, side: str, revision: str, label: str) -> tuple[str, dict, dict]:
    """Replay the native #361 checks from the recorded plan, without trusting summaries."""
    normalize_revision(record, revision, label, outer=True)
    normalize_revision(record, revision, label)
    mode = required_text(record.get("mode"), f"{label}.mode")
    profile = required_text(record.get("profile"), f"{label}.profile")
    need(mode in ("h2", "h3") and profile.startswith("mixed-") and profile in MIXED["PROFILE_NAMES"],
         f"{label} requires an HTTP/2 or HTTP/3 mixed workload")
    settings = required_object(record.get("workload_settings"), f"{label}.workload_settings")
    for name in ("call_c", "min_samples", "bulk_k", "bulk_bytes", "duration_s", "workers", "streams"):
        integer(settings.get(name), f"{label}.{name}", minimum=1)
    for name in ("call_in", "call_out", "pause_ms", "warm_ms", "rpc_slots", "bulk_slots", "seed"):
        integer(settings.get(name), f"{label}.{name}")
    repeat = integer(settings.get("repeat"), f"{label}.repeat", minimum=1)
    order = MIXED["counterbalanced_order"](repeat)
    match = MIXED["match_id"](mode, profile, repeat, settings)
    need(integer(record.get("round"), label) == integer(record.get("repeat"), label) == repeat
         and record.get("pair_order") == order and integer(record.get("trial_order"), label) == order.index(side)
         and record.get("match_id") == match, f"{label} inconsistent counterbalanced match")
    need(integer(record.get("isolation"), label) == MIXED["SIDES"][side]
         and record.get("connections_per_peer") == 1
         and record.get("streams_per_connection") == settings["streams"]
         and record.get("rpc_slots") == settings["rpc_slots"]
         and record.get("bulk_slots") == settings["bulk_slots"],
         f"{label} workload and applied admission settings differ")
    phase = MIXED["phase_parts"](
        profile, side=side, match_id=match,
        **{key: settings[key] for key in ("repeat", "call_c", "call_in", "call_out", "bulk_k",
                                           "bulk_bytes", "pause_ms", "warm_ms", "duration_s", "min_samples")},
    )
    values, errors = MIXED["inspect_native_row"](
        record, mode=mode, profile=profile, side=side, revision=revision,
        match=match, expected_phase=phase, settings=settings,
    )
    need(not errors, f"{label} invalid mixed sample: " + " | ".join(errors))
    loads = {item["load"]: item for item in record["loads"]}
    return MIXED["normalized_phase"](phase), loads, values


def mixed_observations(side: str, source: dict, expected_revision: str, profile: dict) -> tuple[list[dict], list[str]]:
    observations, reasons, seen = [], [], set()
    for line_number, record in enumerate(source["rows"], 1):
        label = f"#361 {side} line {line_number}"
        phase, loads, checked = mixed_sample(record, side, expected_revision, label)
        call, bulk = loads["call"], loads["bulk"]
        measurement = call["measurement"]
        nested_load = measurement["load"]
        _, match_id, repeat = match_metadata(measurement, nested_load, None, side, label)
        client_node = integer(record.get("client_node"), f"{label}.client_node")
        link = required_text(record.get("link"), f"{label}.link")
        need("rate_mbit" in record and "mtu" in record, f"{label} lacks link metadata")
        if link == "loopback":
            need(record["rate_mbit"] is None and record["mtu"] is None,
                 f"{label} loopback link must be unshaped")
        else:
            number(record["rate_mbit"], f"{label}.rate_mbit", minimum=0)
            integer(record["mtu"], f"{label}.mtu", minimum=1)
        # The runner hashes the repeat into its match ID. Group a workload's
        # repeats for the budget, while comparing each match ID separately.
        case = f"{record['mode']}|{link}|{phase}|client={client_node}"
        case_key = f"361/{case}"
        need((case, repeat) not in seen, f"{label} duplicates case/repeat")
        seen.add((case, repeat))
        details = measurement["measurement"]
        call_counts, row_reasons = count_fields(measurement, nested_load, details, label)
        if not required_fixtures(measurement, label):
            row_reasons.append(f"{label}: a required fixture was unavailable")
        values, _ = operation_metrics(measurement, details, label)
        native_profile = measurement_profile(measurement, source["context"], label,
                                             measured_load=nested_load)
        outer_profile = {
            "phase": phase,
            "mode": record["mode"],
            "settings": required_text(record.get("settings"), f"{label}.settings"),
            "workload": {k: v for k, v in record["workload_settings"].items() if k != "repeat"},
            "link": link,
            "rate_mbit": record["rate_mbit"],
            "mtu": record["mtu"],
        }
        validate_environment_machine(measurement, profile, label)
        # Throughput counts verified completions within the timed window.
        # Latency follows submissions through drain. The runner reconciles both.
        calls = checked["call"]["done"]
        exchanges = checked["bulk"]["done"]
        bulk_rate = checked["bulk"]["bytes_per_second"]
        if bulk.get("mb_per_second") is not None:
            finite_equal(bulk["mb_per_second"], bulk_rate / 1_000_000,
                         f"{label} bulk throughput", tolerance=5.1e-4)
        observations.append({
            "issue": "361",
            "side": side,
            "case_key": case_key,
            "case": case,
            "match_id": match_id,
            "repeat": repeat,
            "profile": {"call": native_profile, "mixed_run": outer_profile},
            "values": {
                "p99_ns": values["p99_ns"],
                "verified_operations_per_second": calls * 1_000_000_000 / call["elapsed_ns"],
                "bulk_bytes_per_second": bulk_rate,
            },
            "counts": call_counts,
            "bulk": {
                "configured_concurrency": record["workload_settings"]["bulk_k"],
                "verified_exchanges": exchanges,
                "bytes": checked["bulk"]["useful_bytes"],
                "errors": bulk["errors"],
                "timeouts": checked["bulk"]["timeouts"],
                "refusals": checked["bulk"]["refusals"],
            },
            "raw": record,
            "artifact_sha256": source["sha256"],
            "line": line_number,
            "portable_reasons": row_reasons,
        })
        reasons.extend(row_reasons)
    need(observations, f"#361 {side} has no mixed-workload measurement records")
    return observations, reasons


def read_observations(manifest: dict, loaded: dict) -> tuple[dict[str, dict[str, list[dict]]], list[str]]:
    grouped: dict[str, dict[str, list[dict]]] = {}
    portable_reasons = []
    profiles = loaded["profiles"]
    for issue in ISSUES:
        grouped[issue] = {}
        for side in ("baseline", "candidate"):
            source = loaded["sources"][issue][side]
            expected = manifest[f"{side}_commit"]
            if issue in ("349", "350"):
                records, reasons = direct_measurement_observations(issue, side, source, expected,
                                                                   profiles[side])
            elif issue in ("351", "352"):
                records, reasons = shared_observations(issue, side, source, expected, profiles[side])
            else:
                records, reasons = mixed_observations(side, source, expected, profiles[side])
            grouped[issue][side] = records
            portable_reasons.extend(reasons)
        compare_observation_profiles(grouped[issue]["baseline"], grouped[issue]["candidate"], issue)
    return grouped, portable_reasons


def compare_observation_profiles(baseline: list[dict], candidate: list[dict], issue: str) -> None:
    def indexed(observations: list[dict], side: str) -> dict[tuple[str, str], dict]:
        result = {}
        for observation in observations:
            key = (observation["case_key"], str(observation["repeat"]))
            need(key not in result, f"#{issue} {side} duplicates comparison key {key}")
            result[key] = observation
        return result

    base, cand = indexed(baseline, "baseline"), indexed(candidate, "candidate")
    need(base.keys() == cand.keys(), f"#{issue} baseline and candidate case/repeat samples differ")
    for key in base:
        if canonical(base[key]["profile"]) != canonical(cand[key]["profile"]):
            raise GateError(f"#{issue} case {key[0]} has incomparable toolchain, features, load, "
                            "topology, link, connection, queue, payload, warmup, or duration")
        need(base[key]["match_id"] == cand[key]["match_id"], f"#{issue} match IDs differ")


def metric_observations(grouped: dict[str, dict[str, list[dict]]]) -> dict[str, dict[str, dict[str, list[dict]]]]:
    result = {metric: {"baseline": {}, "candidate": {}} for metric in METRICS}
    for issue in ISSUES:
        for side in ("baseline", "candidate"):
            for observation in grouped[issue][side]:
                key = observation["case_key"]
                values = observation["values"]
                mapping = []
                if issue in ("349", "361"):
                    mapping.append(("tail_latency", {"p99_ns": values["p99_ns"]}))
                if issue == "350":
                    mapping.append(("verified_throughput", {
                        "operations_per_second": values["operations_per_second"],
                        "useful_bytes_per_second": values["useful_bytes_per_second"],
                    }))
                if issue == "351":
                    mapping.append(("allocations", values))
                if issue == "352":
                    mapping.append(("cpu", values))
                if issue == "361":
                    mapping.append(("mixed_workload", {
                        "verified_operations_per_second": values["verified_operations_per_second"],
                        "bulk_bytes_per_second": values["bulk_bytes_per_second"],
                    }))
                for metric, metric_values in mapping:
                    result[metric][side].setdefault(key, []).append({
                        "repeat": str(observation["repeat"]),
                        "values": metric_values,
                        "observation": observation,
                    })
    for metric in METRICS:
        need(bool(result[metric]["baseline"]), f"{metric} has no baseline samples")
        need(result[metric]["baseline"].keys() == result[metric]["candidate"].keys(),
             f"{metric} baseline and candidate case sets differ")
        for key in result[metric]["baseline"]:
            base = sorted(result[metric]["baseline"][key], key=lambda item: item["repeat"])
            cand = sorted(result[metric]["candidate"][key], key=lambda item: item["repeat"])
            need([item["repeat"] for item in base] == [item["repeat"] for item in cand],
                 f"{metric} case {key} has missing or mismatched repeats")
    return result


def source_digests(loaded: dict) -> dict:
    return {
        issue: {
            side: loaded["sources"][issue][side]["sha256"]
            for side in ("baseline", "candidate")
        }
        for issue in ISSUES
    }


def basis_summary(items: list[dict], field: str) -> dict:
    return summary([number(item["values"].get(field), f"baseline {field}") for item in items])


def validate_budget(budget_path: Path, manifest: dict, loaded: dict, metric_data: dict) -> dict:
    budget = load_json(budget_path, "reviewed budget")
    need(budget.get("schema") == 1 and budget.get("gate") == "mesh-performance-budgets",
         "budget must use schema 1 and gate mesh-performance-budgets")
    need(budget.get("status") == "reviewed", "host performance budgets have not been marked reviewed")
    required_text(budget.get("reviewed_by"), "budget.reviewed_by")
    required_text(budget.get("rationale"), "budget.rationale")
    timestamp = required_text(budget.get("reviewed_at"), "budget.reviewed_at")
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as error:
        raise GateError("budget.reviewed_at must be an ISO-8601 timestamp with an explicit timezone") from error
    need(parsed.tzinfo is not None and parsed.utcoffset() is not None,
         "budget.reviewed_at must include an explicit timezone")
    need(budget.get("baseline_commit") == manifest["baseline_commit"]
         and budget.get("candidate_commit") == manifest["candidate_commit"],
         "reviewed budget is bound to different source revisions")
    budget_profiles = required_object(budget.get("machine_profiles"), "budget.machine_profiles")
    need(canonical(budget_profiles) == canonical(loaded["profiles"]),
         "reviewed budget is bound to a different machine profile")
    budget_sources = required_object(budget.get("source_artifact_sha256"), "budget.source_artifact_sha256")
    need(canonical(budget_sources) == canonical(source_digests(loaded)),
         "reviewed budget is bound to different raw measurement artifacts")
    metrics = required_object(budget.get("metrics"), "budget.metrics")
    need(set(metrics) == set(METRICS), "reviewed budget must contain exactly the five performance metrics")
    for metric in METRICS:
        spec = required_object(metrics[metric], f"budget.metrics.{metric}")
        required_text(spec.get("basis_method"), f"budget.metrics.{metric}.basis_method")
        cases = required_object(spec.get("cases"), f"budget.metrics.{metric}.cases")
        need(set(cases) == set(metric_data[metric]["baseline"]),
             f"reviewed {metric} case set differs from measured samples")
        for case_key, item in cases.items():
            label = f"budget.metrics.{metric}.cases.{case_key}"
            item = required_object(item, label)
            basis = required_object(item.get("measured_baseline"), f"{label}.measured_baseline")
            observations = metric_data[metric]["baseline"][case_key]
            fields = list(observations[0]["values"])
            need(set(basis) == set(fields), f"{label} measured_baseline fields differ from the metric")
            for field in fields:
                expected = basis_summary(observations, field)
                supplied = required_object(basis[field], f"{label}.measured_baseline.{field}")
                need(set(supplied) == set(expected), f"{label}.{field} baseline basis is incomplete")
                for statistic, value in expected.items():
                    if statistic == "count":
                        need(integer(supplied[statistic], f"{label}.{field}.baseline count", minimum=1) == value,
                             f"{label}.{field} baseline sample count is not measured")
                    else:
                        finite_equal(supplied[statistic], value,
                                     f"{label}.{field} baseline {statistic}")
            need(item.get("baseline_artifact_sha256") == loaded["sources"][case_key.split("/", 1)[0]]["baseline"]["sha256"],
                 f"{label} measured basis references the wrong baseline artifact")
    return budget


def numeric_limit(item: dict, field: str, label: str, *, positive: bool = False) -> float:
    return number(item.get(field), f"{label}.{field}", minimum=0 if not positive else 1e-300)


def ratio(value: float, limit: float, direction: str) -> float:
    if direction == "lower":
        if limit == 0:
            return 0.0 if value == 0 else 1.0 + value
        return value / limit
    if limit == 0:
        return math.inf
    return value / limit


def metric_case_result(metric: str, case_key: str, base_items: list[dict], cand_items: list[dict],
                       budget_case: dict) -> dict:
    fields = list(base_items[0]["values"])
    need(all(set(item["values"]) == set(fields) for item in [*base_items, *cand_items]),
         f"{metric} case {case_key} has inconsistent metric fields")
    limits = {}
    metric_directions = {}
    if metric == "tail_latency":
        limits = {"p99_ns": numeric_limit(budget_case, "max_ns", case_key)}
        metric_directions = {"p99_ns": "lower"}
    elif metric == "verified_throughput":
        limits = {
            "operations_per_second": numeric_limit(budget_case, "min_operations_per_second", case_key, positive=True),
            "useful_bytes_per_second": numeric_limit(budget_case, "min_useful_bytes_per_second", case_key, positive=True),
        }
        metric_directions = {field: "higher" for field in limits}
    elif metric == "allocations":
        limits = {
            "allocations_per_operation": numeric_limit(budget_case, "max_allocations_per_operation", case_key),
            "requested_bytes_per_operation": numeric_limit(budget_case, "max_requested_bytes_per_operation", case_key),
            "peak_extra_live_bytes": numeric_limit(budget_case, "max_peak_extra_live_bytes", case_key),
        }
        metric_directions = {field: "lower" for field in limits}
    elif metric == "cpu":
        limits = {"retired_instructions_per_operation": numeric_limit(
            budget_case, "max_retired_instructions_per_operation", case_key)}
        metric_directions = {"retired_instructions_per_operation": "lower"}
    else:
        limits = {
            "verified_operations_per_second": numeric_limit(
                budget_case, "min_verified_operations_per_second", case_key, positive=True),
            "bulk_bytes_per_second": numeric_limit(
                budget_case, "min_bulk_bytes_per_second", case_key, positive=True),
        }
        metric_directions = {field: "higher" for field in limits}

    need(set(fields) == set(limits), f"{metric} case {case_key} budget fields do not match samples")
    detail = {}
    scores = {"baseline": [], "candidate": []}
    passed = True
    for field, limit in limits.items():
        base_values = [number(item["values"][field], f"{case_key} baseline {field}") for item in base_items]
        cand_values = [number(item["values"][field], f"{case_key} candidate {field}") for item in cand_items]
        direction = metric_directions[field]
        base_score = (max(base_values) if direction == "lower" else min(base_values))
        cand_score = (max(cand_values) if direction == "lower" else min(cand_values))
        score_base_ratio = ratio(base_score, limit, direction)
        score_candidate_ratio = ratio(cand_score, limit, direction)
        field_passed = cand_score <= limit if direction == "lower" else cand_score >= limit
        passed = passed and field_passed
        scores["baseline"].append(score_base_ratio)
        scores["candidate"].append(score_candidate_ratio)
        detail[field] = {
            "direction": direction,
            "unit": "retired instructions per verified operation"
                if field == "retired_instructions_per_operation" else
                "allocations per operation" if field == "allocations_per_operation" else
                "bytes per second" if field.endswith("bytes_per_second") else
                "nanoseconds" if field == "p99_ns" else
                "bytes per operation" if field == "requested_bytes_per_operation" else
                "bytes" if field == "peak_extra_live_bytes" else "verified operations per second",
            "baseline": summary(base_values),
            "candidate": summary(cand_values),
            "limit": limit,
            "decision_sample": "maximum" if direction == "lower" else "minimum",
            "status": "passed" if field_passed else "failed",
        }
    direction = "higher" if metric in ("verified_throughput", "mixed_workload") else "lower"
    normalized_baseline = min(scores["baseline"]) if direction == "higher" else max(scores["baseline"])
    normalized_candidate = min(scores["candidate"]) if direction == "higher" else max(scores["candidate"])
    return {
        "case": case_key,
        "direction": direction,
        "unit": "fraction of reviewed per-case limit",
        "baseline": normalized_baseline,
        "candidate": normalized_candidate,
        "budget": 1.0,
        "status": "passed" if passed else "failed",
        "fields": detail,
    }


def build_metric_report(metric_data: dict, budget: dict, portable_reasons: list[str]) -> dict:
    output = {}
    metric_directions = {
        "tail_latency": "lower",
        "verified_throughput": "higher",
        "allocations": "lower",
        "cpu": "lower",
        "mixed_workload": "higher",
    }
    for metric in METRICS:
        cases = []
        budget_cases = budget["metrics"][metric]["cases"]
        for case_key in sorted(metric_data[metric]["baseline"]):
            result = metric_case_result(
                metric,
                case_key,
                metric_data[metric]["baseline"][case_key],
                metric_data[metric]["candidate"][case_key],
                budget_cases[case_key],
            )
            cases.append(result)
        direction = metric_directions[metric]
        scores = [case["candidate"] for case in cases]
        base_scores = [case["baseline"] for case in cases]
        candidate_value = min(scores) if direction == "higher" else max(scores)
        baseline_value = min(base_scores) if direction == "higher" else max(base_scores)
        passed = all(case["status"] == "passed" for case in cases) and not portable_reasons
        output[metric] = {
            "status": "passed" if passed else "failed",
            "direction": direction,
            "candidate": candidate_value,
            "baseline": baseline_value,
            "budget": 1.0,
            "unit": "fraction of reviewed per-case limit",
            "basis_method": budget["metrics"][metric]["basis_method"],
            "comparisons": cases,
        }
    return output


def make_pairs(grouped: dict[str, dict[str, list[dict]]]) -> list[tuple[dict, dict]]:
    pairs = []
    for issue in ISSUES:
        indexed = {}
        for side in ("baseline", "candidate"):
            indexed[side] = {
                (item["case_key"], str(item["repeat"])): item
                for item in grouped[issue][side]
            }
        need(indexed["baseline"].keys() == indexed["candidate"].keys(),
             f"#{issue} raw sample pair is incomplete")
        for key in sorted(indexed["baseline"]):
            pairs.append((indexed["baseline"][key], indexed["candidate"][key]))
    return pairs


def count_totals(grouped: dict[str, dict[str, list[dict]]], side: str) -> tuple[dict, dict]:
    # A CPU record contributes multiple repeat observations. The same native
    # file can also supply both latency and throughput. Count it once in each
    # relevant issue, and once overall, by immutable input and line number.
    fields = ("offered", "completed", "verified", "failed", "timeouts", "rejections", "refusals", "errors")

    def totals(records):
        return {key: sum(record[key] for record in records.values()) for key in fields}

    unique, per_issue = {}, {}
    for issue in ISSUES:
        records = {}
        for observation in grouped[issue][side]:
            key = observation["artifact_sha256"], observation["line"]
            counts = observation["counts"].copy()
            if issue == "361":
                for field in ("errors", "refusals", "timeouts"):
                    counts[field] += observation["bulk"][field]
            need(unique.setdefault(key, counts) == counts, f"#{issue} conflicting counts for the same input")
            records[key] = counts
        per_issue[issue] = totals(records)
    return totals(unique), per_issue


def bulk_totals(grouped: dict[str, dict[str, list[dict]]], side: str) -> dict:
    rows = [item["bulk"] for item in grouped["361"][side]]
    return {
        "verified_exchanges": sum(row["verified_exchanges"] for row in rows),
        "transferred_bytes": sum(row["bytes"] for row in rows),
        "errors": sum(row["errors"] for row in rows),
        "refusals": sum(row["refusals"] for row in rows),
        "timeouts": sum(row["timeouts"] for row in rows),
    }


def run_controls(metrics: dict, grouped: dict, budget: dict) -> dict:
    # These controls exercise the decision rules independently of whether the
    # real candidate passes. Never edit the measurements or copy latency arrays.
    passing = regressed = True
    for metric in METRICS:
        case = metrics[metric]["comparisons"][0]
        key, fields = case["case"], case["fields"]
        limits = {name: field["limit"] for name, field in fields.items()}
        case_budget = budget["metrics"][metric]["cases"][key]
        boundary = [{"values": limits}]
        control = metric_case_result(metric, key, boundary, boundary, case_budget)
        passing &= control["status"] == "passed"
        for name, field in fields.items():
            outside = math.nextafter(field["limit"], math.inf if field["direction"] == "lower" else 0.0)
            changed = [{"values": {**limits, name: outside}}]
            result = metric_case_result(metric, key, boundary, changed, case_budget)
            regressed &= result["status"] == "failed" and result["fields"][name]["status"] == "failed"

    def rejected(issue, candidates):
        try:
            compare_observation_profiles(grouped[issue]["baseline"], candidates, "control")
        except GateError:
            return True
        return False

    original = grouped["349"]["candidate"]
    first = original[0]
    profile = {**first["profile"], "changed_by_control": True}
    incomparable = rejected("349", [{**first, "profile": profile}, *original[1:]])
    missing_sample = rejected("350", grouped["350"]["candidate"][:-1])
    return {
        "passing": "passed" if passing else "rejected",
        "deliberately_regressed": "rejected" if regressed else "passed",
        "incomparable": "rejected" if incomparable else "passed",
        "missing_sample": "rejected" if missing_sample else "passed",
    }


def benchmark_bytes(pairs: list[tuple[dict, dict]], candidate_commit: str,
                    digests: dict) -> bytes:
    lines = []
    for baseline, candidate in pairs:
        line = {
            "source_commit": candidate_commit,
            "source_clean": True,
            "variant": f"mesh-performance-issue-{candidate['issue']}",
            "source_issue": int(candidate["issue"]),
            "case": candidate["case_key"],
            "repeat": candidate["repeat"],
            "match_id": candidate["match_id"],
            "baseline_commit": baseline["raw"].get("revision", baseline["raw"].get("source_commit")),
            "candidate_revision": candidate_commit,
            "source_artifact_sha256": digests[candidate["issue"]],
            "measurement_profile": candidate["profile"],
            "baseline_counts": baseline["counts"],
            "candidate_counts": candidate["counts"],
            "baseline_bulk": baseline.get("bulk"),
            "candidate_bulk": candidate.get("bulk"),
            "baseline_raw": baseline["raw"],
            "candidate_raw": candidate["raw"],
        }
        lines.append(canonical(line))
    return ("\n".join(lines) + "\n").encode("utf-8")


def verify_git_pins(repository: Path, baseline: str, candidate: str) -> None:
    def git(*args: str) -> str:
        result = subprocess.run(["git", "-C", str(repository), *args], capture_output=True, text=True)
        if result.returncode:
            raise GateError(f"cannot resolve pinned commits in repository: {result.stderr.strip()}")
        return result.stdout.strip()

    for name, commit in (("baseline", baseline), ("candidate", candidate)):
        resolved = git("rev-parse", "--verify", f"{commit}^{{commit}}")
        need(resolved == commit, f"{name} commit is not present as the exact full revision")
    result = subprocess.run(["git", "-C", str(repository), "merge-base", "--is-ancestor", baseline, candidate],
                            capture_output=True, text=True)
    need(result.returncode == 0, "pinned prior baseline is not an ancestor of the candidate")


def json_report_bytes(value: dict) -> bytes:
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def atomic_write(path: Path, data: bytes) -> None:
    if path.exists() and path.is_symlink():
        raise GateError(f"refusing to replace symbolic-link output {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(data)
            stream.flush()
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def output_path(path: Path) -> Path:
    # Resolve parent aliases while preserving a final symlink for atomic_write
    # to reject instead of following it to an arbitrary target.
    return path.parent.resolve() / path.name


def compare_command(args: argparse.Namespace) -> int:
    manifest_path = args.comparison.resolve()
    manifest = load_json(manifest_path, "comparison manifest")
    # Re-load through the validated path helper after retaining the manifest bytes for the receipt.
    manifest_data = manifest_path.read_bytes()
    need(json.loads(manifest_data) == manifest, "comparison manifest changed while being read")
    manifest, loaded = load_input_manifest(manifest_path)
    verify_git_pins(args.repository.resolve(), manifest["baseline_commit"], manifest["candidate_commit"])
    grouped, portable_reasons = read_observations(manifest, loaded)
    metric_data = metric_observations(grouped)
    budget = validate_budget(args.budgets.resolve(), manifest, loaded, metric_data)
    metrics = build_metric_report(metric_data, budget, portable_reasons)
    baseline_counts, baseline_counts_by_issue = count_totals(grouped, "baseline")
    candidate_counts, candidate_counts_by_issue = count_totals(grouped, "candidate")
    portable_ok = not portable_reasons and all(
        candidate_counts[key] == 0 and baseline_counts[key] == 0
        for key in ("failed", "timeouts", "rejections", "refusals", "errors")
    )
    controls = run_controls(metrics, grouped, budget)
    benchmark = benchmark_bytes(make_pairs(grouped), manifest["candidate_commit"], source_digests(loaded))
    report = {
        "schema": 1,
        "gate": "mesh-performance",
        "status": "passed" if portable_ok and all(metric["status"] == "passed" for metric in metrics.values())
            and controls["passing"] == "passed"
            and all(value == "rejected" for key, value in controls.items() if key != "passing")
            else "failed",
        "candidate_commit": manifest["candidate_commit"],
        "baseline_commit": manifest["baseline_commit"],
        "raw_results_sha256": sha256(benchmark),
        "comparison_manifest_sha256": sha256(manifest_data),
        "reviewed_budget_sha256": sha256(args.budgets.resolve().read_bytes()),
        "machine_profiles": loaded["profiles"],
        "source_artifact_sha256": source_digests(loaded),
        "portable_correctness": {
            "status": "passed" if portable_ok else "failed",
            "rules": [
                "offered work reconciles with completed, verified, and failed counts",
                "latency samples and CPU/allocation denominators use verified work",
                "required fixtures and cleanup checks pass",
                "candidate and baseline timeouts, refusals, and errors are reported separately",
                "mixed RPCs and bulk transfers overlap on one dial with verified request and reply byte totals",
            ],
            "failures": portable_reasons,
        },
        "metrics": metrics,
        "baseline_counts": baseline_counts,
        "candidate_counts": candidate_counts,
        "baseline_mixed_bulk": bulk_totals(grouped, "baseline"),
        "candidate_mixed_bulk": bulk_totals(grouped, "candidate"),
        "counts_by_issue": {"baseline": baseline_counts_by_issue, "candidate": candidate_counts_by_issue},
        "negative_controls": controls,
        "budget_review": {
            "status": budget["status"],
            "reviewed_by": budget["reviewed_by"],
            "reviewed_at": budget["reviewed_at"],
            "rationale": budget["rationale"],
        },
    }
    report_path = output_path(args.report)
    benchmark_path = output_path(args.benchmark)
    need(report_path != benchmark_path, "report and benchmark output paths must be distinct")
    protected_inputs = {
        manifest_path,
        args.budgets.resolve(),
        *(loaded["sources"][issue][side]["path"].resolve()
          for issue in ISSUES for side in ("baseline", "candidate")),
    }
    need(report_path not in protected_inputs and benchmark_path not in protected_inputs,
         "output paths must not overwrite the comparison manifest, reviewed budget, or raw input artifacts")
    atomic_write(benchmark_path, benchmark)
    atomic_write(report_path, json_report_bytes(report))
    if report["status"] != "passed":
        print("mesh-performance gate failed; inspect the per-metric decisions", file=sys.stderr)
        return 2
    print(f"mesh-performance gate passed; raw paired samples: {benchmark_path}")
    return 0


def inspect_command(args: argparse.Namespace) -> int:
    manifest, loaded = load_input_manifest(args.comparison.resolve())
    grouped, _ = read_observations(manifest, loaded)
    metric_data = metric_observations(grouped)
    result = {
        "schema": 1,
        "gate": "mesh-performance-case-inventory",
        "baseline_commit": manifest["baseline_commit"],
        "candidate_commit": manifest["candidate_commit"],
        "machine_profiles": loaded["profiles"],
        "source_artifact_sha256": source_digests(loaded),
        "metrics": {
            metric: {
                key: {
                    "baseline": {field: summary([item["values"][field] for item in items])
                                 for field in items[0]["values"]},
                    "candidate": {field: summary([item["values"][field] for item in metric_data[metric]["candidate"][key]])
                                  for field in items[0]["values"]},
                }
                for key, items in sorted(metric_data[metric]["baseline"].items())
            }
            for metric in METRICS
        },
    }
    print(json.dumps(result, sort_keys=True, indent=2))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inspect = commands.add_parser("inspect", help="validate inputs and list measured case keys and summaries")
    inspect.add_argument("--comparison", required=True, type=Path)
    inspect.set_defaults(run=inspect_command)
    compare = commands.add_parser("compare", help="apply reviewed budgets and emit #374 evidence")
    compare.add_argument("--comparison", required=True, type=Path)
    compare.add_argument("--budgets", required=True, type=Path)
    compare.add_argument("--repository", type=Path, default=Path(__file__).resolve().parent.parent)
    compare.add_argument("--report", required=True, type=Path, help="write performance.json")
    compare.add_argument("--benchmark", required=True, type=Path, help="write benchmark.jsonl")
    compare.set_defaults(run=compare_command)
    args = parser.parse_args()
    try:
        return args.run(args)
    except (ValueError, OSError, UnicodeError, TypeError, KeyError) as error:
        print(f"mesh-performance gate blocked: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
