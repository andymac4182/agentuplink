#!/usr/bin/env python3
"""Run matched RPC and bulk mesh loads with and without isolation.

Use --link loopback for local H2/H3 trials, or the mesh-bench.py Linux
namespace topology for shaped links. Supply a previously built benchmark binary.
Each output line is a native mesh_bench row with comparison metadata added.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import runpy
import platform
import signal
import statistics
import subprocess
import sys
import tempfile
from typing import Any


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUNNER = ROOT / "scripts" / "mesh-bench.py"
PROFILE_NAMES = (
    "rpc-only",
    "bulk-up",
    "bulk-down",
    "bulk-down-paused",
    "mixed-up",
    "mixed-down",
    "mixed-down-paused",
)
REVISION_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
SIDES = {"baseline": 0, "candidate": 1}
PEER_NATIVE_MODES = {"h2": "http2", "h3": "h3"}
PEER_CARRIERS = {"h2": "http2", "h3": "http3"}
PEER_MAX_CALLERS = 4_096
PEER_MAX_STREAM_BODY_BYTES = 256 * 1024
PEER_CALL_ENVELOPE_BYTES = 1_200
PEER_MIN_CONN_WINDOW_BYTES = PEER_MAX_STREAM_BODY_BYTES
PEER_MAX_CONN_WINDOW_BYTES = 8 * 1024 * 1024


class ReportError(ValueError):
    """A run cannot be compared from the supplied native records."""


def integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ReportError(f"{label} must be an integer >= {minimum}")
    return value


def finite_number(value: Any, label: str, *, minimum: float = 0.0) -> float:
    if type(value) not in (int, float) or not math.isfinite(value) or value < minimum:
        raise ReportError(f"{label} must be a finite number >= {minimum}")
    return float(value)


def parse_revision(value: str, label: str) -> str:
    if not REVISION_RE.fullmatch(value):
        raise ValueError(f"{label} must be a full 40- or 64-character lowercase commit")
    return value


def phase_parts(profile: str, *, side: str, match_id: str, repeat: int,
                call_c: int, call_in: int, call_out: int, bulk_k: int,
                bulk_bytes: int, pause_ms: int, warm_ms: int,
                duration_s: int, min_samples: int,
                peer_measure: bool = False) -> str:
    """Build the existing mesh_bench phase grammar for one profile."""
    if profile not in PROFILE_NAMES:
        raise ValueError(f"unknown profile {profile}")
    native_variant = (
        ("unisolated" if side == "baseline" else "isolated")
        if peer_measure else side
    )
    call = (
        f"call,c={call_c},in={call_in},out={call_out},"
        f"{'wait=1,' if peer_measure else ''}warm={warm_ms},"
        f"dur={duration_s},min-samples={min_samples},variant={native_variant},"
        f"match={match_id},repeat={repeat}"
    )
    if profile == "rpc-only":
        return call

    direction = "up" if profile.endswith("up") else "down"
    paused = profile.endswith("paused")
    bulk = (
        f"bulk,dir={direction},k={bulk_k},bytes={bulk_bytes},"
        f"pause-ms={pause_ms if paused else 0},warm={warm_ms},dur={duration_s}"
    )
    if peer_measure:
        bulk += (
            f",min-samples={min_samples},variant={native_variant},"
            f"match={match_id},repeat={repeat}"
        )
    return f"{call}+{bulk}" if profile.startswith("mixed-") else bulk


def normalized_phase(phase: str) -> str:
    """Remove comparison-only call tags while keeping all workload controls."""
    normalized = []
    for load in phase.split("+"):
        fields = load.split(",")
        name = fields[0]
        values = []
        for field in fields[1:]:
            key, separator, value = field.partition("=")
            if separator and key in {"variant", "match", "repeat"}:
                continue
            values.append(field)
        normalized.append(",".join((name, *values)))
    return "+".join(normalized)


def phase_options(phase: str) -> dict[str, dict[str, str]]:
    result: dict[str, dict[str, str]] = {}
    for load in phase.split("+"):
        fields = load.split(",")
        name = fields[0]
        if not name or name in result:
            raise ReportError("phase has an empty or duplicated load name")
        values: dict[str, str] = {}
        for field in fields[1:]:
            key, separator, value = field.partition("=")
            if not separator or not key or key in values:
                raise ReportError(f"invalid phase field {field!r}")
            values[key] = value
        result[name] = values
    return result


def match_id(mode: str, profile: str, repeat: int, settings: dict[str, Any]) -> str:
    packed = json.dumps([mode, profile, repeat, settings], sort_keys=True,
                        separators=(",", ":")).encode()
    return hashlib.sha256(packed).hexdigest()[:24]


def _measurement_details(load: dict[str, Any]) -> dict[str, Any]:
    record = load.get("measurement")
    if not isinstance(record, dict):
        return {}
    details = record.get("measurement")
    return details if isinstance(details, dict) else {}


def class_snapshot(row: dict[str, Any], load: dict[str, Any]) -> dict[str, Any]:
    class_name = "rpc" if load.get("load") == "call" else "bulk"
    details = _measurement_details(load)
    peer_admission = row.get("peer_admission")
    if isinstance(peer_admission, dict):
        usage = peer_admission.get(f"{class_name}_queue")
        if isinstance(usage, dict):
            return usage
    for container in (row, load, details):
        for field in ("isolation_usage", "class_usage", "queue_usage", "isolation"):
            usage = container.get(field) if isinstance(container, dict) else None
            if isinstance(usage, dict) and isinstance(usage.get(class_name), dict):
                return usage[class_name]
    return {}


def same_typed_value(actual: Any, expected: Any) -> bool:
    if type(expected) in (int, bool):
        return type(actual) is type(expected) and actual == expected
    return actual == expected


def _counter_value(row: dict[str, Any], load: dict[str, Any], name: str) -> Any:
    usage = class_snapshot(row, load)
    for source in (usage, load, _measurement_details(load)):
        if name in source:
            return source[name]
    peer_admission = row.get("peer_admission")
    if isinstance(peer_admission, dict):
        resource_name = {
            "peak_charged_bytes": "charged_bytes",
            "peak_queue": "queued_work",
        }.get(name)
        resource = peer_admission.get(resource_name) if resource_name else None
        if isinstance(resource, dict) and "high_water" in resource:
            return resource["high_water"]
    return None


def load_counter(row: dict[str, Any], load: dict[str, Any], name: str) -> int:
    value = _counter_value(row, load, name)
    if name == "refusals" and value is None:
        queued = _counter_value(row, load, "queue_refusal_count")
        admission = _counter_value(row, load, "admission_refusal_count")
        if queued is not None and admission is not None:
            value = integer(queued, "queue_refusal_count") + integer(admission, "admission_refusal_count")
    elif name == "timeouts" and value is None:
        value = _counter_value(row, load, "deadline_count")
    return integer(value, f"{load.get('load', 'load')}.{name}")


def load_metric(row: dict[str, Any], load: dict[str, Any], name: str) -> float | int:
    value = _counter_value(row, load, name)
    aliases = {
        "peak_charged_bytes": ("charged_bytes_high_water", "bytes_high_water"),
        "peak_queue": ("queued_high_water",),
    }
    if value is None:
        for alias in aliases.get(name, ()):
            value = _counter_value(row, load, alias)
            if value is not None:
                break
    if value is None and name in ("queue_delay_total_ms", "queue_delay_max_ms"):
        peer_field = (
            "peer_open_wait_total_ms" if name == "queue_delay_total_ms"
            else "peer_open_wait_max_ms"
        )
        value = load.get(peer_field)
    if value is None and name in ("queue_delay_total_ms", "queue_delay_max_ms"):
        stem = "total_queue_delay" if name == "queue_delay_total_ms" else "max_queue_delay"
        for suffix, divisor in (("_micros", 1_000), ("_us", 1_000),
                                ("_ns", 1_000_000)):
            value = _counter_value(row, load, stem + suffix)
            if value is not None:
                value = finite_number(value, f"{stem}{suffix}") / divisor
                break
    if type(value) is int:
        return integer(value, f"{load.get('load', 'load')}.{name}")
    return finite_number(value, f"{load.get('load', 'load')}.{name}")


def _verified_latencies(latency: Any, verified: int | None, minimum: int) -> list[int] | None:
    """Require one raw latency per verified submission, including drained work."""
    if not isinstance(latency, dict) or latency.get("status") != "sufficient":
        return None
    samples = latency.get("samples_ns")
    if (not isinstance(samples, list) or len(samples) != verified or len(samples) < minimum
            or integer_or_none(latency.get("sample_count")) != verified
            or integer_or_none(latency.get("minimum_sample_count")) != minimum
            or any(type(v) is not int or v < 0 for v in samples)):
        return None
    return samples


def _inspect_standard_native_row(row: dict[str, Any], *, mode: str, profile: str, side: str,
                                 revision: str, match: str, expected_phase: str,
                                 settings: dict[str, Any],
                                 measurement_variant: str | None = None
                                 ) -> tuple[dict[str, Any], list[str]]:
    """Return validated useful work and every native-row qualification error."""
    label = f"{mode}/{profile}/{side}"
    errors: list[str] = []

    def check_integer(load: dict[str, Any], field: str, *, minimum: int = 0) -> int | None:
        try:
            return integer(load.get(field), f"{label}.{load.get('load', 'load')}.{field}",
                           minimum=minimum)
        except ReportError as error:
            errors.append(str(error))
            return None

    def check_counter(load: dict[str, Any], field: str) -> int | None:
        try:
            return load_counter(row, load, field)
        except ReportError as error:
            errors.append(str(error))
            return None

    def check_metric(load: dict[str, Any], field: str) -> float | int | None:
        try:
            return load_metric(row, load, field)
        except ReportError as error:
            errors.append(str(error))
            return None

    if row.get("failed"):
        errors.append(f"{label}: runner marked the row failed: {row['failed']}")
    if row.get("mode") != mode or row.get("phase") != expected_phase:
        errors.append(f"{label}: native mode or phase does not match the request")
    if row.get("variant") != side or row.get("source_commit") != revision:
        errors.append(f"{label}: variant or exact source revision does not match")
    if integer_or_none(row.get("actual_dials")) != 1:
        errors.append(f"{label}: expected exactly one actual peer dial")
    if profile.startswith("mixed-"):
        overlap = integer_or_none(row.get("overlapped_operations"))
        if overlap is None or overlap <= 0:
            errors.append(f"{label}: mixed phase did not report overlapping operations")
    try:
        parts = phase_options(expected_phase)
    except ReportError as error:
        return {}, [*errors, str(error)]
    loads = row.get("loads")
    if not isinstance(loads, list) or any(not isinstance(load, dict) for load in loads):
        return {}, [*errors, f"{label}: loads must be an array of objects"]
    load_map = {load.get("load"): load for load in loads}
    if len(load_map) != len(loads) or set(load_map) != set(parts):
        errors.append(f"{label}: phase and native load names differ")

    per_class: dict[str, Any] = {}
    expected_duration_ns = settings["duration_s"] * 1_000_000_000
    for name, params in parts.items():
        if name not in load_map:
            continue
        load = load_map[name]
        operation_errors = check_integer(load, "errors")
        if operation_errors not in (None, 0):
            errors.append(f"{label}.{name}: native load reported {operation_errors} errors")
        elapsed_ns = check_integer(load, "elapsed_ns", minimum=1)
        if elapsed_ns is not None and elapsed_ns != expected_duration_ns:
            errors.append(f"{label}.{name}: measured duration differs from the phase")
        refusals = check_counter(load, "refusals")
        timeouts = check_counter(load, "timeouts")
        if refusals or timeouts:
            errors.append(f"{label}.{name}: refusals={refusals}, timeouts={timeouts}")
        peak_charged_bytes = check_metric(load, "peak_charged_bytes")
        peak_queue = check_metric(load, "peak_queue")
        queue_delay_total_ms = check_metric(load, "queue_delay_total_ms")
        queue_delay_max_ms = check_metric(load, "queue_delay_max_ms")
        per_class[name] = {
            "refusals": refusals,
            "timeouts": timeouts,
            "peak_charged_bytes": peak_charged_bytes,
            "peak_queue": peak_queue,
            "queue_delay_total_ms": queue_delay_total_ms,
            "queue_delay_max_ms": queue_delay_max_ms,
        }

        if name == "call":
            done = check_integer(load, "done", minimum=1)
            samples = check_integer(load, "latency_samples", minimum=1)
            percentiles = {
                f"p{rank}_ms": check_metric(load, f"p{rank}_ms") for rank in (50, 95, 99)
            }
            # Throughput includes warmup calls finishing inside the window.
            # Latencies follow calls submitted in the window through drain.
            warm = check_integer(load, "warmup_completions")
            drained = check_integer(load, "drained_completions")
            if None not in (done, samples, warm, drained) and (
                done + drained != samples + warm or warm > min(done, settings["call_c"])
                or drained > min(samples, settings["call_c"])
            ):
                errors.append(f"{label}.call: latency sample count differs after warmup/drain reconciliation")
            input_bytes = int(params["in"])
            output_bytes = int(params["out"])
            verified_requests = check_integer(load, "verified_requests")
            verified_replies = check_integer(load, "verified_replies")
            request_bytes = check_integer(load, "verified_request_bytes")
            reply_bytes = check_integer(load, "verified_reply_bytes")
            useful_bytes = check_integer(load, "bytes")
            if done is not None:
                if verified_requests != done:
                    errors.append(f"{label}.call: not every counted request was verified")
                if verified_replies != done:
                    errors.append(f"{label}.call: not every counted reply was verified")
                if request_bytes != done * input_bytes:
                    errors.append(f"{label}.call: request byte total is inconsistent")
                if reply_bytes != done * output_bytes:
                    errors.append(f"{label}.call: reply byte total is inconsistent")
                if useful_bytes != done * (input_bytes + output_bytes):
                    errors.append(f"{label}.call: useful byte total is inconsistent")
            record = load.get("measurement")
            if not isinstance(record, dict) or record.get("schema_version") != 1:
                errors.append(f"{label}.call: missing schema 1 measurement record")
            else:
                if record.get("revision") != revision:
                    errors.append(f"{label}.call: measurement revision differs")
                nested_load = record.get("load")
                if not isinstance(nested_load, dict):
                    errors.append(f"{label}.call: missing nested measured load")
                else:
                    if (nested_load.get("duration_ms") != settings["duration_s"] * 1000
                            or nested_load.get("warmup_ms") != settings["warm_ms"]
                            or nested_load.get("payload_bytes") != input_bytes + output_bytes
                            or nested_load.get("connection_count") != 1
                            or nested_load.get("connection_reuse") is not True
                            or nested_load.get("concurrency") != settings["call_c"]
                            or nested_load.get("minimum_latency_samples") != settings["min_samples"]):
                        errors.append(f"{label}.call: nested measurement differs from the phase")
                    expected_variant = measurement_variant or side
                    if (nested_load.get("variant") != expected_variant or
                            nested_load.get("match_id") != match):
                        errors.append(f"{label}.call: nested comparison identity differs")
                    if nested_load.get("repeat") != settings["repeat"]:
                        errors.append(f"{label}.call: nested repeat differs")
                    if done is not None:
                        offered = integer_or_none(nested_load.get("offered"))
                        completed = integer_or_none(nested_load.get("completed"))
                        if completed != samples or offered != samples:
                            errors.append(f"{label}.call: offered/completed totals differ from the native row")
                details = record.get("measurement") if isinstance(record, dict) else None
                if not isinstance(details, dict):
                    errors.append(f"{label}.call: missing measurement counters")
                else:
                    verified = integer_or_none(details.get("verified_operations"))
                    failed = integer_or_none(details.get("failed_operations"))
                    nested_timeouts = integer_or_none(details.get("timeouts"))
                    rejections = integer_or_none(details.get("rejections"))
                    nested_refusals = integer_or_none(details.get("refusals"))
                    nested_errors = integer_or_none(details.get("errors"))
                    if verified != samples or failed != 0:
                        errors.append(f"{label}.call: measured successes/failures differ from verified calls")
                    if any(value is None or value != 0 for value in
                           (nested_timeouts, rejections, nested_refusals, nested_errors)):
                        errors.append(f"{label}.call: measured timeout, rejection, refusal or error count is nonzero/missing")
                    if record.get("success_count") != samples or record.get("failure_count") != 0:
                        errors.append(f"{label}.call: measurement record success/failure totals disagree")
                    if record.get("verdict") != "passed" or record.get("measurement", {}).get("deadline_met") is not True:
                        errors.append(f"{label}.call: measurement deadline or verdict did not pass")
                    latency = details.get("latency")
                    if not isinstance(latency, dict):
                        errors.append(f"{label}.call: missing raw latency samples")
                    else:
                        samples_ns = _verified_latencies(latency, verified, settings["min_samples"])
                        if samples_ns is None:
                            errors.append(f"{label}.call: raw latency sample count/status is invalid")
                        elif samples_ns:
                            ordered = sorted(samples_ns)
                            for rank in (50, 95, 99):
                                # Nearest rank, using integer arithmetic even on exact boundaries.
                                expected_ns = ordered[(rank * len(ordered) + 99) // 100 - 1]
                                if integer_or_none(latency.get(f"p{rank}_ns")) != expected_ns:
                                    errors.append(f"{label}.call: p{rank} does not match raw latency samples")
                                reported = percentiles[f"p{rank}_ms"]
                                if (reported is None or not math.isclose(
                                        reported, expected_ns / 1_000_000, rel_tol=0.0, abs_tol=0.00051)):
                                    errors.append(f"{label}.call: reported p{rank} differs from raw latency samples")
            per_class[name]["done"] = done
            per_class[name]["latency_samples"] = samples
            per_class[name].update(percentiles)
            per_class[name]["useful_bytes"] = useful_bytes

        elif name == "bulk":
            done = check_integer(load, "done", minimum=1)
            direction = params.get("dir", "down")
            payload = int(params["bytes"])
            input_bytes, output_bytes = (payload, 0) if direction == "up" else (0, payload)
            verified_requests = check_integer(load, "verified_requests")
            verified_replies = check_integer(load, "verified_replies")
            request_bytes = check_integer(load, "verified_request_bytes")
            reply_bytes = check_integer(load, "verified_reply_bytes")
            reported_bytes = check_integer(load, "bytes")
            valid_exchanges = (done is not None and verified_requests == done
                               and verified_replies == done
                               and request_bytes == done * input_bytes
                               and reply_bytes == done * output_bytes)
            if not valid_exchanges:
                errors.append(f"{label}.bulk: counted requests/replies are not fully verified")
            useful_bytes = done * (input_bytes + output_bytes) if valid_exchanges else 0
            if reported_bytes != useful_bytes:
                errors.append(f"{label}.bulk: useful bytes include refused or incomplete work")
            per_class[name]["done"] = done
            per_class[name]["useful_bytes"] = useful_bytes
            actual_window = elapsed_ns or expected_duration_ns
            per_class[name]["bytes_per_second"] = useful_bytes * 1_000_000_000 / actual_window
    return per_class, errors


def _peer_measure_errors(row: dict[str, Any], *, mode: str, profile: str, side: str,
                         revision: str, match: str, expected_phase: str,
                         settings: dict[str, Any]) -> list[str]:
    label = f"{mode}/{profile}/{side} peer-measure"
    errors: list[str] = []
    isolation = SIDES[side]
    peer = row.get("peer_admission")
    if not isinstance(peer, dict):
        return [f"{label}: missing real peer admission observations"]

    queue_slots = settings.get("queue_slots")
    conn_window = settings.get("conn_window")
    streams = settings.get("streams")
    rpc_slots = settings.get("rpc_slots")
    bulk_slots = settings.get("bulk_slots")
    workers = settings.get("workers")
    toolchain = settings.get("toolchain")
    if (type(queue_slots) is not int or type(conn_window) is not int or
            type(streams) is not int or type(rpc_slots) is not int or
            type(bulk_slots) is not int or type(workers) is not int or
            not isinstance(toolchain, str)):
        return [f"{label}: missing explicit peer-measure settings"]
    recorded_settings = row.get("peer_measure_settings")
    if (not isinstance(recorded_settings, dict) or
            type(recorded_settings.get("queue_slots")) is not int or
            type(recorded_settings.get("conn_window")) is not int or
            not isinstance(recorded_settings.get("toolchain"), str) or
            recorded_settings != {
                "queue_slots": queue_slots, "conn_window": conn_window,
                "toolchain": toolchain}):
        errors.append(f"{label}: row peer-measure settings differ from the campaign")

    native_mode = PEER_NATIVE_MODES.get(mode)
    if (peer.get("carrier") != PEER_CARRIERS.get(mode) or
            row.get("native_mode") != native_mode or row.get("adapter") != "relay"):
        errors.append(f"{label}: the production relay peer carrier or native mode differs")
    if type(peer.get("isolation")) is not int or peer.get("isolation") != isolation:
        errors.append(f"{label}: observed peer isolation differs from the requested policy")
    links = integer_or_none(peer.get("pool_links"))
    if links != 1 or integer_or_none(row.get("dials")) != links:
        errors.append(f"{label}: expected exactly one observed PeerClient link/dial")
    overlap = integer_or_none(peer.get("overlapped_operations"))
    if profile.startswith("mixed-") and (overlap is None or overlap <= 0):
        errors.append(f"{label}: real peer loads did not overlap")
    if row.get("phase") != expected_phase:
        errors.append(f"{label}: native phase differs from the requested phase")
    if (integer_or_none(row.get("connections_per_peer")) != 1 or
            integer_or_none(row.get("streams_per_connection")) != streams or
            integer_or_none(row.get("connection_body_bytes")) != conn_window):
        errors.append(f"{label}: native connection, stream, or byte window differs")

    resource_limits = {
        "connections": 1,
        "active_streams": streams,
        "queued_work": queue_slots,
        "charged_bytes": conn_window,
    }
    for resource_name, expected_limit in resource_limits.items():
        resource = peer.get(resource_name)
        if not isinstance(resource, dict):
            errors.append(f"{label}: missing real peer {resource_name} observation")
            continue
        observed: dict[str, int] = {}
        for field in ("used", "high_water", "limit", "refusals"):
            try:
                observed[field] = integer(resource.get(field),
                                          f"{label}.{resource_name}.{field}")
            except ReportError as error:
                errors.append(str(error))
        if observed.get("limit") != expected_limit:
            errors.append(f"{label}: peer {resource_name} limit differs from its explicit setting")
        if ("used" in observed and "high_water" in observed and
                observed["high_water"] < observed["used"]):
            errors.append(f"{label}: peer {resource_name} high-water is below current usage")
        if ("high_water" in observed and "limit" in observed and
                observed["high_water"] > observed["limit"]):
            errors.append(f"{label}: peer {resource_name} exceeded its admitted budget")
        if observed.get("refusals") != 0:
            errors.append(f"{label}: peer {resource_name} reported a refusal")
    for resource_name in ("active_streams", "charged_bytes"):
        resource = peer.get(resource_name)
        if isinstance(resource, dict) and integer_or_none(resource.get("high_water")) == 0:
            errors.append(f"{label}: peer {resource_name} recorded no real work")

    if isolation:
        for name, slots in (("rpc_queue", rpc_slots), ("bulk_queue", bulk_slots)):
            queue = peer.get(name)
            if not isinstance(queue, dict):
                errors.append(f"{label}: isolated policy omitted {name} class observations")
                continue
            required = (
                "active", "active_high_water", "queued", "queued_high_water",
                "saturation_count", "queue_refusal_count", "admission_refusal_count",
                "deadline_count", "cancellation_count", "queue_delay_total_us",
                "queue_delay_max_us",
            )
            values: dict[str, int] = {}
            for field in required:
                try:
                    values[field] = integer(queue.get(field), f"{label}.{name}.{field}")
                except ReportError as error:
                    errors.append(str(error))
            if (values.get("active_high_water", 0) > slots or
                    values.get("queued_high_water", 0) > queue_slots):
                errors.append(f"{label}: {name} exceeded its configured class or queue budget")
            if values.get("cancellation_count", 0) != 0:
                errors.append(f"{label}: {name} reported cancelled peer work")
            if values.get("queue_delay_max_us", 0) > values.get("queue_delay_total_us", 0):
                errors.append(f"{label}: {name} queue delay maximum exceeds its total")
    elif "rpc_queue" in peer or "bulk_queue" in peer:
        errors.append(f"{label}: unisolated run reported partitioned class queues")

    parts = phase_options(expected_phase)
    loads = row.get("loads")
    if not isinstance(loads, list) or any(not isinstance(load, dict) for load in loads):
        return [*errors, f"{label}: native loads must be an array of objects"]
    load_map = {load.get("load"): load for load in loads}
    if len(load_map) != len(loads) or set(load_map) != set(parts):
        errors.append(f"{label}: phase and native load names differ")

    expected_variant = "isolated" if isolation else "unisolated"
    for name, params in parts.items():
        load = load_map.get(name)
        if not isinstance(load, dict):
            continue
        record = load.get("measurement")
        if not isinstance(record, dict) or record.get("schema_version") != 1:
            errors.append(f"{label}.{name}: missing native measured peer record")
            continue
        details = record.get("measurement")
        plan = record.get("load")
        environment = record.get("environment")
        operation_class = "actual_peer_rpc" if name == "call" else "actual_peer_bulk"
        if (record.get("scenario") != "mesh-bench-actual-peer" or
                record.get("revision") != revision or record.get("toolchain") != toolchain):
            errors.append(f"{label}.{name}: source or actual-peer measurement scenario differs")
        expected_environment = {
            "mode": native_mode, "adapter": "relay",
            "peer_client_count": "1", "workers": str(workers),
        }
        if (not isinstance(environment, dict) or
                any(environment.get(key) != value
                    for key, value in expected_environment.items())):
            errors.append(f"{label}.{name}: native measurement omitted actual PeerClient settings")
        if not isinstance(plan, dict):
            errors.append(f"{label}.{name}: missing native measurement plan")
            continue
        concurrency = params.get("c") if name == "call" else params.get("k")
        expected_plan = {
            "duration_ms": settings["duration_s"] * 1000,
            "warmup_ms": 0,
            "connection_count": 1,
            "connection_reuse": True,
            "concurrency": int(concurrency),
            "minimum_latency_samples": settings["min_samples"],
            "match_id": match,
            "variant": expected_variant,
            "repeat": settings["repeat"],
        }
        if any(not same_typed_value(plan.get(field), value)
               for field, value in expected_plan.items()):
            errors.append(f"{label}.{name}: native measurement plan differs from the phase")
        native_limits = plan.get("resource_limits")
        expected_limits = {
            "peer_active_stream_limit": streams,
            "peer_queue_limit": queue_slots,
            "peer_charged_byte_limit": conn_window,
            "peer_rpc_slots": rpc_slots,
            "peer_bulk_slots": bulk_slots,
            "peer_isolation_enabled": isolation,
        }
        if (not isinstance(native_limits, dict) or
                native_limits.get("peer_admission_source") != "PeerClient" or
                any(native_limits.get(key) != str(value)
                    for key, value in expected_limits.items())):
            errors.append(f"{label}.{name}: false or missing actual peer policy evidence")
        if not isinstance(details, dict) or details.get("operation_class") != operation_class:
            errors.append(f"{label}.{name}: load did not measure its real peer class")
            continue

        try:
            delay_samples = integer(load.get("peer_open_wait_samples"),
                                    f"{label}.{name}.peer_open_wait_samples")
            delay_total = finite_number(load.get("peer_open_wait_total_ms"),
                                        f"{label}.{name}.peer_open_wait_total_ms")
            delay_max = finite_number(load.get("peer_open_wait_max_ms"),
                                      f"{label}.{name}.peer_open_wait_max_ms")
        except ReportError as error:
            errors.append(str(error))
        else:
            if delay_max > delay_total + 0.000001:
                errors.append(f"{label}.{name}: peer queue delay maximum exceeds its total")
            if delay_samples == 0 and (delay_total != 0 or delay_max != 0):
                errors.append(f"{label}.{name}: peer queue delay totals have no samples")

        try:
            outer_errors = integer(load.get("errors"), f"{label}.{name}.errors")
            refusals = integer(load.get("refusals"), f"{label}.{name}.refusals")
            timeouts = integer(load.get("timeouts"), f"{label}.{name}.timeouts")
            verified = integer(load.get("verified_operations"),
                               f"{label}.{name}.verified_operations", minimum=1)
            done = integer(load.get("done"), f"{label}.{name}.done", minimum=1)
        except ReportError as error:
            errors.append(str(error))
            continue
        if any(value != 0 for value in (outer_errors, refusals, timeouts)):
            errors.append(f"{label}.{name}: native peer work reported errors or refusal")
        if load.get("elapsed_ns") != settings["duration_s"] * 1_000_000_000:
            errors.append(f"{label}.{name}: measured duration differs from the phase")
        if verified != integer_or_none(details.get("verified_operations")):
            errors.append(f"{label}.{name}: native and measurement operation counters differ")
        maximum = integer_or_none(plan.get("max_operations"))
        if not maximum:
            errors.append(f"{label}.{name}: missing native measurement operation limit")
        elif verified >= maximum:
            errors.append(
                f"{label}.{name}: operation limit was reached ({maximum}); shorten the measurement window"
            )
        if (record.get("verdict") != "passed" or
                integer_or_none(record.get("failure_count")) != 0 or
                integer_or_none(details.get("failed_operations")) != 0 or
                details.get("deadline_met") is not True or
                any(integer_or_none(details.get(field)) != 0 for field in
                    ("timeouts", "rejections", "refusals", "errors"))):
            errors.append(f"{label}.{name}: measurement did not verify every peer operation")
        # Both peer classes use the closed-loop recorder. Latencies cover
        # submissions through drain. Only completions inside the window earn
        # throughput credit in _inspect_standard_native_row. There is no warmup.
        drained = integer_or_none(load.get("drained_completions"))
        if (integer_or_none(load.get("warmup_completions")) != 0
                or drained is None or not 0 <= drained <= int(concurrency)
                or done + drained != verified):
            errors.append(f"{label}.{name}: invalid in-window and drained operation counts")
        if any(integer_or_none(count) != verified for count in (
                load.get("latency_samples"), plan.get("offered"), plan.get("completed"),
                record.get("success_count"))):
            errors.append(f"{label}.{name}: submitted cohort differs from verified operations")
        if name == "bulk":
            payload = int(params["bytes"])
            latency = details.get("latency")
            if (integer_or_none(plan.get("payload_bytes")) != payload
                    or integer_or_none(details.get("useful_bytes")) != verified * payload):
                errors.append(f"{label}.bulk: measured bytes differ from the verified cohort")
            if _verified_latencies(latency, verified, settings["min_samples"]) is None:
                errors.append(f"{label}.bulk: invalid raw latency samples for the verified cohort")

        if isolation:
            class_name = "rpc_queue" if name == "call" else "bulk_queue"
            class_usage = peer.get(class_name)
            if isinstance(class_usage, dict):
                class_refusals = (
                    integer_or_none(class_usage.get("queue_refusal_count")) or 0
                ) + (integer_or_none(class_usage.get("admission_refusal_count")) or 0)
                if (class_refusals != refusals or
                        integer_or_none(class_usage.get("deadline_count")) != timeouts):
                    errors.append(f"{label}.{name}: class admission counters differ from load counters")
    return errors


def inspect_peer_native_row(row: dict[str, Any], *, mode: str, profile: str, side: str,
                            revision: str, match: str, expected_phase: str,
                            settings: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    native_variant = "isolated" if SIDES[side] else "unisolated"
    metrics, errors = _inspect_standard_native_row(
        row, mode=mode, profile=profile, side=side, revision=revision,
        match=match, expected_phase=expected_phase, settings=settings,
        measurement_variant=native_variant)
    errors.extend(_peer_measure_errors(
        row, mode=mode, profile=profile, side=side, revision=revision,
        match=match, expected_phase=expected_phase, settings=settings))
    return metrics, errors


def inspect_native_row(row: dict[str, Any], *, mode: str, profile: str, side: str,
                       revision: str, match: str, expected_phase: str,
                       settings: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    if (isinstance(row.get("peer_admission"), dict) or
            isinstance(row.get("peer_measure_settings"), dict)):
        return inspect_peer_native_row(
            row, mode=mode, profile=profile, side=side, revision=revision,
            match=match, expected_phase=expected_phase, settings=settings)
    return _inspect_standard_native_row(
        row, mode=mode, profile=profile, side=side, revision=revision,
        match=match, expected_phase=expected_phase, settings=settings)


def validate_native_row(row: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
    """Validate native work and raise on any failure."""
    per_class, errors = inspect_native_row(row, **kwargs)
    if errors:
        raise ReportError("; ".join(errors))
    return per_class


def counterbalanced_order(repeat: int) -> list[str]:
    return ["baseline", "candidate"] if repeat % 2 else ["candidate", "baseline"]


def validate_link(value: str) -> None:
    if value in ("veth", "loopback"):
        return
    pieces = value.split(":")
    if len(pieces) != 2:
        raise ValueError("--link must be loopback, veth or RTT_MS:LOSS_PERCENT")
    try:
        rtt_ms, loss_percent = (float(piece) for piece in pieces)
    except ValueError as error:
        raise ValueError("--link must be loopback, veth or RTT_MS:LOSS_PERCENT") from error
    if (not math.isfinite(rtt_ms) or rtt_ms < 0
            or not math.isfinite(loss_percent) or not 0 <= loss_percent <= 100):
        raise ValueError("--link RTT must be >= 0 and loss must be between 0 and 100")


def summarize(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for row in rows:
        groups.setdefault((row["mode"], row["profile"], row["variant"]), []).append(row)
    result = []
    for (mode, profile, side), samples in sorted(groups.items()):
        validated = [sample.get("validated", {}) for sample in samples]
        call_metrics = [item["call"] for item in validated if isinstance(item.get("call"), dict)]
        bulk_metrics = [item["bulk"] for item in validated if isinstance(item.get("bulk"), dict)]
        rates = [item["bytes_per_second"] for item in bulk_metrics
                 if isinstance(item.get("bytes_per_second"), (int, float))]

        def summarize_values(values):
            if not values:
                return None
            return {"min": min(values), "median": statistics.median(values), "max": max(values)}

        def peak_rss(process: str) -> int | None:
            values = [row.get("process_usage", {}).get(process, {}).get("peak_rss_bytes")
                      for row in samples]
            if not all(type(v) is int and v > 0 for v in values):
                return None
            return max(values)

        def delay(items: list[dict[str, Any]]) -> dict[str, Any] | None:
            totals = [float(item["queue_delay_total_ms"]) for item in items
                      if isinstance(item.get("queue_delay_total_ms"), (int, float))]
            maxima = [float(item["queue_delay_max_ms"]) for item in items
                      if isinstance(item.get("queue_delay_max_ms"), (int, float))]
            if not totals and not maxima:
                return None
            return {"total_ms": summarize_values(totals), "max_ms": summarize_values(maxima)}

        if rates:
            mean = statistics.fmean(rates)
            variation = statistics.pstdev(rates) / mean if mean else 0.0
            rate_summary = {
                "min_bytes_per_second": min(rates),
                "median_bytes_per_second": statistics.median(rates),
                "max_bytes_per_second": max(rates),
                "coefficient_of_variation": variation,
            }
        else:
            rate_summary = None
        result.append({
            "mode": mode,
            "profile": profile,
            "variant": side,
            "repeat_count": len(samples),
            "invalid_rows": sum(bool(sample.get("failed")) for sample in samples),
            **{f"rpc_{metric}": summarize_values([
                item[metric] for item in call_metrics if isinstance(item.get(metric), (int, float))
            ]) for metric in ("p50_ms", "p95_ms", "p99_ms")},
            "client_peak_rss_bytes": peak_rss("client"),
            "server_peak_rss_bytes": peak_rss("server"),
            "useful_bulk_throughput": rate_summary,
            "refusals": sum(item.get("refusals") or 0 for item in call_metrics + bulk_metrics),
            "timeouts": sum(item.get("timeouts") or 0 for item in call_metrics + bulk_metrics),
            "peak_charged_bytes": max(
                [int(item["peak_charged_bytes"]) for item in call_metrics + bulk_metrics
                 if isinstance(item.get("peak_charged_bytes"), (int, float))] or [0]),
            "peak_queue": max([int(item["peak_queue"]) for item in call_metrics + bulk_metrics
                               if isinstance(item.get("peak_queue"), (int, float))] or [0]),
            "rpc_queue_delay_ms": delay(call_metrics),
            "bulk_queue_delay_ms": delay(bulk_metrics),
        })
    return result


def load_threshold_policy(path: Path, mode_names: list[str], profiles: list[str],
                          *, baseline_revision: str, candidate_revision: str,
                          configuration_sha256: str) -> dict[str, Any]:
    try:
        policy = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read threshold policy {path}: {error}") from error
    if not isinstance(policy, dict) or policy.get("schema_version") != 1 or policy.get("status") != "reviewed":
        raise ValueError("threshold policy must declare schema_version 1 and status 'reviewed'")
    if (policy.get("baseline_revision") != baseline_revision
            or policy.get("candidate_revision") != candidate_revision
            or policy.get("configuration_sha256") != configuration_sha256):
        raise ValueError("threshold policy is bound to different revisions or run settings")
    for field in ("basis", "reviewed_by", "reviewed_at"):
        if not isinstance(policy.get(field), str) or not policy[field].strip():
            raise ValueError(f"threshold policy {field} must be non-empty")
    try:
        timestamp = datetime.fromisoformat(policy["reviewed_at"].replace("Z", "+00:00"))
    except ValueError as error:
        raise ValueError("threshold policy reviewed_at must be ISO-8601") from error
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise ValueError("threshold policy reviewed_at must include a timezone")
    limits = policy.get("limits")
    expected = {f"{mode}/{profile}" for mode in mode_names for profile in profiles}
    if not isinstance(limits, dict) or set(limits) != expected:
        raise ValueError("threshold policy limits must name every selected mode/profile exactly")
    for key, limit in limits.items():
        if not isinstance(limit, dict):
            raise ValueError(f"threshold policy limit {key} must be an object")
        profile = key.split("/", 1)[1]
        required = set()
        if profile == "rpc-only" or profile.startswith("mixed-"):
            required.add("max_p99_regression_percent")
        if profile.startswith("bulk-") or profile.startswith("mixed-"):
            required.add("min_bulk_throughput_ratio")
        if set(limit) != required | {"basis"}:
            raise ValueError(f"threshold policy limit {key} must contain {sorted(required)} and a per-profile basis")
        if not isinstance(limit.get("basis"), str) or not limit["basis"].strip():
            raise ValueError(f"threshold policy limit {key}.basis must be non-empty")
        for name, value in limit.items():
            if name == "basis":
                continue
            numeric = finite_number(value, f"{key}.{name}")
            if name == "min_bulk_throughput_ratio" and numeric <= 0:
                raise ValueError(f"{key}.{name} must be > 0")
    return policy


def compare_thresholds(rows: list[dict[str, Any]], policy: dict[str, Any]) -> list[str]:
    by_key: dict[tuple[str, str, int], dict[str, dict[str, Any]]] = {}
    for row in rows:
        key = (row["mode"], row["profile"], row["round"])
        by_key.setdefault(key, {})[row["variant"]] = row
    failures = []
    for (mode, profile, repeat), sides in sorted(by_key.items()):
        if set(sides) != {"baseline", "candidate"}:
            failures.append(f"{mode}/{profile}/repeat={repeat}: unmatched comparison")
            continue
        if any(sides[side].get("failed") for side in ("baseline", "candidate")):
            failures.append(f"{mode}/{profile}/repeat={repeat}: one or both native rows failed validation")
            continue
        limit = policy["limits"][f"{mode}/{profile}"]
        base, candidate = sides["baseline"]["validated"], sides["candidate"]["validated"]
        if "max_p99_regression_percent" in limit:
            base_p99 = base["call"]["p99_ms"]
            candidate_p99 = candidate["call"]["p99_ms"]
            max_p99 = base_p99 * (1 + float(limit["max_p99_regression_percent"]) / 100)
            if candidate_p99 > max_p99:
                failures.append(f"{mode}/{profile}/repeat={repeat}: candidate RPC p99 {candidate_p99:.3f} ms exceeds reviewed limit {max_p99:.3f} ms")
        if "min_bulk_throughput_ratio" in limit:
            base_rate = base["bulk"]["bytes_per_second"]
            candidate_rate = candidate["bulk"]["bytes_per_second"]
            ratio = candidate_rate / base_rate if base_rate else 0.0
            if ratio < float(limit["min_bulk_throughput_ratio"]):
                failures.append(f"{mode}/{profile}/repeat={repeat}: useful bulk throughput ratio {ratio:.4f} is below reviewed floor {limit['min_bulk_throughput_ratio']}")
    return failures


def run_namespace(args, binary, variant, phase, mode, serial, work_dir):
    tag = f"{(os.getpid() + serial) & 0xffff:04x}"
    raw_path = work_dir / f"native-{serial}.jsonl"
    command = [
        sys.executable, "-I", "-B", str(args.runner),
        "--link", args.link,
        "--variant", variant,
        "--phase", phase,
        "--rounds", "1",
        "--nodes", "2",
        "--rate", str(args.rate_mbit),
        "--buffer-ms", str(args.buffer_ms),
        "--tag", tag,
        "--work", str(work_dir / "mesh-work"),
        "--out", str(raw_path),
    ]
    if args.pin:
        command.append("--pin")
    environment = os.environ.copy()
    environment["MESH_BENCH"] = str(binary)
    environment["MESH_MTU"] = str(args.mtu)
    timeout = args.trial_timeout_s
    completed = None
    process_failure = None
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, env=environment, start_new_session=True)
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            completed = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        except subprocess.TimeoutExpired:
            process_failure = f"mesh-bench.py timed out after {timeout}s"
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
            completed = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            for node in range(2):
                subprocess.run(["ip", "netns", "del", f"mb{tag}-{node}"],
                               capture_output=True, check=False)
    except OSError as error:
        process_failure = f"could not start mesh-bench.py: {error}"
    raw_lines = raw_path.read_text(encoding="utf-8").splitlines() if raw_path.exists() else []
    row: dict[str, Any]
    if len(raw_lines) == 1:
        try:
            row = json.loads(raw_lines[0])
        except json.JSONDecodeError as error:
            row = {"failed": f"invalid native JSON: {error}", "mode": mode,
                   "phase": phase, "loads": []}
        if not isinstance(row, dict):
            row = {"failed": "native JSON row is not an object", "mode": mode,
                   "phase": phase, "loads": []}
    else:
        detail = (completed.stderr.strip() if completed else process_failure or "runner unavailable")
        row = {"failed": f"expected one native row, received {len(raw_lines)}; {detail}",
               "mode": mode, "phase": phase, "loads": []}
    if process_failure and not row.get("failed"):
        row["failed"] = process_failure
    if completed and completed.returncode != 0 and not row.get("failed"):
        row["failed"] = f"mesh-bench.py exited {completed.returncode}: {completed.stderr.strip()}"
    return row


def attach_process_usage(row, client, server):
    """Publish wait4 peaks separately. Summing two peaks would imply simultaneity."""
    row["process_usage"] = {"client": client, "server": server}
    resources = row.setdefault("resources", {})
    for name, usage in row["process_usage"].items():
        measured = {f"{name}_cpu_s": usage["cpu_s"],
                    f"{name}_rss_kib": (usage["peak_rss_bytes"] + 1023) // 1024}
        row.update(measured)
        resources.update(measured)


def run_loopback(args, binary, revision, phase, mode, isolation, work_dir):
    runner = args.loopback_runner
    artifact = runner["variant"](binary, revision, "relay")
    certs = work_dir / "certs"
    if not certs.exists():
        subprocess.run([binary, "gen", certs, "2"], check=True, timeout=30)
    options = {
        "conns": 1, "streams": args.streams, "rpc-slots": args.rpc_slots,
        "bulk-slots": args.bulk_slots, "workers": args.workers, "seed": args.seed,
        "measure": 1, "isolation": isolation, "revision": revision,
        "toolchain": args.toolchain,
    }
    peer_measure = bool(getattr(args, "peer_measure", False))
    native_mode = PEER_NATIVE_MODES[mode] if peer_measure else mode
    if peer_measure:
        options.update({
            "queue-slots": args.queue_slots,
            "conn-window": args.conn_window,
        })
    fields = [field for key, value in options.items() for field in (f"--{key}", str(value))]
    client_fields = ["--peer-measure", "1"] if peer_measure else []
    row, client, server = runner["run_local"](
        artifact, certs, phase, mode=native_mode, options=fields,
        client_options=client_fields, timeout=args.trial_timeout_s,
    )
    if any(item["cpu_s"] <= 0 or item["peak_rss_bytes"] <= 0 for item in (client, server)):
        row["failed"] = "missing process CPU or peak RSS"
    attach_process_usage(row, client, server)
    if peer_measure:
        row["native_mode"] = native_mode
        row["mode"] = mode
        row["actual_dials"] = row.get("dials")
        peer = row.get("peer_admission")
        if isinstance(peer, dict):
            row["overlapped_operations"] = peer.get("overlapped_operations")
    row.update(source_commit=args.runner_commit, source_clean=args.runner_clean)
    return row


def run_one(args: argparse.Namespace, *, side: str, mode: str, profile: str,
            repeat: int, order: list[str], serial: int, work_dir: Path) -> dict[str, Any]:
    revision = args.baseline_revision if side == "baseline" else args.candidate_revision
    binary = args.baseline_binary if side == "baseline" else args.candidate_binary
    isolation = SIDES[side]
    settings = {
        "call_c": args.call_c,
        "call_in": args.call_in,
        "call_out": args.call_out,
        "bulk_k": args.bulk_k,
        "bulk_bytes": args.bulk_bytes,
        "rpc_slots": args.rpc_slots,
        "bulk_slots": args.bulk_slots,
        "pause_ms": args.pause_ms,
        "warm_ms": args.warm_ms,
        "duration_s": args.duration_s,
        "min_samples": args.min_samples,
        "streams": args.streams,
        "workers": args.workers,
        "seed": args.seed,
        "repeat": repeat,
    }
    if args.peer_measure:
        settings.update({
            "queue_slots": args.queue_slots,
            "conn_window": args.conn_window,
            "toolchain": args.toolchain,
        })
    identity = match_id(mode, profile, repeat, settings)
    phase = phase_parts(profile, side=side, match_id=identity, repeat=repeat,
                        call_c=args.call_c, call_in=args.call_in, call_out=args.call_out,
                        bulk_k=args.bulk_k, bulk_bytes=args.bulk_bytes,
                        pause_ms=args.pause_ms, warm_ms=args.warm_ms,
                        duration_s=args.duration_s, min_samples=args.min_samples,
                        peer_measure=args.peer_measure)
    common_settings = (
        f"adapter=relay conns=1 streams={args.streams} rpc-slots={args.rpc_slots} "
        f"bulk-slots={args.bulk_slots} workers={args.workers} "
        f"seed={args.seed} toolchain={args.toolchain}"
    )
    if args.peer_measure:
        common_settings += (
            f" peer-measure=1 queue-slots={args.queue_slots}"
            f" conn-window={args.conn_window}"
        )
    variant = f"{side}:{mode} {common_settings} isolation={isolation} measure=1 revision={revision}"
    if args.link == "loopback":
        row = run_loopback(args, binary, revision, phase, mode, isolation, work_dir)
    else:
        row = run_namespace(args, binary, variant, phase, mode, serial, work_dir)
    if args.peer_measure:
        peer = row.get("peer_admission")
        row["isolation"] = peer.get("isolation") if isinstance(peer, dict) else None
        row["peer_measure_settings"] = {
            "queue_slots": args.queue_slots,
            "conn_window": args.conn_window,
            "toolchain": args.toolchain,
        }
    native_fields = [
        ("phase", phase),
        ("connections_per_peer", 1),
        ("streams_per_connection", args.streams),
    ]
    if args.peer_measure:
        native_fields.append(("isolation", isolation))
    else:
        native_fields.extend((("rpc_slots", args.rpc_slots), ("bulk_slots", args.bulk_slots)))
    for field, expected in native_fields:
        if row.get(field) != expected:
            row.setdefault("failed", f"native {field} differs from requested workload")
    runner_commit = row.get("source_commit")
    runner_clean = row.pop("source_clean", None)
    row.update({
        "variant": side,
        "profile": profile,
        "round": repeat,
        "repeat": repeat,
        "match_id": identity,
        "pair_order": order,
        "trial_order": order.index(side),
        "revision": revision,
        "source_commit": revision,
        "commit": revision[:8],
        "runner_source_commit": runner_commit,
        "runner_source_clean": runner_clean,
        "binary_sha256": args.binary_digests[side],
        "settings": common_settings,
        "link": args.link,
        "rate_mbit": args.rate_mbit,
        "mtu": args.mtu,
        "client_node": 0,
        "connection_limits": {
            "connections_per_peer": 1,
            "actual_dials": row.get("actual_dials"),
            "streams_per_connection": args.streams,
            "rpc_slots": args.rpc_slots,
            "bulk_slots": args.bulk_slots,
        },
        "workload_settings": settings,
    })
    metrics, validation_errors = inspect_native_row(
        row, mode=mode, profile=profile, side=side, revision=revision,
        match=identity, expected_phase=phase, settings=settings)
    row["validated"] = metrics
    if validation_errors:
        row["failed"] = "; ".join(validation_errors)
    return row


def _peer_budget_signature(row: dict[str, Any]) -> tuple[Any, ...]:
    peer = row.get("peer_admission")
    if not isinstance(peer, dict):
        return ()
    return tuple(
        (name, peer.get(name, {}).get("limit") if isinstance(peer.get(name), dict) else None)
        for name in ("connections", "active_streams", "queued_work", "charged_bytes")
    )


def validate_peer_pairs(rows: list[dict[str, Any]]) -> list[str]:
    """Require each same-revision isolation pair to carry the same real budgets."""
    by_key: dict[tuple[str, str, int], dict[str, dict[str, Any]]] = {}
    for row in rows:
        key = (row.get("mode"), row.get("profile"), row.get("repeat"))
        by_key.setdefault(key, {})[row.get("variant")] = row
    failures = []
    for (mode, profile, repeat), sides in sorted(by_key.items()):
        label = f"{mode}/{profile}/repeat={repeat}"
        if set(sides) != {"baseline", "candidate"}:
            failures.append(f"{label}: peer-measure pair is incomplete")
            for row in sides.values():
                row["failed"] = f"{label}: peer-measure pair is incomplete"
            continue
        baseline, candidate = sides["baseline"], sides["candidate"]
        reasons = []
        if (baseline.get("revision") != candidate.get("revision") or
                baseline.get("binary_sha256") != candidate.get("binary_sha256")):
            reasons.append("binary source or digest differs")
        if baseline.get("match_id") != candidate.get("match_id"):
            reasons.append("matched measurement identity differs")
        if baseline.get("peer_measure_settings") != candidate.get("peer_measure_settings"):
            reasons.append("explicit peer-measure settings differ")
        if _peer_budget_signature(baseline) != _peer_budget_signature(candidate):
            reasons.append("observed peer admission budgets differ")
        if normalized_phase(baseline.get("phase", "")) != normalized_phase(candidate.get("phase", "")):
            reasons.append("native workload phases differ")
        if reasons:
            detail = "; ".join(reasons)
            failures.append(f"{label}: {detail}")
            for row in (baseline, candidate):
                existing = row.get("failed")
                row["failed"] = f"{existing}; {label}: {detail}" if existing else f"{label}: {detail}"
    return failures


def positive_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an integer") from error
    if result <= 0:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return result


def integer_or_none(value: Any) -> int | None:
    if type(value) is not int or value < 0:
        return None
    return value


def validate_shared_stream_limits(streams: int, rpc_slots: int, bulk_slots: int) -> None:
    if rpc_slots + bulk_slots > streams:
        raise ValueError("--rpc-slots plus --bulk-slots exceeds the shared --streams limit")


def nonnegative_int(value: str) -> int:
    try:
        result = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("expected an integer") from error
    if result < 0:
        raise argparse.ArgumentTypeError("expected a non-negative integer")
    return result


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    result.add_argument("--runner", type=Path, default=DEFAULT_RUNNER,
                        help="existing mesh-bench.py topology and phase runner")
    result.add_argument("--baseline-binary", type=Path, required=True)
    result.add_argument("--baseline-revision", required=True)
    result.add_argument("--candidate-binary", type=Path, required=True)
    result.add_argument("--candidate-revision", required=True)
    result.add_argument("--mode", choices=("h2", "h3"), action="append",
                        help="repeat to run both; default: h2 and h3")
    result.add_argument("--profile", choices=PROFILE_NAMES, action="append",
                        help="repeatable; default: all. For #374 inputs, select mixed-* only")
    result.add_argument("--rounds", type=positive_int, default=4,
                        help="even number of counterbalanced baseline/candidate pairs")
    result.add_argument("--link", required=True,
                        help="loopback (unshaped), veth or RTT_MS:LOSS_PERCENT")
    result.add_argument("--rate-mbit", type=float, default=1000)
    result.add_argument("--buffer-ms", type=float, default=50)
    result.add_argument("--mtu", type=positive_int, default=1500)
    result.add_argument("--pin", action="store_true")
    result.add_argument("--streams", type=positive_int, default=4)
    result.add_argument("--rpc-slots", type=positive_int, default=2)
    result.add_argument("--bulk-slots", type=positive_int, default=2)
    result.add_argument("--queue-slots", type=positive_int,
                        help="explicit peer admission queue budget; requires --peer-measure")
    result.add_argument("--conn-window", type=positive_int,
                        help="explicit peer charged-byte budget; requires --peer-measure")
    result.add_argument("--peer-measure", action="store_true",
                        help="opt in to real PeerClient admission measurements on loopback")
    result.add_argument("--workers", type=positive_int, default=2)
    result.add_argument("--call-c", type=positive_int, default=2)
    result.add_argument("--call-in", type=nonnegative_int, default=256)
    result.add_argument("--call-out", type=nonnegative_int, default=1024)
    result.add_argument("--bulk-k", type=positive_int, default=4)
    result.add_argument("--bulk-bytes", type=positive_int, default=1_048_576)
    result.add_argument("--pause-ms", "--paused-reader-ms", dest="pause_ms",
                        type=nonnegative_int, default=1000,
                        help="reader hold for paused-download profiles; other phases use pause-ms=0")
    result.add_argument("--warm-ms", type=nonnegative_int, default=1000)
    result.add_argument("--duration-s", type=positive_int, default=5)
    result.add_argument("--min-samples", type=positive_int, default=100)
    result.add_argument("--seed", type=nonnegative_int, default=741)
    result.add_argument("--toolchain", required=True,
                        help="toolchain used to build the supplied benchmark binaries")
    result.add_argument("--trial-timeout-s", type=positive_int, default=330)
    result.add_argument("--baseline-out", type=Path, required=True,
                        help="new JSONL artifact containing baseline native rows")
    result.add_argument("--candidate-out", type=Path, required=True,
                        help="new JSONL artifact containing candidate native rows")
    group = result.add_mutually_exclusive_group(required=True)
    group.add_argument("--threshold-policy", type=Path,
                       help="reviewed JSON thresholds and per-profile measured basis; no values are supplied here")
    group.add_argument("--calibration-only", action="store_true",
                       help="collect and summarize measurements without a pass/fail budget")
    return result


def validate_args(args: argparse.Namespace) -> tuple[list[str], list[str]]:
    args.baseline_revision = parse_revision(args.baseline_revision, "--baseline-revision")
    args.candidate_revision = parse_revision(args.candidate_revision, "--candidate-revision")
    if not args.runner.is_file():
        raise ValueError(f"mesh-bench runner does not exist: {args.runner}")
    args.runner = args.runner.resolve()
    for label, binary in (("baseline", args.baseline_binary), ("candidate", args.candidate_binary)):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError(f"{label} benchmark binary is not an executable file: {binary}")
    args.baseline_binary = args.baseline_binary.resolve()
    args.candidate_binary = args.candidate_binary.resolve()
    args.binary_digests = {
        "baseline": hashlib.sha256(args.baseline_binary.read_bytes()).hexdigest(),
        "candidate": hashlib.sha256(args.candidate_binary.read_bytes()).hexdigest(),
    }
    if args.rounds < 2 or args.rounds % 2:
        raise ValueError("--rounds must be even and >= 2 for counterbalanced order")
    if args.rate_mbit <= 0 or not math.isfinite(args.rate_mbit):
        raise ValueError("--rate-mbit must be finite and > 0")
    if args.buffer_ms < 0 or not math.isfinite(args.buffer_ms):
        raise ValueError("--buffer-ms must be finite and >= 0")
    validate_link(args.link)
    if args.link == "loopback":
        if args.pin or (args.rate_mbit, args.buffer_ms, args.mtu) != (1000, 50, 1500):
            raise ValueError("loopback does not configure pinning, link rate, buffer or MTU")
        args.rate_mbit = args.buffer_ms = args.mtu = None
    if not args.toolchain.strip() or any(character.isspace() for character in args.toolchain):
        raise ValueError("--toolchain must be a non-empty token without whitespace")
    modes = args.mode or ["h2", "h3"]
    profiles = args.profile or list(PROFILE_NAMES)
    if len(modes) != len(set(modes)) or len(profiles) != len(set(profiles)):
        raise ValueError("mode and profile selections must not contain duplicates")
    paused_profiles = any(profile.endswith("paused") for profile in profiles)
    if paused_profiles and args.pause_ms <= 0:
        raise ValueError("paused-reader profiles require --pause-ms > 0")
    validate_shared_stream_limits(args.streams, args.rpc_slots, args.bulk_slots)
    if args.call_in == 0 and args.call_out == 0:
        raise ValueError("small-call payload must contain request or reply bytes")
    if len({args.baseline_out.resolve(), args.candidate_out.resolve()}) != 2:
        raise ValueError("baseline and candidate output paths must differ")
    for path in (args.baseline_out, args.candidate_out):
        if os.path.lexists(path) or not path.parent.is_dir():
            raise ValueError(f"choose a new output path in an existing directory: {path}")
    if args.peer_measure:
        if args.link != "loopback":
            raise ValueError("--peer-measure requires --link loopback; shaped namespace scheduling is not peer admission")
        if set(modes) != {"h2", "h3"}:
            raise ValueError("--peer-measure requires both --mode h2 and --mode h3")
        if (args.baseline_revision != args.candidate_revision or
                args.baseline_binary != args.candidate_binary or
                args.binary_digests["baseline"] != args.binary_digests["candidate"]):
            raise ValueError("--peer-measure requires one binary path, digest, and exact revision for both isolation phases")
        if args.queue_slots is None or args.conn_window is None:
            raise ValueError("--peer-measure requires explicit --queue-slots and --conn-window")
        if not 1 <= args.queue_slots <= 65_536:
            raise ValueError("--queue-slots must be in 1..=65536 for --peer-measure")
        if not PEER_MIN_CONN_WINDOW_BYTES <= args.conn_window <= PEER_MAX_CONN_WINDOW_BYTES:
            raise ValueError(
                f"--conn-window must be in {PEER_MIN_CONN_WINDOW_BYTES}..={PEER_MAX_CONN_WINDOW_BYTES} bytes for --peer-measure"
            )
        if max(args.streams, args.rpc_slots, args.bulk_slots) > 4_096:
            raise ValueError("--peer-measure stream and class limits must be in 1..=4096")
        if args.workers > 32:
            raise ValueError("--workers must be in 1..=32 for --peer-measure")
        if args.rpc_slots + args.bulk_slots != args.streams:
            raise ValueError("--peer-measure requires --rpc-slots + --bulk-slots == --streams")
        if args.warm_ms != 0:
            raise ValueError("--peer-measure requires --warm-ms 0")
        if args.duration_s > 300 or args.min_samples > 1_000_000:
            raise ValueError("--peer-measure bounds duration to 300 seconds and samples to 1000000")
        if paused_profiles and args.pause_ms > 59_999:
            raise ValueError("--pause-ms must be below 60000 for --peer-measure")
        has_call = any(profile == "rpc-only" or profile.startswith("mixed-")
                       for profile in profiles)
        has_bulk = any(profile.startswith("bulk-") or profile.startswith("mixed-")
                       for profile in profiles)
        if has_call and (args.call_in == 0 or args.call_out == 0):
            raise ValueError("--peer-measure call phases require positive --call-in and --call-out")
        if ((has_bulk and args.bulk_bytes > PEER_MAX_STREAM_BODY_BYTES) or
                (has_call and (args.call_in + PEER_CALL_ENVELOPE_BYTES >
                               PEER_MAX_STREAM_BODY_BYTES or
                               args.call_out > PEER_MAX_STREAM_BODY_BYTES))):
            raise ValueError("--peer-measure payloads must fit the 256 KiB peer stream body limit")
        callers = (args.call_c if has_call else 0) + (args.bulk_k if has_bulk else 0)
        if callers < 1 or callers > PEER_MAX_CALLERS:
            raise ValueError("--peer-measure offered class concurrency must be in 1..=4096")
        minimum_timeout = args.duration_s + (65 if has_call else 10)
        if args.trial_timeout_s < minimum_timeout:
            raise ValueError(
                f"--trial-timeout-s must be at least {minimum_timeout} for this bounded peer phase"
            )
    elif args.queue_slots is not None or args.conn_window is not None:
        raise ValueError("--queue-slots and --conn-window require --peer-measure")
    settings = {
        "modes": modes,
        "profiles": profiles,
        "rounds": args.rounds,
        "link": args.link,
        "rate_mbit": args.rate_mbit,
        "buffer_ms": args.buffer_ms,
        "mtu": args.mtu,
        "pin": args.pin,
        "streams": args.streams,
        "rpc_slots": args.rpc_slots,
        "bulk_slots": args.bulk_slots,
        "workers": args.workers,
        "call_c": args.call_c,
        "call_in": args.call_in,
        "call_out": args.call_out,
        "bulk_k": args.bulk_k,
        "bulk_bytes": args.bulk_bytes,
        "pause_ms": args.pause_ms,
        "warm_ms": args.warm_ms,
        "duration_s": args.duration_s,
        "min_samples": args.min_samples,
        "seed": args.seed,
        "toolchain": args.toolchain,
        "binary_sha256": args.binary_digests,
        "baseline_revision": args.baseline_revision,
        "candidate_revision": args.candidate_revision,
    }
    if args.peer_measure:
        settings.update({
            "peer_measure": True,
            "queue_slots": args.queue_slots,
            "conn_window": args.conn_window,
        })
    if args.link == "loopback":
        settings["host"] = {"system": platform.system(), "release": platform.release(),
                            "arch": platform.machine(), "cpus": os.cpu_count()}
    args.configuration_sha256 = hashlib.sha256(
        json.dumps(settings, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    args.experiment_settings = settings
    return modes, profiles


def atomic_write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as stream:
            for row in rows:
                stream.write(json.dumps(row, sort_keys=True, allow_nan=False) + "\n")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        modes, profiles = validate_args(args)
        policy = None
        if args.threshold_policy:
            policy = load_threshold_policy(
                args.threshold_policy, modes, profiles,
                baseline_revision=args.baseline_revision,
                candidate_revision=args.candidate_revision,
                configuration_sha256=args.configuration_sha256)
        if args.link == "loopback":
            # Load both the loopback helper and its native-row parser once.
            # A checkout can change during a long series of matched trials.
            args.loopback_runner = runpy.run_path(str(ROOT / "scripts" / "mesh-loopback.py"))
            args.runner_commit = subprocess.check_output(
                ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
            args.runner_clean = not subprocess.check_output(
                ["git", "status", "--porcelain", "--untracked-files=no"], cwd=ROOT, text=True)
        elif sys.platform != "linux" or os.geteuid() != 0:
            raise ValueError("the real mesh-bench namespace harness requires Linux and root")

        settings = {
            "call_c": args.call_c,
            "call_in": args.call_in,
            "call_out": args.call_out,
            "bulk_k": args.bulk_k,
            "bulk_bytes": args.bulk_bytes,
            "pause_ms": args.pause_ms,
            "warm_ms": args.warm_ms,
            "duration_s": args.duration_s,
            "min_samples": args.min_samples,
            "streams": args.streams,
            "rpc_slots": args.rpc_slots,
            "bulk_slots": args.bulk_slots,
            "workers": args.workers,
            "seed": args.seed,
        }
        rows_by_side: dict[str, list[dict[str, Any]]] = {"baseline": [], "candidate": []}
        serial = 0
        with tempfile.TemporaryDirectory(prefix="mesh-mixed-load-") as temporary:
            work_dir = Path(temporary)
            for repeat in range(1, args.rounds + 1):
                pair_order = counterbalanced_order(repeat)
                for mode in modes:
                    for profile in profiles:
                        for side in pair_order:
                            serial += 1
                            row = run_one(args, side=side, mode=mode, profile=profile,
                                          repeat=repeat, order=pair_order, serial=serial,
                                          work_dir=work_dir)
                            rows_by_side[side].append(row)

        all_rows = rows_by_side["baseline"] + rows_by_side["candidate"]
        peer_pair_failures = validate_peer_pairs(all_rows) if args.peer_measure else []
        summaries = summarize(all_rows)
        invalid_rows = [row for row in all_rows if row.get("failed")]
        threshold_failures = compare_thresholds(all_rows, policy) if policy else []
        threshold_failures.extend(peer_pair_failures)
        if invalid_rows:
            threshold_failures.insert(0, f"{len(invalid_rows)} native row(s) failed validation")
        atomic_write_jsonl(args.baseline_out, rows_by_side["baseline"])
        atomic_write_jsonl(args.candidate_out, rows_by_side["candidate"])
        print(json.dumps({
            "schema_version": 1,
            "configuration_sha256": args.configuration_sha256,
            "experiment_settings": args.experiment_settings,
            "verdict": ("failed" if invalid_rows else "calibration-only") if args.calibration_only else (
                "failed" if threshold_failures else "passed"),
            "threshold_basis": policy.get("basis") if policy else None,
            "threshold_policy": policy,
            "threshold_failures": threshold_failures,
            "artifacts": {"baseline": str(args.baseline_out), "candidate": str(args.candidate_out)},
            "summaries": summaries,
        }, sort_keys=True, allow_nan=False))
        return 1 if threshold_failures else 0
    except (OSError, ValueError, ReportError) as error:
        print(f"mesh-mixed-load: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
