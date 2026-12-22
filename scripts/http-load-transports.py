#!/usr/bin/env python3
"""Reconcile one or three rounds of the three direct HTTP transports offline."""

import argparse
from collections import defaultdict
from datetime import datetime
import json
import math
from pathlib import Path
import re
from statistics import median
import sys


TRANSPORTS = ("websocket", "masque-h2", "masque")
ALLOWED_FAILURES = frozenset(("BELOW_MIN_EXIT_RPS", "BELOW_MIN_EARLY_PERCENT"))
UDP_HELPER = "http_load_udp.py"
REQUIRED_SCRIPTS = frozenset(
    (
        "http-load.py",
        "http-load.cjs",
        "http-load-metrics.cjs",
        "http-load-report.cjs",
        "http-load-origin.cjs",
        "http-load-demo.cjs",
    )
)
HASH = re.compile(r"[0-9a-f]{64}\Z")


def check(condition):
    if not condition:
        raise ValueError("inconsistent transport comparison evidence")


def integer(value, *, maximum=2**53 - 1):
    check(type(value) is int and 0 <= value <= maximum)
    return value


def number(value, *, minimum=0.0, maximum=float("inf")):
    check(type(value) in (int, float) and not isinstance(value, bool))
    check(math.isfinite(value) and minimum <= value <= maximum)
    return float(value)


def mapping(value):
    check(isinstance(value, dict))
    return value


def exact_keys(value, keys):
    check(isinstance(value, dict) and set(value) == set(keys))
    return value


def _read_json(path):
    with path.open("rb") as source:
        content = source.read(8_000_001)
    check(len(content) <= 8_000_000)
    value = json.loads(content)
    check(isinstance(value, dict))
    return value


def _hashes(value, required=()):
    value = mapping(value)
    check(set(required) <= set(value))
    check(all(isinstance(key, str) and HASH.fullmatch(item) for key, item in value.items()))
    return value


def _threshold(value, *, percent=False):
    if value is None:
        return None
    if percent:
        check(type(value) is int and 1 <= value <= 100)
        return value
    return number(value)


def _zero_tree(value):
    if isinstance(value, dict):
        return all(_zero_tree(item) for item in value.values())
    if isinstance(value, list):
        return all(_zero_tree(item) for item in value)
    if type(value) in (int, float) and not isinstance(value, bool):
        return math.isfinite(value) and value == 0
    return False


def _validate_rotation_counters(step):
    for key in ("rotations", "recoveries"):
        values = exact_keys(step.get(key), ("a", "b"))
        check(all(integer(value) == 0 for value in values.values()))
    metrics = step.get("metrics")
    if isinstance(metrics, dict):
        counters = metrics.get("counters")
        if isinstance(counters, dict) and "rotation" in counters:
            check(_zero_tree(counters["rotation"]))
        sampled = metrics.get("sampled")
        if isinstance(sampled, dict):
            for key in ("sessionsRotating", "sessionsOwnerWriteUnknown"):
                if key in sampled:
                    check(_zero_tree(sampled[key]))


def _validate_request_counters(step):
    metrics = mapping(step.get("metrics"))
    counters = metrics.get("counters")
    if isinstance(counters, dict):
        for key in ("consumerCapacityRefusals",):
            if key in counters:
                check(integer(counters[key]) == 0)
        for key in ("requestRefusalsByStage", "failures"):
            if key in counters:
                check(_zero_tree(counters[key]))
        listener = counters.get("listener")
        if isinstance(listener, dict):
            capacity = listener.get("capacityRefusals")
            if capacity is not None:
                check(_zero_tree(capacity))
    optional = metrics.get("optional")
    maintenance = optional.get("maintenance") if isinstance(optional, dict) else None
    if isinstance(maintenance, dict):
        for key in ("identityLookupErrors", "identityTimeouts", "renewErrors",
                    "unknownOwnerWrites", "unknownOwnerReadbacks", "authoritySessionClosures"):
            if key in maintenance:
                check(integer(maintenance[key]) == 0)


def _validate_delay(report):
    rtt = integer(report["tunnelRttMs"], maximum=350)
    delay = report.get("tunnelDelay")
    if not rtt:
        check(delay is None)
        return
    check(delay is not None)
    delay = exact_keys(delay, ("chunkBytes", "queueChunks", "queueBytes", "profiles"))
    udp = report["tunnelTransport"] == "masque"
    check(delay["chunkBytes"] == (65535 if udp else 65536))
    check(delay["queueChunks"] == (65536 if udp else 4096))
    check(delay["queueBytes"] == 64 * 1024 * 1024)
    profiles = exact_keys(delay["profiles"], ("small",))
    pair = exact_keys(profiles["small"], ("connections", "socketStartMs", "toRelay", "toExit"))
    check(integer(pair["connections"], maximum=16) == 4)
    starts = pair["socketStartMs"]
    check(isinstance(starts, list) and len(starts) == 4)
    starts = [number(item, maximum=750_000) for item in starts]
    check(starts[0] == 0 and starts == sorted(starts))
    expected = {"maxPendingChunks", "maxPendingBytes", "fullEvents", "maxLateMs"}
    if udp:
        expected |= {"droppedDatagrams", "droppedBytes"}
    for direction in ("toRelay", "toExit"):
        stats = exact_keys(pair[direction], expected)
        check(integer(stats["maxPendingChunks"], maximum=delay["queueChunks"]) >= 0)
        check(integer(stats["maxPendingBytes"], maximum=delay["queueBytes"]) >= 0)
        check(integer(stats["fullEvents"]) == 0)
        number(stats["maxLateMs"], maximum=750_000)
        if udp:
            check(integer(stats["droppedDatagrams"]) == 0)
            check(integer(stats["droppedBytes"]) == 0)


def _validate_intervals(step, elapsed, expected_exits):
    intervals = step.get("intervals")
    check(isinstance(intervals, list) and intervals)
    previous = -1
    total_ok = 0
    totals = {key: 0 for key in expected_exits}
    for interval in intervals:
        interval = mapping(interval)
        second = integer(interval.get("second"))
        check(second > previous)
        previous = second
        check(second * 1000 <= elapsed)
        check(integer(interval.get("failed")) == 0)
        exits = exact_keys(interval.get("exits"), ("a", "b", "l"))
        values = {key: integer(value) for key, value in exits.items()}
        interval_ok = integer(interval.get("ok"))
        check(interval_ok == sum(values.values()))
        total_ok += interval_ok
        for key in totals:
            totals[key] += values[key]
    check(total_ok == sum(expected_exits.values()) and totals == expected_exits)


def _validate_step(report):
    plan = report["plan"][0]
    step = report["steps"][0]
    check(plan["profile"] == step["profile"] == "small")
    check(integer(plan["phase"]) == integer(step["phase"]) == 0)
    check(integer(plan["warmup"]) == report["warmup"])
    check(integer(plan["requests"]) == 0)
    check(integer(plan["concurrency"]) == integer(step["concurrency"]))
    seconds = integer(plan["seconds"], maximum=750)
    check(seconds > 0)
    check(number(plan["rate"]) >= 0)

    elapsed = number(step.get("elapsedMs"), minimum=math.nextafter(0.0, 1.0), maximum=750_000)
    check(elapsed >= seconds * 1000)
    attempted = integer(step.get("attempted"))
    correct = integer(step.get("ok"))
    check(correct > 0 and attempted == correct)
    check(integer(step.get("failed")) == 0)
    check(integer(step.get("unknownPosts")) == 0)
    check(exact_keys(step.get("errors"), ()) == {})
    for key in ("originAborted", "originRejected"):
        values = exact_keys(step.get(key), ("a", "b"))
        check(all(integer(value) == 0 for value in values.values()))

    failures = step.get("failures")
    check(isinstance(failures, list) and len(failures) == len(set(failures)))
    check(all(isinstance(item, str) and item in ALLOWED_FAILURES for item in failures))

    exits = exact_keys(step.get("exits"), ("a", "b", "l"))
    exits = {key: integer(value) for key, value in exits.items()}
    check(exits == {"a": correct, "b": 0, "l": 0})
    receipts = exact_keys(step.get("originReceipts"), ("a", "b"))
    check({key: integer(value) for key, value in receipts.items()} == {"a": correct, "b": 0})
    exit_rps = exact_keys(step.get("exitRps"), ("a", "b", "l"))
    for key in ("a", "b", "l"):
        expected = exits[key] * 1000 / elapsed
        check(math.isclose(number(exit_rps[key]), expected, rel_tol=0, abs_tol=0.01))
    expected_rate = correct * 1000 / elapsed
    check(math.isclose(number(step.get("rps")), expected_rate, rel_tol=0, abs_tol=0.01))

    metrics = mapping(step.get("metrics"))
    openings = mapping(metrics.get("httpOpenings"))
    early_data = integer(openings.get("early_data"), maximum=correct)
    expected_failures = []
    min_exit_rps = report.get("minExitRps")
    if min_exit_rps is not None and expected_rate < min_exit_rps:
        expected_failures.append("BELOW_MIN_EXIT_RPS")
    min_early_percent = report.get("minEarlyPercent")
    if min_early_percent is not None and 100 * early_data < min_early_percent * correct:
        expected_failures.append("BELOW_MIN_EARLY_PERCENT")
    check(set(failures) == set(expected_failures))
    expected_status = "fail" if failures else "pass"
    check(report["status"] == expected_status)

    latency = mapping(step.get("latencyMs"))
    p50 = number(latency.get("p50"))
    p95 = number(latency.get("p95"))
    p99 = number(latency.get("p99"))
    check(p50 <= p95 <= p99)
    for name in ("relay", "exitA"):
        process = mapping(step.get("processes", {}).get(name))
        number(process.get("cpuMs"))
    warmup = exact_keys(step.get("warmupExits"), ("a", "b", "l"))
    check({key: integer(value) for key, value in warmup.items()} == {"a": report["warmup"], "b": 0, "l": 0})
    check(step.get("uploadBytes") == 0 and step.get("downloadBytes") == 256)
    _validate_intervals(step, elapsed, exits)
    _validate_request_counters(step)
    _validate_rotation_counters(step)
    _validate_delay(report)
    return {
        "rps": expected_rate,
        "p50": p50,
        "p95": p95,
        "p99": p99,
        "relay_cpu": number(step["processes"]["relay"]["cpuMs"]) * 1000 / correct,
        "exit_cpu": number(step["processes"]["exitA"]["cpuMs"]) * 1000 / correct,
        "correct": correct,
        "failures": tuple(failures),
    }


COMMON_FIELDS = (
    "schema",
    "target",
    "selector",
    "connection",
    "h2WindowKiB",
    "generatorWorkers",
    "observer",
    "delayMs",
    "tunnelRttMs",
    "originClose",
    "warmup",
    "requestedSteps",
    "requireRotation",
    "maxP95Ms",
    "maxIntervalP95Ms",
    "minRps",
    "httpOpenProfile",
    "httpOpenReservations",
    "httpWindowLargePool",
    "httpWindowKiB",
    "relayQueueKiB",
    "exitQueueKiB",
    "pathTiming",
    "plan",
)

OPTIONAL_IDENTITY_FIELDS = ("callerRttMs", "redisRttMs", "exitStartGapSeconds", "interruptAfterKiB")


def _validate_report(report):
    for key in COMMON_FIELDS:
        check(key in report)
    check(report["schema"] == 1 and report["target"] == "local")
    check(report["selector"] == "a" and report["connection"] == "h2")
    transport = report.get("tunnelTransport")
    check(transport in TRANSPORTS)
    check(report["requestedSteps"] == 1 and isinstance(report["plan"], list) and len(report["plan"]) == 1)
    check(isinstance(report["steps"], list) and len(report["steps"]) == 1)
    check(report["httpOpenProfile"] == "small-256")
    check(report["httpOpenReservations"] is True and report["httpWindowLargePool"] is True)
    check(report["httpWindowKiB"] == 1024)
    integer(report["warmup"], maximum=256)
    integer(report["generatorWorkers"], maximum=8)
    integer(report["delayMs"], maximum=2000)
    _threshold(report["minRps"])
    rtt = integer(report["tunnelRttMs"], maximum=350)
    for key, percent in (("minExitRps", False), ("minEarlyPercent", True)):
        if rtt:
            check(key in report)
        if key in report:
            _threshold(report[key], percent=percent)
    _threshold(report["maxP95Ms"])
    _threshold(report["maxIntervalP95Ms"])
    _hashes(report["binarySha256"], ("tunnel-relay", "tunnel-exit-node"))
    _hashes(report["scriptSha256"], REQUIRED_SCRIPTS)
    mapping(report["host"])
    mapping(report["runtime"])
    return transport, _validate_step(report)


def _validate_identity(reports):
    first = reports[0]
    for report in reports[1:]:
        check(report["host"] == first["host"])
        check(report["runtime"] == first["runtime"])
        check(report["binarySha256"] == first["binarySha256"])
        for key in COMMON_FIELDS:
            check(report[key] == first[key])
        for key in OPTIONAL_IDENTITY_FIELDS + ("minExitRps", "minEarlyPercent"):
            check((key in report, report.get(key)) == (key in first, first.get(key)))

    common = None
    helper = None
    for report in reports:
        scripts = report["scriptSha256"]
        transport = report["tunnelTransport"]
        has_helper = UDP_HELPER in scripts
        check(has_helper == (transport == "masque" and report["tunnelRttMs"] > 0))
        without_helper = {key: value for key, value in scripts.items() if key != UDP_HELPER}
        if common is None:
            common = without_helper
        else:
            check(without_helper == common)
        if has_helper:
            if helper is None:
                helper = scripts[UDP_HELPER]
            else:
                check(scripts[UDP_HELPER] == helper)


def compare(paths):
    paths = list(paths)
    check(len(paths) in (3, 9))
    resolved = [Path(path).resolve() for path in paths]
    check(len(set(resolved)) == len(resolved))
    reports = [_read_json(Path(path)) for path in paths]
    measurements = defaultdict(list)
    started = defaultdict(set)
    for report in reports:
        transport, measurement = _validate_report(report)
        timestamp = report.get("startedAt")
        check(isinstance(timestamp, str))
        parsed = datetime.fromisoformat(timestamp)
        check(parsed.tzinfo is not None)
        check(parsed not in started[transport])
        started[transport].add(parsed)
        measurements[transport].append(measurement)
    rounds = len(reports) // len(TRANSPORTS)
    check(all(len(measurements[name]) == rounds for name in TRANSPORTS))
    _validate_identity(reports)

    lines = [
        f"## Direct HTTP transport comparison ({rounds} round{'s' if rounds != 1 else ''})",
        "",
        f"Each HTTP/2 trial used exit A with {reports[0]['tunnelRttMs']} ms of added tunnel RTT, "
        f"{reports[0]['plan'][0]['concurrency']} concurrent requests and a "
        f"{reports[0]['plan'][0]['seconds']}-second measurement period. "
        "Each request returned 256 bytes using the small-256 profile. Rates, latency and CPU are medians across runs.",
        "",
        "| Transport | Runs | Median requests/s | Median p50 ms | Median p95 ms | Median p99 ms | "
        "Relay CPU µs/call | Exit A CPU µs/call | Correct requests | Threshold-only misses |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    total = 0
    for transport in TRANSPORTS:
        rows = measurements[transport]
        total += sum(row["correct"] for row in rows)
        failures = defaultdict(int)
        for row in rows:
            for failure in row["failures"]:
                failures[failure] += 1
        miss = ", ".join(f"{key} {failures[key]}/{rounds}" for key in sorted(failures)) or "—"
        lines.append(
            f"| {transport} | {rounds} | {median(row['rps'] for row in rows):,.3f} | "
            f"{median(row['p50'] for row in rows):,.3f} | {median(row['p95'] for row in rows):,.3f} | "
            f"{median(row['p99'] for row in rows):,.3f} | "
            f"{median(row['relay_cpu'] for row in rows):,.3f} | "
            f"{median(row['exit_cpu'] for row in rows):,.3f} | "
            f"{sum(row['correct'] for row in rows):,} | {miss} |"
        )
    lines.extend(("", f"The synthetic origins confirmed all {total:,} successful requests.",
                  "Only rate and early-data thresholds can be missed in a valid comparison. "
                  "Request errors, unknown outcomes, proxy drops, freezes and recoveries invalidate it."))
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("reports", nargs="+", type=Path, metavar="REPORT")
    args = parser.parse_args(argv)
    try:
        print(compare(args.reports))
    except (OSError, ValueError, TypeError, KeyError, IndexError, json.JSONDecodeError,
            OverflowError, RecursionError):
        print("Invalid or incomplete transport comparison evidence.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
