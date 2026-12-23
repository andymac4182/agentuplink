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
PAYLOADS = {
    "small": (0, 256),
    "medium": (64 * 1024, 64 * 1024),
    "upload": (1024 * 1024, 256),
    "download": (0, 4 * 1024 * 1024),
}
PROFILE_SETS = (("small",), ("medium",), ("medium", "upload", "download"))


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


def _hashes(value, required):
    value = exact_keys(value, required)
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
        return bool(value) and all(_zero_tree(item) for item in value.values())
    if isinstance(value, list):
        return bool(value) and all(_zero_tree(item) for item in value)
    if type(value) in (int, float) and not isinstance(value, bool):
        return math.isfinite(value) and value == 0
    return False


def _validate_rotation_counters(step):
    for key in ("rotations", "recoveries"):
        values = exact_keys(step.get(key), ("a", "b"))
        check(all(integer(value) == 0 for value in values.values()))
    metrics = mapping(step.get("metrics"))
    check(_zero_tree(mapping(metrics.get("counters")).get("rotation")))
    sampled = mapping(metrics.get("sampled"))
    for key in ("sessionsRotating", "sessionsOwnerWriteUnknown"):
        check(_zero_tree(sampled.get(key)))


def _validate_request_counters(step, *, allow_writer_backpressure=False):
    metrics = mapping(step.get("metrics"))
    if "httpOpenRefusals" in metrics:
        refusals = exact_keys(metrics["httpOpenRefusals"], (
            "authorization_window_expired", "stream_limit", "admission_full", "retention_full", "other",
        ))
        check(all(integer(count) == 0 for count in refusals.values()))
    counters = mapping(metrics.get("counters"))
    check(integer(counters.get("consumerCapacityRefusals")) == 0)
    check(_zero_tree(mapping(counters.get("requestRefusalsByStage"))))
    check(_zero_tree(mapping(counters.get("listener")).get("capacityRefusals")))
    failures = exact_keys(
        counters.get("failures"),
        ("controlRegistrationConflicts", "consumerWriteTimeouts", "httpWriterParks",
         "httpWriterReparks"),
    )
    check(integer(failures["controlRegistrationConflicts"]) == 0)
    check(integer(failures["consumerWriteTimeouts"]) == 0)
    # Body transfers can wait on bounded writer credit. The 256 B GET
    # should fit without a wait. A write timeout is never acceptable.
    parks = integer(failures["httpWriterParks"])
    reparks = integer(failures["httpWriterReparks"])
    check(allow_writer_backpressure or (parks == 0 and reparks == 0))
    optional = mapping(metrics.get("optional", {}))
    if "maintenance" in optional:
        maintenance = mapping(optional["maintenance"])
        for key in ("identityLookupErrors", "identityTimeouts", "renewErrors",
                    "unknownOwnerWrites", "unknownOwnerReadbacks", "authoritySessionClosures"):
            check(integer(maintenance.get(key)) == 0)


def _validate_delay(report, profiles=None):
    if profiles is None:
        profiles = tuple(item["profile"] for item in report["plan"])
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
    delay_profiles = exact_keys(delay["profiles"], profiles)
    for profile in profiles:
        pair = exact_keys(
            delay_profiles[profile], ("connections", "socketStartMs", "toRelay", "toExit")
        )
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
    total_failed = 0
    totals = {key: 0 for key in expected_exits}
    for interval in intervals:
        interval = mapping(interval)
        second = integer(interval.get("second"))
        check(second > previous)
        previous = second
        check(second * 1000 <= elapsed)
        interval_failed = integer(interval.get("failed"))
        if "p95Ms" in interval:
            number(interval["p95Ms"])
        exits = exact_keys(interval.get("exits"), ("a", "b", "l"))
        values = {key: integer(value) for key, value in exits.items()}
        interval_ok = integer(interval.get("ok"))
        check(interval_ok == sum(values.values()))
        total_ok += interval_ok
        total_failed += interval_failed
        for key in totals:
            totals[key] += values[key]
    check(total_ok == sum(expected_exits.values()) and totals == expected_exits)
    check(total_failed == integer(step.get("failed")))


def _validate_step(report, index=0, plan=None):
    plan = report["plan"] if plan is None else plan
    plan_step = mapping(plan[index])
    step = mapping(report["steps"][index])
    profile = plan_step.get("profile")
    check(profile in PAYLOADS and step.get("profile") == profile)
    check("diagnostics" not in step)
    check(integer(plan_step.get("phase")) == integer(step.get("phase")) == index)
    check(integer(plan_step.get("warmup")) == report["warmup"])
    check(integer(plan_step.get("requests")) == 0)
    concurrency = integer(plan_step.get("concurrency"), maximum=256 if report.get("httpOpenProfile") else 64)
    check(0 < concurrency == integer(step.get("concurrency")))
    check(0 < integer(step.get("peakInFlight")) <= concurrency)
    check(integer(step.get("generatorWorkers", 1)) == report["generatorWorkers"])
    seconds = integer(plan_step.get("seconds"), maximum=750)
    check(seconds > 0)
    check(number(plan_step.get("rate")) >= 0)
    check((integer(step.get("uploadBytes")), integer(step.get("downloadBytes"))) == PAYLOADS[profile])

    elapsed = number(step.get("elapsedMs"), minimum=math.nextafter(0.0, 1.0), maximum=750_000)
    check(elapsed >= seconds * 1000)
    attempted = integer(step.get("attempted"))
    correct = integer(step.get("ok"))
    failed = integer(step.get("failed"))
    check(correct > 0 and failed == 0 and attempted == correct)
    check(integer(step.get("unknownPosts")) == 0)
    check(exact_keys(step.get("errors"), ()) == {})
    for key in ("originAborted", "originRejected"):
        values = exact_keys(step.get(key), ("a", "b"))
        check(all(integer(value) == 0 for value in values.values()))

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
    expected_bytes = sum(PAYLOADS[profile]) * expected_rate
    check(math.isclose(number(step.get("bytesPerSecond")), expected_bytes, rel_tol=0, abs_tol=0.01))

    metrics = mapping(step.get("metrics"))
    openings = exact_keys(metrics.get("httpOpenings"), ("ordinary", "reserved", "early_data"))
    reserved = integer(openings["reserved"], maximum=attempted)
    check(integer(openings["ordinary"]) + reserved == attempted)
    early_data = integer(openings["early_data"], maximum=reserved)
    if step["uploadBytes"] and not (profile == "medium" and report.get("httpOpenProfile") == "small-256"):
        check(reserved == 0)

    expected_failures = []
    min_exit_rps = report.get("minExitRps")
    if min_exit_rps is not None and number(exit_rps["a"]) < min_exit_rps:
        expected_failures.append("BELOW_MIN_EXIT_RPS")
    min_early_percent = report.get("minEarlyPercent")
    if min_early_percent is not None and 100 * max(0, early_data - failed) < min_early_percent * correct:
        expected_failures.append("BELOW_MIN_EARLY_PERCENT")

    latency = mapping(step.get("latencyMs"))
    p50 = number(latency.get("p50"))
    p95 = number(latency.get("p95"))
    p99 = number(latency.get("p99"))
    check(p50 <= p95 <= p99)

    failures = step.get("failures")
    check(isinstance(failures, list) and len(failures) == len(set(failures)))
    check(all(isinstance(item, str) and item in ALLOWED_FAILURES for item in failures))
    check(set(failures) == set(expected_failures))
    check(report["pathTiming"] is True)
    caller_ms = number(step.get("cpuWindowMs"), minimum=elapsed - 0.001, maximum=750_000)
    for name in ("relay", "exitA"):
        process = mapping(step.get("processes", {}).get(name))
        number(process.get("cpuMs"))
        sample_ms = number(process.get("sampleElapsedMs"), minimum=elapsed - 0.001)
        check(abs(sample_ms - caller_ms) <= 1000)
    warmup = exact_keys(step.get("warmupExits"), ("a", "b", "l"))
    check({key: integer(value) for key, value in warmup.items()} == {"a": report["warmup"], "b": 0, "l": 0})
    _validate_intervals(step, elapsed, exits)
    _validate_request_counters(step, allow_writer_backpressure=profile != "small")
    _validate_rotation_counters(step)
    host_busy = step.get("hostBusyPercent")
    return {
        "profile": profile,
        "host_busy": number(host_busy, maximum=100) if host_busy is not None else None,
        "peak": step["peakInFlight"],
        "parks": metrics["counters"]["failures"]["httpWriterParks"],
        "reparks": metrics["counters"]["failures"]["httpWriterReparks"],
        "rps": expected_rate,
        "bytes_per_second": expected_bytes,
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
    "httpOpenReservations",
    "httpWindowLargePool",
    "httpWindowKiB",
    "relayQueueKiB",
    "exitQueueKiB",
    "pathTiming",
    "plan",
)

OPTIONAL_IDENTITY_FIELDS = (
    "callerRttMs", "redisRttMs", "exitStartGapSeconds", "interruptAfterKiB", "httpOpenProfile",
    "minExitRps", "minEarlyPercent",
)


def _validate_report(report):
    for key in COMMON_FIELDS + ("status", "startedAt", "tunnelTransport", "binarySha256", "scriptSha256",
                                "host", "runtime", "steps"):
        check(key in report)
    check(report["schema"] == 1 and report["target"] == "local")
    # Netem delays the transport ACKs too. A zero application delay in such a
    # report must never be presented as a clean loopback comparison.
    check("packetDelay" not in report and "testDevicePort" not in report and "fleet" not in report)
    check("redisProbe" not in report)
    check(report["selector"] == "a" and report["connection"] == "h2")
    check(report["status"] in ("pass", "fail"))
    check(report["tunnelTransport"] in TRANSPORTS)
    check(isinstance(report["plan"], list) and len(report["plan"]) in (1, 3))
    profiles = tuple(mapping(item).get("profile") for item in report["plan"])
    check(profiles in PROFILE_SETS)
    check(report["requestedSteps"] == len(profiles))
    check(isinstance(report["steps"], list) and len(report["steps"]) == len(profiles))
    check(all("redisProbe" not in mapping(step) and "redisProbeFailure" not in step for step in report["steps"]))
    check(report["requireRotation"] is False)
    check("interruptAfterKiB" not in report)
    check(report["observer"] is None)
    if profiles == ("medium", "upload", "download"):
        check("httpOpenProfile" not in report or report["httpOpenProfile"] is None)
    else:
        check(report.get("httpOpenProfile") == "small-256")
    check(report["httpOpenReservations"] is True and report["httpWindowLargePool"] is True)
    check(report["httpWindowKiB"] == 1024)
    integer(report["warmup"], maximum=256)
    check(integer(report["generatorWorkers"], maximum=8) > 0)
    integer(report["delayMs"], maximum=2000)
    _threshold(report["minRps"])
    for key, percent in (("minExitRps", False), ("minEarlyPercent", True)):
        if key in report:
            _threshold(report[key], percent=percent)
    _threshold(report["maxP95Ms"])
    _threshold(report["maxIntervalP95Ms"])
    # This reconciler deliberately permits only the two documented distance
    # thresholds; custom rate/latency gates would make unlike reports hard to
    # classify without duplicating the load driver's policy.
    check(report["minRps"] is None and report["maxP95Ms"] is None and report["maxIntervalP95Ms"] is None)
    _hashes(report["binarySha256"], ("tunnel-relay", "tunnel-exit-node"))
    scripts = REQUIRED_SCRIPTS
    if report["tunnelTransport"] == "masque" and report["tunnelRttMs"]:
        scripts = scripts | {UDP_HELPER}
    _hashes(report["scriptSha256"], scripts)
    check(mapping(report["host"]) and mapping(report["runtime"]))
    measurements = [_validate_step(report, index, report["plan"]) for index in range(len(profiles))]
    _validate_delay(report, profiles)
    if report["tunnelRttMs"]:
        for row in measurements:
            proxy = report["tunnelDelay"]["profiles"][row["profile"]]
            row["lag"] = max(proxy[side]["maxLateMs"] for side in ("toRelay", "toExit"))
    check(report["status"] == ("fail" if any(row["failures"] for row in measurements) else "pass"))
    return report["tunnelTransport"], measurements


def _validate_identity(reports):
    first = reports[0]
    # Previous relay versions have no refusal counters. Keep historical
    # comparisons readable, but require identical coverage in every step.
    check(len({"httpOpenRefusals" in step["metrics"] for report in reports for step in report["steps"]}) == 1)
    for report in reports[1:]:
        check(report["host"] == first["host"])
        check(report["runtime"] == first["runtime"])
        check(report["binarySha256"] == first["binarySha256"])
        for key in COMMON_FIELDS:
            check(report[key] == first[key])
        for key in OPTIONAL_IDENTITY_FIELDS:
            check((key in report, report.get(key)) == (key in first, first.get(key)))

    common = None
    helper = None
    for report in reports:
        scripts = report["scriptSha256"]
        without_helper = {key: value for key, value in scripts.items() if key != UDP_HELPER}
        if common is None:
            common = without_helper
        else:
            check(without_helper == common)
        if UDP_HELPER in scripts:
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
    measurements = {transport: defaultdict(list) for transport in TRANSPORTS}
    started = defaultdict(set)
    for report in reports:
        transport, measurement = _validate_report(report)
        timestamp = report.get("startedAt")
        check(isinstance(timestamp, str))
        parsed = datetime.fromisoformat(timestamp)
        check(parsed.tzinfo is not None)
        check(parsed not in started[transport])
        started[transport].add(parsed)
        for row in measurement:
            measurements[transport][row["profile"]].append(row)
    rounds = len(reports) // len(TRANSPORTS)
    _validate_identity(reports)
    profiles = tuple(item["profile"] for item in reports[0]["plan"])
    for transport in TRANSPORTS:
        check(set(measurements[transport]) == set(profiles))
        check(all(len(measurements[transport][profile]) == rounds for profile in profiles))

    lines = [
        f"## Direct HTTP transport comparison ({rounds} round{'s' if rounds != 1 else ''})",
        "",
        ("Opening configuration: small-256 with a 1,024 KiB window, large pool and reservations."
         if reports[0].get("httpOpenProfile") == "small-256"
         else "Opening configuration: ordinary 64-stream profile with a 1,024 KiB window, large pool and reservations."),
    ]
    total = 0
    for index, profile in enumerate(profiles):
        plan = reports[0]["plan"][index]
        upload, download = PAYLOADS[profile]
        lines.extend(("", f"### {profile}: {upload:,} B upload, {download:,} B reply", ""))
        lines.append(
            f"Each HTTP/2 trial used exit A with {reports[0]['tunnelRttMs']} ms of added tunnel RTT, "
            f"{plan['concurrency']} concurrent requests and a {plan['seconds']}-second measurement period. "
            + ("Each request returned 256 bytes using the small-256 profile."
               if profile == "small" else
               f"Each request transferred {upload:,} upload bytes and returned {download:,} reply bytes.")
            + " Rates, latency and CPU are medians across runs."
        )
        lines.extend(("", "| Transport | Runs | Median requests/s | Median p50 ms | Median p95 ms | Median p99 ms | "
                      "Median payload MiB/s | Relay CPU µs/call | Exit A CPU µs/call | Correct requests | "
                      "Threshold-only misses |",
                      "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |"))
        for transport in TRANSPORTS:
            rows = measurements[transport][profile]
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
                f"{median(row['bytes_per_second'] for row in rows) / (1024 * 1024):,.3f} | "
                f"{median(row['relay_cpu'] for row in rows):,.3f} | "
                f"{median(row['exit_cpu'] for row in rows):,.3f} | "
                f"{sum(row['correct'] for row in rows):,} | {miss} |"
            )
        lines.extend(("", "| Transport | Median host CPU busy | Peak in flight | Max delay proxy lag | Writer parks | Reparks |",
                      "| --- | ---: | ---: | ---: | ---: | ---: |"))
        for transport in TRANSPORTS:
            rows = measurements[transport][profile]
            busy = [row["host_busy"] for row in rows if row["host_busy"] is not None]
            host = f"{median(busy):.1f}%" if len(busy) == rounds else "Unavailable"
            lag = f"{max(row['lag'] for row in rows):,.1f} ms" if reports[0]["tunnelRttMs"] else "Off"
            lines.append(
                f"| {transport} | {host} | {max(row['peak'] for row in rows):,} | {lag} | "
                f"{sum(row['parks'] for row in rows):,} | {sum(row['reparks'] for row in rows):,} |"
            )
    lines.extend(("", "Host CPU includes every process. Proxy lag measures the worst late delivery above "
                  "the configured one-way delay. Writer waits are counts across the measured windows.",
                  "", f"The synthetic origins confirmed all {total:,} successful requests.",
                  "Only configured performance thresholds can be missed in a valid comparison. "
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
