#!/usr/bin/env python3
"""Check one synthetic three-relay timeline on stdin. Never certifies physical capacity."""

import argparse
import json
import sys


RELAYS = 3
SHARED = ("trial", "shard", "deployment", "incarnation", "redis", "redis_run", "redis_namespace")
DISTINCT = ("host", "node", "boot")
ROW = ("relay", "at_ms", "offset_ms", *SHARED, *DISTINCT)
# Only the workload fields needed to identify the documented comparison.
# The capacity checker owns traffic, latency, sampling policy and drain scoring.
PROFILE = {
    "scope": "loopback", "relays": RELAYS, "transport": "websocket", "placement": "fixed",
    "http": "HTTP/1.1 GET", "request_body_bytes": 0, "response": "exact path",
    "selection": "random exit", "attribution": "ingress", "identity": "registered device Host",
    "sessions": "sampled active data carriers without rotation",
}


class Inconsistent(ValueError):
    """The supplied declarations contradict one another or the requested plan."""


class Incomplete(ValueError):
    """There is a gap in the declared history."""


class Arguments(argparse.ArgumentParser):
    def error(self, message):
        # Do not quote unknown options or values in diagnostics.
        raise ValueError()


def unique_object(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError()
    return obj


def invalid_number(_):
    raise ValueError()


def read_json(stream):
    # Both schema 1 documents use integer counts, ranks and times.
    return json.load(stream, object_pairs_hook=unique_object,
                     parse_constant=invalid_number, parse_float=invalid_number)


class Shape:
    """Check all supplied values before classifying missing evidence."""

    def __init__(self):
        self.missing = set()

    def fields(self, obj, keys, *, extra=False):
        if not isinstance(obj, dict) or (not extra and obj.keys() - keys):
            raise ValueError()
        self.missing.update(set(keys) - obj.keys())

    def array(self, items, size, label):
        if not isinstance(items, list) or (size is not None and len(items) > size):
            raise ValueError()
        if size is not None and len(items) < size:
            self.missing.add(label)
        return items

    def integer(self, value, key):
        if value is None:
            self.missing.add(key)
            return
        lower, upper = (-2**63, 2**63) if key == "offset_ms" else (0, 2**64)
        if type(value) is not int or not lower <= value < upper:
            raise ValueError()

    def complete(self):
        if self.missing:
            raise Incomplete(f"missing {min(self.missing)}")


def topology_shape(data, shape):
    shape.fields(data, {"schema", "profile", "start_ms", "seconds", "boundaries", "live_min"})
    for key in ("schema", "start_ms", "seconds"):
        shape.integer(data.get(key), key)
    if data.get("schema") not in (None, 1) or data.get("profile", "echo") != "echo":
        raise ValueError()
    seconds = data.get("seconds")
    start = data.get("start_ms")
    if seconds is not None and start is not None and start + seconds * 1000 >= 2**64:
        raise ValueError()
    for triple in shape.array(data.get("live_min", []), seconds, "session history"):
        for value in shape.array(triple, RELAYS, "relay minimum"):
            shape.integer(value, "relay minimum")
    count = seconds + 1 if seconds is not None else None
    for rows in shape.array(data.get("boundaries", []), count, "boundary"):
        for row in shape.array(rows, RELAYS, "relay"):
            shape.fields(row, ROW)
            for key in ROW:
                shape.integer(row.get(key), key)


def capacity_shape(receipt, shape):
    """Read only the comparison fields in the checker's JSON report."""
    shape.fields(receipt, {"production_pass", "status", "window", "seconds"}, extra=True)
    if receipt.get("production_pass", False) is not False:
        raise ValueError()
    if "status" in receipt and receipt["status"] not in ("loopback_control", "failed", "incomplete"):
        raise ValueError()
    window = receipt.get("window", {})
    shape.fields(window, {"schema", "profile", "start_ms", "end_ms", "seconds",
                          "sample_offsets_ms", "sample_timeout_ms", *PROFILE}, extra=True)
    if window.get("schema") not in (None, 1):
        raise ValueError()
    for key in ("schema", "start_ms", "end_ms", "seconds", "sample_timeout_ms"):
        shape.integer(window.get(key), key)
    for offset in shape.array(window.get("sample_offsets_ms", []), 2, "sample offset"):
        shape.integer(offset, "sample offset")
    for key, expected in {"profile": "echo", **PROFILE}.items():
        if isinstance(expected, int):
            shape.integer(window.get(key), key)
        elif key in window and not isinstance(window[key], str):
            raise ValueError()
    for bucket in shape.array(receipt.get("seconds", []), window.get("seconds"), "measured second"):
        shape.fields(bucket, {"second", "start_ms", "end_ms", "relays", "aggregate"}, extra=True)
        for key in ("second", "start_ms", "end_ms"):
            shape.integer(bucket.get(key), key)
        relays = shape.array(bucket.get("relays", []), RELAYS, "measured relay")
        for row in [*relays, bucket.get("aggregate", {})]:
            shape.fields(row, {"observed_ms", "sessions_min"}, extra=True)
            shape.integer(row.get("sessions_min"), "sessions_min")
            for at in shape.array(row.get("observed_ms", []), 2, "observation"):
                shape.integer(at, "observation")
        for row in relays:
            shape.integer(row.get("relay"), "relay")


def compare(data, receipt):
    window = receipt["window"]
    if window["profile"] != data["profile"] or any(window[k] != v for k, v in PROFILE.items()):
        raise Inconsistent("different workload or scope")
    start, seconds = data["start_ms"], data["seconds"]
    if (window["start_ms"] != start or window["end_ms"] != start + 1000 * seconds
            or window["seconds"] != seconds):
        raise Inconsistent("different measured interval")
    offsets = window["sample_offsets_ms"]
    timeout = window["sample_timeout_ms"]
    if not offsets[0] < offsets[1] or not timeout:
        raise Inconsistent("invalid observation schedule")
    for i, bucket in enumerate(receipt["seconds"]):
        at = start + 1000 * i
        if (bucket["second"], bucket["start_ms"], bucket["end_ms"]) != (i, at, at + 1000):
            raise Inconsistent(f"second {i}: different measured boundaries")
        hosts = {row["relay"]: row for row in bucket["relays"]}
        if hosts.keys() != set(range(RELAYS)):
            raise Inconsistent(f"second {i}: expected each measured relay once")
        for row in [*hosts.values(), bucket["aggregate"]]:
            first, last = row["observed_ms"]
            if not at <= first < last < at + 1000:
                raise Inconsistent(f"second {i}: observations out of order or outside interval")
            for stamp, offset in zip(row["observed_ms"], offsets):
                if not 0 <= stamp - at - offset < timeout:
                    raise Inconsistent(f"second {i}: observation outside declared slot")
        # A lower history minimum can reveal a dip between samples. Do not
        # equate the aggregate sample minimum to a sum of independent lows.
        for relay, live in enumerate(data["live_min"][i]):
            sampled = hosts[relay]["sessions_min"]
            if live != sampled:
                direction = "below" if live < sampled else "above"
                raise Inconsistent(f"second {i} relay {relay}: history minimum {direction} sample")
            if live == 0 and receipt["status"] == "loopback_control":
                raise Inconsistent(f"second {i} relay {relay}: zero occupancy contradicts successful control")
        if bucket["aggregate"]["sessions_min"] < sum(data["live_min"][i]):
            raise Inconsistent(f"second {i}: aggregate below declared history minima")


def check(data, seconds, max_skew_ms, *, shape=None):
    if shape is None:
        shape = Shape()
    topology_shape(data, shape)
    shape.complete()
    if data["seconds"] != seconds:
        raise Inconsistent("duration differs from plan")
    start = data["start_ms"]
    shared = {}
    bindings = {}
    previous = {}
    peak = 0
    for t, rows in enumerate(data["boundaries"]):
        seen = set()
        for row in rows:
            relay = row["relay"]
            if relay >= RELAYS or relay in seen:
                raise Inconsistent(f"boundary {t}: expected each relay once")
            seen.add(relay)
            for key in SHARED:
                if shared.setdefault(key, row[key]) != row[key]:
                    raise Inconsistent(f"boundary {t}: inconsistent {key}")
            identity = tuple(row[key] for key in DISTINCT)
            if bindings.setdefault(relay, identity) != identity:
                raise Inconsistent(f"boundary {t}: relay binding changed")

            # Local offset is signed relative to one controller. A skew
            # budget never permits membership in a different one-second bin.
            at = row["at_ms"]
            if at - row["offset_ms"] != start + t * 1000:
                raise Inconsistent(f"boundary {t}: different controller time")
            if relay in previous and at <= previous[relay]:
                raise Inconsistent(f"boundary {t}: non-increasing local clock")
            previous[relay] = at
        for key in DISTINCT:
            if len({row[key] for row in rows}) != RELAYS:
                raise Inconsistent(f"boundary {t}: duplicate {key}")
        offsets = [row["offset_ms"] for row in rows]
        peak = max(peak, max(offsets) - min(offsets))
        if max_skew_ms is not None and peak > max_skew_ms:
            raise Inconsistent(f"boundary {t}: relay skew of {peak} ms exceeds requested limit")
    return {"profile": "echo", "seconds": seconds, "max_relay_skew_ms": peak}


def main(argv=None, stream=None):
    parser = Arguments(description=__doc__, allow_abbrev=False)
    parser.add_argument("--seconds", type=int, required=True, help="planned full seconds (2..60)")
    parser.add_argument("--max-skew-ms", type=int, help="optional pairwise clock limit")
    parser.add_argument("--capacity-report", metavar="FILE",
                        help="compare the saved JSON output of check-shard-capacity.py")
    report = {
        "scope": "topology_only", "production_pass": False,
        "evidence": {"shared_redis_confirmed": None, "distinct_physical_hosts": None,
                     "continuous_session_occupancy": None, "replay_excluded": None},
    }
    try:
        args = parser.parse_args(argv)
        if not 2 <= args.seconds <= 60 or (args.max_skew_ms is not None and args.max_skew_ms < 0):
            raise ValueError()
        shape = Shape()
        data = read_json(sys.stdin.buffer if stream is None else stream)
        if args.capacity_report is not None:
            comparison = report["capacity_comparison"] = {"status": "not_compared"}
            with open(args.capacity_report, "rb") as saved:
                receipt = read_json(saved)
            capacity_shape(receipt, shape)
        report.update(check(data, args.seconds, args.max_skew_ms, shape=shape))
        report["status"], code = "consistent", 0
        if args.capacity_report is not None:
            comparison["checker_status"] = receipt["status"]
            comparison["status"] = "different"
            compare(data, receipt)
            comparison["status"] = "aligned"
            if receipt["status"] != "loopback_control":
                report["status"] = receipt["status"]
                code = 1 if receipt["status"] == "failed" else 3
    except Inconsistent as exc:
        report["status"], code, report["reason"] = "inconsistent", 1, str(exc)
    except Incomplete as exc:
        report["status"], code, report["reason"] = "incomplete", 3, str(exc)
    except (ValueError, OSError, RecursionError):
        report["status"], code, report["reason"] = "invalid", 2, "invalid input or arguments"
    print(json.dumps(report, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
