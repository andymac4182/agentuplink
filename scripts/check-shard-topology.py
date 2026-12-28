#!/usr/bin/env python3
"""Check one synthetic three-relay timeline on stdin. Never certifies physical capacity."""

import argparse
import json
import sys


RELAYS = 3
SHARED = ("trial", "shard", "deployment", "incarnation", "redis", "redis_run", "redis_namespace")
DISTINCT = ("host", "node", "boot")
ROW = ("relay", "at_ms", "offset_ms", *SHARED, *DISTINCT)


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


def fields(obj, keys):
    if not isinstance(obj, dict) or obj.keys() - keys:
        raise ValueError()
    if missing := set(keys) - obj.keys():
        raise Incomplete(f"missing {min(missing)}")


def array(items, size, label):
    if not isinstance(items, list) or len(items) > size:
        raise ValueError()
    if len(items) < size:
        raise Incomplete(f"missing {label}")
    return items


def integer(value, signed=False):
    if value is None:
        raise Incomplete("unknown integer")
    limits = (-2**63, 2**63) if signed else (0, 2**64)
    if type(value) is not int or not limits[0] <= value < limits[1]:
        raise ValueError()
    return value


def check(data, seconds, max_skew_ms):
    fields(data, {"schema", "profile", "start_ms", "seconds", "boundaries", "live_min"})
    if integer(data["schema"]) != 1 or data["profile"] != "echo":
        raise ValueError()
    if integer(data["seconds"]) != seconds:
        raise Inconsistent("duration differs from plan")
    start = integer(data["start_ms"])
    integer(start + seconds * 1000)  # The controller's end_ms must also fit a receipt.
    # Missing history is unknown. Even a complete supplied matrix cannot
    # demonstrate continuous occupancy, so never use these counts for a pass.
    for triple in array(data["live_min"], seconds, "session history"):
        for value in array(triple, RELAYS, "relay minimum"):
            integer(value)

    shared = {}
    bindings = {}
    previous = {}
    peak = 0
    for t, rows in enumerate(array(data["boundaries"], seconds + 1, "boundary")):
        seen = set()
        for row in array(rows, RELAYS, "relay"):
            fields(row, ROW)
            for key in ROW:
                integer(row[key], signed=key == "offset_ms")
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
    report = {
        "scope": "topology_only", "production_pass": False,
        "evidence": {"shared_redis_confirmed": None, "distinct_physical_hosts": None,
                     "continuous_session_occupancy": None, "replay_excluded": None},
    }
    try:
        args = parser.parse_args(argv)
        if not 2 <= args.seconds <= 60 or (args.max_skew_ms is not None and args.max_skew_ms < 0):
            raise ValueError()
        data = json.load(sys.stdin.buffer if stream is None else stream, object_pairs_hook=unique_object)
        report.update(check(data, args.seconds, args.max_skew_ms))
        report["status"], code = "consistent", 0
    except Inconsistent as exc:
        report["status"], code, report["reason"] = "inconsistent", 1, str(exc)
    except Incomplete as exc:
        report["status"], code, report["reason"] = "incomplete", 3, str(exc)
    except (ValueError, OSError, RecursionError):
        report["status"], code, report["reason"] = "invalid", 2, "invalid topology or arguments"
    print(json.dumps(report, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
