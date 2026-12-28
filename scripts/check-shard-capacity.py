#!/usr/bin/env python3
"""Check one relay_groups JSONL trial offline. Schema 1 loopback cannot prove release capacity."""

import argparse
from collections import Counter
from contextlib import nullcontext
import json
from pathlib import Path
import re
import sys


RELAYS = 3
EXITS = 20_000
RPS = 1_000
PERCENTILES = (50, 95, 99)
OUTCOMES = ("lost", "late", "rejected", "retries", "unaccounted_writes")
COUNTERS = ("offered", "verified", "failed", "pending_start", "pending_end")
WINDOW = {"schema", "scope", "relays", "seconds", "profile",
          "target_exits_per_host", "target_rps_per_host"}
SECOND = {"schema", "group", "relay", "second", "start_ms", "end_ms", "ready",
          "sessions_min", "samples", *COUNTERS, "p50_us", "p95_us", "p99_us"}


class Invalid(ValueError):
    """A malformed or contradictory receipt."""


class Incomplete(ValueError):
    """Missing observations cannot be credited as zero."""


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate JSON key")
        result[key] = value
    return result


def invalid_constant(_):
    raise Invalid("invalid JSON number")


def count(value, name):
    if value is None:
        raise Incomplete(f"unknown {name}")
    if type(value) is not int or not 0 <= value < 2**64:
        raise Invalid(f"invalid {name}")
    return value


def fields(facts, required, optional):
    if required - facts.keys():
        raise Incomplete(f"missing {min(required - facts.keys())}")
    if facts.keys() - required - optional:
        raise Invalid("unexpected receipt field")
    if count(facts["schema"], "schema") != 1:
        raise Invalid("unsupported schema")


def check_window(facts, args):
    fields(facts, WINDOW, {"trial_id", "start_ms", "end_ms"})
    if facts["scope"] != "loopback":
        raise Invalid("unsupported scope: labels cannot establish distinct physical hosts")
    if count(facts["relays"], "relays") != RELAYS:
        raise Invalid("expected three relays")
    if count(facts["seconds"], "seconds") != args.seconds or facts["profile"] != args.profile:
        raise Invalid("observation duration or profile mismatch")
    for name in ("target_exits_per_host", "target_rps_per_host"):
        if count(facts[name], name) != getattr(args, name):
            raise Invalid(f"{name} differs from the requested target")
    if "trial_id" in facts and (not isinstance(facts["trial_id"], str) or not facts["trial_id"]):
        raise Invalid("invalid trial_id")
    for name in ("start_ms", "end_ms"):
        if name in facts:
            count(facts[name], name)


def check_second(row, seconds):
    fields(row, SECOND, {"trial_id", "first_sample_ms", "last_sample_ms",
                         "latency_histogram_us", *OUTCOMES})
    for name in ("group", "relay", "second", "start_ms", "end_ms", "samples",
                 "sessions_min", *COUNTERS):
        count(row[name], name)
    if row["group"] != 0 or row["relay"] >= RELAYS or row["second"] >= seconds:
        raise Invalid("group, relay or second outside the requested window")
    if row["ready"] is None:
        raise Incomplete("unknown readiness")
    if type(row["ready"]) is not bool:
        raise Invalid("invalid readiness")
    start, end = row["start_ms"], row["end_ms"]
    if end != start + 1000 or start < 1000 * row["second"]:
        raise Invalid("expected a full second on the trial clock")
    if not row["samples"]:
        raise Incomplete("no fresh session samples")
    for key in ("first_sample_ms", "last_sample_ms"):
        if key in row and not start <= count(row[key], key) < end:
            raise Invalid("stale session sample outside its second")
    if "first_sample_ms" in row and "last_sample_ms" in row:
        first, last = row["first_sample_ms"], row["last_sample_ms"]
        if first > last or (row["samples"] == 1 and first != last):
            raise Invalid("inconsistent session sample times")
    for key in OUTCOMES:
        if row.get(key) is not None:
            count(row[key], key)
    if start == 0 and row["pending_start"]:
        raise Invalid("pending before trial start")
    if row["pending_start"] + row["offered"] != row["verified"] + row["failed"] + row["pending_end"]:
        raise Invalid("unbalanced call counts")


def percentiles(histogram):
    n = sum(histogram.values())
    seen = 0
    result = {}
    for us, calls in sorted(histogram.items()):
        seen += calls
        for p in PERCENTILES:
            if seen * 100 >= n * p:
                result.setdefault(f"p{p}_us", us)
    return result


def read_histogram(row):
    pairs = row.get("latency_histogram_us")
    if pairs is None:
        return None
    if not isinstance(pairs, list):
        raise Invalid("expected latency histogram pairs")
    histogram = Counter()
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 2:
            raise Invalid("invalid latency histogram pair")
        us, calls = (count(value, "histogram bucket") for value in pair)
        if not 0 < us < row["end_ms"] * 1000 or not calls or us in histogram:
            raise Invalid("invalid latency histogram bucket")
        histogram[us] = calls
    if sum(histogram.values()) != row["verified"] or any(
            row[key] != value for key, value in percentiles(histogram).items()):
        raise Invalid("latency histogram disagrees with receipt")
    return histogram


def check_latency(row, pending_delta):
    # Nearest ranks put a lower bound on how many completions took at
    # least each reported duration. Count disjoint rank ranges only once.
    n = row["verified"]
    next_rank, next_us = n + 1, row["end_ms"] * 1000 - 1
    bounds = Counter()
    for p in reversed(PERCENTILES):
        key = f"p{p}_us"
        if n == 0:
            if row[key] is not None:
                raise Invalid("latency without verified calls")
            continue
        us = count(row[key], key)
        rank = (n * p + 99) // 100
        if not 0 < us <= next_us or (rank == next_rank and us != next_us):
            raise Invalid(f"impossible latency at {key}")
        bounds[us] += next_rank - rank
        next_rank, next_us = rank, us

    # A call taking at least k full seconds had to be pending at each of
    # the last k boundaries. Sum these requirements across completion bins.
    histogram = read_histogram(row)
    after = row["second"] + 1
    for us, calls in (histogram or bounds).items():
        span = us // 1_000_000
        if span:
            pending_delta[max(0, after - span)] += calls
            pending_delta[after] -= calls
    return histogram


def one_group(values):
    if not isinstance(values, list) or len(values) != 1:
        raise Invalid("expected one group")
    return count(values[0], "group count")


def check_context(event, facts):
    # Legacy summaries can contradict a healthy run. Never use one to fill a hole.
    if any(facts.get(key) for key in ("error", "errors", "failed", "failed_attempts", *OUTCOMES)):
        raise Invalid("harness reported errors")
    if event == "relays":
        if (count(facts.get("groups"), "groups") != 1
                or count(facts.get("relays_each"), "relays_each") != RELAYS
                or one_group(facts.get("ready")) != RELAYS):
            raise Invalid("expected one ready group of three relays")
    elif event == "registered":
        return count(facts.get("exits_each"), "exits_each")
    elif event in ("exits", "steady"):
        one_group(facts.get("up"))
        if "of_each" in facts:
            return count(facts["of_each"], "of_each")
    elif event == "result":
        if facts.get("stop") != "none":
            raise Invalid("expected a healthy trial without faults")
        for key in ("survivors_not_ready_ms", "exits_with_a_second_session"):
            if key in facts and count(facts[key], key):
                raise Invalid("readiness or session loss in trial")
        for key in ("before", "after", "last_10_seconds",
                    "after_in_the_first_group", "after_in_the_others"):
            if key in facts and (not isinstance(facts[key], dict) or facts[key].get("failed") != {}):
                raise Invalid("unhealthy trial summary")
    else:
        raise Invalid("unexpected event")


def read_trial(lines, args):
    window = None
    rows = {}
    context = {}
    for line_no, line in enumerate(lines, 1):
        try:
            record = json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            if (not isinstance(record, dict) or record.keys() != {"event", "facts"}
                    or not isinstance(record["event"], str) or not isinstance(record["facts"], dict)):
                raise Invalid("expected an event and facts")
            event, facts = record["event"], record["facts"]
            if event == "shard_window":
                if window is not None:
                    raise Invalid("duplicate shard_window")
                check_window(facts, args)
                window = facts
            elif event == "shard_second":
                check_second(facts, args.seconds)
                key = (facts["second"], facts["relay"])
                if key in rows:
                    raise Invalid("duplicate shard_second")
                rows[key] = facts
            else:
                if event in context:
                    raise Invalid("duplicate harness event")
                context[event] = check_context(event, facts)
        except (Invalid, Incomplete) as exc:
            raise type(exc)(f"line {line_no}: {exc}") from None
        except (ValueError, RecursionError):
            raise Invalid(f"line {line_no}: invalid JSON") from None
    if window is None:
        raise Incomplete("missing shard_window")
    if len(rows) != RELAYS * args.seconds:
        second, relay = next((s, r) for s in range(args.seconds) for r in range(RELAYS)
                             if (s, r) not in rows)
        raise Incomplete(f"expected {RELAYS * args.seconds} shard_second receipts, "
                         f"missing second {second} relay {relay}")
    registered = {n for n in context.values() if n is not None}
    if len(registered) > 1:
        raise Invalid("inconsistent number of registered exits")
    return window, rows, next(iter(registered), None)


def aggregate(rows, histograms):
    totals = {
        "ready": all(row["ready"] for row in rows),
        "sessions_min_sum": sum(row["sessions_min"] for row in rows),
    }
    for key in (*COUNTERS, *OUTCOMES):
        values = [row.get(key) for row in rows]
        totals[key] = None if None in values else sum(values)
    # A pooled nearest rank is bounded by the corresponding nonempty host
    # ranks. The exact value generally cannot be recovered from three ranks.
    for p in PERCENTILES:
        key = f"p{p}_us"
        values = [row[key] for row in rows if row["verified"]]
        totals[key] = values[0] if len(set(values)) == 1 else None
        totals[key + "_bounds"] = [min(values), max(values)] if values else None
    if all(hist is not None for hist in histograms):
        pooled = Counter()
        for hist in histograms:
            pooled.update(hist)
        totals.update(percentiles(pooled))
    return totals


def evaluate(window, rows, registered):
    start = rows[0, 0]["start_ms"]
    end = start + 1000 * window["seconds"]
    if window.get("start_ms", start) != start or window.get("end_ms", end) != end:
        raise Invalid("shard_window clock mismatch")
    failures = []
    seconds = []
    pending_delta = [Counter() for _ in range(RELAYS)]
    for second in range(window["seconds"]):
        at = start + 1000 * second
        group = []
        histograms = []
        for relay in range(RELAYS):
            row = rows[second, relay]
            where = f"second {second} relay {relay}"
            if row["start_ms"] != at:
                raise Invalid(f"{where}: misaligned trial clock")
            if (("trial_id" in row) != ("trial_id" in window)
                    or row.get("trial_id") != window.get("trial_id")):
                raise Invalid(f"{where}: trial_id mismatch")
            if second and row["pending_start"] != rows[second - 1, relay]["pending_end"]:
                raise Invalid(f"{where}: pending does not carry over")
            try:
                histograms.append(check_latency(row, pending_delta[relay]))
            except (Invalid, Incomplete) as exc:
                raise type(exc)(f"{where}: {exc}") from None
            if not row["ready"]:
                failures.append(f"{where}: not ready")
            if row["sessions_min"] < window["target_exits_per_host"]:
                failures.append(f"{where}: sessions_min below target")
            if row["verified"] < window["target_rps_per_host"]:
                failures.append(f"{where}: verified below target")
            for key in ("failed", *OUTCOMES):
                if row.get(key):
                    failures.append(f"{where}: {key}")
            # Output only known counters and flags. Never echo trace identifiers.
            group.append({key: row.get(key) for key in (
                "relay", "ready", "samples", "sessions_min", *COUNTERS, *OUTCOMES,
                "p50_us", "p95_us", "p99_us")})
        totals = aggregate(group, histograms)
        if registered is not None and totals["sessions_min_sum"] > registered:
            raise Invalid(f"second {second}: more sessions than registered exits")
        seconds.append({"second": second, "start_ms": at, "end_ms": at + 1000,
                        "relays": group, "aggregate": totals})
    for relay, delta in enumerate(pending_delta):
        needed = 0
        for second in range(window["seconds"]):
            needed += delta[second]
            if rows[second, relay]["pending_start"] < needed:
                raise Invalid(f"second {second} relay {relay}: latency requires more pending calls")
    return {"window": {key: window[key] for key in sorted(WINDOW)},
            "seconds": seconds, "failures": failures}


def positive(text):
    value = int(text)
    if not 0 < value < 2**64:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("path", nargs="?", default="-", help="JSONL file or - for stdin")
    parser.add_argument("--seconds", required=True, type=positive, help="expected full seconds")
    parser.add_argument("--profile", default="echo", help="expected workload label")
    parser.add_argument("--control", action="store_true",
                        help="allow success for a loopback control only")
    parser.add_argument("--target-exits-per-host", type=positive, default=EXITS,
                        help="expected exit floor (default 20000)")
    parser.add_argument("--target-rps-per-host", type=positive, default=RPS,
                        help="expected verified calls per second (default 1000)")
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.profile):
        parser.error("expected a short workload label")
    if not args.control and (args.target_exits_per_host, args.target_rps_per_host) != (EXITS, RPS):
        parser.error("custom targets require --control")
    report = {"production_pass": False}
    try:
        with (nullcontext(sys.stdin) if args.path == "-" else Path(args.path).open("rb")) as lines:
            report.update(evaluate(*read_trial(lines, args)))
        report["limitation"] = "Loopback cannot prove three distinct physical hosts sharing one Redis."
        if report["failures"]:
            status, code = "failed", 1
        elif args.control:
            status, code = "loopback_control", 0
        else:
            status, code = "incomplete", 3
    except Incomplete as exc:
        status, code, report["reason"] = "incomplete", 3, str(exc)
    except Invalid as exc:
        status, code, report["reason"] = "invalid", 2, str(exc)
    except (OSError, UnicodeError):
        status, code, report["reason"] = "invalid", 2, "cannot read JSONL input"
    print(json.dumps({"status": status, **report}, allow_nan=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
