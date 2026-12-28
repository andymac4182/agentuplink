"""Cross-check two normalized, isolated Redis windows. See docs/shard-redis-demand.md."""

import json
import sys
from typing import NamedTuple


SECOND = 1_000_000
PROFILE = "fixed-ws-pinned-get-v1"
COMMANDS = (
    "eval evalsha failed_evalsha noscript errors get time hget hmget hset "
    "pexpireat sismember smembers zadd zrem zremrangebyscore zcard exists "
    "set expire other_writes"
).split()
OPTIONAL = ("sync_calls", "script_usec", "aof_bytes")
HAZARDS = ("unknown_writes", "readbacks", "renew_errors", "retries", "boundary_pending")
OUTCOMES = ("verified", "rejected", "lost", "invalid")


class Insufficient(ValueError):
    """The export cannot answer this question."""


class Mismatch(ValueError):
    """The measured values contradict the declared profile."""


def require(ok, message):
    if not ok:
        raise Insufficient(message)


def check(ok, message):
    if not ok:
        raise Mismatch(message)


def fields(obj, names, where, optional=()):
    require(isinstance(obj, dict), f"{where} must be an object")
    for name in names:
        require(obj.get(name) is not None, f"{where}.{name} is missing or unknown")
    require(not obj.keys() - set(names) - set(optional), f"unsupported field in {where}")


def number(value, where, minimum=0):
    require(type(value) is int and minimum <= value < 2**64, f"invalid integer for {where}")
    return value


def triple(values, where):
    require(isinstance(values, list) and len(values) == 3, f"need three relays in {where}")
    return [number(x, where) for x in values]


def snapshot(row, where):
    fields(row, ["epoch", "at_us", *COMMANDS], where, OPTIONAL)
    for name, value in row.items():
        if value is not None:
            number(value, f"{where}.{name}")


def difference(start, end):
    require(start["epoch"] == end["epoch"], "Redis instance or counter epoch changed")
    delta = {}
    for name in (*COMMANDS, *OPTIONAL):
        if start.get(name) is None or end.get(name) is None:
            delta[name] = None
        else:
            delta[name] = end[name] - start[name]
            require(delta[name] >= 0, f"{name} decreased between snapshots")
    return delta


def interval(window, duration, where):
    fields(window, ["before", "after", "due", "identity_only", "rotations",
                    "remote_rotations", "refreshes", *HAZARDS], where)
    for side in ("before", "after"):
        snapshot(window[side], f"{where}.{side}")
    start, end = window["before"], window["after"]
    require(end["at_us"] - start["at_us"] == duration, f"{where} duration mismatch")
    for name in ("identity_only", "rotations", "remote_rotations", "refreshes", *HAZARDS):
        number(window[name], f"{where}.{name}")
    for name in HAZARDS:
        require(window[name] == 0, f"{where}.{name} prevents clean attribution")
    due = triple(window["due"], f"{where}.due")
    d = difference(start, end)
    # lane.rs::run_script sends source exactly once and only on definite NOSCRIPT.
    require(d["eval"] == d["noscript"] == d["failed_evalsha"] == d["errors"]
            and d["evalsha"] >= d["failed_evalsha"], f"{where} unpaired EVAL or script error")
    check(d["other_writes"] == 0, f"{where} unexplained writes")
    attempts = d["evalsha"] + d["eval"]
    executed = attempts - d["noscript"]
    issues, spends = d["zadd"], d["zrem"]
    check(issues == spends == window["rotations"] == d["zcard"] == d["zremrangebyscore"]
          and d["exists"] == issues + spends and window["remote_rotations"] <= spends,
          f"{where} ticket operations disagree with completed rotations")
    rows = d["pexpireat"] - 2 * issues - spends
    check(rows == sum(due), f"{where} lease writes disagree with clean due dispatches")
    directory = d["hset"] - 2 * rows - issues - spends
    check(0 <= directory <= d["expire"], f"{where} unexplained HSET")
    return d, {
        "script_attempts": attempts, "noscript": d["noscript"], "executions": executed,
        "ticket_issue_proxy": issues, "ticket_spend_proxy": spends,
        "renewal_row_proxy": rows, "due_by_relay": due,
        "coordination": dict(directory_hset_proxy=directory, set=d["set"], expire=d["expire"]),
        **{name: d[name] for name in OPTIONAL},
    }


def half(value, label):
    check(value >= 0 and value % 2 == 0, f"inconsistent {label} counters")
    return value // 2


class Background(NamedTuple):
    with_groups: int
    minimum: int
    maximum: int
    signature: tuple


def residual(d, report, window, calls, forwarded, challenges):
    """Remove full successful script paths. Keep the unknown renewal group count G."""
    authorizations = half(d["sismember"], "authorization")
    check(d["smembers"] == calls and authorizations == calls + forwarded,
          "caller membership or forwarded authorization mismatch")
    tickets = report["ticket_spend_proxy"]
    rows = report["renewal_row_proxy"]
    owners = 2 * tickets + window["remote_rotations"]
    devices = half(d["hmget"] - 4 * (authorizations + challenges) - owners - rows, "device")
    # A recheck alongside a renewal is absent from the identity-only counter.
    alongside = devices - 2 * tickets - window["identity_only"]
    check(0 <= alongside <= rows, "identity reads outside maintenance bounds")
    # Each renewal group has one TIME and three GETs shared by 1..32 rows.
    scripts = report["executions"] - authorizations - challenges - owners - devices - 2 * tickets
    times = d["time"] - authorizations - 3 * challenges - owners - devices - 2 * tickets
    gets = d["get"] - 2 * authorizations - 4 * challenges - 2 * (owners + devices) - 6 * tickets
    # The issue script reads 13 hash fields and the consume script reads 40.
    hgets = d["hget"] - 3 * authorizations - 5 * challenges - rows - (13 + 40) * tickets - owners
    check(hgets >= d["expire"], "unexplained owner or directory reads")
    report.update(ingress_proxy=d["smembers"], authorization_proxy=authorizations,
                  standalone_owner_expected=owners, stream_refreshes=window["refreshes"],
                  device_read_proxy=devices, identity_alongside_renewal_proxy=alongside)
    # Allow at least one unchanged-device poll. Every SET for an existing
    # fence or beacon needs at least three GETs, in addition to that poll.
    low = sum((n + 31) // 32 for n in report["due_by_relay"])
    high = min(rows, times, (gets - 3 * d["set"] - 4) // 3, scripts - d["set"] - d["expire"] - 1)
    # With identical background, both windows must admit the same B = scripts - G.
    signature = (gets - 3 * scripts, hgets, report["coordination"])
    return Background(scripts, scripts - high, scripts - low, signature)


def redis_demand(data, calls, forwarded, complete):
    duration = data["seconds"] * SECOND
    idle, load = data["idle"], data["load"]
    a, base = interval(idle, duration, "idle")
    b, busy = interval(load, duration, "load")
    require(idle["after"]["at_us"] <= load["before"]["at_us"], "overlapping calibration")
    difference(idle["after"], load["before"])
    require(idle["refreshes"] == 0, "idle control contains stream refreshes")
    if not complete:
        # Some requests only ran a prefix. Do not charge them as successes.
        return None
    # One TIME per core execution except a challenge, which reads three.
    challenges = half((b["time"] - busy["executions"]) - (a["time"] - base["executions"]),
                      "challenge")
    check(challenges == calls + load["refreshes"], "unexpected challenge reads")
    left = residual(a, base, idle, 0, 0, 0)
    right = residual(b, busy, load, calls, forwarded, challenges)
    check(left.signature == right.signature, "unmatched background GET, HGET or writes")
    lower, upper = max(left.minimum, right.minimum), min(left.maximum, right.maximum)
    check(lower <= upper, "no common background within per-relay renewal group bounds")
    for report, bg in ((base, left), (busy, right)):
        groups = [bg.with_groups - upper, bg.with_groups - lower]
        report["renewal_groups_range"] = groups
        report["core_write_scripts_range"] = [n + 2 * report["ticket_spend_proxy"] for n in groups]
    return {
        "idle": base, "load": busy, "background_scripts_range": [lower, upper],
        "challenge_read_proxy": challenges, "expected_challenge_reads": calls + load["refreshes"],
        "expected_ingress": calls, "expected_forwarded": forwarded,
        "forwarded_lookup_proxy": busy["authorization_proxy"] - b["smembers"],
        "expected_http_scripts": 2 * calls + forwarded + load["refreshes"],
    }


def index(rows, width, name, exits):
    require(isinstance(rows, list), f"{name} must be an array")
    result = {}
    for row in rows:
        require(isinstance(row, list) and len(row) == width, f"malformed {name} row")
        caller, seq, ingress, exit_index = row[:4]
        number(caller, "caller")
        number(seq, "sequence", 1)
        require(number(ingress, "ingress") < 3 and number(exit_index, "exit") < exits,
                f"invalid {name} route")
        key = caller, seq
        check(key not in result, f"duplicate {name} for caller and sequence")
        result[key] = row
    return result


def bucket():
    return dict(offered=0, verified=0, rejected=0, lost=0, invalid=0, late=0,
                unresolved=0, drain_outcomes=dict.fromkeys(OUTCOMES, 0), latencies=[])


def summarize(bins):
    pending = 0
    for row in bins:
        row["in_flight_start"] = pending
        pending += row["offered"] - sum(row[k] for k in OUTCOMES)
        check(pending >= 0, "completion occurred before its offer")
        row["in_flight_end"] = pending
        times = sorted(row.pop("latencies"))
        for p in (50, 95, 99):
            row[f"p{p}_us"] = times[(p * len(times) - 1) // 100] if times else None
    check(pending == sum(b["late"] + b["unresolved"] for b in bins),
          "window ended with unaccounted requests")


def traffic(data):
    seconds = number(data["seconds"], "seconds", 1)
    require(seconds <= 60, "expected a short window of at most 60 full seconds")
    floor = number(data["fixture_floor"], "fixture_floor", 1)
    count = number(data["exits_per_relay"], "exits_per_relay", 1)
    live = data["live_min"]
    require(isinstance(live, list) and len(live) == seconds, "missing full seconds in live_min")
    offers = index(data["offers"], 6, "offer", 3 * count)
    replies = index(data["replies"], 6, "reply", 3 * count)
    receipts = index(data["receipts"], 5, "receipt", 3 * count)
    check(replies.keys() <= offers.keys() and receipts.keys() <= offers.keys(),
          "reply or receipt without matching caller and offer")
    # Every view is dense, including both edges. Only the shard view counts
    # across relays. Never sum the ingress and owner views together.
    def series():
        return [bucket() for _ in range(seconds)]

    ingress = [series() for _ in range(3)]
    owners = [series() for _ in range(3)]
    shard = series()
    callers = {}
    issues = set()
    calls = forwarded = warmup = 0
    end = seconds * SECOND
    for key, offer in offers.items():
        caller, _, relay, target, start, attempts = offer
        check(callers.setdefault(caller, relay) == relay, "caller changed ingress")
        require(type(start) is int and start < end, "invalid offer time")
        if number(attempts, "attempts") != 1:
            issues.add("request attempts differ from one")
        owner = target % 3
        answer, receipt = replies.get(key), receipts.get(key)
        at = outcome = None
        if receipt:
            check(receipt[:4] == offer[:4] and number(receipt[4], "owner") == owner,
                  "receipt disagrees with requested route")
        if answer:
            check(answer[:4] == offer[:4], "reply disagrees with requested route")
            at, outcome = answer[4:]
            require(type(at) is int and at >= start and outcome in OUTCOMES, "invalid reply")
            if outcome == "verified" and (not receipt or attempts != 1):
                issues.add("verification needs one attempt and one receipt")
                outcome = "invalid"
            elif outcome != "verified" and receipt:
                issues.add("receipt without verified completion")
        elif receipt:
            issues.add("receipt without reply")
        if start < 0:
            warmup += 1
            if not answer or at >= 0 or outcome != "verified":
                issues.add("warmup overlaps or is incomplete")
            continue
        calls += 1
        forwarded += relay != owner
        for bins in (ingress[relay], owners[owner], shard):
            cohort = bins[start // SECOND]
            cohort["offered"] += 1
            if not answer:
                cohort["unresolved"] += 1
                issues.add("unresolved offer")
            elif at >= end:
                cohort["late"] += 1
                cohort["drain_outcomes"][outcome] += 1
                issues.add("completion outside window")
            else:
                completed = bins[at // SECOND]
                completed[outcome] += 1
                if outcome == "verified":
                    completed["latencies"].append(at - start)
                else:
                    issues.add("unsuccessful reply")
    require(calls > 0, "no measured offers")
    complete = not issues
    for bins in (*ingress, *owners, shard):
        summarize(bins)
    result = []
    for second in range(seconds):
        minima = triple(live[second], "live_min")
        check(max(minima) <= count, "more live exits than declared")
        if min(minima) < count:
            issues.add("fixture session shortfall")
        if any(bins[second]["verified"] < floor for bins in (*ingress, *owners)):
            issues.add("fixture per-relay completion shortfall")
        result.append(dict(second=second, live_min=minima, shard_live_lower_bound=sum(minima),
                           ingress=[b[second] for b in ingress], owner=[b[second] for b in owners],
                           shard=shard[second]))
    return result, calls, forwarded, warmup, complete, sorted(issues)


def analyze(data):
    fields(data, ("profile", "seconds", "exits_per_relay", "fixture_floor", "live_min",
                  "idle", "load", "offers", "replies", "receipts"), "input")
    require(data["profile"] == PROFILE, "unsupported workload profile")
    rows, calls, forwarded, warmup, complete, issues = traffic(data)
    report = {k: data[k] for k in ("profile", "seconds", "fixture_floor", "exits_per_relay")}
    report.update(scope="offline demand only", physical_readiness=None, intervals=rows,
                  warmup_excluded=warmup, issues=issues, redis=None)
    try:
        report["redis"] = redis_demand(data, calls, forwarded, complete)
    except Mismatch as error:
        issues.append(str(error))
    return report


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def main():
    try:
        report = analyze(json.load(sys.stdin, object_pairs_hook=unique_object))
    except (Insufficient, Mismatch) as error:
        print(error, file=sys.stderr)
        return 2 if isinstance(error, Insufficient) else 1
    except (ValueError, RecursionError, OSError):
        print("invalid JSON input", file=sys.stderr)
        return 2
    print(json.dumps(report, allow_nan=False))
    return int(bool(report["issues"]))


if __name__ == "__main__":
    if len(sys.argv) != 1:
        print("Usage: python3 scripts/shard_redis_demand.py < export.json", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        sys.exit(0 if sys.argv[1:] in (["-h"], ["--help"]) else 2)
    sys.exit(main())
