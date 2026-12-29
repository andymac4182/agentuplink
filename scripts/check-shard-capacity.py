#!/usr/bin/env python3
"""Check a single relay_groups shard trial offline. Loopback cannot prove release capacity."""

import argparse
from collections import Counter
from contextlib import nullcontext
import json
from pathlib import Path
import sys


RELAYS = 3
EXITS = 20_000
RPS = 1_000
OFFSETS = [0, 600]
TIMEOUT_MS = 250
WARMUP = 3
CALLER_TTL_MS = 3_600_000
DRAIN_OVERHEAD_SECONDS = 4
CREDENTIAL_ROUNDING_MS = 1_000
PERCENTILES = (50, 95, 99)
LATENCY = tuple(f"p{p}_us" for p in PERCENTILES)
BOUNDARIES = ("pending", "pre_submit_pending", "in_flight")
TOTALS = (
    "offered", "verified", "failed", "lost", "rejected", "invalid", "expired", "not_sent",
    "late", "origin_receipts_for_offers", "duplicate_receipts", "unverified_receipts_for_offers",
    "admitted", "admission_rejected", "submitted", "failed_after_submit", "uncertain",
    "identity_mismatches",
)
COUNTERS = TOTALS + tuple(f"{key}_{side}" for key in BOUNDARIES for side in ("start", "end"))
OPTIONAL = ("retries", "unaccounted_writes")
TRAFFIC = {*COUNTERS, *LATENCY}
EXTRAS = {*OPTIONAL, "latency_histogram_us"}
WINDOW = {
    "schema", "scope", "relays", "seconds", "profile", "target_exits_per_host",
    "target_rps_per_host", "start_ms", "end_ms", "warmup_seconds", "exits", "requested_rps",
    "callers_per_relay", "transport", "placement", "requested_exit_processes", "shares",
    "http", "request_body_bytes", "response", "selection", "attribution", "patience_seconds",
    "sample_offsets_ms", "sample_timeout_ms", "patience_from", "identity", "caller_retries", "sessions",
}
HEALTH = ("ready", "sessions_min", "samples", "observed_ms")
SECOND = {"schema", "group", "second", "start_ms", "end_ms", *HEALTH, *TRAFFIC}
JOINS = ("callers_joined", "exits_joined", "origin_joined")
FLAGS = (*JOINS, "joined", "targets_met", "controls_ok")
CHANGES = "exits_with_observed_session_changes"
DRAIN = {"schema", "group", "scope", *FLAGS, CHANGES, "accounting_errors", "relays", "aggregate"}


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


def counts(value, size, name):
    if not isinstance(value, list) or len(value) != size:
        raise Invalid(f"invalid {name}")
    return [count(n, name) for n in value]


def fields(facts, required, optional=()):
    if not isinstance(facts, dict):
        raise Invalid("expected a receipt object")
    if missing := required - facts.keys():
        raise Incomplete(f"missing {min(missing)}")
    if facts.keys() - required - set(optional):
        raise Invalid("unexpected receipt field")
    if "schema" in required and count(facts["schema"], "schema") != 1:
        raise Invalid("unsupported schema")
    if "group" in required and count(facts["group"], "group") != 0:
        raise Invalid("expected group 0")


def check_window(w, args):
    fields(w, WINDOW, {"trial_id"})
    if w["scope"] != "loopback":
        raise Invalid("unsupported scope: labels cannot establish distinct physical hosts")
    if count(w["relays"], "relays") != RELAYS:
        raise Invalid("expected three relays")
    if count(w["seconds"], "seconds") != args.seconds or w["profile"] != args.profile:
        raise Invalid("observation duration or profile mismatch")
    for name in ("target_exits_per_host", "target_rps_per_host"):
        if count(w[name], name) != getattr(args, name):
            raise Invalid(f"{name} differs from the requested target")
    if "trial_id" in w and (not isinstance(w["trial_id"], str) or not w["trial_id"]):
        raise Invalid("invalid trial_id")
    start, end = (count(w[k], k) for k in ("start_ms", "end_ms"))
    if (count(w["warmup_seconds"], "warmup_seconds") != WARMUP or start < WARMUP * 1000
            or end != start + args.seconds * 1000):
        raise Invalid("shard_window clock mismatch")
    if (counts(w["sample_offsets_ms"], 2, "sample_offsets_ms") != OFFSETS
            or count(w["sample_timeout_ms"], "sample_timeout_ms") != TIMEOUT_MS):
        raise Invalid("unexpected sampling schedule")
    if (w["http"] != "HTTP/1.1 GET" or w["response"] != "exact path"
            or count(w["request_body_bytes"], "request_body_bytes") != 0
            or w["selection"] != "random exit" or w["attribution"] != "ingress"
            or w["patience_from"] != "offer" or w["identity"] != "registered device Host"
            or count(w["caller_retries"], "caller_retries") != 0):
        raise Invalid("unexpected HTTP profile")
    if w["sessions"] != "sampled active data carriers without rotation":
        raise Invalid("unexpected session profile")
    processes = count(w["requested_exit_processes"], "requested_exit_processes")
    shares = counts(w["shares"], RELAYS, "shares")
    patience = count(w["patience_seconds"], "patience_seconds")
    if (w["transport"] not in ("websocket", "masque", "masque-h2")
            or w["placement"] not in ("any", "same", "fixed", "direct")
            or (w["placement"] == "direct" and not processes)
            or not count(w["exits"], "exits") or not any(shares) or max(shares) >= 2**32
            or not 1 <= patience <= 60):
        raise Invalid("invalid trial configuration")
    # Match relay_groups Trial::begin and drain_timeout. The trial clock
    # already includes setup and warmup. The caller token uses whole seconds.
    drain_ms = (patience + DRAIN_OVERHEAD_SECONDS) * 1_000
    if end + drain_ms + CREDENTIAL_ROUNDING_MS >= CALLER_TTL_MS:
        raise Invalid("window and reserved drain reach the caller lifetime limit")
    rate = count(w["requested_rps"], "requested_rps")
    if not rate or capacity(w) > 1_000_000:
        raise Invalid("invalid requested_rps or call capacity")
    q, r = divmod(max(rate // 10, RELAYS), RELAYS)
    expected = [q + (i < r) for i in range(RELAYS)]
    if counts(w["callers_per_relay"], RELAYS, "callers_per_relay") != expected:
        raise Invalid("unexpected callers_per_relay")


def capacity(window):
    # Rust preallocates this many call slots, including warmup and scheduling jitter.
    return (window["seconds"] + WARMUP + 2) * window["requested_rps"] + RELAYS


def check_context(context, window):
    # Only the normal setup events precede this opt-in path. They cannot replace measured rows.
    for event, facts in context.items():
        if any(facts.get(k) for k in ("error", "errors", "failed", "failed_attempts", *OPTIONAL)):
            raise Invalid("harness reported errors")
        if event == "relays":
            if (count(facts.get("groups"), "groups") != 1
                    or count(facts.get("relays_each"), "relays_each") != RELAYS
                    or counts(facts.get("ready"), 1, "ready") != [RELAYS]):
                raise Invalid("expected one ready group of three relays")
        elif event == "registered":
            if count(facts.get("exits_each"), "exits_each") != window["exits"]:
                raise Invalid("registration differs from window")
        elif event == "exits":
            if (count(facts.get("of_each"), "of_each") != window["exits"]
                    or counts(facts.get("up"), 1, "up")[0] > window["exits"]):
                raise Invalid("exit count differs from window")


def read_trial(lines, args):
    single = {}
    rows = {}
    context = {}
    for line_no, line in enumerate(lines, 1):
        try:
            record = json.loads(line, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            fields(record, {"event", "facts"})
            event, facts = record["event"], record["facts"]
            if not isinstance(event, str) or not isinstance(facts, dict):
                raise Invalid("expected an event and facts")
            if event in ("shard_second", "shard_aggregate"):
                per_relay = event == "shard_second"
                fields(facts, SECOND | ({"relay"} if per_relay else set()), EXTRAS | {"trial_id"})
                second = count(facts["second"], "second")
                relay = count(facts["relay"], "relay") if per_relay else None
                if second >= args.seconds or (per_relay and relay >= RELAYS):
                    raise Invalid("relay or second outside the requested window")
                if (second, relay) in rows:
                    raise Invalid(f"duplicate {event}")
                rows[second, relay] = facts
            elif event in ("shard_window", "shard_drain"):
                if event in single:
                    raise Invalid(f"duplicate {event}")
                single[event] = facts
            elif event in ("relays", "registered", "exits"):
                if event in context:
                    raise Invalid("duplicate harness event")
                context[event] = facts
            else:
                raise Invalid("unexpected event")
        except (Invalid, Incomplete) as exc:
            raise type(exc)(f"line {line_no}: {exc}") from None
        except (ValueError, RecursionError):
            raise Invalid(f"line {line_no}: invalid JSON") from None

    for event in ("shard_window", "shard_drain"):
        if event not in single:
            raise Incomplete(f"missing {event}")
    window, drain = single["shard_window"], single["shard_drain"]
    check_window(window, args)
    check_context(context, window)
    fields(drain, DRAIN, {"trial_id"})
    for row in [*rows.values(), drain]:
        if (("trial_id" in row) != ("trial_id" in window)
                or row.get("trial_id") != window.get("trial_id")):
            raise Invalid("trial_id mismatch")
    for second in range(args.seconds):
        for relay in range(RELAYS):
            if (second, relay) not in rows:
                raise Incomplete(f"missing shard_second for second {second} relay {relay}")
        if (second, None) not in rows:
            raise Incomplete(f"missing shard_aggregate for second {second}")
    return window, rows, drain


def outside(drain, window):
    if drain["scope"] != window["scope"]:
        raise Invalid("drain scope differs from window")
    for key in FLAGS:
        if type(drain[key]) is not bool:
            raise Invalid(f"invalid {key} flag")
    if drain["joined"] != all(drain[key] for key in JOINS):
        raise Invalid("joined disagrees with caller, exit or origin join")
    if count(drain[CHANGES], CHANGES) > window["exits"]:
        raise Invalid("more session changes than registered exits")
    count(drain["accounting_errors"], "accounting_errors")
    relays = drain["relays"]
    if not isinstance(relays, list) or len(relays) != RELAYS:
        raise Invalid("expected three drain relays")
    entries = [*relays, drain["aggregate"]]
    for i, entry in enumerate(entries):
        fields(entry, {"relay", "warmup", "drain"})
        if i == RELAYS:
            if entry["relay"] is not None:
                raise Invalid("drain aggregate must have a null relay")
        elif count(entry["relay"], "relay") != i:
            raise Invalid("wrong or duplicate drain relay")
        for phase in ("warmup", "drain"):
            fields(entry[phase], TRAFFIC, EXTRAS)
    return [e["warmup"] for e in entries], [e["drain"] for e in entries]


def check_health(row, at, exits):
    if count(row["start_ms"], "start_ms") != at or count(row["end_ms"], "end_ms") != at + 1000:
        raise Invalid("misaligned full second on trial clock")
    if row["ready"] is None:
        raise Incomplete("unknown readiness")
    if type(row["ready"]) is not bool:
        raise Invalid("invalid readiness")
    observed = row["observed_ms"]
    if not isinstance(observed, list) or len(observed) != len(OFFSETS):
        raise Invalid("invalid observation slots")
    if count(row["samples"], "samples") != sum(t is not None for t in observed):
        raise Invalid("sample count contradicts observation slots")
    for t, offset in zip(observed, OFFSETS):
        if not at + offset <= count(t, "observed_ms") < at + offset + TIMEOUT_MS:
            raise Invalid("stale observation outside its sampling slot")
    if count(row["sessions_min"], "sessions_min") > exits:
        raise Invalid("more sessions than registered exits")


def fixed_session_ceiling(exits, minima, label):
    """Largest possible minimum of two aligned sums on three fixed relays."""
    # fixed_ports rotates each holder's list by its first global exit index.
    # The resulting round robin is independent of chunk size and shares.
    base, extra = divmod(exits, RELAYS)
    deficits = []
    for relay, minimum in enumerate(minima):
        assigned = base + int(relay < extra)
        if minimum > assigned:
            raise Invalid(f"{label} relay {relay}: sessions_min exceeds fixed allocation {assigned}")
        deficits.append(assigned - minimum)
    # Each deficit occurs in at least one slot. To minimize the larger
    # combined deficit, put the largest alone and the other two together.
    largest, middle, smallest = sorted(deficits, reverse=True)
    return exits - max(largest, middle + smallest)


def rank(n, p):
    return (n * p + 99) // 100


def percentiles(histogram):
    n = sum(histogram.values())
    seen = 0
    result = {}
    for us, calls in sorted(histogram.items()):
        seen += calls
        for p in PERCENTILES:
            if seen >= rank(n, p):
                result.setdefault(f"p{p}_us", us)
    return result


def read_histogram(row, limit):
    pairs = row.get("latency_histogram_us")
    if pairs is None:
        return None
    if not isinstance(pairs, list):
        raise Invalid("expected latency histogram pairs")
    histogram = Counter()
    for pair in pairs:
        us, calls = counts(pair, 2, "histogram bucket")
        if not 0 < us < limit or not calls or us in histogram:
            raise Invalid("invalid latency histogram bucket")
        histogram[us] = calls
    if sum(histogram.values()) != row["verified"] or any(
            row[k] != value for k, value in percentiles(histogram).items()):
        raise Invalid("latency histogram disagrees with receipt")
    return histogram


def check_handoffs(row):
    # Admission is synchronous, but the single HTTP handoff and its outcome
    # can each land in a later bucket. A full queue rejects at offer time.
    refused = row["admission_rejected"]
    if row["offered"] != row["admitted"] + refused or refused > row["rejected"]:
        raise Invalid("inconsistent admission counts")
    if (row["failed"] != row["not_sent"] + row["failed_after_submit"]
            or row["expired"] > row["lost"] or row["uncertain"] > row["lost"]
            or row["not_sent"] != refused + row["lost"] - row["uncertain"]):
        raise Invalid("inconsistent pre-submission or uncertain failures")
    for side in ("start", "end"):
        if row[f"pending_{side}"] != row[f"pre_submit_pending_{side}"] + row[f"in_flight_{side}"]:
            raise Invalid("pending does not partition into queued and in-flight calls")
    answered = row["verified"] + row["failed_after_submit"]
    if row["in_flight_start"] + row["submitted"] != answered + row["in_flight_end"]:
        raise Invalid("unbalanced HTTP submissions")
    # All answers to earlier submissions are late. A late unsent failure
    # must have been waiting for submission at the preceding boundary.
    if not answered - row["submitted"] <= row["late"] <= (
            answered + min(row["pre_submit_pending_start"], row["not_sent"] - refused)):
        raise Invalid("impossible late handoff count")


def check_traffic(row, limit):
    for key in COUNTERS:
        count(row[key], key)
    for key in OPTIONAL:
        if row.get(key) is not None:
            count(row[key], key)
    if row["failed"] != row["lost"] + row["rejected"] + row["invalid"]:
        raise Invalid("failed must partition into lost, rejected and invalid")
    ended = row["verified"] + row["failed"]
    if row["pending_start"] + row["offered"] != ended + row["pending_end"]:
        raise Invalid("unbalanced call counts")
    if row["late"] > min(ended, row["pending_start"]) or ended - row["late"] > row["offered"]:
        raise Invalid("impossible late completion count")
    check_handoffs(row)

    receipts = row["origin_receipts_for_offers"]
    unverified = row["unverified_receipts_for_offers"]
    duplicates = row["duplicate_receipts"]
    if (not 0 <= receipts - duplicates <= row["admitted"] or unverified > receipts
            or row["identity_mismatches"] > unverified
            or (duplicates and unverified <= duplicates)):
        raise Invalid("inconsistent origin receipts for offers")

    n = row["verified"]
    previous_rank, previous_us = 0, 0
    for p, key in zip(PERCENTILES, LATENCY):
        if not n:
            if row[key] is not None:
                raise Invalid("latency without verified calls")
            continue
        us = count(row[key], key)
        r = rank(n, p)
        if not 0 < us < limit or us < previous_us or (r == previous_rank and us != previous_us):
            raise Invalid(f"impossible latency at {key}")
        previous_rank, previous_us = r, us
    return read_histogram(row, limit)


def check_pool(hosts, total, histograms):
    for key in (*COUNTERS, *OPTIONAL):
        values = [r.get(key) for r in hosts]
        if None in values:
            if any(v is not None for v in values) or total.get(key) is not None:
                raise Incomplete(f"partial aggregate evidence for {key}")
        elif total.get(key) != sum(values):
            raise Invalid(f"aggregate mismatch for {key}")

    # A reported pooled rank must be possible given all three sets of ranks.
    # Even a value between the lowest and highest host p95 can be impossible.
    for p, key in zip(PERCENTILES, LATENCY):
        if not total["verified"]:
            break
        us = total[key]
        below = at_most = 0
        for row in hosts:
            n = row["verified"]
            if not n:
                continue
            points = [(rank(n, q), row[k]) for q, k in zip(PERCENTILES, LATENCY)]
            below += max((r for r, v in points if v < us), default=0)
            at_most += min((r - 1 for r, v in points if v > us), default=n)
        if not below < rank(total["verified"], p) <= at_most:
            raise Invalid(f"impossible pooled latency at {key}")

    # Schema 1 reports pooled percentiles but normally omits the distributions.
    if any(h is None and row["verified"] for h, row in zip(histograms, hosts)):
        return None
    pooled = Counter()
    for h in histograms[:RELAYS]:
        pooled.update(h or {})
    if histograms[-1] is not None and histograms[-1] != pooled:
        raise Invalid("aggregate histogram mismatch")
    exact = percentiles(pooled)
    if any(total[k] != value for k, value in exact.items()):
        raise Invalid("pooled latency differs from merged histograms")
    return exact or None


def latency_ranges(row):
    """Yield duration, size of this rank interval, and number at or below this duration."""
    if row.get("latency_histogram_us") is not None:
        r = row["verified"]
        for us, calls in sorted(row["latency_histogram_us"], reverse=True):
            yield us, calls, r
            r -= calls
    elif row["verified"]:
        next_rank = row["verified"] + 1
        for p in reversed(PERCENTILES):
            r = rank(row["verified"], p)
            yield row[f"p{p}_us"], next_rank - r, r
            next_rank = r


def check_durations(rows, bounds, patience, where):
    """Check latency against pending successes at the start of each second and drain."""
    carried = []
    required = Counter()
    for i, (row, (available, lower, upper)) in enumerate(zip(rows, bounds)):
        phase = "drain" if i == len(rows) - 1 else f"second {i}"
        # Even the unreported tail above p99 must finish inside patience.
        if len(carried) >= patience and carried[-patience]:
            raise Invalid(f"{where} {phase}: verified offer carried beyond patience")
        long_calls = 0
        for us, calls, r in latency_ranges(row):
            # At least carried[-k] offers predate the preceding k seconds.
            # They cannot finish in <= k seconds. At most available - lower
            # can wait and at most verified - r can take longer.
            k = (us + 999_999) // 1_000_000
            if k <= len(carried) and carried[-k] > available - lower + row["verified"] - r:
                raise Invalid(f"{where} {phase}: latency too short for carried calls")
            # A response taking k full seconds needs an open offer at each
            # of the preceding k boundaries. Drain has no known end time.
            span = us // 1_000_000 if i < len(rows) - 1 else 0
            if span:
                long_calls += calls
                required[max(0, i + 1 - span)] += calls
                required[i + 1] -= calls
        if long_calls > upper:
            raise Invalid(f"{where} {phase}: latency requires more late completions")
        # Short late successes also consume offers that cannot be reserved
        # for a long response in a later bucket.
        other_late = max(0, lower - long_calls)
        required[i] += other_late
        required[i + 1] -= other_late
        carried = [max(0, n - upper) for n in carried] + [available - upper]

    needed = 0
    for i, (available, _, _) in enumerate(bounds):
        needed += required[i]
        if available < needed:
            raise Invalid(f"{where} second {i}: latency requires more pending calls")


def reconcile_calls(rows, where, patience, failures):
    # rows contains warmup, every measured second, then drain for one
    # ingress or for the shard. Track all pending calls and, within them,
    # the offers for which the origin ledger promises a verified completion.
    awaiting_verified = 0
    bounds = []
    for i, row in enumerate(rows):
        phase = "warmup" if i == 0 else f"second {i - 1}"
        if i == len(rows) - 1:
            phase = "drain"
            if row["offered"]:
                raise Invalid(f"{where}: new offer in drain")
        for key in BOUNDARIES:
            previous = rows[i - 1][f"{key}_end"] if i else 0
            if row[f"{key}_start"] != previous:
                raise Invalid(f"{where} {phase}: {key} does not carry over")
        pending = row["pending_start"]
        successes = row["origin_receipts_for_offers"] - row["unverified_receipts_for_offers"]
        verified, failed, late = row["verified"], row["failed"], row["late"]
        # The lower and upper bounds are on successful late answers. Failed
        # calls can only consume offers that have no verified receipt.
        lower = max(0, late - min(failed, pending - awaiting_verified), verified - successes)
        upper = min(verified, late, awaiting_verified, row["offered"] - successes - failed + late)
        if lower > upper:
            raise Invalid(f"{where} {phase}: late completions cannot match origin receipts")
        if i:
            bounds.append((awaiting_verified, lower, upper))
        awaiting_verified += successes - verified

    outstanding = rows[-1]["pending_end"]
    if outstanding:
        failures.append(f"{where}: outstanding after drain")
    if awaiting_verified:
        raise Invalid(f"{where}: verified origin receipts remain after drain")
    check_durations(rows[1:], bounds, patience, where)
    totals = {k: sum(row[k] for row in rows) for k in TOTALS}
    if totals["origin_receipts_for_offers"] - totals["duplicate_receipts"] > totals["submitted"]:
        raise Invalid(f"{where}: origin receipts without HTTP submission")
    for key in OPTIONAL:
        totals[key] = None if any(r.get(key) is None for r in rows) else sum(r[key] for r in rows)
    totals["outstanding"] = outstanding
    return totals


def report_bucket(rows, label, limit, failures):
    hosts, total = rows[:RELAYS], rows[-1]
    result = {"relays": []}
    histograms = []
    for i, row in enumerate(rows):
        where = f"{label} relay {i}" if i < RELAYS else f"{label} aggregate"
        try:
            histograms.append(check_traffic(row, limit))
        except (Invalid, Incomplete) as exc:
            raise type(exc)(f"{where}: {exc}") from None
        # Report only numeric counters and fields of the known workload.
        data = {k: row.get(k) for k in (*COUNTERS, *OPTIONAL, *LATENCY)}
        if i < RELAYS:
            for key in ("lost", "rejected", "invalid", "admission_rejected", "uncertain",
                        "duplicate_receipts", "identity_mismatches",
                        "unverified_receipts_for_offers", *OPTIONAL):
                if row.get(key):
                    failures.append(f"{where}: {key}")
            result["relays"].append({"relay": i, **data})
        else:
            result["aggregate"] = data
    try:
        result["aggregate"]["recomputed_latency_us"] = check_pool(hosts, total, histograms)
    except (Invalid, Incomplete) as exc:
        raise type(exc)(f"{label}: {exc}") from None
    return result


def measurement(rows, second, window, misses, failures):
    start = window["start_ms"] + second * 1000
    label = f"second {second}"
    for i, row in enumerate(rows):
        where = f"{label} relay {i}" if i < RELAYS else f"{label} aggregate"
        try:
            check_health(row, start, window["exits"])
        except (Invalid, Incomplete) as exc:
            raise type(exc)(f"{where}: {exc}") from None
        host_count = RELAYS if i == RELAYS else 1
        if not row["ready"]:
            misses.append(f"{where}: not ready")
        if row["sessions_min"] < host_count * window["target_exits_per_host"]:
            misses.append(f"{where}: sessions_min below target")
        if count(row["verified"], "verified") < host_count * window["target_rps_per_host"]:
            misses.append(f"{where}: verified below target")
    hosts, total = rows[:RELAYS], rows[-1]
    latest = [max(r["observed_ms"][slot] for r in hosts) for slot in range(len(OFFSETS))]
    if total["observed_ms"] != latest or total["ready"] != all(r["ready"] for r in hosts):
        raise Invalid(f"{label}: aggregate observations disagree")
    # The Rust minimum of two simultaneous sums may exceed the sum of
    # individual minima when different relays dip in different slots.
    minima = [row["sessions_min"] for row in hosts]
    floor = sum(minima)
    if total["sessions_min"] < floor:
        raise Invalid(f"{label}: aggregate sessions below sum of minima")
    ceiling = window["exits"]
    if window["placement"] == "fixed":
        # check_window and check_health require three relays and both slots.
        ceiling = fixed_session_ceiling(window["exits"], minima, label)
        if total["sessions_min"] > ceiling:
            raise Invalid(f"{label}: aggregate sessions exceed fixed two-sample maximum {ceiling}")
    limit = min(window["patience_seconds"], WARMUP + second + 1) * 1_000_000
    result = report_bucket(rows, label, limit, failures)
    result.update(second=second, start_ms=start, end_ms=start + 1000)
    for source, target in zip(rows, [*result["relays"], result["aggregate"]]):
        target.update({k: source[k] for k in HEALTH})
    result["aggregate"]["sessions_min_sum"] = floor
    result["aggregate"]["recomputed_sessions_min"] = floor if floor == ceiling else None
    return result


def check_controls(drain, timeline, totals, misses, failures):
    for key in JOINS:
        if not drain[key]:
            failures.append(f"drain: {key} is false")
    if drain[CHANGES]:
        failures.append(f"drain: {CHANGES}")
    if drain["accounting_errors"]:
        failures.append("drain: accounting_errors")
    # One bad receipt can be both a duplicate and an identity mismatch.
    errors = sum(max(r["duplicate_receipts"], r["identity_mismatches"])
                 for group in timeline for r in group[:RELAYS])
    if errors > drain["accounting_errors"]:
        raise Invalid("origin errors missing from accounting_errors")
    if drain["targets_met"] != (not misses):
        raise Invalid("targets_met disagrees with measured seconds")
    # Match the producer's clean_drain independently of optional audit fields.
    clean = (drain["joined"] and not drain["accounting_errors"] and not totals["outstanding"]
             and not totals["failed"] and not totals["unverified_receipts_for_offers"])
    if drain["controls_ok"] != (not misses and not drain[CHANGES] and clean):
        raise Invalid("controls_ok disagrees with measured seconds or drain")


def evaluate(window, rows, drain):
    warmup, tail = outside(drain, window)
    failures, misses = [], []
    patience = window["patience_seconds"]
    before = report_bucket(warmup, "warmup", min(patience, WARMUP) * 1_000_000, failures)
    measured = []
    timeline = [warmup]
    for second in range(window["seconds"]):
        group = [rows[second, i] for i in (*range(RELAYS), None)]
        measured.append(measurement(group, second, window, misses, failures))
        timeline.append(group)
    # The producer supplies no drain end timestamp. All drain completions
    # must be late and backed by the final measured pending count.
    after = report_bucket(tail, "drain", patience * 1_000_000, failures)
    after.update({key: drain[key] for key in (*FLAGS, CHANGES, "accounting_errors", "scope")})
    timeline.append(tail)
    totals = {"relays": []}
    for i, lane in enumerate(zip(*timeline)):
        if i == RELAYS:
            totals["aggregate"] = reconcile_calls(lane, "aggregate", patience, failures)
        else:
            counts_by_relay = reconcile_calls(lane, f"relay {i}", patience, failures)
            totals["relays"].append({"relay": i, **counts_by_relay})
    if totals["aggregate"]["offered"] > capacity(window):
        raise Invalid("more offers than available call slots")
    check_controls(drain, timeline, totals["aggregate"], misses, failures)
    return {
        "window": {key: window[key] for key in sorted(WINDOW)},
        "warmup": before, "seconds": measured, "drain": after,
        "including_warmup_and_drain": totals, "failures": misses + failures,
        "evidence": {"trial_id_present": "trial_id" in window, "replay_excluded": None,
                     "continuous_session_occupancy": None,
                     "distinct_physical_hosts": None, "shared_redis_confirmed": None},
    }


def positive(text):
    value = int(text)
    if not 0 < value < 2**64:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("path", nargs="?", default="-", help="JSONL file or - for stdin")
    parser.add_argument("--seconds", required=True, type=positive, help="expected full seconds (2..60)")
    parser.add_argument("--profile", default="echo", choices=["echo"], help="expected workload label")
    parser.add_argument("--control", action="store_true",
                        help="allow success for a loopback control only")
    parser.add_argument("--target-exits-per-host", type=positive, default=EXITS,
                        help="expected exit floor (default 20000)")
    parser.add_argument("--target-rps-per-host", type=positive, default=RPS,
                        help="expected verified calls per second (default 1000)")
    args = parser.parse_args(argv)
    if not 2 <= args.seconds <= 60:
        parser.error("expected 2..60 seconds")
    if not args.control and (args.target_exits_per_host, args.target_rps_per_host) != (EXITS, RPS):
        parser.error("custom targets require --control")
    report = {"production_pass": False}
    try:
        with (nullcontext(sys.stdin) if args.path == "-" else Path(args.path).open("rb")) as lines:
            report.update(evaluate(*read_trial(lines, args)))
        report["limitation"] = (
            "Loopback cannot prove three distinct physical hosts sharing one Redis or rule out replay."
        )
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
