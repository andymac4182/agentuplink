"""Synthetic relay_groups stdout based on 79d507dc. No live traffic, Redis or Cargo."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
from itertools import product
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


checker = runpy.run_path(str(Path(__file__).with_name("check-shard-capacity.py")))
main = checker["main"]
SMALL = ("--target-exits-per-host", "3", "--target-rps-per-host", "10", "--profile", "echo")
COUNTERS = (
    "offered", "verified", "failed", "lost", "rejected", "invalid", "expired", "not_sent",
    "late", "pending_start", "pending_end", "origin_receipts_for_offers",
    "duplicate_receipts", "unverified_receipts_for_offers", "identity_mismatches",
    "admitted", "admission_rejected", "submitted", "failed_after_submit", "uncertain",
    "in_flight_start", "in_flight_end", "pre_submit_pending_start", "pre_submit_pending_end",
)


def event(name, **facts):
    return {"event": name, "facts": facts}


def traffic(offered, verified, pending, late, us):
    # By default every offer is admitted and submitted in its original bucket.
    delay = us if verified else None
    remaining = pending + offered - verified
    return dict(
        offered=offered, verified=verified, failed=0, lost=0, rejected=0, invalid=0, expired=0,
        not_sent=0, late=late, pending_start=pending, pending_end=remaining,
        admitted=offered, admission_rejected=0, submitted=offered, failed_after_submit=0,
        uncertain=0, in_flight_start=pending, in_flight_end=remaining,
        pre_submit_pending_start=0, pre_submit_pending_end=0, identity_mismatches=0,
        p50_us=delay, p95_us=delay, p99_us=delay, origin_receipts_for_offers=offered,
        duplicate_receipts=0, unverified_receipts_for_offers=0,
    )


def trial(seconds=2, *, small=False, pending=1):
    # The small plan matches shard/contract_tests.rs. One call per relay
    # crosses each boundary, including the final cutoff. Every offer has
    # one receipt. All durations on a given relay are identical here.
    exits, rps, offers, callers = (3, 10, 20, 2) if small else (20_000, 1000, 1021, 102)
    events = [event(
        "shard_window", schema=1, scope="loopback", relays=3, seconds=seconds, profile="echo",
        target_exits_per_host=exits, target_rps_per_host=rps, start_ms=4500,
        end_ms=4500 + seconds * 1000, warmup_seconds=3, exits=exits * 3, requested_rps=offers * 3,
        callers_per_relay=[callers] * 3, transport="websocket", placement="fixed",
        requested_exit_processes=3, shares=[1, 1, 1], http="HTTP/1.1 GET", request_body_bytes=0,
        response="exact path", selection="random exit", attribution="ingress", patience_seconds=15,
        patience_from="offer", identity="registered device Host", caller_retries=0,
        sessions="sampled active data carriers without rotation",
        sample_offsets_ms=[0, 600], sample_timeout_ms=250,
    )]

    def pooled(row):
        result = {k: row[k] * 3 for k in COUNTERS}
        if row["verified"]:
            result.update(p50_us=200, p95_us=300, p99_us=300)
        else:
            result.update(p50_us=None, p95_us=None, p99_us=None)
        return result

    for second in range(seconds):
        start = 4500 + 1000 * second
        base = dict(schema=1, group=0, second=second, start_ms=start, end_ms=start + 1000,
                    ready=True, samples=2)
        for relay in range(3):
            row = traffic(offers, offers, pending, pending, (relay + 1) * 100)
            events.append(event("shard_second", **base, relay=relay, sessions_min=exits,
                                observed_ms=[start + relay + 1, start + relay + 602], **row))
        events.append(event("shard_aggregate", **base, sessions_min=exits * 3,
                            observed_ms=[start + 3, start + 604], **pooled(row)))
    relays = []
    for relay in range(3):
        us = (relay + 1) * 100
        warmup = traffic(offers * 3, offers * 3 - pending, 0, 0, us)
        drain = traffic(0, pending, pending, pending, us)
        relays.append(dict(relay=relay, warmup=warmup, drain=drain))
    aggregate = dict(relay=None, warmup=pooled(warmup), drain=pooled(drain))
    events.append(event("shard_drain", schema=1, group=0, joined=True, accounting_errors=0,
                        callers_joined=True, exits_joined=True, origin_joined=True, scope="loopback",
                        exits_with_observed_session_changes=0, targets_met=True, controls_ok=True,
                        relays=relays, aggregate=aggregate))
    return events


def failed_control(events, **changes):
    events[-1]["facts"].update(controls_ok=False, **changes)


def shifted_trial(events, delta_ms):
    """Move the whole trial together, preserving slot timing and the ledger."""
    shifted = deepcopy(events)
    for item in shifted:
        row = item["facts"]
        for key in ("start_ms", "end_ms"):
            if key in row:
                row[key] += delta_ms
        if "observed_ms" in row:
            row["observed_ms"] = [t + delta_ms if t is not None else None for t in row["observed_ms"]]
    return shifted


def bucket(events, phase):
    """Return the three relays followed by the aggregate for a given bucket."""
    if isinstance(phase, int):
        return [e["facts"] for e in events[1 + 4 * phase:5 + 4 * phase]]
    drain = events[-1]["facts"]
    return [r[phase] for r in [*drain["relays"], drain["aggregate"]]]


def set_sessions(events, second, minima, pooled):
    for row, value in zip(bucket(events, second), (*minima, pooled)):
        row["sessions_min"] = value


def reconcile_sums(events, *phases):
    # Keep aggregate counts aligned when testing a different invariant.
    for phase in phases:
        *hosts, total = bucket(events, phase)
        for key in COUNTERS:
            total[key] = sum(row[key] for row in hosts)


def jsonl(events):
    return "".join(json.dumps(item) + "\n" for item in events)


class Capacity(unittest.TestCase):
    def run_check(self, events, *flags, code=0, seconds=2, control=True, reason=None):
        argv = ["--seconds", str(seconds), *flags]
        if control:
            argv.append("--control")
        data = events if isinstance(events, str) else jsonl(events)
        out = io.StringIO()
        with patch.object(sys, "stdin", io.StringIO(data)), redirect_stdout(out):
            result = main(argv)
        report = json.loads(out.getvalue())
        self.assertEqual(result, code, report.get("reason", report.get("failures")))
        self.assertIs(report["production_pass"], False)
        if reason is not None:
            self.assertIn(reason, report["reason"])
        return report

    def test_five_seconds_of_condor_shaped_echo_with_warmup_and_drain(self):
        events = [event("relays", groups=1, relays_each=3, ready=[3], after_seconds=1.5),
                  event("registered", exits_each=9, at_seconds=1),
                  event("exits", up=[9], of_each=9, failed_attempts=0, spread={"sessions": [3]*3}),
                  *trial(5, small=True)]
        self.assertEqual(len(events), 3 + 1 + 15 + 5 + 1)
        with TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory) / "small.jsonl"
            path.write_bytes(jsonl(events).encode())
            report = self.run_check("", *SMALL, str(path), seconds=5)
            path.write_bytes(b"\xff")
            self.run_check("", *SMALL, str(path), seconds=5, code=2, reason="invalid JSON")
        self.assertEqual(report["status"], "loopback_control")
        self.assertEqual(report["window"]["requested_rps"], 60)
        self.assertEqual(report["window"]["http"], "HTTP/1.1 GET")
        self.assertEqual(report["window"]["caller_retries"], 0)
        self.assertEqual(report["window"]["identity"], "registered device Host")
        self.assertEqual(report["warmup"]["aggregate"]["verified"], 177)
        self.assertEqual(len(report["seconds"]), 5)
        for i, second in enumerate(report["seconds"]):
            self.assertEqual(second["start_ms"], 4500 + i * 1000)
            self.assertEqual([r["relay"] for r in second["relays"]], [0, 1, 2])
            total = second["aggregate"]
            self.assertEqual(total["sessions_min"], 9)
            self.assertEqual([total[k] for k in ("offered", "verified", "late", "pending_end")],
                             [60, 60, 3, 3])
            self.assertEqual([total[k] for k in ("p50_us", "p95_us", "p99_us")], [200, 300, 300])
            self.assertIsNone(total["recomputed_latency_us"])
        drain = report["drain"]["aggregate"]
        self.assertEqual([drain[k] for k in ("offered", "verified", "late", "pending_end")],
                         [0, 3, 3, 0])
        totals = report["including_warmup_and_drain"]["aggregate"]
        self.assertEqual([totals[k] for k in ("offered", "verified", "late", "outstanding")],
                         [480, 480, 18, 0])
        self.assertEqual([totals[k] for k in ("admitted", "submitted", "uncertain")], [480, 480, 0])
        self.assertTrue(report["drain"]["controls_ok"])
        self.assertTrue(report["drain"]["origin_joined"])
        self.assertEqual(report["drain"]["exits_with_observed_session_changes"], 0)
        for key in ("retries", "unaccounted_writes"):
            self.assertIsNone(totals[key])
        self.assertIsNone(report["evidence"]["replay_excluded"])
        self.assertIsNone(report["evidence"]["continuous_session_occupancy"])

    def test_empty_drain_still_requires_a_receipt(self):
        events = trial(5, small=True, pending=0)
        report = self.run_check(events, *SMALL, seconds=5)
        self.assertIsNone(report["drain"]["aggregate"]["p50_us"])
        self.assertEqual(report["drain"]["aggregate"]["late"], 0)
        self.run_check(events[:-1], *SMALL, seconds=5, code=3, reason="missing shard_drain")

    def test_condor_half_open_odd_window_preserves_the_unresolved_offer(self):
        # Transcribe the call outcomes in shard/fixture_tests.rs at ec563616.
        # Only relay zero has offers. One expires in drain, one never ends.
        events = trial(3, pending=0)
        for phase, offered, verified, start, late, us in (
            ("warmup", 4, 1, 0, 0, 499_999),
            (0, 2, 2, 3, 1, 1),
            (1, 1, 1, 3, 1, 1),
            (2, 1, 1, 3, 1, 1_999_999),
            ("drain", 0, 1, 3, 2, 1),
        ):
            active = traffic(offered, verified, start, late, us)
            active.update(pre_submit_pending_start=2 if start else 0,
                          in_flight_start=1 if start else 0,
                          pre_submit_pending_end=2, in_flight_end=1)
            if phase == "warmup":
                active.update(origin_receipts_for_offers=2, submitted=2)
            elif phase == 0:
                active.update(p95_us=999_999, p99_us=999_999)
            elif phase == "drain":
                active.update(failed=1, lost=1, expired=1, not_sent=1, pending_end=1,
                              pre_submit_pending_end=1, in_flight_end=0)
            first, second, third, total = bucket(events, phase)
            first.update(active)
            total.update(active)
            second.update(traffic(0, 0, 0, 0, None))
            third.update(traffic(0, 0, 0, 0, None))
        failed_control(events, targets_met=False)
        report = self.run_check(events, seconds=3, code=1)
        self.assertIn("relay 0: outstanding after drain", report["failures"])
        self.assertIn("drain relay 0: lost", report["failures"])
        total = report["including_warmup_and_drain"]["aggregate"]
        self.assertEqual([total[k] for k in ("offered", "verified", "late", "expired", "outstanding")],
                         [8, 6, 5, 1, 1])

    def test_condor_pooled_nearest_rank_is_weighted_by_calls(self):
        # Same 98/1/1 split and ranks as the producer's 100-call fixture.
        events = trial(pending=0)
        first, second, third, total = bucket(events, 0)
        first.update(traffic(98, 98, 0, 0, 49), p95_us=94, p99_us=98)
        second.update(traffic(1, 1, 0, 0, 99))
        third.update(traffic(1, 1, 0, 0, 100))
        total.update(traffic(100, 100, 0, 0, 50), p95_us=95, p99_us=99)
        failed_control(events, targets_met=False)
        pooled = self.run_check(events, code=1)["seconds"][0]["aggregate"]
        self.assertEqual([pooled[k] for k in ("p50_us", "p95_us", "p99_us")], [50, 95, 99])

    def test_release_shaped_loopback_never_passes_production_even_if_relabelled(self):
        events = trial(20)
        report = self.run_check(events, control=False, code=3, seconds=20)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("distinct physical", report["limitation"])
        self.assertEqual(report["seconds"][0]["aggregate"]["sessions_min_sum"], 60_000)
        self.assertEqual(self.run_check(events, seconds=20)["status"], "loopback_control")
        for scope, hosts in (("physical", ["one"]*3), ("physical", ["a", "b", "c"]),
                             ("loopback", ["one"]*3)):
            copy = deepcopy(events)
            copy[0]["facts"].update(scope=scope, host_ids=hosts)
            self.run_check(copy, seconds=20, code=2, control=False)
        events[0]["facts"]["scope"] = "physical"
        self.run_check(events, seconds=20, code=2, reason="distinct physical")

    def test_review_case_cannot_finish_with_one_unresolved_offer(self):
        events = trial(pending=0)
        last = bucket(events, 1)[0]
        last.update(traffic(1001, 1000, 0, 0, 100), origin_receipts_for_offers=1000)
        reconcile_sums(events, 1)
        self.run_check(events[:-1], code=3, reason="missing shard_drain")
        self.run_check(events, code=2, reason="carry over")
        bucket(events, "drain")[0].update(traffic(0, 0, 1, 0, None))
        reconcile_sums(events, "drain")
        failed_control(events)
        report = self.run_check(events, code=1)
        self.assertIn("relay 0: outstanding after drain", report["failures"])
        self.assertEqual(report["including_warmup_and_drain"]["aggregate"]["outstanding"], 1)

    def test_explicit_plan_must_match_supported_workload(self):
        self.run_check(trial(5, small=True), seconds=5, code=2, reason="target")
        for arguments in (["--seconds", "5", *SMALL], ["--seconds", "61"], ["--seconds", "1"], []):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(arguments)
        for key, value in (
            ("schema", True), ("relays", 4), ("seconds", 1), ("target_rps_per_host", 999),
            ("profile", "other"), ("start_ms", 5000), ("end_ms", 6499), ("warmup_seconds", 0),
            ("http", "POST"), ("request_body_bytes", False), ("response", "status only"),
            ("selection", "pinned"), ("attribution", "owner"), ("requested_rps", 0),
            ("callers_per_relay", [102, 101, 103]), ("shares", [0, 0, 0]), ("patience_seconds", 0),
            ("sample_offsets_ms", [0, 500]), ("sample_timeout_ms", 500), ("transport", "other"),
            ("patience_from", "submit"), ("identity", "path only"), ("caller_retries", 1),
            ("caller_retries", False), ("sessions", "control only"),
        ):
            with self.subTest(key=key):
                events = trial()
                events[0]["facts"][key] = value
                self.run_check(events, code=2)

    def test_one_bad_second_with_a_green_shard_and_green_means(self):
        events = trial()
        bucket(events, 0)[0].update(traffic(1021, 999, 1, 1, 100))
        bucket(events, 1)[0].update(traffic(1021, 1043, 23, 23, 100))
        reconcile_sums(events, 0, 1)
        failed_control(events, targets_met=False)
        report = self.run_check(events, code=1)
        self.assertEqual(report["failures"], ["second 0 relay 0: verified below target"])
        self.assertEqual([s["aggregate"]["verified"] for s in report["seconds"]], [3041, 3085])

    def test_minimum_of_aligned_sums_can_exceed_sum_of_minima(self):
        events = trial()
        events[0]["facts"]["placement"] = "any"
        # Hosts 0 and 1 exchange one session between slots. Neither has
        # enough in both slots, although each aligned sum reaches 60,000.
        a, b, c, total = bucket(events, 0)
        a["sessions_min"] = b["sessions_min"] = 19_999
        c["sessions_min"] = 20_001
        failed_control(events, targets_met=False)
        report = self.run_check(events, code=1)
        self.assertEqual(len(report["failures"]), 2)
        result = report["seconds"][0]["aggregate"]
        self.assertEqual((result["sessions_min"], result["sessions_min_sum"]), (60_000, 59_999))
        self.assertIsNone(result["recomputed_sessions_min"])
        for impossible in (59_998, 60_001):
            total["sessions_min"] = impossible
            self.run_check(events, code=2)

    def test_ten_fixed_exits_keep_global_order_across_uneven_holders(self):
        # Three holders start at global indices 0, 4, 8. Six requested
        # holders yield five two-exit chunks. Zero means in-process.
        for processes in (0, 1, 3, 6, 11):
            with self.subTest(processes=processes):
                events = trial(5, small=True)
                events[0]["facts"].update(exits=10, requested_exit_processes=processes,
                                          shares=[0, 7, 1])
                for second in range(5):
                    set_sessions(events, second, (4, 3, 3), 10)
                self.run_check(events, *SMALL, seconds=5)
                # One middle second contradicts otherwise healthy receipts.
                set_sessions(events, 2, (3, 4, 3), 10)
                self.run_check(events, *SMALL, seconds=5, code=2, reason="second 2 relay 1")
                set_sessions(events, 2, (3, 3, 3), 10)
                self.run_check(events, *SMALL, seconds=5, code=2, reason="second 2: aggregate")
                set_sessions(events, 2, (3, 3, 3), 9)
                report = self.run_check(events, *SMALL, seconds=5)
                self.assertEqual(report["seconds"][2]["aggregate"]["recomputed_sessions_min"], 9)

    def test_fixed_ceilings_match_producer_chunk_rotation(self):
        for exits, processes in product(range(1, 13), range(15)):
            size = (exits + processes - 1) // processes if processes else exits
            assigned = [0, 0, 0]
            for first in range(0, exits, size):
                # run.rs rotates the plan before hold.rs assigns local indices.
                ports = [0, 1, 2]
                offset = first % len(ports)
                ports = ports[offset:] + ports[:offset]
                for local in range(min(size, exits - first)):
                    assigned[ports[local % len(ports)]] += 1
            maximum = checker["fixed_session_ceiling"](exits, assigned, "fixture")
            self.assertEqual(maximum, exits, (exits, processes, assigned))

    def test_fixed_staggered_dips_have_two_attainable_endpoints(self):
        events = trial(small=True)
        events[0]["facts"].update(exits=10, target_exits_per_host=2)
        flags = ("--target-exits-per-host", "2", "--target-rps-per-host", "10")
        # Aligned readings [3,3,3] and [4,2,3] have a pooled minimum
        # of nine. Simultaneous dips can give eight with the same minima.
        for pooled in (8, 9):
            set_sessions(events, 0, (3, 2, 3), pooled)
            total = self.run_check(events, *flags)["seconds"][0]["aggregate"]
            self.assertEqual(total["sessions_min_sum"], 8)
            self.assertIsNone(total["recomputed_sessions_min"])
        for pooled in (7, 10):
            set_sessions(events, 0, (3, 2, 3), pooled)
            self.run_check(events, *flags, code=2, reason="aggregate sessions")
        # The same possible counts still miss a three-exit target.
        set_sessions(events, 0, (3, 2, 3), 9)
        events[0]["facts"]["target_exits_per_host"] = 3
        failed_control(events, targets_met=False)
        result = self.run_check(events, *SMALL, code=1)
        self.assertEqual(result["failures"], ["second 0 relay 1: sessions_min below target"])

    def test_fixed_three_dips_cannot_all_be_in_different_slots(self):
        events = trial(small=True)
        events[0]["facts"]["exits"] = 15
        # Each of three relays dips from five to three. At least two
        # dips must coincide, so the lower of the two sums is at most 11.
        for pooled in (9, 10, 11):
            set_sessions(events, 0, (3, 3, 3), pooled)
            self.run_check(events, *SMALL)
        set_sessions(events, 0, (3, 3, 3), 12)
        self.run_check(events, *SMALL, code=2, reason="aggregate sessions")

    def test_fixed_ceilings_require_two_complete_samples_on_each_transport(self):
        for transport in ("websocket", "masque", "masque-h2"):
            with self.subTest(transport=transport):
                events = trial(small=True)
                events[0]["facts"].update(exits=12, transport=transport)
                set_sessions(events, 0, (5, 3, 3), 11)
                self.run_check(events, *SMALL, code=2, reason="relay 0")
                row = bucket(events, 0)[0]
                row.update(samples=1, observed_ms=[4501, None], sessions_min=None, ready=False)
                self.run_check(events, *SMALL, code=3, reason="observed_ms")
                row.update(samples=3, observed_ms=[4501, 5102, 5123])
                self.run_check(events, *SMALL, code=2, reason="observation slots")

    def test_only_fixed_assignment_has_round_robin_ceilings(self):
        events = trial(small=True)
        window = events[0]["facts"]
        window["exits"] = 11
        set_sessions(events, 0, (4, 4, 3), 11)
        self.run_check(events, *SMALL)
        set_sessions(events, 0, (4, 3, 4), 11)
        self.run_check(events, *SMALL, code=2, reason="relay 2")
        for placement in ("any", "same", "direct"):
            with self.subTest(placement=placement):
                window["placement"] = placement
                self.run_check(events, *SMALL)
                set_sessions(events, 1, (3, 3, 3), 12)
                self.run_check(events, *SMALL, code=2, reason="registered exits")
                set_sessions(events, 1, (3, 3, 3), 8)
                self.run_check(events, *SMALL, code=2, reason="below sum")
                set_sessions(events, 1, (3, 3, 3), 9)

    def test_fixed_bounds_match_all_pairs_of_small_rounds(self):
        checked = values = 0
        for exits in range(1, 13):
            # Generate the observations directly, without using the bound.
            allocation = [0, 0, 0]
            for device in range(exits):
                allocation[device % 3] += 1
            slots = list(product(*(range(n + 1) for n in allocation)))
            seen = {}
            for first, second in product(slots, repeat=2):
                minima = tuple(map(min, first, second))
                seen.setdefault(minima, set()).add(min(sum(first), sum(second)))
            for minima in slots:
                ceiling = checker["fixed_session_ceiling"](exits, minima, "fixture")
                self.assertEqual(seen[minima], set(range(sum(minima), ceiling + 1)),
                                 (exits, minima))
                checked += 1
                values += len(seen[minima])
        self.assertEqual((checked, values), (524, 1479))

    def test_two_fresh_slots_and_matching_aggregate_readiness(self):
        events = trial()
        a, b, c, total = bucket(events, 0)
        b["observed_ms"] = [4749, 5349]
        total["observed_ms"] = [4749, 5349]
        self.run_check(events)
        total["observed_ms"] = a["observed_ms"]
        self.run_check(events, code=2, reason="aggregate observations")
        total["observed_ms"] = b["observed_ms"]
        c["ready"] = False
        self.run_check(events, code=2, reason="aggregate observations")
        total["ready"] = False
        failed_control(events, targets_met=False)
        report = self.run_check(events, code=1)
        self.assertIn("second 0 relay 2: not ready", report["failures"])
        for observed in ([4499, 5100], [4750, 5100], [4500, 5099], [4500, 5350], [4500, 4500]):
            with self.subTest(observed=observed):
                a["observed_ms"] = observed
                self.run_check(events, code=2, reason="stale")
        a.update(samples=1, observed_ms=[4500, None], sessions_min=None, ready=False)
        self.run_check(events, code=3, reason="observed_ms")
        a.update(samples=2)
        self.run_check(events, code=2, reason="sample count")

    def test_wrong_group_relay_second_or_clock(self):
        for index, changes, fragment in (
            (1, {"schema": 2}, "schema"), (1, {"group": 1}, "group"),
            (1, {"relay": 3}, "relay"), (2, {"relay": 0}, "duplicate"),
            (2, {"second": 2}, "second"), (2, {"second": 1}, "duplicate"),
            (2, {"end_ms": 5499}, "full second"),
            (5, {"start_ms": 5501, "end_ms": 6501}, "misaligned"),
            (4, {"relay": None}, "unexpected"), (8, {"second": 0}, "duplicate"),
            (8, {"start_ms": 4500}, "misaligned"), (-1, {"group": 2}, "group"),
        ):
            with self.subTest(changes=changes):
                events = trial()
                events[index]["facts"].update(changes)
                self.run_check(events, code=2, reason=fragment)

    def test_caller_lifetime_last_allowed_and_first_refused_millisecond(self):
        # Independent cutoffs from the producer's one-hour fixture, including
        # its full drain reserve and one second for credential time rounding.
        for patience, cutoff in ((1, 3_594_000), (15, 3_580_000), (60, 3_535_000)):
            events = trial(5, small=True)
            window = events[0]["facts"]
            window["patience_seconds"] = patience
            for offset in (-1, 0, 1):
                with self.subTest(patience=patience, offset=offset):
                    end_ms = cutoff + offset
                    shifted = shifted_trial(events, end_ms - window["end_ms"])
                    if offset < 0:
                        report = self.run_check(shifted, *SMALL, seconds=5)
                        self.assertEqual(report["window"]["end_ms"], end_ms)
                        self.assertIsNone(report["evidence"]["replay_excluded"])
                    else:
                        self.run_check(shifted, *SMALL, seconds=5, code=2, reason="caller lifetime")

    def test_whole_hour_shift_cannot_be_emitted_by_the_producer(self):
        events = shifted_trial(trial(), 3_600_000)
        self.run_check(events, code=2, reason="caller lifetime")
        self.run_check(events, control=False, code=2, reason="caller lifetime")

    def test_single_offer_deadline_applies_to_every_verified_latency(self):
        for phase in ("warmup", 0, "drain"):
            with self.subTest(phase=phase):
                events = trial()
                events[0]["facts"]["patience_seconds"] = 1
                for row in bucket(events, phase):
                    row.update(p50_us=999_999, p95_us=999_999, p99_us=999_999)
                self.run_check(events)
                for row in bucket(events, phase):
                    row.update(p50_us=1_000_000, p95_us=1_000_000, p99_us=1_000_000)
                self.run_check(events, code=2, reason="latency")

    def test_old_verified_offer_cannot_hide_beyond_p99_and_patience(self):
        events = trial()
        events[0]["facts"]["patience_seconds"] = 1
        bucket(events, 0)[0]["late"] = 0
        reconcile_sums(events, 0)
        # A warmup success is still owed after the entire first second.
        self.run_check(events, code=2, reason="patience")

    def test_in_range_replay_has_no_freshness_proof_even_with_a_matching_trial_id(self):
        events = trial()
        for item in events:
            item["facts"]["trial_id"] = "repeated-synthetic-id"
        for copy in (events, shifted_trial(events, 120_000)):
            report = self.run_check(copy)
            self.assertEqual(report["status"], "loopback_control")
            self.assertTrue(report["evidence"]["trial_id_present"])
            self.assertIsNone(report["evidence"]["replay_excluded"])
            self.assertIn("replay", report["limitation"])
            self.run_check(copy, control=False, code=3)

    def test_replayed_observations_duplicate_trials_and_mixed_trial_ids(self):
        events = trial()
        self.run_check(events + events, code=2, reason="duplicate")
        # Relabel the earlier receipt and its clock, retaining its old observation times.
        events[5] = deepcopy(events[1])
        events[5]["facts"].update(second=1, start_ms=5500, end_ms=6500)
        self.run_check(events, code=2, reason="stale")
        marker = "SYNTHETIC_PRIVATE_MARKER"
        events = trial()
        for item in events:
            item["facts"]["trial_id"] = marker
        self.assertNotIn(marker, json.dumps(self.run_check(events)))
        for index in (1, 4, -1):
            copy = deepcopy(events)
            copy[index]["facts"]["trial_id"] = "other"
            report = self.run_check(copy, code=2, reason="trial_id mismatch")
            self.assertNotIn(marker, json.dumps(report))

    def test_missing_duplicate_unknown_and_malformed_evidence(self):
        events = trial()
        for index in (0, 1, 4, -1):
            with self.subTest(event=events[index]["event"]):
                copy = deepcopy(events)
                copy.pop(index)
                self.run_check(copy, code=3, reason=events[index]["event"])
                self.run_check(events + [events[index]], code=2, reason="duplicate")
        self.run_check(events[:5] + events[-1:], code=3, reason="second 1")
        for key in ("sessions_min", "ready", "samples", "observed_ms", "offered", "failed",
                    "pending_start", "pending_end", "p99_us", "lost", "late",
                    "origin_receipts_for_offers", "duplicate_receipts"):
            with self.subTest(key=key):
                copy = deepcopy(events)
                del copy[1]["facts"][key]
                self.run_check(copy, code=3, reason=key)
                if key != "observed_ms":
                    copy[1]["facts"][key] = None
                    self.run_check(copy, code=3)
        for data, fragment in (
            (jsonl(events) + "{", "invalid JSON"),
            (jsonl(events).replace('"schema": 1', '"schema": 2, "schema": 1', 1), "duplicate JSON"),
            (jsonl(events) + '["bad"]', "object"),
        ):
            self.run_check(data, code=2, reason=fragment)

    def test_drain_structure_join_and_accounting(self):
        for changes in ({"joined": False, "callers_joined": False},
                        {"joined": False, "exits_joined": False},
                        {"joined": False, "origin_joined": False}, {"accounting_errors": 1},
                        {"exits_with_observed_session_changes": 1}):
            events = trial()
            failed_control(events, **changes)
            self.assertEqual(self.run_check(events, code=1)["status"], "failed")
        events = trial()
        footer = events[-1]["facts"]
        footer["aggregate"]["relay"] = 0
        self.run_check(events, code=2, reason="null relay")
        footer["aggregate"]["relay"] = None
        footer["relays"][1]["relay"] = 0
        self.run_check(events, code=2, reason="duplicate drain relay")
        footer["relays"].pop()
        self.run_check(events, code=2, reason="three drain relays")
        for phase in ("warmup", "drain"):
            copy = trial()
            del copy[-1]["facts"]["aggregate"][phase]
            self.run_check(copy, code=3, reason=phase)

    def test_aggregate_must_add_up_in_every_bucket(self):
        for phase in ("warmup", 0, 1, "drain"):
            for key in COUNTERS:
                with self.subTest(phase=phase, key=key):
                    events = trial()
                    total = bucket(events, phase)[-1]
                    total[key] += 1
                    self.run_check(events, code=2)
            events = trial()
            total = bucket(events, phase)[-1]
            # Still balanced in isolation. Each row has to match the others.
            total["pending_start"] += 1
            total["pending_end"] += 1
            total["in_flight_start"] += 1
            total["in_flight_end"] += 1
            self.run_check(events, code=2, reason="aggregate mismatch")

    def test_control_flags_must_agree_with_the_independent_ledger(self):
        for changes in ({"joined": False}, {"origin_joined": False}, {"exits_joined": False},
                        {"callers_joined": False}, {"controls_ok": False}, {"targets_met": False},
                        {"scope": "physical"}, {"targets_met": 1}, {"origin_joined": 1},
                        {"exits_with_observed_session_changes": 60_001, "controls_ok": False},
                        {"exits_with_observed_session_changes": 1}, {"accounting_errors": 1}):
            with self.subTest(changes=changes):
                events = trial()
                events[-1]["facts"].update(changes)
                self.run_check(events, code=2)
        events = trial()
        bucket(events, 1)[0]["sessions_min"] -= 1
        bucket(events, 1)[-1]["sessions_min"] -= 1
        self.run_check(events, code=2, reason="targets_met")

    def test_missing_handoff_or_join_evidence_never_defaults_to_success(self):
        for index, key in ((0, "identity"), (0, "caller_retries"), (0, "patience_from"),
                           (1, "admitted"), (4, "in_flight_end"), (5, "identity_mismatches"),
                           (-1, "origin_joined"), (-1, "controls_ok"), (-1, "targets_met"),
                           (-1, "exits_with_observed_session_changes")):
            events = trial()
            del events[index]["facts"][key]
            self.run_check(events, code=3, reason=key)
        for phase in ("warmup", "drain"):
            events = trial()
            del bucket(events, phase)[1]["submitted"]
            self.run_check(events, code=3, reason="submitted")

    def test_submission_can_cross_every_boundary_including_drain(self):
        events = trial()
        phases = ("warmup", 0, 1, "drain")
        for phase in phases:
            row = bucket(events, phase)[0]
            row.update(pre_submit_pending_start=row["pending_start"],
                       pre_submit_pending_end=row["pending_end"],
                       in_flight_start=0, in_flight_end=0, submitted=row["verified"])
        reconcile_sums(events, *phases)
        report = self.run_check(events)
        self.assertEqual(report["drain"]["aggregate"]["submitted"], 1)
        self.assertEqual(report["drain"]["aggregate"]["in_flight_start"], 2)
        self.assertEqual(report["drain"]["aggregate"]["pre_submit_pending_start"], 1)
        # The totals are unchanged, but different relays now claim the queued call.
        first, second, _, _ = bucket(events, 1)
        for key in ("in_flight_start", "in_flight_end",
                    "pre_submit_pending_start", "pre_submit_pending_end"):
            first[key], second[key] = second[key], first[key]
        self.run_check(events, code=2, reason="carry over")

    def test_balanced_aggregate_cannot_excuse_an_impossible_handoff(self):
        for key in ("admitted", "admission_rejected", "submitted", "uncertain",
                    "in_flight_start", "in_flight_end", "failed_after_submit",
                    "pre_submit_pending_start", "pre_submit_pending_end", "identity_mismatches"):
            with self.subTest(key=key):
                events = trial()
                bucket(events, 0)[0][key] += 1
                reconcile_sums(events, 0)
                self.run_check(events, code=2)

    def test_an_earlier_submission_cannot_finish_as_an_on_time_call(self):
        events = trial()
        # The prior in-flight call must have finished, since the only
        # pending call is now waiting for its first HTTP submission.
        bucket(events, 0)[0].update(in_flight_end=0, pre_submit_pending_end=1, submitted=1020)
        bucket(events, 1)[0].update(in_flight_start=0, pre_submit_pending_start=1, submitted=1022)
        reconcile_sums(events, 0, 1)
        self.run_check(events)
        bucket(events, 0)[0]["late"] = 0
        reconcile_sums(events, 0)
        self.run_check(events, code=2, reason="late handoff")

    def test_producer_partitions_admission_dial_and_submitted_failures(self):
        # The six failures from failed_outcomes_partition_completions_and_empty_latency.
        events = trial(pending=0)
        row = bucket(events, 0)[1]
        row.update(offered=1027, admitted=1026, submitted=1025, admission_rejected=1,
                   failed=6, failed_after_submit=4, rejected=2, lost=3, invalid=1,
                   not_sent=2, expired=1, uncertain=2)
        reconcile_sums(events, 0)
        failed_control(events)
        report = self.run_check(events, code=1)
        self.assertEqual(report["seconds"][0]["aggregate"]["uncertain"], 2)
        self.assertIn("second 0 relay 1: admission_rejected", report["failures"])
        for key in ("uncertain", "not_sent", "failed_after_submit", "admission_rejected"):
            copy = deepcopy(events)
            bucket(copy, 0)[1][key] -= 1
            reconcile_sums(copy, 0)
            self.run_check(copy, code=2)

    def test_device_mismatch_and_duplicate_can_share_one_accounting_error(self):
        events = trial()
        row = bucket(events, 0)[0]
        row.update(verified=1020, failed=1, failed_after_submit=1, invalid=1,
                   identity_mismatches=1, duplicate_receipts=1, origin_receipts_for_offers=1022,
                   unverified_receipts_for_offers=2)
        reconcile_sums(events, 0)
        failed_control(events, accounting_errors=1)
        report = self.run_check(events, code=1)
        self.assertIn("second 0 relay 0: identity_mismatches", report["failures"])
        row.update(duplicate_receipts=0, origin_receipts_for_offers=1021,
                   unverified_receipts_for_offers=1)
        reconcile_sums(events, 0)
        failed_control(events, accounting_errors=0)
        self.run_check(events, code=2, reason="accounting_errors")

    def test_pending_cannot_move_between_relays_or_jump_a_boundary(self):
        for phase in ("warmup", 0, 1, "drain"):
            with self.subTest(phase=phase):
                events = trial(pending=2)
                a, b, _, _ = bucket(events, phase)
                if phase == "warmup":
                    a.update(verified=a["verified"] - 1, pending_end=3)
                    b.update(verified=b["verified"] + 1, pending_end=1)
                elif phase == "drain":
                    a.update(pending_start=1, verified=1, late=1)
                    b.update(pending_start=3, verified=3, late=3)
                else:
                    a.update(pending_start=3, pending_end=3)
                    b.update(pending_start=1, pending_end=1, late=1)
                    a["late"] = 3
                for row in (a, b):
                    row.update(in_flight_start=row["pending_start"], in_flight_end=row["pending_end"])
                # Aggregate remains identical at every boundary.
                self.run_check(events, code=2, reason="carry over")
        events = trial()
        bucket(events, 0)[1]["pending_end"] = 0
        self.run_check(events, code=2, reason="unbalanced")

    def test_start_empty_and_no_new_drain_offers(self):
        events = trial()
        bucket(events, "warmup")[0].update(pending_start=1, pending_end=2,
                                          in_flight_start=1, in_flight_end=2)
        reconcile_sums(events, "warmup")
        self.run_check(events, code=2, reason="carry over")
        events = trial()
        bucket(events, "drain")[2].update(traffic(1, 2, 1, 1, 300))
        reconcile_sums(events, "drain")
        self.run_check(events, code=2, reason="new offer in drain")

    def test_late_counts_are_crossings_not_expirations(self):
        events = trial()
        bucket(events, 0)[0].update(traffic(999, 1000, 1, 1, 100))
        bucket(events, 1)[0].update(traffic(1022, 1021, 0, 0, 100))
        reconcile_sums(events, 0, 1)
        self.assertEqual(self.run_check(events)["failures"], [])
        for phase, late in (("warmup", 1), (0, 0), (1, 1), ("drain", 0)):
            with self.subTest(phase=phase):
                copy = deepcopy(events)
                bucket(copy, phase)[0]["late"] = late
                reconcile_sums(copy, phase)
                self.run_check(copy, code=2, reason="late")

    def test_failure_partition_and_origin_receipts(self):
        for phase in ("warmup", 0, "drain"):
            for key in ("lost", "rejected", "invalid"):
                with self.subTest(phase=phase, key=key):
                    events = trial(pending=2)
                    row = bucket(events, phase)[2]
                    row.update(verified=row["verified"] - 1, failed=1, failed_after_submit=1,
                               uncertain=int(key == "lost"))
                    row[key] = 1
                    # A failure in drain must correspond to an offer before cutoff.
                    offered_in = 1 if phase == "drain" else phase
                    origin = bucket(events, offered_in)[2]
                    origin["origin_receipts_for_offers"] -= 1
                    reconcile_sums(events, phase, offered_in)
                    failed_control(events)
                    report = self.run_check(events, code=1)
                    self.assertTrue(any(key in f for f in report["failures"]))
        for bad in ({"rejected": 1}, {"expired": 1}, {"not_sent": 1},
                    {"origin_receipts_for_offers": 1022}, {"duplicate_receipts": 1},
                    {"unverified_receipts_for_offers": 1022}):
            events = trial()
            bucket(events, 0)[0].update(bad)
            self.run_check(events, code=2)

    def test_late_expiry_is_charged_once_to_completion_and_receipt_to_offer(self):
        events = trial(pending=2)
        # One warmup request reaches the origin but expires in the drain.
        # In measured seconds each relay carries one of its two pending calls.
        bucket(events, "warmup")[2]["unverified_receipts_for_offers"] = 1
        for second in (0, 1):
            bucket(events, second)[2]["late"] = 1
        bucket(events, "drain")[2].update(verified=1, failed=1, lost=1, expired=1,
                                          failed_after_submit=1, uncertain=1)
        reconcile_sums(events, "warmup", 0, 1, "drain")
        failed_control(events)
        report = self.run_check(events, code=1)
        total = report["including_warmup_and_drain"]["aggregate"]
        self.assertEqual([total[k] for k in ("failed", "expired", "lost", "outstanding")],
                         [1, 1, 1, 0])
        self.assertIn("warmup relay 2: unverified_receipts_for_offers", report["failures"])
        self.assertIn("drain relay 2: lost", report["failures"])
        # The same final totals are impossible if both warmup calls succeeded in second 0.
        bucket(events, 0)[2]["late"] = 2
        reconcile_sums(events, 0)
        self.run_check(events, code=2, reason="cannot match origin receipts")

    def test_duplicate_receipts_never_count_as_success(self):
        events = trial()
        bucket(events, 0)[0].update(verified=1020, failed=1, failed_after_submit=1,
                                    invalid=1, duplicate_receipts=1,
                                    origin_receipts_for_offers=1022, unverified_receipts_for_offers=2)
        reconcile_sums(events, 0)
        failed_control(events)
        self.run_check(events, code=2, reason="accounting_errors")
        events[-1]["facts"]["accounting_errors"] = 1
        report = self.run_check(events, code=1)
        self.assertIn("second 0 relay 0: duplicate_receipts", report["failures"])

    def test_zero_and_unknown_retries_or_writes_are_distinct(self):
        for key in ("retries", "unaccounted_writes"):
            events = trial()
            for phase in ("warmup", 0, 1, "drain"):
                for row in bucket(events, phase):
                    row[key] = 0
            self.assertEqual(self.run_check(events)["including_warmup_and_drain"]["aggregate"][key], 0)
            for phase in ("warmup", 0, 1, "drain"):
                with self.subTest(key=key, phase=phase):
                    copy = deepcopy(events)
                    first, _, _, total = bucket(copy, phase)
                    first[key] = 1
                    self.run_check(copy, code=2, reason="aggregate mismatch")
                    total[key] = 1
                    report = self.run_check(copy, code=1)
                    self.assertEqual(report["including_warmup_and_drain"]["aggregate"][key], 1)
                    first[key] = None
                    self.run_check(copy, code=3, reason="partial aggregate")

    def test_latency_ranks_and_clocks_include_warmup_and_drain(self):
        for phase, key, value in (
            ("warmup", "p99_us", 3_000_000), (0, "p50_us", 0), (0, "p95_us", 99),
            (0, "p99_us", 4_000_000), (0, "p99_us", 1_000_000), ("drain", "p99_us", 101),
        ):
            with self.subTest(phase=phase, key=key, value=value):
                events = trial()
                bucket(events, phase)[0][key] = value
                self.run_check(events, code=2, reason="latency")
        events = trial(pending=0)
        bucket(events, "drain")[0]["p50_us"] = 1
        self.run_check(events, code=2, reason="latency without verified")

    def test_one_warmup_call_cannot_be_counted_twice_even_across_seconds(self):
        # At n=1021 each p99 implies at least 11 long completions. Both
        # sets of long requests had to be pending at the first boundary.
        events = trial(pending=11)
        bucket(events, 0)[0]["p99_us"] = 1_000_000
        bucket(events, 1)[0]["p99_us"] = 2_000_000
        self.run_check(events, code=2, reason="more pending")
        events = trial(pending=22)
        bucket(events, 0)[0]["p99_us"] = 1_000_000
        bucket(events, 1)[0]["p99_us"] = 2_000_000
        # All 22 warmup calls were already consumed by late answers in second zero.
        self.run_check(events, code=2, reason="more pending")
        bucket(events, 0)[0]["late"] = 11
        reconcile_sums(events, 0)
        self.run_check(events)

    def test_impossible_pooled_rank_within_host_extrema(self):
        events = trial()
        # Exactly three drain answers at 100, 200, 300. The median cannot be 150.
        bucket(events, "drain")[-1]["p50_us"] = 150
        self.run_check(events, code=2, reason="impossible pooled latency")
        for phase in ("warmup", 0, "drain"):
            events = trial()
            bucket(events, phase)[-1].update(p95_us=301, p99_us=301)
            self.run_check(events, code=2, reason="pooled latency")

    def test_carried_calls_cannot_finish_before_their_minimum_age(self):
        events = trial(pending=11)
        bucket(events, 0)[0]["late"] = 0
        reconcile_sums(events, 0)
        # All 11 warmup calls cross the entire first second. The p99 of
        # the next 1,021 completions cannot still be only 100 microseconds.
        self.run_check(events, code=2, reason="too short")
        bucket(events, 1)[0]["p99_us"] = 1_000_001
        self.run_check(events)
        events = trial()
        bucket(events, 1)[0]["late"] = 0
        reconcile_sums(events, 1)
        self.run_check(events, code=2, reason="too short")
        first, _, _, total = bucket(events, "drain")
        first.update(p50_us=1_100_000, p95_us=1_100_000, p99_us=1_100_000)
        total.update(p50_us=300, p95_us=1_100_000, p99_us=1_100_000)
        self.run_check(events)

    def test_histograms_allow_independent_recomputation_not_averaging(self):
        events = trial()
        *hosts, total = bucket(events, 0)
        for index, row in enumerate(hosts, start=1):
            row["latency_histogram_us"] = [[100 * index, 1021]]
        pooled = self.run_check(events)["seconds"][0]["aggregate"]
        self.assertEqual(pooled["recomputed_latency_us"],
                         {"p50_us": 200, "p95_us": 300, "p99_us": 300})
        total["p50_us"] = 150
        self.run_check(events, code=2, reason="merged histograms")
        total["p50_us"] = 200
        for bad in ([[100, 1020]], [[100, 900], [100, 121]], [[100, True]], [[101, 1021]], 1021):
            hosts[0]["latency_histogram_us"] = bad
            self.run_check(events, code=2, reason="histogram")
        # The p99 alone misses the long tail. One late call cannot cover two.
        hosts[0]["latency_histogram_us"] = [[100, 1019], [1_000_000, 2]]
        self.run_check(events, code=2, reason="more late")

    def test_empty_measured_bucket_has_null_latency_and_misses_the_floor(self):
        events = trial(pending=0)
        bucket(events, 0)[0].update(traffic(1021, 0, 0, 0, None))
        bucket(events, 1)[0].update(traffic(1021, 2042, 1021, 1021, 100))
        bucket(events, 1)[-1]["p50_us"] = 100
        reconcile_sums(events, 0, 1)
        failed_control(events, targets_met=False)
        self.assertIn("verified below target", self.run_check(events, code=1)["failures"][0])

    def test_context_types_and_diagnostics_do_not_leak_input(self):
        marker = "SYNTHETIC_PRIVATE_MARKER"
        for key, value in (("verified", True), ("ready", 1), ("relay", False), ("offered", 1021.0),
                           ("failed", -1), ("lost", 2**64), ("samples", marker), (marker, 1)):
            with self.subTest(key=key):
                events = trial()
                events[1]["facts"][key] = value
                self.assertNotIn(marker, json.dumps(self.run_check(events, code=2)))
        for bad in (event("registered", exits_each=59_999),
                    event("exits", up=[30_000, 30_000], of_each=60_000),
                    event("exits", up=[60_000], of_each=60_000, failed_attempts=1),
                    event("relays", groups=2, relays_each=3, ready=[3, 3]),
                    event("relays", groups=1, relays_each=3, ready=[3.0]),
                    event("registered", exits_each=60_000, n=float("nan")),
                    event("result", stop="kill"), event("error", detail=marker)):
            self.assertNotIn(marker, json.dumps(self.run_check(trial() + [bad], code=2)))


if __name__ == "__main__":
    unittest.main()
