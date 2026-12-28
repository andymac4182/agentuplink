"""Synthetic relay_groups stdout based on 6e819d8e. No live traffic, Redis or Cargo."""

from contextlib import redirect_stderr, redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


main = runpy.run_path(str(Path(__file__).with_name("check-shard-capacity.py")))["main"]
SMALL = ("--target-exits-per-host", "3", "--target-rps-per-host", "10", "--profile", "echo")
COUNTERS = (
    "offered", "verified", "failed", "lost", "rejected", "invalid", "expired", "not_sent",
    "late", "pending_start", "pending_end", "origin_receipts_for_offers",
    "duplicate_receipts", "unverified_receipts_for_offers",
)


def event(name, **facts):
    return {"event": name, "facts": facts}


def traffic(offered, verified, pending, late, us):
    delay = us if verified else None
    return dict(
        offered=offered, verified=verified, failed=0, lost=0, rejected=0, invalid=0, expired=0,
        not_sent=0, late=late, pending_start=pending, pending_end=pending + offered - verified,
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
                        relays=relays, aggregate=aggregate))
    return events


def bucket(events, phase):
    """Return the three relays followed by the aggregate for a given bucket."""
    if isinstance(phase, int):
        return [e["facts"] for e in events[1 + 4 * phase:5 + 4 * phase]]
    drain = events[-1]["facts"]
    return [r[phase] for r in [*drain["relays"], drain["aggregate"]]]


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
        for key in ("retries", "unaccounted_writes"):
            self.assertIsNone(totals[key])
        self.assertIsNone(report["evidence"]["replay_excluded"])

    def test_empty_drain_still_requires_a_receipt(self):
        events = trial(5, small=True, pending=0)
        report = self.run_check(events, *SMALL, seconds=5)
        self.assertIsNone(report["drain"]["aggregate"]["p50_us"])
        self.assertEqual(report["drain"]["aggregate"]["late"], 0)
        self.run_check(events[:-1], *SMALL, seconds=5, code=3, reason="missing shard_drain")

    def test_condor_half_open_odd_window_preserves_the_unresolved_offer(self):
        # Transcribe the call outcomes in shard/fixture_tests.rs at 6e819d8e.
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
            if phase == "warmup":
                active["origin_receipts_for_offers"] = 2
            elif phase == 0:
                active.update(p95_us=999_999, p99_us=999_999)
            elif phase == "drain":
                active.update(failed=1, lost=1, expired=1, pending_end=1)
            first, second, third, total = bucket(events, phase)
            first.update(active)
            total.update(active)
            second.update(traffic(0, 0, 0, 0, None))
            third.update(traffic(0, 0, 0, 0, None))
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
        last.update(offered=1001, verified=1000, pending_end=1, origin_receipts_for_offers=1000)
        reconcile_sums(events, 1)
        self.run_check(events[:-1], code=3, reason="missing shard_drain")
        self.run_check(events, code=2, reason="carry over")
        bucket(events, "drain")[0].update(pending_start=1, pending_end=1)
        reconcile_sums(events, "drain")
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
        ):
            with self.subTest(key=key):
                events = trial()
                events[0]["facts"][key] = value
                self.run_check(events, code=2)

    def test_one_bad_second_with_a_green_shard_and_green_means(self):
        events = trial()
        bucket(events, 0)[0].update(verified=999, pending_end=23)
        bucket(events, 1)[0].update(verified=1043, pending_start=23, late=23)
        reconcile_sums(events, 0, 1)
        report = self.run_check(events, code=1)
        self.assertEqual(report["failures"], ["second 0 relay 0: verified below target"])
        self.assertEqual([s["aggregate"]["verified"] for s in report["seconds"]], [3041, 3085])

    def test_minimum_of_aligned_sums_can_exceed_sum_of_minima(self):
        events = trial()
        # Hosts 0 and 1 exchange one session between slots. Neither has
        # enough in both slots, although each aligned sum reaches 60,000.
        a, b, c, total = bucket(events, 0)
        a["sessions_min"] = b["sessions_min"] = 19_999
        c["sessions_min"] = 20_001
        report = self.run_check(events, code=1)
        self.assertEqual(len(report["failures"]), 2)
        result = report["seconds"][0]["aggregate"]
        self.assertEqual((result["sessions_min"], result["sessions_min_sum"]), (60_000, 59_999))
        self.assertIsNone(result["recomputed_sessions_min"])
        for impossible in (59_998, 60_001):
            total["sessions_min"] = impossible
            self.run_check(events, code=2)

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
        for key, value in (("joined", False), ("accounting_errors", 1)):
            events = trial()
            events[-1]["facts"][key] = value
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
            self.run_check(events, code=2, reason="aggregate mismatch")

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
                # Aggregate remains identical at every boundary.
                self.run_check(events, code=2, reason="carry over")
        events = trial()
        bucket(events, 0)[1]["pending_end"] = 0
        self.run_check(events, code=2, reason="unbalanced")

    def test_start_empty_and_no_new_drain_offers(self):
        events = trial()
        bucket(events, "warmup")[0].update(pending_start=1, pending_end=2)
        reconcile_sums(events, "warmup")
        self.run_check(events, code=2, reason="carry over")
        events = trial()
        bucket(events, "drain")[2].update(offered=1, verified=2, origin_receipts_for_offers=1)
        reconcile_sums(events, "drain")
        self.run_check(events, code=2, reason="new offer in drain")

    def test_late_counts_are_crossings_not_expirations(self):
        events = trial()
        bucket(events, 0)[0].update(offered=999, verified=1000, pending_end=0,
                                    origin_receipts_for_offers=999)
        bucket(events, 1)[0].update(offered=1022, pending_start=0, late=0,
                                    origin_receipts_for_offers=1022)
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
                    row.update(verified=row["verified"] - 1, failed=1)
                    row[key] = 1
                    # A failure in drain must correspond to an offer before cutoff.
                    offered_in = 1 if phase == "drain" else phase
                    origin = bucket(events, offered_in)[2]
                    origin["origin_receipts_for_offers"] -= 1
                    reconcile_sums(events, phase, offered_in)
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
        bucket(events, "drain")[2].update(verified=1, failed=1, lost=1, expired=1)
        reconcile_sums(events, "warmup", 0, 1, "drain")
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
        bucket(events, 0)[0].update(verified=1020, failed=1, invalid=1, duplicate_receipts=1,
                                    origin_receipts_for_offers=1022, unverified_receipts_for_offers=2)
        reconcile_sums(events, 0)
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
        bucket(events, 0)[0].update(verified=0, pending_end=1021, p50_us=None, p95_us=None, p99_us=None)
        bucket(events, 1)[0].update(pending_start=1021, verified=2042, late=1021)
        bucket(events, 1)[-1]["p50_us"] = 100
        reconcile_sums(events, 0, 1)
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
