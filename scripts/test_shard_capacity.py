"""Small synthetic stdout fixtures. No relay, Redis, load generator or network."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


main = runpy.run_path(str(Path(__file__).with_name("check-shard-capacity.py")))["main"]


def event(name, **facts):
    return {"event": name, "facts": facts}


def trial(seconds=2):
    events = [event("shard_window", schema=1, scope="loopback", relays=3, seconds=seconds,
                    profile="echo", target_exits_per_host=20_000, target_rps_per_host=1000)]
    for second in range(seconds):
        start = 4500 + 1000 * second
        for relay in range(3):
            events.append(event(
                "shard_second", schema=1, group=0, relay=relay, second=second,
                start_ms=start, end_ms=start + 1000, ready=True, sessions_min=20_000,
                samples=2, offered=1030, verified=1021, failed=0,
                pending_start=9 + 9 * second, pending_end=18 + 9 * second,
                p50_us=123, p95_us=150, p99_us=159,
            ))
    return events


def jsonl(events):
    return "".join(json.dumps(item) + "\n" for item in events)


class Capacity(unittest.TestCase):
    def run_check(self, events, *flags, code=0, seconds=2, control=True):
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
        return report

    def test_contract_and_legacy_stdout_are_loopback_even_at_release_numbers(self):
        events = [event("relays", groups=1, relays_each=3, ready=[3], after_seconds=1.5),
                  event("registered", exits_each=60_000), event("exits", up=[60_000]),
                  event("steady", up=[60_000]), *reversed(trial(20)),
                  event("result", stop="none", before={"failed": {}}, after={"failed": {}})]
        report = self.run_check(events, control=False, code=3, seconds=20)
        self.assertEqual(report["status"], "incomplete")
        self.assertIn("distinct physical", report["limitation"])
        self.assertEqual(report["window"]["profile"], "echo")
        self.assertEqual(len(report["seconds"]), 20)
        for second, row in enumerate(report["seconds"]):
            self.assertEqual(row["second"], second)
            self.assertEqual(row["start_ms"], 4500 + 1000 * second)
            self.assertEqual([r["relay"] for r in row["relays"]], [0, 1, 2])
            total = row["aggregate"]
            self.assertEqual(total["sessions_min_sum"], 60_000)
            self.assertEqual((total["offered"], total["verified"], total["failed"]), (3090, 3063, 0))
            self.assertEqual(total["pending_start"], 27 + 27 * second)
            self.assertEqual(total["pending_end"], 54 + 27 * second)
            self.assertIsNone(total["rejected"])
        self.assertEqual(self.run_check(events, seconds=20)["status"], "loopback_control")

    def test_small_control_must_match_the_explicit_plan(self):
        events = trial()
        events[0]["facts"].update(target_exits_per_host=2, target_rps_per_host=4, profile="small")
        for item in events[1:]:
            item["facts"].update(sessions_min=2, offered=4, verified=4, pending_start=0,
                                 pending_end=0, p95_us=159)
        flags = ["--target-exits-per-host", "2", "--target-rps-per-host", "4", "--profile", "small"]
        report = self.run_check(events, *flags)
        self.assertEqual(report["window"]["profile"], "small")
        self.assertEqual(report["seconds"][0]["aggregate"]["verified"], 12)
        self.assertIn("target", self.run_check(events, "--profile", "small", code=2)["reason"])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            main(["--seconds", "2", *flags])

    def test_documented_file_control_redacts_trial_ids_and_rejects_mixed_trials(self):
        events = trial(20)
        marker = "SYNTHETIC_TRIAL_ID"
        for item in events:
            item["facts"]["trial_id"] = marker
        events[0]["facts"].update(target_exits_per_host=10, target_rps_per_host=5,
                                  start_ms=4500, end_ms=24500)
        for item in events[1:]:
            item["facts"].update(sessions_min=10, offered=5, verified=5, pending_start=0,
                                 pending_end=0, p95_us=159, lost=0, late=0, rejected=0, retries=0)
        with TemporaryDirectory(dir=Path(__file__).parent) as directory:
            path = Path(directory) / "small.jsonl"
            flags = ["--profile", "echo", "--target-exits-per-host", "10",
                     "--target-rps-per-host", "5", str(path)]
            path.write_bytes(jsonl(events).encode())
            report = self.run_check("", *flags, seconds=20)
            self.assertNotIn(marker, json.dumps(report))
            self.assertEqual(report["seconds"][-1]["aggregate"]["rejected"], 0)
            events[-1]["facts"]["trial_id"] = "another"
            path.write_bytes(jsonl(events).encode())
            failed = self.run_check("", *flags, seconds=20, code=2)
            self.assertIn("trial_id mismatch", failed["reason"])
            self.assertNotIn(marker, json.dumps(failed))
            path.write_bytes(b"\xff")
            self.assertIn("invalid JSON", self.run_check("", *flags, seconds=20, code=2)["reason"])

    def test_offered_is_not_an_upper_bound_when_warmup_calls_complete(self):
        events = trial()
        events[1]["facts"].update(offered=995, verified=1004, pending_end=0)
        events[4]["facts"].update(pending_start=0, offered=1048)
        self.assertEqual(self.run_check(events)["failures"], [])

    def test_good_mean_and_good_shard_total_cannot_hide_one_slow_host_second(self):
        events = trial()
        # Carry the shortfall and clear it next second. Every offer is accounted for.
        events[1]["facts"].update(verified=999, pending_end=40)
        events[4]["facts"].update(verified=1043, pending_start=40)
        report = self.run_check(events, code=1)
        self.assertEqual(report["failures"], ["second 0 relay 0: verified below target"])
        self.assertEqual(report["seconds"][0]["aggregate"]["verified"], 3041)
        self.assertEqual(report["seconds"][1]["aggregate"]["verified"], 3085)

    def test_session_minimum_and_readiness_are_per_relay(self):
        events = trial()
        events[2]["facts"]["sessions_min"] = 19_999
        events[3]["facts"]["sessions_min"] = 20_001
        events[6]["facts"]["ready"] = False
        report = self.run_check(events, code=1)
        self.assertEqual(report["seconds"][0]["aggregate"]["sessions_min_sum"], 60_000)
        self.assertIs(report["seconds"][1]["aggregate"]["ready"], False)
        self.assertEqual(report["failures"], ["second 0 relay 1: sessions_min below target",
                                              "second 1 relay 2: not ready"])

    def test_rejections_losses_lateness_and_retries_are_never_success(self):
        for key in ("rejected", "lost", "late", "retries", "unaccounted_writes"):
            with self.subTest(key=key):
                events = trial()
                for item in events[1:]:
                    item["facts"][key] = 0
                events[3]["facts"][key] = 1
                report = self.run_check(events, code=1)
                self.assertIn(f"second 0 relay 2: {key}", report["failures"])
                self.assertEqual(report["seconds"][0]["aggregate"][key], 1)
        events = trial()
        events[1]["facts"].update(failed=1, offered=1031, rejected=1)
        report = self.run_check(events, code=1)
        self.assertIn("second 0 relay 0: failed", report["failures"])
        self.assertIsNone(report["seconds"][0]["aggregate"]["rejected"])

    def test_missing_duplicate_or_unusable_receipts(self):
        events = trial()
        for data, code, fragment in (
            ([], 3, "shard_window"), (events[1:], 3, "shard_window"),
            (events[:2] + events[3:], 3, "expected 6"), (events[:-3], 3, "expected 6"),
            (events + events[:1], 2, "duplicate shard_window"),
            (events[:-1] + events[1:2], 2, "duplicate shard_second"),
            ([event("result", stop="none", spread={"sessions": [20_000] * 3})], 3, "shard_window"),
            (jsonl(events) + "{", 2, "invalid JSON"),
            (jsonl(events).replace('"schema": 1', '"schema": 2, "schema": 1', 1), 2, "duplicate JSON"),
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.run_check(data, code=code)["reason"])

    def test_plan_group_relay_second_and_clock_must_match(self):
        for index, changes, fragment in (
            (0, {"scope": "physical"}, "distinct physical"),
            (0, {"relays": 4}, "three relays"), (0, {"seconds": 1}, "duration"),
            (0, {"profile": "other"}, "profile"), (0, {"start_ms": 0}, "clock"),
            (0, {"target_rps_per_host": 999}, "target"), (0, {"schema": True}, "schema"),
            (1, {"schema": 2}, "schema"), (1, {"group": 1}, "group"),
            (1, {"relay": 3}, "relay"), (2, {"relay": 0}, "duplicate"),
            (2, {"second": 2}, "second"), (2, {"second": 1}, "duplicate"),
            (2, {"end_ms": 5499}, "full second"),
            (5, {"start_ms": 5501, "end_ms": 6501}, "misaligned"),
            (6, {"start_ms": 4500, "end_ms": 5500}, "misaligned"),
            (6, {"trial_id": "x"}, "trial_id"),
        ):
            with self.subTest(changes=changes):
                events = trial()
                events[index]["facts"].update(changes)
                self.assertIn(fragment, self.run_check(events, code=2)["reason"])

    def test_pending_is_conserved_at_every_boundary_by_relay(self):
        events = trial()
        events[1]["facts"]["pending_end"] -= 1
        self.assertIn("unbalanced", self.run_check(events, code=2)["reason"])
        events = trial()
        events[4]["facts"].update(pending_start=19, pending_end=28)
        events[5]["facts"].update(pending_start=17, pending_end=26)
        self.assertIn("carry over", self.run_check(events, code=2)["reason"])

    def test_unknown_or_stale_samples_and_missing_fields_are_incomplete(self):
        for key in ("sessions_min", "ready", "samples", "offered", "failed", "verified",
                    "pending_start", "pending_end", "p99_us"):
            for missing in (False, True):
                with self.subTest(key=key, missing=missing):
                    events = trial()
                    events[1]["facts"][key] = None
                    if missing:
                        del events[1]["facts"][key]
                    self.assertEqual(self.run_check(events, code=3)["status"], "incomplete")
        events = trial()
        events[1]["facts"]["samples"] = 0
        self.assertIn("fresh", self.run_check(events, code=3)["reason"])
        events[1]["facts"].update(samples=2, first_sample_ms=4500, last_sample_ms=5499)
        self.run_check(events)
        for key, value in (("first_sample_ms", 4499), ("last_sample_ms", 5500)):
            with self.subTest(key=key):
                events = trial()
                events[1]["facts"][key] = value
                self.assertIn("stale", self.run_check(events, code=2)["reason"])

    def test_latency_order_rank_clock_and_carry_are_possible(self):
        for changes in (
            {"p50_us": 0}, {"p95_us": 122}, {"p99_us": 149},
            {"p99_us": 5_500_000}, {"p99_us": 1_000_000},
            {"offered": 10, "verified": 1},
        ):
            with self.subTest(changes=changes):
                events = trial()
                events[1]["facts"].update(changes)
                self.assertIn("latency", self.run_check(events, code=2)["reason"])
        events = trial()
        events[1]["facts"].update(pending_start=11, offered=1028, p99_us=1_000_001)
        totals = self.run_check(events)["seconds"][0]["aggregate"]
        self.assertEqual(totals["p50_us"], 123)
        self.assertIsNone(totals["p99_us"])
        self.assertEqual(totals["p99_us_bounds"], [159, 1_000_001])

    def test_no_completions_have_no_latency_and_fail_the_floor(self):
        events = trial()
        events[5]["facts"].update(verified=0, pending_end=1048, p50_us=None, p95_us=None, p99_us=None)
        self.assertIn("verified below target", self.run_check(events, code=1)["failures"][0])

    def test_different_seconds_cannot_spend_the_same_warmup_calls(self):
        events = trial()
        # Each p99 implies at least 11 completions offered before the first boundary.
        events[1]["facts"].update(pending_start=11, offered=1028, p99_us=1_000_000)
        events[4]["facts"]["p99_us"] = 2_000_000
        self.assertIn("latency", self.run_check(events, code=2)["reason"])
        events[1]["facts"].update(pending_start=22, offered=1017)
        self.run_check(events)

    def test_pool_only_reconciled_latency_counts(self):
        events = trial()
        for index, base in enumerate((10, 20, 30), start=1):
            events[index]["facts"].update(
                p50_us=base, p95_us=base + 1, p99_us=base + 2,
                latency_histogram_us=[[base, 900], [base + 1, 100], [base + 2, 21]],
            )
        total = self.run_check(events)["seconds"][0]["aggregate"]
        self.assertEqual([total[k] for k in ("p50_us", "p95_us", "p99_us")], [20, 30, 31])
        del events[1]["facts"]["latency_histogram_us"]
        self.assertIsNone(self.run_check(events)["seconds"][0]["aggregate"]["p95_us"])
        for bad in ([[10, 1021]], [[10, 1020]], [[10, 900], [10, 121]], [[10, False]], 1021):
            with self.subTest(bad=bad):
                events[1]["facts"]["latency_histogram_us"] = bad
                self.assertIn("histogram", self.run_check(events, code=2)["reason"])

    def test_context_cannot_contradict_the_receipts(self):
        for bad in (event("registered", exits_each=59_999), event("exits", up=[30_000, 30_000]),
                    event("exits", up=[60_000], failed_attempts=1),
                    event("steady", errors=1), event("relays", groups=1, relays_each=3, ready=[3.0]),
                    event("steady", invalid_number=float("nan"))):
            with self.subTest(event=bad):
                self.run_check(trial() + [bad], code=2)

    def test_invalid_types_and_errors_are_redacted(self):
        marker = "SYNTHETIC_PRIVATE_MARKER"
        for key, value in (("verified", True), ("ready", 1), ("relay", False), ("offered", 1030.0),
                           ("failed", -1), ("lost", 2**64), ("samples", marker), (marker, 1)):
            with self.subTest(key=key):
                events = trial()
                events[1]["facts"][key] = value
                self.assertNotIn(marker, json.dumps(self.run_check(events, code=2)))
        for bad in (event("result", stop="kill"), event("relays", groups=2, relays_each=3, ready=[3, 3]),
                    event("result", stop="none", after={"failed": {marker: 1}}),
                    event("error", detail=marker)):
            self.assertNotIn(marker, json.dumps(self.run_check(trial() + [bad], code=2)))


if __name__ == "__main__":
    unittest.main()
