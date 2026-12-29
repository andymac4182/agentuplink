"""Small, synthetic fixtures for the offline topology preflight."""

from contextlib import redirect_stderr, redirect_stdout
import io
from itertools import product
import json
from pathlib import Path
import runpy
import sys
import unittest
from unittest.mock import patch


preflight = runpy.run_path(str(Path(__file__).with_name("check-shard-topology.py")))
main = preflight["main"]


def example(seconds=2):
    # Different local clocks, all labelling the same controller boundaries.
    offsets = (-2, 0, 3)
    return {
        "schema": 1, "profile": "echo", "start_ms": 4500, "seconds": seconds,
        "boundaries": [
            [
                dict(relay=i, host=10 + i, node=20 + i, boot=30 + i,
                     trial=41, shard=42, deployment=43, incarnation=44,
                     redis=45, redis_run=46, redis_namespace=47,
                     at_ms=4500 + t * 1000 + offset, offset_ms=offset)
                for i, offset in enumerate(offsets)
            ]
            for t in range(seconds + 1)
        ],
        "live_min": [[3, 3, 3] for _ in range(seconds)],
    }


def capacity(seconds=2, start=4500):
    """Comparison fields only, shaped like the a15e29be checker's JSON output."""
    window = dict(schema=1, scope="loopback", relays=3, profile="echo", seconds=seconds, exits=9,
                  start_ms=start, end_ms=start + 1000 * seconds, transport="websocket",
                  placement="fixed", http="HTTP/1.1 GET", request_body_bytes=0,
                  response="exact path", selection="random exit", attribution="ingress",
                  identity="registered device Host",
                  sessions="sampled active data carriers without rotation",
                  sample_offsets_ms=[0, 600], sample_timeout_ms=250)
    buckets = []
    for i in range(seconds):
        at = start + i * 1000
        relays = [dict(relay=r, sessions_min=3, observed_ms=[at + r + 1, at + r + 602])
                  for r in range(3)]
        buckets.append(dict(second=i, start_ms=at, end_ms=at + 1000, relays=relays,
                            aggregate=dict(sessions_min=9, observed_ms=[at + 3, at + 604])))
    return dict(status="loopback_control", production_pass=False, window=window, seconds=buckets)


class Topology(unittest.TestCase):
    def check(self, data, code, *flags, seconds=2):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = main(["--seconds", str(seconds), *flags], io.BytesIO(raw))
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("MARKER", out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(result, code, report)
        self.assertIs(report["production_pass"], False)
        self.assertEqual(report["scope"], "topology_only")
        if "--capacity-report" not in flags:
            self.assertNotIn("capacity_comparison", report)
        return report

    def compare(self, receipt, code, data=None):
        raw = receipt if isinstance(receipt, bytes) else json.dumps(receipt).encode()
        with patch("builtins.open", return_value=io.BytesIO(raw)) as saved:
            result = self.check(example() if data is None else data, code, "--capacity-report", "MARKER")
        saved.assert_called_once_with("MARKER", "rb")
        return result

    def test_comparison_preserves_capacity_status_and_unknown_evidence(self):
        for status, code in (("loopback_control", 0), ("failed", 1), ("incomplete", 3)):
            with self.subTest(status=status):
                receipt = dict(capacity(), status=status, limitation="MARKER")
                receipt["seconds"][0]["relays"].reverse()
                result = self.compare(receipt, code)
                self.assertEqual(result["capacity_comparison"],
                                 {"checker_status": status, "status": "aligned"})
                self.assertTrue(all(value is None for value in result["evidence"].values()))
        for status, code in (("incomplete", 3), ("invalid", 2)):
            self.compare(dict(production_pass=False, status=status, reason="MARKER"), code)

    def test_explicit_failures_and_drain_must_agree_with_status(self):
        for status in ("loopback_control", "incomplete"):
            for fields in (dict(failures=["MARKER"]), dict(drain={"controls_ok": False}),
                           dict(failures=["MARKER"], drain={"controls_ok": False})):
                with self.subTest(status=status, fields=fields):
                    result = self.compare(dict(capacity(), status=status, **fields), 1)
                    self.assertEqual(result["capacity_comparison"]["status"], "different")
            receipt = dict(capacity(), status=status, failures=[], drain={"controls_ok": True})
            result = self.compare(receipt, 0 if status == "loopback_control" else 3)
            self.assertEqual(result["capacity_comparison"]["status"], "aligned")

        # The checker can fail an optional audit even when drain controls pass.
        receipt = dict(capacity(), status="failed", failures=["MARKER"])
        for ok in (False, True):
            receipt["drain"] = {"controls_ok": ok}
            result = self.compare(receipt, 1)
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["capacity_comparison"]["status"], "aligned")
        result = self.compare(dict(receipt, failures=[]), 1)
        self.assertEqual(result["capacity_comparison"]["status"], "different")

    def test_malformed_verdict_fields_take_precedence_over_missing_evidence(self):
        for fields in (dict(failures="MARKER"), dict(failures=[False]), dict(failures=None),
                       dict(drain=[]), dict(drain={"controls_ok": 1}),
                       dict(drain={"controls_ok": None})):
            with self.subTest(fields=fields):
                receipt = dict(capacity(), **fields)
                del receipt["window"]["exits"]
                self.compare(receipt, 2)

    def test_comparison_detects_individually_consistent_shift_and_changed_boundaries(self):
        self.compare(capacity(start=124500), 1)
        self.compare(capacity(seconds=3), 1)
        for key in ("start_ms", "end_ms", "second"):
            receipt = capacity()
            receipt["seconds"][1][key] += 1
            self.compare(receipt, 1)
        receipt = capacity()
        receipt["seconds"][0]["relays"][2]["relay"] = 0
        self.compare(receipt, 1)
        receipt = capacity()
        receipt["seconds"].pop()
        self.compare(receipt, 3)

    def test_shifting_both_documents_together_does_not_prove_freshness(self):
        data = example()
        data["start_ms"] += 120_000
        for rows in data["boundaries"]:
            for row in rows:
                row["at_ms"] += 120_000
        result = self.compare(capacity(start=data["start_ms"]), 0, data)
        self.assertEqual(result["capacity_comparison"]["status"], "aligned")
        self.assertIsNone(result["evidence"]["replay_excluded"])

    def test_comparison_requires_history_and_sampled_minima(self):
        for target in ("relay", "aggregate"):
            receipt = capacity()
            bucket = receipt["seconds"][1]
            row = bucket["relays"][1] if target == "relay" else bucket["aggregate"]
            row["sessions_min"] = None
            self.compare(receipt, 3)
            del row["sessions_min"]
            self.compare(receipt, 3)
        data = example()
        data["live_min"][1][0] = None
        self.compare(capacity(), 3, data)
        for n, direction in ((0, "below"), (4, "above")):
            data["live_min"][1][0] = n
            result = self.compare(capacity(), 1, data)
            self.assertIn(direction, result["reason"])
            self.assertEqual(result["capacity_comparison"]["status"], "different")

    def test_comparison_pairs_minima_by_relay_without_summing_independent_lows(self):
        data, receipt = example(), capacity()
        data["live_min"][1] = [2, 3, 2]
        rows = receipt["seconds"][1]["relays"]
        rows[0]["sessions_min"] = rows[2]["sessions_min"] = 2
        receipt["seconds"][1]["aggregate"]["sessions_min"] = 8
        rows.reverse()
        self.compare(receipt, 0, data)
        data["live_min"][1] = [3, 2, 2]
        self.compare(receipt, 1, data)

    def test_measured_times_must_advance_inside_each_aligned_second(self):
        for stamps in ([5501, 5501], [6100, 5502], [5102, 6100], [5501, 6500]):
            for target in ("aggregate", "relay"):
                receipt = capacity()
                bucket = receipt["seconds"][1]
                row = bucket["aggregate"] if target == "aggregate" else bucket["relays"][0]
                row["observed_ms"] = stamps
                self.compare(receipt, 1)

    def test_each_observation_must_land_inside_its_declared_slot(self):
        for stamps in ([5750, 6100], [5501, 6099], [5501, 6350]):
            for lane in range(4):
                receipt = capacity()
                bucket = receipt["seconds"][1]
                rows = [*bucket["relays"], bucket["aggregate"]]
                rows[lane]["observed_ms"] = stamps
                self.compare(receipt, 1)
        receipt = capacity()
        receipt["seconds"][0]["relays"][0]["observed_ms"] = [4749, 5349]
        receipt["seconds"][0]["aggregate"]["observed_ms"] = [4749, 5349]
        self.compare(receipt, 0)
        del receipt["window"]["sample_timeout_ms"]
        self.compare(receipt, 3)

    def test_seven_impossible_report_edits(self):
        # Each edit alone used to align, including both aggregate timestamps
        # that still fall inside the correct sampling slots.
        edits = (
            ("window", "sample_offsets_ms", [1, 601]),
            ("window", "sample_timeout_ms", 251),
            ("aggregate", "observed_ms", [5502, 6104]),
            ("aggregate", "observed_ms", [5503, 6105]),
            ("window", "exits", 8),
            ("window", "target_exits_per_host", 4),
            ("aggregate", "sessions_min_sum", 8),
        )
        for scope, key, value in edits:
            with self.subTest(scope=scope, key=key, value=value):
                receipt = capacity()
                row = receipt["window"] if scope == "window" else receipt["seconds"][1]["aggregate"]
                row[key] = value
                result = self.compare(receipt, 1)
                self.assertEqual(result["capacity_comparison"]["status"], "different")

    def test_slot_maxima_can_come_from_different_relays(self):
        receipt = capacity()
        bucket = receipt["seconds"][0]
        bucket["relays"][0]["observed_ms"] = [4749, 5100]
        bucket["relays"][1]["observed_ms"] = [4500, 5349]
        bucket["aggregate"]["observed_ms"] = [4749, 5349]
        bucket["relays"].reverse()
        self.compare(receipt, 0)
        bucket["aggregate"]["observed_ms"] = [4749, 5100]
        self.compare(receipt, 1)

    def test_population_fields_are_checked_independently(self):
        for key in ("exits", "target_exits_per_host", "sessions_min_sum"):
            valid = 3 if key == "target_exits_per_host" else 9
            cases = [(valid, 0), (None, 3)]
            cases.extend((bad, 2) for bad in (False, True, -1, 2**64, 3.0, "MARKER", [], {}))
            for value, code in cases:
                with self.subTest(key=key, value=value):
                    receipt = capacity()
                    row = (receipt["seconds"][1]["aggregate"] if key == "sessions_min_sum"
                           else receipt["window"])
                    row[key] = value
                    self.compare(receipt, code)
        for key in ("exits", "target_exits_per_host"):
            receipt = capacity()
            receipt["window"][key] = 0
            self.compare(receipt, 2)

    def test_fixed_placement_requires_exit_count_even_with_complete_minima(self):
        receipt = capacity()
        del receipt["window"]["exits"]
        result = self.compare(receipt, 3)
        self.assertEqual(result["capacity_comparison"]["status"], "not_compared")
        receipt["window"]["target_exits_per_host"] = False
        self.compare(receipt, 2)

    def test_fixed_placement_assigns_tenth_exit_only_to_relay_zero(self):
        for lows in ([4, 3, 3], [3, 4, 3], [3, 3, 4], [5, 3, 2]):
            with self.subTest(lows=lows):
                data, receipt = example(), capacity()
                receipt["window"]["exits"] = 10
                data["live_min"][1] = lows
                bucket = receipt["seconds"][1]
                for row, low in zip(bucket["relays"], lows):
                    row["sessions_min"] = low
                bucket["relays"].reverse()
                bucket["aggregate"].update(sessions_min=10, sessions_min_sum=10)
                self.compare(receipt, 0 if lows == [4, 3, 3] else 1, data)

    def test_two_samples_can_support_staggered_but_not_impossible_pooled_minima(self):
        # Ten fixed exits give caps of 4, 3, 3. Project both sample orders.
        for first, second in (([3, 3, 3], [4, 2, 3]), ([3, 3, 3], [4, 2, 2]),
                              ([4, 2, 3], [4, 3, 3]), ([2, 3, 3], [4, 2, 2])):
            for a, b in ((first, second), (second, first)):
                with self.subTest(a=a, b=b):
                    data, receipt = example(), capacity()
                    receipt["window"]["exits"] = 10
                    bucket = receipt["seconds"][1]
                    lows = data["live_min"][1] = list(map(min, a, b))
                    for row, low in zip(bucket["relays"], lows):
                        row["sessions_min"] = low
                    pooled = min(sum(a), sum(b))
                    bucket["aggregate"].update(sessions_min=pooled, sessions_min_sum=sum(lows))
                    self.compare(receipt, 0, data)
                    bucket["aggregate"]["sessions_min"] = pooled + 1
                    self.compare(receipt, 1, data)

    def test_fixed_two_sample_bounds_against_all_small_observations(self):
        # Independently enumerate actual ordered samples, including zero lows.
        checked = 0
        for exits in range(1, 13):
            limits = [len(range(relay, exits, 3)) for relay in range(3)]
            samples = list(product(*(range(limit + 1) for limit in limits)))
            possible = {lows: set() for lows in samples}
            for a, b in product(samples, repeat=2):
                possible[tuple(map(min, a, b))].add(min(sum(a), sum(b)))
            for lows, totals in possible.items():
                ceiling = preflight["pooled_ceiling"](lows, limits)
                self.assertEqual(totals, set(range(sum(lows), ceiling + 1)), (exits, lows))
                checked += 1
        self.assertEqual(checked, 524)

    def test_sample_count_when_supplied_matches_both_timestamps(self):
        for lane in ("relay", "aggregate"):
            receipt = capacity()
            bucket = receipt["seconds"][1]
            row = bucket["relays"][1] if lane == "relay" else bucket["aggregate"]
            for count, code in ((2, 0), (1, 1), (3, 1), (None, 3), (True, 2)):
                with self.subTest(lane=lane, count=count):
                    row["samples"] = count
                    self.compare(receipt, code)

    def test_reported_sum_is_the_sum_of_host_lows_not_the_pooled_minimum(self):
        data, receipt = example(), capacity()
        receipt["window"].update(exits=9, target_exits_per_host=2)
        data["live_min"][1] = [2, 3, 2]
        bucket = receipt["seconds"][1]
        for row, low in zip(bucket["relays"], data["live_min"][1]):
            row["sessions_min"] = low
        bucket["aggregate"].update(sessions_min=8, sessions_min_sum=7)
        self.compare(receipt, 0, data)
        bucket["aggregate"]["sessions_min_sum"] = 8
        self.compare(receipt, 1, data)
        bucket["aggregate"].update(sessions_min=10, sessions_min_sum=7)
        self.compare(receipt, 1, data)

    def test_recomputed_minimum_at_full_occupancy(self):
        receipt = capacity()
        aggregate = receipt["seconds"][1]["aggregate"]
        for value, code in ((9, 0), (8, 1), (100, 1), (None, 1), (False, 2),
                            (-1, 2), (2**64, 2), ("MARKER", 2)):
            with self.subTest(value=value):
                aggregate["recomputed_sessions_min"] = value
                self.compare(receipt, code)

    def test_single_dip_preserves_failed_reports_from_both_checkers(self):
        for lows in ([0, 3, 3], [3, 2, 3], [3, 3, 1]):
            data, receipt = example(), capacity()
            receipt.update(status="failed", failures=["MARKER"], drain={"controls_ok": False})
            receipt["window"]["target_exits_per_host"] = 3
            data["live_min"][1] = lows
            bucket = receipt["seconds"][1]
            for row, low in zip(bucket["relays"], lows):
                row["sessions_min"] = low
            floor = sum(lows)
            bucket["aggregate"].update(sessions_min=floor, sessions_min_sum=floor)
            # Both a genuine failure and a disagreement exit 1. Check the verdict too.
            for value in (floor, None, floor - 1, floor + 1):
                with self.subTest(lows=lows, value=value):
                    bucket["aggregate"]["recomputed_sessions_min"] = value
                    result = self.compare(receipt, 1, data)
                    matches = value in (floor, None)
                    self.assertEqual(result["status"], "failed" if matches else "inconsistent")
                    self.assertEqual(result["capacity_comparison"]["status"],
                                     "aligned" if matches else "different")

    def test_ten_exits_with_one_spare_have_a_unique_pooled_minimum(self):
        # Only relay zero has room above its low. The other two stay at three.
        receipt = capacity()
        receipt["window"].update(exits=10, target_exits_per_host=3)
        for value, code in ((9, 0), (None, 0), (8, 1), (10, 1), (True, 2)):
            with self.subTest(value=value):
                receipt["seconds"][1]["aggregate"]["recomputed_sessions_min"] = value
                self.compare(receipt, code)

    def test_recomputed_minimum_is_null_when_relay_lows_leave_a_gap(self):
        # A staggered dip can leave the pooled minimum above the sum of lows.
        data, receipt = example(), capacity()
        data["live_min"][1] = [2, 3, 2]
        bucket = receipt["seconds"][1]
        bucket["relays"][0]["sessions_min"] = bucket["relays"][2]["sessions_min"] = 2
        for pooled, value in product((7, 8), (None, 7, 8, 9)):
            with self.subTest(pooled=pooled, value=value):
                bucket["aggregate"].update(sessions_min=pooled, sessions_min_sum=7,
                                           recomputed_sessions_min=value)
                self.compare(receipt, 0 if value is None else 1, data)

    def test_one_positive_miss_hidden_by_a_green_shard_preserves_unsuccessful_status(self):
        data, receipt = example(), capacity()
        receipt["window"].update(exits=10, target_exits_per_host=3)
        data["live_min"][1] = [4, 2, 3]
        bucket = receipt["seconds"][1]
        for row, low in zip(bucket["relays"], data["live_min"][1]):
            row["sessions_min"] = low
        bucket["aggregate"]["sessions_min_sum"] = 9
        self.compare(receipt, 1, data)
        for status, code in (("failed", 1), ("incomplete", 3)):
            receipt["status"] = status
            result = self.compare(receipt, code, data)
            self.assertEqual(result["status"], status)
            self.assertEqual(result["capacity_comparison"]["status"], "aligned")

    def test_matching_zero_is_known_but_cannot_support_a_successful_control(self):
        for triple in ([3, 0, 3], [0, 0, 0]):
            data, receipt = example(), capacity()
            data["live_min"][1] = triple
            bucket = receipt["seconds"][1]
            for row, count in zip(bucket["relays"], triple):
                row["sessions_min"] = count
            bucket["aggregate"].update(sessions_min=sum(triple), sessions_min_sum=sum(triple))
            self.compare(receipt, 1, data)
            receipt["status"] = "failed"
            result = self.compare(receipt, 1, data)
            self.assertEqual(result["capacity_comparison"]["status"], "aligned")
            self.assertEqual(result["status"], "failed")

    def test_pooled_minimum_cannot_undercut_three_history_minima(self):
        receipt = capacity()
        receipt["seconds"][0]["aggregate"]["sessions_min"] = 8
        self.compare(receipt, 1)

    def test_comparison_rejects_incompatible_profiles_and_claims(self):
        for key, value in (("profile", "MARKER"), ("placement", "any"), ("transport", "masque"),
                           ("http", "MARKER"), ("scope", "physical"), ("attribution", "owner"),
                           ("request_body_bytes", 1), ("identity", "MARKER"), ("sessions", "MARKER")):
            with self.subTest(key=key):
                receipt = capacity()
                receipt["window"][key] = value
                self.compare(receipt, 1)
        for bad in (True, 0, "MARKER"):
            self.compare(dict(capacity(), production_pass=bad), 2)
        self.compare(dict(capacity(), status="MARKER"), 2)
        self.compare(b'{"status":"incomplete","MARKER":NaN}', 2)
        self.compare(b'{"status":"incomplete","status":"failed"}', 2)
        receipt = capacity()
        del receipt["window"]["start_ms"]
        receipt["seconds"][1]["aggregate"]["sessions_min"] = True
        self.compare(receipt, 2)
        self.check(example(), 2, "--capacity-report", "")

    def test_consistent_labels_never_prove_release(self):
        data = example(20)
        data["live_min"] = [[20_000] * 3 for _ in range(20)]
        data["boundaries"][1].reverse()
        result = self.check(data, 0, seconds=20)
        self.assertEqual(result["status"], "consistent")
        self.assertEqual(result["max_relay_skew_ms"], 5)
        for field in ("shared_redis_confirmed", "distinct_physical_hosts",
                      "continuous_session_occupancy", "replay_excluded"):
            self.assertIsNone(result["evidence"][field])

    def test_distinct_within_each_kind(self):
        for key in ("relay", "host", "node", "boot"):
            with self.subTest(key=key):
                data = example()
                for rows in data["boundaries"]:
                    rows[2][key] = rows[0][key]
                self.check(data, 1)

    def test_all_relays_share_the_same_trial_and_catalog(self):
        for key in ("trial", "shard", "deployment", "incarnation", "redis",
                    "redis_run", "redis_namespace"):
            with self.subTest(key=key):
                data = example()
                for rows in data["boundaries"]:
                    rows[2][key] += 1
                self.check(data, 1)

    def test_changes_between_or_at_the_last_boundary(self):
        for t in (1, 2):
            for key in ("host", "node", "boot", "redis_run", "incarnation", "trial"):
                with self.subTest(boundary=t, key=key):
                    data = example()
                    data["boundaries"][t][0][key] += 100
                    self.check(data, 1)

    def test_even_a_coordinated_redis_change_or_host_swap_is_visible(self):
        data = example()
        for row in data["boundaries"][1]:
            row["redis_run"] += 1
        self.check(data, 1)
        data = example()
        a, b, _ = data["boundaries"][1]
        a["host"], b["host"] = b["host"], a["host"]
        self.check(data, 1)

    def test_one_millisecond_misalignment_cannot_be_averaged_away(self):
        for t in (0, 1, 2):
            data = example()
            data["boundaries"][t][1]["at_ms"] += 1
            self.check(data, 1, "--max-skew-ms", "100")

    def test_signed_offsets_and_explicit_pairwise_skew_budget(self):
        data = example()
        self.check(data, 0, "--max-skew-ms", "5")
        self.check(data, 1, "--max-skew-ms", "4")
        middle = data["boundaries"][1][2]
        middle["at_ms"] += 30
        middle["offset_ms"] += 30
        self.assertEqual(self.check(data, 0)["max_relay_skew_ms"], 35)
        self.check(data, 1, "--max-skew-ms", "5")

    def test_reused_local_timestamp_even_with_a_matching_correction(self):
        for delta in (1000, 1001):
            data = example()
            middle = data["boundaries"][1][0]
            middle["at_ms"] -= delta
            middle["offset_ms"] -= delta
            self.check(data, 1)
            self.compare(capacity(), 1, data)

    def test_corrected_end_must_fit_the_receipt_clock(self):
        data = example()
        data["start_ms"] = 2**64 - 2000
        for t, rows in enumerate(data["boundaries"]):
            for row in rows:
                row["offset_ms"] = -1
                row["at_ms"] = data["start_ms"] + t * 1000 - 1
        self.check(data, 2)

    def test_independent_alias_spaces_and_zero_is_a_known_count(self):
        data = example()
        for rows in data["boundaries"]:
            for row in rows:
                row["node"] = row["host"]
        data["live_min"][0][1] = 0
        result = self.check(data, 0)
        self.assertIsNone(result["evidence"]["continuous_session_occupancy"])

    def test_missing_boundary_or_session_history(self):
        for key in ("boundaries", "live_min"):
            data = example()
            data[key].pop(0)
            self.check(data, 3)
            data = example()
            data[key][1].pop()
            self.check(data, 3)
        data = example()
        data["live_min"][1][2] = None
        self.check(data, 3)

    def test_nonfinite_json_is_invalid_even_when_a_field_is_missing(self):
        for number in ("NaN", "Infinity", "-Infinity", "1e999"):
            with self.subTest(number=number):
                self.check(('{"start_ms":' + number + '}').encode(), 2)

    def test_each_omission_alone_is_incomplete(self):
        for key in example():
            with self.subTest(root=key):
                data = example()
                del data[key]
                self.check(data, 3)
        for key in example()["boundaries"][0][0]:
            with self.subTest(row=key):
                data = example()
                del data["boundaries"][0][0][key]
                self.check(data, 3)

    def test_bad_data_takes_precedence_over_gaps_anywhere_in_the_document(self):
        for bad in (False, -1, "MARKER", 1.5, 2**64):
            data = example()
            del data["boundaries"][0][0]["node"]
            data["boundaries"][0][0]["boot"] = bad
            self.check(data, 2)
            data = example()
            data["live_min"][0][0] = None
            data["boundaries"][-1][2]["host"] = bad
            self.check(data, 2)
            data = example()
            data["live_min"][0] = [bad]
            self.check(data, 2)
        data = example()
        del data["start_ms"]
        data["boundaries"][1][0]["MARKER"] = 1
        self.check(data, 2)
        del data["boundaries"][1][0]["MARKER"]
        self.check(data, 3)

    def test_window_and_shape(self):
        self.check(example(), 1, seconds=5)
        self.check(example(60), 0, seconds=60)
        self.check(example(), 2, seconds=1)
        self.check(example(), 2, seconds=61)
        self.check(dict(example(), schema=True), 2)
        self.check(dict(example(), profile="MARKER"), 2)
        self.check(dict(example(), production_pass=True), 2)
        self.check(dict(example(), scope="physical"), 2)
        data = example()
        data["boundaries"][0].append(data["boundaries"][0][0])
        self.check(data, 2)
        data = example()
        del data["boundaries"][0][2]["offset_ms"]
        self.check(data, 3)

    def test_malformed_inputs_and_diagnostics_do_not_echo_data(self):
        for raw in (b'{"MARKER":1,"MARKER":2}', b'MARKER', b'\xff', b'NaN',
                    json.dumps(example()).replace('"trial": 41', '"trial":41,"trial":41').encode()):
            self.check(raw, 2)
        for value in (True, -1, 1.5, 2**64, "MARKER", {}, []):
            data = example()
            data["boundaries"][0][0]["host"] = value
            self.check(data, 2)
        self.check(dict(example(), MARKER=1), 2)
        self.check(example(), 2, "--MARKER")
        self.check(example(), 2, "--max-skew-ms", "-1")


if __name__ == "__main__":
    if sys.argv[1:] == ["--example"]:
        print(json.dumps(example()))
    else:
        unittest.main()
