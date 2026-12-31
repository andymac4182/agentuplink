"""In-process checks for the paired streaming echo driver."""

import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("echo-compare.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class EchoComparisonTests(unittest.TestCase):
    def test_samples_keep_failures_distinct_from_zero_growth_and_missing_metrics(self):
        base = dict(version="before", pair=2, streams=2, payload=16384, queue=4 * compare.MIB)
        failed = compare.sample("pressure", dict(base, status="1005"), False)
        measured = compare.sample("memory128", dict(
            base, status="ok", count=256, open=dict(both_live_bytes=150, relay_live_bytes=100),
            drained=dict(both_live_bytes=150, relay_live_bytes=80),
            peak=dict(relay_rss=200, exit_rss=140, both_rss=300),
        ), True)
        self.assertEqual(list(failed), list(measured))
        self.assertEqual(failed["status"], "1005")
        self.assertFalse(failed["checked"])
        self.assertIsNone(failed["completed"])
        self.assertIsNone(failed["both_retained"])
        self.assertEqual(measured["both_retained"], 0)
        self.assertEqual(measured["relay_retained"], -20)
        self.assertIsNone(measured["exit_retained"])
        self.assertEqual(measured["both_peak_rss"], 300)
        self.assertIsNone(measured["both_calls_per_op"])

    def test_samples_count_each_exchange_once_across_both_processes(self):
        row = dict(version="revised", pair=1, count=4, status="ok", relay_calls=5,
                   exit_calls=8, relay_requested=100, exit_requested=200)
        result = compare.sample("alloc", row, True)
        self.assertEqual(result["relay_calls_per_op"], 1.25)
        self.assertEqual(result["exit_calls_per_op"], 2)
        self.assertEqual(result["both_calls_per_op"], 3.25)
        self.assertEqual(result["both_requested_per_op"], 75)

    def test_matrix_alternates_builds_and_is_matched_within_each_pair(self):
        schedule = list(compare.schedule(["matrix"], None))
        self.assertEqual([build for build, _, _ in schedule],
                         ["before", "revised", "revised", "before"] * 2)
        for first, second in zip(schedule[::2], schedule[1::2]):
            self.assertEqual(first[1:], second[1:])
            self.assertEqual(len(first[2].streams) * len(first[2].sizes), 12)
        self.assertEqual(schedule[0][2].streams, schedule[2][2].streams[::-1])
        self.assertEqual(schedule[0][2].sizes, schedule[2][2].sizes[::-1])

    def test_all_cells_have_distinct_workload_and_build_keys(self):
        seen = set()
        for build, pair, trial in compare.schedule(compare.PAIRS, None):
            for streams in trial.streams:
                for size in trial.sizes:
                    key = trial.name, build, pair, streams, size, trial.queue
                    self.assertNotIn(key, seen)
                    seen.add(key)

    def test_only_the_overload_fixture_accepts_an_explicit_refusal(self):
        impossible, default, _ = compare.trials("pressure", 1, "revised")
        row = dict(streams=1, payload=65536, queue=impossible.queue, version="revised",
                   pair=1, status="1013", reason="RESOURCE_EXHAUSTED")
        check = compare.check
        self.assertTrue(check("revised", 1, impossible, [row], 1))
        self.assertFalse(check("revised", 1, impossible, [dict(row, reason="")], 1))
        self.assertFalse(check("revised", 1, impossible, [dict(row, status="1005")], 1))
        self.assertFalse(check("revised", 1, impossible, [dict(row, status="ok")], 0))
        self.assertTrue(check("before", 1, impossible,
                              [dict(row, version="before", status="1005")], 1))
        normal = dict(row, streams=32, queue=default.queue, seconds=3.1, slowest_stream=1)
        self.assertFalse(check("revised", 1, default, [normal], 1))
        self.assertTrue(check("revised", 1, default, [dict(normal, status="ok")], 0))

    def test_incomplete_or_mislabelled_work_is_never_a_success(self):
        fixed = next(compare.trials("equal", 1, "revised"))
        row = dict(streams=64, payload=65536, queue=fixed.queue, version="revised",
                   pair=1, status="ok", count=8192, rounds=128, round_rate=4)
        self.assertTrue(compare.check("revised", 1, fixed, [row], 0))
        for rows in ([], [row, row], [dict(row, count=8191)], [dict(row, pair=2)],
                     [dict(row, round_rate=8)], [dict(row, rounds=64)],
                     [dict(row, version="before")], [dict(row, status="TimeoutError")]):
            self.assertFalse(compare.check("revised", 1, fixed, rows, 0))
        self.assertFalse(compare.check("revised", 1, fixed, [row], 1))
        paced = next(compare.trials("paced", 1, "revised"))
        row = dict(row, seconds=6.1, slowest_stream=1, large_rate=8, small_streams=16)
        self.assertTrue(compare.check("revised", 1, paced, [dict(row, large={"count": 2304})], 0))
        self.assertFalse(compare.check("revised", 1, paced, [dict(row, large={"count": 2303})], 0))


if __name__ == "__main__":
    unittest.main()
