"""Checks for paired estimates from the streaming echo export."""

import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("summary", Path(__file__).with_name("echo-summary.py"))
summary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(summary)


def sample(build, pair, **values):
    row = dict.fromkeys(summary.KEYS, "")
    row.update(experiment="memory128", streams="64", payload="65536", queue="16777216",
               rounds="128", completed="8192", checked="True", status="ok", build=build,
               pair=str(pair))
    row.update(values)
    return row


def reports(rows):
    return {row[len(summary.KEYS)]: row[len(summary.KEYS) + 1:]
            for row in summary.matched(rows)}


class EchoSummaryTests(unittest.TestCase):
    def test_match_per_metric_before_computing_ratios(self):
        result = reports([
            sample("start", 1, p50="10", p99="60"),
            sample("revised", 1, p50="5", p99="25"),
            sample("start", 2, p50="100", p99="600"),
            sample("revised", 2, p50="90", p99=""),
            sample("start", 3, p50="1000", p99="6000"),
        ])
        self.assertEqual(result["p50"][:4], (2, "1 2", 55, 47.5))
        self.assertEqual(result["p50"][-3:], (0.5, 0.7, 0.9))
        self.assertEqual(result["p99"][:4], (1, "1", 60, 25))

    def test_failed_and_different_workloads_are_never_paired(self):
        for difference in ({"status": "1013"}, {"checked": "False"}, {"streams": "32"},
                           {"pause_after": "0"}, {"queue": "4194304"}):
            self.assertFalse(reports([sample("start", 1, p50="1"),
                                      sample("revised", 1, p50="10", **difference)]))

    def test_real_zero_and_negative_growth_are_preserved(self):
        result = reports([
            sample("start", 1, both_idle_live_bytes="80", both_drained_live_bytes="80"),
            sample("revised", 1, both_idle_live_bytes="70", both_drained_live_bytes="60"),
        ])
        self.assertEqual(result["both_growth_since_idle"], (1, "1", 0, -10, "", "", "", ""))
        self.assertNotIn("both_paused_growth", result)

    def test_reject_incomplete_work_duplicates_and_nonfinite_values(self):
        first = sample("start", 1, p99="10")
        for other in (first, sample("revised", 1, completed="8191"),
                      sample("revised", 1, p99="nan")):
            with self.assertRaises(ValueError):
                reports([first, other])
        with self.assertRaises(ValueError):
            reports([sample("start", 1, large_rate="8", large_count="2304"),
                     sample("revised", 1, large_rate="8", large_count="2303")])


if __name__ == "__main__":
    unittest.main()
