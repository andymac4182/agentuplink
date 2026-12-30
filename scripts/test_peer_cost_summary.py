import io
import runpy
import unittest
from contextlib import redirect_stderr, redirect_stdout

from pathlib import Path

summary = runpy.run_path(str(Path(__file__).with_name('peer_cost_summary.py')))
compare = summary['compare']
report = summary['report']


def sample(binary, links, footprint):
    return dict(binary=binary, links=links, operations=100 * links,
                idle_footprint_kib=footprint, active_footprint_kib=footprint * 2,
                idle_cpu_cores=0, cpu_us_per_operation=4, operations_per_second=100)


class PeerCostTests(unittest.TestCase):
    def setUp(self):
        self.rows = [sample("old", 1, 10), sample("old", 3, 16),
                     sample("new", 1, 20), sample("new", 3, 24)]

    def test_subtract_each_control_and_reverse_second_pair(self):
        a, b, c, d = self.rows
        pairs = compare([a, b, c, d, c, d, a, b])
        self.assertEqual(pairs[0], pairs[1])
        old, new = pairs[0]
        self.assertEqual(old["idle KiB/link"], 3)
        self.assertEqual(new["active KiB/link"], 4)
        with redirect_stdout(io.StringIO()) as output, redirect_stderr(io.StringIO()):
            report(pairs)
        self.assertIn("idle KiB/link,3.000,2.000,-33.33%,2,0,0", output.getvalue())
        self.assertIn("idle CPU us/s/link,0.000,0.000,n/a,0,2,0", output.getvalue())

    def test_linux_uses_resident_memory_for_both_controls(self):
        for row in self.rows:
            row["memory_metric"] = "rss"
            row["idle_rss_kib"] = row.pop("idle_footprint_kib") * 10
            row["active_rss_kib"] = row.pop("active_footprint_kib") * 10
        old, new = compare(self.rows)[0]
        self.assertEqual(old["idle RSS KiB/link"], 30)
        self.assertEqual(new["active RSS KiB/link"], 40)
        self.assertNotIn("idle KiB/link", old)
        del self.rows[0]["memory_metric"]
        with self.assertRaisesRegex(ValueError, "memory metric"):
            compare(self.rows)

    def test_never_fall_back_to_rss_on_missing_footprint_or_mix_settings(self):
        for change in (dict(memory_metric="rss"), dict(memory_metric="virtual"),
                       dict(idle_seconds=12), dict(tokio_worker_threads_env="4"), dict(passed=False)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                compare([*self.rows[:-1], dict(self.rows[-1], **change)])
        for row in self.rows:
            row["idle_rss_kib"] = row.pop("idle_footprint_kib")
        with self.assertRaises(KeyError):
            compare(self.rows)

    def test_linux_counters_use_process_jiffies_and_resident_pages(self):
        from unittest.mock import patch
        import sys
        with patch.object(sys, "platform", "linux"):
            sampler = runpy.run_path(str(Path(__file__).with_name("peer-connection-cost.py")))
        # utime, stime, rss are fields 14, 15 and 24, after a name with a closing parenthesis.
        stat = "42 (echo (test)) S " + " ".join(map(str, range(4, 25)))
        self.assertEqual(sampler["linux_counters"](stat, 100, 4096), (96, 0.29, None, None, None))

    def test_reject_truncated_or_repeated_order(self):
        for rows in [[], self.rows[:-1], self.rows * 2]:
            with self.assertRaises(ValueError):
                compare(rows)

    def test_reject_workload_drift_and_nonfinite_values(self):
        for override in [dict(links=5), dict(operations=301), dict(binary="old"),
                         dict(links=0), dict(operations_per_second=0),
                         dict(operations_per_second=float("nan"))]:
            with self.assertRaises(ValueError):
                compare(self.rows[:-1] + [dict(self.rows[-1], **override)])


if __name__ == "__main__":
    unittest.main()
