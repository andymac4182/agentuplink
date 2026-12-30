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

    def test_minimum_operations_keeps_paired_controls_and_alternating_order(self):
        from unittest.mock import Mock, call, patch
        main = runpy.run_path(str(Path(__file__).with_name("peer-connection-cost.py")))["main"]
        recorder = Mock()
        with patch.dict(main.__globals__, measure=recorder):
            main(["old", "new", "--repeats", "2", "--idle", "3", "--minimum-operations", "50000"])
            self.assertEqual(recorder.call_args_list, [
                call(binary, links, rounds, 3)
                for binary in ("old", "new", "new", "old")
                for links, rounds in [(1, 50000), (128, 500)]
            ])
            recorder.reset_mock()
            main(["old", "--repeats", "1", "--links", "3"])
            self.assertEqual(recorder.call_args_list, [call("old", 1, 10000, 12), call("old", 3, 3334, 12)])
            for args in (["0"], ["1", "--three-way"], ["1", "--capacity", "peer"]):
                with self.subTest(args=args), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                    main(["old", "--minimum-operations", *args])
                self.assertEqual(error.exception.code, 2)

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
