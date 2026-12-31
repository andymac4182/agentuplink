"""Check matched comparisons without processes or Darwin counters."""

import contextlib
import csv
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("compare", Path(__file__).with_name("compare_auth_resources.py"))
compare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compare)


class ResourceComparison(unittest.TestCase):
    def setUp(self):
        self.builds = ("base", "joint")
        self.case = (32, 16384, 256)
        self.rows = []
        for pair, (relay, exit_node) in enumerate([(10, 90), (90, 10), (20, 20)], 1):
            for build, factor in zip(self.builds, (5, 1)):
                row = dict(build=build, pair=pair, streams=32, size=16384, count=8192, workers="1")
                for metric in compare.METRICS:
                    row["relay_" + metric] = factor * relay
                    row["exit_" + metric] = factor * exit_node
                self.rows.append(row)

    def read(self, rows):
        return compare.read_runs(rows, self.builds, 3, "1", [self.case])

    def test_sum_before_median_and_normalize_only_events(self):
        results = list(compare.compare(self.read(self.rows[::-1]), self.builds, 3, self.case))
        self.assertEqual(results[0], ("instructions", 500 / 8192, 100 / 8192, 5, 3, .5))
        self.assertEqual(results[2], ("open_heap_bytes", 500, 100, 5, 3, .5))

    def test_missing_pair_or_duplicate(self):
        for rows in (self.rows[:-1], self.rows[:-2], self.rows + self.rows[:1]):
            with self.assertRaises(ValueError):
                self.read(rows)

    def test_wrong_workload_or_invalid_sample(self):
        for field, value in (("workers", "default"), ("size", 1024), ("count", 8191),
                             ("streams", 64), ("relay_instructions", "nan"),
                             ("exit_open_heap_bytes", 0), ("relay_switches", -1)):
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.read([dict(self.rows[0], **{field: value}), *self.rows[1:]])

    def test_one_process_can_stay_on_cpu(self):
        self.rows[0]["relay_switches"] = 0
        self.read(self.rows)

    def run_report(self, rows, *extra):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "samples.csv"
            with path.open("w", newline="") as dest:
                writer = csv.DictWriter(dest, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            report = io.StringIO()
            with contextlib.redirect_stdout(report):
                code = compare.main([str(path), *self.builds, "--workers", "1",
                                     "--pairs", "3", "--case", *map(str, self.case), *extra])
            return code, report.getvalue()

    def test_ratio_is_optional_and_checks_each_case_before_rounding(self):
        target = ("--require-ratio", "5")
        self.assertEqual(self.run_report(self.rows, *target)[0], 0)
        second = [dict(row, size=1024) for row in self.rows]
        for row in self.rows:
            if row["build"] == "joint":
                row["relay_switches"] += .001
        self.assertEqual(self.run_report(self.rows)[0], 0)
        code, report = self.run_report(self.rows + second, *target, "--case", "32", "1024", "256")
        self.assertEqual(code, 1)
        self.assertEqual(report.count("pass"), 7)
        self.assertIn("<0.01%", report)

    def test_invalid_ratio(self):
        for target in ("nan", "inf", "0.5"):
            with self.subTest(target=target), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    self.run_report(self.rows, "--require-ratio", target)
                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
