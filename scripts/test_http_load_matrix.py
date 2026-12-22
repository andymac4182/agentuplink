"""Check the local transport matrix without starting a relay."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = spec_from_file_location("matrix", Path(__file__).with_name("http-load-matrix.py"))
matrix = module_from_spec(SPEC)
SPEC.loader.exec_module(matrix)


class MatrixTests(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name in matrix.BINARIES:
            (self.root / name).write_bytes(name.encode())
        self.out = self.root / "results"

    def test_changed_binary_stops_the_comparison_before_publishing_results(self):
        original = matrix.fixture_manifest(self.root)
        self.assertIn("  deploy/aws/local_demo.py\n", original)
        self.assertIn("  scripts/http_load_udp.py\n", original)
        self.assertNotIn(str(self.root), original)
        (self.root / "relay.toml").write_bytes(b"synthetic configuration")
        self.assertEqual(original, matrix.fixture_manifest(self.root))

        def rebuild(*args, **kwargs):
            (self.root / "tunnel-relay").write_bytes(b"new build")
            return CompletedProcess([], 0)

        with patch.object(matrix.subprocess, "run", side_effect=rebuild) as run:
            self.assertEqual(matrix.measure(self.out, self.root, 1), 2)
            run.assert_called_once()
        self.assertEqual((self.out / "fixture.sha256").read_text(), original)
        self.assertFalse((self.out / "comparison.md").exists())

    def test_rotation_is_balanced_and_arguments_match_within_each_workload(self):
        with patch.object(matrix.subprocess, "run", return_value=CompletedProcess([], 0)) as run, \
                patch.object(matrix.reports, "compare", return_value="checked") as compare:
            self.assertEqual(matrix.measure(self.out, self.root, 3), 0)
        self.assertEqual(run.call_count, 36)
        self.assertEqual(compare.call_count, 4)
        commands = [item.args[0] for item in run.call_args_list]
        for i, case in enumerate(("loopback", "distant", "post", "bulk")):
            trials = commands[i * 9:(i + 1) * 9]
            modes = []
            paths = []
            for args in trials:
                self.assertEqual(args[4], "local")
                self.assertNotIn("--bundle", args)
                self.assertEqual(args[args.index("--selector") + 1], "a")
                self.assertEqual(args[args.index("--connection") + 1], "h2")
                self.assertEqual(args[args.index("--bin-dir") + 1], str(self.root))
                modes.append(args[args.index("--tunnel-transport") + 1])
                paths.append(Path(args[args.index("--out") + 1]) / "report.json")
                self.assertEqual(tuple(args[args.index("--tunnel-transport") + 2:]), matrix.CASES[case])
            self.assertEqual(len(set(paths)), 9)
            self.assertEqual(compare.call_args_list[i].args[0], paths)
            for position in range(3):
                self.assertCountEqual(modes[position::3], matrix.reports.TRANSPORTS)
        self.assertEqual((self.out / "comparison.md").read_text().count("checked"), 4)

    def test_a_rate_miss_keeps_the_comparison_and_failing_exit_code(self):
        results = [CompletedProcess([], code) for code in [1] + [0] * 11]
        with patch.object(matrix.subprocess, "run", side_effect=results), \
                patch.object(matrix.reports, "compare", return_value="checked") as compare:
            self.assertEqual(matrix.measure(self.out, self.root, 1), 1)
            self.assertEqual(compare.call_count, 4)

    def test_invalid_evidence_is_never_published_as_a_measurement(self):
        with patch.object(matrix.subprocess, "run", return_value=CompletedProcess([], 0)), \
                patch.object(matrix.reports, "compare", side_effect=ValueError("untrusted")):
            self.assertEqual(matrix.measure(self.out, self.root, 1), 2)
        summary = (self.out / "comparison.md").read_text()
        self.assertNotIn("untrusted", summary)
        self.assertEqual(summary.count("failed the comparison checks"), 4)

    def test_setup_failure_stops_and_previous_evidence_is_never_overwritten(self):
        with patch.object(matrix.subprocess, "run", return_value=CompletedProcess([], 2)) as run:
            self.assertEqual(matrix.measure(self.out, self.root, 1), 2)
            with self.assertRaises(FileExistsError):
                matrix.measure(self.out, self.root, 1)
            run.assert_called_once()
        self.assertFalse((self.out / "comparison.md").exists())


if __name__ == "__main__":
    unittest.main()
