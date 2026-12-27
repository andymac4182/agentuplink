"""Exercise the path fixture without namespaces, privileges or network access."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
from io import StringIO
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


spec = spec_from_file_location("path_bench", Path(__file__).with_name("path-bench.py"))
bench = module_from_spec(spec)
spec.loader.exec_module(bench)


class PathBenchTests(unittest.TestCase):
    def test_startup_fails_promptly_and_reaps_a_stuck_simulator(self):
        options = SimpleNamespace(link="1:0.02", rate=400, buffer_ms=20)
        for code, error in [(45, RuntimeError), (None, TimeoutError)]:
            link = Mock(returncode=code)
            link.poll.return_value = code
            with (self.subTest(code=code), tempfile.TemporaryDirectory() as directory,
                  patch.object(bench, "run") as compile_link,
                  patch.object(bench.subprocess, "Popen", return_value=link),
                  patch.object(bench.time, "monotonic", side_effect=[0, 16])):
                with self.assertRaises(error):
                    bench.start_link(options, Path(directory), "demo")
                self.assertEqual(compile_link.call_args.args[4].name, "path-link.c")
                self.assertEqual(link.kill.call_count, int(code is None))
                link.wait.assert_called_once()

    def test_failed_setup_leaves_preexisting_namespaces_alone(self):
        owned = []
        host = Mock(side_effect=[None, None, FileExistsError()])
        bench.create_space(host, "one", owned)
        with self.assertRaises(FileExistsError):
            bench.create_space(host, "existing", owned)
        self.assertEqual(owned, [(host, "one")])

    def test_steps_are_validated_before_setup(self):
        for value in ["1:2", "1:2:3:typo", "1:nan:0", "1:2:101", "-1:2:0", "2:3:4,1:3:4"]:
            with self.subTest(value=value), self.assertRaises(argparse.ArgumentTypeError):
                bench.steps(value)

    def test_a_partial_or_failed_schedule_cannot_pass(self):
        lines = ['{"event":"mix","seconds":3}', '{"event":"mixed"}']
        link = SimpleNamespace(stdin=StringIO())
        options = SimpleNamespace(link="0.5:0", steps=bench.steps("3:2:0"))
        with self.assertRaises(ValueError):
            list(bench.reports(lines, link, options))
        options.steps = bench.steps("2:2:0")
        with self.assertRaisesRegex(RuntimeError, "before all link changes"):
            list(bench.reports(lines, link, options))
        self.assertEqual(link.stdin.getvalue(), "")
        with patch.object(bench, "change", side_effect=BrokenPipeError()):
            with self.assertRaises(BrokenPipeError):
                list(bench.reports(lines, link, options))

    def test_each_mix_restores_the_baseline(self):
        link = SimpleNamespace(stdin=StringIO())
        options = SimpleNamespace(link="0.5:0", steps=bench.steps("0:40:0.01:noudp"))
        done = threading.Event()
        configure = bench.configure

        def track(*args):
            configure(*args)
            done.set()

        def lines():
            for _ in range(2):
                done.clear()
                yield '{"event":"mix","seconds":1}'
                self.assertTrue(done.wait(5))
                yield '{"event":"mixed"}'

        with patch.object(bench, "configure", side_effect=track):
            self.assertEqual(len(list(bench.reports(lines(), link, options))), 4)
        self.assertEqual(link.stdin.getvalue(), "20000 100 1\n250 0 0\n" * 2)


if __name__ == "__main__":
    unittest.main()
