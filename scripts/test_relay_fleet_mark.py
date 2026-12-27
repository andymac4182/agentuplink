"""Synthetic fleet workers and a monotonic clock. No relay, Redis or real signals."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import signal
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

script = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))
Fleet = script["Fleet"]
RestartMark = script["RestartMark"]
SECOND = 1_000_000_000


def options(*args):
    with patch.object(sys, "argv", ["relay-fleet.py", *args]):
        return script["arguments"]()


def observation(index, ready, answer=None):
    return json.dumps({"exit": index, "ready_ns": ready, "answered_ns": answer}) + "\n"


class RestartChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.now = 100 * SECOND
        self.on_sleep = None
        clock = SimpleNamespace(monotonic=lambda: self.now / SECOND, sleep=self.advance)
        self.enterContext(patch.dict(Fleet.restart.__globals__, time=clock, clock_ns=lambda: self.now))
        self.held = {"ws": 1, "h2": 0, "h3": 0, "t3": 1}
        self.fleet = Fleet(options("--ws", "1", "--t3", "1", "--restart", "kill",
                                   "--within", "1", "--restart-seconds", "2"), self.directory)
        self.ws, self.t3 = self.directory / "ws", self.directory / "t3"
        self.ws.touch()
        self.t3.touch()
        self.fleet.mark_files = {self.ws: ("ws", 0, 1), self.t3: ("t3", 0, 1)}
        self.fleet.report = Mock()
        self.fleet.compare = lambda *_: {}
        self.fleet.snapshot = lambda: {}
        # A stale sample and repeated sessions can easily exceed the target.
        self.fleet.counts = lambda: {"ready": 2, "connects": self.now, "answered": self.now, "losses": 0}
        self.signals = []
        self.fleet.start_relay = self.start_relay
        self.start_relay()

    def start_relay(self):
        relay = self.fleet.relay = Mock()
        self.fleet.children.append(relay)
        relay.poll.return_value = None
        relay.send_signal.side_effect = lambda sig: self.signals.append((sig, self.now))
        relay.wait.side_effect = self.wait_for_exit
        self.now += 100_000_000

    def wait_for_exit(self):
        self.now += 50_000_000
        self.fleet.relay.returncode = -self.signals[-1][0]

    def advance(self, seconds):
        self.now += round(seconds * SECOND)
        self.assertLess(self.now, 120 * SECOND)
        if self.on_sleep:
            callback, self.on_sleep = self.on_sleep, None
            callback()

    def replies(self, last):
        """Respond after the first poll even if the final answer was exactly on the deadline."""
        self.assertTrue((self.directory / "mark-after").exists())
        start = self.signals[-1][1]
        if self.now < start + last:
            self.on_sleep = lambda: self.replies(last)
            return
        ready = start + SECOND // 4
        self.ws.write_text(observation(0, ready) + observation(0, ready, ready + 5))
        self.t3.write_text(observation(0, ready) + observation(0, ready, start + last))

    def test_exact_mark_passes_even_if_the_report_is_read_later(self):
        self.on_sleep = lambda: self.replies(SECOND)
        self.fleet.restart(self.held)
        report = self.fleet.report.call_args.kwargs
        self.assertTrue(report["passed"])
        self.assertEqual(report["back_seconds"][100], 0.25)
        self.assertEqual(report["answered_seconds"][100], 1)
        self.assertGreater(self.now, self.signals[-1][1] + SECOND)

    def test_one_nanosecond_over_the_mark_fails_before_rounding(self):
        self.on_sleep = lambda: self.replies(SECOND + 1)
        with self.assertRaisesRegex(SystemExit, "not every exit"):
            self.fleet.restart(self.held)
        report = self.fleet.report.call_args.kwargs
        self.assertEqual(report["answered"], 2)
        self.assertFalse(report["passed"])
        self.assertGreater(report["answered_seconds"][100], 1)

    def test_graceful_stop_counts_time_spent_shutting_down(self):
        self.fleet.options.restart = "stop"

        def drain():
            self.now += 900_000_000
            self.fleet.relay.returncode = 0

        self.fleet.relay.wait.side_effect = drain

        def reply():
            start = self.signals[-1][1]
            ready = start + SECOND
            for path in (self.t3, self.ws):
                path.write_text(observation(0, ready) + observation(0, ready, ready + 1))

        self.on_sleep = reply
        with self.assertRaisesRegex(SystemExit, "not every exit"):
            self.fleet.restart(self.held)
        self.assertEqual(self.signals[0][0], signal.SIGTERM)
        self.assertEqual(self.fleet.report.call_args.kwargs["ended"], 0.9)

    def test_all_ready_and_a_high_cumulative_count_do_not_pass(self):
        start = self.now
        ready = start + SECOND // 10
        self.ws.write_text(observation(0, ready) + observation(0, ready, ready + 1))
        self.t3.write_text(observation(0, ready))
        with self.assertRaisesRegex(SystemExit, "not every exit"):
            self.fleet.restart(self.held)
        report = self.fleet.report.call_args.kwargs
        self.assertIn(100, report["back_seconds"])
        self.assertEqual(set(report["answered_seconds"]), {50})
        self.assertEqual(report["answered"], 1)

    def test_final_restart_alone_publishes_a_cutoff(self):
        self.fleet.options.crashes = 3
        cutoff = self.directory / "mark-after"
        for _ in range(2):
            self.fleet.restart(self.held, again=True)
            self.assertFalse(cutoff.exists())
            self.fleet.report.assert_not_called()
        self.on_sleep = lambda: self.replies(SECOND - 1)
        self.fleet.restart(self.held)
        self.assertEqual([kind for kind, _ in self.signals], [signal.SIGKILL] * 3)
        self.assertEqual(int(cutoff.read_text()), self.signals[-1][1] + 50_000_000)
        self.assertTrue(self.fleet.report.call_args.kwargs["passed"])

    def test_the_measured_relay_must_actually_be_killed(self):
        self.fleet.relay.poll.return_value = 1
        with self.assertRaisesRegex(SystemExit, "before the restart signal"):
            self.fleet.restart(self.held)
        self.assertFalse(self.signals)
        self.fleet.relay.poll.return_value = None
        self.fleet.relay.wait.side_effect = None
        self.fleet.relay.returncode = 0
        with self.assertRaisesRegex(SystemExit, "kill signal"):
            self.fleet.restart(self.held)
        self.assertFalse((self.directory / "mark-after").exists())

    def test_missing_producer_or_dead_exit_stops_the_check(self):
        self.ws.unlink()
        with self.assertRaisesRegex(SystemExit, "missing fleet answer log"):
            self.fleet.restart(self.held)
        self.fleet.exits.append((Mock(**{"poll.return_value": 1}), "ws", self.ws))
        with self.assertRaisesRegex(SystemExit, "fleet process ended"):
            self.fleet.measure_answers(self.held, 1, 2, {}, 0.5)

    def test_plain_restart_preserves_the_connection_check_and_old_output(self):
        self.fleet.options.within = None
        self.fleet.options.restart = "stop"
        self.fleet.restart(self.held)
        self.assertEqual(self.signals[0][0], signal.SIGTERM)
        self.assertFalse((self.directory / "mark-after").exists())
        report = self.fleet.report.call_args.kwargs
        self.assertIn(100, report["back_seconds"])
        self.assertNotIn("answered_seconds", report)

    def test_duplicate_stale_unordered_and_wrong_process_evidence_are_rejected(self):
        ready = observation(1, 20)
        answer = observation(1, 20, 30)
        for case in (ready + answer * 2, ready * 2, answer, observation(1, 10),
                     observation(0, 20), observation(2, 20), observation(True, 20),
                     ready + observation(1, 20, 19), ready + observation(1, 20, True),
                     ready + observation(1, 20, self.now + 1), "broken\n", "0" * 256):
            with self.subTest(case=case), self.assertRaises(SystemExit):
                self.ws.write_text(case)
                RestartMark({"ws": 2}, {self.ws: ("ws", 1, 1)}, 1, 10).read()

    def test_incomplete_record_does_not_count_and_truncation_is_fatal(self):
        mark = RestartMark({"ws": 1}, {self.ws: ("ws", 0, 1)}, 1, 10)
        self.ws.write_text(observation(0, 20) + observation(0, 20, 31).rstrip())
        mark.read()
        self.assertFalse(mark.passed(1))
        with self.ws.open("a") as data:
            data.write("\n")
        mark.read()
        self.assertTrue(mark.passed(1))
        self.ws.write_text("")
        with self.assertRaisesRegex(SystemExit, "truncated"):
            mark.read()

    def test_no_mark_can_silently_skip_the_crash_or_part_of_the_fleet(self):
        base = ("--ws", "1", "--restart", "kill", "--within", "1")
        for more in (("--restart", "none"), ("--drop",), ("--within", "nan"), ("--within", "inf"),
                     ("--within", "0"), ("--crashes", "0"), ("--crash-seconds", "-1"), ("--ws", "0"),
                     ("--steps", "0.5"), ("--restart-seconds", "0"), ("--per-process", "0")):
            with self.subTest(more=more), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options(*base, *more)

    def test_legacy_counts_and_existing_options_still_work(self):
        old = options("--device-host", "device.test", "--faults", "redis-transport:maintenance")
        self.assertEqual(old.device_host, "device.test")
        self.assertEqual(old.faults, "redis-transport:maintenance")
        self.assertIsNone(old.within)
        self.assertEqual((old.crashes, old.beside), (1, 0))
        legacy = {"ready": 2, "connects": 3, "losses": 1, "ended": 0}
        self.ws.write_text(json.dumps(legacy) + "\n")
        self.fleet.exits = [(Mock(), "ws", self.ws)]
        self.assertEqual(Fleet.counts(self.fleet), {**legacy, "ws": 2})
        self.ws.write_text(json.dumps({**legacy, "answered": 1, "attempts": 3}) + "\n")
        self.assertEqual(Fleet.counts(self.fleet), {**legacy, "ws": 2, "answered": 1, "attempts": 3})
        self.fleet.options = old
        self.assertEqual(Fleet.counts(self.fleet), {**legacy, "ws": 2})
        del legacy["connects"]
        self.ws.write_text(json.dumps(legacy) + "\n")
        with self.assertRaises(KeyError):
            Fleet.counts(self.fleet)

    def test_step_and_process_ranges_produce_one_answer_for_each_named_exit(self):
        fleet = self.fleet
        fleet.options.per_process = 2
        fleet.counts = lambda: {"ready": 6}
        ranges = []

        def spawn(name, command, stdout, **kwargs):
            stdout.close()
            flags = dict(zip(command[2::2], command[3::2], strict=True))
            if fleet.options.within:
                kind, start, count = flags["--kind"], flags["--from"], flags["--count"]
                self.assertEqual(fleet.mark_files[flags["--mark"]], (kind, start, count))
                self.assertEqual(flags["--last"].parent, fleet.logs)
                ranges.append((kind, start, count))
                with flags["--mark"].open("x") as records:
                    for index in range(start, start + count):
                        records.write(observation(index, 20) + observation(index, 20, 25 + index))
            else:
                self.assertNotIn("--mark", flags)
                self.assertNotIn("--last", flags)
            return Mock()

        fleet.spawn = spawn
        empty = dict.fromkeys(self.held, 0)
        whole = {**self.held, "ws": 5}
        fleet.grow(self.held, empty)
        fleet.grow(whole, self.held)
        self.assertEqual(ranges, [("ws", 0, 1), ("t3", 0, 1), ("ws", 1, 2), ("ws", 3, 2)])
        mark = RestartMark(whole, fleet.mark_files, 1, 10)
        mark.read()
        mark.read()  # Polling the same files again never adds answers.
        self.assertTrue(mark.passed(1))
        self.assertEqual(mark.times(mark.answers), {50: 25e-9, 90: 28e-9, 99: 28e-9, 100: 28e-9})
        fleet.options.within = None
        fleet.grow(self.held, empty)

    def test_beside_calls_private_exits_with_another_sign_in(self):
        fleet = self.fleet
        fleet.options = options("--ws", "1", "--t3", "1", "--calls", "4x0/16", "--beside", "2")
        fleet.run = Mock(return_value='{"answered":4}')

        def spawn(name, command, **kwargs):
            self.assertEqual(name, "beside")
            self.assertNotIn("--t3", command)
            self.assertEqual(command[command.index("--other") + 1], "true")
            child = Mock(returncode=0)
            child.communicate.return_value = (b'{"answered":2}', None)
            fleet.children.append(child)
            return child

        fleet.spawn = spawn
        fleet.call(self.held)
        self.assertEqual(fleet.report.call_count, 2)
        for result in fleet.report.call_args_list:
            self.assertEqual(result.kwargs["beside"]["answered"], 2)
            self.assertEqual(result.kwargs["answered"], 4)
        self.assertEqual(fleet.children, [fleet.relay])


if __name__ == "__main__":
    unittest.main()
