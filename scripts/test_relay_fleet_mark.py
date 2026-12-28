"""Synthetic fleet workers and a monotonic clock. No relay, Redis or real signals."""

import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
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
        self.assertLess(self.now, 150 * SECOND)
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

    def test_29_96_seconds_meets_the_30_second_mark(self):
        self.fleet.options = options("--ws", "1", "--t3", "1", "--restart", "kill",
                                     "--within", "30", "--restart-seconds", "45")
        self.on_sleep = lambda: self.replies(29_960_000_000)
        self.fleet.restart(self.held)
        report = self.fleet.report.call_args.kwargs
        self.assertTrue(report["passed"])
        self.assertEqual(report["answered_seconds"][100], 29.96)
        self.assertGreater(self.now, self.signals[-1][1] + 30 * SECOND)

    def test_observation_limit_allows_a_final_flush_but_no_extra_answer_time(self):
        self.fleet.options.restart_seconds = 1

        def flushed():
            if self.now <= self.signals[-1][1] + SECOND:
                self.on_sleep = flushed
            else:
                self.replies(SECOND)

        self.on_sleep = flushed
        self.fleet.restart(self.held)
        start = self.signals[-1][1]
        self.assertEqual(int((self.directory / "mark-until").read_text()), start + SECOND)
        self.assertGreater(self.now, start + SECOND)
        self.assertLessEqual(self.now, start + SECOND + script["POLL_NS"])
        self.assertTrue(self.fleet.report.call_args.kwargs["passed"])

    def test_a_fractional_nanosecond_limit_is_never_rounded_up(self):
        limit = "0.999999999999999999999999999999"
        self.fleet.options = options("--ws", "1", "--t3", "1", "--restart", "kill", "--within", limit)
        self.on_sleep = lambda: self.replies(SECOND)
        with self.assertRaisesRegex(SystemExit, "not every exit"):
            self.fleet.restart(self.held)
        self.assertEqual(self.fleet.report.call_args.kwargs["within_exact"], limit)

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
            self.assertFalse((self.directory / "mark-until").exists())
            self.fleet.report.assert_not_called()
        self.on_sleep = lambda: self.replies(SECOND - 1)
        self.fleet.restart(self.held)
        self.assertEqual([kind for kind, _ in self.signals], [signal.SIGKILL] * 3)
        self.assertEqual(int(cutoff.read_text()), self.signals[-1][1] + 50_000_000)
        self.assertEqual(int((self.directory / "mark-until").read_text()), self.signals[-1][1] + 2 * SECOND)
        self.assertTrue(self.fleet.report.call_args.kwargs["passed"])

    def configured_relays(self, fallback_on_exit=None):
        """Use the real start and restart paths with synthetic per-process log records."""
        fleet = self.fleet
        fleet.children.clear()
        del fleet.start_relay
        fleet.options.crashes = 3
        (self.directory / "relay.toml").write_text('redis_transport = "off"\n')
        (self.directory / "fleet.json").write_text('{"public_port": 1}')
        self.enterContext(patch.object(os, "sched_getaffinity", create=True, return_value={0}))
        self.enterContext(patch.dict(Fleet.start_relay.__globals__, listens=lambda _: True))
        events = []

        def append(line):
            with (fleet.logs / "relay.log").open("a") as log:
                log.write(line + "\n")

        def spawn(name, command, **kwargs):
            self.assertEqual(name, "relay")
            number = events.count("spawn")
            events.append("spawn")
            ack = "tunnel-relay: Redis transport in use: off fallbacks=0"
            append(ack)
            self.start_relay()

            def send(sig):
                self.signals.append((sig, self.now))
                events.append(sig)
                if sig == signal.SIGHUP:
                    append(ack)

            def wait(*, timeout=None):
                self.wait_for_exit()
                if number == fallback_on_exit:
                    append("tunnel-relay: 1 lane changes so far back to redis-rs, until SIGHUP or a restart")

            fleet.relay.send_signal.side_effect = send
            fleet.relay.wait.side_effect = wait
            return fleet.relay

        fleet.spawn = spawn
        fleet.start_relay()
        return events

    def test_every_restart_uses_the_configured_relay_lifecycle(self):
        events = self.configured_relays()
        for _ in range(2):
            self.fleet.restart(self.held, again=True)
        self.on_sleep = lambda: self.replies(SECOND)
        self.fleet.restart(self.held)
        self.assertTrue(self.fleet.report.call_args.kwargs["passed"])
        self.fleet.stop()
        lifetime = ["spawn"]
        if "TransportLog" in script:
            lifetime.append(signal.SIGHUP)
        self.assertEqual(events, (lifetime + [signal.SIGKILL]) * 3 + lifetime)

    @unittest.skipUnless("TransportLog" in script, "requires Redis transport log verification")
    def test_delayed_fallback_at_an_intermediate_crash_blocks_the_next_relay(self):
        events = self.configured_relays(fallback_on_exit=1)
        self.fleet.restart(self.held, again=True)
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.restart(self.held, again=True)
        self.assertEqual(events, ["spawn", signal.SIGHUP, signal.SIGKILL] * 2)
        self.assertFalse((self.directory / "mark-after").exists())
        self.fleet.report.assert_not_called()

    def test_two_answers_from_one_exit_cannot_cover_another_ready_exit(self):
        self.fleet.mark_files = {self.ws: ("ws", 0, 2)}
        ready = self.now + SECOND // 10
        self.ws.write_text(observation(0, ready) + observation(1, ready)
                           + observation(0, ready, ready + 1) + observation(0, ready, ready + 2))
        with self.assertRaisesRegex(SystemExit, "duplicate fleet answer"):
            self.fleet.restart({"ws": 2})
        self.fleet.report.assert_not_called()

    def test_answers_finishing_after_a_crash_on_old_sessions_do_not_count(self):
        began = self.now
        for path in (self.ws, self.t3):
            path.write_text(observation(0, began - 1) + observation(0, began - 1, began + SECOND // 10))
        with self.assertRaisesRegex(SystemExit, "stale fleet observation"):
            self.fleet.restart(self.held)
        self.fleet.report.assert_not_called()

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
        self.assertFalse((self.directory / "mark-until").exists())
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

    def test_t3_alone_cannot_supply_a_private_beside_caller(self):
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors), self.assertRaises(SystemExit):
            options("--t3", "1", "--calls", "1x0/256", "--beside", "2")
        self.assertIn("T3-only", errors.getvalue())

    def test_named_listener_is_passed_to_both_steps_and_plain_runs_never_arm_callers(self):
        (self.directory / "plan.json").write_text('{"redis_port": 1}')
        for extra in ((), ("--restart", "kill", "--within", "2", "--calls", "1x0/256", "--beside", "1")):
            with self.subTest(extra=extra):
                fleet = self.fleet
                fleet.options = options("--ws", "1", "--device-host", "device.test", *extra)
                fleet.run = Mock()
                fleet.spawn = Mock()
                fleet.until = Mock()
                fleet.prepare()
                files, catalog = (call.args for call in fleet.run.call_args_list)
                for command in (files, catalog):
                    self.assertEqual(command[command.index("--device-host") + 1], "device.test")
                self.assertEqual("--mark" in files, bool(extra))
                self.assertEqual("--beside" in files, bool(extra))


class BesideChecks(unittest.TestCase):
    """Real progress files and controlled process exits, without launching workers."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.now = 100 * SECOND
        self.enterContext(patch.dict(Fleet.call.__globals__, switch_time_ns=lambda: self.now))
        self.held = dict(ws=4, h2=1, h3=0, t3=1)
        self.args = ("--ws", "4", "--h2", "1", "--t3", "1", "--calls", "4x0/16",
                     "--callers", "3", "--call-seconds", "1", "--beside", "2")
        fleet = self.fleet = Fleet(options(*self.args), Path(temporary.name))
        fleet.spawn = self.spawn
        fleet.run = Mock(side_effect=AssertionError("ordinary caller used for --beside"))
        fleet.relay = Mock()
        fleet.children.append(fleet.relay)
        fleet.report = Mock()
        fleet.snapshot = lambda: {}
        fleet.compare = lambda *_: {}
        fleet.counts = lambda: {"losses": 0}
        self.jobs = []
        self.delay = 0
        self.stuck = None
        self.status = {}
        self.summaries = {}
        # Out of order, with just one intersection. Ordinary totals can also
        # include late successes that did not supply any progress record.
        self.spans = {
            "beside": [(1, 1_500_000_000, 1_600_000_000), (0, SECOND, 1_020_000_000)],
            "calls": [(2, 1_510_000_000, 1_580_000_000), (0, 1_040_000_000, 1_050_000_000),
                      (1, 1_250_000_000, 1_340_000_000)],
        }
        self.ended = {"beside": 1_650_000_000, "calls": 1_990_000_000}
        self.addCleanup(self.check_cleanup)

    def spawn(self, name, command, *, stdout):
        self.assertEqual(command[1], "call")
        flags = dict(zip(command[2::2], command[3::2], strict=True))
        self.assertEqual(flags["--switch-progress"], "true")
        self.assertGreater(flags["--callers"], 0)
        total = int(flags["--rate"]) * flags["--seconds"]
        start = self.now
        child = Mock(returncode=None)
        child.poll.side_effect = lambda: child.returncode

        def wait(*, timeout):
            self.assertGreaterEqual(timeout, 0)
            if child.kill.called:
                child.returncode = -signal.SIGKILL
                return child.returncode
            if name == self.stuck:
                raise subprocess.TimeoutExpired(name, timeout)
            self.now = max(self.now, start + self.ended[name])
            for index, sent, answered in self.spans[name]:
                stdout.write(f"call {index} {start + sent} {start + answered}\n".encode())
            summary = (json.dumps({"asked": total, "answered": total}) + "\n").encode()
            stdout.write(self.summaries.get(name, summary))
            child.returncode = self.status.get(name, 0)
            return child.returncode

        child.wait.side_effect = wait
        self.fleet.children.append(child)
        self.jobs.append((name, flags, stdout, child))
        if name == "beside":
            self.now += self.delay
        return child

    def check_cleanup(self):
        self.assertEqual(self.fleet.children, [self.fleet.relay])
        self.fleet.relay.kill.assert_not_called()
        for _, _, stream, child in self.jobs:
            self.assertTrue(stream.closed)
            self.assertIsNotNone(child.returncode)

    def reject(self, reason="overlapping successful"):
        with self.assertRaisesRegex(SystemExit, reason):
            self.fleet.call(self.held)
        self.fleet.report.assert_not_called()

    def test_beside_calls_private_exits_with_another_sign_in(self):
        self.fleet.call(self.held)
        self.assertEqual([name for name, *_ in self.jobs], ["beside", "calls"] * 2)
        for index, (name, flags, _, _) in enumerate(self.jobs):
            if name == "beside":
                self.assertEqual(flags["--other"], "true")
                self.assertNotIn("--t3", flags)
                self.assertEqual((flags["--ws"], flags["--callers"]), (4, 32))
            else:
                self.assertNotIn("--other", flags)
                self.assertEqual((flags["--ws"], flags["--t3"], flags["--callers"]),
                                 (4 if index == 1 else 2, 1, 3))
        reports = self.fleet.report.call_args_list
        self.assertEqual([r.kwargs["spread"] for r in reports], ["many", "few"])
        for result in reports:
            self.assertEqual(result.kwargs["beside"]["answered"], 2)
            self.assertEqual(result.kwargs["answered"], 4)
            self.assertEqual(result.kwargs["beside_overlap"], {
                "primary": dict(call=2, start_ns=1_510_000_000, answer_ns=1_580_000_000),
                "beside": dict(call=1, start_ns=1_500_000_000, answer_ns=1_600_000_000),
                "overlap_ns": 70_000_000,
            })

    def test_no_beside_keeps_the_single_summary_path(self):
        self.fleet.options.beside = 0
        self.fleet.run = Mock(return_value='{"asked":4,"answered":4}')
        self.fleet.call(self.held)
        self.assertFalse(self.jobs)
        self.assertEqual(self.fleet.run.call_count, 2)
        for command in self.fleet.run.call_args_list:
            self.assertNotIn("--switch-progress", command.args)
        for result in self.fleet.report.call_args_list:
            self.assertNotIn("beside", result.kwargs)
            self.assertNotIn("beside_overlap", result.kwargs)

    def test_nonpositive_callers_durations_and_rates_cannot_start_either_side(self):
        for flag, value in (("--callers", "0"), ("--callers", "-1"), ("--call-seconds", "0"),
                            ("--few", "0"), ("--beside", "-1"), ("--calls", ","),
                            ("--calls", "0x0/16"), ("--calls", "4x0/16,0x0/16")):
            with self.subTest(flag=flag, value=value), contextlib.redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit):
                    options(*self.args, flag, value)
        self.fleet.options.callers = 0
        self.reject("--callers")
        self.assertFalse(self.jobs)

    def test_a_step_without_private_exits_cannot_silently_skip_the_second_caller(self):
        self.held.update(ws=0, h2=0)
        self.reject("private exits")
        self.assertFalse(self.jobs)

    def test_delayed_primary_startup_cannot_use_an_already_finished_secondary(self):
        self.delay = 2 * SECOND
        self.reject()

    def test_early_secondary_completion_cannot_pass_on_two_successful_totals(self):
        self.spans["beside"] = [(0, SECOND, SECOND + 1), (1, SECOND + 2, SECOND + 3)]
        self.ended["beside"] = SECOND + 4
        self.reject()

    def test_intersecting_first_to_last_ranges_can_hide_a_gap_between_requests(self):
        self.spans["calls"] = self.spans["calls"][1:]
        self.reject()

    def test_touching_endpoints_do_not_count(self):
        self.spans["calls"] = [(0, 1_020_000_000, 1_500_000_000)]
        self.reject()

    def test_one_nanosecond_and_equal_call_indices_across_processes_are_valid(self):
        self.delay = 20_000_000
        self.spans["beside"] = [(0, SECOND, 1_020_000_001)]
        self.spans["calls"] = [(0, SECOND, 1_040_000_000)]
        self.fleet.call(self.held)
        for result in self.fleet.report.call_args_list:
            proof = result.kwargs["beside_overlap"]
            self.assertEqual(proof["overlap_ns"], 1)
            self.assertEqual(proof["primary"]["start_ns"], 1_020_000_000)

    def test_no_progress_on_either_side_cannot_pass_on_a_complete_summary(self):
        for role in ("beside", "calls"):
            with self.subTest(role=role), patch.dict(self.spans, {role: []}):
                self.reject()

    def test_each_spread_needs_its_own_evidence(self):
        def remove_evidence(*args, **kwargs):
            self.spans["calls"].clear()

        self.fleet.report.side_effect = remove_evidence
        with self.assertRaisesRegex(SystemExit, "overlapping successful"):
            self.fleet.call(self.held)
        self.fleet.report.assert_called_once()
        self.assertEqual(self.fleet.report.call_args.kwargs["spread"], "many")

    def test_reading_both_summaries_does_not_stretch_the_cpu_sample(self):
        traffic = script["SwitchTraffic"]
        finish = traffic.finish

        def slow_read(reader, windows):
            self.now += 3 * SECOND
            return finish(reader, windows)

        self.fleet.options.calls = "4x0/16,5x128/256"
        self.fleet.snapshot = lambda: self.now
        self.fleet.compare = lambda before, after: dict(sample_ns=after - before)
        with patch.object(traffic, "finish", slow_read):
            self.fleet.call(self.held)
        reports = [r.kwargs for r in self.fleet.report.call_args_list]
        self.assertEqual([r["asked"] for r in reports], [4, 4, 5, 5])
        self.assertEqual([r["sample_ns"] for r in reports], [self.ended["calls"]] * 4)

    def test_both_summaries_must_match_the_progress_and_configured_offers(self):
        for role in ("beside", "calls"):
            for invalid in (b"", b"{}\n", b'{"asked":2,"answered":1}\n', b'{"asked":4,"answered":4}',
                            b'{"asked":2,"answered":2}\n{}\n', b'{"asked":4,"answered":0}\n'):
                with self.subTest(role=role, invalid=invalid), patch.dict(self.summaries, {role: invalid}):
                    self.reject("evidence failed")

    def test_invalid_or_duplicate_progress_fails_even_with_a_real_intersection(self):
        for role in ("beside", "calls"):
            for bad in [(0, SECOND, SECOND + 1), (8, SECOND, SECOND + 1), (3, -1, SECOND),
                        (3, SECOND, SECOND), (3, SECOND + 1, SECOND)]:
                with self.subTest(role=role, bad=bad), patch.dict(self.spans, {role: self.spans[role] + [bad]}):
                    self.reject("invalid switch call evidence")

    def test_a_buffered_record_cannot_postdate_its_own_worker(self):
        self.ended["beside"] = 1_550_000_000
        self.reject("observation window")

    def test_the_drain_budget_cannot_supply_an_overlap(self):
        for end in (12 * SECOND, 13 * SECOND):
            with self.subTest(end=end):
                for name in self.spans:
                    self.spans[name] = [(0, end - 1, end)]
                    self.ended[name] = 14 * SECOND
                self.reject("observation window")

    def test_both_workers_can_finish_draining_at_the_shared_deadline(self):
        self.ended = dict.fromkeys(self.ended, 42 * SECOND)
        self.fleet.call(self.held)
        self.assertEqual(self.fleet.report.call_count, 2)
        self.assertEqual([job.wait.call_args.kwargs["timeout"] for *_, job in self.jobs], [42, 0, 42, 0])

    def test_the_two_processes_share_a_single_deadline_even_on_a_clean_exit(self):
        self.ended["beside"] = 41 * SECOND
        self.ended["calls"] = 42 * SECOND + 1
        self.reject("Timeout")
        self.assertEqual(self.jobs[1][3].wait.call_args.kwargs["timeout"], 1)

    def test_timeout_on_either_caller_reaps_all_remaining_workers(self):
        for role in ("beside", "calls"):
            with self.subTest(role=role):
                self.stuck = role
                self.reject("Timeout")
                for name, _, _, child in self.jobs[-2:]:
                    self.assertEqual(child.kill.called, name == role or role == "beside")
                    self.assertLessEqual(child.wait.call_args.kwargs["timeout"], 42)

    def test_a_failed_worker_cannot_supply_evidence(self):
        for name, role in (("beside", "secondary"), ("calls", "primary")):
            with self.subTest(role=role), patch.dict(self.status, {name: 1}):
                self.reject(f"{role} caller failed with status 1")

    def test_failure_starting_the_primary_reaps_the_secondary(self):
        def fail_second(name, command, *, stdout):
            if name == "calls":
                raise OSError("synthetic launch failure")
            return self.spawn(name, command, stdout=stdout)

        self.fleet.spawn = fail_second
        with self.assertRaisesRegex(OSError, "synthetic launch failure"):
            self.fleet.call(self.held)
        self.fleet.report.assert_not_called()
        self.jobs[0][3].kill.assert_called_once()


if __name__ == "__main__":
    unittest.main()
