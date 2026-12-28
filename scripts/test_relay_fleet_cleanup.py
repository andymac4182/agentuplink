"""Fleet driver lifecycle with simulated processes, signals and deadlines."""

import io
from pathlib import Path
import runpy
import signal
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


driver = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))
Fleet = driver["Fleet"]
managed_fleet = driver["managed_fleet"]
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)


class FleetCleanup(unittest.TestCase):
    def setUp(self):
        self.now = 100
        self.options = SimpleNamespace(strict_idle=True, log=None, program="worker")
        self.original = {kind: object() for kind in SIGNALS}
        self.handlers = self.original.copy()
        self.processes = []
        self.events = []
        self.interrupt = lambda action, index: None
        root = self.enterContext(tempfile.TemporaryDirectory())
        self.enterContext(patch.dict(
            Fleet.spawn.__globals__,
            time=SimpleNamespace(monotonic=lambda: self.now),
            switch_time_ns=lambda: self.now * driver["SECOND_NS"],
            tempfile=SimpleNamespace(mkdtemp=lambda prefix: tempfile.mkdtemp(prefix=prefix, dir=root),
                                     TemporaryFile=tempfile.TemporaryFile,
                                     NamedTemporaryFile=tempfile.NamedTemporaryFile),
            signal=SimpleNamespace(signal=self.install, **{kind.name: kind for kind in SIGNALS}),
            subprocess=SimpleNamespace(Popen=self.popen, PIPE=subprocess.PIPE,
                                       TimeoutExpired=subprocess.TimeoutExpired,
                                       CompletedProcess=subprocess.CompletedProcess),
        ))

    def install(self, kind, handler):
        old = self.handlers[kind]
        self.handlers[kind] = handler
        return old

    def send(self, kind):
        self.handlers[kind](kind, None)

    def popen(self, command, **options):
        index = len(self.processes)
        child = Mock(args=command, returncode=None, stdout=None, stderr=None, stalled=False)
        self.processes.append(child)

        def event(action):
            self.events.append((action, index))
            self.interrupt(action, index)

        def poll():
            event("poll")
            return child.returncode

        def kill():
            event("kill")
            if not child.stalled:
                child.returncode = -signal.SIGKILL

        def wait(*, timeout):
            event("wait")
            if child.returncode is None:
                self.now += timeout
                raise subprocess.TimeoutExpired(command, timeout)
            return child.returncode

        def communicate():
            event("communicate")
            child.returncode = 0
            child.stdout.close()
            child.stderr.close()
            return "done", ""

        if options.get("stdout") == subprocess.PIPE:
            child.stdout = io.StringIO()
            child.stderr = io.StringIO()
        child.poll.side_effect = poll
        child.kill.side_effect = kill
        child.wait.side_effect = wait
        child.communicate.side_effect = communicate
        event("spawn")
        return child

    def assert_clean(self, fleet):
        self.assertEqual(self.handlers, self.original)
        self.assertEqual(fleet.children, [])
        self.assertFalse(fleet.directory.exists())
        for child in self.processes:
            self.assertIsNotNone(child.returncode)
            self.assertTrue(child.wait.called or child.communicate.called)

    def test_signal_inside_popen_is_deferred_through_registration(self):
        for kind in SIGNALS:
            for capture in (False, True):
                with self.subTest(kind=kind, capture=capture):
                    def cancel(action, index):
                        if action == "spawn":
                            self.send(kind)
                            self.send(signal.SIGTERM)

                    self.interrupt = cancel
                    with self.assertRaises(SystemExit) as failure, managed_fleet(self.options) as fleet:
                        if capture:
                            fleet.run("prepare")
                        else:
                            fleet.spawn("generator", ["worker"])
                        self.fail("interrupted launch returned normally")
                    self.assertEqual(failure.exception.code, 128 + kind)
                    self.assert_clean(fleet)
                    self.processes[-1].kill.assert_called_once()
                    self.processes[-1].wait.assert_called_once()

    def test_exception_on_either_side_of_registration_reaps_once(self):
        for inserted in (True, False):
            class InterruptedList(list):
                def append(self, child):
                    if inserted:
                        super().append(child)
                    raise KeyboardInterrupt

            with self.subTest(inserted=inserted):
                with self.assertRaises(KeyboardInterrupt), managed_fleet(self.options) as fleet:
                    fleet.children = InterruptedList()
                    fleet.spawn("generator", ["worker"])
                self.assert_clean(fleet)
                self.processes[-1].kill.assert_called_once()
                self.processes[-1].wait.assert_called_once()

    def test_cancel_during_capture_closes_pipes_and_skips_transport_proof(self):
        def cancel(action, index):
            if action == "communicate":
                self.send(signal.SIGINT)

        self.interrupt = cancel
        with self.assertRaises(SystemExit), managed_fleet(self.options) as fleet:
            fleet.transport = Mock()
            fleet.run("prepare")
        self.assert_clean(fleet)
        self.assertTrue(self.processes[0].stdout.closed and self.processes[0].stderr.closed)
        fleet.transport.verify.assert_not_called()

    def check_stalled_callers(self, *args, cancel_at, callers):
        with patch.object(sys, "argv", ["relay-fleet.py", "--ws", "1", *args]):
            options = driver["arguments"]()

        def interrupt(action, index):
            if action == "spawn":
                self.processes[index].stalled = True
            elif action == cancel_at:
                # Interrupt the first live wait or progress poll. Record only
                # shutdown events from here, including any local caller waits.
                self.interrupt = lambda *_: None
                self.events.clear()
                self.send(signal.SIGTERM)

        start = self.now
        with self.assertRaisesRegex(SystemExit, "exit unconfirmed"), managed_fleet(options) as fleet:
            fleet.redis = fleet.spawn("redis", ["redis"])
            fleet.relay = fleet.spawn("relay", ["relay"])
            fleet.transport = Mock(mode="off")
            fleet.snapshot = Mock(return_value={})
            fleet.counts = Mock(return_value=dict(ws=1, ready=1, losses=0))
            fleet.report = Mock()
            self.interrupt = interrupt
            if options.beside:
                fleet.call(dict(ws=1, h2=0, h3=0, t3=0))
            else:
                (fleet.directory / "relay.toml").write_text('redis_transport = "off"\n')
                fleet.fault(options.faults)

        self.assertEqual(self.now - start, 5)
        self.assertEqual(fleet._cancel_signal, signal.SIGTERM)
        self.assertEqual(self.handlers, self.original)
        self.assertEqual(len(self.processes), 2 + callers)
        self.assertEqual(fleet.children, self.processes[2:])
        self.assertTrue(fleet.directory.is_dir())
        fleet.report.assert_not_called()
        fleet.transport.verify.assert_not_called()
        phases = [event for event, _ in self.events if event in ("kill", "wait")]
        self.assertEqual(phases, ["kill"] * (2 + callers) + ["wait"] * (2 + callers))
        for child in self.processes:
            child.kill.assert_called_once()
        self.assertEqual([child.wait.call_args.kwargs["timeout"] for child in fleet.children],
                         [driver["CLEANUP_TIMEOUT"]] + [0] * (callers - 1))

    def test_cancel_beside_does_not_wait_for_either_stalled_caller_before_stopping_relay(self):
        self.check_stalled_callers("--calls", "1x0/16", "--beside", "1", cancel_at="wait", callers=2)

    def test_cancel_switch_does_not_wait_for_stalled_caller_before_stopping_relay(self):
        self.check_stalled_callers("--faults", "redis-transport:maintenance", cancel_at="poll", callers=1)

    def test_completed_capture_and_already_exited_child_are_never_killed(self):
        with managed_fleet(self.options) as fleet:
            self.assertEqual(fleet.run("prepare"), "done")
            self.assertEqual(fleet.children, [])
            fleet.spawn("relay", ["relay"]).returncode = 0
        self.assert_clean(fleet)
        for child in self.processes:
            child.kill.assert_not_called()

    def test_repeated_signals_during_cleanup_invalidate_an_otherwise_good_run(self):
        with self.assertRaises(SystemExit) as failure, managed_fleet(self.options) as fleet:
            for name in ("redis", "origin", "relay", "generator"):
                fleet.spawn(name, [name])
            self.interrupt = lambda *_: self.send(signal.SIGHUP)
        self.assertEqual(failure.exception.code, 128 + signal.SIGHUP)
        self.assert_clean(fleet)
        self.assertEqual([i for event, i in self.events if event == "kill"], [3, 2, 1, 0])
        self.assertEqual([i for event, i in self.events if event == "wait"], [0, 1, 2, 3])

    def test_main_propagates_cancellation_even_after_printing_both_idle_rows(self):
        instances = []

        def prepare(fleet):
            instances.append(fleet)
            fleet.relay = fleet.spawn("relay", ["relay"])

        def cancel(action, index):
            if action == "kill":
                self.send(signal.SIGTERM)

        self.interrupt = cancel
        limits = SimpleNamespace(RLIMIT_NOFILE=0, getrlimit=lambda _: (32, 32), setrlimit=Mock())
        args = ["relay-fleet.py", "--strict-idle", "--ws", "512", "--steps", "0.25,1", "--rate", "32", "--idle", "15"]
        with (patch.object(sys, "argv", args), patch.dict(Fleet.spawn.__globals__, resource=limits),
              patch.object(Fleet, "prepare", prepare), patch.object(Fleet, "grow", return_value=True),
              patch.object(Fleet, "idle", lambda fleet: fleet.report("idle")), patch.object(Fleet, "report") as report,
              self.assertRaises(SystemExit) as failure):
            driver["main"]()
        self.assertEqual([call.args[0] for call in report.call_args_list], ["start", "idle", "idle"])
        self.assertEqual(failure.exception.code, 128 + signal.SIGTERM)
        self.assert_clean(instances[0])

    def test_interrupted_shutdown_retries_one_handle_and_finishes_every_other_child(self):
        for action in ("poll", "kill", "wait"):
            for index in range(4):
                for error in (KeyboardInterrupt, SystemExit, InterruptedError):
                    with self.subTest(action=action, index=index, error=error):
                        self.events.clear()
                        self.processes.clear()

                        def once(phase, number):
                            if (phase, number) == (action, index):
                                self.interrupt = lambda *_: None
                                raise error

                        self.interrupt = once
                        with self.assertRaises(error), managed_fleet(self.options) as fleet:
                            for name in ("redis", "origin", "relay", "generator"):
                                fleet.spawn(name, [name])
                        self.assert_clean(fleet)
                        self.assertEqual(self.events.count((action, index)), 2)
                        actions = [event for event, _ in self.events]
                        self.assertNotIn("kill", actions[actions.index("wait"):])

    def test_unconfirmed_exit_keeps_trial_files_and_does_not_reset_deadline(self):
        with self.assertRaisesRegex(SystemExit, "exit unconfirmed"), managed_fleet(self.options) as fleet:
            blocked = fleet.spawn("relay", ["relay"])
            other = fleet.spawn("generator", ["worker"])
            blocked.kill.side_effect = OSError("cannot stop")

            def stall(*, timeout):
                self.now += timeout
                raise subprocess.TimeoutExpired("relay", timeout)

            blocked.wait.side_effect = stall
        self.assertEqual(self.handlers, self.original)
        self.assertEqual(fleet.children, [blocked])
        self.assertTrue(fleet.directory.is_dir())
        self.assertTrue((fleet.logs / "relay.log").is_file())
        blocked.wait.assert_called_once_with(timeout=driver["CLEANUP_TIMEOUT"])
        other.kill.assert_called_once()
        other.wait.assert_called_once_with(timeout=0)
        self.assertEqual(self.now, 100 + driver["CLEANUP_TIMEOUT"])


if __name__ == "__main__":
    unittest.main()
