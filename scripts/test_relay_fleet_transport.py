import os
import runpy
import signal
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

script = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))
Fleet = script["Fleet"]
TransportLog = script["TransportLog"]
FALLBACK = ("tunnel-relay: an answer from Redis could not be read; "
            "1 lane changes so far back to redis-rs, until SIGHUP or a restart\n")
FAILED = ("tunnel-relay: Redis transport authorization is not in use on every lane it is for: "
          "failed; those stay as they were. Send SIGHUP to try again\n")
UNCHANGED = "tunnel-relay: Redis transport unchanged; the configuration has: invalid setting\n"
PUBLIC = '[public]\nbind = "127.0.0.1:1"\n'
LISTENING = "tunnel-relay public listening: 127.0.0.1:1\n"
WAITING = "tunnel-relay: Redis unavailable; not serving (class=redis), trying again every 3 s\n"


def ack(mode, count=0):
    return f"tunnel-relay: Redis transport in use: {mode} fallbacks={count}\n"


class TransportChanges(unittest.TestCase):
    """Real appended files, a controlled relay and a bounded clock. No real signals."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        (directory / "fleet.json").write_text('{"public_port": 1}')
        self.config = directory / "relay.toml"
        self.config.write_text('redis_transport = "off"\n' + PUBLIC)
        options = SimpleNamespace(log=None, relay="relay", relay_cores=0, restart="kill", restart_seconds=1,
                                  program="fixture", call_seconds=1, callers=1)
        self.fleet = Fleet(options, directory)
        self.log = self.fleet.logs / "relay.log"
        self.fleet.spawn = self.spawn
        self.fleet.counts = lambda: dict(ready=1, losses=0, connects=len(self.fleet.children))
        self.fleet.compare = lambda *_: {}
        self.fleet.report = Mock()
        self.fleet.redis = SimpleNamespace(pid=0)
        self.fleet.redis_counters = lambda: {}
        self.now = 0
        self.startup = None
        self.on_wait = ""
        self.on_sleep = None
        self.finished = False
        self.signals = []
        self.reply = lambda mode: ack(mode)
        self.before_finish = lambda: None
        self.enterContext(patch.object(os, "sched_getaffinity", create=True, return_value={0}))
        self.enterContext(patch.dict(
            Fleet.start_relay.__globals__, listens=lambda _: True, usage=lambda _: {}, busy=lambda: (),
            waited=lambda _: 0, TRANSPORT_TIMEOUT=0.2, time=SimpleNamespace(
                monotonic=lambda: self.now, sleep=self.sleep),
            subprocess=SimpleNamespace(Popen=lambda *a, **k: SimpleNamespace(communicate=self.finish_calls),
                                       PIPE=-1)))

    def sleep(self, duration):
        self.now += duration
        self.assertLess(self.now, 3, "fleet wait exceeded the test budget")
        if self.on_sleep:
            callback, self.on_sleep = self.on_sleep, None
            callback()

    def append(self, text):
        with self.log.open("a") as log:
            log.write(text)

    def mode(self):
        return tomllib.loads(self.config.read_text()).get("redis_transport")

    def spawn(self, name, command, **options):
        self.assertEqual(name, "relay")
        child = Mock()
        child.poll.return_value = None
        child.send_signal.side_effect = self.signal
        child.wait.side_effect = lambda: self.append(self.on_wait)
        self.fleet.children.append(child)
        if self.startup is not None:
            self.append(self.startup)
        else:
            self.append((ack(self.mode()) if self.mode() else "") + LISTENING)
        return child

    def signal(self, kind):
        mode = self.mode()
        self.signals.append((kind, mode, self.finished))
        if kind == signal.SIGHUP:
            self.append(self.reply(mode))

    def finish_calls(self):
        self.assertEqual(len(self.signals), 21)
        self.before_finish()
        self.finished = True
        return '{"answered": 1}', None

    def test_requires_every_confirmation_in_order(self):
        def check(records, requested):
            proof = TransportLog(self.log, "off")
            self.append("".join(records))
            return proof.expect(requested)

        for target in ("maintenance", "authorization"):
            requested = [target, "off"] * 10 + [target]
            lines = [ack(mode) for mode in requested]
            self.assertEqual(check(lines, requested), 21)
            for i, mode in enumerate(requested):
                wrong = "off" if mode == target else target
                for bad in ("", ack(wrong), lines[i] * 2, ack(mode, 1), ack(mode, 2**64 - 1),
                            ack(mode, "00"), ack(mode, "0 trailing"), ack(mode, "+0"),
                            f"tunnel-relay: Redis transport in use: {mode}\n"):
                    with self.subTest(target=target, index=i, bad=bad), self.assertRaises(SystemExit):
                        check(lines[:i] + [bad] + lines[i + 1:], requested)
            for i in range(len(lines) + 1):
                for failure in (FALLBACK, FAILED, UNCHANGED):
                    with self.subTest(target=target, index=i, failure=failure), self.assertRaises(SystemExit):
                        check(lines[:i] + [failure] + lines[i:], requested)

    def test_startup_must_confirm_the_explicit_setting_without_any_fallback(self):
        self.config.write_text(" redis_transport='authorization' # explicit\n" + PUBLIC)
        for startup in ("", FAILED, UNCHANGED, ack("maintenance"), ack("authorization", 1),
                        ack("authorization") + FALLBACK, FALLBACK + ack("authorization"),
                        "tunnel-relay: Redis transport in use: authorization\n"):
            self.startup = startup + LISTENING
            with self.subTest(startup=startup), self.assertRaises(SystemExit):
                self.fleet.start_relay()
        self.assertFalse(self.signals)

    def test_no_setting_keeps_the_default_signal_disposition(self):
        self.config.write_text('# redis_transport = "off"\n' + PUBLIC)
        self.fleet.start_relay()
        self.fleet.stop()
        self.assertFalse(self.signals)

    def test_previous_process_cannot_confirm_startup_or_poison_a_clean_run(self):
        self.append(FALLBACK + FAILED + ack("off") + LISTENING)
        self.startup = ""
        with self.assertRaisesRegex(SystemExit, "timeout"):
            self.fleet.start_relay()
        self.startup = ack("off") + LISTENING
        self.fleet.start_relay()
        self.fleet.stop()
        self.assertEqual(self.signals, [(signal.SIGHUP, "off", False)])

    def test_activation_and_tcp_accept_are_not_public_readiness(self):
        self.append(ack("off") + LISTENING)
        for records in (ack("off"), ack("off") + LISTENING.rstrip(), LISTENING + ack("off"),
                        ack("off") + LISTENING.replace(":1\n", ":2\n"),
                        ack("off") + LISTENING * 2, ack("off") * 2 + LISTENING):
            self.startup = records
            with self.subTest(records=records), self.assertRaises(SystemExit):
                self.fleet.start_relay()
        self.assertFalse(self.signals)

    def test_retry_cannot_answer_a_verification_on_the_temporary_503_listener(self):
        self.startup = ack("off") + WAITING
        self.on_sleep = lambda: self.append(ack("off") + LISTENING)
        with self.assertRaises(SystemExit):
            self.fleet.start_relay()
        self.assertFalse(self.signals)

    def test_real_listener_must_follow_activation_on_each_restart(self):
        self.startup = ack("off")
        self.on_sleep = lambda: self.append(LISTENING)
        self.fleet.start_relay()
        self.assertIsNone(self.on_sleep)
        with self.assertRaisesRegex(SystemExit, "timeout"):
            self.fleet.restart({"ws": 0})
        self.assertEqual(self.signals, [(signal.SIGHUP, "off", False), (signal.SIGKILL, "off", False)])
        self.fleet.report.assert_not_called()

    def test_21_switches_then_one_unchanged_reload_after_calls(self):
        self.fleet.start_relay()
        self.fleet.change_transport("authorization")
        self.fleet.stop()
        requested = ["authorization", "off"] * 10 + ["authorization"]
        self.assertEqual(self.signals, [(signal.SIGHUP, mode, False) for mode in requested]
                         + [(signal.SIGHUP, "authorization", True)])
        self.fleet.report.assert_called_once_with("transport", which="authorization", signals=21,
                                                  changed=21, answered=1, lost=0, ready=1)

    def test_fallback_before_the_first_switch_is_not_skipped(self):
        self.fleet.start_relay()
        self.append(FALLBACK)
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.change_transport("maintenance")
        self.fleet.report.assert_not_called()

    def test_fallback_during_last_change_without_watcher_notification(self):
        self.fleet.start_relay()
        self.reply = lambda mode: ack(mode, int(len(self.signals) == 21))
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.change_transport("maintenance")
        self.fleet.report.assert_not_called()

    def test_fallback_after_last_confirmation_is_visible_even_if_reload_repairs_lane(self):
        self.fleet.start_relay()
        # All 21 changes confirmed clean. The last call trips a fallback.
        # Its notification still hasn't run when the unchanged reload succeeds.
        self.before_finish = lambda: setattr(self, "reply", lambda mode: ack(mode, 1))
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.change_transport("authorization")
        self.assertEqual(self.signals[-1], (signal.SIGHUP, "authorization", True))
        self.fleet.report.assert_not_called()

    def test_verification_needs_its_own_complete_zero_counter_and_expected_mode(self):
        for reply in ("", FAILED, UNCHANGED, ack("off", 1), ack("maintenance"), ack("off") * 2,
                      "tunnel-relay: Redis transport in use: off\n", ack("off").rstrip(),
                      ack("off", -1), ack("off", "bad"), ack("off", "0 extra"), ack("off") + FALLBACK):
            with self.subTest(reply=reply):
                self.fleet.start_relay()
                self.reply = lambda _mode: reply
                with self.assertRaises(SystemExit):
                    self.fleet.stop()
                self.fleet.relay.kill.assert_called_once()
                self.fleet.relay.wait.assert_called_once()
                self.fleet.children.clear()

    def test_missing_verification_after_21_switches_does_not_report_success(self):
        self.fleet.start_relay()
        self.reply = lambda mode: "" if self.finished else ack(mode)
        with self.assertRaisesRegex(SystemExit, "timeout"):
            self.fleet.change_transport("maintenance")
        self.assertEqual(len(self.signals), 22)
        self.fleet.report.assert_not_called()

    def test_missing_last_change_cannot_be_replaced_by_the_verification_signal(self):
        self.fleet.start_relay()
        self.reply = lambda mode: "" if len(self.signals) == 21 else ack(mode)
        with self.assertRaisesRegex(SystemExit, "timeout"):
            self.fleet.change_transport("maintenance")
        self.assertEqual(len(self.signals), 21)
        self.fleet.report.assert_not_called()

    def test_duplicate_before_verification_is_not_a_fresh_confirmation(self):
        self.fleet.start_relay()
        self.append(ack("off"))
        with self.assertRaisesRegex(SystemExit, "Unexpected"):
            self.fleet.stop()
        self.assertFalse(self.signals)

    def test_stalled_partial_line_cannot_extend_the_verification_deadline(self):
        self.fleet.start_relay()
        self.reply = lambda mode: ack(mode).rstrip()

        def more():
            self.append("0")
            self.on_sleep = more

        self.on_sleep = more
        with self.assertRaisesRegex(SystemExit, "timeout"):
            self.fleet.stop()
        self.assertLessEqual(self.now, 0.25)

    def test_delayed_partial_verification_line_must_finish(self):
        self.fleet.start_relay()
        self.reply = lambda mode: ack(mode).rstrip()
        self.on_sleep = lambda: self.append("\n")
        self.fleet.stop()
        self.assertIsNone(self.on_sleep)

    def test_both_processes_are_verified_and_restart_uses_current_config(self):
        self.fleet.start_relay()
        self.fleet.change_transport("maintenance")
        self.fleet.restart({"ws": 0})
        self.fleet.stop()
        self.assertEqual(self.signals[21:], [(signal.SIGHUP, "maintenance", True),
                                            (signal.SIGKILL, "maintenance", True),
                                            (signal.SIGHUP, "maintenance", True)])

    def test_failing_verification_prevents_restart(self):
        self.fleet.start_relay()
        self.reply = lambda mode: ack(mode, 1)
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.restart({"ws": 1})
        self.assertEqual(self.signals, [(signal.SIGHUP, "off", False)])

    def test_lost_log_or_exited_relay_cannot_supply_a_proof(self):
        self.fleet.start_relay()
        self.log.write_text("")
        with self.assertRaisesRegex(SystemExit, "truncated"):
            self.fleet.stop()
        self.fleet.start_relay()
        self.fleet.relay.poll.return_value = 0
        with self.assertRaisesRegex(SystemExit, "exited"):
            self.fleet.stop()
        self.assertFalse(self.signals)

    def test_delayed_warning_during_restart_prevents_reusing_the_log(self):
        self.fleet.start_relay()
        self.on_wait = FALLBACK
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.restart({"ws": 1})
        self.assertEqual(self.fleet.children, [])

    def test_delayed_warning_through_process_exit_invalidates_the_run(self):
        self.fleet.start_relay()
        self.on_wait = FALLBACK
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.stop()

    def test_new_measurements_after_switch_require_fresh_evidence(self):
        self.fleet.start_relay()
        self.fleet.change_transport("authorization")
        self.fleet.snapshot()
        self.reply = lambda mode: ack(mode, 1)
        with self.assertRaisesRegex(SystemExit, "fell back"):
            self.fleet.stop()


if __name__ == "__main__":
    unittest.main()
