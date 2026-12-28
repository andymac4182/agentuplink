import io
import json
import os
import runpy
import signal
import subprocess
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
        self.measured = []
        self.caller = None
        self.switch_time = 0.004
        self.warmup = 1
        self.progress = lambda index, start, end: f"call {index} {start} {end}\n"
        self.result = {"asked": 500, "answered": 500}
        self.status = 0
        self.reply = lambda mode: ack(mode)
        self.before_finish = lambda: None
        self.enterContext(patch.object(os, "sched_getaffinity", create=True, return_value={0}))
        self.enterContext(patch.dict(
            Fleet.start_relay.__globals__, listens=lambda _: True, usage=lambda _: {}, busy=lambda: (),
            waited=lambda _: 0, TRANSPORT_TIMEOUT=0.2, switch_time_ns=self.clock_ns,
            time=SimpleNamespace(monotonic=lambda: self.now, sleep=self.sleep),
            subprocess=SimpleNamespace(Popen=self.popen, TimeoutExpired=subprocess.TimeoutExpired)))

    def clock_ns(self):
        return round(self.now * 1_000_000_000)

    def popen(self, command, *, stdout):
        self.assertEqual(command[1], "call")
        self.assertEqual(command[command.index("--switch-progress") + 1], "true")
        self.assertEqual(command[command.index("--rate") + 1], "500")
        self.output = stdout
        self.first = self.clock_ns() + round(self.warmup * 1_000_000_000)
        self.index = 0
        self.caller = SimpleNamespace(returncode=None, poll=lambda: self.caller.returncode,
                                      wait=Mock(side_effect=self.finish_calls), kill=Mock())
        return self.caller

    def sleep(self, duration):
        self.advance(duration)
        if self.on_sleep:
            callback, self.on_sleep = self.on_sleep, None
            callback()

    def advance(self, duration):
        self.now += duration
        self.assertLess(self.now, 3, "fleet wait exceeded the test budget")
        if not self.caller or self.finished:
            return
        # As in the Rust caller, 500 requests/s after a one-second warm-up.
        while self.index < 500:
            start = self.first + self.index * 2_000_000
            end = start + 1_000_000
            if end > self.clock_ns():
                break
            self.output.write(self.progress(self.index, start, end).encode())
            self.index += 1
        self.output.flush()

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
        child.wait.side_effect = lambda *, timeout=None: self.append(self.on_wait)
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
            if self.caller and not self.finished:
                self.measured.append(self.clock_ns())
                self.advance(self.switch_time)
            self.append(self.reply(mode))

    def finish_calls(self, *, timeout):
        self.assertGreater(timeout, 0)
        self.assertLessEqual(timeout, 31)
        if self.finished:
            return self.status
        if self.caller.kill.called:
            self.caller.returncode = -signal.SIGKILL
            return -signal.SIGKILL
        self.assertEqual(len(self.signals), 21)
        self.advance(max(0, (self.first + 1_000_000_000 - self.clock_ns()) / 1_000_000_000))
        self.before_finish()
        self.finished = True
        self.output.write((json.dumps(self.result) + "\n").encode())
        self.output.flush()
        self.caller.returncode = self.status
        return self.status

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
        overlap = self.fleet.report.call_args.kwargs["overlap"]
        self.assertEqual(len({item["call"] for item in overlap}), 21)
        self.assertGreater(self.measured[0], self.first + 1_000_000)
        self.assertLess(self.measured[-1], self.first + 1_000_000_000)
        self.assertEqual([item["signal_ns"] for item in overlap], self.measured)
        for item in overlap:
            self.assertEqual(item["start_ns"], self.first + item["call"] * 2_000_000)
            self.assertLess(item["start_ns"], item["confirmed_ns"])
            self.assertGreater(item["answer_ns"], item["signal_ns"])
            self.assertEqual(item["answer_ns"], item["start_ns"] + 1_000_000)
        self.fleet.report.assert_called_once_with("transport", which="authorization", signals=21,
                                                  changed=21, asked=500, answered=500, lost=0, ready=1,
                                                  overlap=overlap)
        self.caller.kill.assert_not_called()

    def reject_traffic(self, reason):
        self.fleet.start_relay()
        with self.assertRaisesRegex(SystemExit, reason):
            self.fleet.change_transport("maintenance")
        self.fleet.report.assert_not_called()
        self.assertEqual(len(self.signals), len(self.measured), "no verification on incomplete traffic")
        self.assertIsNotNone(self.caller.poll())
        self.assertTrue(self.output.closed)
        self.assertFalse(Path(self.output.name).exists())

    def test_live_process_without_a_checked_answer_cannot_start_switching(self):
        self.progress = lambda *_: ""
        self.reject_traffic("fresh successful")
        self.assertFalse(self.signals)
        self.caller.kill.assert_called_once()
        self.assertLessEqual(self.now, 1.2)

    def test_old_caller_summary_is_not_progress(self):
        self.progress = lambda *_: '{"asked":500,"answered":500}\n'
        self.reject_traffic("malformed")
        self.assertFalse(self.signals)

    def test_calls_already_started_before_confirmation_cannot_advance_the_setting(self):
        self.progress = lambda index, start, end: f"call {index} {self.first} {end}\n"
        self.reject_traffic("fresh successful")
        self.assertEqual(len(self.signals), 1)

    def test_active_process_and_calls_before_and_after_do_not_cover_a_gap(self):
        def gap(index, start, end):
            if len(self.measured) >= 11:
                sent = self.measured[10]
                if start < sent + 4_000_000 and end > sent:
                    return ""
            return f"call {index} {start} {end}\n"

        self.progress = gap
        self.reject_traffic("overlapped Redis switch 11")
        self.assertEqual(len(self.signals), 21)

    def test_only_http_dispatch_before_confirmation_can_overlap_the_last_switch(self):
        # The caller entered setup at 1.840 s. Readiness at 1.847 s is too
        # late even though the checked answer arrived at 1.848 s.
        windows = [(1_841_000_000, 1_846_000_000)]
        for sent in (1_845_999_999, 1_846_000_000, 1_847_000_000):
            self.now = 0
            records = (f'call 498 {sent} 1848000000\ncall 499 1849000000 1850000000\n'
                       '{"asked":500,"answered":500}\n')
            traffic = script["SwitchTraffic"](io.BytesIO(records.encode()), 500)
            self.now = 2
            with self.subTest(sent=sent):
                if sent < windows[0][1]:
                    _, overlap = traffic.finish(windows)
                    self.assertEqual(overlap[0]["start_ns"], sent)
                else:
                    with self.assertRaisesRegex(SystemExit, "No successful call overlapped"):
                        traffic.finish(windows)

    def test_the_last_acknowledgement_also_needs_a_subsequent_new_call(self):
        def no_more(index, start, end):
            if len(self.measured) == 21 and start >= self.measured[-1] + 4_000_000:
                return ""
            return f"call {index} {start} {end}\n"

        self.progress = no_more
        self.reject_traffic("fresh successful")
        self.assertEqual(len(self.signals), 21)
        self.caller.kill.assert_not_called()
        self.caller.wait.assert_called_once()

    def test_caller_exit_before_last_confirmation_rejects_even_successful_exit(self):
        def reply(mode):
            if len(self.measured) == 21:
                self.caller.returncode = 0
            return ack(mode)

        self.reply = reply
        self.reject_traffic("Calls ended")
        self.assertEqual(len(self.signals), 21)

    def buffer_last_call(self, last, *, draining=False):
        """Pause the driver after confirmation 21 while the caller flushes its last reply."""
        progress = self.progress
        self.progress = lambda i, start, end: last if i == 499 else progress(i, start, end)

        def observed_ns():
            now = self.clock_ns()
            if now == 1_997_000_000:
                self.assertEqual(self.fleet.transport.offset, self.log.stat().st_size)
                self.advance(2.006 - self.now)  # First reply observed at 1.005 s, polling ends at 2.005 s.
                self.assertEqual(self.index, 500)
                if not draining:
                    self.finish_calls(timeout=1)
            return now

        def reply(mode):
            if len(self.signals) == 21:
                self.advance(1.997 - self.now)
            return ack(mode)

        self.enterContext(patch.dict(Fleet.switch_under_calls.__globals__, switch_time_ns=observed_ns))
        self.reply = reply

    def test_clean_exit_after_last_confirmation_can_leave_the_fresh_call_buffered(self):
        self.buffer_last_call("call 499 1998000000 1998500000\n")
        self.fleet.start_relay()
        self.fleet.change_transport("maintenance")
        self.assertEqual(self.signals[-1], (signal.SIGHUP, "maintenance", True))
        self.assertEqual(self.fleet.report.call_args.kwargs["overlap"][-1]["confirmed_ns"], 1_997_000_000)
        self.caller.kill.assert_not_called()

    def test_draining_caller_can_buffer_a_fresh_reply_before_the_driver_deadline(self):
        self.buffer_last_call("call 499 1998000000 1998500000\n", draining=True)
        self.before_finish = lambda: self.advance(0.002)
        self.fleet.start_relay()
        self.fleet.change_transport("authorization")
        self.assertEqual(self.clock_ns(), 2_008_000_000)
        self.assertEqual(self.signals[-1], (signal.SIGHUP, "authorization", True))
        overlap = self.fleet.report.call_args.kwargs["overlap"]
        self.assertEqual(len({item["call"] for item in overlap}), 21)
        self.assertEqual(overlap[-1]["confirmed_ns"], 1_997_000_000)
        self.caller.kill.assert_not_called()
        self.caller.wait.assert_called_once()
        self.assertAlmostEqual(self.caller.wait.call_args.kwargs["timeout"], 29.999)
        self.assertTrue(self.output.closed)
        self.assertFalse(Path(self.output.name).exists())

    def test_drain_budget_cannot_supply_a_late_success(self):
        self.buffer_last_call("call 499 1998000000 2005000000\n", draining=True)
        self.reject_traffic("observation window")

    def test_buffered_dispatch_at_confirmation_does_not_count_while_draining(self):
        self.buffer_last_call("call 499 1997000000 1998500000\n", draining=True)
        self.reject_traffic("fresh successful")

    def test_buffered_fresh_reply_cannot_hide_a_failed_drain(self):
        self.status = 1
        self.buffer_last_call("call 499 1998000000 1998500000\n", draining=True)
        self.reject_traffic("caller failed")

    def test_buffered_fresh_reply_cannot_hide_a_duplicate_record(self):
        self.buffer_last_call("call 499 1998000000 1998500000\ncall 499 1998100000 1998400000\n", draining=True)
        self.reject_traffic("Duplicate")

    def test_buffered_fresh_reply_cannot_extend_the_hard_deadline(self):
        self.buffer_last_call("call 499 1998000000 1998500000\n", draining=True)
        self.before_finish = lambda: setattr(self, "now", self.now + 30)
        self.reject_traffic("Timed out")
        self.caller.kill.assert_not_called()

    def test_clean_exit_cannot_replace_a_new_dispatch_with_a_late_answer(self):
        self.buffer_last_call("call 499 1997000000 1998500000\n")
        self.reject_traffic("fresh")

    def test_failed_exit_after_last_confirmation_rejects_even_buffered_success(self):
        self.status = 1
        self.buffer_last_call("call 499 1998000000 1998500000\n")
        self.reject_traffic("Calls ended|caller failed")

    def test_clean_exit_with_buffered_progress_before_another_signal_is_fatal(self):
        def reply(mode):
            self.on_sleep = lambda: setattr(self.caller, "returncode", 0)
            return ack(mode)

        self.reply = reply
        self.reject_traffic("Calls ended")
        self.assertEqual(len(self.signals), 1)

    def test_slow_changes_do_not_extend_the_measured_window(self):
        self.switch_time = 0.09
        self.reject_traffic("timeout|Timeout")
        self.assertLess(len(self.signals), 21)
        self.caller.kill.assert_called_once()

    def test_caller_failure_cannot_be_reported_as_a_success(self):
        self.status = 1
        self.reject_traffic("caller failed")

    def test_success_total_must_cover_the_observed_calls(self):
        self.result["answered"] = 1
        self.reject_traffic("totals")

    def test_finish_has_a_bounded_wait_and_reaps_the_caller(self):
        def stuck():
            raise subprocess.TimeoutExpired("call", 30)

        self.buffer_last_call("call 499 1998000000 1998500000\n", draining=True)
        self.before_finish = stuck
        self.reject_traffic("Timed out")
        self.caller.kill.assert_called_once()
        self.assertEqual(self.caller.wait.call_count, 2)
        self.assertAlmostEqual(self.caller.wait.call_args_list[0].kwargs["timeout"], 29.999)
        self.assertEqual(self.caller.wait.call_args.kwargs["timeout"], 0.2)

    def test_incomplete_progress_is_bounded(self):
        self.progress = lambda index, *_: "call 0 1 2" if index == 0 else ""
        self.reject_traffic("fresh successful")
        self.assertFalse(self.signals)

    def test_call_records_need_a_distinct_index_and_real_time_order(self):
        self.now = 0.01
        traffic = script["SwitchTraffic"](None, 500)
        self.now = 0.02
        traffic.record(b"call 0 10000001 12000000\n")
        for record in (b"0 13000000 14000000", b"500 14000000 15000000", b"1 9999999 15000000",
                       b"1 15000000 15000000", b"1 18000000 17000000", b"1 17000000 20000001",
                       b"-1 15000000 18000000", b"1 11000000", b"1 12000000 14000000 trailing"):
            with self.subTest(record=record), self.assertRaises(SystemExit):
                traffic.record(b"call " + record + b"\n")

    def test_every_observed_switch_needs_its_own_overlapping_call(self):
        windows = [(100 * i, 100 * i + 10) for i in range(1, 22)]
        # A delayed request can cross multiple signals. It proves only the
        # first switch. Finishing out of order must not change the verdict.
        for gap in [None, *range(21)]:
            self.now = 0
            lines = [f"call {i} {sent - 1} {confirmed + 1}\n" for i, (sent, confirmed) in enumerate(windows)
                     if i != gap]
            if gap != 0:
                lines.append("call 21 99 2200\n")
            lines.append("call 22 2111 2112\n")  # Fresh dispatch after the last confirmation.
            stream = io.BytesIO(("".join(reversed(lines)) + '{"asked":500,"answered":500}\n').encode())
            traffic = script["SwitchTraffic"](stream, 500)
            self.now = 1
            if gap is None:
                _, overlap = traffic.finish(windows)
                self.assertEqual(len({entry["call"] for entry in overlap}), 21)
            else:
                with self.subTest(gap=gap), self.assertRaisesRegex(SystemExit, f"switch {gap + 1}$"):
                    traffic.finish(windows)

    def test_incomplete_or_invalid_caller_summary_cannot_supply_totals(self):
        for summary in (b"", b'{"asked":500,"answered":500}', b"broken\n", b"{}\n{}\n", b"[]\n",
                        b'{"asked":500,"answered":true}\n', b'{"asked":500,"answered":501}\n'):
            traffic = script["SwitchTraffic"](io.BytesIO(summary), 500)
            with self.subTest(summary=summary), self.assertRaises(SystemExit):
                traffic.finish([])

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
