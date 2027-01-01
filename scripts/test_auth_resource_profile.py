"""Check the Darwin layouts and completion conditions without starting a relay."""

import asyncio
import contextlib
import ctypes
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest.mock import AsyncMock, Mock, patch

spec = importlib.util.spec_from_file_location("profile_auth", Path(__file__).with_name("auth_resource_profile.py"))
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)


class ResourceProfile(unittest.TestCase):
    def profile_phases(self, skip_ready, *, measure_counters=True):
        @contextlib.asynccontextmanager
        async def clients(endpoint, ids):
            yield [(i, object()) for i in ids]

        stack = Mock(devices={"a": {"proc": Mock()}})
        stack.relay.poll.return_value = stack.devices["a"]["proc"].poll.return_value = None
        args = Mock(size=12, streams=1, rounds=2, timing_only=False, stack_details=True,
                    after_close=True, skip_ready_memory=skip_ready)
        events = []

        def snapshot(process, *, per_thread):
            self.assertTrue(per_thread)
            events.append("snapshot")
            return {"stack_kib_by_thread": {"0": len(events) * 16}}

        def counter(lib, pid):
            events.append("counter")
            return len(events), 0, 1, 0, 0

        with (patch.object(profile, "libproc"), patch.object(profile, "settled") as settled,
              patch.object(profile, "counters", counter), patch.object(profile, "memory", snapshot),
              patch.object(profile.echo, "connection"), patch.object(profile.echo, "clients", clients),
              patch.object(profile.echo, "exchange", AsyncMock(return_value=(1, 2))),
              patch.object(asyncio, "sleep", AsyncMock()) as sleep):
            result = asyncio.run(profile.run(stack, args, measure_counters=measure_counters))
        self.assertEqual([c.args[1] for c in settled.call_args_list], [0, 0, 1, 1, 0, 0])
        self.assertEqual([c.args[0] for c in sleep.await_args_list], [.45, .45, .45, .65])
        return events, result

    def test_stack_phases_exclude_memory_probes_from_timed_interval(self):
        events, result = self.profile_phases(False)
        self.assertEqual(events, ["snapshot"] * 2 + ["counter"] * 4 + ["snapshot"] * 4)
        for offset, name in enumerate(("relay", "exit")):
            row = result[name]
            self.assertEqual(row["before_open"]["stack_kib_by_thread"]["0"], (1 + offset) * 16)
            self.assertEqual(row["stack_kib_by_thread"]["0"], (7 + offset) * 16)
            self.assertEqual(row["after_close"]["stack_kib_by_thread"]["0"], (9 + offset) * 16)

    def test_skip_ready_keeps_both_later_snapshots_and_all_checks(self):
        events, result = self.profile_phases(True)
        self.assertEqual(events, ["counter"] * 4 + ["snapshot"] * 4)
        for name in ("relay", "exit"):
            self.assertNotIn("before_open", result[name])
            self.assertIn("stack_kib_by_thread", result[name])
            self.assertIn("stack_kib_by_thread", result[name]["after_close"])

    def test_startup_stack_snapshots_work_without_process_counters(self):
        events, result = self.profile_phases(False, measure_counters=False)
        self.assertEqual(events, ["snapshot"] * 6)
        self.assertEqual(result["count"], 2)
        for field in ("elapsed_ns", "p50_ns", "p99_ns"):
            self.assertNotIn(field, result)
        for side in ("relay", "exit"):
            self.assertNotIn("instructions", result[side])
            self.assertNotIn("switches", result[side])
            self.assertIn("stack_kib_by_thread", result[side]["after_close"])

    def test_stack_pages_skip_guards_and_sum_regions(self):
        regions = """VM page size:  16384 bytes
Stack Guard   100-101 [  1  0  0  0 ] ---/rwx SM=NUL stack guard for thread 0
Stack         101-105 [  4  3  2  1 ] rw-/rwx SM=COW thread 0
Stack         105-107 [  2  1  1  0 ] rw-/rwx SM=COW thread 1
Stack         107-109 [  2  1  0  1 ] rw-/rwx SM=COW thread 1
Stack         109-110 [  1  1  1  0 ] rw-/rwx SM=COW
Stack          9  6  4  2  0  0  0  4
"""
        self.assertEqual(profile.probe.stack_pages(regions),
                         {"0": 48, "1": 32, "unattributed": 16})
        for broken in (regions.replace("9  6  4", "9  6  5"), regions.split("\n", 1)[1]):
            with self.assertRaises(ValueError):
                profile.probe.stack_pages(broken)

    def test_darwin_counter_offsets(self):
        # sys/resource.h and sys/proc_info.h on macOS arm64.
        def usage(pid, flavor, out):
            self.assertEqual((pid, flavor), (123, 4))
            ctypes.c_uint64.from_address(ctypes.cast(out, ctypes.c_void_p).value + 248).value = 9876
            return 0

        def info(pid, flavor, arg, out, size):
            self.assertEqual((pid, flavor, arg, size), (123, 4, 0, 96))
            ptr = ctypes.cast(out, ctypes.c_void_p).value
            ctypes.c_uint32.from_address(ptr + 72).value = 32
            ctypes.c_uint32.from_address(ptr + 76).value = 45
            ctypes.c_uint32.from_address(ptr + 80).value = 453
            ctypes.c_int32.from_address(ptr + 84).value = 8
            return size

        lib = Mock()
        lib.proc_pid_rusage.side_effect = usage
        lib.proc_pidinfo.side_effect = info
        self.assertEqual(profile.counters(lib, 123), (9876, 453, 8, 32, 45))
        lib.proc_pidinfo.side_effect = None
        lib.proc_pidinfo.return_value = 95
        with self.assertRaises(OSError):
            profile.counters(lib, 123)

    def test_counter_preflight_rejects_a_stuck_instruction_counter(self):
        sample = (0, 1, 1, 1, 1)
        with (patch.object(profile, "libproc"), patch.object(profile, "counters",
                                                           return_value=sample) as counter):
            with self.assertRaisesRegex(RuntimeError, "retired instructions did not advance"):
                asyncio.run(profile.check_counters())
        self.assertEqual(counter.call_count, 2)
        self.assertEqual(counter.call_args_list[0].args[1], counter.call_args_list[1].args[1])

    def test_delta_across_wrap(self):
        before = (58, 2**32 - 2, 1, 42, 2**32 - 1)
        after = (81, 2, 3, 49, 4)
        self.assertEqual(profile.delta(before, after),
                         dict(instructions=23, switches=4, threads=3, mach_calls=7, unix_calls=5))
        with self.assertRaises(RuntimeError):
            profile.delta(after, before)

    def test_warmup_rechecks_only_a_transient_queue(self):
        ready = dict(streams=32, device_sessions=1, device_sockets=2, queue_bytes=0, replay_bytes=0)
        queued = {**ready, "queue_bytes": 461}
        cases = (
            ("ready", [ready], False, False),
            ("drained", [queued, ready], True, False),
            ("persistent", [queued, queued], True, True),
            ("replay present", [{**queued, "replay_bytes": 1}], False, True),
            ("wrong socket count", [{**queued, "device_sockets": 3}], False, True),
        )
        for name, samples, retries, fails in cases:
            with self.subTest(name=name):
                gauges = [{"tunnel_relay_" + k: v for k, v in sample.items()} for sample in samples]
                error_log = io.StringIO()
                with (patch.object(profile.echo.soak, "scrape_metrics", side_effect=gauges) as scrape,
                      patch.object(asyncio, "sleep", AsyncMock()) as sleep,
                      contextlib.redirect_stderr(error_log)):
                    if fails:
                        with self.assertRaisesRegex(RuntimeError, "expected 32 settled streams"):
                            asyncio.run(profile.settled_after_warmup(Mock(), 32))
                    else:
                        asyncio.run(profile.settled_after_warmup(Mock(), 32))
                self.assertEqual(scrape.call_count, len(samples))
                self.assertEqual([c.args[0] for c in sleep.await_args_list],
                                 [.45, .05] if retries else [.45])
                if retries:
                    self.assertEqual(json.loads(error_log.getvalue()),
                                     {"streams": 32, "warmup_queue_retry_bytes": 461})
                else:
                    self.assertEqual(error_log.getvalue(), "")

    def test_reject_unsettled_work(self):
        metrics = dict(streams=8, device_sessions=1, device_sockets=2, queue_bytes=0, replay_bytes=0)
        gauges = {"tunnel_relay_" + k: v for k, v in metrics.items()}
        with patch.object(profile.echo.soak, "scrape_metrics", return_value=gauges):
            profile.settled(Mock(), 8)
            for key in gauges:
                with self.subTest(key=key):
                    gauges[key] += 1
                    with self.assertRaises(RuntimeError):
                        profile.settled(Mock(), 8)
                    gauges[key] -= 1


if __name__ == "__main__":
    unittest.main()
