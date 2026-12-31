"""Counter arithmetic and fail-closed checks for the local echo benchmark."""

import contextlib
import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

spec = importlib.util.spec_from_file_location("echo", Path(__file__).with_name("echo-benchmark.py"))
echo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(echo)


class Measurements(unittest.TestCase):
    def test_server_high_water_marks_are_separate_from_concurrent_peaks(self):
        def resource_usage(pid, version, buffer):
            self.assertEqual(version, 4)
            info = buffer._obj
            info[8], info[9], info[30] = pid, pid + 1, pid + 20
            return 0

        with patch.object(echo, "proc_pid_rusage", resource_usage, create=True):
            values = echo.sample(dict(relay=7, exit=9))
        self.assertEqual(values["both_rss"], 16)
        self.assertEqual(values["both_physical"], 18)
        self.assertEqual(values["relay_lifetime_max_physical"], 27)
        self.assertEqual(values["exit_lifetime_max_physical"], 29)
        self.assertNotIn("both_lifetime_max_physical", values)

        samples = [dict(relay_rss=10, exit_rss=2, both_rss=12),
                   dict(relay_rss=5, exit_rss=9, both_rss=14)]
        # Simulate a run too short for the periodic sampler to fire.
        with patch.object(echo.threading, "Thread"), patch.object(echo, "sample", side_effect=samples):
            with echo.monitor({}) as peak:
                pass
        self.assertEqual(peak, dict(relay_rss=10, exit_rss=9, both_rss=14))

    def test_device_delay_needs_both_live_legs_and_no_fixture_saturation(self):
        leg = dict(maxPendingBytes=10, fullEvents=0, maxLateMs=0.25)
        stats = dict(connections=2, toRelay=leg, toExit=dict(leg, maxLateMs=0.5))
        self.assertEqual(echo.check_delay(stats), 0.5)
        for change in (dict(connections=1), dict(connections=3), dict(toRelay=dict(leg, fullEvents=1)),
                       dict(toExit=dict(leg, maxPendingBytes=0))):
            with self.assertRaises(ValueError):
                echo.check_delay({**stats, **change})

    def test_only_the_new_events_contribute(self):
        first = b"ALLOC a [size=256"
        second = b"ALLOC b [size=65536"
        self.assertEqual(echo.allocation_delta([first], iter([first, second, first])), (2, 65792))
        for invalid in ([], [first], [second, first], [first, b"invalid"]):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                echo.allocation_delta([first], iter(invalid))

    def test_mixed_rates_count_each_request_body_once_and_include_drain(self):
        groups = [([1_000_000, 3_000_000], 0, 1024), ([2_000_000], 0, 65536)]
        result = echo.rate_summary(groups, 2)
        self.assertEqual(result["count"], 3)
        self.assertEqual(result["rps"], 1.5)
        self.assertEqual(result["MiB_s"], (65536 + 2048) / 2 / 2**20)
        self.assertEqual(result["slowest_stream"], 1)
        self.assertEqual(result["fastest_stream"], 2)
        self.assertEqual(result["p50"], 2)
        self.assertEqual(result["p99"], 3)
        with self.assertRaises(ValueError):
            echo.rate_summary([*groups, ([], 0, 1024)], 2)


class Verification(unittest.IsolatedAsyncioTestCase):
    async def test_failed_upgrade_closes_sockets_that_finish_after_the_failure(self):
        events = []
        attempts = iter(range(2))

        @contextlib.asynccontextmanager
        async def connect(*args, **kwargs):
            if next(attempts) == 0:
                raise ConnectionRefusedError
            await echo.asyncio.sleep(0)
            await echo.asyncio.sleep(0)
            events.append("opened")
            try:
                yield Mock(subprotocol=echo.PROTOCOL)
            finally:
                events.append("closed")

        with patch.dict("sys.modules", {"websockets.asyncio.client": SimpleNamespace(connect=connect)}), \
             patch.object(echo.ssl, "create_default_context"):
            with self.assertRaises(ConnectionRefusedError):
                async with echo.clients(("wss://localhost", None, "synthetic"), range(2)):
                    self.fail("a partial batch cannot time a workload")
        self.assertEqual(events, ["opened", "closed"])

    async def test_fixed_round_clock_waits_until_due_and_rejects_a_lost_interval(self):
        start = echo.SECOND
        due = start + echo.SECOND // 8
        with patch.object(echo, "CLOCK", side_effect=[start, due, due + 200]), \
                patch.object(echo.asyncio, "sleep", new=AsyncMock()) as sleep:
            self.assertEqual(await echo.wait_for_round(start, 1, 8), 200)
            sleep.assert_awaited_once_with(.125)
        with patch.object(echo, "CLOCK", return_value=start + echo.SECOND // 4):
            with self.assertRaises(TimeoutError):
                await echo.wait_for_round(start, 1, 8)

    async def test_large_bursts_count_after_warmup_and_reject_a_late_start(self):
        start, stop = echo.SECOND, 2 * echo.SECOND
        bounds = [(0, 10), (start // 2, start // 2 + 30),
                  (start, start + 10), (start * 3 // 2, start * 3 // 2 + 20)]
        with patch.object(echo, "CLOCK", return_value=stop), \
             patch.object(echo, "exchange", AsyncMock(side_effect=bounds)) as exchange:
            times, last, size = await echo.paced_stream(0, None, bytes(1024 - 12), start, stop, 2)
            self.assertEqual([times, last, size], [[10, 20], bounds[-1][1], 1024])
            self.assertEqual([c.args[2] for c in exchange.await_args_list], [1, 2, 3, 4])
            for delayed in [[(start, start + 10)], [*bounds[:-1], (stop, stop + 10)]]:
                exchange.side_effect = delayed
                with self.assertRaises(TimeoutError):
                    await echo.paced_stream(0, None, bytes(1024 - 12), start, stop, 2)

    @unittest.skipUnless(importlib.util.find_spec("websockets"), "requires websockets")
    async def test_paused_frame_splits_one_message_and_checks_the_reply(self):
        for size, header in [(64, 6), (1024, 8), (65536, 14)]:
            for n in [0, 1, size + 3]:
                socket = Mock(drain=AsyncMock(), recv=AsyncMock())
                socket.transport.get_write_buffer_size.return_value = 0
                padding = [bytes(size - 12)]
                with patch.object(echo.asyncio, "sleep", new=AsyncMock()):
                    pending = await echo.pause_frames([(0, socket)], padding, n)
                first = socket.transport.write.call_args.args[0]
                self.assertEqual(len(first), header + n)
                self.assertEqual(first[0], 0x82)
                self.assertTrue(first[1] & 0x80)
                self.assertEqual(len(pending[0][1]), size + 4 - n)
                request, expected = echo.record_pair(0, 0, padding[0])
                mask = first[header - 4:header]
                body = first[header:] + pending[0][1]
                decoded = bytes(b ^ mask[i % 4] for i, b in enumerate(body))
                self.assertEqual(decoded, request)
                socket.recv.side_effect = [expected]
                await echo.finish_frame(*pending[0])
                self.assertEqual(socket.transport.write.call_args.args[0], pending[0][1])
                socket.recv.side_effect = [expected[:-1] + b"x"]
                with self.assertRaises(ValueError):
                    await echo.finish_frame(*pending[0])

    async def test_fragmented_response_checks_the_stream_sequence_and_payload(self):
        socket = AsyncMock()
        body = struct.pack("!IQ", 7, 31) + bytes(64)
        response = echo.soak.CANARY + body
        framed = struct.pack("!I", len(response)) + response
        socket.recv.side_effect = [framed[:3], framed[3:12], framed[12:]]
        await echo.exchange(7, socket, 31, bytes(64))
        socket.send.assert_awaited_once_with(struct.pack("!I", len(body)) + body)
        for index, seq, data in [(8, 31, framed), (7, 30, framed), (7, 31, framed + b"x"),
                                 (7, 31, framed[:-1] + b"x")]:
            with self.subTest(index=index, seq=seq, size=len(data)), self.assertRaises(ValueError):
                socket.recv.side_effect = [data]
                await echo.exchange(index, socket, seq, bytes(64))


if __name__ == "__main__":
    unittest.main()
