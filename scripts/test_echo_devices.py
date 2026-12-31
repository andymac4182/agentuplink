"""Checks for matched, complete four-device echo measurements."""

import argparse
import contextlib
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

spec = importlib.util.spec_from_file_location("devices", Path(__file__).with_name("echo-devices.py"))
devices = importlib.util.module_from_spec(spec)
spec.loader.exec_module(devices)
echo = devices.echo


class Schedule(unittest.TestCase):
    def test_counterbalanced_pairs_including_an_additional_pair(self):
        args = argparse.Namespace(first=3, pairs=2, per_device=[16, 64], rounds=128,
                                  modes=["heap", "plain"])
        rows = list(devices.schedule(args))
        self.assertEqual(len(rows), 16)
        for i, mode in enumerate(args.modes):
            group = rows[i * 8:(i + 1) * 8]
            self.assertTrue(all(row["kind"] == mode and row["heap"] == (mode == "heap")
                                for row in group))
            self.assertEqual([(r["pair"], r["per_device"], r["version"]) for r in group], [
                (3, 16, "starting"), (3, 16, "revised"), (3, 64, "starting"), (3, 64, "revised"),
                (4, 64, "revised"), (4, 64, "starting"), (4, 16, "revised"), (4, 16, "starting"),
            ])

    def test_each_route_uses_its_own_principal(self):
        stack = SimpleNamespace(devices={"b": dict(id="device", echo="service")},
                                users={"b": dict(subject="second")}, token=Mock(),
                                work=Path("."), consumer_port=1234)
        url, _, token = echo.connection(stack, "b")
        self.assertTrue(url.endswith("/devices/device/services/service/stream"))
        stack.token.assert_called_once_with("second", "echo:invoke", min_remaining=120)
        self.assertIs(token, stack.token.return_value)


class Measurements(unittest.IsolatedAsyncioTestCase):
    async def test_wrong_canary_fails_with_the_right_stream_sequence_and_body(self):
        self.assertEqual(len({devices.canary(n) for n in devices.DEVICES}), 4)
        _, other_device = echo.record_pair(7, 4, b"sample", devices.canary("a"))
        ws = AsyncMock()
        ws.recv.return_value = other_device
        with self.assertRaises(ValueError):
            await echo.exchange(7, ws, 4, b"sample", devices.canary("b"))

    async def test_timeout_keeps_the_last_counters_without_unrelated_fields(self):
        busy = dict(device_sessions=4, device_sockets=8, queue_bytes=1, replay_bytes=0, streams=64)
        row = {"heap": True}
        with patch.object(devices.asyncio, "sleep", AsyncMock(side_effect=[None, TimeoutError])), \
             patch.object(echo, "checkpoint", return_value=dict(busy, unrelated=9)):
            with self.assertRaises(TimeoutError):
                await devices.checkpoint(None, {}, row, "drained", 64)
        self.assertEqual(row, dict(busy, phase="drained", heap=True))

    async def test_a_snapshot_that_drifted_fails_and_reports_only_counts(self):
        clear = dict(device_sessions=4, device_sockets=8, queue_bytes=0, replay_bytes=0, streams=64)
        for key in devices.METRICS:
            with self.subTest(key=key):
                changed = dict(clear, **{key: clear[key] + 1}, extraneous="private")
                row = dict(heap=True)
                with patch.object(devices.asyncio, "sleep", AsyncMock()), \
                     patch.object(echo, "checkpoint", side_effect=[clear, changed]):
                    with self.assertRaises(devices.Unsettled):
                        await devices.checkpoint(None, {}, row, "open", 64)
                self.assertEqual(row[key], changed[key])
                self.assertNotIn("extraneous", row)
                self.assertEqual(row["phase"], "open")
                self.assertNotIn("all_open", row)

    async def test_every_stream_exchanges_once_per_round_and_closes_before_the_last_sample(self):
        opened = set()
        events = []
        stack = SimpleNamespace(relay=SimpleNamespace(pid=99),
                                devices={n: {"proc": SimpleNamespace(pid=i)}
                                         for i, n in enumerate(devices.DEVICES, 1)})

        @contextlib.asynccontextmanager
        async def clients(device, ids):
            opened.update(ids)
            try:
                yield [(i, device) for i in ids]
            finally:
                opened.difference_update(ids)

        async def exchange(i, name, seq, padding, marker):
            self.assertEqual(marker, devices.canary(name))
            self.assertEqual(name, devices.DEVICES[i // 2])
            events.append((seq, i))
            return (1, 1001)

        async def checkpoint(stack, pids, row, stage, streams):
            self.assertEqual(len(pids), 5)
            self.assertEqual(len(opened), streams)
            row["all_" + stage] = {"idle": 2, "open": 10, "drained": 16, "closed": 3}[stage]
            row["relay_" + stage] = row["all_" + stage] // 2

        peaks = dict(both_rss=40, both_physical=30, relay_rss=22, relay_physical=11)
        row = dict(per_device=2, heap=True, rounds=3)
        with patch.object(devices, "checkpoint", checkpoint), \
             patch.object(echo, "monitor", return_value=contextlib.nullcontext(peaks)), \
             patch.object(echo, "connection", lambda stack, name: name), \
             patch.object(echo, "clients", clients), patch.object(echo, "exchange", exchange), \
             patch.object(echo, "CLOCK", side_effect=[1, echo.SECOND + 1]):
            await devices.measure(stack, row)
        self.assertCountEqual(events, [(s, i) for s in range(3) for i in range(8)])
        self.assertEqual((row["count"], row["rps"], row["p99"]), (24, 24.0, .001))
        self.assertEqual((row["all_retained"], row["relay_retained"]), (6, 3))
        self.assertEqual(row["all_peak_rss"], 40)
        self.assertFalse(set(row).difference(devices.FIELDS))


if __name__ == "__main__":
    unittest.main()
