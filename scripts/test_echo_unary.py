"""Integrity and pairing checks for the keep-alive echo diagnostic."""

import importlib.util
from pathlib import Path
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, patch

spec = importlib.util.spec_from_file_location("unary", Path(__file__).with_name("echo-unary.py"))
unary = importlib.util.module_from_spec(spec)
spec.loader.exec_module(unary)


class Unary(unittest.IsolatedAsyncioTestCase):
    async def test_require_success_and_the_exact_reply_on_each_connection(self):
        conn = AsyncMock()
        payload = struct.pack("!IQ", 3, 17) + b"test"
        expected = unary.echo.soak.CANARY + payload
        conn.request.return_value = (200, {}, expected)
        await unary.exchange(conn, "/echo", {}, 3, 17, b"test")
        conn.request.assert_awaited_once_with("POST", "/echo", {}, payload)
        for status, reply in [(200, payload), (503, expected), (200, expected[:-1])]:
            conn.request.return_value = (status, {}, reply)
            with self.assertRaises(unary.BadReply):
                await unary.exchange(conn, "/echo", {}, 3, 17, b"test")
        conn.request.return_value = (200, {}, expected)
        for client, seq in [(2, 17), (3, 18)]:
            with self.assertRaises(unary.BadReply):
                await unary.exchange(conn, "/echo", {}, client, seq, b"test")

    def test_drain_requires_two_sockets_and_no_remaining_work(self):
        values = dict(device_sessions=1, device_sockets=2, streams=0, queue_bytes=0, replay_bytes=0)
        metrics = {"tunnel_relay_" + key: value for key, value in values.items()}
        with patch.object(unary.echo.soak, "scrape_metrics", return_value=metrics):
            stack = SimpleNamespace(metrics_port=1)
            unary.check_drained(stack)
            for key, value in list(metrics.items()):
                with patch.dict(metrics, {key: value + 1}), self.assertRaises(ValueError):
                    unary.check_drained(stack)

    def test_order_alternates_and_allocation_runs_keep_their_own_round_count(self):
        args = SimpleNamespace(modes=["timing", "alloc"], sizes=[1024, 65536],
                               pairs=2, clients=16, rounds=None)
        rows = list(unary.schedule(args))
        self.assertEqual(len(rows), 16)
        for group, rounds in [(rows[:8], 96), (rows[8:], 16)]:
            self.assertEqual({r["rounds"] for r in group}, {rounds})
            self.assertEqual([r["build"] for r in group], ["before", "after"] * 2
                             + ["after", "before"] * 2)
            self.assertEqual([r["bytes"] for r in group], [1024] * 2 + [65536] * 4 + [1024] * 2)


if __name__ == "__main__":
    unittest.main()
