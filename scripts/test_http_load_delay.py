"""Exercise the latency fixture on a private loopback listener."""
from concurrent.futures import Future
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import select
import socket
import time
import unittest
from unittest.mock import patch


spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)

HOST = "127.0.0.1"
TIMEOUT = 5
RTT_MS = 100


class FleetDelayReportingTests(unittest.TestCase):
    def test_both_named_pairs_and_both_directions_required_across_shared_stages(self):
        for connections, chunks, size, full in ((4, 2, 420, 0), (3, 2, 420, 0), (6, 0, 420, 0),
                                                 (6, 2, 0, 0), (6, 2, 420, 1)):
            with self.subTest(connections=connections, chunks=chunks, size=size, full=full):
                result = dict(fleet=dict(delayScope="active_exits"), steps=[dict(failures=[]) for _ in range(4)])
                stats = load.tunnel_delay_stats()
                stats["connections"] = connections
                stats["toRelay"].update(maxPendingChunks=chunks, maxPendingBytes=size, fullEvents=full)
                stats["toExit"].update(maxPendingChunks=1, maxPendingBytes=210)
                load.record_tunnel_delay(result, "all", stats)
                self.assertEqual(result["tunnelDelay"]["profiles"], {"all": stats})
                for step in result["steps"]:
                    self.assertEqual(step["failures"], [] if connections == 4 else ["TUNNEL_DELAY_INVALID"])


class UdpDelayReportingTests(unittest.TestCase):
    def test_postflight_snapshot_excludes_shutdown_and_invalidates_affected_stages(self):
        for associations, drops, full in ((4, 0, 0), (6, 0, 0), (3, 0, 0), (4, 1, 0), (4, 0, 2)):
            with self.subTest(connections=associations, drops=drops, full=full):
                report = {}
                stages = [dict(failures=[]), dict(failures=[])]
                stats = load.tunnel_delay_stats()
                stats.update(connections=associations, socketStartMs=list(range(associations)))
                stats["toExit"].update(droppedDatagrams=drops)
                stats["toRelay"].update(droppedDatagrams=0, fullEvents=full)
                load.record_udp_delay(report, "small", stats, stages)
                stats["toExit"]["droppedDatagrams"] += 1
                stats["socketStartMs"].append(999)
                snapshot = report["tunnelDelay"]["profiles"]["small"]
                self.assertEqual(snapshot["toExit"]["droppedDatagrams"], drops)
                self.assertEqual(snapshot["socketStartMs"], list(range(associations)))
                self.assertEqual(report["tunnelDelay"]["queueChunks"], 65536)
                failed = bool(associations < 4 or drops or full)
                for step in stages:
                    self.assertEqual(step["failures"], ["TUNNEL_DELAY_INVALID"] if failed else [])


class TunnelFlightTests(unittest.IsolatedAsyncioTestCase):
    async def burst(self, chunks):
        # Simulate many short TLS reads becoming ready in the same event
        # loop turn. No wall-clock or socket buffer assumptions.
        written = bytearray()
        expected = bytes(index % 251 for index in range(chunks))
        incoming = iter(expected)
        eof = []

        class Reader:
            async def read(self, limit):
                if not 0 < limit <= 65536:
                    raise AssertionError("unexpected read limit")
                return bytes([item]) if (item := next(incoming, None)) is not None else b""

        class Writer:
            def write(self, data):
                written.extend(data)

            async def drain(self):
                pass

            def write_eof(self):
                eof.append(len(written))

        stats = load.tunnel_delay_stats()
        await load.delayed_direction(Reader(), Writer(), 0, stats["toRelay"])
        self.assertEqual(written, expected)
        self.assertEqual(eof, [chunks])
        self.assertEqual(stats["toExit"], load.tunnel_delay_stats()["toExit"])
        self.assertGreaterEqual(stats["toRelay"]["maxLateMs"], 0)
        return stats["toRelay"]

    async def test_short_reads_do_not_artificially_limit_an_in_flight_tunnel(self):
        stats = await self.burst(512)
        self.assertEqual(stats["maxPendingChunks"], 513)  # includes EOF
        self.assertEqual(stats["maxPendingBytes"], 512)
        self.assertEqual(stats["fullEvents"], 0)

    async def test_byte_bound_is_independent_of_short_read_count(self):
        with patch.object(load, "TUNNEL_DELAY_BYTES", 31):
            stats = await self.burst(257)
        self.assertEqual(stats["maxPendingBytes"], 31)
        self.assertLess(stats["maxPendingChunks"], load.TUNNEL_DELAY_CHUNKS)
        self.assertGreater(stats["fullEvents"], 0)

    async def test_queue_saturation_is_bounded_and_visible(self):
        stats = await self.burst(load.TUNNEL_DELAY_CHUNKS + 1)
        self.assertEqual(stats["maxPendingChunks"], load.TUNNEL_DELAY_CHUNKS)
        self.assertGreater(stats["fullEvents"], 0)


class LoopbackPortTests(unittest.TestCase):
    def test_forwarder_sends_small_writes_promptly_on_both_legs(self):
        observed = Future()

        async def inspect_streams(reader, outbound, back, writer):
            observed.set_result(tuple(
                bool(stream.get_extra_info("socket").getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY))
                for stream in (writer, outbound)
            ))

        with socket.socket() as destination:
            destination.bind((HOST, 0))
            destination.listen(1)
            with load.loopback_port(destination.getsockname()[1], 1, inspect_streams) as port:
                with socket.create_connection((HOST, port), timeout=TIMEOUT):
                    self.assertEqual(observed.result(timeout=TIMEOUT), (True, True))


    def test_every_leg_has_a_byte_bound_even_without_requested_stats(self):
        # A caller leg passes no stats. The 32-read fallback would cap a
        # distant caller far below its flow-control window.
        for requested in (None, load.tunnel_delay_stats()):
            seen = []

            async def direction(reader, writer, one_way, stats=None):
                seen.append(stats)

            with socket.socket() as listener, patch.object(load, "delayed_direction", direction):
                listener.bind((HOST, 0))
                listener.listen(1)
                listener.settimeout(TIMEOUT)
                port = load.delayed_port(listener.getsockname()[1], 2, 1, tunnel_stats=requested)
                with port as local, socket.create_connection((HOST, local), timeout=TIMEOUT):
                    listener.accept()[0].close()
                    deadline = time.monotonic() + TIMEOUT
                    while len(seen) < 2 and time.monotonic() < deadline:
                        time.sleep(0.001)
            self.assertEqual(len(seen), 2)
            self.assertTrue(all(stats is not None for stats in seen))
            if requested is not None:
                self.assertIs(seen[0], requested["toRelay"])

    def test_only_first_six_delayed_socket_starts_are_kept(self):
        stats = load.tunnel_delay_stats()
        with socket.socket() as listener:
            listener.bind((HOST, 0))
            listener.listen(8)
            listener.settimeout(TIMEOUT)
            port = load.delayed_port(listener.getsockname()[1], 2, 8, tunnel_stats=stats)
            with port as local:
                for _ in range(8):
                    with socket.create_connection((HOST, local), timeout=TIMEOUT) as sender, \
                            listener.accept()[0] as receiver:
                        receiver.settimeout(TIMEOUT)
                        sender.sendall(b"x")
                        self.assertEqual(receiver.recv(1), b"x")
        self.assertEqual(stats["connections"], 8)
        starts = stats["socketStartMs"]
        self.assertEqual(len(starts), 6)
        self.assertEqual(starts[0], 0)
        self.assertEqual(starts, sorted(starts))


class DelayedPortTests(unittest.TestCase):
    def setUp(self):
        self.listener = self.enterContext(socket.socket())
        self.listener.settimeout(TIMEOUT)
        self.listener.bind((HOST, 0))
        self.listener.listen(2)
        destination = self.listener.getsockname()[1]
        port = self.enterContext(load.delayed_port(destination, RTT_MS, maximum=1))
        self.proxy = (HOST, port)
        self.caller = self.enterContext(socket.create_connection(self.proxy, timeout=TIMEOUT))
        # A destination accept proves the first connection has been admitted.
        self.origin = self.enterContext(self.listener.accept()[0])
        self.origin.settimeout(TIMEOUT)

    def transfer(self, sender, receiver, body):
        start = time.monotonic()
        sender.sendall(body)
        sender.shutdown(socket.SHUT_WR)
        first = receiver.recv(1)
        # The first byte waits for half the requested RTT, in either
        # direction. Allow timer granularity without an upper timing bound.
        self.assertGreaterEqual(time.monotonic() - start, RTT_MS / 2000 - 0.005)
        with receiver.makefile("rb") as stream:
            # Request one byte beyond the body so this also requires EOF.
            received = first + stream.read(len(body))
            self.assertEqual(len(received), len(body))
            self.assertTrue(received == body, "the latency fixture changed the bytes")

    def test_delay_each_direction_and_keep_response_after_request_eof(self):
        # Cross the fixture's 64 KiB read boundary and preserve binary bytes.
        self.transfer(self.caller, self.origin, bytes(range(256)) * 513)
        self.transfer(self.origin, self.caller, b"reply\x00" * 11_000)

    def test_refuse_an_extra_connection_without_touching_the_admitted_one(self):
        with socket.create_connection(self.proxy, timeout=TIMEOUT) as extra:
            try:
                self.assertEqual(extra.recv(1), b"")
            except ConnectionResetError:
                pass
        self.assertFalse(select.select([self.listener], [], [], 0)[0])
        self.transfer(self.caller, self.origin, b"admitted")
        self.transfer(self.origin, self.caller, b"ok")


if __name__ == "__main__":
    unittest.main()
