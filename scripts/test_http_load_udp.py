"""Tests for the bounded local UDP delay fixture."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import select
import socket
import threading
import time
import unittest
from unittest.mock import Mock, patch


spec = spec_from_file_location("http_load_udp", Path(__file__).with_name("http_load_udp.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)

HOST = "127.0.0.1"
TIMEOUT = 3.0


class UdpEcho:
    """A synthetic local relay that records only peer endpoints."""

    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind((HOST, 0))
        self.socket.setblocking(False)
        self.port = self.socket.getsockname()[1]
        self.stop = threading.Event()
        self.peers = []
        self.thread = threading.Thread(target=self._serve, name="http-load-udp-echo", daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.stop.set()
        self.thread.join(TIMEOUT)
        self.socket.close()

    def _serve(self):
        while not self.stop.is_set():
            readable, _, _ = select.select([self.socket], [], [], 0.05)
            if not readable:
                continue
            try:
                data, peer = self.socket.recvfrom(load.UDP_MAX_DATAGRAM_BYTES)
            except BlockingIOError:
                continue
            self.peers.append(peer)
            self.socket.sendto(data, peer)


def receive(client, count=1):
    result = []
    client.settimeout(TIMEOUT)
    while len(result) < count:
        result.append(client.recvfrom(load.UDP_MAX_DATAGRAM_BYTES)[0])
    return result


class UdpDelayTests(unittest.TestCase):
    def test_fast_rotations_exhaust_mappings_until_the_old_pair_is_idle(self):
        stats = load.tunnel_delay_stats()
        listener = Mock()
        destination = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(destination.close)
        destination.bind((HOST, 0))
        proxy = load._UdpDelayLoop(
            listener, None, None, destination.getsockname()[1], .1, 6, stats, None, None, []
        )
        self.addCleanup(proxy.selector.close)

        def cleanup():
            for association in list(proxy.associations.values()):
                proxy._close_association(association, count_drops=False)

        self.addCleanup(cleanup)
        # Two exits have four live sockets and two retired UDP source ports.
        sources = [(HOST, 12000 + i) for i in range(8)]
        for source in sources[:6]:
            self.assertIsNotNone(proxy._new_association(source, 0.0))
        live = [proxy.associations[source] for source in sources[:4]]
        packet = bytes(1200)

        def offer_pair(now):
            for association in live:
                association.last_activity = now
            listener.recvfrom.side_effect = [
                (packet, sources[6]), (packet, sources[7]), BlockingIOError()
            ]
            with patch.object(load.time, "monotonic", return_value=now):
                proxy._drain_listener()

        offer_pair(12.0)
        offer_pair(29.999)
        self.assertEqual(set(proxy.associations), set(sources[:6]))
        self.assertEqual(stats["toRelay"]["fullEvents"], 4)
        self.assertEqual(stats["toRelay"]["droppedBytes"], 4800)
        self.assertEqual(stats["toRelay"]["maxPendingBytes"], 0)

        offer_pair(30.0)
        self.assertEqual(set(proxy.associations), set(sources[:4] + sources[6:]))
        self.assertTrue(all(proxy.associations[p.client] is p for p in live))
        self.assertEqual(stats["connections"], 8)
        self.assertEqual(stats["toRelay"]["droppedDatagrams"], 4)
        self.assertEqual(stats["toRelay"]["maxPendingBytes"], 2400)

    def test_retry_preserves_the_original_delivery_deadline(self):
        stats = load.tunnel_delay_stats()
        proxy = load._UdpDelayLoop(None, None, None, 1234, .1, 6, stats, None, None, [])
        self.addCleanup(proxy.selector.close)
        upstream = Mock()
        upstream.send.side_effect = [BlockingIOError(), 1]
        peer = load._Association((HOST, 1235), upstream, 10.0)
        proxy.associations[peer.client] = peer
        self.assertTrue(proxy._enqueue(peer, "toRelay", b"x", 10.0))
        with patch.object(load.time, "monotonic", return_value=10.11):
            proxy._deliver_due(10.11)
            self.assertGreater(proxy._next_timeout(10.11), 0)
            proxy._deliver_due(10.11)
            self.assertEqual(upstream.send.call_count, 1)
        with patch.object(load.time, "monotonic", return_value=10.12):
            proxy._deliver_due(10.12)
        self.assertEqual(stats["toRelay"]["maxLateMs"], 20)
        self.assertEqual(stats["toRelay"]["droppedDatagrams"], 0)
        self.assertFalse(peer.to_relay)

    def test_round_trip_has_the_requested_two_way_delay(self):
        with UdpEcho() as echo:
            stats = load.tunnel_delay_stats()
            with load.delayed_udp_port(echo.port, 100, 6, tunnel_stats=stats) as port:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    started = time.monotonic()
                    client.sendto(b"round-trip", (HOST, port))
                    self.assertEqual(receive(client), [b"round-trip"])
                    elapsed = time.monotonic() - started
                finally:
                    client.close()
            self.assertGreaterEqual(elapsed, 0.085)
            self.assertEqual(stats["connections"], 1)
            self.assertEqual(stats["socketStartMs"], [0.0])
            self.assertEqual(stats["toRelay"]["droppedDatagrams"], 0)
            self.assertEqual(stats["toExit"]["droppedDatagrams"], 0)

    def test_overlapping_datagrams_remain_bounded_and_ordered(self):
        with UdpEcho() as echo:
            stats = load.tunnel_delay_stats()
            with load.delayed_udp_port(echo.port, 100, 6, tunnel_stats=stats) as port:
                client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    for value in range(8):
                        client.sendto(bytes([value]), (HOST, port))
                    started = time.monotonic()
                    self.assertEqual(receive(client, 8), [bytes([x]) for x in range(8)])
                    elapsed = time.monotonic() - started
                finally:
                    client.close()
            # The first datagram has already waited for the one-way delay. The
            # remaining datagrams overlap rather than paying eight serial waits.
            self.assertLess(elapsed, 0.18)
            self.assertEqual(stats["toRelay"]["droppedDatagrams"], 0)
            self.assertEqual(stats["toExit"]["droppedDatagrams"], 0)

    def test_two_client_endpoints_use_isolated_upstream_sockets(self):
        with UdpEcho() as echo:
            stats = load.tunnel_delay_stats()
            with load.delayed_udp_port(echo.port, 20, 6, tunnel_stats=stats) as port:
                clients = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
                try:
                    for index, client in enumerate(clients):
                        client.sendto(f"peer-{index}".encode(), (HOST, port))
                    self.assertEqual(receive(clients[0]), [b"peer-0"])
                    self.assertEqual(receive(clients[1]), [b"peer-1"])
                finally:
                    for client in clients:
                        client.close()
            self.assertEqual(stats["connections"], 2)
            self.assertEqual(len({peer[1] for peer in echo.peers}), 2)

    def test_overflow_increments_drop_and_full_counters(self):
        with UdpEcho() as echo:
            stats = load.tunnel_delay_stats()
            with patch.object(load, "UDP_DELAY_BYTES", 4), patch.object(load, "UDP_DELAY_DATAGRAMS", 2):
                with load.delayed_udp_port(echo.port, 200, 6, tunnel_stats=stats) as port:
                    client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        for value in range(8):
                            client.sendto(bytes([value]) * 4, (HOST, port))
                        deadline = time.monotonic() + TIMEOUT
                        while (
                            stats["toRelay"]["droppedDatagrams"] == 0
                            and time.monotonic() < deadline
                        ):
                            time.sleep(0.005)
                    finally:
                        client.close()
            relay = stats["toRelay"]
            self.assertGreater(relay["droppedDatagrams"], 0)
            self.assertGreater(relay["fullEvents"], 0)
            self.assertLessEqual(relay["maxPendingBytes"], 4)

    def test_idle_association_is_reclaimed_and_context_cleans_up(self):
        with UdpEcho() as echo:
            stats = load.tunnel_delay_stats()
            with patch.object(load, "UDP_IDLE_RECLAIM_SECONDS", 0.05):
                started = time.monotonic()
                with load.delayed_udp_port(echo.port, 20, 1, tunnel_stats=stats) as port:
                    first = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        first.sendto(b"first", (HOST, port))
                        self.assertEqual(receive(first), [b"first"])
                    finally:
                        first.close()
                    # Leave the first association quiet long enough for the
                    # bounded idle reclaimer to release its slot.
                    time.sleep(0.15)
                    second = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    try:
                        second.sendto(b"second", (HOST, port))
                        self.assertEqual(receive(second), [b"second"])
                    finally:
                        second.close()
                self.assertLess(time.monotonic() - started, 1.0)

            # The listener was closed by the context manager. A datagram can
            # be accepted by the kernel on some platforms, but no reply can
            # come back through the fixture.
            client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            client.settimeout(0.2)
            try:
                client.sendto(b"closed", (HOST, port))
                with self.assertRaises((socket.timeout, ConnectionRefusedError, OSError)):
                    client.recvfrom(32)
            finally:
                client.close()


if __name__ == "__main__":
    unittest.main()
