"""Exercise the latency fixture on a private loopback listener."""
from concurrent.futures import Future
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import select
import socket
import time
import unittest


spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)

HOST = "127.0.0.1"
TIMEOUT = 5
RTT_MS = 100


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
