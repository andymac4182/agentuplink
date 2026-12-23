"""Exercise the loopback data-loss fixture with synthetic opaque bytes."""

from contextlib import contextmanager
from importlib.util import module_from_spec, spec_from_file_location
import math
from pathlib import Path
import re
import socket
from types import SimpleNamespace
import tempfile
import unittest


spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
recovery = module_from_spec(spec)
spec.loader.exec_module(recovery)


HOST = "127.0.0.1"
TIMEOUT = 3
FRAGMENT = bytes(index % 251 for index in range(4096))
KIB = 1024
MIB = 1024 * KIB
TIMING_FIELDS = ("replacementTcp", "first64KiB", "first1MiB", "first4MiB",
                 "first16MiB", "first32MiB", "first64MiB", "first128MiB")


class Destination:
    def __init__(self):
        self.listener = socket.socket()
        self.listener.bind((HOST, 0))
        self.listener.listen(4)
        self.listener.settimeout(TIMEOUT)

    def accept(self):
        connection, _ = self.listener.accept()
        connection.settimeout(TIMEOUT)
        return connection

    def close(self):
        self.listener.close()

    @property
    def port(self):
        return self.listener.getsockname()[1]


@contextmanager
def layout_for(destination):
    with tempfile.TemporaryDirectory() as temporary:
        config = Path(temporary) / "client-a.toml"
        peer_config = Path(temporary) / "client-b.toml"
        original = f'relay_url = "wss://{HOST}:{destination.port}/v1/tunnel/control"\n'
        config.write_text(original)
        peer_config.write_text(original)
        yield SimpleNamespace(client_a_config=config, client_b_config=peer_config,
                              device_port=destination.port), config, original


def proxy_port(config):
    match = re.search(r"relay_url = \"wss://127\.0\.0\.1:([0-9]+)/", config.read_text())
    if match is None:
        raise AssertionError("A endpoint was not rewritten")
    return int(match.group(1))


def receive(connection, length):
    data = bytearray()
    while len(data) < length:
        chunk = connection.recv(length - len(data))
        if not chunk:
            break
        data.extend(chunk)
    return bytes(data)


def eof(connection):
    try:
        return connection.recv(1)
    except ConnectionResetError:
        return b""


class RecoveryFixtureTests(unittest.TestCase):
    def fragmented_transfer(self, source, sink, length):
        sent = 0
        while sent < length:
            piece = FRAGMENT[: min(len(FRAGMENT), length - sent)]
            source.sendall(piece)
            self.assertEqual(receive(sink, len(piece)), piece)
            sent += len(piece)

    def timing_state(self, counters):
        state = counters.timing_ms()
        self.assertIsInstance(state, dict)
        self.assertTrue(set(state).issubset(TIMING_FIELDS))
        for value in state.values():
            self.assertIn(type(value), (int, float))
            self.assertTrue(math.isfinite(value))
            self.assertGreaterEqual(value, 0)
        return state

    def run_profile(self, profile, rtt_ms=0):
        destination = Destination()
        try:
            with layout_for(destination) as (layout, config, original):
                context = (recovery.delayed_recovery(layout, profile, 1, rtt_ms)
                           if rtt_ms else recovery.interrupt_data_socket(layout, profile, 1))
                with context as result:
                    counters, delay = result if rtt_ms else (result, None)
                    port = proxy_port(config)
                    self.assertNotEqual(config.read_text(), original)

                    if rtt_ms:
                        peer_port = proxy_port(layout.client_b_config)
                        self.assertNotIn(peer_port, (port, destination.port))
                        with socket.create_connection((HOST, peer_port), TIMEOUT) as peer, destination.accept() as back:
                            peer.sendall(b"peer")
                            self.assertEqual(receive(back, 4), b"peer")
                            back.sendall(b"reply")
                            self.assertEqual(receive(peer, 5), b"reply")

                    control = socket.create_connection((HOST, port), TIMEOUT)
                    relay_control = destination.accept()
                    control.sendall(b"control")
                    self.assertEqual(receive(relay_control, 7), b"control")
                    relay_control.sendall(b"ready")
                    self.assertEqual(receive(control, 5), b"ready")
                    self.assertEqual(self.timing_state(counters), {})

                    data = socket.create_connection((HOST, port), TIMEOUT)
                    relay_data = destination.accept()
                    body = bytes(index % 251 for index in range(1024 + 17))
                    if profile == "download":
                        data.sendall(body)
                        self.assertEqual(receive(relay_data, 1024), body[:1024])
                    else:
                        relay_data.sendall(body)
                        self.assertEqual(receive(data, 1024), body[:1024])
                    self.assertEqual(eof(data), b"")
                    self.assertEqual(eof(relay_data), b"")
                    data.close()
                    relay_data.close()
                    self.assertEqual(self.timing_state(counters), {})

                    replacement = socket.create_connection((HOST, port), TIMEOUT)
                    relay_replacement = destination.accept()
                    if profile == "download":
                        wrong_source, wrong_sink = relay_replacement, replacement
                        matching_source, matching_sink = replacement, relay_replacement
                    else:
                        wrong_source, wrong_sink = replacement, relay_replacement
                        matching_source, matching_sink = relay_replacement, replacement
                    self.fragmented_transfer(wrong_source, wrong_sink, len(FRAGMENT))
                    replacement_state = self.timing_state(counters)
                    self.assertEqual(list(replacement_state), ["replacementTcp"])
                    self.fragmented_transfer(control, relay_control, MIB)
                    self.fragmented_transfer(wrong_source, wrong_sink, MIB)
                    self.assertEqual(self.timing_state(counters), replacement_state)

                    self.fragmented_transfer(matching_source, matching_sink, 64 * KIB - 1)
                    self.assertEqual(self.timing_state(counters), replacement_state)
                    self.fragmented_transfer(matching_source, matching_sink, 1)
                    at_64kib = self.timing_state(counters)
                    self.assertEqual(set(at_64kib), {"replacementTcp", "first64KiB"})
                    self.assertLessEqual(at_64kib["replacementTcp"], at_64kib["first64KiB"])

                    self.fragmented_transfer(matching_source, matching_sink, MIB - 64 * KIB - 1)
                    self.assertEqual(self.timing_state(counters), at_64kib)
                    self.fragmented_transfer(matching_source, matching_sink, 1)
                    at_1mib = self.timing_state(counters)
                    self.assertEqual(tuple(at_1mib), TIMING_FIELDS[:3])
                    self.assertLessEqual(at_1mib["replacementTcp"], at_1mib["first64KiB"])
                    self.assertLessEqual(at_1mib["first64KiB"], at_1mib["first1MiB"])
                    self.assertEqual(at_1mib["replacementTcp"], replacement_state["replacementTcp"])
                    self.assertEqual(at_1mib["first64KiB"], at_64kib["first64KiB"])
                    self.fragmented_transfer(matching_source, matching_sink, len(FRAGMENT))
                    self.assertEqual(self.timing_state(counters), at_1mib)

                    self.fragmented_transfer(matching_source, matching_sink, 3 * MIB - len(FRAGMENT))
                    at_4mib = self.timing_state(counters)
                    self.assertEqual(tuple(at_4mib), TIMING_FIELDS[:4])
                    self.assertLessEqual(at_4mib["first1MiB"], at_4mib["first4MiB"])
                    replacement.sendall(b"replacement")
                    self.assertEqual(receive(relay_replacement, 11), b"replacement")
                    relay_replacement.sendall(b"continued")
                    self.assertEqual(receive(replacement, 9), b"continued")
                    replacement.close()
                    relay_replacement.close()
                    control.close()
                    relay_control.close()
                self.assertEqual((counters.connections, counters.interruptions), (3, 1))
                final_state = self.timing_state(counters)
                self.assertEqual(final_state, at_4mib)
                for name, value in vars(counters).items():
                    with self.subTest(counter=name):
                        if name == "crossings_ns":
                            self.assertEqual(len(value), 3)
                            self.assertTrue(all(type(stamp) is int for stamp in value))
                        else:
                            self.assertTrue(value is None or type(value) in (int, float))
                self.assertEqual(config.read_text(), original)
                self.assertEqual(layout.client_b_config.read_text(), original)
                if rtt_ms:
                    self.assertIsNotNone(delay)
                    self.assertEqual(delay["connections"], 4)
                    self.assertEqual(len(delay["socketStartMs"]), 4)
                    for direction in ("toRelay", "toExit"):
                        self.assertTrue(0 < delay[direction]["maxPendingChunks"] <= recovery.TUNNEL_DELAY_CHUNKS)
                        self.assertTrue(0 < delay[direction]["maxPendingBytes"] <= recovery.TUNNEL_DELAY_BYTES)
        finally:
            destination.close()

    def test_milestones_are_cumulative_and_bounded(self):
        counters = recovery.RecoveryCounters()
        counters.connections, counters.interruptions = 3, 1
        counters.cut_ns = counters.replacement_ns = recovery.time.monotonic_ns()
        thresholds = [64 * KIB, MIB, 4 * MIB, 16 * MIB, 32 * MIB, 64 * MIB, 128 * MIB]
        for i, threshold in enumerate(thresholds, start=1):
            self.assertTrue(counters.observe_bytes(threshold - counters.replacement_bytes - 1))
            self.assertEqual(tuple(self.timing_state(counters)), TIMING_FIELDS[:i])
            self.assertEqual(counters.observe_bytes(1), i < len(thresholds))
            self.assertEqual(tuple(self.timing_state(counters)), TIMING_FIELDS[:i + 1])
        all_marks = self.timing_state(counters)
        self.assertEqual(list(all_marks.values()), sorted(all_marks.values()))
        self.assertFalse(counters.observe_bytes(1024 * MIB))
        self.assertEqual(self.timing_state(counters), all_marks)
        self.assertEqual(counters.replacement_bytes, thresholds[-1])
        counters.connections += 1
        self.assertEqual(counters.timing_ms(), {})

    def test_download_breaks_exit_to_relay(self):
        self.run_profile("download")

    def test_upload_breaks_relay_to_exit(self):
        self.run_profile("upload")

    def test_small_tunnel_delay_keeps_cut_and_replacement_counters_bounded(self):
        self.run_profile("download", 5)

    def test_config_is_restored_when_body_fails(self):
        destination = Destination()
        try:
            with layout_for(destination) as (layout, config, original):
                for ms in (0, 10):
                    with self.subTest(ms=ms), self.assertRaisesRegex(RuntimeError, "synthetic failure"):
                        with recovery.delayed_recovery(layout, "download", 1, ms) as (_, stats):
                            self.assertNotEqual(config.read_text(), original)
                            self.assertEqual(layout.client_b_config.read_text() == original, ms == 0)
                            self.assertEqual(stats is None, ms == 0)
                            raise RuntimeError("synthetic failure")
                    self.assertEqual(config.read_text(), original)
                    self.assertEqual(layout.client_b_config.read_text(), original)
        finally:
            destination.close()

    def test_profile_and_threshold_are_restricted(self):
        destination = Destination()
        try:
            with layout_for(destination) as (layout, _, _):
                with recovery.delayed_recovery(layout, "download", 1, 0) as (cut, delay):
                    self.assertIsInstance(cut, recovery.RecoveryCounters)
                    self.assertIsNone(delay)
                for profile in ("small", "medium", ""):
                    with self.subTest(profile=profile), self.assertRaises(ValueError):
                        recovery.interrupt_data_socket(layout, profile, 1).__enter__()
                for threshold in (0, -1, 1.0, True):
                    with self.subTest(threshold=threshold), self.assertRaises(ValueError):
                        recovery.interrupt_data_socket(layout, "download", threshold).__enter__()
                for rtt_ms in (-1, 351, 1.0, True):
                    with self.subTest(rtt_ms=rtt_ms), self.assertRaises(ValueError):
                        recovery.delayed_recovery(layout, "download", 1, rtt_ms).__enter__()
        finally:
            destination.close()


if __name__ == "__main__":
    unittest.main()
