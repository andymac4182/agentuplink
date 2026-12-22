#!/usr/bin/env python3
"""Verify HTTP retirement when a physical ACK is delayed past five seconds.

This local-only test passes TLS through unchanged. It never parses or saves
socket contents. The synthetic service starts the hold before it replies.
"""
import argparse
import asyncio
import http.client
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import re
import tempfile
from threading import Event
import time

spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)
demo = load.demo


class DataHold:
    """Only the first data connection to exit A, only from owner to exit."""

    def __init__(self):
        self.connections = 0
        self.request_seen = Event()
        self.blocked = Event()
        self.release = Event()
        self.timed_out = Event()

    async def forward(self, reader, outbound, back, writer):
        self.connections += 1
        data = self.connections == 2  # control is established first

        async def copy(source, target, hold):
            while block := await source.read(65536):
                if hold and self.request_seen.is_set() and not self.release.is_set():
                    self.blocked.set()
                    if not await asyncio.to_thread(self.release.wait, 15):
                        self.timed_out.set()
                        return
                target.write(block)
                await target.drain()
            target.write_eof()

        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(copy(reader, outbound, False))
            tasks.create_task(copy(back, writer, data))


def released(port):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/metrics")
        response = conn.getresponse()
        load.require(response.status == 200, "Relay metrics unavailable.")
        match = re.search(rb'^tunnel_relay_http_reclamation_total\{event="released"\} (\d+)$',
                          response.read(2**20), re.MULTILINE)
        load.require(match is not None, "Missing HTTP slot counter.")
        return int(match.group(1))
    finally:
        conn.close()


def exercise(layout, port, hold):
    class ObservedStatus(demo.Status):
        def do_GET(self):
            self.server.receipts += 1
            if self.server.armed:
                hold.request_seen.set()
            super().do_GET()

    class Stack(load.LoadStack):
        def _start_status(self):
            demo.LocalDemo._start_status(self)
            for fixture in self.status.values():
                fixture.server.receipts = 0
                fixture.server.armed = False
                fixture.server.RequestHandlerClass = ObservedStatus

    path = layout.client_a_config
    original = path.read_text()
    url = f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
    load.require(original.count(url) == 1, "Unexpected loopback tunnel configuration.")
    demo.prepare._write(path, original.replace(url, f"wss://127.0.0.1:{port}/v1/tunnel/control"))
    stack = Stack(layout, "small", 0)
    try:
        stack.start()
        load.require(hold.connections == 2, "Expected one control and one data socket.")
        before = stack.snapshots()
        origin = stack.status["a"].server
        baseline = sum(fixture.server.receipts for fixture in stack.status.values())
        demo._wait_for(lambda: released(stack.metrics) == baseline, timeout=5,
                       message="Warm-up calls did not release their journal slots.")
        calls = origin.receipts
        origin.armed = True
        load.require(stack.probe("a") == "local-demo-a", "Held request failed.")
        load.require(hold.blocked.wait(2), "No owner data was held after service dispatch.")
        # No other requests are running. This slot can only be released by
        # the exit after both terminal proofs and the actual writer barrier.
        start = time.monotonic()
        deadline = start + 6
        while released(stack.metrics) != baseline + 1 and time.monotonic() < deadline:
            time.sleep(0.05)
        load.require(released(stack.metrics) == baseline + 1,
                     "No confirmed slot release while the data ACK was held.")
        time.sleep(max(0, deadline - time.monotonic()))
        load.require(not hold.timed_out.is_set() and stack.snapshots() == before,
                     "Session changed while the ACK was held.")
        hold.release.set()
        load.require(stack.probe("a") == "local-demo-a", "Follow-up request failed.")
        demo._wait_for(lambda: released(stack.metrics) == baseline + 2, timeout=5,
                       message="The follow-up request did not retire.")
        load.require(origin.receipts == calls + 2 and hold.connections == 2
                     and not hold.timed_out.is_set() and stack.snapshots() == before,
                     "Unexpected redispatch, recovery or extra socket.")
        print("HTTP retirement passed with a six-second data hold, two receipts and unchanged sessions.")
    finally:
        hold.release.set()
        stack.cleanup()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, default=load.ROOT / "target/debug")
    args = parser.parse_args()
    load.prepare_environment()
    with tempfile.TemporaryDirectory(prefix="au-retirement-", dir="/tmp") as temp:
        layout = demo._build_layout(Path(temp), bin_dir=args.bin_dir.resolve(),
                                    consumer_algorithm=demo.prepare.ML_DSA_65)
        load._configure_http_windows(layout, 1024, True, "small-256")
        load._apply_http_window_config(layout.root / "relay/relay.toml", {"http_open_reservations": True},
                                       section=None, label="relay")
        hold = DataHold()
        with load.loopback_port(layout.device_port, 3, hold.forward) as port:
            exercise(layout, port, hold)


if __name__ == "__main__":
    try:
        main()
    except (load.LoadError, demo.DemoError) as exc:
        raise SystemExit(str(exc)) from None
    except Exception as exc:
        raise SystemExit(f"HTTP retirement setup or check failed ({type(exc).__name__}).") from None
