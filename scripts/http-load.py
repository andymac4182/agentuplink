#!/usr/bin/env python3
"""Run measured HTTP traffic through disposable exits or the prepared AWS demo."""
from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import select
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from threading import Event
import time
import tomllib
import uuid
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "deploy/aws"))
import local_demo as demo  # noqa: E402


# Upload, reply body (before the receipt), local and live counts per step.
PROFILES = {
    "small": (0, 256, 512, 32),
    "medium": (65536, 65536, 128, 8),
    "upload": (1048576, 256, 16, 4),
    "download": (0, 4194304, 8, 4),
}
LIVE_DOMAIN = "demo.agentuplink.dev"
MIB = 1024 * 1024


class LoadError(Exception):
    """Safe, local diagnostics only."""


def require(ok, message):
    if not ok:
        raise LoadError(message)


def cli():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
          epilog="Use capacity [--selector a|b|group] for 1,000 validated requests/s per exit on every profile. "
                 "Use profile --help to diagnose CPU or allocations on disposable local processes.")
    p.set_defaults(observer=None)
    p.add_argument("target", choices=["local", "aws", "laptop"],
                   help="local stack, AWS group or AWS relay to the prepared Mac")
    p.add_argument("--profiles", default=",".join(PROFILES), help="comma-separated small,medium,upload,download")
    p.add_argument("--steps", help="concurrency levels, e.g. 1,8,32")
    length = p.add_mutually_exclusive_group()
    length.add_argument("--requests", type=int, help="count per step, per profile")
    length.add_argument("--seconds", type=int, help="duration per step, shared demo permits one small step only")
    p.add_argument("--warmup", type=int, default=2, help="untimed requests before each step")
    p.add_argument("--rate", type=int, help="cap starts per second, e.g. 250 locally or 4 on a shared route")
    p.add_argument("--require-rotation", action="store_true", help="verify each local or laptop exit rotates")
    p.add_argument("--exit-start-gap-seconds", type=int,
                   help="start B 1 to 30 seconds after A is ready (local group with --require-rotation only)")
    p.add_argument("--connection", choices=["reuse", "fresh", "h2"], default="reuse",
                   help="caller HTTP/1.1 keep-alive, new TLS for every call, or multiplexed HTTP/2")
    p.add_argument("--generator-workers", type=int, default=1,
                   help="split total concurrency across 1 to 8 caller threads (timed local HTTP/2 only)")
    p.add_argument("--h2-window-kib", type=int,
                   help="HTTP/2 caller receive credit per stream, 64 to 8192 KiB (default 5120), 0 for Node defaults")
    p.add_argument("--relay-queue-kib", type=int,
                   help="queue budget per exit session on the temporary local relay, 256 to 65536 KiB")
    p.add_argument("--exit-queue-kib", type=int,
                   help="queue budget on each temporary local exit, 256 to 8192 KiB")
    p.add_argument("--origin-close", action="store_true", help="have the local HTTP origin initiate TCP close")
    p.add_argument("--selector", choices=["group", "a", "b"], help="local only, default group")
    p.add_argument("--delay-ms", type=int, default=0, help="local origin delay, 0 to 2000")
    p.add_argument("--path-timing", action="store_true",
                   help="break down each successful call using same-host synthetic origin timings (local only)")
    p.add_argument("--caller-rtt-ms", type=int, default=0, help="add 0 to 350 ms round-trip to local HTTP/2 callers")
    p.add_argument("--tunnel-rtt-ms", type=int, default=0, help="add 0 to 350 ms round-trip to local exit sockets")
    p.add_argument("--redis-rtt-ms", type=int, default=0, help="add 0 to 20 ms round-trip to local relay catalog calls")
    p.add_argument("--min-rps", type=float, help="fail any step below this goodput")
    p.add_argument("--min-exit-rps", type=float,
                   help="minimum successful requests/s on each selected exit over the entire step")
    p.add_argument("--max-p95-ms", type=float, help="fail any step over this latency")
    p.add_argument("--max-interval-p95-ms", type=float, help="fail a one-second completion window over this p95")
    p.add_argument("--bin-dir", type=Path, help="local executables, default target/release")
    p.add_argument("--bundle", type=Path, help="private operator bundle for aws or laptop")
    p.add_argument("--out", type=Path, help="create a new directory for report.json and report.html")
    return p


def parse_command(argv):
    """Keep the capacity contract fixed, independent of the smoke-test defaults."""
    argv = sys.argv[1:] if argv is None else argv
    parser = cli()
    if argv and argv[0] == "profile":
        profile = argparse.ArgumentParser(prog=f"{parser.prog} profile", allow_abbrev=False,
            description="Instrument new loopback processes only. Timings include profiling overhead.")
        profile.add_argument("--mode", choices=["cpu", "cpu-path", "alloc-relay", "alloc-exit"], required=True,
                             help="cpu samples the relay and exit A. cpu-path profiles all seven group processes.")
        profile.add_argument("--payload", choices=list(PROFILES), required=True)
        profile.add_argument("--bin-dir", type=Path)
        profile.add_argument("--out", type=Path)
        options = profile.parse_args(argv[1:])
        if options.mode == "cpu-path":
            workload = ["--selector", "group", "--steps", "12", "--seconds", "20", "--warmup", "64",
                        "--generator-workers", "3", "--rate", "2950", "--path-timing"]
        elif options.mode == "cpu":
            workload = ["--selector", "a", "--steps", "12", "--seconds", "12", "--warmup", "16"]
        else:
            workload = ["--selector", "a", "--steps", "4", "--requests", "16", "--warmup", "0"]
        args = parser.parse_args(["local", "--connection", "h2", "--profiles", options.payload, *workload])
        args.observer, args.bin_dir, args.out = options.mode, options.bin_dir, options.out
        return args
    if not argv or argv[0] != "capacity":
        return parser.parse_args(argv)
    capacity = argparse.ArgumentParser(prog=f"{parser.prog} capacity", allow_abbrev=False,
        description="Require 1,000 validated requests/s per exit, independently for all four payload sizes. "
                    "Run both for 335s per profile including rotation, or pin one for 60s per profile.")
    capacity.add_argument("--selector", choices=["a", "b", "group"], default="group")
    capacity.add_argument("--generator-workers", type=int, default=1)
    capacity.add_argument("--out", type=Path)
    capacity.add_argument("--bin-dir", type=Path)
    options = capacity.parse_args(argv[1:])
    group = options.selector == "group"
    args = parser.parse_args([
        "local", "--profiles", ",".join(PROFILES), "--selector", options.selector, "--connection", "h2",
        "--generator-workers", str(options.generator_workers),
        "--steps", "12" if group else "16", "--warmup", "64", "--min-exit-rps", "1000",
        "--seconds", "335" if group else "60", "--rate", "2950" if group else "1800",
        *(["--require-rotation"] if group else []),
    ])
    args.bin_dir, args.out = options.bin_dir, options.out
    return args


def plan(args):
    local = args.target == "local"
    require(local or not args.path_timing, "Path timing requires the same-host local fixture.")
    require(args.relay_queue_kib is None or local and 256 <= args.relay_queue_kib <= 65536,
            "Use --relay-queue-kib only on a local stack, with 256 to 65536 KiB.")
    require(args.exit_queue_kib is None or local and 256 <= args.exit_queue_kib <= 8192,
            "Use --exit-queue-kib only on a local stack, with 256 to 8192 KiB.")
    require(args.h2_window_kib is None or args.connection == "h2" and
            (args.h2_window_kib == 0 or 64 <= args.h2_window_kib <= 8192),
            "Use --h2-window-kib with --connection h2. Set 64 to 8192 KiB or 0 for Node defaults.")
    profiles = args.profiles.split(",")
    require(len(set(profiles)) == len(profiles) and all(x in PROFILES for x in profiles),
            "Choose each of small, medium, upload or download at most once.")
    default_steps = "1,8,32" if local else ("4" if args.seconds else "1,4")
    text = args.steps if args.steps is not None else default_steps
    require(re.fullmatch(r"[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,11}", text),
            "Use up to 12 positive concurrency levels.")
    levels = list(map(int, text.split(",")))
    require(len(set(levels)) == len(levels) and max(levels) <= (128 if local else 4),
            "Concurrency must be unique, up to 128 locally or 4 on the shared demo.")
    require(1 <= args.generator_workers <= min(8, min(levels)) and
            (args.generator_workers == 1 or (local and args.connection == "h2" and args.seconds)),
            "Use 1 to 8 generator workers within every concurrency level. Multiple workers require local --connection h2 --seconds.")
    require(0 <= args.warmup <= (256 if local else 4), "Warm-up is outside the allowed range.")
    require(args.rate is None or 1 <= args.rate <= (10000 if local else 8),
            "Use up to 10,000 starts/s locally or 8 starts/s on the shared demo.")
    if args.rate is not None:
        require(args.warmup <= args.rate * 30, "Keep the paced warm-up within 30 seconds.")
        require(args.requests is None or args.requests <= args.rate * 600,
                "At this rate, specify at most 600 seconds of requests per step.")
    require(0 <= args.delay_ms <= (2000 if local else 0), "Delay is local only, up to 2000 ms.")
    require(0 <= args.caller_rtt_ms <= (350 if local and args.connection == "h2" else 0),
            "Caller delay requires local --connection h2, up to 350 ms.")
    require(0 <= args.tunnel_rtt_ms <= (350 if local else 0), "Tunnel delay is local only, up to 350 ms.")
    require(0 <= args.redis_rtt_ms <= (20 if local else 0), "Redis delay is local only, up to 20 ms.")
    require(local or args.selector is None, "Exit pinning is for the local stack.")
    require(local or args.bin_dir is None, "Custom binaries are for local mode.")
    require(not local or args.bundle is None, "Local mode creates a fresh, temporary bundle.")
    require(local or not args.origin_close, "Live synthetic origins already signal Connection: close.")
    require(args.seconds is None or 1 <= args.seconds <= (600 if local else 360),
            "Set at most 600 seconds locally or 360 on the shared demo.")
    require(local or args.seconds is None or (profiles == ["small"] and len(levels) == 1 and args.connection != "fresh"),
            "Timed demo tests require --profiles small with one level and a reusable connection.")
    require(not args.require_rotation or args.target != "aws" and (args.seconds or 0) >= 310,
            "Rotation checks require at least --seconds 310 on the local or laptop fixture.")
    require(args.exit_start_gap_seconds is None or
            local and args.selector in (None, "group") and args.require_rotation and
            1 <= args.exit_start_gap_seconds <= 30,
            "Use --exit-start-gap-seconds 1 to 30 for a local group with --require-rotation.")
    for limit in [args.min_rps, args.min_exit_rps, args.max_p95_ms, args.max_interval_p95_ms]:
        require(limit is None or math.isfinite(limit) and limit > 0, "Thresholds must be positive and finite.")
    stages = []
    total, volume = 0, 0
    for profile in profiles:
        upload, download, default, live = PROFILES[profile]
        for concurrency in levels:
            count = args.requests if args.requests is not None else (default if local else live)
            if args.seconds is None:
                if args.requests is None:
                    count = max(count, concurrency)
                require(concurrency <= count <= 1000000, "Set at least one request per worker, up to 1,000,000 per step.")
            total += count + args.warmup
            volume += (count + args.warmup) * (upload + download)
            stages.append(dict(phase=len(stages), profile=profile, concurrency=concurrency, warmup=args.warmup,
                               requests=0 if args.seconds else count, seconds=args.seconds or 0,
                               rate=args.rate or (0 if local else 8)))
    require(local or total <= 256 and volume <= 128 * MIB,
            "The shared demo allows 256 calls and 128 MiB of synthetic data per run, including warm-up.")
    return stages


def read_ready(process):
    return bool(select.select([process.stdout], [], [], 8)[0]) and process.stdout.readline(16) == b"ready\n"


async def delayed_direction(reader, writer, one_way):
    """Timestamp on arrival so the delay overlaps for bytes already in flight."""
    pending = asyncio.Queue(maxsize=32)

    async def read():
        while True:
            data = await reader.read(65536)
            await pending.put((time.monotonic() + one_way, data))
            if not data:
                return

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(read())
        while True:
            due, data = await pending.get()
            await asyncio.sleep(max(0, due - time.monotonic()))
            if not data:
                writer.write_eof()
                return
            writer.write(data)
            await writer.drain()


@contextmanager
def delayed_port(destination, rtt_ms, maximum):
    """Delay both directions between loopback endpoints without terminating TLS."""
    if not rtt_ms:
        yield destination
        return
    active = 0

    async def connect(reader, writer):
        nonlocal active
        if active >= maximum:
            writer.close()
            return
        active += 1
        outbound = None
        try:
            back, outbound = await asyncio.open_connection("127.0.0.1", destination)
            async with asyncio.TaskGroup() as directions:
                directions.create_task(delayed_direction(reader, outbound, rtt_ms / 2000))
                directions.create_task(delayed_direction(back, writer, rtt_ms / 2000))
        except* (OSError, RuntimeError):
            pass  # A closed leg closes the other. The clients own reconnects.
        finally:
            active -= 1
            if outbound:
                outbound.close()
            writer.close()

    async def serve(sock, stop):
        async with await asyncio.start_server(connect, sock=sock):
            await asyncio.to_thread(stop.wait)

    stop = Event()
    with socket.socket() as sock, ThreadPoolExecutor(max_workers=1) as worker:
        sock.bind(("127.0.0.1", 0))
        sock.listen(maximum)
        port = sock.getsockname()[1]
        future = worker.submit(asyncio.run, serve(sock, stop))
        try:
            yield port
        finally:
            stop.set()
            future.result(timeout=5)


@contextmanager
def delayed_tunnel(layout, rtt_ms):
    # Two local exits, each with two steady sockets plus one during rotation.
    with delayed_port(layout.device_port, rtt_ms, 6) as port:
        if not rtt_ms:
            yield
            return
        for path in (layout.client_a_config, layout.client_b_config):
            source = path.read_text()
            old = f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
            require(source.count(old) == 1, "Unexpected local tunnel configuration.")
            demo.prepare._write(path, source.replace(old, f"wss://127.0.0.1:{port}/v1/tunnel/control"))
        yield


@contextmanager
def delayed_catalog(layout, rtt_ms):
    """Delay the relay's TLS connections only. Keep probes and INFO direct."""
    if not rtt_ms:
        yield
        return
    path = layout.root / "relay/relay.toml"
    source = path.read_text()
    old = f'redis_url = "rediss://127.0.0.1:{layout.redis_port}/0"'
    require(source.splitlines().count(old) == 1 and source.count(old) == 1,
            "Unexpected local catalog configuration.")
    # One primary, four authorization and two maintenance connections.
    # Reserve bounded headroom for startup and reconnects.
    with delayed_port(layout.redis_port, rtt_ms, 16) as port:
        replacement = f'redis_url = "rediss://127.0.0.1:{port}/0"'
        demo.prepare._write(path, source.replace(old, replacement), 0o600)
        yield


class Origin:
    def __init__(self, port, name, upload, download, delay, close, path_timing=False):
        self.child = demo.Child("load origin", subprocess.Popen(
            ["node", str(HERE / "http-load-origin.cjs"), str(port), name, str(upload), str(download), str(delay),
             *(["--close"] if close else []), *(["--path-timing"] if path_timing else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True))
        self.finished = False
        self.last_aggregate = {"invalid": 0, "aborted": 0, "rejected": 0}
        self.counter_fields_available = None
        self.last_delta = None
        try:
            require(read_ready(self.child.process), "Could not start synthetic origin.")
        except BaseException:
            self.stop()
            raise

    def _read_summary(self):
        stream = self.child.process.stdout
        require(stream is not None and select.select([stream], [], [], 10)[0],
                "Origin receipt response timed out.")
        line = stream.readline(16 * 1024 + 1)
        require(line.endswith(b"\n") and len(line) <= 16 * 1024 + 1,
                "Origin receipt response was not bounded.")
        try:
            summary = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise LoadError("Origin receipt response was invalid.") from None
        require(isinstance(summary, dict) and
                all(type(summary.get(key, 0)) is int and 0 <= summary.get(key, 0) <= 1_000_000
                    for key in ("aborted", "rejected")) and
                type(summary.get("invalid")) is int and 0 <= summary["invalid"] <= 1_000_000 and
                isinstance(summary.get("phases"), dict) and len(summary["phases"]) <= 128,
                "Origin receipt response was invalid.")
        for phase, entry in summary["phases"].items():
            require(isinstance(phase, str) and re.fullmatch(r"[0-9]{1,2}", phase) and
                    isinstance(entry, dict), "Origin receipt response was invalid.")
            values = [entry.get(key) for key in ("received", "unique", "duplicates", "connections")]
            require(all(type(value) is int and 0 <= value <= 1_000_000 for value in values) and
                    entry["unique"] <= entry["received"] and
                    entry["duplicates"] <= entry["received"],
                    "Origin receipt response was invalid.")
        return summary

    def _aggregate_delta(self, summary):
        fields_available = all(key in summary for key in ("aborted", "rejected"))
        previous_available = getattr(self, "counter_fields_available", None)
        require(not (previous_available is True and not fields_available),
                "Origin receipt counters disappeared.")
        current = {key: summary.get(key, 0) for key in ("invalid", "aborted", "rejected")}
        previous = getattr(self, "last_aggregate", {key: 0 for key in current})
        require(all(current[key] >= previous[key] for key in current),
                "Origin receipt counters regressed.")
        delta = (None if not fields_available or previous_available is False else
                 {key: current[key] - previous[key] for key in current})
        return current, delta, fields_available

    def _command(self, command):
        require(not self.finished and command in (b"snapshot\n", b"finish\n"),
                "Origin receipt command was invalid.")
        process = self.child.process
        require(process.poll() is None and process.stdin is not None,
                "Origin receipt process exited.")
        process.stdin.write(command)
        process.stdin.flush()
        summary = self._read_summary()
        aggregate, delta, fields_available = self._aggregate_delta(summary)
        if command == b"finish\n":
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                raise LoadError("Origin receipt process did not finish.") from None
            require(process.returncode == 0, "Origin receipt process failed.")
            self.finished = True
        self.last_aggregate = aggregate
        self.counter_fields_available = fields_available
        self.last_delta = delta
        return summary

    def snapshot(self):
        return self._command(b"snapshot\n")

    def finish(self):
        return self._command(b"finish\n")

    def stop(self):
        self.child.stop()


class LoadStack(demo.LocalDemo):
    def __init__(self, layout, profile, delay, close=False, observer=None, path_timing=False, *, start_gap=None):
        super().__init__(layout)
        self.start_gap = start_gap
        self.observer = observer
        self.sizes = PROFILES[profile][:2]
        self.delay = delay
        self.close = close
        self.path_timing = path_timing
        self.metrics = demo._free_port({layout.consumer_port, layout.device_port, layout.redis_port,
                                       layout.status_a_port, layout.status_b_port})
        config = layout.root / "relay/relay.toml"
        demo.prepare._write(config, f'metrics_bind = "127.0.0.1:{self.metrics}"\n' + config.read_text())

    def child_environment(self, role):
        return self.observer.environment(role) if self.observer else {}

    def start_client(self, name):
        # The owner starts each rotation clock when the session is established.
        # Stagger setup only. Both exits must still be ready before measurement.
        if name == "b" and self.start_gap is not None:
            self._wait_for_direct("a")
            time.sleep(self.start_gap)
        super().start_client(name)

    def _start_status(self):
        for name, port in (("a", self.layout.status_a_port), ("b", self.layout.status_b_port)):
            self.status[name] = Origin(port, name, *self.sizes, self.delay, self.close, self.path_timing)

    def snapshots(self):
        return {"a": session_snapshot(self.layout.client_binary, self.layout.client_a_config),
                "b": session_snapshot(self.layout.client_binary, self.layout.client_b_config)}


def session_snapshot(binary, path):
    """Keep session identifiers in memory only to distinguish reconnects."""
    response = subprocess.run([str(binary), "status", "--config", "client.toml", "--json"],
                              cwd=path.parent, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=5, check=True)
    status = json.loads(response.stdout)["result"]
    session = status["session"]
    require(status["state"] == "ready" and session and session["session_id"],
            "The exit-node supervisor could not confirm a ready session.")
    return session["session_id"], session["epoch"], session["rotations_completed"]


def mark(step, failure):
    if failure not in step["failures"]:
        step["failures"].append(failure)


def check_sessions(step, before, after, require_rotation):
    rotations = {}
    for name in before:
        if before[name][:2] != after[name][:2] or before[name][2] > after[name][2]:
            step["failures"].append("SESSION_CHANGED")
            return
        rotations[name] = after[name][2] - before[name][2]
    step["rotations"] = rotations
    if require_rotation and min(rotations.values()) < 1:
        step["failures"].append("ROTATION_MISSING")


def reconcile(steps, origins, warmup, deltas=None):
    """Count at the upstream boundary; deltas keep aggregate diagnostics step-local."""
    require(set(origins) == {"a", "b"}, "Both synthetic origins must report receipts.")
    phases = {str(step["phase"] + offset) for step in steps for offset in (0, 50)}
    for data in origins.values():
        require(type(data.get("invalid")) is int and 0 <= data["invalid"] <= 1_000_000 and
                set(data["phases"]) <= phases, "An origin saw invalid input or unexpected traffic.")
    if deltas is not None:
        require(set(deltas) == {"a", "b"}, "Both synthetic origin counter deltas are required.")
        for delta in deltas.values():
            require(isinstance(delta, dict) and
                    all(type(delta.get(key, 0)) is int and 0 <= delta.get(key, 0) <= 1_000_000
                        for key in ("invalid", "aborted", "rejected")),
                    "Synthetic origin counter deltas were invalid.")
        target = steps[-1]
        for counter, field in (("aborted", "originAborted"),
                               ("rejected", "originRejected")):
            increment = {name: deltas[name].get(counter, 0) for name in ("a", "b")}
            previous = target.get(field)
            if previous is None:
                target[field] = increment
            else:
                require(isinstance(previous, dict) and set(previous) == {"a", "b"} and
                        all(type(previous[name]) is int and 0 <= previous[name] <= 1_000_000
                            for name in ("a", "b")),
                        "Existing origin diagnostics were invalid.")
                totals = {name: previous[name] + increment[name] for name in ("a", "b")}
                require(all(value <= 1_000_000 for value in totals.values()),
                        "Origin diagnostics exceeded their bound.")
                target[field] = totals
    for step in steps:
        counts = {}
        warmup_counts = {}
        warmed = 0
        step["originConnections"] = 0
        for name, data in origins.items():
            for offset in (0, 50):
                entry = data["phases"].get(str(step["phase"] + offset), {})
                count = entry.get("received", 0)
                if entry.get("duplicates", 0) or count != entry.get("unique", 0):
                    mark(step, "DUPLICATE_RECEIPT")
                if offset:
                    warmed += count
                    warmup_counts[name] = count
                else:
                    counts[name] = count
                    step["originConnections"] += entry.get("connections", 0)
        step["originReceipts"] = counts
        expected = step.get("warmupExits")
        warmup_mismatch = warmed != warmup or (expected is not None and expected != {**warmup_counts, "l": 0})
        if warmup_mismatch or any(counts[key] != step["exits"][key] for key in counts):
            mark(step, "RECEIPT_MISMATCH")
    invalid = (any(deltas[name].get("invalid", 0) or deltas[name].get("aborted", 0)
                   or deltas[name].get("rejected", 0)
                   for name in ("a", "b")) if deltas is not None
               else any(data.get("invalid", 0) or data.get("aborted", 0) or data.get("rejected", 0)
                        for data in origins.values()))
    if invalid:
        mark(steps[-1], "RECEIPT_RECONCILIATION_FAILED")


THRESHOLD_ONLY_FAILURES = frozenset({
    "BELOW_MIN_RPS", "BELOW_MIN_EXIT_RPS", "ABOVE_MAX_P95", "ABOVE_INTERVAL_P95",
})


def failure_stops_load(step):
    failures = step.get("failures")
    return (not isinstance(failures, list)
            or any(not isinstance(failure, str) or failure not in THRESHOLD_ONLY_FAILURES
                   for failure in failures))


def report_step(args, stage, step=None):
    """Print only bounded numbers and fixed vocabulary from a completed step."""
    targets = {"local": "local", "aws": "aws", "laptop": "laptop"}
    profiles = set(PROFILES)
    target = targets.get(args.target, "target")
    profile = stage.get("profile") if stage.get("profile") in profiles else "profile"
    workers = stage.get("concurrency") if type(stage.get("concurrency")) is int else "?"
    if step is None:
        length = (f"{stage['seconds']} seconds" if type(stage.get("seconds")) is int and stage["seconds"]
                  else f"{stage.get('requests', '?')} requests")
        generators = f" · {args.generator_workers} generators" if args.generator_workers > 1 else ""
        print(f"Running {target} · {profile} · {workers} workers{generators} · {length}", flush=True)
        return

    error_names = {
        "H2_CALM", "H2_REFUSED", "H2_INTERNAL", "H2_CANCEL", "H2_RESET", "H2_GOAWAY", "H2_SESSION",
        "CONNECTION_RESET",
        "AUTH", "AUTHORIZATION_UNAVAILABLE", "DEVICE_REJECTED", "CONNECTION", "LOCAL_PORT",
        "HTTP_STREAM_INTERRUPTED", "CONNECTION_LIMIT", "DEVICE_OFFLINE", "FORBIDDEN", "HTTP_4XX",
        "HTTP_5XX_UNKNOWN", "HTTP_429", "INCOMPLETE", "INVALID_BODY", "NOT_DISPATCHED",
        "OWNER_NOT_READY", "OVERSIZE_ERROR", "RESOURCE_EXHAUSTED", "ROTATION_FREEZE", "TIMEOUT",
        "UNEXPECTED_STATUS", "WRONG_EXIT",
    }
    # Failed warm-ups carry a bounded request error code alongside WARMUP.
    failure_names = error_names | {
        "ABOVE_INTERVAL_P95", "EXIT_NOT_READY", "SESSION_CHANGED", "ROTATION_MISSING", "WARMUP",
        "WARMUP_POST_UNKNOWN", "WORKER_FAILURE", "PROFILE_UNAVAILABLE",
        "METRICS_INVALID", "ABOVE_MAX_P95", "BELOW_MIN_RPS", "BELOW_MIN_EXIT_RPS",
        "DUPLICATE_RECEIPT", "INCOMPLETE_RUN", "METRICS_UNAVAILABLE", "MISSING_EXIT",
        "RECEIPT_MISMATCH", "REQUEST_ERRORS", "HEALTH_SNAPSHOT_UNAVAILABLE", "SESSION_SNAPSHOT_UNAVAILABLE",
        "RECEIPT_SNAPSHOT_UNAVAILABLE", "RECEIPT_FINALIZATION_UNAVAILABLE",
        "RECEIPT_RECONCILIATION_FAILED", "POSTFLIGHT_FAILED", "CLEANUP_FAILED",
    }

    def integer(value):
        return value if type(value) is int and 0 <= value <= 1_000_000_000_000 else None

    def number(value):
        return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None

    def codes(value, allowed):
        if not isinstance(value, (dict, list)):
            return "OTHER"
        if allowed is error_names and not isinstance(value, dict):
            return "OTHER"
        if allowed is failure_names and not isinstance(value, list):
            return "OTHER"
        found = []
        other = False
        values = value.items() if isinstance(value, dict) else ((item, 1) for item in value)
        for key, amount in values:
            if not isinstance(key, str) or key not in allowed or (isinstance(value, dict) and
                                      (type(amount) is not int or amount < 0 or amount > 1_000_000_000_000)):
                other = True
            elif not isinstance(value, dict) or amount:
                found.append(f"{key}:{amount}" if isinstance(value, dict) else key)
        if other:
            found.append("OTHER")
        return ",".join(found) or "-"

    ok = integer(step.get("ok"))
    attempted = integer(step.get("attempted"))
    rps = number(step.get("rps"))
    p95 = number(step.get("latencyMs", {}).get("p95")) if isinstance(step.get("latencyMs"), dict) else None
    payload = number(step.get("bytesPerSecond"))
    exits = step.get("exits") if isinstance(step.get("exits"), dict) else {}
    exit_rps = step.get("exitRps") if isinstance(step.get("exitRps"), dict) else {}

    def exit_summary(key):
        count = integer(exits.get(key))
        rate = number(exit_rps.get(key))
        shown = f"{rate:.2f} req/s" if rate is not None else "n/a"
        return f"{key}:{count if count is not None else '?'} / {shown}"

    exit_text = ",".join(exit_summary(key) for key in ("a", "b", "l"))
    rate = "n/a" if rps is None else f"{rps:.2f} req/s"
    p95_text = "n/a" if p95 is None else f"{p95:g} ms"
    payload_text = "n/a" if payload is None else f"{payload / MIB:.2f} MiB/s"
    print(f"{profile:8} c={workers:>3} {ok if ok is not None else '?'} / "
          f"{attempted if attempted is not None else '?'} valid  {rate}  p95={p95_text}  "
          f"payload={payload_text}  exitRps={exit_text}  errors={codes(step.get('errors'), error_names)}  "
          f"failures={codes(step.get('failures'), failure_names)}", flush=True)


def h2_window(args):
    if args.connection != "h2":
        return None
    return 5120 if args.h2_window_kib is None else args.h2_window_kib


def measure(args, stage, config, token, caller_observer=None):
    request = {**stage, **config, "target": args.target, "connection": args.connection,
               "generatorWorkers": args.generator_workers, "h2WindowKiB": h2_window(args), "bearer": token.decode("ascii")}
    with subprocess.Popen(["node", str(HERE / "http-load.cjs")], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        try:
            if caller_observer:
                caller_observer.start_caller(process)
            output, _ = process.communicate(input=json.dumps(request).encode(), timeout=750 + args.warmup)
        except BaseException:
            process.kill()
            raise
    require(process.returncode == 0 and 0 < len(output) <= 512 * 1024,
            "Load step failed before a complete result. Check the synthetic origin, relay, TLS and metrics.")
    step = json.loads(output)
    check_result(args, stage, step)
    return step


def check_path_timing(timing, ok):
    """Accept only the synthetic aggregate. No per-request clocks belong in a report."""
    stages = ("toOriginMs", "uploadMs", "originMs", "toHeadersMs", "receiveMs")
    fields = ("mean", "p50", "p95", "p99", "max")
    error = "Invalid or incomplete local path timings."
    require(isinstance(timing, dict) and set(timing) == {"count", *stages, "totalMs"}
            and type(timing["count"]) is int and timing["count"] == ok, error)
    for name in (*stages, "totalMs"):
        stats = timing[name]
        require(isinstance(stats, dict) and set(stats) == set(fields), error)
        if not ok:
            require(all(value is None for value in stats.values()), error)
            continue
        # The histogram reports the upper edge of a microsecond bucket,
        # which can extend just past the 60 s bound on individual samples.
        require(all(type(value) in (int, float) and 0 <= value <= 60_033 and math.isfinite(value)
                    for value in stats.values()), error)
        require(stats["mean"] <= min(60_000, stats["max"]) and
                stats["p50"] <= stats["p95"] <= stats["p99"] <= stats["max"], error)
    if ok:
        # Each of the five stages and the total is rounded to 0.001 ms.
        require(abs(sum(timing[k]["mean"] for k in stages) - timing["totalMs"]["mean"]) <= 0.003001, error)


def check_result(args, stage, step):
    sizes = PROFILES[stage["profile"]][:2]
    expected = {"l"} if args.target == "laptop" else ({args.selector} if args.selector in ("a", "b") else {"a", "b"})
    labels = {"a", "b", "l"}
    def counts(values):
        return all(type(value) is int and 0 <= value <= 1_000_000 for value in values)

    seconds = [sample["second"] for sample in step["intervals"]]
    require(counts([step["attempted"], step["ok"], step["failed"], step["unknownPosts"]]) and
            counts(step["errors"].values()) and counts(step["exits"].values()) and
            all(counts([s["ok"], s["failed"], *s["exits"].values()]) for s in step["intervals"]) and
            counts(seconds) and seconds == sorted(set(seconds)), "Invalid receipt or interval counters.")
    require(step["phase"] == stage["phase"] and step["profile"] == stage["profile"]
            and step["concurrency"] == stage["concurrency"]
            and type(step.get("generatorWorkers", 1)) is int
            and step.get("generatorWorkers", 1) == args.generator_workers
            and type(step.get("peakInFlight")) is int
            and int(bool(step["attempted"])) <= step["peakInFlight"] <= stage["concurrency"]
            and (not stage["seconds"] or not stage["rate"]
                 or step["attempted"] <= stage["seconds"] * stage["rate"])
            and (step["uploadBytes"], step["downloadBytes"]) == sizes
            and step["attempted"] == step["ok"] + step["failed"]
            and math.isfinite(step["elapsedMs"]) and step["elapsedMs"] > 0
            and set(step["exits"]) == set(step["exitRps"]) == labels
            and all(not step["exits"][key] for key in labels - expected)
            and sum(step["exits"].values()) == step["ok"]
            and all(set(s["exits"]) == labels and sum(s["exits"].values()) == s["ok"]
                    for s in step["intervals"])
            and all(sum(s["exits"][key] for s in step["intervals"]) == step["exits"][key] for key in labels)
            and 0 <= step["unknownPosts"] <= (step["failed"] if sizes[0] else 0)
            and sum(s["ok"] for s in step["intervals"]) == step["ok"]
            and sum(s["failed"] for s in step["intervals"]) == step["failed"]
            and (not step["failed"] or "REQUEST_ERRORS" in step["failures"])
            and (not stage["requests"] or step["attempted"] == stage["requests"]
                 or "INCOMPLETE_RUN" in step["failures"])
            and (step["elapsedMs"] >= stage["seconds"] * 1000 or "INCOMPLETE_RUN" in step["failures"])
            and (step["ok"] or "REQUEST_ERRORS" in step["failures"])
            and sum(step["errors"].values()) == step["failed"], "Inconsistent load result.")
    require(("pathTiming" in step) == args.path_timing, "Unexpected or missing local path timings.")
    if args.path_timing:
        check_path_timing(step["pathTiming"], step["ok"])
    if args.min_rps is not None and step["ok"] * 1000 < args.min_rps * step["elapsedMs"]:
        step["failures"].append("BELOW_MIN_RPS")
    # Compare independent receipt counts over the *same* time, including
    # pauses and drain. Dividing the aggregate by two can hide a slow exit.
    if args.min_exit_rps is not None and any(
        step["exits"][key] * 1000 < args.min_exit_rps * step["elapsedMs"] for key in expected
    ):
        step["failures"].append("BELOW_MIN_EXIT_RPS")
    if args.max_p95_ms is not None and (step["latencyMs"]["p95"] is None or step["latencyMs"]["p95"] > args.max_p95_ms):
        step["failures"].append("ABOVE_MAX_P95")
    if args.max_interval_p95_ms is not None and any(
        s["p95Ms"] is not None and s["p95Ms"] > args.max_interval_p95_ms for s in step["intervals"]
    ):
        step["failures"].append("ABOVE_INTERVAL_P95")


def fingerprint(binary):
    with binary.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def process_snapshot(stack):
    """Only ask for the worker PIDs we just started. CPU time in seconds and RSS in KiB."""
    children = {"relay": stack.relay, "redis": stack.redis,
                "exitA": stack.clients["a"], "exitB": stack.clients["b"],
                "originA": stack.status["a"].child, "originB": stack.status["b"].child}
    names = {child.process.pid: key for key, child in children.items() if child.process.poll() is None}
    now = time.monotonic()
    values = {}
    try:
        if sys.platform.startswith("linux"):
            for pid, key in names.items():
                stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                cpu = (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK")
                values[key] = (cpu, int(stat[21]) * os.sysconf("SC_PAGE_SIZE") // 1024)
        elif sys.platform == "darwin":
            output = subprocess.run(["/bin/ps", "-o", "pid=,rss=,time=", "-p", ",".join(map(str, names))],
                                    timeout=2, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            for row in output.stdout.splitlines():
                pid, rss, elapsed = row.split()
                cpu = 0
                for part in elapsed.split(":"):
                    cpu = cpu * 60 + float(part)
                values[names[int(pid)]] = (cpu, int(rss))
    except (OSError, subprocess.SubprocessError, KeyError, ValueError, IndexError):
        return now, {}
    return now, values


@contextmanager
def sample_processes(stack, enabled):
    # Keep sampler work off the request path. Only this disposable stack's
    # known children are included, and a failed step always joins the worker.
    samples = []
    if not enabled:
        yield samples
        return
    stop = Event()

    def poll():
        while len(samples) < 700 and not stop.wait(1):
            samples.append(process_snapshot(stack))

    with ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(poll)
        try:
            yield samples
        finally:
            stop.set()
            pending.result()


def process_usage(before, after, samples=()):
    elapsed = after[0] - before[0]
    if elapsed <= 0:
        return {}
    usage = {name: dict(cpuPercent=round((cpu - before[1][name][0]) * 100 / elapsed, 2),
                        cpuMs=round((cpu - before[1][name][0]) * 1000, 3),
                        sampleElapsedMs=round(elapsed * 1000, 3), endRssKiB=rss)
             for name, (cpu, rss) in after[1].items() if name in before[1] and cpu >= before[1][name][0]}
    for name, summary in usage.items():
        window = [(t, values[name]) for t, values in (before, *samples, after) if name in values]
        if len(window) <= 2:
            continue
        summary["observations"] = len(window)
        summary["peakSampledRssKiB"] = max(value[1] for _, value in window)
        # Discard very short tails, where a single clock tick dominates.
        rates = [(b[0] - a[0]) * 100 / (end - start)
                 for (start, a), (end, b) in zip(window, window[1:])
                 if end - start >= 0.75 and b[0] >= a[0]]
        if rates:
            summary["peakSampledCpuPercent"] = round(max(rates), 2)
    return usage


def redis_scripts(layout):
    """Read only aggregate script counters on the local fixture's private Redis."""
    directory = layout.root / "relay/redis"
    context = ssl.create_default_context(cafile=str(directory / "redis-ca.pem"))
    context.load_cert_chain(str(directory / "redis-client-cert.pem"), str(directory / "redis-client-key.pem"))
    with socket.create_connection(("127.0.0.1", layout.redis_port), timeout=2) as conn:
        with context.wrap_socket(conn, server_hostname="127.0.0.1") as tls, tls.makefile("rb") as reader:
            tls.sendall(b"*2\r\n$4\r\nINFO\r\n$12\r\ncommandstats\r\n")
            return parse_script_counts(reader)


def parse_script_counts(reader):
    error = "Missing or malformed Redis script counters."
    header = reader.readline(16)
    require(re.fullmatch(rb"\$[0-9]{1,5}\r\n", header), error)
    length = int(header[1:])
    require(0 < length <= 65536, error)
    payload = reader.read(length + 2)
    require(len(payload) == length + 2 and payload.endswith(b"\r\n"), error)
    seen = set()
    calls = micros = 0
    for line in payload[:-2].split(b"\r\n"):
        name, _, fields = line.partition(b":")
        if name not in (b"cmdstat_eval", b"cmdstat_evalsha", b"cmdstat_eval_ro", b"cmdstat_evalsha_ro"):
            continue
        pair = re.match(rb"calls=([0-9]{1,16}),usec=([0-9]{1,16})(?:,|$)", fields)
        require(pair and name not in seen, error)
        seen.add(name)
        calls += int(pair[1])
        micros += int(pair[2])
    require(seen and calls < 2**53 and micros < 2**53, error)
    return calls, micros


def script_delta(before, after):
    calls, micros = after[0] - before[0], after[1] - before[1]
    require(calls > 0 and micros >= 0, "Inconsistent Redis script counters.")
    return dict(calls=calls, microseconds=micros)


def local(args, stages, report):
    binary_dir = (args.bin_dir or ROOT / "target/release").resolve()
    if args.caller_rtt_ms:
        report["callerRttMs"] = args.caller_rtt_ms
    if args.redis_rtt_ms:
        report["redisRttMs"] = args.redis_rtt_ms
    for name in ("tunnel-relay", "tunnel-exit-node"):
        require((binary_dir / name).is_file() and os.access(binary_dir / name, os.X_OK),
                f"Build {name} with cargo build --release --locked or specify --bin-dir.")
    report["binarySha256"] = {name: fingerprint(binary_dir / name) for name in ("tunnel-relay", "tunnel-exit-node")}
    for profile in args.profiles.split(","):
        with tempfile.TemporaryDirectory(prefix="au-http-load-", dir="/tmp") as temp:
            layout = demo._build_layout(Path(temp), bin_dir=binary_dir, consumer_algorithm=demo.prepare.ML_DSA_65)
            if args.relay_queue_kib is not None:
                config = layout.root / "relay/relay.toml"
                demo.prepare._write(config, f"max_queue_bytes = {args.relay_queue_kib * 1024}\n" + config.read_text())
                report["relayQueueKiB"] = args.relay_queue_kib
            if args.exit_queue_kib is not None:
                for config in (layout.client_a_config, layout.client_b_config):
                    demo.prepare._write(config, f"limits.max_queue_bytes = {args.exit_queue_kib * 1024}\n" +
                                        config.read_text())
                report["exitQueueKiB"] = args.exit_queue_kib
            with delayed_tunnel(layout, args.tunnel_rtt_ms), delayed_catalog(layout, args.redis_rtt_ms):
                if not local_profile(args, stages, report, profile, layout):
                    break


def local_profile(args, stages, report, profile, layout):
    observer = None
    if args.observer:
        sys.path.insert(0, str(HERE))
        from http_load_profile import Profile
        observer = Profile(args.observer, layout.root)
    stack = LoadStack(layout, profile, args.delay_ms, args.origin_close, observer, args.path_timing,
                      start_gap=args.exit_start_gap_seconds)
    if args.exit_start_gap_seconds is not None:
        report["exitStartGapSeconds"] = args.exit_start_gap_seconds
    selector = report["selector"]
    config = dict(port=layout.consumer_port, metricsPort=stack.metrics, ca=layout.consumer_ca.read_text(),
                  id={"group":layout.group_id, "a":layout.client_a_id, "b":layout.client_b_id}[selector],
                  selector=selector, service=layout.service_id)
    if args.path_timing:
        report["pathTiming"] = config["pathTiming"] = True
    current = []

    def collect_receipts(*, final=False):
        if not current:
            return
        step = current[-1]
        unavailable = "RECEIPT_FINALIZATION_UNAVAILABLE" if final else "RECEIPT_SNAPSHOT_UNAVAILABLE"
        receipts = {}
        deltas = {}
        # Always collect the other side, even if one origin disappeared.
        for name in ("a", "b"):
            try:
                origin = stack.status[name]
                receipts[name] = origin.finish() if final else origin.snapshot()
                if getattr(origin, "last_delta", None) is not None:
                    deltas[name] = origin.last_delta
            except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError, LoadError):
                mark(step, unavailable)
        if len(receipts) == 2:
            try:
                reconcile(current, receipts, args.warmup,
                          deltas if len(deltas) == 2 else None)
            except (TypeError, KeyError, ValueError, LoadError):
                mark(step, "RECEIPT_RECONCILIATION_FAILED")

    postflight_ok = True
    try:
        stack.start()
        for stage in stages:
            if stage["profile"] == profile:
                report_step(args, stage)
                token = demo.fresh_token(layout.root, ttl=780)
                try:
                    before = stack.snapshots()
                except Exception:
                    if current:
                        mark(current[-1], "SESSION_SNAPSHOT_UNAVAILABLE")
                        break
                    raise
                if observer:
                    observer.start(stack)
                # Keep Redis queries outside the measured traffic. This
                # window includes warm-up and background authority work.
                scripts_before = redis_scripts(layout) if args.path_timing else None
                processes = process_snapshot(stack)
                # One HTTP/2 connection per caller thread. Keep probes and
                # metrics direct, and close all delayed links between stages.
                with delayed_port(layout.consumer_port, args.caller_rtt_ms, args.generator_workers) as port:
                    with sample_processes(stack, stage.get("seconds", 0) > 0) as samples:
                        step = measure(args, stage, dict(config, port=port), token,
                                       observer if args.observer == "cpu-path" else None)
                report["steps"].append(step)
                current.append(step)
                try:
                    step["processes"] = process_usage(processes, process_snapshot(stack), samples)
                except Exception:
                    mark(step, "HEALTH_SNAPSHOT_UNAVAILABLE")
                if scripts_before is not None:
                    try:
                        step["redisScripts"] = script_delta(scripts_before, redis_scripts(layout))
                    except (LoadError, OSError, ValueError):
                        mark(step, "REDIS_COUNTERS_UNAVAILABLE")
                if observer:
                    step["diagnostics"] = observer.finish(step["ok"])
                    if step["diagnostics"]["status"] != "ok":
                        mark(step, "PROFILE_UNAVAILABLE")
                try:
                    check_sessions(step, before, stack.snapshots(), args.require_rotation)
                except Exception:
                    mark(step, "SESSION_SNAPSHOT_UNAVAILABLE")
                collect_receipts()
                report_step(args, stage, step)
                if any(failure_stops_load(existing) for existing in current):
                    break
        try:
            require(all(child.process.poll() is None for child in [stack.redis, stack.relay, *stack.clients.values()]),
                    "A fixture process exited under load.")
            recovery = time.monotonic()
            demo._wait_for(lambda: stack.probe("a") == "local-demo-a" and stack.probe("b") == "local-demo-b",
                           timeout=45, message="An exit did not recover after load.")
            if current:
                current[-1]["postCheckMs"] = round(1000 * (time.monotonic() - recovery))
        except Exception:
            if current:
                mark(current[-1], "POSTFLIGHT_FAILED")
                postflight_ok = False
            else:
                raise
    finally:
        try:
            collect_receipts(final=True)
        finally:
            try:
                try:
                    if observer:
                        observer.close()
                finally:
                    stack.cleanup()
            except Exception:
                if not current:
                    raise
                mark(current[-1], "CLEANUP_FAILED")
                postflight_ok = False
    return bool(current) and postflight_ok and not any(failure_stops_load(step) for step in current)


def live_config(bundle, target):
    require(bundle.is_dir() and bundle.stat().st_uid == os.getuid() and not bundle.stat().st_mode & 0o077,
            "Use the private demo operator directory.")
    metadata = json.loads((bundle / "load-targets.json").read_text())
    manifest = json.loads((bundle / "manifest.json").read_text())
    require(metadata["domain"] == LIVE_DOMAIN and manifest["synthetic"] is True, "Use only the prepared synthetic demo.")
    client = tomllib.loads((bundle / "device/client.toml").read_text())
    require(re.fullmatch(r"wss://[a-z0-9]+\.cloudfront\.net(?::443)?/v1/tunnel/control", client["relay_url"])
            and urlsplit(client["relay_url"]).hostname == manifest["cloudfront_hostname"]
            and client["connection"] == {"transport":"websocket", "device_auth":"mtls"}
            and len(client["exports"]) == 1, "The local demo profile must use CloudFront mTLS.")
    service, export = next(iter(client["exports"].items()))
    require(manifest["fixed_upstream"] == "http://127.0.0.1:19485"
            and export == {"type":"http-forward", "proxy":{"upstream":manifest["fixed_upstream"]}},
            "The laptop exit must use the fixed loopback status service.")
    config = (dict(selector="l", id=client["device_id"], service=service) if target == "laptop" else
              dict(selector="group", id=metadata["group"], service=metadata["service"]))
    for key in ("id", "service"):
        require(str(uuid.UUID(config[key])) == config[key], "Invalid synthetic demo identifier.")
    return config


@contextmanager
def laptop(bundle):
    """Use the existing laptop identity. Never stop or replace a running exit."""
    require(not (bundle / "device/supervisor.sock").exists(), "The interactive demo already owns this laptop exit.")
    origin = demo.Child("laptop status", subprocess.Popen(
        ["node", str(HERE / "http-load-demo.cjs"), "l"], start_new_session=True, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
    client = None
    try:
        require(read_ready(origin.process), "Laptop port busy. Close the interactive demo before using laptop mode.")
        client = demo._spawn("laptop exit", [str(bundle / "app/target/debug/tunnel-exit-node"), "connect",
                                           "--config", "device/client.toml"], cwd=bundle)
        yield client
    finally:
        if client:
            client.stop()
        origin.stop()


def ready(config, token):
    """An unmeasured, read-only route check. Never retry a load request."""
    group = config["selector"] == "group"
    selector = demo.EXIT_NODE_GROUP_HEADER if group else demo.EXIT_NODE_ID_HEADER
    headers = (f"{selector}: {config['id']}\n{demo.SERVICE_ID_HEADER}: {config['service']}\n").encode()
    result = subprocess.run(
        ["curl", "-q", "--silent", "--fail", "--noproxy", "*", "--http1.1", "--proto", "=https",
         "--tlsv1.3", "--tls-max", "1.3", "--curves", "X25519MLKEM768", "--max-time", "6",
         "--max-filesize", "4096", "-H", "@-", f"https://{LIVE_DOMAIN}:8443/status?detail=1"],
        input=b"Authorization: Bearer " + token + b"\n" + headers, timeout=10,
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
    if result.returncode != 0:
        return False
    try:
        status = json.loads(result.stdout)
    except ValueError:
        return False
    names = ("aws-demo", "aws-demo-replica") if group else ("local-demo",)
    return (isinstance(status, dict) and status.get("client") in names and status.get("status") == "ok"
            and status.get("path") == "/status" and status.get("detail") == 1)


def step_ttl(stage):
    """Include paced starts and warm-ups without renewing a bearer mid-step."""
    if stage["seconds"]:
        return stage["seconds"] + 90
    calls = stage["requests"] + stage["warmup"]
    paced = math.ceil(calls / stage["rate"])
    batches = math.ceil(calls / stage["concurrency"])
    seconds_per_batch = 30 if stage["profile"] == "download" else 3
    return min(780, max(180, 60 + paced, 60 + batches * seconds_per_batch))


def live(args, stages, report):
    require(args.bundle is not None, "Use the prepared agentuplink-load shortcut or supply --bundle.")
    bundle = args.bundle.resolve()
    config = live_config(bundle, args.target)
    on_laptop = args.target == "laptop"
    with laptop(bundle) if on_laptop else nullcontext() as client:
        token = demo.fresh_token(bundle)
        # The laptop opens two outbound CloudFront sockets at startup.
        deadline = time.monotonic() + 25
        for attempt in range(10):
            require(not client or client.process.poll() is None, "The laptop exit stopped before the test.")
            if ready(config, token):
                break
            require(on_laptop and attempt < 9 and time.monotonic() < deadline,
                    "The chosen exit did not answer /status. Check its CloudFront connection and hybrid curl.")
            time.sleep(1)
        for stage in stages:
            ttl = step_ttl(stage)
            laptop_args = (bundle / "app/target/debug/tunnel-exit-node", bundle / "device/client.toml")
            report_step(args, stage)
            try:
                before = session_snapshot(*laptop_args) if on_laptop else None
            except Exception:
                if report["steps"]:
                    mark(report["steps"][-1], "SESSION_SNAPSHOT_UNAVAILABLE")
                    break
                raise
            step = measure(args, stage, config, demo.fresh_token(bundle, ttl=ttl))
            report["steps"].append(step)
            if on_laptop:
                try:
                    check_sessions(step, {"l": before}, {"l": session_snapshot(*laptop_args)}, args.require_rotation)
                except Exception:
                    mark(step, "SESSION_SNAPSHOT_UNAVAILABLE")
            report_step(args, stage, step)
            if failure_stops_load(step):
                break
        if not on_laptop and sum(s["ok"] for s in report["steps"]) >= 2:
            if any(not any(s["exits"][key] for s in report["steps"]) for key in ("a", "b")):
                report["steps"][-1]["failures"].append("MISSING_EXIT")
        try:
            require(not client or client.process.poll() is None, "The laptop exit stopped during the test.")
            require(ready(config, demo.fresh_token(bundle)), "The chosen exit failed its final status check.")
        except Exception:
            if report["steps"]:
                mark(report["steps"][-1], "POSTFLIGHT_FAILED")
            else:
                raise


def prerequisites(target):
    require(shutil.which("node"), "Install Node 26 with OpenSSL 3.5 or newer.")
    require(shutil.which("curl") and shutil.which("openssl"), "Install curl and OpenSSL.")
    try:
        runtime = subprocess.run(
            ["node", "-p", "JSON.stringify([process.versions.node,process.versions.openssl])"],
            timeout=5, capture_output=True, check=True)
        def numeric_version(raw):
            # Discard distribution-specific build metadata such as +quic.
            match = isinstance(raw, str) and re.match(r"^([0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4})(?:$|[-+])", raw)
            require(match, "Could not identify the Node and OpenSSL versions.")
            return match[1]
        node, openssl = map(numeric_version, json.loads(runtime.stdout))
        require(int(node.split(".")[0]) >= 26 and tuple(map(int, openssl.split(".")[:2])) >= (3, 5),
                "Use Node 26 or later with OpenSSL 3.5 or newer.")
    except (ValueError, subprocess.SubprocessError, OSError):
        raise LoadError("Could not check Node and its OpenSSL backend.") from None
    versions = {"node": node, "nodeOpenSSL": openssl, "python": platform.python_version()}
    if target == "local":
        import ssl
        require(ssl.OPENSSL_VERSION_INFO >= (3, 5), "Local tests require Python linked to OpenSSL 3.5 or newer.")
        require(shutil.which("redis-server"), "Local tests require a TLS-enabled redis-server.")
        versions["pythonOpenSSL"] = ".".join(map(str, ssl.OPENSSL_VERSION_INFO[:3]))
    return versions


def source_digests():
    # Explicit allowlist. Never hash bundle identities, credentials or config.
    paths = ("http-load.py", "http-load.cjs", "http-load-metrics.cjs", "http-load-report.cjs",
             "http-load-origin.cjs", "http-load-demo.cjs")
    return {name: fingerprint(HERE / name) for name in paths}


def main(argv=None):
    args = parse_command(argv)
    os.umask(0o077)
    for key in ("SSLKEYLOGFILE", "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
                "NODE_USE_ENV_PROXY", "NODE_DEBUG", "NODE_DEBUG_NATIVE", "NODE_V8_COVERAGE",
                "MallocStackLogging", "MallocStackLoggingNoCompact", "MallocStackLoggingDirectory"):
        os.environ.pop(key, None)
    os.environ["PATH"] = "/opt/homebrew/opt/curl/bin:/usr/local/opt/curl/bin:" + os.environ.get("PATH", "")
    try:
        stages = plan(args)
        runtime = prerequisites(args.target)
        scripts = source_digests()
        if args.observer:
            require(sys.platform == "darwin" or (args.observer in ("cpu", "cpu-path") and sys.platform.startswith("linux")),
                    "Use macOS for allocation histories, or macOS or Linux for CPU profiles.")
            scripts["http_load_profile.py"] = fingerprint(HERE / "http_load_profile.py")
        path = args.out or Path("target/http-load") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
        path = path.expanduser().absolute()
        path.mkdir(mode=0o700, parents=True, exist_ok=False)
    except LoadError as error:
        print(str(error), file=sys.stderr)
        return 2
    except OSError:
        print("Use a new writable report directory.", file=sys.stderr)
        return 2
    report = dict(schema=1, target=args.target, connection=args.connection, h2WindowKiB=h2_window(args),
                  generatorWorkers=args.generator_workers, observer=args.observer,
                  selector=args.selector or ("l" if args.target == "laptop" else "group"),
                  startedAt=datetime.now(timezone.utc).isoformat(timespec="seconds"), status="fail",
                  host=dict(os=platform.system(), arch=platform.machine(), cpus=os.cpu_count()),
                  runtime=runtime, scriptSha256=scripts,
                  delayMs=args.delay_ms, tunnelRttMs=args.tunnel_rtt_ms,
                  originClose=args.origin_close or args.target != "local",
                  warmup=args.warmup, requestedSteps=len(stages), plan=stages, requireRotation=args.require_rotation,
                  maxP95Ms=args.max_p95_ms, maxIntervalP95Ms=args.max_interval_p95_ms,
                  minRps=args.min_rps, minExitRps=args.min_exit_rps, steps=[])
    try:
        (local if args.target == "local" else live)(args, stages, report)
        if len(report["steps"]) == len(stages) and not any(x["failures"] for x in report["steps"]):
            report["status"] = "pass"
    except (OSError, KeyError, IndexError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError,
            demo.prepare.PrepareError, demo.DemoError, LoadError) as error:
        print(str(error) if isinstance(error, (LoadError, demo.DemoError)) else
              "Test setup or measurement failed. Check the installed tools and private demo setup.", file=sys.stderr)
    except KeyboardInterrupt:
        print("Load test interrupted.", file=sys.stderr)
    data = json.dumps(report, indent=2, allow_nan=False) + "\n"
    (path / "report.json").write_text(data)
    try:
        html = subprocess.run(["node", "-e",
            "process.stdout.write(require(process.argv[1]).render(JSON.parse(require('node:fs').readFileSync(0, 'utf8'))))",
            str(HERE / "http-load-report.cjs")], input=data, text=True, capture_output=True, timeout=25, check=True)
        (path / "report.html").write_text(html.stdout)
    except (OSError, subprocess.SubprocessError):
        print("Could not write HTML. JSON results are available.", file=sys.stderr)
        return 2
    print(f"{report['status'].upper()}  {path / 'report.html'}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
