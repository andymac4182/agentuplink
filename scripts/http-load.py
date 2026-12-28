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
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
# Isolated Python (-I) excludes the script directory. Resolve only the
# packaged helper directories, including when tests import this file.
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
sys.path.insert(0, str(ROOT / "deploy/aws"))
import local_demo as demo  # noqa: E402


# Upload, reply body (before the receipt), local and live counts per step.
PROFILES = {
    "small": (0, 256, 512, 32),
    "medium": (65536, 65536, 128, 8),
    "upload": (1048576, 256, 16, 4),
    "download": (0, 4194304, 8, 4),
}
# Local only. These bodies differ from call to call. "json" shrinks about
# threefold with zstd, "random" not at all, and "events" arrives in pieces.
BODY_PROFILES = {
    "json": (65536, 65536, 128, 0),
    "json-1m": (1048576, 1048576, 16, 0),
    "random": (65536, 65536, 128, 0),
    "events": (0, 8000, 32, 0),
}
BODY_KINDS = {"json": "json", "json-1m": "json", "random": "random", "events": "events"}
ALL_PROFILES = {**PROFILES, **BODY_PROFILES}
EVENTS_PER_CALL = 50
LIVE_DOMAIN = "demo.agentuplink.dev"
MIB = 1024 * 1024
HTTP_WINDOW_KIB = (512, 1024)
HTTP_WINDOW_CONTROL_KIB = 128
HTTP_WINDOW_RELAY_QUEUE_KIB = 65536
HTTP_WINDOW_EXIT_QUEUE_KIB = 131072
HTTP_INITIAL_WINDOW_BUCKETS = (('le128', 128), ('256', 256), ('512', 512), ('1024', 1024))


class LoadError(Exception):
    """Safe, local diagnostics only."""


def require(ok, message):
    if not ok:
        raise LoadError(message)


def add_tunnel_transport(parser):
    parser.add_argument("--tunnel-transport", choices=["websocket", "masque", "masque-h2"], default="websocket",
                        help="exit-to-relay transport on the direct local fixture, pinned without fallback")
    parser.add_argument("--masque-congestion", choices=["cubic", "bbr"], default="cubic",
                        help="congestion controller on both ends of the masque transport")
    parser.add_argument("--tcp-congestion", choices=["system", "cubic", "bbr"], default="system",
                        help="congestion controller on both ends of the websocket or masque-h2 transport, on Linux")
    parser.add_argument("--tcp-slow-start", choices=["system", "until-loss"],
                        help="write the TCP slow start setting to the relay and both exits, and report its counts")


def cli():
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
          epilog="Use fleet --help to exercise one busy exit among connected idle exits. "
                 "Use capacity [--selector a|b|group] for 1,000 validated requests/s per exit on every profile. "
                 "Use profile --help for CPU or allocations, recovery --help to interrupt one local transfer. "
                 "Use report --help to render saved results offline.")
    p.set_defaults(observer=None, interrupt_kib=None, fleet=None)
    p.add_argument("target", choices=["local", "aws", "laptop"],
                   help="local stack, AWS group or AWS relay to the prepared Mac")
    p.add_argument("--profiles", default=",".join(PROFILES), help="comma-separated small,medium,upload,download, or locally json,json-1m,random,events")
    p.add_argument("--steps", help="concurrency levels, e.g. 1,8,32")
    length = p.add_mutually_exclusive_group()
    length.add_argument("--requests", type=int, help="count per step, per profile")
    length.add_argument("--seconds", type=int, help="duration per step, shared demo permits one small step only")
    p.add_argument("--warmup", type=int, default=2, help="untimed requests before each step")
    p.add_argument("--rate", type=int, help="cap starts per second, e.g. 250 locally or 4 on a shared route")
    p.add_argument("--require-rotation", action="store_true", help="verify each local or laptop exit rotates")
    p.add_argument("--exit-start-gap-seconds", type=int,
                   help="start B 1 to 30 seconds after A is ready (local group with --require-rotation only)")
    add_tunnel_transport(p)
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
    window = p.add_mutually_exclusive_group()
    window.add_argument("--http-window-kib", type=int, choices=HTTP_WINDOW_KIB,
                        help="set the local relay and exits to the same larger HTTP window and queue budgets")
    window.add_argument("--match-http-queues", action="store_const", const=HTTP_WINDOW_CONTROL_KIB,
                        dest="http_window_kib",
                        help="keep the standard 128 KiB tunnel ceiling with the same larger queues (local control)")
    p.add_argument("--http-open-profile", choices=["small-256"],
                   help="set the matched 256-stream profile, 1 MiB windows, 32 MiB pool and reservations (local only)")
    p.add_argument("--http-window-large-pool", action="store_true",
                   help="negotiate a 32 MiB HTTP pool with --http-window-kib (local only)")
    p.add_argument("--min-early-percent", type=int,
                   help="minimum percentage of valid requests with DATA before OPENED (1 to 100, eligible profiles only)")
    p.add_argument("--http-open-reservations", action="store_true",
                   help="request single-round-trip openings for warm bodyless proxy reads (local only)")
    p.add_argument("--origin-close", action="store_true", help="have the local HTTP origin initiate TCP close")
    p.add_argument("--selector", choices=["group", "a", "b"], help="local only, default group")
    p.add_argument("--delay-ms", type=int, default=0, help="local origin delay, 0 to 2000")
    p.add_argument("--path-timing", action="store_true",
                   help="break down each successful call using same-host synthetic origin timings (local only)")
    p.add_argument("--redis-probe", action="store_true",
                   help="time direct fixture Redis PINGs and timer wakeups during local HTTP/2 steps with --seconds")
    p.add_argument("--caller-rtt-ms", type=int, default=0, help="add 0 to 350 ms round-trip to local HTTP/2 callers")
    p.add_argument("--tunnel-rtt-ms", type=int, default=0, help="add 0 to 350 ms round-trip to local exit sockets")
    p.add_argument("--ramp-seconds", type=int,
                   help="raise a timed --rate step to full speed over this many seconds")
    p.add_argument("--body-zstd", choices=["off", "on", "default"],
                   help="compressed HTTP bodies at the local relay and service: off, on at any distance, or as "
                        "configured by default, and check which was used")
    p.add_argument("--run-through-errors", action="store_true",
                   help="keep offering calls after many refusals in a row (timed local loads only)")
    p.add_argument("--caller-port", type=int,
                   help="fixed caller port beside --device-port, for a delayed network test")
    p.add_argument("--device-port", type=int,
                   help="fixed device listener port for a timed local packet-delay fixture, 1024 to 65535")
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
    if argv and argv[0] == "report":
        saved = argparse.ArgumentParser(prog=f"{parser.prog} report", allow_abbrev=False,
            description="Render an existing HTTP load report offline. No workload runs.")
        saved.set_defaults(target="report")
        saved.add_argument("source", type=Path, help="saved report.json")
        saved.add_argument("--out", type=Path, required=True, help="new .html file to create")
        return saved.parse_args(argv[1:])
    fleet = bool(argv and argv[0] == "fleet")
    if fleet:
        import http_load_fleet
        argv = argv[1:]
        if not argv or argv[0] != "recovery":
            return http_load_fleet.parse(parser, argv)
    if argv and argv[0] == "recovery":
        mode = "fleet recovery" if fleet else "recovery"
        check = argparse.ArgumentParser(prog=f"{parser.prog} {mode}", allow_abbrev=False,
            description="Drop exit A's data socket once during a local HTTP/2 burst. Verify retained recovery.")
        if fleet:
            http_load_fleet.add_population_options(check)
            check.set_defaults(require_rotation=False)
        check.add_argument("--payload", choices=["upload", "download"], required=True)
        check.add_argument("--concurrency", type=int, default=12, help="one request per worker, 1 to 48")
        check.add_argument("--after-kib", type=int, default=512,
                           help="interrupt after 128 to 16384 KiB of encrypted traffic in the payload direction")
        check.add_argument("--http-window-kib", type=int, choices=HTTP_WINDOW_KIB)
        if not fleet:
            check.add_argument("--http-open-profile", choices=["small-256"],
                               help="exercise the matched 256-stream profile during retained recovery")
            check.add_argument("--http-window-large-pool", action="store_true",
                               help="negotiate a 32 MiB HTTP pool with --http-window-kib")
            check.add_argument("--http-open-reservations", action="store_true",
                               help="request single-round-trip openings for warm bodyless proxy reads")
            check.add_argument("--tunnel-rtt-ms", type=int, default=0,
                               help="add 0 to 350 ms round-trip to local exit sockets")
        check.add_argument("--bin-dir", type=Path)
        check.add_argument("--out", type=Path)
        opt = check.parse_args(argv[1:])
        if not 1 <= opt.concurrency <= 48:
            check.error("Use 1 to 48 concurrent requests.")
        max_kib = min(16384, max(PROFILES[opt.payload][:2]) * opt.concurrency // 2048)
        if not 128 <= opt.after_kib <= max_kib:
            check.error(f"Use --after-kib 128 to {max_kib} to interrupt within the first half of the burst.")
        if not fleet and not 0 <= opt.tunnel_rtt_ms <= 350:
            check.error("Use --tunnel-rtt-ms 0 to 350.")
        args = parser.parse_args(["local", "--connection", "h2", "--profiles", opt.payload,
                                  "--selector", "a", "--warmup", "0", "--path-timing",
                                  "--steps", str(opt.concurrency), "--requests", str(opt.concurrency),
                                  "--delay-ms", "250" if opt.payload == "download" else "0"])
        if fleet:
            http_load_fleet.validate_population(check, opt)
            args.fleet = opt
        else:
            args.http_open_profile = opt.http_open_profile
            args.http_window_large_pool = opt.http_window_large_pool
            args.http_open_reservations = opt.http_open_reservations
            args.tunnel_rtt_ms = opt.tunnel_rtt_ms
        args.interrupt_kib, args.http_window_kib = opt.after_kib, opt.http_window_kib
        args.bin_dir, args.out = opt.bin_dir, opt.out
        return args
    if argv and argv[0] == "profile":
        profile = argparse.ArgumentParser(prog=f"{parser.prog} profile", allow_abbrev=False,
            description="Instrument new loopback processes only. Timings include profiling overhead.")
        profile.add_argument("--mode", choices=["cpu", "cpu-path", "alloc-relay", "alloc-exit"], required=True,
                             help="cpu samples the relay and exit A. cpu-path profiles all seven group processes.")
        profile.add_argument("--payload", choices=list(PROFILES), required=True)
        add_tunnel_transport(profile)
        profile.add_argument("--http-open-profile", choices=["small-256"],
                             help="use the matched long-distance HTTP profile on both local peers")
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
        args.tunnel_transport = options.tunnel_transport
        args.masque_congestion = options.masque_congestion
        args.tcp_congestion = options.tcp_congestion
        args.tcp_slow_start = options.tcp_slow_start
        args.http_open_profile = options.http_open_profile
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
    if args.http_open_profile:
        require(local and args.http_window_kib in (None, 1024),
                "Use --http-open-profile small-256 only locally with a 1024 KiB window.")
        args.http_window_kib = 1024
        args.http_window_large_pool = True
        args.http_open_reservations = True
    require(args.masque_congestion == "cubic" or args.tunnel_transport == "masque",
            "--masque-congestion requires --tunnel-transport masque.")
    require(args.tcp_congestion == "system" or local and args.tunnel_transport != "masque",
            "--tcp-congestion requires a local websocket or masque-h2 transport.")
    require(args.tunnel_transport == "websocket" or local and args.interrupt_kib is None and not args.fleet,
            "MASQUE transport comparisons require direct local exits without the WebSocket interruption proxy.")
    require(args.tcp_slow_start is None or local and args.tunnel_transport != "masque",
            "Use --tcp-slow-start only locally, over websocket or masque-h2.")
    require(not args.run_through_errors or local and args.seconds,
            "Use --run-through-errors only with timed local loads.")
    if args.redis_probe:
        require(local and os.name == "posix" and args.connection == "h2" and args.seconds is not None
                and args.observer is None and args.interrupt_kib is None and args.device_port is None,
                "Use --redis-probe only with timed local HTTP/2 loads outside profiling and packet tests.")
        args.path_timing = True
    require(local or not args.path_timing, "Path timing requires the same-host local fixture.")
    require(args.relay_queue_kib is None or local and 256 <= args.relay_queue_kib <= 65536,
            "Use --relay-queue-kib only on a local stack, with 256 to 65536 KiB.")
    require(args.exit_queue_kib is None or local and 256 <= args.exit_queue_kib <= 8192,
            "Use --exit-queue-kib only on a local stack, with 256 to 8192 KiB.")
    require(args.http_window_kib is None or
            local and args.relay_queue_kib is None and args.exit_queue_kib is None,
            "Use --http-window-kib or --match-http-queues only on a local run without queue overrides.")
    require(not args.http_window_large_pool or local and args.http_window_kib in HTTP_WINDOW_KIB,
            "Use --http-window-large-pool with --http-window-kib on a local stack.")
    require(not args.http_open_reservations or local, "HTTP opening reservations are local only.")
    require(args.h2_window_kib is None or args.connection == "h2" and
            (args.h2_window_kib == 0 or 64 <= args.h2_window_kib <= 8192),
            "Use --h2-window-kib with --connection h2. Set 64 to 8192 KiB or 0 for Node defaults.")
    profiles = args.profiles.split(",")
    require(len(set(profiles)) == len(profiles) and all(x in ALL_PROFILES for x in profiles),
            "Choose each of small, medium, upload or download at most once.")
    require(local or not set(profiles) & set(BODY_PROFILES) and args.body_zstd is None,
            "The compression comparison is for the local stack.")
    require("events" not in profiles or args.path_timing and args.generator_workers == 1,
            "Use the events profile with --path-timing and one generator.")
    require(args.min_early_percent is None or
            (local and args.http_open_reservations and 1 <= args.min_early_percent <= 100
             and all(ALL_PROFILES[profile][0] == 0 or (profile == "medium" and args.http_open_profile == "small-256")
                     for profile in profiles)),
            "Use --min-early-percent 1 to 100 with local opening reservations for reads or small-256 medium POSTs.")
    default_steps = "1,8,32" if local else ("4" if args.seconds else "1,4")
    text = args.steps if args.steps is not None else default_steps
    require(re.fullmatch(r"[1-9][0-9]{0,2}(,[1-9][0-9]{0,2}){0,11}", text),
            "Use up to 12 positive concurrency levels.")
    levels = list(map(int, text.split(",")))
    # Concurrency is the whole caller pool, while small-256 is per exit.
    # A group may use both local exits. A delayed caller leg also keeps calls
    # in flight that hold no exit slot. Leave the live demo ceiling alone.
    local_max = 128
    if args.http_open_profile:
        local_max = 512 if args.selector in (None, "group") or args.caller_rtt_ms or args.caller_port else 256
    require(len(set(levels)) == len(levels) and max(levels) <= (local_max if local else 4),
            f"Use unique concurrency levels up to {local_max if local else 4} for this target and selector.")
    require(max(levels) <= 256 or args.generator_workers >= 6,
            "Over 256 calls use at least six local HTTP/2 generators.")
    require(max(levels) <= 128 or args.generator_workers >= 3,
            "Over 128 concurrent calls use at least three generators with local timed HTTP/2.")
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
    require(args.ramp_seconds is None or local and args.rate and args.seconds and args.generator_workers > 1
            and 1 <= args.ramp_seconds <= min(60, args.seconds - 1),
            "Use --ramp-seconds up to 60, under --seconds, with a local --rate and multiple generators.")
    require(args.caller_port is None or type(args.caller_port) is int and 1024 <= args.caller_port <= 65535
            and args.device_port not in (None, args.caller_port) and not args.caller_rtt_ms,
            "Use --caller-port from 1024 to 65535 with another --device-port and no --caller-rtt-ms.")
    require(args.device_port is None or type(args.device_port) is int and 1024 <= args.device_port <= 65535,
            "Use --device-port from 1024 to 65535.")
    require(args.device_port is None or
            local and args.fleet is None and args.interrupt_kib is None and
            args.seconds is not None and args.tunnel_rtt_ms == 0,
            "Use --device-port only for timed local loads without --tunnel-rtt-ms.")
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
    fleet_all = args.fleet is not None and args.fleet.payload == "all"
    for profile in profiles:
        upload, download, default, live = ALL_PROFILES[profile]
        for concurrency in levels:
            count = args.requests if args.requests is not None else (default if local else live)
            if args.seconds is None:
                if args.requests is None:
                    count = max(count, concurrency)
                require(concurrency <= count <= 1000000, "Set at least one request per worker, up to 1,000,000 per step.")
            total += count + args.warmup
            volume += (count + args.warmup) * (upload + download)
            seconds = args.seconds or 0
            if fleet_all and stages:
                seconds = args.fleet.followup_seconds
            require(not (seconds and args.rate) or seconds * args.rate <= 1_000_000,
                    "Keep the paced run at or below 1,000,000 starts per step.")
            stages.append(dict(phase=len(stages), profile=profile, concurrency=concurrency, warmup=args.warmup,
                               requests=0 if seconds else count, seconds=seconds,
                               rate=args.rate or (0 if local else 8)))
    require(local or total <= 256 and volume <= 128 * MIB,
            "The shared demo allows 256 calls and 128 MiB of synthetic data per run, including warm-up.")
    return stages


def read_ready(process):
    return bool(select.select([process.stdout], [], [], 8)[0]) and process.stdout.readline(16) == b"ready\n"


# Each direction of a delayed tunnel socket may hold one full 32 MiB
# application flight plus framing and a bounded number of short reads.
# The old 32 x 64 KiB queue capped a 100 ms one-way path near 20 MiB/s
# even with full reads. Keep the smaller bound on caller and Redis sockets.
DELAY_CHUNK_BYTES = 64 * 1024
TUNNEL_DELAY_CHUNKS = 4096
TUNNEL_DELAY_BYTES = 64 * MIB


def tunnel_delay_stats():
    return {direction: dict(maxPendingChunks=0, maxPendingBytes=0, fullEvents=0, maxLateMs=0)
            for direction in ("toRelay", "toExit")}


async def delayed_direction(reader, writer, one_way, stats=None):
    """Timestamp on arrival so the delay overlaps for bytes already in flight."""
    pending = asyncio.Queue(maxsize=TUNNEL_DELAY_CHUNKS if stats is not None else 32)

    # TCP reads need not fill a chunk. Bound bytes separately so a burst
    # of short TLS records does not impose an artificial bandwidth ceiling.
    # Only this reader and its writer mutate the counter, on one event loop.
    queued = 0
    space = asyncio.Event()

    async def read():
        nonlocal queued
        while True:
            limit = DELAY_CHUNK_BYTES
            if stats is not None:
                if queued == TUNNEL_DELAY_BYTES:
                    stats["fullEvents"] += 1
                    space.clear()
                    await space.wait()
                limit = min(limit, TUNNEL_DELAY_BYTES - queued)
            data = await reader.read(limit)
            due = time.monotonic() + one_way
            if stats is not None and pending.full():
                stats["fullEvents"] += 1
            await pending.put((due, data))
            if stats is not None:
                queued += len(data)
                stats["maxPendingChunks"] = max(stats["maxPendingChunks"], pending.qsize())
                stats["maxPendingBytes"] = max(stats["maxPendingBytes"], queued)
            if not data:
                return

    async with asyncio.TaskGroup() as tasks:
        tasks.create_task(read())
        while True:
            due, data = await pending.get()
            while (remaining := due - time.monotonic()) > 0:
                await asyncio.sleep(remaining)
            if not data:
                writer.write_eof()
                return
            if stats is not None:
                stats["maxLateMs"] = max(stats["maxLateMs"], round(-remaining * 1000, 3))
                queued -= len(data)
                space.set()
            writer.write(data)
            await writer.drain()


@contextmanager
def loopback_port(destination, maximum, transfer):
    """Forward a bounded number of local TCP streams without terminating TLS."""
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
            # A listener created with protocol 0 can leave Nagle enabled on
            # accepted sockets. Forward small credit frames without waiting
            # for the next TCP acknowledgement on either leg of the fixture.
            for stream in (writer, outbound):
                stream.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            await transfer(reader, outbound, back, writer)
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


def delayed_port(destination, rtt_ms, maximum, *, tunnel_stats=None):
    if not rtt_ms:
        return nullcontext(destination)

    # Only observe the first four steady sockets and the first two new
    # sockets. The TLS bytes are opaque. These times alone do not prove a
    # handover, so report the total count and check session counters too.
    first_ns = None

    async def transfer(reader, outbound, back, writer):
        nonlocal first_ns
        if tunnel_stats is not None:
            now = time.monotonic_ns()
            if first_ns is None:
                first_ns = now
            tunnel_stats["connections"] = tunnel_stats.get("connections", 0) + 1
            starts = tunnel_stats.setdefault("socketStartMs", [])
            if len(starts) < 6:
                starts.append(round((now - first_ns) / 1_000_000, 3))
        async with asyncio.TaskGroup() as directions:
            # Every leg needs a byte-bounded flight. The fallback queue holds
            # 32 reads, which caps a distant caller well below its window.
            stats = tunnel_stats if tunnel_stats is not None else tunnel_delay_stats()
            directions.create_task(delayed_direction(reader, outbound, rtt_ms / 2000, stats.get("toRelay")))
            directions.create_task(delayed_direction(back, writer, rtt_ms / 2000, stats.get("toExit")))

    return loopback_port(destination, maximum, transfer)


class RecoveryCounters:
    # A single cut can interrupt up to 48 four-MiB downloads.
    MARKS = ((64 * 1024, "first64KiB"), (MIB, "first1MiB"), (4 * MIB, "first4MiB"),
             (16 * MIB, "first16MiB"), (32 * MIB, "first32MiB"),
             (64 * MIB, "first64MiB"), (128 * MIB, "first128MiB"))

    def __init__(self):
        self.connections = 0
        self.interruptions = 0
        self.cut_ns = None
        self.replacement_ns = None
        self.replacement_bytes = 0
        self.crossings_ns = []

    def observe_bytes(self, length):
        # Count only the interrupted direction on the replacement.
        # Keep one timestamp per mark and stop after the last one.
        self.replacement_bytes = min(self.MARKS[-1][0], self.replacement_bytes + length)
        while (len(self.crossings_ns) < len(self.MARKS) and
               self.replacement_bytes >= self.MARKS[len(self.crossings_ns)][0]):
            self.crossings_ns.append(time.monotonic_ns())
        return len(self.crossings_ns) < len(self.MARKS)

    def timing_ms(self):
        if (self.interruptions != 1 or self.connections != 3 or
                self.cut_ns is None or self.replacement_ns is None):
            return {}

        def elapsed(stamp):
            return round((stamp - self.cut_ns) / 1_000_000, 3)

        result = {"replacementTcp": elapsed(self.replacement_ns)}
        for (_, name), stamp in zip(self.MARKS, self.crossings_ns):
            result[name] = elapsed(stamp)
        return result


@contextmanager
def interrupt_data_socket(layout, profile, after_kib, *, destination=None):
    """Interrupt only A's initial data socket. Control attaches first."""
    if profile not in ("upload", "download") or type(after_kib) is not int or not 1 <= after_kib <= 16384:
        raise ValueError("Invalid local interruption profile or threshold.")
    counters = RecoveryCounters()

    async def transfer(reader, outbound, back, writer):
        counters.connections += 1
        initial_data = counters.connections == 2
        replacement = counters.connections == 3 and counters.interruptions == 1
        if replacement:
            counters.replacement_ns = time.monotonic_ns()

        async def copy(source, sink, direction):
            remaining = after_kib * 1024 if initial_data and profile == direction else None
            measure = replacement and profile == direction
            while block := await source.read(65536):
                if measure:
                    measure = counters.observe_bytes(len(block))
                sink.write(block[:remaining])
                await sink.drain()
                if remaining is not None:
                    remaining -= len(block)
                    if remaining <= 0:
                        counters.interruptions += 1
                        counters.cut_ns = time.monotonic_ns()
                        outbound.transport.abort()
                        writer.transport.abort()
                        return
            sink.write_eof()

        async with asyncio.TaskGroup() as directions:
            directions.create_task(copy(reader, outbound, "download"))
            directions.create_task(copy(back, writer, "upload"))

    path = layout.client_a_config
    source = path.read_text()
    original = f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
    require(source.count(original) == 1, "Unexpected local tunnel configuration.")
    with loopback_port(layout.device_port if destination is None else destination, 3, transfer) as port:
        try:
            replacement = f"wss://127.0.0.1:{port}/v1/tunnel/control"
            demo.prepare._write(path, source.replace(original, replacement))
            yield counters
        finally:
            demo.prepare._write(path, source)


@contextmanager
def delayed_recovery(layout, profile, after_kib, rtt_ms):
    """Cut A's data socket on the exit side of the delay shared by A and B."""
    if type(rtt_ms) is not int or not 0 <= rtt_ms <= 350:
        raise ValueError("Invalid local recovery delay.")
    if not rtt_ms:
        with interrupt_data_socket(layout, profile, after_kib) as cut:
            yield cut, None
        return

    path = layout.client_b_config
    source = path.read_text()
    original = f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
    require(source.count(original) == 1, "Unexpected local tunnel configuration.")
    stats = tunnel_delay_stats()
    with delayed_port(layout.device_port, rtt_ms, 6, tunnel_stats=stats) as destination:
        with interrupt_data_socket(layout, profile, after_kib, destination=destination) as cut:
            replacement = f"wss://127.0.0.1:{destination}/v1/tunnel/control"
            try:
                demo.prepare._write(path, source.replace(original, replacement))
                yield cut, stats
            finally:
                demo.prepare._write(path, source)


def configure_local_transport(layout, transport, congestion="cubic", tcp_congestion="system"):
    """Pin the synthetic exits to a direct transport. Do not permit auto fallback."""
    if transport == "websocket" and tcp_congestion == "system":
        return
    require(transport in ("websocket", "masque", "masque-h2"), "Choose an explicit local tunnel transport.")
    updates = []
    for path in (layout.client_a_config, layout.client_b_config):
        source = path.read_text(encoding="utf-8")
        parsed = tomllib.loads(source)
        require(parsed.get("connection") == {"transport": "websocket", "device_auth": "mtls"}
                and parsed.get("relay_url") == f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
                and source.splitlines().count('transport = "websocket"') == 1,
                "Transport selection requires the direct local mTLS fixture.")
        parsed["connection"]["transport"] = transport
        selected = f'transport = "{transport}"'
        if congestion != "cubic":
            parsed["connection"]["masque_congestion"] = congestion
            selected += f'\nmasque_congestion = "{congestion}"'
        if tcp_congestion != "system":
            parsed["connection"]["tcp_congestion"] = tcp_congestion
            selected += f'\ntcp_congestion = "{tcp_congestion}"'
        updated = source.replace('transport = "websocket"', selected)
        require(tomllib.loads(updated) == parsed, "Unexpected local transport configuration.")
        updates.append((path, updated))
    relay = {} if transport == "websocket" else {"device_masque": True}
    if tcp_congestion != "system":
        relay["device_tcp_congestion"] = tcp_congestion
    if congestion != "cubic":
        relay["device_masque_congestion"] = congestion
    _apply_http_window_config(layout.root / "relay/relay.toml", relay,
                              section=None, label="relay")
    for path, updated in updates:
        demo.prepare._write(path, updated)


def congestion_names(listing):
    """The controllers in `ss -tinH`, whose second line of each socket starts with the options in use."""
    known = set(Path("/proc/sys/net/ipv4/tcp_available_congestion_control").read_text().split())
    return sorted({word for line in listing.splitlines() for word in line.split() if word in known})


def tcp_congestion_in_use(layout):
    """What the kernel says about both ends of every device connection."""
    exit_port = urlsplit(tomllib.loads(layout.client_a_config.read_text(encoding="utf-8"))["relay_url"]).port
    return {side: congestion_names(subprocess.run(
                ["ss", "-tinH", "state", "established", f"( {field} = :{port} )"],
                capture_output=True, text=True, check=True, timeout=10).stdout)
            for side, field, port in (("relay", "sport", layout.device_port), ("exit", "dport", exit_port))}


def configure_tcp_start(layout, mode):
    """Write the same explicit setting at both ends, so a pair of runs differs in one value."""
    _apply_http_window_config(layout.root / "relay/relay.toml", {"device_tcp_slow_start": mode},
                              section=None, label="relay")
    for path in (layout.client_a_config, layout.client_b_config):
        _apply_http_window_config(path, {"tcp_slow_start": mode}, section="connection", label="exit")


def parse_tcp_start(text):
    """Keep only the relay's own slow start counters, as fixed names and whole numbers."""
    counts = {}
    for line in text.splitlines():
        match = re.fullmatch(r'tunnel_relay_tcp_start_(\w+)(?:\{(?:result|reason)="(\w+)"\})? ([0-9]{1,15})', line)
        if match:
            # Use the exit status names, so both ends read alike.
            name = match[1].removesuffix("_total")
            name = {"total": match[2], "handover": f"handover_{match[2]}", "undo": "undos",
                    "lookup_failed": "lookups_failed", "set_failed": "sets_failed"}.get(name, name)
            require(name not in counts and len(counts) < 32, "Repeated slow start counter.")
            counts[name] = int(match[3])
    return counts


def tcp_start_counts(stack):
    """Both ends' counters since their processes started. They are absent with the default."""
    with urlopen(f"http://127.0.0.1:{stack.metrics}/metrics", timeout=5) as response:
        relay = parse_tcp_start(response.read(4 * MIB).decode("utf-8"))
    raw = subprocess.run([str(stack.layout.client_binary), "status", "--config", "client.toml", "--json"],
                         cwd=stack.layout.client_a_config.parent, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, timeout=5, check=True).stdout
    counts = json.loads(raw)["result"].get("tcp_start") or {}
    require(all(re.fullmatch(r"\w{1,40}", name) and type(n) is int and n >= 0 for name, n in counts.items()),
            "Invalid slow start counters.")
    return {"relay": relay, "exitA": counts}


@contextmanager
def delayed_tunnel(layout, rtt_ms, transport="websocket"):
    # Two local exits, each with two steady sockets plus one during rotation.
    stats = tunnel_delay_stats()
    forward = delayed_port
    if transport == "masque" and rtt_ms:
        from http_load_udp import delayed_udp_port
        forward = delayed_udp_port
    with forward(layout.device_port, rtt_ms, 6, tunnel_stats=stats) as port:
        if not rtt_ms:
            yield
            return
        for path in (layout.client_a_config, layout.client_b_config):
            source = path.read_text()
            old = f"wss://127.0.0.1:{layout.device_port}/v1/tunnel/control"
            require(source.count(old) == 1, "Unexpected local tunnel configuration.")
            demo.prepare._write(path, source.replace(old, f"wss://127.0.0.1:{port}/v1/tunnel/control"))
        yield stats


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


RESPONSE_COUNTER_FIELDS = ("heads", "finished", "closedBeforeHead", "closedAfterHead")
ZERO_RESPONSE_COUNTERS = dict.fromkeys(RESPONSE_COUNTER_FIELDS, 0)


def validated_response_counters(summary, *, final=False):
    """Validate and return only the bounded synthetic-origin response counters."""
    if "responseCounters" not in summary:
        return None
    phases = summary.get("phases")
    response = summary.get("responseCounters")
    require(isinstance(phases, dict) and isinstance(response, dict) and
            set(response) == {"clientErrors", "droppedConnections", "phases"} and
            type(response.get("clientErrors")) is int and
            0 <= response["clientErrors"] <= 1_000_000 and
            type(response.get("droppedConnections")) is int and
            0 <= response["droppedConnections"] <= 1_000_000 and
            isinstance(response.get("phases"), dict) and len(phases) <= 128 and
            len(response["phases"]) <= 128 and
            set(response["phases"]) == set(phases),
            "Origin response counters were invalid.")
    values = {}
    for phase, entry in phases.items():
        counters = response["phases"].get(phase)
        require(type(phase) is str and re.fullmatch(r"[0-9]{1,2}", phase) and
                isinstance(entry, dict) and type(entry.get("received")) is int and
                0 <= entry["received"] <= 1_000_000 and
                isinstance(counters, list) and len(counters) == len(RESPONSE_COUNTER_FIELDS) and
                all(type(value) is int and 0 <= value <= 1_000_000 for value in counters),
                "Origin response counters were invalid.")
        heads, finished, closed_before, closed_after = counters
        received = entry["received"]
        terminal = finished + closed_before + closed_after
        require(heads <= received and finished + closed_after <= heads and
                closed_before <= received - heads and terminal <= received and
                (not final or terminal == received),
                "Origin response counters were invalid.")
        values[phase] = dict(zip(RESPONSE_COUNTER_FIELDS, counters))
    return dict(clientErrors=response["clientErrors"],
                droppedConnections=response["droppedConnections"], phases=values)


class Origin:
    def __init__(self, port, name, upload, download, delay, close, path_timing=False, *, all_profiles=False,
                 body=None):
        require(not all_profiles or upload is None and download is None,
                "The all-profile origin must not have a fixed payload pair.")
        upload_arg, download_arg = (0, 0) if all_profiles else (upload, download)
        self.child = demo.Child("load origin", subprocess.Popen(
            ["node", str(HERE / "http-load-origin.cjs"), str(port), name, str(upload_arg), str(download_arg), str(delay),
             *(["--all"] if all_profiles else []),
             *([f"--{body}"] if body else []),
             *(["--close"] if close else []), *(["--path-timing"] if path_timing else [])],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True))
        self.finished = False
        self.last_aggregate = {"invalid": 0, "aborted": 0, "rejected": 0}
        self.counter_fields_available = None
        self.last_delta = None
        self.track_responses = path_timing
        self.last_responses = None
        self.last_response_delta = None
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

    def _response_delta(self, current):
        """Count process events once. Per-phase observations are cumulative."""
        previous = getattr(self, "last_responses", None)
        if current is None:
            require(previous is None and not getattr(self, "track_responses", False),
                    "Origin response counters disappeared.")
            return None
        if previous is not None:
            for phase, counts in previous["phases"].items():
                latest = current["phases"].get(phase)
                require(latest is not None and all(latest[k] >= v for k, v in counts.items()),
                        "Origin response phase counters regressed.")
        delta = {key: current[key] - (previous[key] if previous is not None else 0)
                 for key in ("clientErrors", "droppedConnections")}
        require(min(delta.values()) >= 0, "Origin response counters regressed.")
        return delta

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
        responses = validated_response_counters(summary, final=command == b"finish\n")
        response_delta = self._response_delta(responses)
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
        self.last_responses = responses
        self.last_response_delta = response_delta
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
        self.fleet = None
        self.observer = observer
        self.all_profiles = profile == "all"
        self.sizes = None if self.all_profiles else ALL_PROFILES[profile][:2]
        self.body = BODY_KINDS.get(profile)
        self.delay = delay
        self.close = close
        self.path_timing = path_timing
        self.metrics = demo._free_port({layout.consumer_port, layout.device_port, layout.redis_port,
                                       layout.status_a_port, layout.status_b_port})
        config = layout.root / "relay/relay.toml"
        demo.prepare._write(config, f'metrics_bind = "127.0.0.1:{self.metrics}"\n' + config.read_text())

    def _provision_catalog(self):
        super()._provision_catalog()
        if self.fleet is not None:
            self.fleet.provision()

    def cleanup(self):
        try:
            if self.fleet is not None:
                self.fleet.stop()
        finally:
            super().cleanup()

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
            if self.all_profiles:
                self.status[name] = Origin(port, name, None, None, self.delay, self.close, self.path_timing,
                                           all_profiles=True)
            else:
                self.status[name] = Origin(port, name, *self.sizes, self.delay, self.close, self.path_timing,
                                           **({"body": self.body} if self.body else {}))

    def snapshots(self, *, deadline=None):
        return {"a": session_snapshot(self.layout.client_binary, self.layout.client_a_config, deadline=deadline),
                "b": session_snapshot(self.layout.client_binary, self.layout.client_b_config, deadline=deadline)}


def session_snapshot(binary, path, *, deadline=None):
    """Keep session identifiers in memory only to distinguish reconnects."""
    # Recompute the allowance for each exit. A slow first read can leave
    # less than the usual five seconds for the second one.
    timeout = 5 if deadline is None else min(5, deadline - time.monotonic())
    require(timeout > 0, "Session status deadline exceeded.")
    response = subprocess.run([str(binary), "status", "--config", "client.toml", "--json"],
                              cwd=path.parent, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=timeout, check=True)
    status = json.loads(response.stdout)["result"]
    session = status["session"]
    require(status["state"] == "ready" and session and session["session_id"],
            "The exit-node supervisor could not confirm a ready session.")
    total = session["rotations_completed"]
    recovered = session.get("recoveries_completed")
    require(type(total) is int and 0 <= total < 2**64 and
            ("recoveries_completed" not in session or type(recovered) is int and 0 <= recovered <= total),
            "The exit-node supervisor returned inconsistent replacement counts.")
    return session["session_id"], session["epoch"], total, recovered


def mark(step, failure):
    if failure not in step["failures"]:
        step["failures"].append(failure)


def same_sessions(step, before, after):
    def continuous(start, end):
        if start[:2] != end[:2] or end[2] < start[2]:
            return False
        if start[3] is None or end[3] is None:
            return start[3] is end[3]
        return 0 <= end[3] - start[3] <= end[2] - start[2]

    if not before or before.keys() != after.keys() or any(
            not continuous(before[name], after[name]) for name in before):
        mark(step, "SESSION_CHANGED")
        return False
    return True


def check_postflight_sessions(step, previous, snapshot):
    # Probes may pass after a reconnect. Preserve the rotations measured
    # during the step, even if the same session rotated during the probes.
    if previous is not None:
        try:
            same_sessions(step, previous, snapshot())
        except Exception:
            mark(step, "SESSION_SNAPSHOT_UNAVAILABLE")


def check_sessions(step, before, after, require_rotation):
    if not same_sessions(step, before, after):
        return
    # Preserve the original report field, which includes retained recoveries.
    replacements = {name: after[name][2] - before[name][2] for name in before}
    step["rotations"] = replacements
    if any(entry[3] is None for entry in before.values()):
        if require_rotation:
            mark(step, "ROTATION_UNCLASSIFIED")
        return
    recoveries = {name: after[name][3] - before[name][3] for name in before}
    step["recoveries"] = recoveries
    if require_rotation and any(replacements[name] <= recoveries[name] for name in before):
        mark(step, "ROTATION_MISSING")


def check_interruption(step, connections, interruptions):
    """Both the physical cut and the same-session replacement must be observed."""
    step["tunnelConnectionsA"] = connections
    step["dataInterruptions"] = interruptions
    if connections != 3 or interruptions != 1:
        mark(step, "INTERRUPTION_MISMATCH")
    expected = {"a": 1, "b": 0}
    if step.get("rotations") != expected or step.get("recoveries") != expected:
        mark(step, "RECOVERY_MISMATCH")


def accumulate_origin_counter(target, deltas, counter, field, response=False):
    increment = {name: deltas[name].get(counter, 0) for name in ("a", "b")}
    previous = target.get(field)
    label = "response " if response else ""
    if previous is None:
        target[field] = increment
        return
    require(isinstance(previous, dict) and set(previous) == {"a", "b"} and
            all(type(previous[name]) is int and 0 <= previous[name] <= 1_000_000
                for name in ("a", "b")),
            f"Existing origin {label}diagnostics were invalid.")
    totals = {name: previous[name] + increment[name] for name in ("a", "b")}
    require(all(value <= 1_000_000 for value in totals.values()),
            f"Origin {label}diagnostics exceeded their bound.")
    target[field] = totals


def reconcile(steps, origins, warmup, deltas=None, response_deltas=None):
    """Count at the upstream boundary; deltas keep aggregate diagnostics step-local."""
    require(set(origins) == {"a", "b"}, "Both synthetic origins must report receipts.")
    phases = {str(step["phase"] + offset) for step in steps for offset in (0, 50)}
    response_summaries = {}
    for name, data in origins.items():
        require(type(data.get("invalid")) is int and 0 <= data["invalid"] <= 1_000_000 and
                set(data["phases"]) <= phases, "An origin saw invalid input or unexpected traffic.")
        response_summaries[name] = validated_response_counters(data)
    has_response_counters = response_summaries["a"] is not None
    require((response_summaries["b"] is not None) == has_response_counters,
            "Synthetic origin response counters were inconsistent.")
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
            accumulate_origin_counter(target, deltas, counter, field)
    if has_response_counters:
        require(response_deltas is not None and set(response_deltas) == {"a", "b"},
                "Synthetic origin response counter deltas are unavailable.")
        for delta in response_deltas.values():
            require(isinstance(delta, dict) and set(delta) == {"clientErrors", "droppedConnections"} and
                    all(type(delta[key]) is int and 0 <= delta[key] <= 1_000_000
                        for key in ("clientErrors", "droppedConnections")),
                    "Synthetic origin response counter deltas were invalid.")
        target = steps[-1]
        for counter, field in (("clientErrors", "originClientErrors"),
                               ("droppedConnections", "originDroppedConnections")):
            accumulate_origin_counter(target, response_deltas, counter, field, response=True)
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
        if has_response_counters:
            phase = str(step["phase"])
            step["originResponses"] = {
                name: dict(response_summaries[name]["phases"].get(phase, ZERO_RESPONSE_COUNTERS))
                for name in ("a", "b")
            }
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
    profiles = set(ALL_PROFILES)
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
        "CONNECTION_RESET", "ADMISSION_LIMIT", "STREAM_LIMIT",
        "AUTH", "AUTHORIZATION_UNAVAILABLE", "DEVICE_REJECTED", "CONNECTION", "LOCAL_PORT",
        "HTTP_STREAM_INTERRUPTED", "CONNECTION_LIMIT", "DEVICE_OFFLINE", "FORBIDDEN", "HTTP_4XX",
        "HTTP_5XX_UNKNOWN", "HTTP_429", "INCOMPLETE", "INVALID_BODY", "NOT_DISPATCHED",
        "HTTP_INTERRUPTED_AFTER_DISPATCH", "HTTP_DEADLINE_EXCEEDED", "HTTP_CANCELLED",
        "HTTP_BAD_RECORD", "HTTP_INVALID_HEAD", "HTTP_LENGTH_MISMATCH", "HTTP_BODY_LIMIT",
        "REVERSE_CHANNEL_INTERRUPTED", "REVERSE_CHANNEL_UNAVAILABLE",
        "INVALID_TIMING_HEADER", "INVALID_TIMING_RANGE", "INVALID_PREFIX", "SHORT_BODY", "EXTRA_BODY",
        "OWNER_NOT_READY", "OVERSIZE_ERROR", "RESOURCE_EXHAUSTED", "ROTATION_FREEZE", "TIMEOUT",
        "UNEXPECTED_STATUS", "WRONG_EXIT",
    }
    # Failed warm-ups carry a bounded request error code alongside WARMUP.
    failure_names = error_names | {
        "ABOVE_INTERVAL_P95", "EXIT_NOT_READY", "EXIT_SOCKET_BUDGET", "SESSION_CHANGED", "ROTATION_MISSING", "WARMUP",
        "WARMUP_POST_UNKNOWN", "WORKER_FAILURE", "PROFILE_UNAVAILABLE",
        "METRICS_INVALID", "ABOVE_MAX_P95", "BELOW_MIN_RPS", "BELOW_MIN_EXIT_RPS", "BELOW_MIN_EARLY_PERCENT",
        "DUPLICATE_RECEIPT", "INCOMPLETE_RUN", "METRICS_UNAVAILABLE", "MISSING_EXIT",
        "RECEIPT_MISMATCH", "REQUEST_ERRORS", "HEALTH_SNAPSHOT_UNAVAILABLE", "SESSION_SNAPSHOT_UNAVAILABLE",
        "RESOURCE_WINDOW_MISMATCH",
        "FLEET_MAINTENANCE_FAILED", "FLEET_CHECKPOINT_FAILED", "TUNNEL_DELAY_INVALID",
        "RECEIPT_SNAPSHOT_UNAVAILABLE", "RECEIPT_FINALIZATION_UNAVAILABLE",
        "RECEIPT_RECONCILIATION_FAILED", "POSTFLIGHT_FAILED", "CLEANUP_FAILED",
        "INTERRUPTION_MISMATCH", "RECOVERY_MISMATCH", "REDIS_COUNTERS_UNAVAILABLE", "REDIS_PROBE_UNAVAILABLE",
        "BODY_ZSTD_MISMATCH",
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
    peaks = step.get("redisPeakMs")
    labels = {"fsync": "file sync", "write": "file write", "command": "command", "other": "other"}
    if (target == "local" and isinstance(peaks, dict) and peaks.keys() == labels.keys()
            and all(type(ms) is int and (ms == 0 or 5 <= ms <= 86_400_000) for ms in peaks.values())):
        recorded = [f"{label} {peaks[key]} ms" for key, label in labels.items() if peaks[key]]
        if recorded:
            print("  Redis peaks including warm-up · " + " · ".join(recorded), flush=True)
    if target == "local" and profile in ALL_PROFILES and "bodyMismatches" in step:
        try:
            check_body_mismatches(step, ALL_PROFILES[profile][1])
        except LoadError:
            return
        data = step["bodyMismatches"]
        low, high = data["minOffset"], data["maxOffset"]
        offsets = "none" if low is None else str(low) if low == high else f"{low} to {high}"
        matches = data.get("repeatedResponseHeads")
        label = f"  ·  matching response headers {matches}" if matches else ""
        print(f"  First differing payload byte (zero-based) · {offsets}  ·  "
              f"unconfirmed comparisons {data['unconfirmed']}{label}", flush=True)
    if target == "local" and ok and "pathTiming" in step:
        timing = step["pathTiming"]
        try:
            check_path_timing(timing, ok)
        except LoadError:
            return
        stages = {"toOriginMs": "start to origin", "uploadMs": "request body", "originMs": "origin work",
                  "toHeadersMs": "returning headers", "receiveMs": "response body"}
        slow = timing.get("slowest")
        main = max(stages, key=lambda k: timing[k]["mean"])
        summary = (f"  Largest mean stage · {stages[main]} {timing[main]['mean']:.3f} ms "
                   f"of {timing['totalMs']['mean']:.3f} ms")
        if slow and slow["count"] < ok:
            extra = {k: slow["means"][k] - timing[k]["mean"] for k in stages}
            change = max(extra, key=extra.get)
            if extra[change] > 0.001:
                summary += (f"  ·  slowest {slow['count']} of {ok} verified calls · "
                            f"largest increase in {stages[change]} (+{extra[change]:.3f} ms)")
        print(summary, flush=True)


def h2_window(args):
    if args.connection != "h2":
        return None
    return 5120 if args.h2_window_kib is None else args.h2_window_kib


def measure(args, stage, config, token, caller_observer=None, timing_fd=None):
    request = {**stage, **config, "target": args.target, "connection": args.connection,
               "generatorWorkers": args.generator_workers, "h2WindowKiB": h2_window(args), "bearer": token.decode("ascii")}
    command = ["node", str(HERE / "http-load.cjs")]
    options = {}
    if args.caller_rtt_ms:
        request["callerRttMs"] = args.caller_rtt_ms
    if args.ramp_seconds is not None:
        request["rampSeconds"] = args.ramp_seconds
    if args.run_through_errors:
        request["runThroughErrors"] = True
    if args.caller_port is not None:
        request["callerPort"] = args.caller_port
    if timing_fd is not None:
        require(args.path_timing and args.target == "local", "Resource timing requires a local path test.")
        if args.redis_probe:
            request["redisProbe"] = True
        command.extend(["--resource-window", str(timing_fd)])
        options["pass_fds"] = (timing_fd,)
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, **options) as process:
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
    required = {"count", *stages, "totalMs"}
    require(isinstance(timing, dict) and set(timing) in (required, required | {"slowest"})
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
    if "slowest" not in timing:  # Older aggregate reports have no same-call subset.
        return
    slow = timing["slowest"]
    if not ok:
        require(slow is None, error)
        return
    require(isinstance(slow, dict) and set(slow) == {"count", "cutoffMs", "means"}
            and type(slow["count"]) is int and slow["count"] == (ok + 19) // 20
            and isinstance(slow["means"], dict) and set(slow["means"]) == {*stages, "totalMs"}, error)
    means = slow["means"]
    require(all(type(value) in (int, float) and 0 <= value <= 60_000
                for value in (*means.values(), slow["cutoffMs"])), error)
    # A component of the subset cannot exceed the whole sample's maximum
    # or consume more than the total time in that stage (allow rounding).
    require(slow["cutoffMs"] <= means["totalMs"] and means["totalMs"] >= timing["totalMs"]["mean"]
            and abs(sum(means[k] for k in stages) - means["totalMs"]) <= 0.003001
            and all(v <= timing[k]["max"] and
                    (v - 0.000501) * slow["count"] <= (timing[k]["mean"] + 0.000501) * ok
                    for k, v in means.items()), error)


def check_http_openings(args, step):
    """A reservation attempt is distinct from DATA issued before OPENED."""
    if not args.http_open_reservations or step["ok"] == 0:
        return
    metrics = step.get("metrics")
    counters = metrics.get("httpOpenings") if isinstance(metrics, dict) else None
    error = "Invalid local HTTP opening counters."
    require(isinstance(counters, dict) and set(counters) == {"ordinary", "reserved", "early_data"}
            and all(type(v) is int and 0 <= v <= 1_000_000 for v in counters.values()), error)
    require(step["ok"] <= counters["ordinary"] + counters["reserved"] <= step["attempted"]
            and counters["early_data"] <= counters["reserved"]
            and (not step["uploadBytes"] or not counters["reserved"]
                 or (args.http_open_profile == "small-256" and (step["profile"], step["uploadBytes"])
                     in (("medium", 65536), ("upload", 1048576), ("json", 65536), ("json-1m", 1048576),
                         ("random", 65536)))), error)
    if args.min_early_percent is not None:
        # Counters include failed requests. Attribute those to early DATA
        # first so an ordinary-only successful run can never satisfy a gate.
        early_ok = max(0, counters["early_data"] - step["failed"])
        if 100 * early_ok < args.min_early_percent * step["ok"]:
            mark(step, "BELOW_MIN_EARLY_PERCENT")


def check_http_initial_response_windows(args, step):
    """Reconcile opt-in relay OPEN grants without requiring the requested cap."""
    if args.http_window_kib is None or step["ok"] == 0:
        return
    error = "Invalid local HTTP initial response window counters."
    metrics = step.get("metrics")
    counters = metrics.get("httpInitialResponseWindows") if isinstance(metrics, dict) else None
    require(isinstance(counters, dict) and
            set(counters) == {key for key, _ in HTTP_INITIAL_WINDOW_BUCKETS} and
            all(type(counters[key]) is int and 0 <= counters[key] <= 1_000_000
                for key, _ in HTTP_INITIAL_WINDOW_BUCKETS), error)
    total = sum(counters.values())
    require(step["ok"] <= total <= step["attempted"], error)
    require(all(counters[key] == 0 or ceiling <= args.http_window_kib
                for key, ceiling in HTTP_INITIAL_WINDOW_BUCKETS), error)


DEVICE_PING_SECONDS = 10


def check_body_zstd(args, step):
    """Prove from the relay's own counters that the asked setting was in use."""
    if args.body_zstd is None:
        return
    metrics = step.get("metrics") or {}
    families = {name: metrics.get("bodyZstd" + name) for name in
                ("RawBytes", "Records", "Misses", "Untried", "Failures", "Streams")}
    try:
        require(all(families.values()), "Missing compression counters.")
        used = {name: sum(values.values()) for name, values in families.items() if name != "Streams"}
        selected = families["Streams"]["selected"]
        if args.body_zstd == "off":
            require(not selected and not any(used.values()), "Compression was in use.")
            return
        near = families["Streams"]["near_exit"]
        busy = families["Streams"].get("busy_relay", 0)
        require(selected + near + busy >= step["ok"] > 0 and not used["Failures"], "Compression was not agreed.")
        if args.body_zstd == "default" and near:
            require(not selected and not any(used.values()), "Compression was in use for a near exit.")
            return
        require(not near, "Compression skipped a near exit.")
        if args.body_zstd == "default" and busy:
            return  # How much was compressed depends on when the relay was busy.
        require(not busy, "Compression stopped at a busy relay.")
        kind = BODY_KINDS.get(step["profile"])
        # Small tail pieces go plain, so ask for half the bytes, not all.
        raw = families["RawBytes"]
        require(kind != "json" or 2 * raw["compress"] >= step["ok"] * step["uploadBytes"]
                and 2 * raw["expand"] >= step["ok"] * step["downloadBytes"], "Too little was compressed.")
        require(kind != "random" or families["Misses"]["little_saving"] > 0, "Random bodies were not tried.")
    except LoadError:
        mark(step, "BODY_ZSTD_MISMATCH")


def check_body_mismatches(step, download):
    """Check offsets of the first differing byte, never the bytes themselves."""
    error = "Invalid synthetic response mismatch counters."
    errors = step.get("errors")
    count = errors.get("INVALID_BODY", 0) if isinstance(errors, dict) else 0
    if not count:
        require("bodyMismatches" not in step, error)
        return
    data = step.get("bodyMismatches")
    require(type(count) is int and 0 < count <= 1_000_000 and isinstance(data, dict)
            and set(data) - {"repeatedResponseHeads"} == {"minOffset", "maxOffset", "unconfirmed"}, error)
    low, high, unknown = data["minOffset"], data["maxOffset"], data["unconfirmed"]
    require(type(unknown) is int and 0 <= unknown <= count, error)
    if "repeatedResponseHeads" in data:
        matches = data["repeatedResponseHeads"]
        require(type(matches) is int and 1 <= matches <= count - unknown, error)
    if unknown == count:
        require(low is None and high is None, error)
    else:
        require(type(low) is int and type(high) is int and 0 <= low <= high < download
                and (low == high or count - unknown >= 2), error)


def check_result(args, stage, step):
    sizes = ALL_PROFILES[stage["profile"]][:2]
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
    if "cpuWindowMs" in step:
        value = step["cpuWindowMs"]
        require(args.path_timing and args.target == "local" and type(value) in (int, float)
                and 0 < value <= 750_000, "Invalid local resource interval.")
    if args.path_timing:
        check_path_timing(step["pathTiming"], step["ok"])
    check_http_initial_response_windows(args, step)
    check_http_openings(args, step)
    check_body_zstd(args, step)
    if stage["profile"] == "events":
        require(step["events"] == EVENTS_PER_CALL * step["ok"], "Inconsistent event timings.")
    if args.target == "local":
        check_body_mismatches(step, sizes[1])
    else:
        require("bodyMismatches" not in step, "Unexpected local body diagnostics.")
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


FIXTURE_PROCESSES = frozenset(("relay", "redis", "exitA", "exitB", "originA", "originB"))


def process_snapshot(stack):
    """Only ask for the worker PIDs we just started. CPU time in seconds and RSS in KiB."""
    children = {"relay": stack.relay, "redis": stack.redis,
                "exitA": stack.clients["a"], "exitB": stack.clients["b"],
                "originA": stack.status["a"].child, "originB": stack.status["b"].child}
    if getattr(stack, "fleet", None) is not None:
        children["idleSdk"] = stack.fleet.child
    return child_snapshot(children)


def child_snapshot(children):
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


def endpoint_snapshot(stack):
    """Retry one incomplete resource sample outside timed traffic, without mixing timestamps."""
    first = process_snapshot(stack)
    expected = FIXTURE_PROCESSES | {"idleSdk"} if getattr(stack, "fleet", None) is not None else FIXTURE_PROCESSES
    if first[1].keys() == expected:
        return first
    second = process_snapshot(stack)
    return second if len(second[1]) >= len(first[1]) else first


def record_process_usage(step, before, after, samples, observer):
    usage = process_usage(before, after, samples)
    step["processes"] = usage
    if "cpuWindowMs" in step:
        # The caller and sampler bracket traffic with the same two barriers.
        # Kernel clock sources can disagree across a laptop suspend. A full
        # second of unexplained time would also invalidate interval counts.
        caller_ms = step["cpuWindowMs"]
        sample_ms = (after[0] - before[0]) * 1000
        if (min(caller_ms, sample_ms) + 0.001 < step["elapsedMs"]
                or abs(caller_ms - sample_ms) > 1000):
            mark(step, "RESOURCE_WINDOW_MISMATCH")
    if observer == "cpu-path":
        # The full profile always drives both exits and origins. Match the
        # offline CPU summary, which requires a positive delta for each role.
        values = [step.get("generatorCpuMs"), *(proc["cpuMs"] for proc in usage.values())]
        if usage.keys() != FIXTURE_PROCESSES or not all(
                type(ms) in (int, float) and 0 < ms <= 100_000_000_000_000 for ms in values):
            mark(step, "HEALTH_SNAPSHOT_UNAVAILABLE")


@contextmanager
def measurement_boundaries(stack, enabled, probe=None, wire=None):
    """Bracket the measured calls, outside warm-up and final summary work.

    A private socketpair exchanges two single-byte barriers with the
    caller. The Redis probe also receives a one-way start marker.
    Neither the request path nor worker threads send any signals.
    """
    if not enabled or os.name != "posix":
        yield None, []
        return
    snapshots = []
    parent, child = socket.socketpair()

    def observe():
        with parent:
            for expected in ((b"B", b"S", b"E") if probe is not None else (b"B", b"E")):
                request = parent.recv(1)
                if not request:  # The child failed or stopped during warm-up.
                    break
                require(request == expected, "Unexpected resource timing signal.")
                if expected == b"S":
                    probe.started()
                    continue
                # Keep process snapshot overhead outside the start bracket.
                if probe is not None and expected == b"E":
                    probe.end()
                if wire is not None:
                    wire()
                snapshots.append(endpoint_snapshot(stack))
                if probe is not None and expected == b"B":
                    probe.begin()
                parent.sendall(expected)

    with child, ThreadPoolExecutor(max_workers=1) as pool:
        pending = pool.submit(observe)
        try:
            yield child.fileno(), snapshots
        finally:
            # Release our duplicate before joining, even if Popen failed.
            child.close()
            pending.result()


def sample_processes(stack, enabled):
    return sample_resources(lambda: process_snapshot(stack), enabled, interval=1, limit=700)


@contextmanager
def sample_resources(snapshot, enabled, *, interval, limit):
    # Keep sampler work off the request path. Only this disposable stack's
    # known children are included, and a failed step always joins the worker.
    samples = []
    if not enabled:
        yield samples
        return
    stop = Event()

    def poll():
        while len(samples) < limit and not stop.wait(interval):
            samples.append(snapshot())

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


@contextmanager
def fixture_redis(layout):
    """Open only the disposable mTLS Redis created for this local profile."""
    directory = layout.root / "relay/redis"
    context = ssl.create_default_context(cafile=str(directory / "redis-ca.pem"))
    context.load_cert_chain(str(directory / "redis-client-cert.pem"), str(directory / "redis-client-key.pem"))
    with socket.create_connection(("127.0.0.1", layout.redis_port), timeout=2) as conn:
        with context.wrap_socket(conn, server_hostname="127.0.0.1") as tls, tls.makefile("rb") as reader:
            yield tls, reader


def redis_sample(layout, *, start):
    with fixture_redis(layout) as (tls, reader):
        # Reuse the commandstats round trip. Clear only the fixture's
        # diagnostic history so provisioning and earlier steps don't
        # contribute peaks. Never change persistence or script counters.
        action = b"$5\r\nRESET" if start else b"$6\r\nLATEST"
        tls.sendall(b"*2\r\n$4\r\nINFO\r\n$12\r\ncommandstats\r\n"
                    b"*2\r\n$7\r\nLATENCY\r\n" + action + b"\r\n")
        scripts = parse_script_counts(reader)
        if start:
            require(re.fullmatch(rb":[0-9]{1,6}\r\n", reader.readline(16)),
                    "Redis latency monitor could not start a fresh sample.")
            return scripts, None
        return scripts, parse_redis_peaks(reader)


def parse_redis_peaks(reader):
    """LATENCY LATEST returns [event, unix time, latest ms, maximum ms] per event."""
    error = "Missing or malformed Redis latency sample."

    def integer(prefix):
        line = reader.readline(24)
        require(line.startswith(prefix) and line.endswith(b"\r\n") and line[1:-2].isdigit(), error)
        return int(line[1:-2])

    peaks = dict(fsync=0, write=0, command=0, other=0)
    seen = set()
    count = integer(b"*")
    require(count <= 128, error)
    for _ in range(count):
        require(integer(b"*") == 4, error)
        size = integer(b"$")
        require(1 <= size <= 128, error)
        name = reader.read(size)
        require(len(name) == size and reader.read(2) == b"\r\n" and name not in seen, error)
        seen.add(name)
        integer(b":")  # Discard timestamps and event names.
        latest, peak = integer(b":"), integer(b":")
        require(5 <= latest <= peak <= 86_400_000, error)
        if name == b"aof-fsync-always":
            key = "fsync"
        elif name in (b"aof-write", b"aof-write-alone", b"aof-write-active-child", b"aof-write-pending-fsync"):
            key = "write"
        elif name in (b"command", b"fast-command"):
            key = "command"
        else:
            key = "other"
        peaks[key] = max(peaks[key], peak)
    return peaks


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


def _apply_http_window_config(path, values, *, section, label):
    """Add the opt-in HTTP window settings without replacing existing keys."""
    source = path.read_text(encoding="utf-8")
    try:
        parsed = tomllib.loads(source)
    except tomllib.TOMLDecodeError:
        raise LoadError(f"Cannot safely apply HTTP window settings to the {label} config.") from None
    target = parsed if section is None else parsed.get(section, {})
    require(isinstance(target, dict) and not any(key in target for key in values),
            f"The {label} config already defines an HTTP window setting.")
    lines = "\n".join(f"{key} = {json.dumps(value)}" for key, value in values.items())
    if section is None:
        updated = lines + "\n" + source
    elif section not in parsed:
        updated = "\n".join(f"{section}.{key} = {json.dumps(value)}" for key, value in values.items()) + "\n" + source
    else:
        header = re.search(rf"(?m)^[ \t]*\[{re.escape(section)}\][ \t]*(?:#.*)?$", source)
        require(header is not None, f"The {label} config has an incompatible existing [{section}] section.")
        updated = source[:header.end()] + "\n" + lines + source[header.end():]
    # A line that looks like a table header could be inside a multiline
    # string. Verify the intended fields and the rest of the fixture.
    expected = {**parsed, **values} if section is None else {**parsed, section: {**target, **values}}
    error = f"Cannot safely apply HTTP window settings to the {label} config."
    try:
        require(tomllib.loads(updated) == expected, error)
    except tomllib.TOMLDecodeError:
        raise LoadError(error) from None
    demo.prepare._write(path, updated)


def _configure_http_windows(layout, ceiling, large_pool=False, profile=None):
    # Standard exits cannot reserve 128 MiB. In the queue control the
    # relay caps the negotiation at 128 KiB while exits offer 1 MiB.
    exit_ceiling = 1024 if ceiling == HTTP_WINDOW_CONTROL_KIB else ceiling
    extra = {"http_window_large_pool": True} if large_pool else {}
    relay = {}
    exits = {}
    if profile == "small-256":
        extra["http_open_profile"] = profile
        relay.update(max_streams_per_device=256, max_pending_operations=512,
                     max_pending_operations_per_owner=256, max_queue_messages=1024)
        exits.update(max_streams=256, max_queue_frames=1024)
    _apply_http_window_config(
        layout.root / "relay/relay.toml",
        {"max_queue_bytes": HTTP_WINDOW_RELAY_QUEUE_KIB * 1024, "http_window_kib": ceiling, **extra, **relay},
        section=None, label="relay")
    for config in (layout.client_a_config, layout.client_b_config):
        _apply_http_window_config(
            config,
            {"max_queue_bytes": HTTP_WINDOW_EXIT_QUEUE_KIB * 1024, "http_window_kib": exit_ceiling, **extra, **exits},
            section="limits", label="exit")


def configure_body_zstd(layout, enabled):
    """Set the relay and both service records. The exits keep their default, which is on."""
    # Here "on" has to measure what compression costs, also with a near exit
    # and a busy relay.
    _apply_http_window_config(layout.root / "relay/relay.toml",
                              {"http_body_zstd": enabled, "http_body_zstd_min_rtt_ms": 0,
                               "http_body_zstd_max_busy_percent": 100},
                              section=None, label="relay")
    marker = 'http_forward_profile = "http-proxy-v1"\n'
    for path in (layout.records, layout.add_service):
        source = path.read_text(encoding="utf-8")
        # The example's own line is a comment.
        require(source.count(marker) == 1 and not re.search(r"(?m)^\s*http_body_zstd", source),
                "Unexpected local service record.")
        demo.prepare._write(path, source.replace(marker, f"{marker}http_body_zstd = {json.dumps(enabled)}\n"))


def wire_observer(args, samples):
    """Read the kernel's byte counters inside the packet test, which has one fixed device port."""
    if args.body_zstd is None or args.device_port is None or not sys.platform.startswith("linux"):
        return None
    from http_load_packet_tcp import read_sample

    def observe():
        try:
            samples.append(read_sample()[2])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            samples.append(None)  # Keep the calls. The byte columns stay blank.
    return observe


def record_wire_bytes(step, samples):
    from http_load_packet_tcp import wire_bytes
    try:
        before, after = samples
        step["wireBytes"] = wire_bytes(before, after) if before and after else None
    except (ValueError, RuntimeError):
        step["wireBytes"] = None


def record_udp_delay(report, profile, stats, current):
    """Freeze a profile after postflight, before either QUIC peer shuts down."""
    from http_load_udp import UDP_DELAY_BYTES, UDP_DELAY_DATAGRAMS, UDP_MAX_DATAGRAM_BYTES

    # An association closing at stack cleanup can legitimately discard its
    # queued QUIC close packets. Count every proxy drop through the last probe.
    pair = dict(connections=stats["connections"], socketStartMs=list(stats["socketStartMs"]))
    for direction in ("toRelay", "toExit"):
        pair[direction] = stats[direction].copy()
    report.setdefault("tunnelDelay", dict(chunkBytes=UDP_MAX_DATAGRAM_BYTES,
                                           queueChunks=UDP_DELAY_DATAGRAMS,
                                           queueBytes=UDP_DELAY_BYTES,
                                           profiles={}))["profiles"][profile] = pair
    if pair["connections"] < 4 or any(pair[d]["droppedDatagrams"] or pair[d]["fullEvents"]
                                      for d in ("toRelay", "toExit")):
        # Delay counters cover the whole profile including warm-up. A failed
        # profile cannot prove a no-injected-loss throughput result at any step.
        for step in current:
            mark(step, "TUNNEL_DELAY_INVALID")


def record_tunnel_delay(report, profile, stats):
    report.setdefault("tunnelDelay", dict(chunkBytes=DELAY_CHUNK_BYTES,
                                           queueChunks=TUNNEL_DELAY_CHUNKS,
                                           queueBytes=TUNNEL_DELAY_BYTES,
                                           profiles={}))["profiles"][profile] = stats
    if "fleet" in report:
        # All payloads share one stack. Require evidence that both named
        # socket pairs reached this proxy and traffic flowed both ways.
        if stats.get("connections", 0) < 4 or any(
                stats[d]["fullEvents"] or not stats[d]["maxPendingChunks"] or not stats[d]["maxPendingBytes"]
                for d in ("toRelay", "toExit")):
            for step in report["steps"]:
                mark(step, "TUNNEL_DELAY_INVALID")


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
    profiles = ["all"] if args.fleet is not None and args.fleet.payload == "all" else args.profiles.split(",")
    for profile in profiles:
        with tempfile.TemporaryDirectory(prefix="au-http-load-", dir="/tmp") as temp:
            options = {"device_port": args.device_port} if args.device_port is not None else {}
            if args.caller_port is not None:
                options["consumer_port"] = args.caller_port
            layout = demo._build_layout(Path(temp), bin_dir=binary_dir,
                                        consumer_algorithm=demo.prepare.ML_DSA_65, **options)
            configure_local_transport(layout, args.tunnel_transport, args.masque_congestion, args.tcp_congestion)
            if args.tcp_slow_start is not None:
                configure_tcp_start(layout, args.tcp_slow_start)
            if args.path_timing:
                with (layout.root / "relay/redis/redis.conf").open("a", encoding="utf-8") as config:
                    config.write("\nlatency-monitor-threshold 5\n")
            if args.http_window_kib is not None:
                _configure_http_windows(layout, args.http_window_kib, args.http_window_large_pool,
                                        args.http_open_profile)
            elif args.relay_queue_kib is not None:
                config = layout.root / "relay/relay.toml"
                demo.prepare._write(config, f"max_queue_bytes = {args.relay_queue_kib * 1024}\n" + config.read_text())
                report["relayQueueKiB"] = args.relay_queue_kib
            if args.exit_queue_kib is not None:
                for config in (layout.client_a_config, layout.client_b_config):
                    demo.prepare._write(config, f"limits.max_queue_bytes = {args.exit_queue_kib * 1024}\n" +
                                        config.read_text())
                report["exitQueueKiB"] = args.exit_queue_kib
            # The relay's default is on, so a run without the option says off.
            _apply_http_window_config(layout.root / "relay/relay.toml",
                                      {"http_open_reservations": bool(args.http_open_reservations)},
                                      section=None, label="relay")
            if args.body_zstd in ("off", "on"):
                configure_body_zstd(layout, args.body_zstd == "on")
            if args.interrupt_kib is not None:
                with delayed_recovery(layout, profile, args.interrupt_kib, args.tunnel_rtt_ms) as (cut, delay):
                    local_profile(args, stages, report, profile, layout)
                if report["steps"]:
                    step = report["steps"][0]
                    check_interruption(step, cut.connections, cut.interruptions)
                    if timing := cut.timing_ms():
                        step["recoveryTimingMs"] = timing
                if delay is not None:
                    record_tunnel_delay(report, profile, delay)
                return
            with delayed_tunnel(layout, args.tunnel_rtt_ms, args.tunnel_transport) as delay, \
                    delayed_catalog(layout, args.redis_rtt_ms):
                udp_stats = delay if args.tunnel_transport == "masque" else None
                proceed = local_profile(args, stages, report, profile, layout, udp_stats=udp_stats)
            if args.fleet and args.tunnel_rtt_ms:
                require(delay is not None and udp_stats is None,
                        "Missing WebSocket delay observation for the active fleet exits.")
            if delay is not None and udp_stats is None:
                # The event loop has stopped. No request or device details leave it.
                record_tunnel_delay(report, profile, delay)
            if not proceed:
                break


def local_profile(args, stages, report, profile, layout, *, udp_stats=None):
    observer = None
    if args.observer:
        from http_load_profile import Profile
        observer = Profile(args.observer, layout.root)
    stack = LoadStack(layout, profile, args.delay_ms, args.origin_close, observer, args.path_timing,
                      start_gap=args.exit_start_gap_seconds)
    if args.fleet is not None:
        import http_load_fleet
        stack.fleet = http_load_fleet.Fleet(args.fleet, stack, report, sys.modules[__name__])
    if args.exit_start_gap_seconds is not None:
        report["exitStartGapSeconds"] = args.exit_start_gap_seconds
    selector = report["selector"]
    config = dict(port=layout.consumer_port, metricsPort=stack.metrics, ca=layout.consumer_ca.read_text(),
                  id={"group":layout.group_id, "a":layout.client_a_id, "b":layout.client_b_id}[selector],
                  selector=selector, service=layout.service_id)
    if args.http_open_profile:
        config["httpOpenProfile"] = args.http_open_profile
    if args.fleet is not None:
        config["expectedSessions"] = args.fleet.connected
        if args.interrupt_kib is not None:
            config["fleetRecovery"] = True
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
        response_deltas = {}
        # Always collect the other side, even if one origin disappeared.
        for name in ("a", "b"):
            try:
                origin = stack.status[name]
                receipts[name] = origin.finish() if final else origin.snapshot()
                if getattr(origin, "last_delta", None) is not None:
                    deltas[name] = origin.last_delta
                if getattr(origin, "last_response_delta", None) is not None:
                    response_deltas[name] = origin.last_response_delta
            except (OSError, KeyError, ValueError, RuntimeError, subprocess.SubprocessError, LoadError):
                mark(step, unavailable)
        if len(receipts) == 2:
            try:
                reconcile(current, receipts, args.warmup,
                          deltas if len(deltas) == 2 else None,
                          response_deltas if len(response_deltas) == 2 else None)
            except (TypeError, KeyError, ValueError, LoadError):
                mark(step, "RECEIPT_RECONCILIATION_FAILED")

    postflight_ok = True
    previous = None
    try:
        stack.start()
        if stack.fleet is not None:
            stack.fleet.connect()
        if args.tcp_congestion != "system":
            # The kernel may refuse a choice, and the programs then go on
            # with another. A report must not name what was only asked for.
            report["tcpCongestionInUse"] = tcp_congestion_in_use(layout)
            require(report["tcpCongestionInUse"] == dict(relay=[args.tcp_congestion], exit=[args.tcp_congestion]),
                    "The device connections do not use the requested congestion controller.")
        if args.body_zstd is not None:
            # The relay's first Ping tells it how far the exit is. Every arm
            # waits: TCP starts slowly again after a pause.
            time.sleep(DEVICE_PING_SECONDS + 1)
        all_profiles = profile == "all"
        for stage in stages:
            if all_profiles or stage["profile"] == profile:
                report_step(args, stage)
                token = demo.fresh_token(layout.root, ttl=780)
                try:
                    before = stack.snapshots()
                    if previous is not None and not same_sessions(current[-1], previous, before):
                        break
                except Exception:
                    if current:
                        mark(current[-1], "SESSION_SNAPSHOT_UNAVAILABLE")
                        break
                    raise
                if observer:
                    observer.start(stack)
                # INFO and LATENCY stay outside the measured traffic. Only
                # the explicit diagnostic sends PINGs during measurement.
                scripts_before = redis_sample(layout, start=True)[0] if args.path_timing else None
                monitor = nullcontext()
                wire = []
                observe_wire = wire_observer(args, wire)
                if report.get("redisProbe"):
                    from http_load_redis_probe import RedisProbe, failure_reason
                    monitor = RedisProbe(fixture_redis(layout))
                # One HTTP/2 connection per caller thread. Keep probes and
                # metrics direct, and close all delayed links between stages.
                with delayed_port(layout.consumer_port, args.caller_rtt_ms, args.generator_workers) as port:
                    with (monitor as probe,
                          sample_processes(stack, stage.get("seconds", 0) > 0) as samples,
                          measurement_boundaries(stack, args.path_timing, probe, observe_wire) as (fd, boundaries)):
                        if fd is None:
                            boundaries.append(endpoint_snapshot(stack))
                        step = measure(args, stage, dict(config, port=port), token,
                                       observer if args.observer == "cpu-path" else None, fd)
                        if fd is None:
                            boundaries.append(endpoint_snapshot(stack))
                report["steps"].append(step)
                current.append(step)
                if observe_wire is not None:
                    record_wire_bytes(step, wire)
                if probe is not None:
                    try:
                        step["redisProbe"] = probe.summary(step["elapsedMs"], stage["seconds"], args.generator_workers)
                    except RuntimeError as error:
                        # Keep the caller result and origin receipts, even
                        # when the observation cannot be aligned safely.
                        step["redisProbeFailure"] = failure_reason(error)
                        mark(step, "REDIS_PROBE_UNAVAILABLE")
                try:
                    require((fd is not None) == ("cpuWindowMs" in step) and len(boundaries) == 2,
                            "Missing resource timing signals.")
                    cpu_start, cpu_end = boundaries
                    if fd is not None and "testDevicePort" in report:
                        # The packet observer uses this same monotonic clock.
                        # Its public report keeps only offsets within the run.
                        step["testResourceStartNs"] = round(cpu_start[0] * 1e9)
                    samples = [s for s in samples if cpu_start[0] < s[0] < cpu_end[0]]
                    record_process_usage(step, cpu_start, cpu_end, samples, args.observer)
                    if stack.fleet is not None:
                        require(step["processes"].keys() == FIXTURE_PROCESSES | {"idleSdk"},
                                "Incomplete fleet CPU and memory samples.")
                except Exception:
                    mark(step, "HEALTH_SNAPSHOT_UNAVAILABLE")
                if scripts_before is not None:
                    try:
                        scripts_after, peaks = redis_sample(layout, start=False)
                        step["redisScripts"] = script_delta(scripts_before, scripts_after)
                        step["redisPeakMs"] = peaks
                    except (LoadError, OSError, ValueError):
                        mark(step, "REDIS_COUNTERS_UNAVAILABLE")
                if observer:
                    step["diagnostics"] = observer.finish(step["ok"])
                    if step["diagnostics"]["status"] != "ok":
                        mark(step, "PROFILE_UNAVAILABLE")
                try:
                    previous = stack.snapshots()
                    rotation_required = args.require_rotation and (not all_profiles or len(current) == 1)
                    check_sessions(step, before, previous, rotation_required)
                except Exception:
                    mark(step, "SESSION_SNAPSHOT_UNAVAILABLE")
                if args.tcp_slow_start is not None:
                    try:
                        step["tcpStart"] = tcp_start_counts(stack)
                    except (OSError, KeyError, ValueError, LoadError, subprocess.SubprocessError):
                        mark(step, "METRICS_UNAVAILABLE")
                collect_receipts()
                if stack.fleet is not None:
                    try:
                        http_load_fleet.check_ingress_history(report["fleet"]["ramp"], current,
                                                              args.fleet.connected, require)
                    except (LoadError, KeyError, TypeError):
                        mark(step, "EXIT_SOCKET_BUDGET")
                    try:
                        http_load_fleet.check_maintenance(step["metrics"], args.fleet.connected,
                                                          stage["seconds"], require)
                    except (LoadError, KeyError, TypeError):
                        mark(step, "FLEET_MAINTENANCE_FAILED")
                report_step(args, stage, step)
                if any(failure_stops_load(existing) for existing in current):
                    break
                if stack.fleet is not None and all_profiles and len(current) < len(stages):
                    # The owner scan runs after collection and before the
                    # next warm-up. It cannot reset the rotation baseline.
                    try:
                        stack.fleet.snapshot(stage["profile"], checkpoint=True, rotation=args.require_rotation)
                    except (LoadError, OSError, ValueError, KeyError):
                        mark(step, "FLEET_CHECKPOINT_FAILED")
                        break
        try:
            require(all(child.process.poll() is None for child in [stack.redis, stack.relay, *stack.clients.values()]),
                    "A fixture process exited under load.")
            recovery = time.monotonic()
            demo._wait_for(lambda: stack.probe("a") == "local-demo-a" and stack.probe("b") == "local-demo-b",
                           timeout=45, message="An exit did not recover after load.")
            if current:
                current[-1]["postCheckMs"] = round(1000 * (time.monotonic() - recovery))
                check_postflight_sessions(current[-1], previous, stack.snapshots)
            if stack.fleet is not None:
                stack.fleet.finish()
            if udp_stats is not None:
                record_udp_delay(report, profile, udp_stats, current)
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
    previous = None

    def laptop_snapshot():
        return {"l": session_snapshot(bundle / "app/target/debug/tunnel-exit-node", bundle / "device/client.toml")}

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
            report_step(args, stage)
            try:
                before = laptop_snapshot() if on_laptop else None
                if previous is not None and not same_sessions(report["steps"][-1], previous, before):
                    break
            except Exception:
                if report["steps"]:
                    mark(report["steps"][-1], "SESSION_SNAPSHOT_UNAVAILABLE")
                    break
                raise
            step = measure(args, stage, config, demo.fresh_token(bundle, ttl=ttl))
            report["steps"].append(step)
            if on_laptop:
                try:
                    previous = laptop_snapshot()
                    check_sessions(step, before, previous, args.require_rotation)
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
            if on_laptop and report["steps"]:
                check_postflight_sessions(report["steps"][-1], previous, laptop_snapshot)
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


def render_html(data):
    result = subprocess.run(["node", "-e",
        "process.stdout.write(require(process.argv[1]).render(JSON.parse(require('node:fs').readFileSync(0, 'utf8'))))",
        str(HERE / "http-load-report.cjs")], input=data, text=True, encoding="utf-8",
        capture_output=True, timeout=25, check=True)
    return result.stdout


def render_saved_report(args):
    try:
        if args.out.suffix.lower() != ".html" or not args.source.is_file():
            raise ValueError
        limit = 32 * MIB
        with args.source.open("rb") as source:
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise ValueError
        data = raw.decode("utf-8")
        report = json.loads(data)
        if not (isinstance(report, dict) and type(report.get("schema")) is int and report["schema"] == 1 and
                report.get("target") in ("local", "laptop", "aws") and report.get("status") in ("pass", "fail") and
                isinstance(report.get("steps"), list) and len(report["steps"]) <= 128):
            raise ValueError
        html = render_html(data)
        with args.out.open("x", encoding="utf-8") as output:
            output.write(html)
    except FileExistsError:
        print("Choose a new HTML file. Existing files are never replaced.", file=sys.stderr)
        return 2
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        print("Cannot render report. Check Node.js, the saved JSON (up to 32 MiB) and the new .html path.",
              file=sys.stderr)
        return 2
    print(f"Rendered saved results offline at {args.out}")
    return 0


def prepare_environment():
    """Use the same isolated child settings for all direct HTTP fixtures."""
    os.umask(0o077)
    for key in ("SSLKEYLOGFILE", "NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED",
                "NODE_USE_ENV_PROXY", "NODE_DEBUG", "NODE_DEBUG_NATIVE", "NODE_V8_COVERAGE",
                "MallocStackLogging", "MallocStackLoggingNoCompact", "MallocStackLoggingDirectory"):
        os.environ.pop(key, None)
    if sys.platform == "darwin":
        # A system curl without ML-DSA support can make a healthy exit appear
        # offline. Prefer Homebrew curl for the local HTTPS readiness probes.
        preferred = ("/opt/homebrew/opt/curl/bin", "/usr/local/opt/curl/bin")
        rest = [p for p in os.get_exec_path() if p not in preferred]
        os.environ["PATH"] = os.pathsep.join((*preferred, *rest))


def main(argv=None):
    args = parse_command(argv)
    prepare_environment()
    if args.target == "report":
        return render_saved_report(args)
    try:
        stages = plan(args)
        runtime = prerequisites(args.target)
        scripts = source_digests()
        if args.redis_probe:
            scripts["http_load_redis_probe.py"] = fingerprint(HERE / "http_load_redis_probe.py")
        if args.tunnel_transport == "masque" and args.tunnel_rtt_ms:
            scripts["http_load_udp.py"] = fingerprint(HERE / "http_load_udp.py")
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
    if args.redis_probe:
        report["redisProbe"] = True
    if args.interrupt_kib is not None:
        report["interruptAfterKiB"] = args.interrupt_kib
    if args.target == "local":
        report["tunnelTransport"] = args.tunnel_transport
        if args.masque_congestion != "cubic":
            report["masqueCongestion"] = args.masque_congestion
        if args.tcp_congestion != "system":
            report["tcpCongestion"] = args.tcp_congestion
        if args.tcp_slow_start is not None:
            report["tcpSlowStart"] = args.tcp_slow_start
        if args.run_through_errors:
            report["runThroughErrors"] = True
    if args.http_open_profile:
        report["httpOpenProfile"] = args.http_open_profile
    if args.min_early_percent is not None:
        report["minEarlyPercent"] = args.min_early_percent
    if args.http_open_reservations:
        report["httpOpenReservations"] = True
    if args.http_window_large_pool:
        report["httpWindowLargePool"] = True
    if args.http_window_kib is not None:
        report.update(httpWindowKiB=args.http_window_kib,
                      relayQueueKiB=HTTP_WINDOW_RELAY_QUEUE_KIB,
                      exitQueueKiB=HTTP_WINDOW_EXIT_QUEUE_KIB)
    if args.body_zstd is not None:
        report["bodyZstd"] = args.body_zstd
    if args.device_port is not None:
        report["testDevicePort"] = args.device_port
    if args.ramp_seconds is not None:
        report["rampSeconds"] = args.ramp_seconds
    if args.caller_port is not None:
        report["testCallerPort"] = args.caller_port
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
        (path / "report.html").write_text(render_html(data), encoding="utf-8")
    except (OSError, subprocess.SubprocessError):
        print("Could not write HTML. JSON results are available.", file=sys.stderr)
        return 2
    print(f"{report['status'].upper()}  {path / 'report.html'}")
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
