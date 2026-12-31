#!/usr/bin/env python3
"""Compare fixed-work HTTPS echo calls over persistent connections on macOS.

Use the same private test stack as echo-benchmark.py. Measure latency and
allocation traffic in separate processes. See docs/echo-performance.md.
"""

import argparse
import asyncio
import contextlib
import csv
import importlib.util
import os
from pathlib import Path
import struct
import sys
import time

spec = importlib.util.spec_from_file_location("echo", Path(__file__).with_name("echo-benchmark.py"))
echo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(echo)

FIELDS = ("build pair mode clients bytes rounds completed status load1 seconds rps p50 p95 p99 "
          "rss physical relay_calls exit_calls both_calls relay_requested exit_requested "
          "both_requested").split()


class BadReply(Exception):
    pass


async def exchange(connection, route, headers, index, sequence, padding):
    body = struct.pack("!IQ", index, sequence) + padding
    start = time.perf_counter_ns()
    status, _, reply = await connection.request("POST", route, headers, body)
    elapsed = time.perf_counter_ns() - start
    if status != 200 or reply != echo.soak.CANARY + body:
        raise BadReply
    return elapsed


def check_drained(stack):
    metrics = echo.soak.scrape_metrics(stack.metrics_port)
    expected = dict(device_sessions=1, device_sockets=2, streams=0, queue_bytes=0, replay_bytes=0)
    if any(metrics["tunnel_relay_" + name] != n for name, n in expected.items()):
        raise ValueError("unsettled session")


async def measure(stack, clients, size, rounds, trace):
    device = stack.devices["a"]
    pids = {"relay": stack.relay.pid, "exit": device["proc"].pid}
    route = f"/v1/devices/{device['id']}/services/{device['echo']}/echo"
    token = stack.token(stack.users["a"]["subject"], "echo:invoke", min_remaining=120)
    headers = {"Authorization": "Bearer " + token, "Content-Type": "application/octet-stream"}
    tls = echo.soak.client_ctx(stack)
    padding = [bytes([i % 251]) * (size - 12) for i in range(clients)]
    total = clients * rounds
    async with contextlib.AsyncExitStack() as resources:
        connections = [echo.soak.HttpConn(stack.consumer_port, tls) for _ in range(clients)]
        for connection in connections:
            resources.push_async_callback(connection.close)

        async def cycle(seq):
            async with asyncio.timeout(20):
                return await asyncio.gather(*(exchange(conn, route, headers, i, seq, padding[i])
                                              for i, conn in enumerate(connections)))

        for i in range(0, clients, 4):
            async with asyncio.timeout(20):
                await asyncio.gather(*(conn.ensure() for conn in connections[i:i + 4]))
        await cycle(0)
        await asyncio.sleep(.4)
        check_drained(stack)
        result = {}
        if trace:
            def capture():
                return {name: resources.enter_context(echo.allocation_snapshot(pid))
                        for name, pid in pids.items()}

            start = capture()
            for seq in range(1, rounds + 1):
                await cycle(seq)
            await asyncio.sleep(.15)
            stop = capture()
            for name in pids:
                calls, requested = echo.allocation_delta(start[name], stop[name])
                result[name + "_calls"] = calls / total
                result[name + "_requested"] = requested / total
            for metric in ("_calls", "_requested"):
                result["both" + metric] = sum(result[name + metric] for name in pids)
        else:
            times = [[] for _ in connections]
            with echo.monitor(pids) as peak:
                began = time.perf_counter()
                for seq in range(1, rounds + 1):
                    for lane, elapsed in zip(times, await cycle(seq), strict=True):
                        lane.append(elapsed)
                seconds = time.perf_counter() - began
            stats = echo.rate_summary([(values, 0, size) for values in times], seconds)
            result.update(seconds=seconds, rss=peak["both_rss"], physical=peak["both_physical"])
            result.update({k: stats[k] for k in ("rps", "p50", "p95", "p99")})
        await asyncio.sleep(.4)
        check_drained(stack)
        return dict(result, completed=total, status="ok")


def schedule(args):
    for mode in args.modes:
        rounds = args.rounds or (16 if mode == "alloc" else 96)
        for pair in range(1, args.pairs + 1):
            step = 1 if pair % 2 else -1
            for size in args.sizes[::step]:
                for build in ("before", "after")[::step]:
                    yield dict(build=build, pair=pair, mode=mode, clients=args.clients,
                               bytes=size, rounds=rounds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--pairs", type=echo.positive_int, default=3)
    parser.add_argument("--modes", nargs="+", choices=["timing", "alloc"], default=["timing", "alloc"])
    parser.add_argument("--clients", type=echo.positive_int, default=16)
    parser.add_argument("--sizes", nargs="+", type=int, default=[1024, 65536])
    parser.add_argument("--rounds", type=echo.positive_int)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("the process counters require macOS")
    if "alloc" in args.modes and "MallocStackLogging" in os.environ:
        parser.error("unset MallocStackLogging so the trace includes immediate frees")
    if len(set(args.modes)) != len(args.modes) or len(set(args.sizes)) != len(args.sizes):
        parser.error("repeated modes or sizes would duplicate pairs")
    if min(args.sizes) < 12 or max(args.sizes) > 65536:
        parser.error("payloads must be between 12 and 65536 bytes")
    echo.enable_counters()
    os.umask(0o077)
    failed = False
    with args.out.open("x", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        for row in schedule(args):
            row["load1"] = os.getloadavg()[0]
            trace = row["mode"] == "alloc"
            try:
                with echo.fixture(getattr(args, row["build"]).resolve(), 16 * 1024**2,
                                  trace=trace) as stack:
                    result = asyncio.run(measure(stack, args.clients, row["bytes"], row["rounds"], trace))
                row.update(result)
            except Exception as error:
                # Exceptions can contain the route, response or credentials.
                failed = True
                row["status"] = type(error).__name__
            writer.writerow(row)
            output.flush()
            print(*(row[k] for k in ("build", "mode", "pair", "bytes", "status")), flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
