#!/usr/bin/env python3
"""Measure synchronized echo rounds on one relay and four independent exits."""

import argparse
import asyncio
import contextlib
import csv
import importlib.util
import math
import os
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location("echo", Path(__file__).with_name("echo-benchmark.py"))
echo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(echo)

DEVICES = "abcd"
ADMISSION = 512
QUEUE = 16 * 1024**2
PAYLOAD = 65536
STAGES = ("idle", "open", "drained", "closed")
METRICS = ("device_sessions", "device_sockets", "streams", "queue_bytes", "replay_bytes")
FIELDS = (
    "kind status phase version pair devices per_device max_pending_operations queue rounds "
    "payload heap load1 opened count seconds rps p50 p95 p99"
).split()
FIELDS += [f"{scope}_{field}" for field in (*STAGES, "retained", "peak_rss", "peak_physical")
           for scope in ("all", "relay")]
FIELDS += ["http_status", "reason", *METRICS]


def canary(name):
    return echo.soak.CANARY.replace(b"-a-", f"-{name}-".encode())


def provision(stack):
    if len({canary(name) for name in DEVICES}) != len(DEVICES):
        raise ValueError("each synthetic device needs a distinct canary")
    for name in DEVICES[1:]:
        stack.add_user(name)
        stack.add_device(name, name, {"echo": "echo"})
        config = stack.devices[name]["config"]
        text = config.read_text()
        original = echo.soak.CANARY.decode()
        if text.count(original) != 1:
            raise ValueError("unexpected echo fixture")
        config.write_text(text.replace(original, canary(name).decode()))
        stack.start_device(name)


class Unsettled(Exception):
    """A boundary changed while the heap measurements were being taken."""


async def checkpoint(stack, pids, row, stage, streams):
    row["phase"] = stage
    expected = dict(device_sessions=len(DEVICES), device_sockets=2 * len(DEVICES),
                    streams=streams, queue_bytes=0, replay_bytes=0)

    def matches(sample):
        return all(sample[key] == value for key, value in expected.items())

    await asyncio.sleep(.45)
    sample = None
    try:
        async with asyncio.timeout(25):
            while True:
                sample = await asyncio.to_thread(echo.checkpoint, stack, pids, False)
                if matches(sample):
                    break
                await asyncio.sleep(.1)
    except TimeoutError:
        if sample is not None:
            row.update({k: sample[k] for k in METRICS})
        raise
    sample = await asyncio.to_thread(echo.checkpoint, stack, pids, row["heap"])
    if not matches(sample):
        row.update({k: sample[k] for k in METRICS})
        raise Unsettled
    if row["heap"]:
        row["all_" + stage] = sample["both_live_bytes"]
        row["relay_" + stage] = sample["relay_live_bytes"]


async def measure(stack, row):
    pids = {"relay": stack.relay.pid}
    pids.update({name: stack.devices[name]["proc"].pid for name in DEVICES})
    streams = row["per_device"]
    total = streams * len(DEVICES)
    await checkpoint(stack, pids, row, "idle", 0)
    row["phase"] = "opening"
    async with contextlib.AsyncExitStack() as resources:
        clients = []
        row["opened"] = 0
        for device, name in enumerate(DEVICES):
            ids = range(device * streams, (device + 1) * streams)
            opened = await resources.enter_async_context(echo.clients(echo.connection(stack, name), ids))
            for index, socket in opened:
                clients.append((index, socket, bytes([index % 251]) * (PAYLOAD - 12), canary(name)))
            row["opened"] = len(clients)
        if len(clients) != total:
            raise ValueError("missing streams")
        await checkpoint(stack, pids, row, "open", total)
        row["phase"] = "running"
        times = []
        with echo.monitor(pids) as peak:
            start = echo.CLOCK()
            for seq in range(row["rounds"]):
                async with asyncio.timeout(30):
                    spans = await asyncio.gather(*(echo.exchange(i, ws, seq, pad, marker)
                                                   for i, ws, pad, marker in clients))
                times.extend(end - sent for sent, end in spans)
            elapsed = (echo.CLOCK() - start) / echo.SECOND
        if len(times) != row["rounds"] * total or min(times) <= 0:
            raise ValueError("incomplete timing samples")
        times.sort()
        row.update(count=len(times), seconds=elapsed, rps=len(times) / elapsed)
        for q in (50, 95, 99):
            row[f"p{q}"] = times[math.ceil(len(times) * q / 100) - 1] / 1e6
        for metric in ("rss", "physical"):
            # The base monitor sums every PID at each sample, before taking the peak.
            row["all_peak_" + metric] = peak["both_" + metric]
            row["relay_peak_" + metric] = peak["relay_" + metric]
        await checkpoint(stack, pids, row, "drained", total)
    await checkpoint(stack, pids, row, "closed", 0)
    if row["heap"]:
        for scope in ("all", "relay"):
            row[scope + "_retained"] = row[scope + "_drained"] - row[scope + "_open"]


def schedule(args):
    for kind in args.modes:
        for pair in range(args.first, args.first + args.pairs):
            step = 1 if pair % 2 else -1
            for streams in args.per_device[::step]:
                for version in ("starting", "revised")[::step]:
                    yield dict(kind=kind, phase="fixture", version=version, pair=pair,
                               devices=len(DEVICES), per_device=streams, max_pending_operations=ADMISSION,
                               queue=QUEUE, rounds=args.rounds, payload=PAYLOAD, heap=kind == "heap")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--after", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--per-device", type=int, nargs="+", default=[16, 64])
    parser.add_argument("--first", type=echo.positive_int, default=1)
    parser.add_argument("--pairs", type=echo.positive_int, default=3)
    parser.add_argument("--rounds", type=echo.positive_int, default=128)
    parser.add_argument("--modes", nargs="+", choices=["heap", "plain"], default=["heap", "plain"])
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("the memory counters require macOS")
    if any(not 1 <= n <= 64 for n in args.per_device):
        parser.error("expected 1 to 64 streams per device")
    if any(len(set(v)) != len(v) for v in (args.modes, args.per_device)):
        parser.error("duplicate workload")
    versions = {"starting": args.before.resolve(), "revised": args.after.resolve()}
    echo.enable_counters()
    os.umask(0o077)
    failed = False
    with args.out.open("x", newline="") as output:
        writer = csv.DictWriter(output, fieldnames=FIELDS, lineterminator="\n")
        writer.writeheader()
        for row in schedule(args):
            row["load1"] = os.getloadavg()[0]
            try:
                with echo.fixture(versions[row["version"]], QUEUE, max_pending_operations=ADMISSION) as stack:
                    row["phase"] = "provision"
                    provision(stack)
                    asyncio.run(measure(stack, row))
                    row["phase"] = "teardown"
                row.pop("phase")
                row["status"] = "ok"
            except Exception as error:
                # Never export exception text, URLs, response bodies or credentials.
                row.update(echo.failure(error))
                status = getattr(getattr(error, "response", None), "status_code", None)
                if isinstance(status, int):
                    row["http_status"] = status
                failed = True
            writer.writerow(row)
            output.flush()
            print(*(row[k] for k in ("kind", "pair", "version", "per_device", "status")), flush=True)
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
