#!/usr/bin/env python3
"""Measure concurrent, authenticated echo streams on one local relay and exit.

Use --rounds for a fixed amount of work with a barrier between rounds, or
--seconds for independently paced streams. See docs/echo-performance.md.
Only counters, timing and bounded close reasons are written to the results.
"""

import argparse
import asyncio
import contextlib
import ctypes
import importlib.util
import itertools
import json
import math
import multiprocessing
import os
from pathlib import Path
import re
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("soak", Path(__file__).with_name("m6-soak.py"))
soak = importlib.util.module_from_spec(spec)
spec.loader.exec_module(soak)
PROTOCOL = "agent-tunnel.echo.v1"
CLOCK = time.perf_counter_ns
SECOND = 1_000_000_000


def connection(stack, name="a"):
    device = stack.devices[name]
    route = f"/v1/devices/{device['id']}/services/{device['echo']}/stream"
    token = stack.token(stack.users[name]["subject"], "echo:invoke", min_remaining=120)
    return f"wss://localhost:{stack.consumer_port}{route}", stack.work / "public-ca.pem", token


@contextlib.asynccontextmanager
async def clients(endpoint, ids):
    from websockets.asyncio.client import connect

    url, ca, token = endpoint
    tls = ssl.create_default_context(cafile=str(ca))
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    async with contextlib.AsyncExitStack() as resources:
        async def open_one(index):
            socket = await resources.enter_async_context(connect(
                url, host="127.0.0.1", ssl=tls, server_hostname="localhost", proxy=None,
                subprotocols=[PROTOCOL], compression=None, ping_interval=None,
                additional_headers={"Authorization": "Bearer " + token},
                open_timeout=20, close_timeout=1,
            ))
            if socket.subprotocol != PROTOCOL:
                raise ValueError("unexpected subprotocol")
            return index, socket

        sockets = []
        for i in range(0, len(ids), 4):
            # A refused upgrade must not close the exit stack while another
            # handshake is still registering a socket with it.
            batch = await asyncio.gather(*(open_one(j) for j in ids[i:i + 4]),
                                         return_exceptions=True)
            for result in batch:
                if isinstance(result, BaseException):
                    raise result
                sockets.append(result)
        yield sockets


def record_pair(index, sequence, padding, canary=soak.CANARY):
    body = struct.pack("!IQ", index, sequence) + padding
    request = struct.pack("!I", len(body)) + body
    expected = struct.pack("!I", len(canary) + len(body)) + canary + body
    return request, expected


async def receive_echo(socket, expected):
    response = await socket.recv()
    while len(response) < len(expected):
        response += await socket.recv()
    end = CLOCK()
    if response != expected:
        raise ValueError("incorrect echo, stream or sequence")
    return end


async def exchange(index, socket, sequence, padding, canary=soak.CANARY):
    request, expected = record_pair(index, sequence, padding, canary)
    start = CLOCK()
    await socket.send(request)
    return start, await receive_echo(socket, expected)


def failure(error):
    from websockets.exceptions import ConnectionClosed

    if isinstance(error, ConnectionClosed):
        close = error.rcvd
        reason = close.reason if close and close.reason in (
            "RESOURCE_EXHAUSTED", "ROTATION_FREEZE", "DEVICE_REJECTED"
        ) else ""
        return {"status": str(close.code if close else 1006), "reason": reason}
    return {"status": type(error).__name__}


async def paced_stream(index, socket, padding, start, stop, rate):
    """Run a fixed number of synchronized large bursts beside the busy small streams."""
    times = []
    # Use absolute deadlines so a slow exchange cannot silently reduce the
    # amount of large work offered to the next version. One outstanding
    # request per stream still applies. Reject incomplete schedules.
    count = (stop - start) * rate // SECOND
    for tick in range(-rate, count):
        due = start + tick * SECOND // rate
        while (remaining := due - CLOCK()) > 0:
            await asyncio.sleep(remaining / SECOND)
        sent, last = await exchange(index, socket, tick + rate + 1, padding)
        if sent >= stop or (tick < 0 and sent >= start):
            raise TimeoutError("late large request")
        if tick >= 0:
            times.append(last - sent)
    return times, last, len(padding) + 12


def worker(pipe, endpoint, ids, size, small_streams, large_rate):
    async def drive():
        async with clients(endpoint, ids) as sockets:
            pipe.send(("ready", len(sockets)))
            start, stop = pipe.recv()

            async def stream(index, socket):
                payload = 1024 if index < small_streams else size
                padding = bytes([index % 251]) * (payload - 12)
                if large_rate and index >= small_streams:
                    return await paced_stream(index, socket, padding, start, stop, large_rate)
                times = []
                seq = 0
                last = 0
                while CLOCK() < stop:
                    seq += 1
                    sent, last = await exchange(index, socket, seq, padding)
                    if start <= sent < stop:
                        times.append(last - sent)
                return times, last, payload

            async with asyncio.timeout((stop - CLOCK()) / SECOND + 15):
                groups = await asyncio.gather(*(stream(*item) for item in sockets))
            pipe.send(("result", groups))
            pipe.recv()  # Keep the streams open until all clients finish.

    try:
        asyncio.run(drive())
    except Exception as error:
        with contextlib.suppress(BrokenPipeError, EOFError):
            pipe.send(("error", failure(error)))


def rate_summary(groups, elapsed):
    times = sorted(t for values, _, _ in groups for t in values)
    counts = [len(values) for values, _, _ in groups]
    if min(counts) == 0:
        raise ValueError("a stream made no progress")
    total = sum(len(values) * size for values, _, size in groups)
    return dict(count=len(times), slowest_stream=min(counts), fastest_stream=max(counts),
                rps=len(times) / elapsed, MiB_s=total / elapsed / 2**20,
                **{f"p{p}": times[math.ceil(len(times) * p / 100) - 1] / 1e6
                   for p in (50, 95, 99, 100)})


def timed(stack, streams, size, seconds, small_streams=0, large_rate=0):
    context = multiprocessing.get_context("spawn")
    processes, pipes = [], []
    endpoint = connection(stack)
    count = min(4, streams)
    try:
        for index in range(count):
            parent, child = context.Pipe()
            process = context.Process(
                target=worker,
                args=(child, endpoint, range(index, streams, count), size, small_streams, large_rate),
            )
            process.start()
            child.close()
            processes.append(process)
            pipes.append(parent)
        for pipe in pipes:
            if not pipe.poll(35):
                raise TimeoutError("opening streams")
            kind, data = pipe.recv()
            if kind != "ready":
                return data
        start = CLOCK() + SECOND
        stop = start + int(seconds * SECOND)
        for pipe in pipes:
            pipe.send((start, stop))
        groups = []
        for pipe in pipes:
            if not pipe.poll(seconds + 25):
                raise TimeoutError("waiting for replies")
            kind, data = pipe.recv()
            if kind != "result":
                return data
            groups.extend(data)
        if len(groups) != streams:
            raise ValueError("missing stream results")
        elapsed = (max(stop, max(last for _, last, _ in groups)) - start) / SECOND
        result = dict(status="ok", clients=count, seconds=elapsed, **rate_summary(groups, elapsed))
        if small_streams:
            result["small_streams"] = small_streams
            if large_rate:
                result["large_rate"] = large_rate
            result["small"] = rate_summary([g for g in groups if g[2] == 1024], elapsed)
            result["large"] = rate_summary([g for g in groups if g[2] == size], elapsed)
        return result
    finally:
        for pipe in pipes:
            with contextlib.suppress(BrokenPipeError, EOFError):
                pipe.send(None)
        for process in processes:
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join()
        for pipe in pipes:
            pipe.close()


# macOS sys/resource.h rusage_info_v4, including the 16-byte UUID.
def sample(pids):
    fields = {}
    for name, pid in pids.items():
        # Keep room for all 37 words, including the trailing counters.
        info = (ctypes.c_uint64 * 64)()
        if proc_pid_rusage(pid, 4, ctypes.byref(info)):
            raise OSError(ctypes.get_errno())
        fields[name + "_rss"] = info[8]
        fields[name + "_physical"] = info[9]
        # ri_lifetime_max_phys_footprint covers startup and peaks between
        # samples. Each process has its own maximum at an unknown instant.
        fields[name + "_lifetime_max_physical"] = info[30]
    for key in ("rss", "physical"):
        fields["both_" + key] = sum(fields[name + "_" + key] for name in pids)
    return fields


@contextlib.contextmanager
def monitor(pids):
    done = threading.Event()
    peaks = sample(pids)
    errors = []

    def record():
        for key, value in sample(pids).items():
            peaks[key] = max(peaks[key], value)

    def poll():
        try:
            while not done.wait(.005):
                record()
        except Exception as error:
            errors.append(error)

    thread = threading.Thread(target=poll)
    thread.start()
    try:
        yield peaks
    finally:
        done.set()
        thread.join()
    if errors:
        raise errors[0]
    record()  # Include the end of work even for a sub-5 ms transfer.


@contextlib.contextmanager
def allocation_snapshot(pid):
    """Freeze an allocation log, then stream only its event headers."""
    command = ["malloc_history", str(pid), "-q", "-allEvents", "-noContent", "-forkCorpse"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        def events():
            for line in proc.stdout:
                if line.startswith(b"ALLOC "):
                    yield line.partition(b"]:")[0]
            if proc.wait(timeout=15):
                raise RuntimeError("could not read allocation history")

        try:
            history = events()
            first = next(history, None)  # The snapshot has been taken before work resumes.
            if first is None:
                raise RuntimeError("empty allocation history")
            yield itertools.chain((first,), history)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()


def allocation_delta(start, stop):
    # Reject a truncated or reordered history. Keep neither addresses nor
    # call stacks in the benchmark output.
    for event in start:
        if event != next(stop, None):
            raise ValueError("allocation history changed before the starting point")
    calls = requested = 0
    for event in stop:
        calls += 1
        requested += int(event.rpartition(b"size=")[2])
    if not calls:
        raise ValueError("no allocation events")
    return calls, requested


async def allocations(stack, streams, size, rounds, pids):
    """Measure malloc traffic independently of latency and peak memory."""
    async with clients(connection(stack), range(streams)) as sockets:
        padding = [bytes([i % 251]) * (size - 12) for i in range(streams)]

        async def run_round(seq):
            async with asyncio.timeout(20):
                await asyncio.gather(*(exchange(i, ws, seq, padding[i]) for i, ws in sockets))

        await asyncio.sleep(.45)
        await run_round(0)
        await asyncio.sleep(.25)
        with contextlib.ExitStack() as snapshots:
            def capture():
                return {k: snapshots.enter_context(allocation_snapshot(pid))
                        for k, pid in pids.items()}

            start = capture()
            for seq in range(1, rounds + 1):
                await run_round(seq)
            await asyncio.sleep(.15)
            stop = capture()
            result = dict(count=rounds * streams, status="ok")
            for name in pids:
                calls, requested = allocation_delta(start[name], stop[name])
                result[name + "_calls"] = calls
                result[name + "_requested"] = requested
            return result


def checkpoint(stack, pids, heap):
    fields = sample(pids)
    if heap:
        for name, pid in pids.items():
            report = subprocess.check_output(
                ["heap", "-s", "--noContent", "--forkCorpse", str(pid)],
                text=True, timeout=60, stderr=subprocess.STDOUT,
            )
            match = re.search(r"All zones: ([\d,]+) nodes \(([\d,]+) bytes\)", report)
            if not match:
                raise ValueError("unrecognized heap summary")
            fields[name + "_allocations"] = int(match[1].replace(",", ""))
            fields[name + "_live_bytes"] = int(match[2].replace(",", ""))
        fields["both_live_bytes"] = sum(fields[name + "_live_bytes"] for name in pids)
    metrics = soak.scrape_metrics(stack.metrics_port)
    for key in ("streams", "device_sessions", "device_sockets", "queue_bytes", "replay_bytes"):
        fields[key] = metrics["tunnel_relay_" + key]
    return fields


async def pause_frames(sockets, padding, prefix):
    """Pause one ordinary masked frame at a chosen offset after its header."""
    from websockets.frames import Frame, Opcode

    pending = []
    for i, socket in sockets:
        request, expected = record_pair(i, 0, padding[i])
        if not 0 <= prefix < len(request):
            raise ValueError("prefix must leave the frame incomplete")
        # send() with an iterable creates continuation frames. Here the
        # split must be inside a single frame on the established TLS stream.
        wire = Frame(Opcode.BINARY, request).serialize(mask=True)
        cut = len(wire) - len(request) + prefix
        socket.transport.write(wire[:cut])
        pending.append((socket, wire[cut:], expected))
    await asyncio.gather(*(socket.drain() for socket, _, _ in pending))
    await asyncio.sleep(.45)
    if any(socket.transport.get_write_buffer_size() for socket, _, _ in pending):
        raise ValueError("prefix remains in a client write buffer")
    return pending


async def finish_frame(socket, suffix, expected):
    socket.transport.write(suffix)
    await socket.drain()
    await receive_echo(socket, expected)


async def wait_for_round(start, number, rate):
    """Enforce one common wall-clock schedule across the fixed-work runs."""
    due = start + number * SECOND // rate
    while (remaining := due - CLOCK()) > 0:
        await asyncio.sleep(remaining / SECOND)
    late = CLOCK() - due
    if late * rate >= SECOND:
        raise TimeoutError("missed a fixed-work round")
    return late


async def fixed(stack, streams, size, rounds, pids, heap, pause_after=None, round_rate=0):
    result = {"idle": checkpoint(stack, pids, heap)}
    async with clients(connection(stack), range(streams)) as sockets:
        await asyncio.sleep(.45)
        result["open"] = checkpoint(stack, pids, heap)
        padding = [bytes([i % 251]) * (size - 12) for i in range(streams)]
        if pause_after is not None:
            async with asyncio.timeout(20):
                pending = await pause_frames(sockets, padding, pause_after)
            result["paused"] = checkpoint(stack, pids, heap)
        with monitor(pids) as peaks:
            start = CLOCK()
            if pause_after is not None:
                async with asyncio.timeout(20):
                    await asyncio.gather(*(finish_frame(*item) for item in pending))
            else:
                worst = 0
                for seq in range(rounds):
                    if round_rate:
                        worst = max(worst, await wait_for_round(start, seq, round_rate))
                    async with asyncio.timeout(20):
                        await asyncio.gather(*(exchange(i, ws, seq, padding[i]) for i, ws in sockets))
                if round_rate:
                    # Include the final interval. Count a late drain, and
                    # reject slipping a whole interval behind the schedule.
                    worst = max(worst, await wait_for_round(start, rounds, round_rate))
                    result["max_round_lag_ms"] = worst / 1e6
            result["seconds"] = (CLOCK() - start) / SECOND
        result["peak"] = peaks
        await asyncio.sleep(.35)
        result["drained"] = checkpoint(stack, pids, heap)
    await asyncio.sleep(.65)
    result["closed"] = checkpoint(stack, pids, heap)
    for tag, count in (("idle", 0), ("open", streams), ("paused", streams),
                       ("drained", streams), ("closed", 0)):
        if tag == "paused" and pause_after is None:
            continue
        check = result[tag]
        if (check["streams"], check["device_sessions"], check["device_sockets"],
                check["queue_bytes"], check["replay_bytes"]) != (count, 1, 2, 0, 0):
            return dict(result, status="unsettled-" + tag)
    return dict(result, status="ok", count=rounds * streams)


def delay_device_link(stack, rtt_ms, scope, stats):
    """Use the HTTP load harness's bounded, opaque TCP delay on both device sockets."""
    source = Path(__file__).with_name("http-load.py")
    spec = importlib.util.spec_from_file_location("http_load", source)
    load = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(load)
    stats.update(load.tunnel_delay_stats())
    port = scope.enter_context(load.delayed_port(stack.device_port, rtt_ms, 3, tunnel_stats=stats))
    config = stack.devices["a"]["config"]
    text = config.read_text()
    control = "wss://127.0.0.1:{}/v1/tunnel/control"
    direct = control.format(stack.device_port)
    if text.count(direct) != 1:
        raise ValueError("unexpected device configuration")
    config.write_text(text.replace(direct, control.format(port)))


def check_delay(stats):
    legs = [stats[key] for key in ("toRelay", "toExit")]
    if (stats.get("connections") != 2 or any(leg["fullEvents"] or not leg["maxPendingBytes"]
                                             for leg in legs)):
        raise ValueError("device delay fixture disconnected, bypassed or saturated")
    return max(leg["maxLateMs"] for leg in legs)


@contextlib.contextmanager
def fixture(binary_dir, queue, trace=False, quiet_tls=False, redis_transport=None,
            device_rtt_ms=0, delay_stats=None, max_pending_operations=None):
    with tempfile.TemporaryDirectory(prefix="echo-") as tmp, contextlib.ExitStack() as cleanup:
        folder = Path(tmp).resolve()
        port = soak.free_port()
        redis = subprocess.Popen([
            "redis-server", "--bind", "127.0.0.1", "--port", str(port), "--save", "",
            "--appendonly", "no", "--dir", tmp,
        ], stdout=subprocess.DEVNULL)
        cleanup.callback(redis.wait, timeout=10)
        cleanup.callback(redis.terminate)
        name = uuid.uuid4().hex[:12]
        extra = (f"max_pending_operations = {max_pending_operations}\n"
                 if max_pending_operations is not None else "")
        stack = soak.Stack(binary_dir, folder, ("127.0.0.1", port), "e2e", name, relay_extra=extra)
        link = cleanup.enter_context(contextlib.ExitStack())
        cleanup.callback(stack.close)
        recorder = soak.Recorder(folder / "warmup.csv", name)
        cleanup.callback(recorder.close)
        stack.pki()
        if redis.poll() is not None:
            raise RuntimeError("disposable Redis failed to start")
        stack.start_forwarder()
        stack.provision()
        if device_rtt_ms:
            delay_device_link(stack, device_rtt_ms, link, delay_stats)
        config = stack.relay_config
        text = config.read_text()
        entry = "max_queue_bytes = 4194304"
        if text.count(entry) != 1:
            raise ValueError("unexpected queue configuration")
        if quiet_tls:
            text = "device_quiet_tls = true\n" + text
        if redis_transport:
            text = f'redis_transport = "{redis_transport}"\n' + text
        config.write_text(text.replace(entry, f"max_queue_bytes = {queue}"))
        tracing = patch.dict(os.environ, MallocStackLoggingNoCompact="1")
        with tracing if trace else contextlib.nullcontext():
            stack.start_relay()
            stack.start_device("a")
        asyncio.run(soak.wait_serving(stack, recorder, timeout=25))
        if redis_transport:
            expected = f"Redis transport in use: {redis_transport}"
            if expected not in (stack.run_dir / "relay-1.log").read_text():
                raise RuntimeError("relay did not select the requested Redis transport")
        yield stack


def positive_int(value):
    result = int(value)
    if result < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return result


def enable_counters():
    global proc_pid_rusage
    proc_pid_rusage = ctypes.CDLL("/usr/lib/libproc.dylib", use_errno=True).proc_pid_rusage
    proc_pid_rusage.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--pair", type=int, default=1)
    parser.add_argument("--queue", type=positive_int, default=4 * 1024**2)
    parser.add_argument("--device-quiet-tls", action="store_true")
    parser.add_argument("--redis-transport", choices=["off", "maintenance", "authorization"])
    parser.add_argument("--streams", type=int, nargs="+", default=[64])
    parser.add_argument("--small-streams", type=positive_int, default=0,
                        help="use 1 KiB on this many of the timed streams")
    parser.add_argument("--device-rtt-ms", type=positive_int, default=0,
                        help="add this much round-trip delay between relay and exit")
    parser.add_argument("--large-rate", type=positive_int, default=0,
                        help="synchronized bursts per second on each larger mixed stream")
    parser.add_argument("--sizes", type=int, nargs="+", default=[65536])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--seconds", type=float, default=3)
    mode.add_argument("--rounds", type=positive_int, default=0)
    mode.add_argument("--allocations", type=positive_int, metavar="ROUNDS", default=0,
                      help="macOS malloc events over fixed rounds after one warm-up round")
    parser.add_argument("--round-rate", type=positive_int, default=0,
                        help="schedule fixed rounds per second on a common clock")
    parser.add_argument("--pause-after", type=int, metavar="BYTES",
                        help="pause a frame after its header plus this many payload bytes")
    parser.add_argument("--heap", action="store_true", help="macOS live heap at each checkpoint")
    parser.add_argument("--out", type=Path, help="append JSON Lines to this file")
    args = parser.parse_args()
    if importlib.util.find_spec("websockets") is None:
        parser.error("the benchmark needs Python websockets with asyncio.client")
    if min(args.streams) < 1 or min(args.sizes) < 12 or max(args.sizes) > 65536:
        parser.error("need positive stream counts and 12..65536 payload bytes")
    if args.round_rate and (not args.rounds or args.pause_after is not None):
        parser.error("--round-rate needs --rounds without --pause-after")
    if args.pause_after is not None and (
        args.rounds != 1 or not args.heap or not 0 <= args.pause_after < min(args.sizes) + 4
    ):
        parser.error("--pause-after needs --rounds 1 --heap and an incomplete frame")
    if args.heap and not args.rounds:
        parser.error("--heap needs --rounds")
    if args.small_streams and (args.rounds or args.allocations or min(args.sizes) <= 1024
                               or args.small_streams >= min(args.streams)):
        parser.error("--small-streams needs a timed run with at least one larger stream")
    if args.rounds or args.allocations:
        if sys.platform != "darwin" or len(args.sizes) * len(args.streams) != 1:
            parser.error("fixed runs need macOS, one size and one stream count per fresh stack")
    if args.allocations and "MallocStackLogging" in os.environ:
        parser.error("unset MallocStackLogging so the trace includes immediate frees")
    if args.seconds <= 0 or not math.isfinite(args.seconds):
        parser.error("--seconds must be positive and finite")
    if args.large_rate and (not args.small_streams or not float(args.seconds).is_integer()):
        parser.error("--large-rate needs --small-streams and a whole number of seconds")
    if sys.platform == "darwin":
        enable_counters()
    os.umask(0o077)
    delay_stats = {}
    with fixture(args.bin_dir.resolve(), args.queue, trace=bool(args.allocations),
                 quiet_tls=args.device_quiet_tls, redis_transport=args.redis_transport,
                 device_rtt_ms=args.device_rtt_ms, delay_stats=delay_stats) as stack:
        pids = {"relay": stack.relay.pid, "exit": stack.devices["a"]["proc"].pid}
        for streams in args.streams:
            for size in args.sizes:
                row = dict(version=args.version, pair=args.pair, streams=streams,
                           payload=size, queue=args.queue, rounds=args.rounds,
                           device_quiet_tls=args.device_quiet_tls, redis_transport=args.redis_transport,
                           workers=os.environ.get("TOKIO_WORKER_THREADS", "default"),
                           load1=os.getloadavg()[0])
                if args.device_rtt_ms:
                    row["device_rtt_ms"] = args.device_rtt_ms
                try:
                    if args.allocations:
                        row["allocation_rounds"] = args.allocations
                        row.update(asyncio.run(allocations(stack, streams, size, args.allocations, pids)))
                    elif args.rounds:
                        if args.pause_after is not None:
                            row["pause_after"] = args.pause_after
                        if args.round_rate:
                            row["round_rate"] = args.round_rate
                        row.update(asyncio.run(fixed(stack, streams, size, args.rounds, pids,
                                                     args.heap, args.pause_after, args.round_rate)))
                    else:
                        row.update(timed(stack, streams, size, args.seconds,
                                         args.small_streams, args.large_rate))
                    if args.device_rtt_ms and row["status"] == "ok":
                        row["max_delay_lag_ms"] = check_delay(delay_stats)
                except Exception as error:
                    row.update(failure(error))
                line = json.dumps(row, sort_keys=True)
                print(line, flush=True)
                if args.out:
                    with args.out.open("a") as output:
                        print(line, file=output)
                if row["status"] != "ok":
                    return 1
                time.sleep(.4)
    return 0


if __name__ == "__main__":
    sys.exit(main())
