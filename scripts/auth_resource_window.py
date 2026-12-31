"""Measure batching headroom in authenticated echo with bounded client windows."""

import argparse
import asyncio
import contextlib
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile

echo = profile.echo

async def trial(stack, streams, size, rounds, window):
    processes = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}
    library = profile.libproc()

    def read():
        return {key: profile.counters(library, p.pid) for key, p in processes.items()}

    pads = [bytes([i % 251]) * (size - 12) for i in range(streams)]
    async with echo.clients(echo.connection(stack), range(streams)) as sockets:
        async def group(index, socket, start, count):
            records = [echo.record_pair(index, seq, pads[index]) for seq in range(start, start + count)]
            async def write():
                for request, _ in records:
                    await socket.send(request)
            async def verify():
                pending = b""
                for _, body in records:
                    while len(pending) < len(body):
                        chunk = await socket.recv()
                        if not isinstance(chunk, bytes) or not chunk:
                            raise ValueError("expected a nonempty binary echo chunk")
                        pending += chunk
                    if pending[:len(body)] != body:
                        raise ValueError("incorrect echo, stream or sequence")
                    pending = pending[len(body):]
                if pending:
                    raise ValueError("extra response bytes")
            await asyncio.gather(write(), verify())

        async def batch(start, count):
            async with asyncio.timeout(30):
                await asyncio.gather(*(group(i, ws, start, count) for i, ws in sockets))

        for seq in range(8):
            await batch(seq, 1)
        await asyncio.sleep(0.45)
        profile.settled(stack, streams)
        before = read()
        clock = time.perf_counter_ns()
        for seq in range(8, rounds + 8, window):
            await batch(seq, window)
        elapsed = time.perf_counter_ns() - clock
        after = read()
        await asyncio.sleep(0.45)
        profile.settled(stack, streams)
    await asyncio.sleep(0.65)
    profile.settled(stack, 0)
    return {
        "streams": streams, "size": size, "rounds": rounds, "window": window,
        "count": streams * rounds, "elapsed_ns": elapsed,
        **{key: profile.delta(before[key], after[key]) for key in processes},
    }

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    parser.add_argument("pair", type=int, choices=range(1, 5))
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS process counters")
    bins = args.bin_dir.resolve()
    pair = args.pair
    os.umask(0o077)
    cases = [(64, 1024), (32, 16384)]
    windows = ((1, 2, 4, 8), (2, 8, 1, 4), (4, 1, 8, 2), (8, 4, 2, 1))
    for streams, size in cases[::(1 if pair % 2 else -1)]:
        for window in windows[pair - 1]:
            with contextlib.redirect_stdout(sys.stderr):
                with echo.fixture(bins, 4 * 1024**2) as stack:
                    result = asyncio.run(trial(stack, streams, size, 512, window))
            print(json.dumps({"pair": pair, **result}, sort_keys=True), flush=True)
