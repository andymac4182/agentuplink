"""Compare authenticated stream admission plus the first verified echo."""
import argparse
import asyncio
from contextlib import redirect_stdout
import csv
import os
from pathlib import Path
import sys
from time import perf_counter_ns

import auth_resource_profile as profile

STREAMS = 64
PAYLOAD = 1024
BURSTS = 3


async def bursts(stack):
    lib = profile.libproc()
    processes = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}
    endpoint = profile.echo.connection(stack)
    padding = [bytes([i]) * (PAYLOAD - 12) for i in range(STREAMS)]
    for burst in range(BURSTS):
        profile.settled(stack, 0)
        before = {side: profile.counters(lib, proc.pid) for side, proc in processes.items()}
        start = perf_counter_ns()
        async with profile.echo.clients(endpoint, range(STREAMS)) as sockets:
            async with asyncio.timeout(20):
                verified = await asyncio.gather(*(
                    profile.echo.exchange(stream, socket, burst, padding[stream])
                    for stream, socket in sockets
                ))
            if len(verified) != STREAMS:
                raise RuntimeError("incomplete admission burst")
            elapsed = perf_counter_ns() - start
            after = {side: profile.counters(lib, proc.pid) for side, proc in processes.items()}
            row = {"burst": burst + 1, "count": STREAMS, "elapsed_ns": elapsed}
            for side in processes:
                difference = profile.delta(before[side], after[side])
                for counter in ("instructions", "switches"):
                    row[f"{side}_{counter}"] = difference[counter]
            profile.settled(stack, STREAMS)
        await asyncio.sleep(.45)
        profile.settled(stack, 0)
        yield row


async def run(stack):
    return [row async for row in bursts(stack)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    writer = None
    arms = [("base", args.base.resolve()), ("candidate", args.candidate.resolve())]
    if arms[0][1] == arms[1][1]:
        parser.error("choose two pinned binary directories")
    for pair in range(1, 5):
        for label, directory in arms[::1 if pair % 2 else -1]:
            with redirect_stdout(sys.stderr):
                with profile.echo.fixture(directory, 4 * 1024**2) as stack:
                    rows = asyncio.run(run(stack))
            for row in rows:
                values = dict(pair=pair, build=label, **row)
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=values, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(values)
                sys.stdout.flush()


if __name__ == "__main__":
    main()
