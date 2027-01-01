"""Capture one endpoint's scheduler or running stacks during authenticated echo."""
import argparse
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import sys
import time

import auth_resource_profile as profile

TRACE_SECONDS = 4
RUN_SECONDS = TRACE_SECONDS + 1
CASES = ((32, 16384), (64, 1024))


async def session(stack, streams, size, side, out, template):
    processes = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}
    pid = processes[side].pid
    pads = [bytes([i]) * (size - 12) for i in range(streams)]
    trace = out / "profile.trace"
    async with profile.echo.clients(profile.echo.connection(stack), range(streams)) as sockets:
        async def exchange(sequence):
            async with asyncio.timeout(20):
                round_trips = await asyncio.gather(*(
                    profile.echo.exchange(i, socket, sequence, pads[i]) for i, socket in sockets
                ))
            if len(round_trips) != streams:
                raise RuntimeError("incomplete authenticated exchange batch")
            return len(round_trips)

        for sequence in range(8):
            await exchange(sequence)
        profile.settled(stack, streams)
        recorder = await asyncio.create_subprocess_exec(
            "xcrun", "xctrace", "record", "--no-prompt", "--template", template,
            "--attach", str(pid), "--time-limit", f"{TRACE_SECONDS}s",
            "--output", str(trace), stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.STDOUT,
        )
        assert recorder.stdout is not None
        with (out / "recorder.log").open("wb") as log:
            try:
                async with asyncio.timeout(15):
                    while line := await recorder.stdout.readline():
                        log.write(line)
                        log.flush()
                        if b"Ctrl-C to stop the recording" in line:
                            break
                    else:
                        raise RuntimeError(f"{template} exited before recording")
                lib = profile.libproc()
                before = {name: profile.counters(lib, proc.pid) for name, proc in processes.items()}
                start = time.monotonic_ns()
                deadline = start + RUN_SECONDS * 1_000_000_000
                count = 0
                sequence = 8
                while time.monotonic_ns() < deadline:
                    count += await exchange(sequence)
                    sequence += 1
                elapsed = time.monotonic_ns() - start
                after = {name: profile.counters(lib, proc.pid) for name, proc in processes.items()}
                counters = {name: profile.delta(before[name], after[name]) for name in processes}
                async with asyncio.timeout(60):
                    log.write(await recorder.stdout.read())
                    if await recorder.wait() != 0:
                        raise RuntimeError(f"{template} failed during recording")
            finally:
                if recorder.returncode is None:
                    try:
                        recorder.terminate()
                    except ProcessLookupError:
                        pass
                    try:
                        await asyncio.wait_for(recorder.wait(), 5)
                    except TimeoutError:
                        recorder.kill()
                        await recorder.wait()
        if not trace.is_dir() or count == 0:
            raise RuntimeError("missing trace or verified workload")
        profile.settled(stack, streams)
    await asyncio.sleep(.45)
    profile.settled(stack, 0)
    return dict(side=side, pid=pid, streams=streams, size=size, count=count, template=template,
                elapsed_ns=elapsed, counters=counters)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--case", nargs=2, type=int, metavar=("STREAMS", "BYTES"))
    parser.add_argument("--side", choices=("relay", "exit"))
    parser.add_argument("--template", choices=("System Trace", "Time Profiler"),
                        default="System Trace")
    args = parser.parse_args()
    if args.case is not None and tuple(args.case) not in CASES:
        parser.error("choose one of the two fixed workloads")
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    args.output.mkdir(exist_ok=False)
    for streams, size in (CASES if args.case is None else (args.case,)):
        for side in (("relay", "exit") if args.side is None else (args.side,)):
            out = args.output / f"{streams}x{size}-{side}"
            out.mkdir()
            with redirect_stdout(sys.stderr):
                with profile.echo.fixture(args.binaries.resolve(), 4 * 1024**2) as stack:
                    result = asyncio.run(session(stack, streams, size, side, out, args.template))
            path = out / "profile.json"
            path.write_text(json.dumps(result, sort_keys=True) + "\n")
            print(json.dumps(result, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
