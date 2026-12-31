"""Measure exit replay retention while authenticated echo streams remain open."""
import argparse
import asyncio
import contextlib
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile

echo = profile.echo

async def sample(stack, stage):
    dev = stack.devices["a"]
    proc = await asyncio.create_subprocess_exec(
        str(stack.bins / "tunnel-exit-node"), "status", "--config", str(dev["config"]), "--json",
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        async with asyncio.timeout(10):
            stdout, _ = await proc.communicate()
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise
    if proc.returncode:
        raise RuntimeError(f"status failed at {stage} with exit code {proc.returncode}")
    session = json.loads(stdout)["result"]["session"]
    return {"stage": stage, **{key: session[key] for key in
            ("streams", "queue_bytes", "replay_frames", "replay_bytes", "rotations_completed")}}

async def trial(stack, streams, size):
    pads = [bytes([i % 251]) * (size - 12) for i in range(streams)]
    out = [await sample(stack, "ready")]
    async with echo.clients(echo.connection(stack), range(streams)) as sockets:
        async def exchange(sequence):
            async with asyncio.timeout(20):
                await asyncio.gather(*(echo.exchange(i, ws, sequence, pads[i]) for i, ws in sockets))
        await exchange(1)
        await asyncio.sleep(0.45)
        profile.settled(stack, streams)
        out.append(await sample(stack, "settled"))
        await asyncio.sleep(2)
        profile.settled(stack, streams)
        out.append(await sample(stack, "idle"))
        await exchange(2)
        await asyncio.sleep(0.45)
        profile.settled(stack, streams)
        out.append(await sample(stack, "reused"))
    await asyncio.sleep(0.65)
    profile.settled(stack, 0)
    out.append(await sample(stack, "closed"))
    return out

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bin_dir", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    for streams, size in ((32, 16384), (64, 1024)):
        with contextlib.redirect_stdout(sys.stderr):
            with echo.fixture(args.bin_dir.resolve(), 4 * 1024**2) as stack:
                rows = asyncio.run(trial(stack, streams, size))
        print(json.dumps({"streams": streams, "size": size, "samples": rows}), flush=True)
