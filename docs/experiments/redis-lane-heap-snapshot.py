"""Sample settled ready and open heap with no instruction or switch timing."""
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import signal
import sys

sys.path.insert(0, sys.argv[1])
import auth_resource_profile as profile

STREAMS = 64
SIZE = 1024
os.umask(0o077)
os.environ["TOKIO_WORKER_THREADS"] = "1"

def emergency_deadline(*_):
    raise TimeoutError("untimed snapshot window expired")

async def sample(stack):
    def snapshot(streams):
        profile.settled(stack, streams)
        result = {
            "relay_heap_bytes": profile.memory(stack.relay)["heap_bytes"],
            "exit_heap_bytes": profile.memory(stack.devices["a"]["proc"])["heap_bytes"],
        }
        profile.settled(stack, streams)
        return result

    await asyncio.sleep(.45)
    ready = snapshot(0)
    pads = [bytes([i % 251]) * (SIZE - 12) for i in range(STREAMS)]
    async with profile.echo.clients(profile.echo.connection(stack), range(STREAMS)) as sockets:
        async with asyncio.timeout(6):
            checked = await asyncio.gather(*(
                profile.echo.exchange(i, ws, 0, pads[i]) for i, ws in sockets
            ))
        assert len(checked) == STREAMS
        await asyncio.sleep(.45)
        opened = snapshot(STREAMS)
    return {"verified": len(checked), "ready": ready, "open": opened}

signal.signal(signal.SIGALRM, emergency_deadline)
signal.alarm(25)
binaries = Path(sys.argv[2]).resolve()
for name in ("off", "authorization"):
    with redirect_stdout(sys.stderr):
        with profile.echo.fixture(binaries, 4 * 1024**2, redis_transport=name) as stack:
            result = asyncio.run(sample(stack))
    print(json.dumps({"redis_transport": name, "streams": STREAMS,
                      "payload_bytes": SIZE, **result}), flush=True)
signal.alarm(0)
