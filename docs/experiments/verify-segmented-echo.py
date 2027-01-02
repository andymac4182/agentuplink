"""Verify local authenticated echo across the tunnel frame size boundary."""
import asyncio
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
import auth_resource_profile as profile

SIZES = (1024, 16384, 65536)
ROUNDS = 8

async def run(stack):
    padding = [bytes([index + 1]) * (size - 12) for index, size in enumerate(SIZES)]
    async with profile.echo.clients(profile.echo.connection(stack), range(len(SIZES))) as sockets:
        for sequence in range(ROUNDS):
            async with asyncio.timeout(15):
                await asyncio.gather(*(
                    profile.echo.exchange(index, socket, sequence, padding[index])
                    for index, socket in sockets
                ))
        await asyncio.sleep(.45)
        profile.settled(stack, len(SIZES))
    await asyncio.sleep(.45)
    profile.settled(stack, 0)

with profile.echo.fixture(Path(sys.argv[1]).resolve(strict=True), 4 * 1024**2) as stack:
    asyncio.run(run(stack))

print(f"verified {len(SIZES) * ROUNDS} authenticated exchanges at {SIZES} bytes")
