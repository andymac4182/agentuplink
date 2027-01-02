"""Verify scheduled rotation through the pinned relay CLI and private Redis."""

import argparse
import asyncio
from functools import partial
import json
import os
from pathlib import Path
import runpy
from unittest.mock import patch

STREAMS = 4
ROTATIONS = 3


async def verify_rotations(profile, stack):
    echo = profile["echo"]
    counts = {"verified_exchanges": 0, "max_device_sockets": 0}
    first_sessions, first_rotations, _ = stack.device_sessions("a")
    if len(first_sessions) != 1:
        raise RuntimeError("expected exactly one initial authenticated device session")

    original_session = first_sessions[0]
    async with asyncio.timeout(55), echo.clients(echo.connection(stack), range(STREAMS)) as sockets:
        while True:
            sequence = counts["verified_exchanges"] // STREAMS
            async with asyncio.timeout(5):
                replies = await asyncio.gather(*(
                    echo.exchange(index, socket, sequence, bytes([index]) * (1024 - 12))
                    for index, socket in sockets
                ))
            if len(replies) != STREAMS:
                raise RuntimeError("incomplete verified exchange batch")
            counts["verified_exchanges"] += len(replies)

            sessions, rotations, events = stack.device_sessions("a")
            if sessions != [original_session]:
                raise RuntimeError("the device reconnected during scheduled rotation")
            recoveries = any(
                isinstance(event.get("result"), dict)
                and (event["result"].get("recoveries_completed") or 0) > 0
                for event in events
            )
            if recoveries:
                raise RuntimeError("the device reported unexpected recovery")
            metrics = await asyncio.to_thread(echo.soak.scrape_metrics, stack.metrics_port)
            devices = metrics["tunnel_relay_device_sockets"]
            if not 2 <= devices <= 3:
                raise RuntimeError(f"unexpected device socket count {devices}")
            counts["max_device_sockets"] = max(devices, counts["max_device_sockets"])
            if rotations - first_rotations >= ROTATIONS:
                counts["rotations_completed"] = rotations - first_rotations
                break
            await asyncio.sleep(.25)

    await profile["settled_after_warmup"](stack, 0)
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument(
        "--require-clean-shutdown", action="store_true",
        help="require an orderly relay CLI exit during fixture cleanup",
    )
    args = parser.parse_args()
    if (os.environ.get("TOKIO_WORKER_THREADS"), os.environ.get("AGENTUPLINK_PROFILE_TLS_HELPER")) != ("1", "1"):
        parser.error("requires one runtime worker and the optional TLS helper")

    profile = runpy.run_path(str(args.repo / "scripts/auth_resource_profile.py"))
    echo = profile["echo"]
    rotation = (10, 2, 4)
    with patch.object(echo.soak, "Stack", partial(echo.soak.Stack, rotation=rotation)):
        with echo.fixture(args.binaries, 4 * 1024**2) as stack:
            result = asyncio.run(verify_rotations(profile, stack))
    if args.require_clean_shutdown:
        if stack.relay.returncode != 0:
            raise RuntimeError(f"relay fixture stopped with status {stack.relay.returncode}")
        result["relay_shutdown_exit"] = stack.relay.returncode
    print(json.dumps(result | {"rotation_seconds": list(rotation)}, sort_keys=True))


if __name__ == "__main__":
    main()
