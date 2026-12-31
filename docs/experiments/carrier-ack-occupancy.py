"""Run the authenticated workload and read only the carrier occupancy counters."""

import argparse
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from unittest.mock import patch


REPORT = re.compile(
    r"AGENT_TUNNEL_ACK_OCCUPANCY scope=websocket_data_writer phase=data_socket_teardown"
    r" batches=(?P<batches>[0-9]+)"
    r" ack_head_nonempty_queue_batches=(?P<ack_head_nonempty_queue_batches>[0-9]+)"
    r" prefetched_items=(?P<prefetched_items>[0-9]+)"
    r" ack_candidates=(?P<ack_candidates>[0-9]+)"
    r" superseded=(?P<superseded>[0-9]+)"
)


def parse_report(text):
    report = REPORT.fullmatch(text.removesuffix("\n"))
    if report is None:
        raise ValueError("expected one data writer teardown report")
    counts = {name: int(value) for name, value in report.groupdict().items()}
    batches, ack_heads, items, candidates, superseded = counts.values()
    if not (
        batches > 0
        and ack_heads <= min(batches, items)
        and superseded <= candidates <= items
        and (ack_heads > 0 or items == 0)
    ):
        raise ValueError("inconsistent data writer counters")
    return counts


async def exercise(profile, stack, streams, size, rounds):
    async with asyncio.timeout(45):
        echo = profile.echo
        await asyncio.sleep(.45)
        profile.settled(stack, 0)
        padding = [bytes([index % 251]) * (size - 12) for index in range(streams)]
        checked = 0
        async with echo.clients(echo.connection(stack), range(streams)) as sockets:
            for seq in range(rounds):
                async with asyncio.timeout(10):
                    responses = await asyncio.gather(*(
                        echo.exchange(index, socket, seq, padding[index])
                        for index, socket in sockets
                    ))
                checked += len(responses)
            await asyncio.sleep(.45)
            profile.settled(stack, streams)
        await asyncio.sleep(.65)
        profile.settled(stack, 0)
        if checked != streams * rounds:
            raise ValueError("incomplete verified exchange count")
        return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scripts", type=Path, help="scripts from the patched worktree")
    parser.add_argument("binaries", type=Path, help="pinned relay, exit and fixture")
    args = parser.parse_args()
    sys.path.insert(0, str(args.scripts.resolve()))
    import auth_resource_profile as profile
    from auth_resource_pair import CASES, ROUNDS

    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="ack-occupancy-") as directory:
        for streams, size in CASES:
            capture = Path(directory) / f"{streams}-{size}.log"
            with patch.dict(
                os.environ,
                TOKIO_WORKER_THREADS="1",
                AGENT_TUNNEL_ACK_OCCUPANCY_LOG="1",
                AGENT_TUNNEL_ACK_OCCUPANCY_CAPTURE=str(capture),
            ), redirect_stdout(sys.stderr):
                with profile.echo.fixture(args.binaries.resolve(), 4 * 1024**2) as stack:
                    checked = asyncio.run(exercise(profile, stack, streams, size, ROUNDS))
            counts = parse_report(capture.read_text())
            print(json.dumps(dict(
                streams=streams, payload_bytes=size, rounds=ROUNDS, verified=checked, **counts,
            ), sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
