"""Compare external heap on authenticated fixtures without a reporter thread."""

import argparse
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("repo", type=Path)
parser.add_argument("control", type=Path)
parser.add_argument("candidate", type=Path)
parser.add_argument("--pairs", type=int, choices=(2, 4), default=4)
args = parser.parse_args()
if sys.platform != "darwin":
    parser.error("requires macOS")
os.environ["TOKIO_WORKER_THREADS"] = "1"
loaded = runpy.run_path(str(args.repo / "scripts/auth_resource_profile.py"))
run = loaded["run"]
profile = run.__globals__


def memory(process, *, per_thread=False):
    if process.poll() is not None:
        raise RuntimeError("server exited before the external heap sample")
    return {"heap_bytes": profile["probe"].live_heap_bytes(process)}


arms = (("control", args.control), ("candidate", args.candidate))
for pair in range(1, args.pairs + 1):
    direction = 1 if pair % 2 else -1
    for streams, size in ((64, 1024), (32, 16384))[::direction]:
        workload = argparse.Namespace(
            streams=streams, size=size, rounds=512, stack_details=True,
            skip_ready_memory=False, timing_only=False, after_close=True,
        )
        for label, binaries in arms[::direction]:
            with (
                redirect_stdout(sys.stderr),
                patch.dict(profile, {"memory": memory}),
                profile["echo"].fixture(binaries.resolve(), 4 * 1024**2) as fixture,
            ):
                result = asyncio.run(run(fixture, workload, measure_counters=False))
            if result["count"] != streams * workload.rounds:
                raise RuntimeError("incomplete authenticated fixture")
            print(json.dumps({
                "method": "external heap all-zones live allocations",
                "pair": pair, "build": label, **result,
            }), flush=True)
