"""Attribute open stack to dirty and swapped Darwin stack-region pages."""

from argparse import Namespace
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

repo, control, candidate = (Path(value).resolve() for value in sys.argv[1:])
settings = {
    "AGENTUPLINK_PROFILE_TLS_HELPER": "1",
    "AGENTUPLINK_PROFILE_IO_EVENTS": "512",
    "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS": "32",
    "AGENTUPLINK_PROFILE_EXIT_IO_EVENTS": "64",
    "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS": "8",
}
if any(name in os.environ for name in settings):
    raise SystemExit("unset profiling flags before the comparison")
os.environ["TOKIO_WORKER_THREADS"] = "1"
loaded = runpy.run_path(str(repo / "scripts/auth_resource_profile.py"))
profile = loaded["run"].__globals__
regions = runpy.run_path(str(repo / "docs/experiments/relay-preconfig-regions.py"))
stack_regions = regions["stack_regions"]


def stack_memory(process, *, per_thread=False):
    if process.poll() is not None:
        raise RuntimeError("server exited before the stack sample")
    observation = stack_regions(process.pid)
    pages = sum(
        row["dirtied_pages"] + row["swapped_out_pages"] for row in observation["stack_regions"]
    )
    if pages <= 0:
        raise RuntimeError("no dirtied or swapped stack-tagged pages")
    stack_kib = pages * observation["page_bytes"] / 1024
    return {"stack_kib": stack_kib, "stack_kib_by_thread": {"unattributed": stack_kib}}


arms = (("published", control, {}), ("combined", candidate, settings))
for pair in range(1, 5):
    order = 1 if pair % 2 else -1
    for streams, size in ((64, 1024), (32, 16384))[::order]:
        for label, binaries, flags in arms[::order]:
            workload = Namespace(
                streams=streams, size=size, rounds=512, stack_details=True,
                skip_ready_memory=False, timing_only=False, after_close=True,
            )
            with (
                patch.dict(os.environ, flags),
                redirect_stdout(sys.stderr),
                patch.dict(profile, {"memory": stack_memory}),
                profile["echo"].fixture(binaries, 4 * 1024**2) as fixture,
            ):
                result = asyncio.run(profile["run"](fixture, workload, measure_counters=False))
            if result["count"] != streams * workload.rounds:
                raise RuntimeError("incomplete authenticated fixture")
            print(json.dumps({
                "method": "proc_pidinfo stack-tagged region pages",
                "pair": pair, "build": label, "settings": flags, **result,
            }), flush=True)
