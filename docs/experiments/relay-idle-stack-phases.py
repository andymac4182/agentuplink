"""Attribute authenticated stack regions before and after 12 seconds idle."""
from argparse import Namespace
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

repo, stock, combined, compact = (Path(word).resolve() for word in sys.argv[1:])
switch = "AGENTUPLINK_PROFILE_TLS_HELPER"
if switch in os.environ:
    raise SystemExit(f"unset {switch} before running the comparison")
os.environ["TOKIO_WORKER_THREADS"] = "1"
startup = runpy.run_path(str(repo / "scripts/auth_resource_startup_stacks.py"))
namespace = startup["collect"].__globals__
profile = namespace["profile"]
lib = profile.libproc()
stack_regions = runpy.run_path(str(Path(__file__).with_name("relay-preconfig-regions.py")))["stack_regions"]
workload = Namespace(
    streams=64, size=1024, rounds=16, stack_details=True,
    skip_ready_memory=False, timing_only=False, after_close=True,
)


def region_memory(process, *, per_thread=False):
    if process.poll() is not None:
        raise RuntimeError("server exited before independent stack attribution")
    measurements = stack_regions(process.pid)
    groups = measurements["stack_regions"]
    pages = sum(region["dirtied_pages"] + region["swapped_out_pages"] for region in groups)
    if not pages:
        raise RuntimeError("server has no touched stack-tagged pages")
    kib = pages * measurements["page_bytes"] / 1024
    sample = dict(stack_kib=kib, stack_kib_by_thread={"unattributed": kib})
    measurements["live_threads"] = profile.counters(lib, process.pid)[2]
    return {**sample, **measurements}


namespace["stack_sample"] = lambda _, process: region_memory(process)
profile.memory = region_memory
for label, binaries, settings in (
    ("production", stock, {}),
    ("combined", combined, {switch: "1"}),
    ("compact", compact, {switch: "1"}),
):
    with patch.dict(os.environ, settings):
        stages, verified = startup["collect"](binaries, workload, extra_idle=True)
    if verified != workload.streams * workload.rounds:
        raise RuntimeError(f"incomplete fixture for {label}: {verified}")
    print(json.dumps({
        "method": "proc_pidinfo stack-tagged region pages",
        "arm": label, "idle_seconds": 12, "verified": verified, "stages": stages,
    }), flush=True)
