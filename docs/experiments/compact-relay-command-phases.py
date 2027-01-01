"""Measure stack-tagged pages across relay startup and serving command layouts."""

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
workload = Namespace(
    streams=64, size=1024, rounds=16,
    stack_details=True, skip_ready_memory=False, timing_only=False, after_close=True,
)
arms = (
    ("production", stock, {}),
    ("combined", combined, {switch: "1"}),
    ("compact", compact, {switch: "1"}),
)
cases = (
    ("ordinary", {}),
    ("public_tls_first", {"consumer_tls": True}),
    ("device_tls_first", {"device_tls": True}),
)
stack_regions = runpy.run_path(
    str(Path(__file__).with_name("relay-preconfig-regions.py"))
)["stack_regions"]


def region_memory(process, *, per_thread=False):
    if process.poll() is not None:
        raise RuntimeError("server exited before independent stack attribution")
    observation = stack_regions(process.pid)
    regions = observation["stack_regions"]
    pages = sum(row["dirtied_pages"] + row["swapped_out_pages"] for row in regions)
    if pages <= 0:
        raise RuntimeError("no dirtied or swapped stack-tagged pages")
    size_kib = pages * observation["page_bytes"] / 1024
    return {
        "stack_kib": size_kib,
        "stack_kib_by_thread": {"unattributed": size_kib},
    }


def region_stack_sample(lib, process):
    return region_memory(process)


namespace = startup["collect"].__globals__
namespace["stack_sample"] = region_stack_sample
namespace["profile"].memory = region_memory
for offset, (case, flags) in enumerate(cases):
    for label, binaries, settings in arms[offset:] + arms[:offset]:
        for streams, size in ((64, 1024), (32, 16384)):
            workload.streams = streams
            workload.size = size
            with patch.dict(os.environ, settings):
                stages, verified = startup["collect"](binaries, workload, extra_idle=False, **flags)
            if verified != streams * workload.rounds:
                raise RuntimeError(f"incomplete fixture for {case} {label}: {verified}")
            print(json.dumps({
                "method": "proc_pidinfo stack-tagged region pages",
                "case": case, "variant": label, "verified": verified, "stages": stages,
                "streams": streams, "size": size, "rounds": workload.rounds,
            }), flush=True)
