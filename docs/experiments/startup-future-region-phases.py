"""Measure startup stack regions before and after in-place future construction."""

from argparse import Namespace
import json
import os
from pathlib import Path
import runpy
import sys

repo, stock, candidate = (Path(word).resolve() for word in sys.argv[1:])
os.environ["TOKIO_WORKER_THREADS"] = "1"
startup = runpy.run_path(str(repo / "scripts/auth_resource_startup_stacks.py"))
workload = Namespace(
    streams=64, size=1024, rounds=16,
    stack_details=True, skip_ready_memory=False, timing_only=False, after_close=True,
)
arms = (("production", stock), ("in_place", candidate))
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
    for label, binaries in arms[::1 if offset % 2 == 0 else -1]:
        stages, verified = startup["collect"](binaries, workload, extra_idle=False, **flags)
        if verified != workload.streams * workload.rounds:
            raise RuntimeError(f"incomplete fixture for {case} {label}: {verified}")
        print(json.dumps({
            "method": "proc_pidinfo stack-tagged region pages",
            "case": case, "variant": label, "verified": verified, "stages": stages,
        }), flush=True)
