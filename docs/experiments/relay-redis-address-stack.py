"""Attribute relay startup stack with DNS and IP Redis endpoints."""
from argparse import Namespace
import json
import os
from pathlib import Path
import runpy
import sys
from unittest.mock import patch

repo, stock = (Path(word).resolve() for word in sys.argv[1:])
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
def literal_redis_address(stack):
    write_relay_config(stack)
    config = stack.relay_config.read_text()
    original = f"rediss://localhost:{stack.forwarder_port}/0"
    literal = f"rediss://127.0.0.1:{stack.forwarder_port}/0"
    if config.count(original) != 1 or literal in config:
        raise RuntimeError("unexpected catalog endpoint in disposable fixture")
    stack.relay_config.write_text(config.replace(original, literal))


stack_type = profile.echo.soak.Stack
write_relay_config = stack_type.write_relay_config
arms = (("localhost", write_relay_config), ("literal_ip", literal_redis_address))
for pair in range(1, 4):
    for label, configure in arms[::1 if pair % 2 else -1]:
        with patch.object(stack_type, "write_relay_config", configure):
            stages, verified = startup["collect"](stock, workload, extra_idle=False)
        if verified != workload.streams * workload.rounds:
            raise RuntimeError(f"incomplete fixture for {label}: {verified}")
        print(json.dumps({
            "method": "proc_pidinfo stack-tagged region pages",
            "pair": pair, "arm": label, "verified": verified, "stages": stages,
        }), flush=True)
