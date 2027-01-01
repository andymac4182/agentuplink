"""Collect execution profiles on synthetic workloads distinct from the scored pair."""

import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("profiler", type=Path)
parser.add_argument("binaries", type=Path)
parser.add_argument("raw_profiles", type=Path)
options = parser.parse_args()
os.umask(0o077)
profile_dir = options.raw_profiles.resolve()
profile_dir.mkdir()
os.environ["LLVM_PROFILE_FILE"] = str(profile_dir / "%m-%p.profraw")
os.environ["TOKIO_WORKER_THREADS"] = "1"

spec = importlib.util.spec_from_file_location("auth_resource_profile", options.profiler)
profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(profile)

for streams, size, rounds in ((8, 32768, 384), (16, 4096, 768),
                             (24, 2048, 512), (48, 8192, 256)):
    workload = SimpleNamespace(
        streams=streams, size=size, rounds=rounds, stack_details=False,
        skip_ready_memory=True, timing_only=True, after_close=False,
    )
    with (contextlib.redirect_stdout(sys.stderr),
          profile.echo.fixture(options.binaries.resolve(), 4 * 1024**2) as stack):
        process_ids = {"relay": stack.relay.pid, "exit": stack.devices["a"]["proc"].pid}
        verified = asyncio.run(profile.run(stack, workload, measure_counters=False))
    if verified["count"] != streams * rounds:
        raise RuntimeError("incomplete training workload")
    profiles = {}
    for endpoint, pid in process_ids.items():
        matches = list(profile_dir.glob(f"*-{pid}.profraw"))
        if len(matches) != 1 or matches[0].stat().st_size == 0:
            raise RuntimeError(f"missing execution profile for {endpoint}")
        profiles[endpoint] = matches[0].name
    print(json.dumps(dict(streams=streams, size=size, rounds=rounds,
                          verified=verified["count"], profiles=profiles)), flush=True)
