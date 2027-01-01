"""Attribute live allocations in separate authenticated profiling fixtures."""
import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--rounds", type=int, default=512)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("use at least one measured round")
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    spec = importlib.util.spec_from_file_location("resource_profile", args.profile)
    profile = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(profile)
    original_spawn = profile.echo.soak.spawn
    original_memory = profile.memory

    def spawn(arguments, **options):
        endpoints = ("tunnel-relay", "tunnel-exit-node")
        if any(Path(str(arg)).name in endpoints for arg in arguments):
            options["env"] = {**(options.get("env") or os.environ), "MallocStackLogging": "1"}
        return original_spawn(arguments, **options)

    for streams, size in ((32, 16384), (64, 1024)):
        case = args.output / f"{streams}x{size}"
        case.mkdir()
        snapshots = iter(("relay-ready", "exit-ready", "relay-open", "exit-open"))

        def memory(process, *, per_thread=False):
            name = next(snapshots)
            with (case / f"{name}.txt").open("w") as log:
                subprocess.run(
                    ["malloc_history", str(process.pid), "-forkCorpse", "-noContent", "-allBySize"],
                    stdout=log, check=True, timeout=45,
                )
            return original_memory(process, per_thread=per_thread)

        workload = SimpleNamespace(
            streams=streams, size=size, rounds=args.rounds, stack_details=True,
            skip_ready_memory=False, timing_only=False, after_close=False,
        )
        with (patch.object(profile.echo.soak, "spawn", spawn),
              patch.object(profile, "memory", memory),
              contextlib.redirect_stdout(sys.stderr),
              profile.echo.fixture(args.binaries.resolve(), 4 * 1024**2) as stack):
            result = asyncio.run(profile.run(stack, workload, measure_counters=False))
        if result["count"] != streams * workload.rounds or next(snapshots, None) is not None:
            raise RuntimeError("incomplete authenticated allocation sample")
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
