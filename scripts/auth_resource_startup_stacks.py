"""Sample relay startup and authenticated echo stacks outside timed comparisons."""
import argparse
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile


def stack_sample(lib, process):
    if process.poll() is not None:
        raise RuntimeError("server exited before stack attribution")
    regions = subprocess.check_output(
        ["vmmap", "-wide", "-pages", "-forkCorpse", str(process.pid)],
        text=True, timeout=6,
    )
    by_thread = profile.probe.stack_pages(regions)
    if not by_thread:
        raise RuntimeError("vmmap returned no stack mappings")
    return {
        "stack_kib": sum(by_thread.values()),
        "stack_kib_by_thread": by_thread,
        "live_threads": profile.counters(lib, process.pid)[2],
    }


def wait_without_consumers(stack, seconds):
    time.sleep(seconds)
    profile.settled(stack, 0)


def collect(binary_dir, workload, extra_idle):
    original = profile.echo.soak.Stack.start_device
    stages = {}
    lib = profile.libproc()

    def before_device(stack, name):
        metrics = profile.echo.soak.scrape_metrics(stack.metrics_port)
        keys = ("streams", "device_sessions", "device_sockets", "queue_bytes", "replay_bytes")
        if any(metrics["tunnel_relay_" + key] for key in keys):
            raise RuntimeError("the relay had live device or consumer state before its first device")
        stages["listening"] = {"relay": stack_sample(lib, stack.relay)}
        original(stack, name)

    with redirect_stdout(sys.stderr), patch.object(
        profile.echo.soak.Stack, "start_device", before_device
    ):
        with profile.echo.fixture(binary_dir, 4 * 1024**2) as stack:
            servers = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}
            wait_without_consumers(stack, 1)
            stages["authenticated_ready"] = {
                side: stack_sample(lib, process) for side, process in servers.items()
            }
            if extra_idle:
                wait_without_consumers(stack, 12)
                stages["settled_after_idle"] = {
                    side: stack_sample(lib, process) for side, process in servers.items()
                }
            result = asyncio.run(profile.run(stack, workload))
    if result["count"] != workload.streams * workload.rounds:
        raise RuntimeError("unexpected number of verified exchanges")
    stack_fields = ("stack_kib", "stack_kib_by_thread")
    for stage in ("open", "closed"):
        stages[stage] = {}
        for side in servers:
            server = result[side]
            snapshot = server if stage == "open" else server["after_close"]
            stages[stage][side] = {field: snapshot[field] for field in stack_fields}
    return stages, result["count"]


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("control", type=Path)
    args.add_argument("candidate", type=Path)
    args.add_argument("--pairs", type=profile.echo.positive_int, default=3)
    args.add_argument("--streams", choices=(32, 64), type=int, default=64)
    args.add_argument("--extra-idle", action="store_true")
    options = args.parse_args()
    if sys.platform != "darwin":
        args.error("requires macOS")
    workload = argparse.Namespace(
        streams=options.streams,
        size=16384 if options.streams == 32 else 1024,
        rounds=16,
        stack_details=True,
        skip_ready_memory=False,
        timing_only=False,
        after_close=True,
    )
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    binaries = (("control", options.control), ("candidate", options.candidate))
    for pair in range(1, options.pairs + 1):
        for label, directory in binaries[::1 if pair % 2 else -1]:
            stages, exchanges = collect(directory.resolve(), workload, options.extra_idle)
            print(json.dumps({
                "pair": pair, "build": label, "streams": workload.streams,
                "size": workload.size, "workers": 1,
                "verified_exchanges": exchanges, "stages": stages,
            }), flush=True)


if __name__ == "__main__":
    main()
