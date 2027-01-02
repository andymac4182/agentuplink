"""Attribute exit stack pages to the HTTP warm-up and WebSocket workload."""

import argparse
import asyncio
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import runpy
import tempfile
import time
from unittest.mock import patch

PHASES = ("after-bootstrap-join", "before-first-main-poll", "after-first-connect-task-poll")
MARKER_ENV = "TUNNEL_EXIT_HANDOFF_PHASE_PROBE_DIR"


def observe_marker(directory, phase, process, stack_regions):
    ready = directory / f"{phase}.ready"
    release = directory / f"{phase}.release"
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f"instrumented exit stopped at {phase}")
        try:
            marker = ready.read_bytes()
        except FileNotFoundError:
            marker = b""
        if marker == (phase + "\n").encode():
            snapshot = stack_regions(process.pid)
            if not snapshot["stack_regions"]:
                raise RuntimeError(f"no observed stack at {phase}")
            temporary = directory / "release.tmp"
            with temporary.open("xb") as handle:
                handle.write(b"release\n")
            temporary.replace(release)
            return snapshot
        time.sleep(.01)
    raise RuntimeError(f"instrumented exit did not reach {phase}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()

    startup = runpy.run_path(str(args.repo / "scripts/auth_resource_startup_stacks.py"))
    stack_regions = runpy.run_path(str(args.repo / "docs/experiments/relay-preconfig-regions.py"))["stack_regions"]
    namespace = startup["collect"].__globals__
    profile = namespace["profile"]
    stack_type = profile.echo.soak.Stack
    start_device = stack_type.start_device
    wait_serving = profile.echo.soak.wait_serving
    clients = profile.echo.clients
    os.environ["TOKIO_WORKER_THREADS"] = "1"

    def region_memory(process, *, per_thread=False):
        sample = stack_regions(process.pid)
        pages = sum(row["dirtied_pages"] + row["swapped_out_pages"] for row in sample["stack_regions"])
        kib = pages * sample["page_bytes"] / 1024
        return {"stack_kib": kib, "stack_kib_by_thread": {"unattributed": kib}}

    namespace["stack_sample"] = lambda _lib, proc: region_memory(proc)
    profile.memory = region_memory
    workload = argparse.Namespace(streams=64, size=1024, rounds=16, stack_details=True,
                                 skip_ready_memory=False, timing_only=False, after_close=True)

    for repeat in range(1, 4):
        variants = ("http-warmup", "websocket-only")
        for variant in variants[::1 if repeat % 2 else -1]:
            markers = {}
            stages_at_boundary = {}
            with tempfile.TemporaryDirectory(prefix="exit-handoff-marker-") as room:
                directory = Path(room)
                exit_process = None

                def instrumented_device(stack, name):
                    nonlocal exit_process
                    with patch.dict(os.environ, {MARKER_ENV: str(directory)}):
                        start_device(stack, name)
                    exit_process = stack.devices[name]["proc"]
                    for phase in PHASES:
                        markers[phase] = observe_marker(directory, phase, exit_process, stack_regions)

                async def observe_before_warmup(stack, *args, **kwargs):
                    await asyncio.sleep(1)
                    profile.settled(stack, 0)
                    stages_at_boundary["authenticated_idle"] = region_memory(exit_process)
                    if variant == "websocket-only":
                        return 0
                    result = await wait_serving(stack, *args, **kwargs)
                    stages_at_boundary["after_http_warmup"] = region_memory(exit_process)
                    return result

                @asynccontextmanager
                async def observe_websocket_upgrades(*args, **kwargs):
                    async with clients(*args, **kwargs) as sockets:
                        await asyncio.sleep(.15)
                        stages_at_boundary["after_websocket_upgrades"] = region_memory(exit_process)
                        yield sockets

                with patch.object(stack_type, "start_device", instrumented_device), patch.object(
                    profile.echo.soak, "wait_serving", observe_before_warmup
                ), patch.object(profile.echo, "clients", observe_websocket_upgrades):
                    stages, verified = startup["collect"](args.candidate, workload, extra_idle=False)
                if tuple(markers) != PHASES or verified != 1024 or any(directory.iterdir()):
                    raise RuntimeError("incomplete warm-up attribution fixture")
                if ("after_http_warmup" in stages_at_boundary) != (variant == "http-warmup"):
                    raise RuntimeError("unexpected warm-up boundary coverage")
                print(json.dumps({
                    "repeat": repeat, "variant": variant, "exchanges": verified,
                    "instrumented_markers": markers, "boundaries": stages_at_boundary,
                    "stages": stages,
                }), flush=True)


if __name__ == "__main__":
    main()
