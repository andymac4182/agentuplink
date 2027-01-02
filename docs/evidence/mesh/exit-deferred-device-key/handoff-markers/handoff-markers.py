"""Sample disposable instrumented exits at the runtime handoff markers."""

import argparse
import json
import os
from pathlib import Path
import runpy
import tempfile
import time
from unittest.mock import patch

PHASES = ("after-bootstrap-join", "before-first-main-poll")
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
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()

    startup = runpy.run_path(str(args.repo / "scripts/auth_resource_startup_stacks.py"))
    stack_regions = runpy.run_path(str(args.repo / "docs/experiments/relay-preconfig-regions.py"))["stack_regions"]
    namespace = startup["collect"].__globals__
    profile = namespace["profile"]
    stack_type = profile.echo.soak.Stack
    start_device = stack_type.start_device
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

    for pair in range(1, 4):
        arms = (("base", args.control), ("candidate", args.candidate))
        for arm, binaries in arms[::1 if pair % 2 else -1]:
            markers = {}
            with tempfile.TemporaryDirectory(prefix="exit-handoff-marker-") as room:
                directory = Path(room)

                def instrumented_device(stack, name):
                    with patch.dict(os.environ, {MARKER_ENV: str(directory)}):
                        start_device(stack, name)
                    process = stack.devices[name]["proc"]
                    for phase in PHASES:
                        markers[phase] = observe_marker(directory, phase, process, stack_regions)

                with patch.object(stack_type, "start_device", instrumented_device):
                    stages, verified = startup["collect"](binaries, workload, extra_idle=False)
                if tuple(markers) != PHASES or verified != 1024 or any(directory.iterdir()):
                    raise RuntimeError("incomplete instrumented handoff fixture")
                print(json.dumps({
                    "pair": pair, "arm": arm, "exchanges": verified,
                    "instrumented_markers": markers, "stages": stages,
                }), flush=True)


if __name__ == "__main__":
    main()
