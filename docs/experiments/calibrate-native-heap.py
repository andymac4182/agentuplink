"""Verify external live heap against a known allocation and release."""

import json
from pathlib import Path
import runpy
import select
import subprocess
import sys
from unittest.mock import patch

repo, fixture = (Path(value).resolve() for value in sys.argv[1:])
profiler = runpy.run_path(str(repo / "scripts/exit_resource_profile.py"))
snapshot = profiler["live_heap_bytes"]
check_output = subprocess.check_output


def bounded_heap(command, **kwargs):
    kwargs["timeout"] = min(kwargs["timeout"], 6)
    return check_output(command, **kwargs)


def ready(process):
    if not select.select([process.stdout], [], [], 3)[0] or process.stdout.read(1) != b"R":
        raise RuntimeError("allocator did not reach its expected checkpoint")


with subprocess.Popen([fixture], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as process:
    try:
        ready(process)
        with patch.object(subprocess, "check_output", bounded_heap):
            baseline = snapshot(process)
            process.stdin.write(b"a")
            ready(process)
            allocated = snapshot(process)
            process.stdin.write(b"f")
            ready(process)
            released = snapshot(process)
        process.stdin.close()
        if process.wait(timeout=3):
            raise RuntimeError("allocator fixture did not exit cleanly")
    finally:
        if process.poll() is None:
            process.terminate()

report = {
    "baseline_live_bytes": baseline,
    "allocated_live_bytes": allocated,
    "released_live_bytes": released,
    "allocation_delta_bytes": allocated - baseline,
    "release_delta_bytes": allocated - released,
}
print(json.dumps(report), flush=True)
if report["allocation_delta_bytes"] != 2 * 1024**2 or released != baseline:
    raise RuntimeError("heap returned an unexpected allocation or release delta")
