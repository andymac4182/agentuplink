"""Check native memory inspection on idle, authenticated fixture servers."""

import contextlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
import time
from unittest.mock import patch

repo, binaries = (Path(value).resolve() for value in sys.argv[1:])
os.environ["TOKIO_WORKER_THREADS"] = "1"
loaded = runpy.run_path(str(repo / "scripts/auth_resource_profile.py"))
profile = loaded["run"].__globals__
check_output = subprocess.check_output


def bounded_output(command, **kwargs):
    kwargs["timeout"] = min(kwargs["timeout"], 6)
    return check_output(command, **kwargs)


results = {}
with (
    contextlib.redirect_stdout(sys.stderr),
    profile["echo"].fixture(binaries, 4 * 1024**2) as fixture,
):
    time.sleep(0.45)
    profile["settled"](fixture, 0)
    for name, process in (("relay", fixture.relay), ("exit", fixture.devices["a"]["proc"])):
        results[name] = {}
        try:
            with patch.object(subprocess, "check_output", bounded_output):
                live = profile["probe"].live_heap_bytes(process)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, ValueError) as error:
            results[name]["heap"] = type(error).__name__
        else:
            results[name]["heap_bytes"] = live
        try:
            vmmap = bounded_output(
                ["/usr/bin/vmmap", "-wide", "-pages", "-forkCorpse", str(process.pid)],
                text=True, timeout=6,
            )
            threads = profile["probe"].stack_pages(vmmap)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, ValueError) as error:
            results[name]["vmmap"] = type(error).__name__
        else:
            results[name]["stack_kib_by_thread"] = threads
            results[name]["stack_kib"] = sum(threads.values())
    profile["settled"](fixture, 0)
print(json.dumps(results, indent=2, sort_keys=True))
