"""Inspect an identical process while its worker is parked and after it exits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import select
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("regions", type=Path)
parser.add_argument("executable", type=Path)
parser.add_argument("--sha256", required=True)
args = parser.parse_args()
with args.executable.open("rb") as source:
    if hashlib.file_digest(source, "sha256").hexdigest() != args.sha256:
        parser.error("executable hash differs from its pin")
sample = runpy.run_path(str(args.regions))["stack_regions"]

for repeat in range(1, 4):
    for mode in ("empty", "load"):
        with subprocess.Popen([args.executable.resolve()], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, env=os.environ | {
                                  "UPLINK_BRIDGE_BARRIER": mode,
                              }) as process:
            captures = []
            try:
                for stage in ("worker-ready", "worker-joined"):
                    if not select.select([process.stdout], [], [], 5)[0]:
                        raise RuntimeError(f"timed out waiting for {stage}")
                    if process.stdout.readline().decode().strip() != stage:
                        raise RuntimeError(f"missing expected {stage} barrier")
                    captures.append({"stage": stage, **sample(process.pid)})
                    process.stdin.write(b"y")
                    process.stdin.flush()
                if process.wait(timeout=5) != 0:
                    raise RuntimeError("control exited unsuccessfully")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        for record in captures:
            print(json.dumps({"repeat": repeat, "mode": mode, **record}), flush=True)
