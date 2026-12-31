"""Compare macOS touched stack while a transient worker is live and after join."""
import json
from pathlib import Path
import select
import subprocess
import sys

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import auth_resource_startup_stacks as profile

worker = Path(__file__).with_name("worker.py")
lib = profile.profile.libproc()
for trial in range(1, 4):
    with subprocess.Popen([sys.executable, "-IB", str(worker)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as process:
        try:
            for phase in ("ready", "touched", "joined"):
                if not select.select([process.stdout], [], [], 8)[0] or process.stdout.readline().strip() != phase:
                    raise RuntimeError(f"worker did not reach {phase}")
                sample = profile.stack_sample(lib, process)
                print(json.dumps({"trial": trial, "phase": phase, **sample}), flush=True)
                process.stdin.write("\n")
                process.stdin.flush()
            if process.wait(timeout=5):
                raise RuntimeError("worker exited unsuccessfully")
        finally:
            if process.poll() is None:
                process.kill()
