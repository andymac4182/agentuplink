"""Check aggregate live heap against known, live synthetic allocations."""
from argparse import ArgumentParser
from contextlib import closing
import json
from pathlib import Path
import runpy
import subprocess

parser = ArgumentParser(description=__doc__)
parser.add_argument("binary", type=Path)
parser.add_argument("library", type=Path)
args = parser.parse_args()
directory = Path(__file__).resolve().parent
probe = runpy.run_path(str(directory / "heap-reporter.py"))
process, reporter = probe["launch"](
    [args.binary.resolve(strict=True)], args.library,
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
)
with process, closing(reporter):
    def ready():
        if probe["read_bytes"](process.stdout.fileno(), 1, 3) != b"R":
            raise RuntimeError("owned C fixture did not reach a barrier")

    def command(message):
        process.stdin.write(message)
        process.stdin.flush()
        ready()

    try:
        ready()
        ready_heap = reporter.memory()
        for repeat in range(1, 5):
            command(b"a")
            allocated = reporter.memory()
            command(b"f")
            freed = reporter.memory()
            delta = allocated["live_bytes"] - ready_heap["live_bytes"]
            assert delta == 32 * 65536, (ready_heap, allocated)
            assert freed["live_bytes"] == ready_heap["live_bytes"], (ready_heap, freed)
            print(json.dumps({
                "repeat": repeat, "requested_live_delta": 32 * 65536,
                "ready": ready_heap, "allocated": allocated, "freed": freed,
            }), flush=True)
        process.stdin.close()
        if process.wait(timeout=3):
            raise RuntimeError("owned C fixture failed")
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
