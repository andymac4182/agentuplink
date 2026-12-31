"""Compare two macOS tunnel-catalog test binaries built with redis_lane_profile.rs."""
import argparse
import csv
import os
from pathlib import Path
import subprocess
import sys
from threading import Timer

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile


def wait_for(process, tag):
    for line in process.stdout:
        if tag in line:
            return line
    raise RuntimeError(f"lane test ended before {tag}")


def resume(process):
    process.stdin.write("go\n")
    process.stdin.flush()


def sample(lib, path, width):
    command = [path.resolve(), "profile_lane", "--ignored", "--nocapture", "--test-threads=1"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=dict(os.environ, LANE_WIDTH=str(width)), text=True) as process:
        limit = Timer(90, process.kill)
        limit.start()
        try:
            wait_for(process, "ready")
            before = profile.counters(lib, process.pid)
            resume(process)
            elapsed = int(wait_for(process, "elapsed ").split("elapsed ")[1])
            wait_for(process, "finished")
            after = profile.counters(lib, process.pid)
            result = dict(commands=32768, elapsed_ns=elapsed,
                          **profile.delta(before, after), **profile.memory(process))
            resume(process)
            output, _ = process.communicate()
            if process.returncode or "1 passed" not in output:
                raise RuntimeError("lane test failed to verify all replies")
            return result
        finally:
            limit.cancel()
            if process.poll() is None:
                process.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS")
    lib = profile.libproc()
    rows = []
    for pair in range(1, 4):
        for width in (1, 4):
            builds = ("control", "candidate")
            for name in (builds[::-1] if pair == 2 else builds):
                result = sample(lib, getattr(args, name), width)
                rows.append(dict(build=name, width=width, pair=pair, **result))
    writer = csv.DictWriter(sys.stdout, fieldnames=list(rows[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)


if __name__ == "__main__":
    main()
