"""Compare two release tunnel-exit-core test binaries on the blocked-output probe."""
import argparse
import csv
import os
import select
import subprocess
import sys
import time
from pathlib import Path

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from auth_resource_profile import counters, delta, libproc, memory


def expect(child, expected):
    while select.select([child.stdout], [], [], 20)[0]:
        line = child.stdout.readline()
        if not line:
            break
        if line.strip() == expected:
            return
    raise RuntimeError(f"missing probe barrier {expected}")


def sample(lib, binary, snapshot):
    command = [binary, "credit_blocked_output_cost", "--nocapture"]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          env=dict(os.environ, TUNNEL_PROFILE_BLOCKED_OUTPUT="1"), bufsize=0) as child:
        try:
            expect(child, b"blocked 127")
            row = {}
            for name, token in [("idle", b"start"), ("sibling", b"sibling")]:
                before = counters(lib, child.pid)
                start = time.perf_counter_ns()
                child.stdin.write(token + b"\n")
                expect(child, name.encode() + b" verified")
                elapsed = time.perf_counter_ns() - start
                values = delta(before, counters(lib, child.pid))
                for key in ("instructions", "switches"):
                    row[name + "_" + key] = values[key]
                row[name + "_ns"] = elapsed
                if snapshot and name == "idle":
                    row.update(memory(child))
            child.communicate(b"stop\n", timeout=10)
            if child.returncode:
                raise RuntimeError("probe failed")
            return row
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    lib = libproc()
    order = [("baseline", args.baseline), ("candidate", args.candidate)]
    writer = None
    for pair in range(1, 6):
        for name, binary in order:
            row = dict(pair=pair, build=name, iterations=100_000,
                       **sample(lib, binary.resolve(), pair <= 3))
            if writer is None:
                writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
                writer.writeheader()
            writer.writerow(row)
        order.reverse()


if __name__ == "__main__":
    main()
