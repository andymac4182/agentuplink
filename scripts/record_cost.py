"""Measure the release record_cost example between its two counter barriers."""

import argparse
import csv
from pathlib import Path
import select
import subprocess
import sys

if __name__ == "__main__" and sys.flags.isolated:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from auth_resource_profile import counters, delta, libproc


def line(child):
    if not select.select([child.stdout], [], [], 30)[0]:
        raise TimeoutError("record probe failed to reach barrier")
    return child.stdout.readline().strip()


def sample(lib, binary, size, count):
    with subprocess.Popen([binary, str(size), str(count)], text=True,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            ready = line(child)
            if not ready.startswith("ready TLS13_"):
                raise RuntimeError("missing TLS 1.3 negotiation")
            before = counters(lib, child.pid)
            print("start", file=child.stdin, flush=True)
            if line(child) != f"verified {count}":
                raise RuntimeError("incomplete transmission")
            values = delta(before, counters(lib, child.pid))
            child.communicate("stop\n", timeout=5)
            if child.returncode:
                raise RuntimeError("record probe failed to exit cleanly")
            return dict(suite=ready.split()[1], **values)
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS libproc")
    lib = libproc()
    sizes = [12, 1024, 4096, 16384, 32768, 65536]
    writer = None
    for pair, order in enumerate([sizes, sizes[::-1], sizes[2:] + sizes[:2]], 1):
        for size in order:
            row = dict(pair=pair, payload_bytes=size, count=4096,
                       **sample(lib, args.binary.resolve(), size, 4096))
            if writer is None:
                writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
                writer.writeheader()
            writer.writerow(row)


if __name__ == "__main__":
    main()
