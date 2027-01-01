"""Compare staged and vectored TLS writes using macOS process counters."""

import argparse
import csv
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.root.resolve() / "scripts"))
    from auth_resource_profile import counters, delta, libproc
    from record_cost import line

    rounds = 4096
    lib = libproc()
    shapes = {}
    output = csv.writer(sys.stdout, lineterminator="\n")
    output.writerow(("pair", "size", "mode", "verified", "suite", "wire_bytes", "instructions"))
    for pair in range(4):
        sizes = (1024, 16384) if pair % 2 == 0 else (16384, 1024)
        modes = ("staged", "vectored") if pair % 2 == 0 else ("vectored", "staged")
        for size in sizes:
            for mode in modes:
                with subprocess.Popen(
                    [args.binary.resolve(), str(size), str(rounds), mode],
                    text=True, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                ) as child:
                    try:
                        ready = line(child)
                        state, suite, wire_bytes = ready.split()
                        if state != "ready" or not suite.startswith("TLS13_") or int(wire_bytes) <= size:
                            raise RuntimeError("invalid TLS 1.3 record fixture")
                        shape = (suite, wire_bytes)
                        if shapes.setdefault(size, shape) != shape:
                            raise RuntimeError("negotiated suite or encrypted length changed")
                        before = counters(lib, child.pid)
                        print("start", file=child.stdin, flush=True)
                        if line(child) != f"verified {rounds}":
                            raise RuntimeError("incomplete record verification")
                        measured = delta(before, counters(lib, child.pid))
                        child.communicate("stop\n", timeout=5)
                        if child.returncode:
                            raise RuntimeError("record probe did not exit cleanly")
                    finally:
                        if child.poll() is None:
                            child.kill()
                            child.wait()
                output.writerow((pair + 1, size, mode, rounds, suite, wire_bytes,
                                 measured["instructions"]))
                sys.stdout.flush()


if __name__ == "__main__":
    main()
