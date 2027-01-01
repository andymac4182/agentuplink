"""Compare a native AES-GCM API probe with the existing in-memory TLS fixture."""
import argparse
import csv
import os
from pathlib import Path
import select
import subprocess
import sys


def receive(process, expected):
    if not select.select([process.stdout], [], [], 15)[0]:
        raise TimeoutError("record probe did not reply")
    if process.stdout.readline() != expected:
        raise ValueError("record probe returned unexpected output")


def sample(libproc, counters, command, expected, rounds):
    with subprocess.Popen(["nice", "-n", "10", *command],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
        try:
            receive(child, expected)
            before = counters(libproc, child.pid)[0]
            child.stdin.write(b"start\n")
            child.stdin.flush()
            receive(child, f"verified {rounds}\n".encode())
            instructions = counters(libproc, child.pid)[0] - before
            child.stdin.write(b"stop\n")
            child.stdin.flush()
            if instructions <= 0 or child.wait(timeout=5):
                raise RuntimeError("record probe counter or exit was invalid")
            return instructions
        finally:
            if child.poll() is None:
                child.kill()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("native", type=Path)
    parser.add_argument("tls", type=Path)
    parser.add_argument("--in-place", type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.checkout.resolve() / "scripts"))
    from auth_resource_profile import counters, libproc

    os.environ.pop("AGENTUPLINK_RECORD_BACKEND", None)
    os.environ.pop("AGENTUPLINK_RECORD_TLS_SUITE", None)
    system = libproc()
    rounds = 512
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("pair", "payload_bytes", "workload", "verified", "instructions"))
    for pair in range(1, 5):
        order = 1 if pair % 2 else -1
        for size in (1024, 16384)[::order]:
            common = [str(size), str(rounds)]
            choices = (
                ("cryptokit-aes-gcm", [args.native.resolve(), *common], b"ready AES_256_GCM\n"),
                ("aws-lc-tls", [args.tls.resolve(), *common, "unbuffered-borrowed"],
                 b"ready TLS13_AES_256_GCM_SHA384\n"),
            )
            if args.in_place is not None:
                choices += (("cryptokit-in-place", [args.in_place.resolve(), *common],
                             b"ready AES_256_GCM_IN_PLACE\n"),)
            for name, command, expected in choices[::order]:
                instructions = sample(system, counters, command, expected, rounds)
                writer.writerow((pair, size, name, rounds, instructions))
                sys.stdout.flush()


if __name__ == "__main__":
    main()
