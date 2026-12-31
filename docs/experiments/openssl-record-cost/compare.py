"""Compare the two verified TLS fixtures without opening any sockets."""

import argparse
import csv
import os
from pathlib import Path
import select
import subprocess
import sys

from auth_resource_profile import counters, delta, libproc

ROUNDS = 512


def receive(process, expected):
    assert select.select([process.stdout], [], [], 5)[0], "TLS fixture response timed out"
    assert process.stdout.readline() == expected, "unexpected TLS fixture response"


def sample(command):
    environment = dict(os.environ)
    environment.pop("AGENTUPLINK_RECORD_BACKEND", None)
    process = subprocess.Popen(
        ["nice", "-n", "10", *command],
        env=environment, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    )
    try:
        receive(process, b"ready TLS13_AES_256_GCM_SHA384\n")
        lib = libproc()
        before = counters(lib, process.pid)
        process.stdin.write(b"start\n")
        process.stdin.flush()
        receive(process, f"verified {ROUNDS}\n".encode())
        result = delta(before, counters(lib, process.pid))
        process.stdin.write(b"stop\n")
        process.stdin.flush()
        assert process.wait(timeout=5) == 0, "TLS fixture failed on exit"
        return result["instructions"]
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdin.close()
        process.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("aws_lc", type=Path)
    parser.add_argument("openssl", type=Path)
    parser.add_argument("certificate", type=Path)
    parser.add_argument("key", type=Path)
    args = parser.parse_args()
    commands = {
        "aws-lc": [args.aws_lc.resolve()],
        "openssl": [args.openssl.resolve(), args.certificate.resolve(), args.key.resolve()],
    }
    writer = csv.writer(sys.stdout, lineterminator="\n")
    writer.writerow(("size", "pair", "implementation", "verified", "instructions"))
    for size in (1024, 16384):
        for pair in range(1, 5):
            order = list(commands) if pair % 2 else list(reversed(commands))
            for implementation in order:
                command = [*commands[implementation], str(size), str(ROUNDS)]
                if implementation == "aws-lc":
                    command.append("unbuffered-borrowed")
                writer.writerow((size, pair, implementation, ROUNDS, sample(command)))


if __name__ == "__main__":
    main()
