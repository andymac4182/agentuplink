"""Observe a pinned exit's startup stack while its version output is blocked."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import time


def probe(binary, stack_regions):
    reader, writer = os.pipe()
    try:
        os.set_blocking(writer, False)
        prefix = 0
        while prefix < 1024 * 1024:
            try:
                prefix += os.write(writer, b"\x00" * 4096)
            except BlockingIOError:
                break
        else:
            raise RuntimeError("could not bound the synthetic pipe")
        while True:
            try:
                prefix += os.write(writer, b"\x00")
            except BlockingIOError:
                break
        os.set_blocking(writer, True)
        with subprocess.Popen(
            [binary, "--version"], stdin=subprocess.DEVNULL,
            stdout=writer, stderr=subprocess.PIPE,
            env=os.environ | {"TOKIO_WORKER_THREADS": "1"},
        ) as exit_node:
            try:
                os.close(writer)
                writer = None
                time.sleep(.10)
                if exit_node.poll() is not None:
                    raise RuntimeError("exit terminated before version output was released")
                stacks = stack_regions(exit_node.pid)
                output = bytearray()
                os.set_blocking(reader, False)
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    try:
                        chunk = os.read(reader, 65536)
                    except BlockingIOError:
                        time.sleep(.01)
                    else:
                        if not chunk:
                            break
                        output.extend(chunk)
                else:
                    raise RuntimeError("exit did not close its output")
                _, error = exit_node.communicate(timeout=3)
                if (exit_node.returncode != 0 or error or
                    output[:prefix] != b"\x00" * prefix or
                    not output[prefix:].startswith(b"tunnel-exit-node ")):
                    raise RuntimeError("exit did not emit its version after the pipe drained")
                return stacks
            finally:
                if exit_node.poll() is None:
                    exit_node.kill()
                    exit_node.wait(timeout=3)
    finally:
        os.close(reader)
        if writer is not None:
            os.close(writer)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("region_reader", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--sha256", required=True)
    args = parser.parse_args()
    with args.binary.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()
    if digest != args.sha256:
        parser.error("exit executable hash differs from its pin")
    stack_regions = runpy.run_path(str(args.region_reader))["stack_regions"]
    for repeat in range(1, 4):
        record = probe(args.binary.resolve(), stack_regions)
        print(json.dumps(dict(repeat=repeat, **record)), flush=True)


if __name__ == "__main__":
    main()
