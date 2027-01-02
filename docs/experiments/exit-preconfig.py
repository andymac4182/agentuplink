"""Observe exit stack regions at config read without opening network sockets."""

import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import tempfile
import time


def probe(binary, command, stack_regions):
    environment = os.environ | {"TOKIO_WORKER_THREADS": "1", "RUST_LOG": "warn"}
    with tempfile.TemporaryDirectory(prefix="exit-preconfig-") as folder:
        config = Path(folder) / "synthetic.toml"
        os.mkfifo(config, 0o600)
        with subprocess.Popen(
            [binary, *command, "--config", config, "--json"], env=environment,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ) as process:
            try:
                deadline = time.monotonic() + 5
                while process.poll() is None and time.monotonic() < deadline:
                    try:
                        writer = os.open(config, os.O_WRONLY | os.O_NONBLOCK)
                    except OSError as error:
                        if error.errno != errno.ENXIO:
                            raise
                        time.sleep(.025)
                    else:
                        break
                else:
                    raise RuntimeError("exit did not reach the private configuration FIFO")
                with os.fdopen(writer, "wb") as release:
                    stacks = stack_regions(process.pid)
                    if not stacks["stack_regions"]:
                        raise RuntimeError("exit had no observed stack regions")
                    release.write(b"[invalid\n")
                stdout, _ = process.communicate(timeout=5)
                diagnostic = json.loads(stdout)
                if (process.returncode, diagnostic["command"], diagnostic["ok"],
                    diagnostic["error"]["code"]) != (2, " ".join(command), False, "CONFIG_ERROR"):
                    raise RuntimeError("exit did not reject the invalid synthetic configuration")
                return stacks
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=3)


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
        for command in (("config", "check"), ("connect",)):
            record = probe(args.binary.resolve(), command, stack_regions)
            print(json.dumps(dict(command=" ".join(command), repeat=repeat, **record)), flush=True)


if __name__ == "__main__":
    main()
