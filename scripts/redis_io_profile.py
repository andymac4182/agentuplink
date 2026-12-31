"""Compare two redis_io_profile binaries using disposable loopback Redis over TLS."""

import argparse
import contextlib
import csv
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from threading import Timer
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile

soak = profile.echo.soak


def sample(lib, stack, binary, width, size, rounds):
    command = [
        binary, stack.work / "redis-ca.pem", str(stack.forwarder_port),
        str(width), str(size), str(rounds),
    ]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as process:
        timer = Timer(180, process.kill)
        timer.start()
        try:
            if process.stdout.readline().strip() != "ready":
                raise RuntimeError("Redis warm-up failed")
            before = profile.counters(lib, process.pid)
            print("go", file=process.stdin, flush=True)
            stats = process.stdout.readline().split()
            if process.stdout.readline().strip() != "finished":
                raise RuntimeError("Redis measurement failed")
            after = profile.counters(lib, process.pid)
            elapsed, p50, p99 = map(int, stats)
            result = dict(
                width=width, size=size, commands=width * rounds, elapsed_ns=elapsed,
                p50_batch_ns=p50, p99_batch_ns=p99, **profile.delta(before, after),
                **profile.memory(process),
            )
            print("go", file=process.stdin, flush=True)
            if process.wait():
                raise RuntimeError("Redis client exited unsuccessfully")
            return result
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()


@contextlib.contextmanager
def fixture():
    with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as cleanup:
        port = soak.free_port()
        redis = subprocess.Popen([
            "redis-server", "--bind", "127.0.0.1", "--port", str(port),
            "--save", "", "--appendonly", "no", "--dir", tmp,
        ], stdout=subprocess.DEVNULL)
        cleanup.callback(redis.wait, timeout=10)
        cleanup.callback(redis.terminate)
        stack = soak.Stack(Path(tmp), Path(tmp), ("127.0.0.1", port),
                           "e2e", uuid.uuid4().hex[:12])
        cleanup.callback(stack.close)
        stack.pki()
        if redis.poll() is not None:
            raise RuntimeError("Disposable Redis failed to start")
        stack.start_forwarder()
        yield stack


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path)
    parser.add_argument("compact", type=Path)
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS")
    os.umask(0o077)
    builds = [("stock", args.stock.resolve()), ("compact", args.compact.resolve())]
    lib = profile.libproc()
    results = []
    with contextlib.redirect_stdout(sys.stderr), fixture() as stack:
        for pair in (1, 2, 3):
            for width, size, rounds in [(1, 64, 4096), (4, 1024, 2048), (4, 16384, 512)]:
                for name, binary in (builds[::-1] if pair == 2 else builds):
                    counters = sample(lib, stack, binary, width, size, rounds)
                    results.append(dict(pair=pair, build=name, **counters))
    writer = csv.DictWriter(sys.stdout, fieldnames=list(results[0]), lineterminator="\n")
    writer.writeheader()
    writer.writerows(results)


if __name__ == "__main__":
    main()
