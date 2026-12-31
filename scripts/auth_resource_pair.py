"""Run the two matched authenticated echo workloads used by the resource gate."""

import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys


CASES = ((64, 1024), (32, 16384))
BUILDS = ("base", "candidate")
ROUNDS = 512
SIDES = ("relay", "exit")
REDIS_TRANSPORTS = ("off", "maintenance", "authorization")


def sample(build, streams, size, redis_transport=None):
    command = [
        sys.executable, "-IB", Path(__file__).with_name("auth_resource_profile.py"),
        build, "--streams", str(streams), "--size", str(size),
        "--rounds", str(ROUNDS), "--stack-details", "--after-close",
    ]
    if redis_transport is not None:
        command.extend(("--redis-transport", redis_transport))
    result = json.loads(subprocess.check_output(
        command, env={**os.environ, "TOKIO_WORKER_THREADS": "1"},
    ))
    if (result["workers"], result["streams"], result["size"], result["count"]) != (
        "1", streams, size, streams * ROUNDS,
    ):
        raise ValueError("profiler returned a different workload")
    if result["redis_transport"] != (redis_transport or "default") or result["device_quiet_tls"]:
        raise ValueError("profiler returned a different transport")
    return result


def row(result, pair, build):
    values = dict(pair=pair, build=build)
    for key in ("streams", "size", "count", "workers", "elapsed_ns", "p50_ns", "p99_ns"):
        values[key] = result[key]
    for side in SIDES:
        server = result[side]
        for key in ("instructions", "switches", "unix_calls", "mach_calls", "threads"):
            values[f"{side}_{key}"] = server[key]
        for phase, snapshot in (
            ("before_open", server["before_open"]),
            ("open", server),
            ("after_close", server["after_close"]),
        ):
            if snapshot["stack_kib"] != sum(snapshot["stack_kib_by_thread"].values()):
                raise ValueError(f"inconsistent {side} stack measurement at {phase}")
            for key in ("heap_bytes", "stack_kib"):
                values[f"{side}_{phase}_{key}"] = snapshot[key]
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--pairs", type=int, default=4)
    parser.add_argument(
        "--redis-transports", nargs=2, choices=REDIS_TRANSPORTS,
        metavar=("BASE", "CANDIDATE"),
        help="select the existing Redis lane transport for each arm",
    )
    args = parser.parse_args()
    if args.pairs < 2 or args.pairs % 2:
        parser.error("use an even number of pairs (at least two)")
    directories = {"base": args.base.resolve(), "candidate": args.candidate.resolve()}
    transports = dict(zip(BUILDS, args.redis_transports or (None, None), strict=True))
    if (directories["base"] == directories["candidate"]
            and transports["base"] == transports["candidate"]):
        parser.error("vary the binary directory or the Redis transport between arms")
    writer = None
    for pair in range(1, args.pairs + 1):
        order = 1 if pair % 2 else -1
        for streams, size in CASES[::order]:
            for build in BUILDS[::order]:
                result = sample(directories[build], streams, size, transports[build])
                values = row(result, pair, build)
                if args.redis_transports is not None:
                    values["redis_transport"] = result["redis_transport"]
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=values, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(values)
                sys.stdout.flush()


if __name__ == "__main__":
    main()
