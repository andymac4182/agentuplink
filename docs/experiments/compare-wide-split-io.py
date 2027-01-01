"""Compare combined counters for flat and split relay I/O event capacities."""
import argparse
import csv
from itertools import permutations
import json
import os
from pathlib import Path
import subprocess
import sys

IDLE = "AGENTUPLINK_PROFILE_IO_EVENTS"
BUSY = "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS"
ARMS = (
    ("default", {}),
    ("split", {IDLE: "256", BUSY: "32"}),
    ("wide", {IDLE: "512", BUSY: "32"}),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binaries", type=Path)
    args = parser.parse_args()
    if IDLE in os.environ or BUSY in os.environ:
        parser.error("unset both experiment limits before the comparison")
    sys.path.insert(0, str(args.repo.resolve() / "scripts"))
    from auth_resource_pair import CASES, ROUNDS

    writer = None
    for block, order in enumerate(permutations(ARMS), 1):
        workloads = CASES if block % 2 else CASES[::-1]
        for streams, size in workloads:
            for label, settings in order:
                command = [
                    sys.executable, "-IB", args.repo / "scripts/auth_resource_profile.py",
                    args.binaries, "--streams", str(streams), "--size", str(size),
                    "--rounds", str(ROUNDS), "--timing-only",
                ]
                env = {**os.environ, "TOKIO_WORKER_THREADS": "1", **settings}
                result = json.loads(subprocess.check_output(command, env=env))
                expected = ("1", streams, size, streams * ROUNDS, "default", False)
                fields = ("workers", "streams", "size", "count", "redis_transport", "device_quiet_tls")
                if tuple(result[key] for key in fields) != expected:
                    raise RuntimeError("profiler measured a different workload")
                row = {
                    "block": block, "build": label,
                    "idle_events": settings.get(IDLE, "default"),
                    "busy_events": settings.get(BUSY, "same"),
                }
                for field in ("streams", "size", "count", "workers", "elapsed_ns", "p50_ns", "p99_ns"):
                    row[field] = result[field]
                for server in ("relay", "exit"):
                    for metric in ("instructions", "switches", "unix_calls", "mach_calls", "threads"):
                        row[f"{server}_{metric}"] = result[server][metric]
                if writer is None:
                    writer = csv.DictWriter(sys.stdout, fieldnames=row, lineterminator="\n")
                    writer.writeheader()
                writer.writerow(row)
                sys.stdout.flush()


if __name__ == "__main__":
    main()
