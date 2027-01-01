"""Compare combined counters for exit event capacities at a fixed split relay limit."""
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
EXIT_IDLE = "AGENTUPLINK_PROFILE_EXIT_IO_EVENTS"
EXIT_BUSY = "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS"
RELAY_SETTINGS = {IDLE: "512", BUSY: "32"}
ARMS = (
    ("default", {}),
    ("split", {EXIT_IDLE: "64", EXIT_BUSY: "8"}),
    ("flat", {EXIT_IDLE: "64"}),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--composition", action="store_true",
                        help="compare both runtime defaults with both split limits")
    args = parser.parse_args()
    if any(name in os.environ for name in (IDLE, BUSY, EXIT_IDLE, EXIT_BUSY)):
        parser.error("unset all experiment limits before the comparison")
    sys.path.insert(0, str(args.repo.resolve() / "scripts"))
    from auth_resource_pair import CASES, ROUNDS

    writer = None
    relay_settings = RELAY_SETTINGS
    orders = permutations(ARMS)
    if args.composition:
        relay_settings = {}
        arms = (("default", {}), ("split", {**RELAY_SETTINGS, **ARMS[1][1]}))
        orders = iter((arms, arms[::-1], arms, arms[::-1]))
    for block, order in enumerate(orders, 1):
        workloads = CASES if block % 2 else CASES[::-1]
        for streams, size in workloads:
            for label, settings in order:
                command = [
                    sys.executable, "-IB", args.repo / "scripts/auth_resource_profile.py",
                    args.binaries, "--streams", str(streams), "--size", str(size),
                    "--rounds", str(ROUNDS), "--timing-only",
                ]
                env = {**os.environ, "TOKIO_WORKER_THREADS": "1", **relay_settings, **settings}
                result = json.loads(subprocess.check_output(command, env=env))
                expected = ("1", streams, size, streams * ROUNDS, "default", False)
                fields = ("workers", "streams", "size", "count", "redis_transport", "device_quiet_tls")
                if tuple(result[key] for key in fields) != expected:
                    raise RuntimeError("profiler measured a different workload")
                row = {
                    "block": block, "build": label,
                    "idle_events": settings.get(EXIT_IDLE, "default"),
                    "busy_events": settings.get(EXIT_BUSY, "same"),
                }
                if args.composition:
                    row["relay_idle_events"] = settings.get(IDLE, "default")
                    row["relay_busy_events"] = settings.get(BUSY, "same")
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
