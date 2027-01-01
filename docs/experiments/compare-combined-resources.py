"""Compare combined counters for the published release and the combined resource experiments."""
import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys

IDLE = "AGENTUPLINK_PROFILE_IO_EVENTS"
BUSY = "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS"
EXIT_IDLE = "AGENTUPLINK_PROFILE_EXIT_IO_EVENTS"
EXIT_BUSY = "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS"
SPLIT_LIMITS = {IDLE: "512", BUSY: "32", EXIT_IDLE: "64", EXIT_BUSY: "8"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--factorial", action="store_true",
                        help="run each workload-order and arm-order combination twice")
    parser.add_argument("--fixed-profile", action="store_true",
                        help="enable the same profiling settings in both binary sets")
    args = parser.parse_args()
    helper = "AGENTUPLINK_PROFILE_TLS_HELPER"
    if any(name in os.environ for name in (IDLE, BUSY, EXIT_IDLE, EXIT_BUSY, helper)):
        parser.error("unset all experiment limits before the comparison")
    sys.path.insert(0, str(args.repo.resolve() / "scripts"))
    from auth_resource_pair import CASES, ROUNDS

    writer = None
    settings = {**SPLIT_LIMITS, helper: "1"}
    arms = (("default", settings if args.fixed_profile else {}), ("split", settings))
    directions = ((1, 1), (-1, -1), (1, 1), (-1, -1))
    if args.factorial:
        first_half = ((1, 1), (-1, -1), (1, -1), (-1, 1))
        directions = first_half + first_half[::-1]
    for block, (case_direction, arm_direction) in enumerate(directions, 1):
        workloads = CASES[::case_direction]
        order = arms[::arm_direction]
        for streams, size in workloads:
            for label, settings in order:
                binaries = args.binaries if label == "default" else args.candidate
                command = [
                    sys.executable, "-IB", args.repo / "scripts/auth_resource_profile.py",
                    binaries, "--streams", str(streams), "--size", str(size),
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
                    "idle_events": settings.get(EXIT_IDLE, "default"),
                    "busy_events": settings.get(EXIT_BUSY, "same"),
                }
                row["relay_idle_events"] = settings.get(IDLE, "default")
                row["relay_busy_events"] = settings.get(BUSY, "same")
                row["tls_helper"] = helper in settings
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
