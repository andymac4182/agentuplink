"""Compare verified echo timing and process counters without memory inspection."""

from argparse import ArgumentParser
import csv
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from auth_resource_pair import CASES, ROUNDS


HELPER = "AGENTUPLINK_PROFILE_TLS_HELPER"


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--stock", type=Path)
    args = parser.parse_args()
    if HELPER in os.environ:
        parser.error(f"unset {HELPER} before running the comparison")
    builds = (
        ("base", args.stock or args.binaries, {}),
        ("candidate", args.binaries, {HELPER: "1"}),
    )
    writer = None
    for pair in range(1, 5):
        order = 1 if pair % 2 else -1
        for streams, size in CASES[::order]:
            for label, binary_dir, setting in builds[::order]:
                command = [
                    sys.executable, "-IB", args.repo / "scripts/auth_resource_profile.py",
                    binary_dir, "--streams", str(streams), "--size", str(size),
                    "--rounds", str(ROUNDS), "--timing-only",
                ]
                env = {**os.environ, "TOKIO_WORKER_THREADS": "1", **setting}
                result = json.loads(subprocess.check_output(command, env=env))
                expected = ("1", streams, size, streams * ROUNDS, "default", False)
                fields = ("workers", "streams", "size", "count", "redis_transport", "device_quiet_tls")
                if tuple(result[key] for key in fields) != expected:
                    raise RuntimeError("profiler returned a different workload")
                row = {"pair": pair, "build": label}
                fields = ("streams", "size", "count", "workers", "elapsed_ns", "p50_ns", "p99_ns")
                row.update((field, result[field]) for field in fields)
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
