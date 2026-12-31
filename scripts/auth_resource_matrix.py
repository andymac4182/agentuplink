"""Cross relay, exit and pre-client snapshot choices on the same authenticated workload."""

import argparse
import csv
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


# The eight combinations are a three-bit number: relay, exit, ready probe.
# Complementary rows reverse the order. Across eight blocks each combination
# occupies each position exactly once.
def trials(blocks):
    for block in range(blocks):
        mask = (0, 7, 3, 4, 1, 6, 2, 5)[block % 8]
        for position in range(8):
            case = position ^ mask
            yield block + 1, position + 1, case >> 2, (case >> 1) & 1, case & 1


def record(sample, trial, rounds):
    block, position, relay, exit_node, ready = trial
    if (sample["streams"], sample["size"], sample["workers"], sample["count"]) != (
            64, 1024, "1", 64 * rounds):
        raise ValueError("unexpected workload")
    if sample["redis_transport"] != "default" or sample["device_quiet_tls"]:
        raise ValueError("unexpected transport")
    row = dict(pair=block, position=position, relay_candidate=relay,
               exit_candidate=exit_node, ready_probe=ready)
    for key in ("workers", "streams", "size", "count", "elapsed_ns", "p50_ns", "p99_ns"):
        row[key] = sample[key]
    for name in ("relay", "exit"):
        server = sample[name]
        if ("before_open" in server) != bool(ready):
            raise ValueError("wrong sampling mode")
        for key in ("instructions", "switches", "unix_calls", "mach_calls", "threads"):
            value = server[key]
            if value < 0 or (key in ("instructions", "threads") and not value):
                raise ValueError(f"invalid {key}")
            row[f"{name}_{key}"] = value
        for phase in ("before_open", "open", "after_close"):
            snapshot = server if phase == "open" else server.get(phase)
            if phase == "before_open" and not ready:
                row[f"{name}_before_open_heap_bytes"] = ""
                row[f"{name}_before_open_stack_kib"] = ""
                continue
            if not snapshot or not (snapshot["heap_bytes"] > 0 and snapshot["stack_kib"] > 0
                                    and snapshot["stack_kib"] == sum(snapshot["stack_kib_by_thread"].values())):
                raise ValueError(f"invalid {phase} memory")
            for key in ("heap_bytes", "stack_kib"):
                row[f"{name}_{phase}_{key}"] = snapshot[key]
    return row


def run(builds, trial, rounds):
    _, _, relay, exit_node, ready = trial
    with tempfile.TemporaryDirectory(prefix="auth-pair-") as folder:
        # Only executable links. Keep the fixture constant across all runs.
        for name, source in (("tunnel-relay", relay), ("tunnel-exit-node", exit_node),
                             ("tunnel-mcp-fixture", 0)):
            (Path(folder) / name).symlink_to((builds[source] / name).resolve(strict=True))
        command = [sys.executable, "-IB", Path(__file__).with_name("auth_resource_profile.py"),
                   folder, "--streams", "64", "--size", "1024", "--rounds", str(rounds),
                   "--stack-details", "--after-close"]
        if not ready:
            command.append("--skip-ready-memory")
        data = subprocess.check_output(command, env=dict(os.environ, TOKIO_WORKER_THREADS="1"))
        return record(json.loads(data), trial, rounds)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--blocks", type=int, default=8)
    parser.add_argument("--rounds", type=int, default=512)
    args = parser.parse_args()
    if args.blocks < 2 or args.blocks % 2 or args.rounds < 1:
        parser.error("need an even positive number of blocks and positive round count")
    builds = (args.control, args.candidate)
    for name in ("tunnel-relay", "tunnel-exit-node"):
        if (args.control / name).samefile(args.candidate / name):
            parser.error(f"{name} is identical on both sides")
    writer = None
    for trial in trials(args.blocks):
        row = run(builds, trial, args.rounds)
        if writer is None:
            writer = csv.DictWriter(sys.stdout, fieldnames=list(row), lineterminator="\n")
            writer.writeheader()
        writer.writerow(row)
        sys.stdout.flush()


if __name__ == "__main__":
    main()
