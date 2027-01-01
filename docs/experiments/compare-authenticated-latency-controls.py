"""Measure the size of 64-stream timing variation with two identical controls."""
import argparse
import csv
from itertools import permutations
import json
import os
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profiler", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--sample-memory", action="store_true")
    args = parser.parse_args()
    streams, size, rounds = 64, 1024, 512
    arms = {"control_a": args.control, "control_b": args.control, "candidate": args.candidate}
    expected = ("1", streams, size, streams * rounds, "default", False)
    writer = csv.writer(sys.stdout, lineterminator="\n")
    fields = ["block", "position", "arm", "verified", "elapsed_ns", "p50_ns",
              "p99_ns", "instructions", "switches"]
    if args.sample_memory:
        fields += ["ready_heap_bytes", "open_heap_bytes", "drained_heap_bytes", "open_stack_kib"]
    writer.writerow(fields)
    flags = ["--stack-details", "--after-close"] if args.sample_memory else ["--timing-only"]
    env = {**os.environ, "TOKIO_WORKER_THREADS": "1"}
    for block, order in enumerate(permutations(arms), 1):
        for position, arm in enumerate(order, 1):
            print(f"block {block}, position {position}, {arm}", file=sys.stderr, flush=True)
            row = json.loads(subprocess.check_output(
                [sys.executable, "-IB", args.profiler, arms[arm],
                 "--streams", str(streams), "--size", str(size), "--rounds", str(rounds),
                 *flags],
                env=env,
            ))
            actual = tuple(row[field] for field in ("workers", "streams", "size", "count",
                                                    "redis_transport", "device_quiet_tls"))
            if actual != expected:
                raise ValueError("the profiler returned a different workload")
            sides = [row["relay"], row["exit"]]
            values = [block, position, arm, row["count"], row["elapsed_ns"], row["p50_ns"],
                      row["p99_ns"], sum(side["instructions"] for side in sides),
                      sum(side["switches"] for side in sides)]
            if args.sample_memory:
                values.extend([
                    sum(side["before_open"]["heap_bytes"] for side in sides),
                    sum(side["heap_bytes"] for side in sides),
                    sum(side["after_close"]["heap_bytes"] for side in sides),
                    sum(side["stack_kib"] for side in sides),
                ])
            writer.writerow(values)
            sys.stdout.flush()


if __name__ == "__main__":
    main()
