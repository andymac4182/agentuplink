"""Measure helper and polling capacity effects on the same authenticated build."""

import argparse
import csv
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

PROFILES = {
    "default": {},
    "helper": {"AGENTUPLINK_PROFILE_TLS_HELPER": "1"},
    "limits": {"AGENTUPLINK_PROFILE_IO_EVENTS": "512",
               "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS": "32"},
}
PROFILES["combined"] = PROFILES["helper"] | PROFILES["limits"]
ORDER = (
    ("default", "helper", "combined", "limits"),
    ("helper", "limits", "default", "combined"),
    ("limits", "combined", "helper", "default"),
    ("combined", "default", "limits", "helper"),
)
STREAMS, SIZE, ROUNDS = 32, 16384, 512
METRICS = ("relay_instructions", "exit_instructions", "relay_switches", "exit_switches",
           "instructions", "switches", "exchanges_per_second", "p99_ms")
FIELDS = ("block", "position", "profile", "streams", "size", "rounds", "verified", *METRICS)


def sample(profiler, binaries, flags, error_log):
    command = [sys.executable, "-IB", str(profiler), str(binaries), "--timing-only",
               "--streams", str(STREAMS), "--size", str(SIZE), "--rounds", str(ROUNDS)]
    result = subprocess.run(
        command, env=os.environ | {"TOKIO_WORKER_THREADS": "1"} | flags,
        stdout=subprocess.PIPE, stderr=error_log, text=True, check=True,
    )
    payload = json.loads(result.stdout)
    expected = (STREAMS, SIZE, STREAMS * ROUNDS, "1", "default", False)
    keys = ("streams", "size", "count", "workers", "redis_transport", "device_quiet_tls")
    if tuple(payload[key] for key in keys) != expected:
        raise ValueError("sample does not match the frozen workload or runtime")
    count = payload["count"]
    row = {"streams": STREAMS, "size": SIZE, "rounds": ROUNDS, "verified": count,
           "exchanges_per_second": count * 1e9 / payload["elapsed_ns"],
           "p99_ms": payload["p99_ns"] / 1e6}
    for metric in ("instructions", "switches"):
        for process in ("relay", "exit"):
            row[f"{process}_{metric}"] = payload[process][metric] / count
        row[metric] = row[f"relay_{metric}"] + row[f"exit_{metric}"]
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profiler", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if any(name in os.environ for name in PROFILES["combined"]):
        parser.error("unset experimental runtime flags")
    rows = {profile: [] for profile in PROFILES}
    with (args.output / "samples.csv").open("x", newline="") as data, (
        args.output / "fixture.stderr"
    ).open("x") as errors:
        writer = csv.DictWriter(data, FIELDS)
        writer.writeheader()
        for block, order in enumerate((*ORDER, *(order[::-1] for order in ORDER)), 1):
            for position, profile in enumerate(order, 1):
                print(f"block {block}, position {position}, {profile}", file=errors, flush=True)
                row = sample(args.profiler, args.binaries, PROFILES[profile], errors)
                rows[profile].append(row)
                writer.writerow(row | {"block": block, "position": position, "profile": profile})
                data.flush()

    print(f"Verified {sum(row['verified'] for group in rows.values() for row in group):,} exchanges.")
    print(f"{'metric':>22s} " + " ".join(f"{profile:>12s}" for profile in PROFILES))
    for metric in METRICS:
        print(f"{metric:>22s} " + " ".join(
            f"{median(row[metric] for row in group):12.3f}" for group in rows.values()
        ))


    print("\nMedian within-block differences, candidate minus control.")
    print(f"{'metric':>22s}  {'helper only':>12s} {'limits only':>12s} {'interaction':>12s}")
    for metric in METRICS:
        default, helper, limits, combined = (
            [row[metric] for row in rows[profile]] for profile in PROFILES
        )
        blocks = list(zip(default, helper, limits, combined, strict=True))
        print(f"{metric:>22s}  "
              f"{median(h - d for d, h, _, _ in blocks):12.3f} "
              f"{median(l - d for d, _, l, _ in blocks):12.3f} "
              f"{median(c - h - l + d for d, h, l, c in blocks):12.3f}")


if __name__ == "__main__":
    main()
