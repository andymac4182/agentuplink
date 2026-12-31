#!/usr/bin/env python3
"""Replay the paired workloads in docs/echo-performance.md against two release builds."""

import argparse
import csv
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
from typing import NamedTuple

DRIVER = Path(__file__).with_name("echo-benchmark.py")
MIB = 1024 * 1024
MAX_BODY = 65536
PAIRS = {
    "pressure": 3, "long": 3, "memory": 3, "plain": 4, "equal": 3,
    "mixed": 3, "paced": 3, "matrix": 4, "delay": 3, "single": 2,
    "default": 2, "alloc": 3, "plateau": 2, "defaultmemory": 3,
    "boundaries": 2, "small": 6, "scale": 2, "paused": 3,
}
MAC_ONLY = {"memory", "plain", "equal", "alloc", "plateau", "defaultmemory", "paused"}


class Trial(NamedTuple):
    name: str
    streams: tuple = (64,)
    sizes: tuple = (MAX_BODY,)
    queue: int = 16 * MIB
    flags: tuple = ("--seconds", 3)


def trials(suite, pair, build):
    """One trial uses a fresh stack. A timed matrix reopens sockets for every cell."""
    def order(values):
        return values if pair % 2 else values[::-1]

    if suite == "pressure":
        for streams, queue in ((1, MIB // 4), (32, 4 * MIB), (64, 4 * MIB)):
            yield Trial(suite, (streams,), queue=queue)
    elif suite in ("single", "long", "small"):
        yield Trial(suite, (1 if suite == "single" else 64,),
                    (1024 if suite == "small" else MAX_BODY,),
                    flags=("--seconds", 8 if suite == "small" else 15))
    elif suite == "memory":
        for rounds, size in ((32, MAX_BODY), (128, MAX_BODY), (128, 16384), (128, 1024)):
            yield Trial(f"memory{rounds}", sizes=(size,), flags=("--rounds", rounds, "--heap"))
    elif suite == "plain":
        for size in order((MAX_BODY, 16384, 1024)):
            yield Trial(suite, sizes=(size,), flags=("--rounds", 128))
    elif suite == "equal":
        yield Trial(suite, flags=("--rounds", 128, "--round-rate", 4, "--heap"))
    elif suite in ("mixed", "paced"):
        pace = ("--large-rate", 8) if suite == "paced" else ()
        yield Trial(suite, flags=("--seconds", 6, "--small-streams", 16, *pace))
    elif suite == "matrix":
        streams = (1, 8, 32, 64)
        yield Trial(suite, streams[::-1] if pair in (2, 3) else streams,
                    order((1024, 16384, MAX_BODY)))
    elif suite == "delay":
        for delay in order((5, 20, 50)):
            yield Trial(f"delay{delay}", flags=("--seconds", 6, "--device-rtt-ms", delay))
    elif suite == "default":
        yield Trial(suite, sizes=(1024, 16384), queue=4 * MIB, flags=("--seconds", 10))
        if build == "revised":
            yield Trial(suite, queue=4 * MIB, flags=("--seconds", 10))
    elif suite == "alloc":
        for size in order((1024, 16384, MAX_BODY)):
            yield Trial(suite, (16,), (size,), flags=("--allocations", 24))
    elif suite == "plateau":
        yield Trial(suite, flags=("--rounds", 320, "--heap"))
    elif suite == "defaultmemory":
        if build == "revised":
            yield Trial(suite, queue=4 * MIB, flags=("--rounds", 128, "--heap"))
    elif suite == "boundaries":
        yield Trial(suite, sizes=order((4096, 4097, 65532, 65533, 65535)))
    elif suite == "scale":
        if build == "revised":
            for queue in order((MIB // 2, MIB, 2 * MIB, 4 * MIB)):
                yield Trial(suite, queue=queue, flags=("--seconds", 4))
    elif suite == "paused":
        for prefix in order((0, 1, 1024, 4096)):
            yield Trial(f"paused{prefix}", flags=("--rounds", 1, "--heap", "--pause-after", prefix))
    else:
        raise ValueError(suite)


def schedule(suites, pairs):
    for suite in suites:
        for pair in range(1, (pairs or PAIRS[suite]) + 1):
            builds = ("before", "revised") if pair % 2 else ("revised", "before")
            for build in builds:
                for trial in trials(suite, pair, build):
                    yield build, pair, trial


def check(build, pair, trial, rows, code):
    if [(r["streams"], r["payload"]) for r in rows] != list(
            itertools.product(trial.streams, trial.sizes)):
        return False
    for row in rows:
        if (row["version"], row["pair"], row["queue"]) != (build, pair, trial.queue):
            return False
        if trial.name == "pressure" and code == 1:
            # The original tree can close without a code. Only the deliberately
            # impossible budget may be refused on the revised tree.
            if build == "before" and row["status"] == "1005":
                return True
            return (trial.queue == MIB // 4 and row["status"] == "1013"
                    and row.get("reason") == "RESOURCE_EXHAUSTED")
        if code or row["status"] != "ok" or trial.queue == MIB // 4:
            return False
        for flag in ("--rounds", "--allocations", "--round-rate", "--pause-after",
                     "--small-streams", "--large-rate", "--device-rtt-ms"):
            if flag in trial.flags:
                field = "allocation_rounds" if flag == "--allocations" else flag[2:].replace("-", "_")
                requested = trial.flags[trial.flags.index(flag) + 1]
                if row.get(field) != requested:
                    return False
                if flag in ("--rounds", "--allocations") and row["count"] != row["streams"] * requested:
                    return False
        if "--seconds" in trial.flags:
            duration = trial.flags[trial.flags.index("--seconds") + 1]
            if row.get("seconds", 0) < duration or row.get("slowest_stream", 0) < 1:
                return False
        if trial.name == "paced" and row["large"]["count"] != 48 * 8 * 6:
            return False
    return True


def sample(name, row, passed):
    """One CSV row per workload, including refusals and failed checks."""
    result = dict(experiment=name, build="start" if row["version"] == "before" else "revised",
                  pair=row["pair"], checked=passed)
    for field in ("streams", "payload", "queue", "rounds", "allocation_rounds", "round_rate",
                  "small_streams", "large_rate", "device_rtt_ms", "pause_after", "status",
                  "reason", "seconds", "rps", "MiB_s", "p50", "p95", "p99", "p100",
                  "slowest_stream", "fastest_stream", "max_delay_lag_ms", "max_round_lag_ms",
                  "load1"):
        result[field] = row.get(field)
    result["completed"] = row.get("count")
    for group in ("small", "large"):
        for metric in ("count", "rps", "p50", "p95", "p99"):
            result[f"{group}_{metric}"] = row.get(group, {}).get(metric)
    for role in ("both", "relay", "exit"):
        for phase in ("idle", "open", "peak", "drained", "closed"):
            for metric in ("rss", "physical"):
                result[f"{role}_{phase}_{metric}"] = row.get(phase, {}).get(f"{role}_{metric}")
        if role != "both":
            key = f"{role}_lifetime_max_physical"
            result[key] = row.get("peak", {}).get(key)
        for phase in ("idle", "open", "paused", "drained", "closed"):
            result[f"{role}_{phase}_live_bytes"] = row.get(phase, {}).get(f"{role}_live_bytes")
        drained, opened = (result[f"{role}_{phase}_live_bytes"] for phase in ("drained", "open"))
        result[f"{role}_retained"] = (drained - opened
                                     if drained is not None and opened is not None else None)
        for metric in ("calls", "requested"):
            # Both processes cover the same exchanges. Divide their sum
            # once, retaining full precision until the CSV export.
            processes = ("relay", "exit") if role == "both" else (role,)
            values = [row.get(f"{process}_{metric}") for process in processes]
            result[f"{role}_{metric}_per_op"] = (
                sum(values) / row["count"] if row.get("count") and None not in values else None
            )
    return {key: round(value, 6) if isinstance(value, float) else value
            for key, value in result.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", required=True, type=Path)
    parser.add_argument("--after", required=True, type=Path)
    parser.add_argument("--out-dir", required=True, type=Path, help="new directory for JSON Lines")
    select = parser.add_mutually_exclusive_group()
    select.add_argument("--suites", choices=tuple(PAIRS), nargs="+", default=["matrix"])
    select.add_argument("--all", action="store_true", help="all workloads, including macOS counters")
    parser.add_argument("--pairs", type=int, help="override the published repetition counts")
    args = parser.parse_args()
    suites = list(PAIRS) if args.all else args.suites
    if args.pairs is not None and args.pairs < 1:
        parser.error("pair count must be positive")
    if len(set(suites)) != len(suites):
        parser.error("each suite can appear only once")
    if sys.platform != "darwin" and MAC_ONLY.intersection(suites):
        parser.error("fixed work, heap and allocation counters require macOS")
    folders = {"before": args.before.resolve(), "revised": args.after.resolve()}
    for folder in folders.values():
        for binary in ("tunnel-relay", "tunnel-exit-node", "tunnel-mcp-fixture"):
            if not os.access(folder / binary, os.X_OK):
                parser.error(f"missing release executable {folder / binary}")
    if args.out_dir.exists():
        parser.error("use a new output directory so pairs cannot be mixed with an older run")
    os.umask(0o077)
    args.out_dir.mkdir(parents=True)
    failed = 0
    samples = []
    for build, pair, trial in schedule(suites, args.pairs):
        output = args.out_dir / f"{trial.name}.jsonl"
        with output.open("ab") as file:
            offset = file.tell()
        command = [sys.executable, DRIVER, "--bin-dir", folders[build], "--version", build,
                   "--pair", pair, "--out", output, "--queue", trial.queue,
                   "--streams", *trial.streams, "--sizes", *trial.sizes, *trial.flags]
        code = subprocess.run(list(map(str, command)), stdout=subprocess.DEVNULL).returncode
        with output.open("rb") as file:
            file.seek(offset)
            records = [json.loads(line) for line in file]
        ok = check(build, pair, trial, records, code)
        samples.extend(sample(trial.name, row, ok) for row in records)
        print(trial.name, pair, build, [row["status"] for row in records],
              "" if ok else "unexpected result", flush=True)
        failed += not ok
    if samples:
        with (args.out_dir / "samples.csv").open("x", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=list(samples[0]), lineterminator="\n")
            writer.writeheader()
            writer.writerows(samples)
    return int(failed > 0)


if __name__ == "__main__":
    sys.exit(main())
