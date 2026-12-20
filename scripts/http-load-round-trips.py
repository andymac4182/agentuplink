#!/usr/bin/env python3
"""Measure serial HTTP latency on a warm caller with one injected delay at a time."""
import argparse
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("evidence", HERE / "http-load-summary.py")
evidence = module_from_spec(spec)
spec.loader.exec_module(evidence)
check = evidence.check

POINTS = (("baseline", 0), ("tunnel", 10), ("caller", 10), ("redis", 2),
          ("tunnel", 30), ("caller", 30), ("redis", 5), ("tunnel", 60), ("caller", 60))
ROUTES = ("group", "a")
TRIALS = range(1, 5)
CALLS = 96


def cases(directory):
    """Run each pair in both orders. Move the baseline halfway through the second pair."""
    for trial in TRIALS:
        order = POINTS if trial <= 2 else POINTS[4:] + POINTS[:4]
        pairs = [(selector, leg, ms) for i, (leg, ms) in enumerate(order)
                 for selector in (ROUTES if i % 2 == 0 else ROUTES[::-1])]
        for selector, leg, ms in pairs if trial % 2 else reversed(pairs):
            yield directory / f"serial-{trial}-{selector}-{leg}-{ms}", trial, selector, leg, ms


def run(directory, binaries):
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    for path, _, selector, leg, ms in cases(directory):
        cmd = [sys.executable, "-I", "-B", str(HERE / "http-load.py"), "local",
               "--selector", selector, "--connection", "h2", "--steps", "1", "--requests", str(CALLS),
               "--warmup", "8", "--profiles", "small", "--path-timing", "--out", str(path)]
        if ms:
            cmd.extend((f"--{leg}-rtt-ms", str(ms)))
        if binaries:
            cmd.extend(("--bin-dir", str(binaries)))
        subprocess.run(cmd, check=True, stdout=sys.stderr)


def measure(report, selector):
    check(report["status"] == "pass" and report["generatorWorkers"] == 1)
    check(report["pathTiming"] is True and report["observer"] is None)
    check(all(report[key] is None for key in ("minRps", "maxP95Ms", "maxIntervalP95Ms")))
    check(all(key not in report for key in ("httpWindowKiB", "relayQueueKiB", "exitQueueKiB")))
    step = report["steps"][0]
    selected = "ab" if selector == "group" else "a"
    calls, totals, duration, p95, _ = evidence.verify_measurement(
        selected, "small", report["plan"][0], step, 1, phase=0, seconds=0, concurrency=1,
        rate=0, rotation=False, path_timing=True, warmup=8, requests=CALLS)
    for key in selected:
        check(totals[key] == calls // len(selected) and step["warmupExits"][key] == 8 // len(selected))
    evidence.verify_warm_connections(step, calls, serial=True)
    check(step["failures"] == [] and evidence.count(step["metrics"]["optional"]["localProxy"]["heads"]) == calls)
    for name, expected in (("deviceSessions", 2), ("deviceSockets", 4)):
        values = step["metrics"]["sampled"][name]
        check(values["min"] == values["max"] == expected)
    for key in ("originAborted", "originRejected", "rotations", "recoveries"):
        check(step[key] == {"a": 0, "b": 0})
    p50 = evidence.milliseconds(step["latencyMs"]["p50"])
    check(p50 <= p95)
    means = evidence.path_means(step["pathTiming"], calls, duration)
    stages = evidence.relay_stage_means(step["metrics"], calls, means[-1])
    scripts, execution = evidence.redis_script_rates(step, calls)
    return (p50, p95, means[0], means[3], means[4], means[-1],
            scripts, execution, stages[0] + stages[1], stages[2], sum(stages[:3]))


def summary(directory):
    rows = {}
    previous = None
    for path, trial, selector, leg, ms in cases(directory):
        report = evidence.read_local_h2(
            path / "report.json", selector, floor=None, rotation=False, steps=1, warmup=8,
            rtt=ms if leg == "tunnel" else 0, caller_rtt=ms if leg == "caller" else 0,
            redis_rtt=ms if leg == "redis" else 0)
        previous = evidence.verify_comparison_run(report, previous)
        rows[trial, selector, leg, ms] = measure(report, selector)
    lines = ["# Where does a small HTTP request wait?", "",
             f"{len(rows) * CALLS:,} verified serial 256 B replies on local TLS. "
             "Each run reused one HTTP/2 connection after eight warm-ups. "
             "All values are medians of four run statistics. The latency tables use milliseconds.", "",
             "Added round trip | Group p50 | Pinned A p50 | Group p95 | Pinned A p95 | "
             "Group mean to service | After service to headers | Read reply | Group mean total",
             "---" + " | ---:" * 8]
    for leg, ms in POINTS:
        group, pinned = ([median(v) for v in zip(*(rows[i, s, leg, ms] for i in TRIALS))] for s in ROUTES)
        values = (group[0], pinned[0], group[1], pinned[1], *group[2:6])
        lines.append(f"{leg.title()} {ms} ms | " + " | ".join(f"{v:.2f}" for v in values))
    lines.extend(("", "Extra p50 time per millisecond of added round trip | Group | Pinned A", "--- | ---: | ---:"))
    for leg, low, high in (("caller", 10, 60), ("tunnel", 10, 60), ("redis", 2, 5)):
        values = [median((rows[i, s, leg, high][0] - rows[i, s, leg, low][0]) / (high - low)
                         for i in TRIALS) for s in ROUTES]
        lines.append(f"{leg.title()} ({low} to {high} ms) | {values[0]:.2f} | {values[1]:.2f}")
    lines.extend(("", "The second table compares p50 within each pair before taking the median. "
                  "Scheduling and forwarding affect the slopes. These figures do not count commands.", "",
                  "A warm request still needs a stream open, an authorization challenge, a grant confirmation "
                  "and the reply. If an extra millisecond on the tunnel adds about two to a call, check relay placement. "
                  "If adding Redis delay affects the group more, compare identity, selection and grant times. "
                  "Keep the group for failover. Use the pin to diagnose selection."))
    lines.extend(("", "### Redis and relay work per request", "",
                  "Added Redis round trip | Route | Redis scripts | Redis execution (µs) | "
                  "Identity + selection (ms) | Grant (ms) | All three stages (ms)",
                  "--- | --- | ---: | ---: | ---: | ---: | ---:"))
    for leg, ms in POINTS:
        if leg not in ("baseline", "redis"):
            continue
        for selector, label in zip(ROUTES, ("Group", "Pinned A"), strict=True):
            samples = (rows[i, selector, leg, ms][6:] for i in TRIALS)
            values = [median(column) for column in zip(*samples, strict=True)]
            lines.append(f"{ms} ms | {label} | " + " | ".join(f"{v:.2f}" for v in values))
    lines.extend(("", "Redis counters include warm-up and background scripts. "
                  "They count commands, including commands that can run in parallel. "
                  "Relay times cover measured calls only. Compare all three stages together because "
                  "a service read can move into identity. The final column sums the stages for each "
                  "run before taking the median. Redis execution overlaps these stages."))
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new results directory or existing reports with --summary-only")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bin-dir", type=Path, help="local executables, default target/release")
    mode.add_argument("--summary-only", action="store_true", help="check results without starting a test stack")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if not args.summary_only:
            run(args.directory, args.bin_dir)
        print(summary(args.directory))
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, subprocess.CalledProcessError):
        sys.exit("Round-trip comparison failed. Check the fixture and all 72 reports before comparing results.")


if __name__ == "__main__":
    main()
