#!/usr/bin/env python3
"""Compare HTTP credit settings or concurrency on one disposable, authenticated loopback stack at a time."""
import argparse
from dataclasses import dataclass
from importlib.util import module_from_spec, spec_from_file_location
from itertools import product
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

ORDERS = ((128, 512, 1024), (1024, 512, 128), (512, 1024, 128), (128, 1024, 512))
DELAYS = (0, 10, 30)
PROFILES = ("upload", "download")
LEVELS = (12, 24)
BUCKETS = ("le128", "256", "512", "1024")


# Each level occupies each position once per route. The order also balances
# which other level ran immediately before it in the same payload sweep.
PER_EXIT = (3, 6, 12, 24, 36, 48)
ROUTES = (("a", 0), ("group", 10), ("group", 0), ("a", 10))


@dataclass(frozen=True)
class Trial:
    path: Path
    number: int
    delay: int
    kib: int
    profiles: tuple[str, ...]
    levels: tuple[int, ...]
    selector: str = "group"
    seconds: int = 15
    warmup: int = 12


def cases(directory, *, concurrency=False):
    """Run one group window sweep or rotate the concurrency and route order."""
    if concurrency:
        for i in range(len(PER_EXIT)):
            routes = [(k + i // 2) % len(ROUTES) for k in range(len(ROUTES))]
            for k in reversed(routes) if i % 2 else routes:
                selector, delay = ROUTES[k]
                exits = 2 if selector == "group" else 1
                levels = tuple(exits * PER_EXIT[(i + k + n) % len(PER_EXIT)] for n in (0, 1, 5, 2, 4, 3))
                yield Trial(directory / f"concurrency-{i+1}-{selector}-{delay}", i+1, delay, 512,
                            PROFILES[::-1] if (i + k) % 2 else PROFILES, levels, selector, 12, 24)
        return
    for trial, order in enumerate(ORDERS, 1):
        for index, delay in enumerate(DELAYS if trial % 2 else reversed(DELAYS)):
            forward = (trial + index) % 2
            for kib in order:
                yield Trial(directory / f"grants-flow-{trial}-{delay}-{kib}", trial, delay, kib,
                            PROFILES if forward else PROFILES[::-1], LEVELS if forward else LEVELS[::-1])


def run(directory, binaries, *, match_queues=False, concurrency=False):
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    for trial in cases(directory, concurrency=concurrency):
        cmd = [sys.executable, "-I", "-B", str(HERE / "http-load.py"), "local",
               "--connection", "h2", "--selector", trial.selector, "--generator-workers", "3",
               "--profiles", ",".join(trial.profiles), "--steps", ",".join(map(str, trial.levels)),
               "--seconds", str(trial.seconds), "--rate", "2950", "--warmup", str(trial.warmup), "--path-timing",
               "--tunnel-rtt-ms", str(trial.delay), "--out", str(trial.path)]
        if trial.kib != 128:
            cmd.extend(("--http-window-kib", str(trial.kib)))
        elif match_queues:
            cmd.append("--match-http-queues")
        if binaries:
            cmd.extend(("--bin-dir", str(binaries)))
        subprocess.run(cmd, check=True, stdout=sys.stderr)


def read_trial(trial, *, match_queues):
    report = evidence.read_local_h2(trial.path / "report.json", trial.selector, floor=None, rotation=False,
                                    steps=len(trial.profiles) * len(trial.levels), warmup=trial.warmup, rtt=trial.delay)
    check(report["status"] == "pass" and report["generatorWorkers"] == 3)
    check(report["pathTiming"] is True and report["observer"] is None)
    check(all(report[name] is None for name in ("minRps", "maxP95Ms", "maxIntervalP95Ms")))
    config = ("httpWindowKiB", "relayQueueKiB", "exitQueueKiB")
    if trial.kib == 128 and not match_queues:
        check(all(k not in report for k in config))
    else:
        check(tuple(report.get(k) for k in config) == (trial.kib, 65536, 131072))
    return report


@dataclass(frozen=True)
class Measurement:
    rate: float
    p95: float
    calls: int
    grants: dict[str, int]
    duration: float
    timing: dict


def measure(report, trial):
    selected = "ab" if trial.selector == "group" else trial.selector
    for phase, (profile, level) in enumerate(product(trial.profiles, trial.levels)):
        step = report["steps"][phase]
        calls, totals, duration, p95, _ = evidence.verify_measurement(
            selected, profile, report["plan"][phase], step, 3, phase=phase, seconds=trial.seconds,
            concurrency=level, rate=2950, warmup=trial.warmup, rotation=False, path_timing=True)
        evidence.verify_warm_connections(step, calls, serial=False)
        for key in ("originAborted", "originRejected", "rotations", "recoveries"):
            check(step[key] == {"a": 0, "b": 0})
        check(step["failures"] == [] and evidence.count(step["pathTiming"]["count"]) == calls)
        metrics = step["metrics"]
        check(evidence.count(metrics["optional"]["localProxy"]["heads"]) == calls)
        for field, expected in (("deviceSessions", 2), ("deviceSockets", 4)):
            samples = metrics["sampled"][field]
            check(samples["min"] == samples["max"] == expected)
        grants = metrics["httpInitialResponseWindows"]
        check(set(grants) == set(BUCKETS) and sum(map(evidence.count, grants.values())) == calls)
        check(all(grants[k] == 0 for k in BUCKETS[1:] if int(k) > trial.kib))
        check(grants["le128" if trial.kib == 128 else str(trial.kib)] > 0)
        rate = min(totals[key] for key in selected) * 1000 / duration
        yield (profile, level), Measurement(rate, p95, calls, grants, duration, step["pathTiming"])


def summary(directory, *, match_queues=False):
    rows = {}
    previous = None
    for trial in cases(directory):
        report = read_trial(trial, match_queues=match_queues)
        previous = evidence.verify_comparison_run(report, previous)
        for (profile, level), result in measure(report, trial):
            rows[trial.number, trial.delay, profile, level, trial.kib] = result

    calls = sum(row.calls for row in rows.values())
    queues = ("Every ceiling uses a 64 MiB queue on the relay and 128 MiB on each exit."
              if match_queues else "The two larger ceilings also use larger queues.")
    lines = ["## HTTP windows on a two-exit group", "",
             f"{calls:,} verified requests across {len(rows)} steps. Four passes with warm HTTP/2 callers. "
             "The group can start up to 2,950 calls/s. Rate is the slower exit. "
             "Latency is for the group. Both are medians across passes. "
             "Speedup is the median of the four ratios to 128 KiB in the same pass. "
             f"{queues} These short tests omit rotation.", "",
             "| Added RTT | Payload | In flight | Ceiling KiB | Requests/s | Speedup | p95 ms | "
             "Initial grants ≤128 / 256 / 512 / 1,024 KiB |",
             "| ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: |"]
    for delay, profile, level, kib in product(DELAYS, PROFILES, LEVELS, ORDERS[0]):
        keys = [(i, delay, profile, level) for i in range(1, len(ORDERS) + 1)]
        data = [rows[key + (kib,)] for key in keys]
        ratios = [rows[key + (kib,)].rate / rows[key + (128,)].rate for key in keys]
        counts = " / ".join(f"{sum(row.grants[b] for row in data):,}" for b in BUCKETS)
        lines.append(f"| {delay} ms | {evidence.PAYLOADS[profile][0]} | {level} | {kib:,} | "
                     f"{median(row.rate for row in data):,.2f} | {median(ratios):.2f}× | "
                     f"{median(row.p95 for row in data):,.2f} | {counts} |")
    return "\n".join(lines)


def concurrency_summary(directory):
    """Find a low-concurrency starting point separately for each route and payload."""
    rows = {}
    calls = 0
    previous = None
    for trial in cases(directory, concurrency=True):
        report = read_trial(trial, match_queues=False)
        previous = evidence.verify_comparison_run(report, previous)
        for (profile, level), result in measure(report, trial):
            evidence.path_means(result.timing, result.calls, result.duration)
            slow = evidence.verified_slowest(result.timing, result.calls)
            check(slow is not None)
            means = slow["means"]
            transfer = means["uploadMs" if profile == "upload" else "receiveMs"]
            full = 100 * result.grants["512"] / result.calls
            key = (trial.selector, trial.delay, profile, level)
            rows.setdefault(key, []).append((result.rate, result.p95, transfer, means["totalMs"], full))
            calls += result.calls

    lines = ["## Bulk requests in flight", "",
             f"{calls:,} verified calls across {sum(map(len, rows.values()))} steps. "
             "Six passes with three warm HTTP/2 workers and a 512 KiB tunnel ceiling. "
             "Each step allows up to 2,950 starts/s for 12 seconds after 24 warm-ups. "
             "The relay queue is 64 MiB per session and the exit queue is 128 MiB.", "",
             "Start with the **lowest tested concurrency** that reaches 90% of the best median rate "
             "on its route at the same delay and payload. Check its p95 against your latency budget. "
             "These short runs exclude rotation. Use the separate capacity check for the 1,000/s target.", "",
             "All columns show medians across passes. In flight is the total caller limit. "
             "Rate is the pinned or slower exit including drain. p95 covers the whole request across the route. "
             "For the slowest 5% in each run, transfer measures the mean time to receive and check the upload "
             "at the service or download at the caller. Full grants count replies starting at 512 KiB.", ""]
    for (selector, delay), profile in product(ROUTES, PROFILES):
        route = "Group" if selector == "group" else "Exit A"
        levels = [n * (2 if selector == "group" else 1) for n in PER_EXIT]
        values = {}
        for level in levels:
            data = rows[selector, delay, profile, level]
            check(len(data) == len(PER_EXIT))
            values[level] = tuple(map(median, zip(*data, strict=True)))
        best = max(v[0] for v in values.values())
        first = next(n for n in levels if values[n][0] >= 0.9 * best)
        lines.extend([f"### {route}, {evidence.PAYLOADS[profile][0]}, {delay} ms added tunnel RTT", "",
                      "| In flight | Verified/s per exit | Share of best | p95 ms | Slow transfer ms | Slow total ms | Full grants |",
                      "| ---: | ---: | ---: | ---: | ---: | ---: | ---: |"])
        for n, (rate, p95, transfer, total, full) in values.items():
            label = f"**{n}**" if n == first else str(n)
            lines.append(f"| {label} | {rate:,.2f} | {100 * rate / best:.1f}% | {p95:,.2f} | "
                         f"{transfer:,.2f} | {total:,.2f} | {full:.1f}% |")
        lines.append("")
    return "\n".join(lines).rstrip()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new results directory or existing reports with --summary-only")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--match-http-queues", action="store_true",
                            help="use the larger queues at all three ceilings, including 128 KiB")
    comparison.add_argument("--concurrency", action="store_true",
                            help="compare six concurrency levels at 512 KiB on one exit and a group, about one hour")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--bin-dir", type=Path, help="local executables, default target/release")
    mode.add_argument("--summary-only", action="store_true", help="check reports without starting any process")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        if not args.summary_only:
            run(args.directory, args.bin_dir, match_queues=args.match_http_queues, concurrency=args.concurrency)
        if args.concurrency:
            print(concurrency_summary(args.directory))
        else:
            print(summary(args.directory, match_queues=args.match_http_queues))
    except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError,
            subprocess.CalledProcessError):
        count = 24 if args.concurrency else 36
        sys.exit(f"Window comparison failed. Check the fixture and all {count} reports before comparing results.")


if __name__ == "__main__":
    main()
