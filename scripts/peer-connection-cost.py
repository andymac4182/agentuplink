"""Sample release connection costs or sustained capacity on macOS and Linux. Output JSON lines."""
import argparse
import itertools
import json
import os
from pathlib import Path
import re
import runpy
import statistics
import subprocess
import sys
import threading
import time


def linux_counters(stat, ticks, page_size):
    # proc_pid_stat fields 14, 15 and 24. The command can contain both
    # spaces and closing parentheses. Keep physical footprint and wakeups
    # absent instead of equating them to RSS or context switches.
    fields = stat.rsplit(")", 1)[1].split()
    return (int(fields[21]) * page_size / 1024, (int(fields[11]) + int(fields[12])) / ticks,
            None, None, None)


def sample_linux(pid):
    try:
        stat = Path(f"/proc/{pid}/stat").read_bytes()
    except (FileNotFoundError, ProcessLookupError):
        return None
    return linux_counters(stat.decode(errors="replace"), os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE"))


sample = (runpy.run_path(str(Path(__file__).with_name("relay_fleet_darwin.py")))["sample"]
          if sys.platform == "darwin" else sample_linux)


CAPACITY_TESTS = {
    "peer": ("PEER", "sustained_peer_capacity"),
    "9p": ("P9_CAPACITY", "capacity::tcp_capacity"),
}


def measure(binary, count, rounds, idle, *, capacity=None, seconds=None):
    if capacity:
        prefix, test = CAPACITY_TESTS[capacity]
        env = {**os.environ, f"{prefix}_LINKS": str(count), f"{prefix}_SECONDS": str(seconds),
               f"{prefix}_IDLE_SECONDS": str(idle)}
    else:
        test = "connection_cost"
        env = dict(os.environ, PEER_LINKS=str(count), PEER_ROUNDS=str(rounds),
                   PEER_IDLE_SECONDS=str(idle))
    with subprocess.Popen(
        [binary, "--exact", test, "--ignored", "--nocapture"],
        stdout=subprocess.PIPE, text=True, env=env
    ) as proc:
        samples = []
        failures = []
        stop = threading.Event()

        def monitor():
            try:
                while not stop.is_set():
                    reading = sample(proc.pid)
                    if reading:
                        samples.append((time.monotonic(), *reading))
                    stop.wait(0.05)
            except (OSError, IndexError, ValueError) as error:
                failures.append(error)

        observer = threading.Thread(target=monitor, daemon=True)
        observer.start()
        marks = {}
        population = None
        for line in proc.stdout:
            if capacity:
                print(line, file=sys.stderr, end="", flush=True)
            match = re.search(r"cost (idle|warmup|active|done)", line)
            if match:
                marks[match[1]] = time.monotonic()
                if match[1] == "idle":
                    links = re.search(r"links=(\d+)", line)
                    population = int(links[1]) if links else None
            if "cost done" in line:
                completed = int(re.search(r"(?:echoes|requests)=(\d+)", line)[1])
                if not capacity and completed != count * rounds:
                    raise RuntimeError("unexpected operation count")
                duration = float(line.split("seconds=")[1])
        stop.set()
        observer.join()
        status = proc.wait()
        if failures:
            raise RuntimeError("process sampling failed") from failures[0]
        if (not {"idle", "active", "done"} <= marks.keys() or population != count
                or (capacity and ("warmup" not in marks or duration != seconds))):
            raise RuntimeError(f"incomplete run of {binary}")
    result = dict(binary=binary, links=count, operations=completed,
                  seconds=duration, operations_per_second=completed / duration)
    if capacity:
        result.update(test=test, passed=status == 0)
    else:
        # Old paired files contain macOS physical footprint. Mark Linux
        # explicitly so a missing footprint can never silently switch units.
        result.update(memory_metric="footprint" if sys.platform == "darwin" else "rss",
                      idle_seconds=idle, tokio_worker_threads_env=os.environ.get("TOKIO_WORKER_THREADS"),
                      passed=status == 0)
    # The test joins in-flight operations before printing its final count.
    # Exclude that drain and the optional warmup from the CPU and RSS costs.
    idle_end = marks.get("warmup", marks["active"])
    active_end = min(marks["done"], marks["active"] + duration) if capacity else marks["done"]
    for phase, end in [("idle", idle_end), ("active", active_end)]:
        rows = [r for r in samples if marks[phase] < r[0] < end]
        if len(rows) < 3:
            raise RuntimeError("increase rounds or idle time to sample both phases")
        duration = rows[-1][0] - rows[0][0]
        cpu = (rows[-1][2] - rows[0][2]) / duration
        result[phase + "_rss_kib"] = statistics.median(r[1] for r in rows)
        result[phase + "_cpu_cores"] = cpu
        if rows[0][3] is not None:
            result[phase + "_footprint_kib"] = statistics.median(r[3] for r in rows)
            result[phase + "_idle_wakeups"] = rows[-1][4] - rows[0][4]
            result[phase + "_interrupt_wakeups"] = rows[-1][5] - rows[0][5]
        result[phase + "_samples"] = len(rows)
        if capacity:
            if phase + "_footprint_kib" in result:
                result[phase + "_footprint_kib_per_pair"] = result[phase + "_footprint_kib"] / count
            result[phase + "_rss_kib_per_pair"] = result[phase + "_rss_kib"] / count
            result[phase + "_cpu_us_per_pair_second"] = cpu * 1e6 / count
    result["cpu_us_per_operation"] = (result["active_cpu_cores"] * 1e6 / result["operations_per_second"]
                                      if completed else None)
    print(json.dumps(result), flush=True)
    if status:
        raise RuntimeError(f"failed run of {binary}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", nargs="+")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--repeats", type=int, default=3)
    mode.add_argument("--three-way", action="store_true",
                      help="measure three binaries in all six orders at --links only")
    parser.add_argument("--idle", type=int, default=12)
    mode.add_argument("--capacity", choices=CAPACITY_TESTS,
                      help="measure one sustained capacity test with both endpoints in one process")
    parser.add_argument("--seconds", type=int, default=60)
    parser.add_argument("--links", type=int)
    parser.add_argument("--rounds", type=int, default=500)
    parser.add_argument("--minimum-operations", type=int,
                        help="minimum operations per process in paired mode (default 10000)")
    args = parser.parse_args(argv)
    if args.minimum_operations is not None:
        if args.three_way or args.capacity or args.minimum_operations < 1:
            parser.error("--minimum-operations requires paired mode and a positive count")
    else:
        args.minimum_operations = 10000
    if sys.platform != "darwin" and not sys.platform.startswith("linux"):
        parser.error("process sampling requires Linux or macOS")
    if args.links is None:
        args.links = 20000 if args.capacity else 128
    if args.capacity:
        if len(args.binaries) != 1 or min(args.links, args.idle, args.seconds) < 1:
            parser.error("--capacity needs one binary and positive links, idle seconds and seconds")
        measure(args.binaries[0], args.links, args.rounds, args.idle, capacity=args.capacity, seconds=args.seconds)
        raise SystemExit(0)
    if not 2 <= args.links <= 512 or min(args.repeats, args.idle, args.rounds) < 1:
        parser.error("choose 2..512 links and positive repeats, idle seconds and rounds")
    if args.three_way:
        if len(args.binaries) != 3:
            parser.error("--three-way needs exactly three binaries")
        for order in itertools.permutations(args.binaries):
            for binary in order:
                measure(binary, args.links, args.rounds, args.idle)
        raise SystemExit(0)
    for run in range(args.repeats):
        for binary in args.binaries[::1 if run % 2 == 0 else -1]:
            for count in [1, args.links]:
                minimum_rounds = (args.minimum_operations + count - 1) // count
                measure(binary, count, max(args.rounds, minimum_rounds), args.idle)


if __name__ == "__main__":
    main()
