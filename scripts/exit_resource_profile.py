"""Compare two macOS exit binaries or two builds of a resource probe."""

import argparse
import json
import os
from pathlib import Path
import re
import select
import statistics
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
CASES = {
    "version": ["--version"],
    "help": ["--help"],
    "config": ["config", "check", "--config", "examples/m1-client.toml", "--json"],
}


def measured(binary, args):
    result = subprocess.run(
        ["/usr/bin/time", "-l", binary, *args],
        cwd=ROOT, capture_output=True, check=True, timeout=30,
    )
    counters = {}
    for name in ("instructions retired", "voluntary context switches",
                 "involuntary context switches", "maximum resident set size"):
        match = re.search(r"^\s*(\d+)\s+" + name + "$", result.stderr.decode(), re.M)
        if not match:
            raise ValueError(f"missing {name}")
        counters[name] = int(match[1])
    counters["switches"] = (counters["voluntary context switches"]
                            + counters["involuntary context switches"])
    return result.stdout, counters


def kib(value):
    return float(value[:-1]) * {"K": 1, "M": 1024, "G": 1048576}[value[-1]]


def stack_pages(regions):
    """Attribute dirty and swapped pages from a single vmmap -wide -pages snapshot."""
    page_size = re.search(r"^VM page size:\s+(\d+) bytes", regions, re.M)
    summary = re.search(r"^Stack\s+\d+\s+\d+\s+(\d+)\s+(\d+)\s+", regions, re.M)
    if not page_size or not summary:
        raise ValueError("missing vmmap page size or stack totals")
    by_thread = {}
    for row in regions.splitlines():
        if not row.startswith("Stack ") or "[" not in row or row.startswith("Stack Guard"):
            continue
        sizes, _, label = row.partition("[")[2].partition("]")
        _, _, dirty, swapped = map(int, sizes.split())
        thread = re.search(r"\bthread (\d+)\b", label)
        key = thread[1] if thread else "unattributed"
        by_thread[key] = by_thread.get(key, 0) + dirty + swapped
    if not by_thread or sum(by_thread.values()) != int(summary[1]) + int(summary[2]):
        raise ValueError("stack regions do not match vmmap totals")
    return {key: pages * int(page_size[1]) / 1024 for key, pages in by_thread.items()}


def live_heap_bytes(process):
    heap = subprocess.check_output(
        ["heap", "-s", "--noContent", "--forkCorpse", str(process.pid)], text=True, timeout=30)
    live = re.search(r"All zones: [\d,]+ nodes \(([\d,]+) bytes\)", heap)
    if live is None:
        raise ValueError("unrecognized heap summary")
    return int(live[1].replace(",", ""))


def memory_counters(process, *, per_thread=False):
    pid = str(process.pid)
    flags = ["-wide", "-pages"] if per_thread else ["-summary"]
    regions = subprocess.check_output(
        ["vmmap", *flags, "-forkCorpse", pid], text=True, timeout=30)
    result = {"heap bytes": live_heap_bytes(process)}
    if per_thread:
        threads = stack_pages(regions)
        result["stack KiB by thread"] = threads
        result["stack KiB dirty + swapped"] = sum(threads.values())
    else:
        row = next(line.split() for line in regions.splitlines()
                   if line.startswith("Stack ") and not line.startswith("Stack Guard"))
        result["stack KiB dirty + swapped"] = kib(row[3]) + kib(row[4])
    return result


def paused(binary, mode):
    process = subprocess.Popen([binary, mode], cwd=ROOT, stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE)
    try:
        if not select.select([process.stdout], [], [], 15)[0]:
            raise TimeoutError("probe did not reach snapshot")
        line = process.stdout.readline()
        if not line.startswith(f"pid={process.pid} ".encode()) or b"=1024 " not in line:
            raise RuntimeError("unexpected probe state")
        time.sleep(0.5)
        memory = memory_counters(process)
        process.communicate(b"\n", timeout=15)
        if process.returncode:
            raise RuntimeError("probe failed to release its readers")
        return memory
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()


def snapshot(binary, args, expected):
    # Hold the process at stdout, after the command produced its answer.
    # Drain the pipe afterwards and require identical output and a clean exit.
    read_fd, write_fd = os.pipe()
    try:
        os.set_blocking(write_fd, False)
        filled = 0
        for size in (4096, 1):
            block = bytes(size)
            try:
                while True:
                    filled += os.write(write_fd, block)
            except BlockingIOError:
                pass
        os.set_blocking(write_fd, True)
        process = subprocess.Popen([binary, *args], cwd=ROOT, stdout=write_fd)
        try:
            os.close(write_fd)
            write_fd = None
            # Wait for the writer to block, excluding tool startup from timing.
            time.sleep(0.5)
            if process.poll() is not None:
                raise RuntimeError("command exited before snapshot")
            memory = memory_counters(process)
            output = bytearray()
            while True:
                if not select.select([read_fd], [], [], 10)[0]:
                    raise TimeoutError("command did not close stdout")
                chunk = os.read(read_fd, 65536)
                if not chunk:
                    break
                output.extend(chunk)
            if process.wait(timeout=10) or output != bytes(filled) + expected:
                raise RuntimeError("snapshot changed command output")
            return memory
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    finally:
        os.close(read_fd)
        if write_fd is not None:
            os.close(write_fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before", type=Path)
    parser.add_argument("after", type=Path)
    parser.add_argument("--probe", choices=("cli", "response", "capsule"), default="cli")
    parser.add_argument("--pairs", type=int, default=5)
    parser.add_argument("--snapshots", type=int, default=3)
    options = parser.parse_args()
    if options.pairs < 1 or options.snapshots < 0:
        parser.error("need positive pairs and nonnegative snapshots")
    paths = [options.before.resolve(), options.after.resolve()]
    cases = CASES
    if options.probe == "response":
        cases = {mode: [mode] for mode in ("ready", "short", "tcp")}
    elif options.probe == "capsule":
        cases = {"capsule": []}
    for name, args in cases.items():
        samples = [{}, {}]
        expected = None
        for i in range(options.pairs + options.snapshots):
            for index in (i % 2, 1 - i % 2):
                if i < options.pairs:
                    output, row = measured(paths[index], args)
                    if options.probe == "cli":
                        if expected is None:
                            expected = output
                        if output != expected:
                            raise RuntimeError(f"{name} output mismatch")
                    elif options.probe == "capsule":
                        row["stack span bytes"] = int(re.fullmatch(
                            rb"stack_span_bytes=(\d+)\s*", output)[1])
                    else:
                        row["transfer us"] = int(re.fullmatch(
                            rb"bytes=67108864 elapsed_us=(\d+)\s*", output)[1])
                elif options.probe == "cli":
                    row = snapshot(paths[index], args, expected)
                elif name in ("short", "capsule"):
                    row = paused(paths[index], "paused")
                else:
                    continue
                for key, value in row.items():
                    samples[index].setdefault(key, []).append(value)
        for key in samples[0]:
            old, new = (sample[key] for sample in samples)
            a, b = statistics.median(old), statistics.median(new)
            print(json.dumps(dict(case=name, metric=key, before=old, after=new,
                                  ratio=a / b if b else None)), flush=True)


if __name__ == "__main__":
    main()
