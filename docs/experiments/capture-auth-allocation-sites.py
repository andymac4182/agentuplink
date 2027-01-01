"""Count steady authenticated echo allocations by their exclusive call site."""

import argparse
import asyncio
from collections import Counter
from contextlib import contextmanager, redirect_stdout
import importlib.util
import itertools
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch


def module(name, filename):
    spec = importlib.util.spec_from_file_location(name, filename)
    instance = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(instance)
    return instance


@contextmanager
def allocation_history(pid):
    command = ["malloc_history", str(pid), "-q", "-allEvents", "-noContent", "-forkCorpse"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        def events():
            for line in process.stdout:
                if line.startswith(b"ALLOC "):
                    header, separator, frames = line.partition(b"]:")
                    if not separator or b"size=" not in header:
                        raise ValueError("unrecognized allocation event")
                    yield header, int(header.rpartition(b"size=")[2]), frames
            if process.wait(timeout=15):
                raise RuntimeError("could not read allocation history")

        try:
            history = events()
            first = next(history, None)
            if first is None:
                raise RuntimeError("empty allocation history")
            yield itertools.chain((first,), history)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def allocation_window(start, stop, sites):
    for expected, _, _ in start:
        actual = next(stop, None)
        if actual is None or actual[0] != expected:
            raise ValueError("allocation history changed before the starting point")

    event_stacks = Counter()
    for _, requested, raw in stop:
        frames = tuple(
            match[1] for part in raw.decode(errors="replace").split(" | ")
            if (match := sites.FRAME.match(part.strip())) is not None
        )
        event_stacks[requested, frames] += 1
    if not event_stacks:
        raise ValueError("no allocations in the measured window")
    records = [
        (count, size * count, frames)
        for (size, frames), count in event_stacks.items()
    ]
    has_mangled_symbols = any(
        frame.startswith("_R") for _, _, frames in records for frame in frames
    )
    symbols = sites.demangle({"events": records}) if has_mangled_symbols else {}
    calls_by_site, bytes_by_site = Counter(), Counter()
    for count, requested, frames in records:
        name = sites.owner([symbols.get(frame, frame) for frame in frames])
        calls_by_site[name] += count
        bytes_by_site[name] += requested
    return calls_by_site, bytes_by_site


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--rounds", type=int, default=16)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("use at least one measured round")
    if "MallocStackLogging" in os.environ:
        parser.error("unset MallocStackLogging to capture immediate frees")

    echo = module("echo_benchmark", args.source / "scripts/echo-benchmark.py")
    sites = module("allocation_sites", args.source / "docs/experiments/summarize-auth-live-allocations.py")
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    for streams, payload in ((32, 16384), (64, 1024)):
        ranked = []

        def delta(start, stop):
            calls, requested = allocation_window(start, stop, sites)
            ranked.append([
                {"site": name, "calls": count, "requested_bytes": requested[name]}
                for name, count in calls.most_common()
            ])
            return calls.total(), requested.total()

        with (patch.object(echo, "allocation_snapshot", allocation_history),
              patch.object(echo, "allocation_delta", delta),
              redirect_stdout(sys.stderr),
              echo.fixture(args.binaries.resolve(), 4 * 1024**2, trace=True) as stack):
            pids = {"relay": stack.relay.pid, "exit": stack.devices["a"]["proc"].pid}
            row = asyncio.run(echo.allocations(stack, streams, payload, args.rounds, pids))
        if row["status"] != "ok" or row["count"] != streams * args.rounds:
            raise RuntimeError("incomplete authenticated allocation measurement")
        print(json.dumps({
            "streams": streams, "payload": payload, "rounds": args.rounds,
            **row, "sites": dict(zip(pids, ranked, strict=True)),
        }), flush=True)


if __name__ == "__main__":
    main()
