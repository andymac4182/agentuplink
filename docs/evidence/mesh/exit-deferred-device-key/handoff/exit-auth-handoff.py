"""Measure the pinned exit during authenticated ready output and after handoff."""

import argparse
import json
import os
from pathlib import Path
import runpy
import select
import time
from unittest.mock import patch


def fill_pipe(writer):
    os.set_blocking(writer, False)
    total = 0
    for size in (4096, 1):
        while total < (1 << 20):
            try:
                total += os.write(writer, bytes(size))
            except BlockingIOError:
                break
    if not 0 < total < (1 << 20):
        raise RuntimeError("unable to fill a bounded output pipe")
    os.set_blocking(writer, True)
    return total


def wait_for_two_sockets(stack, process, scrape_metrics):
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("fixture exit terminated before authentication")
        values = scrape_metrics(stack.metrics_port)
        keys = ("device_sessions", "device_sockets", "streams")
        if tuple(values["tunnel_relay_" + key] for key in keys) == (1, 2, 0):
            return
        time.sleep(.025)
    raise RuntimeError("no authenticated device at the output barrier")


def verify_ready_output(reader, prefix):
    output = bytearray()
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if not select.select([reader], [], [], max(0, deadline - time.monotonic()))[0]:
            break
        chunk = os.read(reader, 65536)
        if not chunk:
            break
        output.extend(chunk)
        if len(output) > prefix + 65536:
            raise RuntimeError("unexpected bytes before the ready event")
        end = output.find(b"\n", prefix)
        if end >= 0:
            assert output[:prefix] == bytes(prefix)
            event = json.loads(output[prefix:end])
            if event["command"] != "connect" or not event["ok"] or event["result"]["state"] != "ready":
                raise RuntimeError("first command output was not a complete ready event")
            return
    raise RuntimeError("no complete ready event after draining the output pipe")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()
    startup = runpy.run_path(str(args.repo / "scripts/auth_resource_startup_stacks.py"))
    attribution = runpy.run_path(str(args.repo / "docs/experiments/relay-preconfig-regions.py"))
    regions = attribution["stack_regions"]
    namespace = startup["collect"].__globals__
    profile = namespace["profile"]
    soak = profile.echo.soak
    start_device = soak.Stack.start_device
    spawn = soak.spawn
    os.environ["TOKIO_WORKER_THREADS"] = "1"

    def region_memory(process, *, per_thread=False):
        observed = regions(process.pid)
        pages = sum(row["dirtied_pages"] + row["swapped_out_pages"] for row in observed["stack_regions"])
        kib = observed["page_bytes"] * pages / 1024
        return {"stack_kib": kib, "stack_kib_by_thread": {"unattributed": kib}}

    namespace["stack_sample"] = lambda _lib, process: region_memory(process)
    profile.memory = region_memory
    workload = argparse.Namespace(streams=64, size=1024, rounds=16, stack_details=True,
                                 skip_ready_memory=False, timing_only=False, after_close=True)

    for pair in range(1, 4):
        arms = (("base", args.control), ("candidate", args.candidate))
        for arm, bins in arms[::1 if pair % 2 else -1]:
            reader, writer = os.pipe()
            try:
                prefix = fill_pipe(writer)
                held = {}

                def pipe_stdout(arguments, **kwargs):
                    kwargs["stdout"] = writer
                    return spawn(arguments, **kwargs)

                def probe(stack, name):
                    nonlocal writer
                    with patch.object(soak, "spawn", pipe_stdout):
                        start_device(stack, name)
                    os.close(writer)
                    writer = None
                    process = stack.devices[name]["proc"]
                    wait_for_two_sockets(stack, process, soak.scrape_metrics)
                    held.update(regions(process.pid))
                    if sum(row["dirtied_pages"] > 0 for row in held["stack_regions"]) != 2:
                        raise RuntimeError("both main and bootstrap stacks must be resident at the barrier")
                    verify_ready_output(reader, prefix)

                with patch.object(soak.Stack, "start_device", probe):
                    stages, verified = startup["collect"](bins, workload, extra_idle=False)
                assert held and verified == 1024
                print(json.dumps({"pair": pair, "arm": arm, "exchanges": verified,
                                  "exit_ready_output_held": held, "stages": stages}), flush=True)
            finally:
                os.close(reader)
                if writer is not None:
                    os.close(writer)


if __name__ == "__main__":
    main()
