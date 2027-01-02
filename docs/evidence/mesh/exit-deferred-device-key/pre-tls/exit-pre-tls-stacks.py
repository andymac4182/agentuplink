"""Compare pinned exit stacks before receipt of a TLS response and at readiness."""

import argparse
import json
import os
from pathlib import Path
import runpy
import signal
import subprocess
import time
from unittest.mock import patch


def wait_for_relay_stop(relay):
    deadline = time.monotonic() + 1
    while time.monotonic() < deadline:
        state = subprocess.check_output(
            ["/bin/ps", "-p", str(relay.pid), "-o", "state="], text=True, timeout=1
        ).strip()
        if state.startswith("T"):
            return
        time.sleep(.01)
    raise RuntimeError("disposable relay did not stop")


def wait_for_exit_socket(process, port):
    remote = f"->127.0.0.1:{port}"
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("disposable exit stopped before opening its device socket")
        result = subprocess.run(
            ["/usr/sbin/lsof", "-nP", "-a", "-p", str(process.pid),
             "-iTCP", "-sTCP:ESTABLISHED", "-Fn"],
            capture_output=True, text=True, timeout=1, check=False,
        )
        if any(line.startswith("n") and line.endswith(remote) for line in result.stdout.splitlines()):
            return
        time.sleep(.02)
    raise RuntimeError("no established exit socket at the pre-TLS barrier")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    args = parser.parse_args()

    scripts = args.repo / "scripts"
    startup = runpy.run_path(str(scripts / "auth_resource_startup_stacks.py"))
    region_script = args.repo / "docs/experiments/relay-preconfig-regions.py"
    regions = runpy.run_path(str(region_script))["stack_regions"]
    env = startup["collect"].__globals__
    profile = env["profile"]
    stack_type = profile.echo.soak.Stack
    start_device = stack_type.start_device
    os.environ["TOKIO_WORKER_THREADS"] = "1"

    def region_memory(process, *, per_thread=False):
        observed = regions(process.pid)
        pages = sum(row["dirtied_pages"] + row["swapped_out_pages"]
                    for row in observed["stack_regions"])
        stack_kib = observed["page_bytes"] * pages / 1024
        return {"stack_kib": stack_kib, "stack_kib_by_thread": {"unattributed": stack_kib}}

    env["stack_sample"] = lambda _lib, process: region_memory(process)
    profile.memory = region_memory
    workload = argparse.Namespace(streams=64, size=1024, rounds=16, stack_details=True,
                                 skip_ready_memory=False, timing_only=False, after_close=True)

    for pair in range(1, 4):
        arms = (("base", args.control), ("candidate", args.candidate))
        for arm, bins in arms[::1 if pair % 2 else -1]:
            before_tls = {}

            def probe(stack, name):
                relay = stack.relay
                if relay not in stack.relay_procs or relay.poll() is not None:
                    raise RuntimeError("relay is not an active fixture child")
                relay.send_signal(signal.SIGSTOP)
                try:
                    wait_for_relay_stop(relay)
                    start_device(stack, name)
                    process = stack.devices[name]["proc"]
                    wait_for_exit_socket(process, stack.device_port)
                    before_tls.update(regions(process.pid))
                finally:
                    if relay.poll() is None:
                        relay.send_signal(signal.SIGCONT)

            with patch.object(stack_type, "start_device", probe):
                stages, verified = startup["collect"](bins, workload, extra_idle=False)
            assert before_tls and verified == 1024
            print(json.dumps({"pair": pair, "arm": arm, "exchanges": verified,
                              "exit_pre_tls": before_tls, "stages": stages}), flush=True)


if __name__ == "__main__":
    main()
