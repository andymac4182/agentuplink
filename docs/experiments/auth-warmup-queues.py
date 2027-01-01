"""Inspect relay queue drain after the authenticated benchmark warm-up."""

import argparse
import asyncio
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from unittest.mock import patch

GAUGES = ("streams", "device_sessions", "device_sockets", "queue_bytes", "replay_bytes")


class WarmupComplete(Exception):
    pass


def status_summary(binaries, socket_path):
    try:
        result = subprocess.run(
            [binaries / "tunnel-relay", "status", "--socket", socket_path],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=0.5, check=True,
        )
        status = json.loads(result.stdout)
    except (subprocess.SubprocessError, ValueError) as error:
        return {"probe_error": type(error).__name__}
    session_fields = (
        "phase", "session_budget_bytes_in_use", "retained_streams", "control_queue_in_use",
        "active_data_queue_in_use", "candidate_data_queue_in_use",
    )
    return {
        "sessions_total": status["sessions_total"],
        "sessions": [
            {
                **{key: session[key] for key in session_fields},
                "reported_cursors": len(session["stream_cursors"]),
                "relay_unacked_max": max(
                    (row["relay_to_connector_emitted"] - row["relay_to_connector_acked"]
                     for row in session["stream_cursors"]), default=0,
                ),
                "exit_undelivered_max": max(
                    (row["connector_to_relay_received"] - row["connector_to_relay_delivered"]
                     for row in session["stream_cursors"]), default=0,
                ),
            }
            for session in status["sessions"]
        ],
    }


def run_warmup(profile, binaries, with_status):
    status_socket = None
    args = SimpleNamespace(streams=32, size=16384, stack_details=True, skip_ready_memory=False)
    expected = (args.streams, 1, 2, 0, 0)
    normal_settled = profile.settled
    observations = []

    def observe(stack, streams, **settling_options):
        if not streams:
            return normal_settled(stack, streams, **settling_options)
        started = time.monotonic()
        deadline = started + 2.0
        while True:
            current = profile.echo.soak.scrape_metrics(stack.metrics_port)
            values = tuple(current["tunnel_relay_" + key] for key in GAUGES)
            observations.append({"elapsed_ms": round((time.monotonic() - started) * 1000, 2),
                                 **dict(zip(GAUGES, values, strict=True))})
            if len(observations) == 1 and status_socket is not None and values != expected:
                observations[-1]["local_status"] = status_summary(binaries, status_socket)
            remaining = deadline - time.monotonic()
            if values == expected or remaining <= 0:
                raise WarmupComplete
            time.sleep(min(0.05, remaining))

    profile.settled = observe
    try:
        with contextlib.ExitStack() as scope:
            scope.enter_context(contextlib.redirect_stdout(sys.stderr))
            if with_status:
                temp = scope.enter_context(tempfile.TemporaryDirectory(prefix="au-queues-", dir="/private/tmp"))
                status_socket = Path(temp) / "relay.sock"
                normal_spawn = profile.echo.soak.spawn

                def spawn_with_status(argv, **kwargs):
                    if len(argv) > 4 and Path(argv[3]).name == "tunnel-relay" and argv[4] == "serve":
                        argv = [*argv, "--status-socket", str(status_socket)]
                    return normal_spawn(argv, **kwargs)

                scope.enter_context(patch.object(profile.echo.soak, "spawn", spawn_with_status))
            stack = scope.enter_context(profile.echo.fixture(binaries, 4 * 1024**2))
            try:
                asyncio.run(profile.run(stack, args, measure_counters=False))
            except WarmupComplete:
                pass
    finally:
        profile.settled = normal_settled
    if not observations:
        raise RuntimeError("benchmark did not reach the open warm-up check")
    return observations


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", type=Path)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--trials", type=int, default=12)
    parser.add_argument("--local-status", action="store_true")
    args = parser.parse_args()
    if args.trials < 1:
        parser.error("trials must be positive")
    os.umask(0o077)
    spec = importlib.util.spec_from_file_location("auth_profile", args.profile)
    profile = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(profile)
    failures = 0
    for trial in range(1, args.trials + 1):
        probes = run_warmup(profile, args.binaries, args.local_status)
        initial = probes[0]
        if tuple(initial[key] for key in GAUGES) != (32, 1, 2, 0, 0):
            failures += 1
        print(json.dumps({"trial": trial, "warmup_exchanges": 256, "gauges": probes}), flush=True)
        if failures >= 2:
            break


if __name__ == "__main__":
    main()
