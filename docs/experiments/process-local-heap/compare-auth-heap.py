"""Compare process-local malloc totals in authenticated fixtures without timing."""
import argparse
import asyncio
from contextlib import ExitStack, redirect_stdout
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from unittest.mock import patch


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("library", type=Path)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--pairs", type=int, choices=(1, 2, 4), default=4)
    parser.add_argument("--rounds", type=int, choices=(16, 512), default=512)
    parser.add_argument("--enable-tls-helper", action="store_true")
    parser.add_argument("--candidate-relay-io-events", type=int, nargs=2, metavar=("IDLE", "BUSY"))
    parser.add_argument("--common-relay-io-events", type=int, nargs=2, metavar=("IDLE", "BUSY"))
    parser.add_argument("--candidate-exit-io-events", type=int, nargs=2, metavar=("IDLE", "BUSY"))
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires Darwin malloc zones")
    helper = "AGENTUPLINK_PROFILE_TLS_HELPER"
    if helper in os.environ:
        parser.error(f"unset {helper} before running the comparison")
    relay_limits = ("AGENTUPLINK_PROFILE_IO_EVENTS", "AGENTUPLINK_PROFILE_BUSY_IO_EVENTS")
    exit_limits = ("AGENTUPLINK_PROFILE_EXIT_IO_EVENTS", "AGENTUPLINK_PROFILE_EXIT_BUSY_IO_EVENTS")
    if any(name in os.environ for name in (*relay_limits, *exit_limits)):
        parser.error("unset all event-limit settings before the comparison")
    if args.common_relay_io_events and args.candidate_relay_io_events:
        parser.error("choose a common relay limit or a candidate-only relay limit")
    for capacities in (args.common_relay_io_events, args.candidate_relay_io_events, args.candidate_exit_io_events):
        if capacities and min(capacities) <= 0:
            parser.error("event limits must be positive")
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    if args.enable_tls_helper:
        os.environ[helper] = "1"
    loaded = runpy.run_path(str(args.repo.resolve() / "scripts/auth_resource_profile.py"))
    profile = loaded["run"].__globals__
    soak = profile["echo"].soak
    probe = runpy.run_path(str(Path(__file__).with_name("heap-reporter.py")))
    roles = {"tunnel-relay": "serve", "tunnel-exit-node": "connect"}
    original_spawn = soak.spawn

    def child_setup():
        soak._child_setup()
        os.nice(10)

    def direct_spawn(command, **kwargs):
        return subprocess.Popen(command, start_new_session=True, preexec_fn=child_setup, **kwargs)

    for pair in range(1, args.pairs + 1):
        order = 1 if pair % 2 else -1
        for streams, size in ((64, 1024), (32, 16384))[::order]:
            for label, binaries in (("control", args.control), ("candidate", args.candidate))[::order]:
                bins = binaries.resolve()
                approved = {(bins / role).resolve(): verb for role, verb in roles.items()}
                if not all(path.is_file() for path in approved):
                    raise RuntimeError("fixture binaries are missing")
                relay_capacities = args.common_relay_io_events
                exit_capacities = None
                if label == "candidate":
                    relay_capacities = args.candidate_relay_io_events or relay_capacities
                    exit_capacities = args.candidate_exit_io_events
                relay_settings = dict(zip(relay_limits, map(str, relay_capacities), strict=True)) if relay_capacities else {}
                exit_settings = dict(zip(exit_limits, map(str, exit_capacities), strict=True)) if exit_capacities else {}
                settings = {**relay_settings, **exit_settings}
                with ExitStack() as cleanup:
                    reports = {}

                    def spawn(command, **kwargs):
                        if command[:3] != ["nice", "-n", "10"] or len(command) < 5:
                            return original_spawn(command, **kwargs)
                        executable = Path(command[3]).resolve()
                        if approved.get(executable) != command[4]:
                            return original_spawn(command, **kwargs)
                        process, channel = probe["launch"](
                            command[3:], args.library, spawn=direct_spawn, **kwargs,
                        )
                        cleanup.callback(channel.close)
                        reports[process] = channel
                        return process

                    def memory(process, *, per_thread=False):
                        if process.poll() is not None:
                            raise RuntimeError("server exited before its allocation sample")
                        return reports[process].memory()

                    workload = argparse.Namespace(
                        streams=streams, size=size, rounds=args.rounds, stack_details=True,
                        skip_ready_memory=False, timing_only=False, after_close=True,
                    )
                    with (
                        patch.dict(os.environ, settings),
                        redirect_stdout(sys.stderr),
                        patch.object(soak, "spawn", spawn),
                        patch.dict(profile, {"memory": memory}),
                        profile["echo"].fixture(bins, 4 * 1024**2) as fixture,
                    ):
                        if set(reports) != {fixture.relay, fixture.devices["a"]["proc"]}:
                            raise RuntimeError("expected both and only the fixture's servers")
                        result = asyncio.run(profile["run"](fixture, workload, measure_counters=False))
                    if result["count"] != streams * args.rounds:
                        raise RuntimeError("incomplete authenticated fixture")
                    print(json.dumps({
                        "method": "instrumented process-local malloc zone statistics",
                        "pair": pair, "build": label, "relay_io_events": relay_settings,
                        **({"exit_io_events": exit_settings} if args.candidate_exit_io_events else {}), **result,
                    }), flush=True)


if __name__ == "__main__":
    main()
