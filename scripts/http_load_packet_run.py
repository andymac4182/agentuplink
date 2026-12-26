"""Run one fixed batch after the container has handed off to the unprivileged user."""
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from http_load_packet_plan import CALLER_MODES, ONE_WAY_MS, SOURCES, plan  # noqa: E402
from http_load_packet_probe import (  # noqa: E402
    CALLER_PORT, PORT, calibrate, check_tcp_defaults, clock_observer, counters, require, tcp_settings,
)
from http_load_packet_tcp import observe_tcp, reduce_samples  # noqa: E402


def measure(mode, args, observed, digests, *, tcp=False):
    before = counters(mode)
    with tempfile.TemporaryDirectory(dir="/tmp") as root:
        path = Path(root) / "trial"
        command = [
            sys.executable, "-IB", "scripts/http-load.py", "local", "--bin-dir", "/usr/local/bin",
            "--out", str(path), "--connection", "h2", "--selector", "a", "--path-timing",
            "--device-port", str(PORT),
            *(["--caller-port", str(CALLER_PORT)] if mode in CALLER_MODES else []), *args,
        ]
        seconds = int(args[args.index("--seconds") + 1])
        monitor = observe_tcp() if tcp else nullcontext()
        with monitor as snapshots, clock_observer() as (clock_start, jumps):
            result = subprocess.run(command, stdout=sys.stderr, timeout=seconds + 180)
        require(result.returncode in (0, 1), "Local packet workload could not run")
        row = json.loads((path / "report.json").read_bytes())
    require(row["target"] == "local" and row["selector"] == "a" and row["connection"] == "h2"
            and row["testDevicePort"] == PORT
            and row.get("testCallerPort") == (CALLER_PORT if mode in CALLER_MODES else None) and row["tunnelRttMs"] == 0 and "tunnelDelay" not in row,
            "Unexpected local packet workload")
    require(row["status"] == ("fail" if result.returncode else "pass"), "Workload status mismatch")
    time.sleep(.6)  # Include late packets from connection shutdown.
    after = counters(mode)
    diff = {k: after[k] - v for k, v in before.items()}
    traffic = [diff["lo_tx_packets"]] if mode == "direct" else [diff["packets"], diff["bytes"]]
    require(min(traffic) > 0 and min(diff.values()) >= 0,
            "Missing packet traffic or invalid counters")
    tcp_defaults = tcp_settings()
    check_tcp_defaults(mode, tcp_defaults)
    delay = dict(kind="linux-netem", mode=mode, placement="ingress-veth",
                 oneWayMs=ONE_WAY_MS.get(mode, 100),
                 configuredRandomLossPercent=.1 if mode == "loss" else 0,
                 limitPackets=16384, calibration=observed, counters=diff, clockChecks=jumps,
                 tcpDefaults=tcp_defaults, sourceSha256=digests, os=platform.system(),
                 kernel=platform.release(), arch=platform.machine(), processors=os.cpu_count())
    if mode == "access":
        delay.update(exitToRelayMbit=20, relayToExitMbit=100)
    if row["steps"]:
        resource_start = row["steps"][0].pop("testResourceStartNs", None)
        if resource_start is not None:
            require(clock_start <= resource_start <= time.monotonic_ns(), "Invalid sample boundary")
            delay["resourceStartMs"] = (resource_start - clock_start) // 1_000_000
            if tcp:
                # Discard the first 250 ms for parallel worker alignment and
                # keep the timed aggregate separate from the final drain.
                elapsed_ms = min(1000 * seconds, row["steps"][0]["elapsedMs"])
                try:
                    delay["tcpInfo"], delay["tcpProgress"] = reduce_samples(
                        snapshots, resource_start + 250_000_000, resource_start + int(elapsed_ms * 1e6),
                        origin_ns=resource_start,
                        drain_end_ns=resource_start + int(row["steps"][0]["elapsedMs"] * 1e6))
                except RuntimeError as error:
                    print(str(error), file=sys.stderr)
                    delay["tcpInfo"] = None
    row["packetDelay"] = delay
    return row


def main(suite, batch):
    mode, trials = plan(suite)[int(batch)]
    calibration = calibrate(mode)
    print("Calibration", mode, json.dumps(calibration), file=sys.stderr)
    digests = {f: hashlib.sha256(Path(f).read_bytes()).hexdigest() for f in SOURCES}
    for tag, args in trials:
        print("Running", tag, file=sys.stderr, flush=True)
        row = measure(mode, args, calibration, digests, tcp=suite in ("tcp", "tcp-limits"))
        print(json.dumps([tag, row], separators=(",", ":"), allow_nan=False), flush=True)


def dispatch(suite, detail):
    if suite == "slow-start":
        import http_load_slow_start_run
        http_load_slow_start_run.main(detail)
    elif suite == "slow-start-flow":
        import http_load_slow_start_run
        http_load_slow_start_run.pump()
    else:
        main(suite, detail)


if __name__ == "__main__":
    try:
        dispatch(*sys.argv[1:])
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError, RuntimeError) as error:
        print(str(error) if isinstance(error, RuntimeError) else "Packet fixture failed during setup or measurement",
              file=sys.stderr)
        sys.exit(2)
