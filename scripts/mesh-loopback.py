#!/usr/bin/env python3
"""Measure verified H3 loopback calls and transfers on Linux or macOS.

Each result covers exactly one server/client pair. wait4 reports both
processes' *whole lifetimes*, including setup and warmup. The inner load's
elapsed_ns remains the benchmark window. No root or namespaces required.
"""

import argparse
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import runpy
import selectors
import signal
import socket
import subprocess
import sys
import tempfile
import time


client_rows = runpy.run_path(str(Path(__file__).with_name("mesh-bench.py")))["client_rows"]
PHASES = (
    "call,c=4,dur=2,warm=500,in=32768,out=1048576,wait=1",
    "transfer,dir=down,n=6,bytes=4194304",
    "transfer,dir=up,n=6,bytes=1048576",
)
LIMITS = (
    "connections_per_peer", "streams_per_connection", "stream_body_bytes",
    "connection_body_bytes", "operation_deadline_ms", "setup_deadline_ms",
)


@dataclass(frozen=True)
class Variant:
    binary: Path
    revision: str
    adapter: str
    digest: str


def _option_flags(options, label):
    if len(options) % 2:
        raise ValueError(f"{label} options must be flag/value pairs")
    flags = options[::2]
    if any(not flag.startswith("--") for flag in flags) or len(flags) != len(set(flags)):
        raise ValueError(f"{label} options must use unique --flags")
    return set(flags)


def local_commands(item, certs, phase, address, *, mode, options=(), client_options=()):
    shared_flags = _option_flags(options, "shared")
    client_flags = _option_flags(client_options, "client")
    reserved = {"--mode", "--adapter", "--certs", "--listen", "--peer", "--node", "--phase"}
    if shared_flags & reserved or client_flags & reserved or shared_flags & client_flags:
        raise ValueError("loopback server/client options must be unique and cannot override topology")
    common = ["--mode", mode, "--adapter", item.adapter, "--certs", str(certs), *options]
    server_cmd = [item.binary, "server", "--listen", address, "--node", "1", *common]
    client_cmd = [item.binary, "client", "--peer", address, "--node", "0", *common,
                  *client_options, "--phase", phase]
    return server_cmd, client_cmd


def variant(binary, revision, adapter):
    if not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("supply a full Git revision for each artifact")
    with binary.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return Variant(binary.resolve(), revision, adapter, digest)


def reap(child, seconds):
    """Obtain per-child high-water RSS. RUSAGE_CHILDREN would mix trials."""
    deadline = time.monotonic() + seconds
    while True:
        pid, status, usage = os.wait4(child.pid, os.WNOHANG)
        if pid:
            child.returncode = os.waitstatus_to_exitcode(status)
            rss = usage.ru_maxrss if sys.platform == "darwin" else usage.ru_maxrss * 1024
            return {"cpu_s": usage.ru_utime + usage.ru_stime, "peak_rss_bytes": rss}
        if time.monotonic() >= deadline:
            raise TimeoutError(f"{child.args[1]} did not exit within {seconds}s")
        time.sleep(0.01)


def stop(child):
    # No poll or communicate before wait4. Reaping a child loses its usage.
    if child.returncode is None:
        child.kill()
        child.wait()


@contextmanager
def open_loopback_server(item, certs, phase, kind, *, mode, options, client_options):
    """Retry a diagnosed port collision before starting the client."""
    for attempt in range(3):
        with socket.socket(socket.AF_INET, kind) as reserved:
            reserved.bind(("127.0.0.1", 0))
            address = "127.0.0.1:%d" % reserved.getsockname()[1]
        server_cmd, client_cmd = local_commands(
            item, certs, phase, address, mode=mode, options=options,
            client_options=client_options,
        )
        with tempfile.TemporaryFile() as errors, subprocess.Popen(
            server_cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=errors,
        ) as server:
            try:
                with selectors.DefaultSelector() as reader:
                    reader.register(server.stdout, selectors.EVENT_READ)
                    ready = os.read(server.stdout.fileno(), 64) if reader.select(15) else None
                if ready == b"ready\n":
                    yield server, client_cmd, address
                    return
                errors.seek(0)
                first_line = errors.readline(512)
                if (attempt < 2 and ready == b""
                        and first_line.startswith(b"Error: Os {")
                        and b"kind: AddrInUse," in first_line
                        and server.wait(timeout=1) != 0):
                    continue
                raise RuntimeError("the owned loopback server did not signal readiness")
            finally:
                stop(server)
                errors.seek(0)
                for line in errors:
                    sys.stderr.write(line.decode(errors="replace"))


def run_local(item, certs, phase, *, mode, options=(), client_options=(), timeout=90):
    """Run one fresh pair and return native counters and both process lifetimes."""
    if mode not in ("h2", "http2", "h3"):
        raise ValueError("loopback requires h2, http2 or h3")
    kind = socket.SOCK_STREAM if mode in ("h2", "http2") else socket.SOCK_DGRAM
    with open_loopback_server(
        item, certs, phase, kind, mode=mode, options=options, client_options=client_options,
    ) as (server, client_cmd, address):
        with tempfile.TemporaryFile() as output:
            with subprocess.Popen(client_cmd, stdin=subprocess.DEVNULL, stdout=output) as client:
                try:
                    usage = reap(client, timeout)
                finally:
                    stop(client)
                if client.returncode != 0:
                    raise RuntimeError(f"mesh_bench client exited with {client.returncode}")
            output.seek(0)
            rows = list(client_rows(output.read().decode(), mode, item.adapter, [phase], 1))
        if server.poll() is not None:
            raise RuntimeError("loopback server exited before teardown")
        os.kill(server.pid, signal.SIGTERM)
        server_usage = reap(server, 10)
        if server.returncode != -signal.SIGTERM:
            raise RuntimeError(f"unexpected loopback server exit {server.returncode}")
    with socket.socket(socket.AF_INET, kind) as probe:
        if kind == socket.SOCK_STREAM:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind(("127.0.0.1", int(address.rsplit(":", 1)[1])))
    if len(rows) != 1:
        raise RuntimeError(f"expected one native row for {phase}, found {len(rows)}")
    return rows[0], usage, server_usage


def run_phase(item, certs, phase):
    row, usage, server_usage = run_local(item, certs, phase, mode="h3")
    if "failed" in row:
        raise RuntimeError(f"unverified {phase} for {item.adapter}: {row['failed']}")
    return {
        "adapter": item.adapter, "revision": item.revision, "binary_sha256": item.digest,
        "client": usage, "server": server_usage, "limits": {k: row[k] for k in LIMITS},
        "load": row["loads"][0],
    }


def check_pair(rows):
    if len(rows) != 2 or rows[0]["limits"] != rows[1]["limits"]:
        raise ValueError("missing trial or mismatched H3 limits")
    for row in rows:
        if row["limits"]["connections_per_peer"] != 1 or any(
                type(row["limits"][key]) is not int or row["limits"][key] <= 0 for key in LIMITS):
            raise ValueError("expected one connection per peer and positive limits")
        for side in ("client", "server"):
            cpu = row[side].get("cpu_s")
            rss = row[side].get("peak_rss_bytes")
            if (type(cpu) not in (int, float) or cpu <= 0 or not math.isfinite(cpu)
                    or type(rss) is not int or rss <= 0):
                raise ValueError("missing process resource measurements")


def compare(variants, rounds, output):
    if rounds < 2 or rounds % 2:
        raise ValueError("use an even number of rounds to balance launch order")
    with tempfile.TemporaryDirectory(prefix="mesh-loopback-") as directory:
        certs = Path(directory) / "certs"
        subprocess.run([variants[0].binary, "gen", certs, "2"], check=True, timeout=30)
        machine = {"os": platform.system(), "arch": platform.machine(),
                   "release": platform.release(), "cpus": os.cpu_count()}
        for turn in range(rounds):
            order = variants[::-1] if turn % 2 else variants
            for phase in PHASES:
                rows = [run_phase(item, certs, phase) for item in order]
                check_pair(rows)
                record = {"round": turn + 1, "phase": phase, "link": "loopback",
                          "machine": machine, "scope": "process_lifetime", "trials": rows}
                print(json.dumps(record, sort_keys=True, allow_nan=False), file=output, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--baseline-binary", type=Path, help="compare two relay builds instead")
    parser.add_argument("--baseline-revision")
    parser.add_argument("--rounds", type=int, default=4)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if sys.platform not in ("linux", "darwin"):
        parser.error("requires Linux or macOS wait4 resource accounting")
    if bool(args.baseline_binary) != bool(args.baseline_revision):
        parser.error("baseline binary and revision must be supplied together")
    if os.path.lexists(args.out) or not args.out.parent.is_dir():
        parser.error("choose a new output path in an existing directory")
    first = variant(args.binary, args.revision, "relay")
    if args.baseline_binary:
        second = variant(args.baseline_binary, args.baseline_revision, "relay")
        if first.digest == second.digest or first.revision == second.revision:
            parser.error("a relay comparison needs two distinct binaries and revisions")
    else:
        second = Variant(first.binary, first.revision, "standalone", first.digest)
    # Do not publish partial rounds as a complete comparison.
    with tempfile.TemporaryFile(mode="w+t") as records:
        compare([first, second], args.rounds, records)
        records.seek(0)
        with args.out.open("x") as output:
            output.write(records.read())


if __name__ == "__main__":
    main()
