"""Sample relay startup and authenticated echo stacks outside timed comparisons."""
import argparse
import asyncio
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import time
import tomllib
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import auth_resource_profile as profile


def stack_sample(lib, process):
    if process.poll() is not None:
        raise RuntimeError("server exited before stack attribution")
    regions = subprocess.check_output(
        ["vmmap", "-wide", "-pages", "-forkCorpse", str(process.pid)],
        text=True, timeout=6,
    )
    by_thread = profile.probe.stack_pages(regions)
    if not by_thread:
        raise RuntimeError("vmmap returned no stack mappings")
    return {
        "stack_kib": sum(by_thread.values()),
        "stack_kib_by_thread": by_thread,
        "live_threads": profile.counters(lib, process.pid)[2],
    }


def wait_without_consumers(stack, seconds):
    time.sleep(seconds)
    profile.settled(stack, 0)


TLS_READY = (b"CONNECTION ESTABLISHED", b"TLSv1.3", b"Verification: OK", b"X25519MLKEM768")


def read_until(stream, accepted, timeout=10):
    limit = time.monotonic() + timeout
    output = bytearray()
    while not accepted(output):
        remaining = limit - time.monotonic()
        if remaining <= 0 or not select.select([stream], [], [], remaining)[0]:
            raise TimeoutError("fixture TLS probe did not reach its expected phase")
        chunk = os.read(stream.fileno(), 4096)
        if not chunk:
            raise RuntimeError("fixture TLS probe ended before reaching its expected phase")
        output.extend(chunk)
        if len(output) > 16384:
            raise RuntimeError("unexpected fixture TLS probe output")


def device_tls_snapshots(stack, name, lib):
    device = stack.devices[name]
    credentials = tomllib.loads(device["config"].read_text())["credentials"]
    base = device["dir"]
    with subprocess.Popen([
        "openssl", "s_client", "-brief", "-tls1_3", "-noservername",
        "-groups", "X25519MLKEM768", "-alpn", "http/1.1",
        "-verify_return_error", "-verify_ip", "127.0.0.1",
        "-connect", f"127.0.0.1:{stack.device_port}",
        "-CAfile", str(base / credentials["server_ca"]),
        "-cert", str(base / credentials["client_certificate"]),
        "-key", str(base / credentials["client_key"]),
    ], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        try:
            read_until(
                client.stderr, lambda data: all(marker in data for marker in TLS_READY)
            )
            # Let the server consume the client's final handshake flight.
            time.sleep(.15)
            if client.poll() is not None:
                raise RuntimeError("the relay closed the fixture TLS connection")
            after_tls = stack_sample(lib, stack.relay)
            client.stdin.write(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n")
            client.stdin.flush()
            read_until(client.stdout, lambda data: data.startswith(b"HTTP/1.1 ") and b"\r\n" in data)
            after_http = stack_sample(lib, stack.relay)
        finally:
            if client.poll() is None:
                client.terminate()
                try:
                    client.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    client.kill()
                    client.wait()
    metrics = profile.echo.soak.scrape_metrics(stack.metrics_port)
    keys = ("streams", "device_sessions", "device_sockets")
    if any(metrics["tunnel_relay_" + key] for key in keys):
        raise RuntimeError("handshake-only fixture unexpectedly attached a device or consumer")
    return {"tls_only": {"relay": after_tls}, "tls_and_http": {"relay": after_http}}


def consumer_tls_snapshot(stack, lib):
    context = profile.echo.soak.client_ctx(stack)
    with socket.create_connection(("127.0.0.1", stack.consumer_port), timeout=5) as tcp:
        with context.wrap_socket(tcp, server_hostname="localhost") as secure:
            if secure.version() != "TLSv1.3":
                raise RuntimeError("fixture consumer did not negotiate TLS 1.3")
            return {"relay": stack_sample(lib, stack.relay)}


def collect(binary_dir, workload, extra_idle, device_tls=False, consumer_tls=False):
    original = profile.echo.soak.Stack.start_device
    stages = {}
    lib = profile.libproc()

    def before_device(stack, name):
        metrics = profile.echo.soak.scrape_metrics(stack.metrics_port)
        keys = ("streams", "device_sessions", "device_sockets", "queue_bytes", "replay_bytes")
        if any(metrics["tunnel_relay_" + key] for key in keys):
            raise RuntimeError("the relay had live device or consumer state before its first device")
        stages["listening"] = {"relay": stack_sample(lib, stack.relay)}
        if consumer_tls:
            stages["consumer_tls_only"] = consumer_tls_snapshot(stack, lib)
        if device_tls:
            stages.update(device_tls_snapshots(stack, name, lib))
        original(stack, name)

    with redirect_stdout(sys.stderr), patch.object(
        profile.echo.soak.Stack, "start_device", before_device
    ):
        with profile.echo.fixture(binary_dir, 4 * 1024**2) as stack:
            servers = {"relay": stack.relay, "exit": stack.devices["a"]["proc"]}
            wait_without_consumers(stack, 1)
            stages["authenticated_ready"] = {
                side: stack_sample(lib, process) for side, process in servers.items()
            }
            if extra_idle:
                wait_without_consumers(stack, 12)
                stages["settled_after_idle"] = {
                    side: stack_sample(lib, process) for side, process in servers.items()
                }
            result = asyncio.run(profile.run(stack, workload, measure_counters=False))
    if result["count"] != workload.streams * workload.rounds:
        raise RuntimeError("unexpected number of verified exchanges")
    stack_fields = ("stack_kib", "stack_kib_by_thread")
    for stage in ("open", "closed"):
        stages[stage] = {}
        for side in servers:
            server = result[side]
            snapshot = server if stage == "open" else server["after_close"]
            stages[stage][side] = {field: snapshot[field] for field in stack_fields}
    return stages, result["count"]


def main():
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("control", type=Path)
    args.add_argument("candidate", type=Path)
    args.add_argument("--pairs", type=profile.echo.positive_int, default=3)
    args.add_argument("--streams", choices=(32, 64), type=int, default=64)
    args.add_argument("--extra-idle", action="store_true")
    args.add_argument(
        "--device-tls", action="store_true",
        help="sample a fixture-only device TLS handshake before attaching the regular exit",
    )
    args.add_argument(
        "--consumer-tls", action="store_true",
        help="sample a verified public TLS handshake before the first device attaches",
    )
    options = args.parse_args()
    if sys.platform != "darwin":
        args.error("requires macOS")
    workload = argparse.Namespace(
        streams=options.streams,
        size=16384 if options.streams == 32 else 1024,
        rounds=16,
        stack_details=True,
        skip_ready_memory=False,
        timing_only=False,
        after_close=True,
    )
    os.umask(0o077)
    os.environ["TOKIO_WORKER_THREADS"] = "1"
    binaries = (("control", options.control), ("candidate", options.candidate))
    for pair in range(1, options.pairs + 1):
        for label, directory in binaries[::1 if pair % 2 else -1]:
            stages, exchanges = collect(
                directory.resolve(), workload, options.extra_idle,
                options.device_tls, options.consumer_tls,
            )
            print(json.dumps({
                "pair": pair, "build": label, "streams": workload.streams,
                "size": workload.size, "workers": 1,
                "verified_exchanges": exchanges, "stages": stages,
            }), flush=True)


if __name__ == "__main__":
    main()
