#!/usr/bin/env python3
"""Qualify pinned, independently built peer transport fixtures on loopback.

The script never builds or deploys binaries. It verifies the supplied SHA-256
and embedded revision for each executable, then starts only their test fixture
listeners on 127.0.0.1. JSONL records use the shared mesh qualification schema
with a compatibility matrix extension.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
import pathlib
import platform
import re
import selectors
import socket
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURE_PROTOCOL = 1
TUNNEL_ADAPTER = "tunnel-transport"
SHARED_H3_ADAPTER = "mesh-transport-http3"
COMMON_CARRIER = "http2-plain"
OTHER_COMMON_CARRIERS = ("http3", "http1-plain")
BASELINE_ONLY_CARRIER = "http1"
CANDIDATE_ONLY_CARRIER = "http2"
CHUNK_BYTES = 96 * 1024
REHEARSAL_ACTIVE_HOLD_MS = 750
CONSUMER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")


class QualificationError(RuntimeError):
    pass


def validate_consumer_rehearsal_args(enabled, affected_consumer, healthy_consumer):
    if not enabled:
        if affected_consumer is not None or healthy_consumer is not None:
            raise QualificationError("consumer IDs require --consumer-rehearsal")
        return
    for label, consumer in (
        ("affected", affected_consumer),
        ("healthy", healthy_consumer),
    ):
        if not isinstance(consumer, str) or not CONSUMER_ID.fullmatch(consumer):
            raise QualificationError(f"{label} consumer ID has an invalid format")
    if affected_consumer == healthy_consumer:
        raise QualificationError("affected and healthy consumer IDs must differ")


def sha256_file(path):
    digest = hashlib.sha256()
    with pathlib.Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def parse_json_lines(output, *, event=None):
    records = []
    for line in output.splitlines():
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            records.append(value)
    if event is not None:
        records = [record for record in records if record.get("event") == event]
    return records


def describe_binary(
    path,
    expected_sha256,
    expected_revision,
    expected_adapter=TUNNEL_ADAPTER,
):
    binary = pathlib.Path(path).resolve()
    if not binary.is_file():
        raise QualificationError(f"fixture executable is unavailable: {binary}")
    actual_sha256 = sha256_file(binary)
    if actual_sha256 != expected_sha256.lower():
        raise QualificationError(
            f"{binary.name} SHA-256 mismatch: expected {expected_sha256.lower()}, got {actual_sha256}"
        )
    try:
        completed = subprocess.run(
            [str(binary), "--describe"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        raise QualificationError(f"{binary.name} does not provide the fixture CLI: {error}") from error
    descriptions = parse_json_lines(completed.stdout)
    if completed.returncode != 0 or not descriptions:
        detail = completed.stderr.strip() or completed.stdout.strip() or "no fixture description"
        raise QualificationError(f"{binary.name} does not provide the fixture CLI: {detail}")
    description = descriptions[-1]
    if description.get("fixture_protocol") != FIXTURE_PROTOCOL:
        raise QualificationError(
            f"{binary.name} fixture protocol is {description.get('fixture_protocol')!r}; "
            f"expected {FIXTURE_PROTOCOL}"
        )
    if description.get("revision") != expected_revision:
        raise QualificationError(
            f"{binary.name} embeds revision {description.get('revision')!r}; "
            f"expected {expected_revision!r}"
        )
    if not description.get("toolchain"):
        raise QualificationError(f"{binary.name} does not report its build toolchain")
    if not isinstance(description.get("features"), list):
        raise QualificationError(f"{binary.name} does not report its build features")
    # The first fixture protocol predates the explicit adapter field. Keep
    # those immutable application fixture artifacts readable as the original
    # tunnel-transport profile.
    adapter = description.get("adapter", TUNNEL_ADAPTER)
    if adapter != expected_adapter:
        raise QualificationError(
            f"{binary.name} reports adapter {adapter!r}; expected {expected_adapter!r}"
        )
    expected_carriers = sorted(matrix_profile(expected_adapter)["supported_carriers"])
    carriers = description.get("carriers")
    if (
        not isinstance(carriers, list)
        or not all(isinstance(carrier, str) for carrier in carriers)
        or sorted(carriers) != expected_carriers
    ):
        raise QualificationError(
            f"{binary.name} reports carriers {carriers!r}; expected {expected_carriers}"
        )
    return {
        "path": str(binary),
        "sha256": actual_sha256,
        "revision": expected_revision,
        "toolchain": description["toolchain"],
        "features": sorted(description["features"]),
        "adapter": adapter,
        "carriers": sorted(description.get("carriers", [])),
        "fixture_protocol": description["fixture_protocol"],
    }


def validate_identity_pair(baseline, candidate):
    errors = []
    if baseline["sha256"] == candidate["sha256"]:
        errors.append("baseline and candidate executable SHA-256 values are identical")
    if baseline["revision"] == candidate["revision"]:
        errors.append("baseline and candidate embedded revisions are identical")
    if baseline.get("adapter", TUNNEL_ADAPTER) != candidate.get("adapter", TUNNEL_ADAPTER):
        errors.append("baseline and candidate fixture adapters differ")
    return errors


def matrix_profile(adapter):
    if adapter == TUNNEL_ADAPTER:
        return {
            "scenario": "peer-wire-compatibility",
            "common_carrier": COMMON_CARRIER,
            "other_common_carriers": OTHER_COMMON_CARRIERS,
            "baseline_tcp_carriers": [COMMON_CARRIER, "http1-plain", BASELINE_ONLY_CARRIER],
            "candidate_tcp_carriers": [COMMON_CARRIER, "http1-plain", CANDIDATE_ONLY_CARRIER],
            "baseline_control_carrier": BASELINE_ONLY_CARRIER,
            "candidate_control_carrier": CANDIDATE_ONLY_CARRIER,
            "unsupported_carrier": CANDIDATE_ONLY_CARRIER,
            "supported_carriers": ["http3", "http2-plain", "http1-plain", "http1", "http2"],
            "uncovered_combinations": [
                {
                    "combination": "multi-carrier negotiation across the rolling pair",
                    "reason": "each call pins one carrier so the observed outcome is attributable",
                },
                {
                    "combination": "Redis membership, owner fencing and application recovery",
                    "reason": "the process fixture does not run a deployed relay cluster",
                },
            ],
        }
    if adapter == SHARED_H3_ADAPTER:
        return {
            "scenario": "shared-http3-peer-wire-compatibility",
            "common_carrier": "http3",
            "other_common_carriers": (),
            "baseline_tcp_carriers": [],
            "candidate_tcp_carriers": [],
            "baseline_control_carrier": "http3",
            "candidate_control_carrier": "http3",
            "unsupported_carrier": "http2",
            "supported_carriers": ["http3"],
            "uncovered_combinations": [
                {
                    "combination": "HTTP/1 and HTTP/2 carrier pairs",
                    "reason": "mesh-transport::http3 exposes only HTTP/3; the tunnel-transport profile retains the real one-sided carrier refusal",
                },
                {
                    "combination": "Redis membership, owner fencing and application recovery",
                    "reason": "the process fixture does not run a deployed relay cluster",
                },
            ],
        }
    raise QualificationError(f"unknown peer compatibility adapter: {adapter}")


def fixture_names(adapter):
    if adapter == TUNNEL_ADAPTER:
        return ("baseline_peer_compat_fixture", "candidate_peer_compat_fixture")
    if adapter == SHARED_H3_ADAPTER:
        return ("baseline_shared_http3_fixture", "candidate_shared_http3_fixture")
    raise QualificationError(f"unknown peer compatibility adapter: {adapter}")


def safe_refusal_observed(refusal, before_count, after_count, deadline_ms):
    """A rejected single-carrier mutation must not reach its handler."""
    failure = str(refusal.get("failure", "")).lower()
    return (
        refusal.get("ok") is False
        and refusal.get("process_exit_status") not in (None, 0)
        and refusal.get("timed_out") is False
        and "timeout" not in failure
        and refusal.get("elapsed_ms", deadline_ms) < deadline_ms
        and before_count.get("ok") is True
        and after_count.get("ok") is True
        and before_count.get("body_text") == after_count.get("body_text")
    )


def environment_metadata():
    os_name = platform.system().lower()
    architecture = platform.machine().lower()
    return {
        "os": {"darwin": "macos"}.get(os_name, os_name),
        "arch": {"arm64": "aarch64", "amd64": "x86_64"}.get(architecture, architecture),
        "ci": os.environ.get("CI", "false"),
    }


def fixture(name, status, reason=None):
    return {"name": name, "required": True, "status": status, "reason": reason}


def base_record(args, started):
    profile = matrix_profile(args.adapter)
    baseline_fixture, candidate_fixture = fixture_names(args.adapter)
    return {
        "schema_version": 1,
        "scenario": profile["scenario"],
        "seed": args.seed,
        "revision": args.candidate_revision,
        "toolchain": "unavailable",
        "features": [],
        "environment": environment_metadata(),
        "fixtures": [
            fixture(baseline_fixture, "unavailable", "not probed"),
            fixture(candidate_fixture, "unavailable", "not probed"),
            fixture("loopback_tcp_udp", "skipped", "no endpoint was started"),
            fixture("synthetic_mtls_pki", "skipped", "preflight did not reach PKI setup"),
        ],
        "load": {"offered": 0, "completed": 0, "concurrency": 1, "duration_ms": 0},
        "units": "compatibility_cases",
        "timeout_ms": args.timeout_ms,
        "success_count": 0,
        "failure_count": 0,
        "verdict": "failed",
        "failure": None,
        "phases_ms": {"setup": 0, "run": 0, "check": 0, "teardown": 0},
        "cleanup": {
            "teardown_completed": False,
            "scratch_removed": False,
            "checks": {
                "fixture_processes_reaped": False,
                "fixture_stops_completed": False,
                "loopback_ports_reusable": False,
                "temporary_directory_removed": False,
                "pki_and_payload_removed": False,
            },
        },
        "execution": {
            "kind": "compatibility_supervisor",
            "timed_out": False,
            "process_started": False,
            "process_exited": None,
            "expected_verdict": "passed",
            "observed": False,
        },
        "compatibility": {
            "adapter": args.adapter,
            "baseline": None,
            "candidate": None,
            "cases": [],
            "supported_carriers": profile["supported_carriers"],
            "resource_evidence": {},
            "uncovered_combinations": profile["uncovered_combinations"],
            "application_scope": "authenticated peer transport only",
        },
        "_started_monotonic": started,
    }


def emit_report(record, output):
    record.pop("_started_monotonic", None)
    identities = (
        record["compatibility"].get("baseline"),
        record["compatibility"].get("candidate"),
    )
    for identity in identities:
        if identity is not None:
            identity["executable"] = pathlib.Path(identity.pop("path")).name
    line = json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    print(line)
    if output:
        target = pathlib.Path(output).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(line + "\n", encoding="utf-8")


def pki_paths(directory):
    return {
        "root": directory / "root.pem",
        "a_certificate": directory / "a.pem",
        "a_key": directory / "a.key",
        "a_pin": directory / "a.pin",
        "b_certificate": directory / "b.pem",
        "b_key": directory / "b.key",
        "b_pin": directory / "b.pin",
        "root_der": directory / "root.der",
        "a_certificate_der": directory / "a-leaf.der",
        "a_key_der": directory / "a-key.der",
        "b_certificate_der": directory / "b-leaf.der",
        "b_key_der": directory / "b-key.der",
    }


def generate_pki(binary, directory, timeout_seconds, adapter):
    command = [str(binary["path"]), "pki", "--directory", str(directory)]
    completed = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout_seconds,
        check=False,
    )
    if completed.returncode != 0:
        raise QualificationError("candidate fixture could not generate synthetic PKI")
    paths = pki_paths(directory)
    if adapter == TUNNEL_ADAPTER:
        required = [
            paths["root"],
            paths["a_certificate"],
            paths["a_key"],
            paths["a_pin"],
            paths["b_certificate"],
            paths["b_key"],
            paths["b_pin"],
        ]
    else:
        required = [
            paths["root_der"],
            paths["a_certificate_der"],
            paths["a_key_der"],
            paths["b_certificate_der"],
            paths["b_key_der"],
        ]
    missing = [path.name for path in required if not path.is_file()]
    if missing:
        raise QualificationError(f"synthetic PKI is incomplete: {', '.join(missing)}")
    return paths


class ServerProcess:
    def __init__(self, process, ready, port):
        self.process = process
        self.ready = ready
        self.port = port
        self.started = time.monotonic()


def read_ready(process, timeout_seconds):
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout_seconds
    try:
        while time.monotonic() < deadline:
            if process.poll() is not None:
                break
            ready = selector.select(max(0, deadline - time.monotonic()))
            if not ready:
                break
            line = process.stdout.readline()
            try:
                row = json.loads(line)
            except (json.JSONDecodeError, TypeError):
                continue
            if row.get("event") == "ready":
                return row
            if row.get("event") == "error":
                raise QualificationError(row.get("failure", "fixture server failed before readiness"))
    finally:
        selector.close()
    try:
        out, err = process.communicate(timeout=0.1)
    except subprocess.TimeoutExpired:
        out, err = "", "server process stayed alive without a ready record"
    raise QualificationError(
        "fixture server did not become ready: " + (err.strip() or out.strip() or "startup timed out")
    )


def start_server(binary, pki, accepted, limits, timeout_seconds, *, port=None, stop_after_first_ms=None, hold_ms=0):
    command = [
        binary["path"],
        "serve",
    ]
    if binary["adapter"] == SHARED_H3_ADAPTER:
        command.extend([
            "--root-der", str(pki["root_der"]),
            "--certificate-der", str(pki["b_certificate_der"]),
            "--key-der", str(pki["b_key_der"]),
            "--peer-certificate-der", str(pki["a_certificate_der"]),
            "--accept", ",".join(accepted),
            "--max-chunk-bytes", str(limits["max_chunk_bytes"]),
            "--handshake-timeout-ms", str(limits["handshake_timeout_ms"]),
            "--stream-timeout-ms", str(limits["stream_timeout_ms"]),
            "--drain-timeout-ms", str(limits["drain_timeout_ms"]),
            "--hold-ms", str(hold_ms),
        ])
    else:
        command.extend([
            "--root", str(pki["root"]),
            "--certificate", str(pki["b_certificate"]),
            "--key", str(pki["b_key"]),
            "--peer-pin", pki["a_pin"].read_text(encoding="ascii").strip(),
            "--accept", ",".join(accepted),
            "--max-chunk-bytes", str(limits["max_chunk_bytes"]),
            "--handshake-timeout-ms", str(limits["handshake_timeout_ms"]),
            "--stream-timeout-ms", str(limits["stream_timeout_ms"]),
            "--drain-timeout-ms", str(limits["drain_timeout_ms"]),
            "--hold-ms", str(hold_ms),
        ])
    if port is not None:
        command.extend(["--port", str(port)])
    if stop_after_first_ms is not None:
        command.extend(["--stop-after-first-ms", str(stop_after_first_ms)])
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    try:
        ready = read_ready(process, timeout_seconds)
    except Exception:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)
        raise
    if ready.get("loopback_only") is not True or ready.get("authenticated") is not True:
        process.terminate()
        process.communicate(timeout=5)
        raise QualificationError("fixture server did not attest loopback and mutual authentication")
    if sorted(ready.get("accepted_tcp_carriers", [])) != sorted(accepted):
        process.terminate()
        process.communicate(timeout=5)
        raise QualificationError("fixture server's accepted carrier list differs from the requested list")
    try:
        tcp_address = ready["tcp"]
        udp_address = ready["udp"]
        tcp_host = socket.gethostbyname(tcp_address.rsplit(":", 1)[0])
        udp_host = socket.gethostbyname(udp_address.rsplit(":", 1)[0])
        tcp_port = int(tcp_address.rsplit(":", 1)[1])
        udp_port = int(udp_address.rsplit(":", 1)[1])
        if not ipaddress_is_loopback(tcp_host) or not ipaddress_is_loopback(udp_host):
            raise QualificationError("fixture server returned a non-loopback address")
        if tcp_port != udp_port or (port is not None and tcp_port != port):
            raise QualificationError("fixture server did not bind TCP and UDP to the expected loopback port")
    except Exception:
        if process.poll() is None:
            process.kill()
        process.communicate(timeout=5)
        raise
    parsed_port = tcp_port
    return ServerProcess(process, ready, parsed_port)


def ipaddress_is_loopback(address):
    import ipaddress

    return ipaddress.ip_address(address).is_loopback


def port_reusable(port):
    for _ in range(30):
        tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            tcp.bind(("127.0.0.1", port))
            udp.bind(("127.0.0.1", port))
            return True
        except OSError:
            time.sleep(0.02)
        finally:
            tcp.close()
            udp.close()
    return False


def stop_server(server, *, natural=False, timeout_seconds=8):
    process = server.process
    requested_termination = False
    timed_out = False
    if process.poll() is None and not natural:
        requested_termination = True
        process.terminate()
    try:
        process.wait(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        process.kill()
        process.wait(timeout=3)
    try:
        stdout, stderr = process.communicate(timeout=1)
    except subprocess.TimeoutExpired:
        process.kill()
        stdout, stderr = process.communicate(timeout=3)
        timed_out = True
    return {
        "process_exited": process.poll() is not None,
        "exit_status": process.returncode,
        "termination_requested": requested_termination,
        "timed_out": timed_out,
        "port_reusable": port_reusable(server.port),
        "elapsed_ms": int((time.monotonic() - server.started) * 1000),
        "stdout_records": parse_json_lines(stdout),
        "stderr_present": bool(stderr.strip()),
    }


def call(binary, pki, server, carrier, path, limits, *, body_file=None, expect_file=None, timeout_seconds=15):
    command = [
        binary["path"],
        "call",
    ]
    if binary["adapter"] == SHARED_H3_ADAPTER:
        command.extend([
            "--root-der", str(pki["root_der"]),
            "--certificate-der", str(pki["a_certificate_der"]),
            "--key-der", str(pki["a_key_der"]),
            "--peer-certificate-der", str(pki["b_certificate_der"]),
            "--carrier", carrier,
            "--address", f"127.0.0.1:{server.port}",
            "--path", path,
            "--max-chunk-bytes", str(limits["max_chunk_bytes"]),
            "--handshake-timeout-ms", str(limits["handshake_timeout_ms"]),
            "--stream-timeout-ms", str(limits["stream_timeout_ms"]),
            "--drain-timeout-ms", str(limits["drain_timeout_ms"]),
        ])
    else:
        command.extend([
            "--root", str(pki["root"]),
            "--certificate", str(pki["a_certificate"]),
            "--key", str(pki["a_key"]),
            "--peer-pin", pki["b_pin"].read_text(encoding="ascii").strip(),
            "--carrier", carrier,
            "--address", f"127.0.0.1:{server.port}",
            "--path", path,
            "--max-chunk-bytes", str(limits["max_chunk_bytes"]),
            "--handshake-timeout-ms", str(limits["handshake_timeout_ms"]),
            "--stream-timeout-ms", str(limits["stream_timeout_ms"]),
            "--drain-timeout-ms", str(limits["drain_timeout_ms"]),
        ])
    if body_file is not None:
        command.extend(["--body-file", str(body_file)])
    if expect_file is not None:
        command.extend(["--expect-file", str(expect_file)])
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "failure": "client fixture process timed out", "timed_out": True}
    rows = parse_json_lines(completed.stdout, event="call")
    if not rows:
        return {
            "ok": False,
            "failure": "client fixture emitted no call record",
            "process_exit_status": completed.returncode,
            "stderr_present": bool(completed.stderr.strip()),
        }
    row = rows[-1]
    row["process_exit_status"] = completed.returncode
    row["timed_out"] = False
    row["stderr_present"] = bool(completed.stderr.strip())
    return row


def case_record(name, client, server, carrier, limits, result, *, expected_ok, expected_text=None, expected_exact=None):
    passed = result.get("ok") is expected_ok
    chunks_fit_receiver = (
        limits["client_config"]["max_chunk_bytes"]
        <= limits["server_config"]["max_chunk_bytes"]
    )
    passed = passed and chunks_fit_receiver
    if expected_ok and result.get("process_exit_status") != 0:
        passed = False
    if not expected_ok and result.get("process_exit_status") == 0:
        passed = False
    if expected_text is not None:
        passed = passed and result.get("body_text") == expected_text
    if expected_exact is not None:
        passed = passed and result.get("exact") is expected_exact
    return {
        "name": name,
        "client_revision": client["revision"],
        "server_revision": server["revision"],
        "carrier": carrier,
        "attempted_carriers": [carrier],
        "client_enabled_carriers": client.get("enabled_carriers", [carrier]),
        "server_enabled_carriers": server.get("enabled_carriers", []),
        "client_limits": limits["client_config"],
        "server_limits": limits["server_config"],
        "client_chunk_limit_fits_server": chunks_fit_receiver,
        "result": result,
        "verdict": "passed" if passed else "failed",
        "failure": None if passed else "observed result did not match the required wire outcome",
    }


def make_limits(client_chunk, server_chunk, client_timeout, server_timeout):
    return {
        "client_config": {
            "max_chunk_bytes": client_chunk,
            "handshake_timeout_ms": 2000,
            "stream_timeout_ms": client_timeout,
            "drain_timeout_ms": 2000,
        },
        "server_config": {
            "max_chunk_bytes": server_chunk,
            "handshake_timeout_ms": 2000,
            "stream_timeout_ms": server_timeout,
            "drain_timeout_ms": 2500,
        },
    }


def append_call(cases, name, client_identity, server_identity, carrier, limits, result, **expect):
    cases.append(
        case_record(name, client_identity, server_identity, carrier, limits, result, **expect)
    )


def run_matrix(args, baseline, candidate, record):
    cases = record["compatibility"]["cases"]
    profile = matrix_profile(args.adapter)
    common_carrier = profile["common_carrier"]
    other_common_carriers = profile["other_common_carriers"]
    baseline_control_carrier = profile["baseline_control_carrier"]
    candidate_control_carrier = profile["candidate_control_carrier"]
    unsupported_carrier = profile["unsupported_carrier"]
    baseline_tcp = profile["baseline_tcp_carriers"]
    candidate_tcp = profile["candidate_tcp_carriers"]
    baseline["enabled_carriers"] = ["http3", *baseline_tcp]
    candidate["enabled_carriers"] = ["http3", *candidate_tcp]
    fixture_temp = tempfile.TemporaryDirectory(prefix="mesh-compat-")
    temp_root = pathlib.Path(fixture_temp.name)
    cleanup = record["cleanup"]["checks"]
    active_servers = []
    process_count = 0
    max_live_servers = 0
    reaped = 0
    stops_completed = True
    ports_reusable = True
    started = time.monotonic()
    setup_finished = started
    run_finished = started
    try:
        pki = generate_pki(candidate, temp_root / "pki", args.timeout_ms / 1000, args.adapter)
        record["fixtures"][3] = fixture("synthetic_mtls_pki", "available")
        payload = bytes(((index * 73 + args.seed) % 256) for index in range(CHUNK_BYTES))
        body_file = temp_root / "payload.bin"
        body_file.write_bytes(payload)
        setup_finished = time.monotonic()

        def add_server(identity, accepted, limits, **options):
            nonlocal process_count, max_live_servers
            server = start_server(
                identity,
                pki,
                accepted,
                limits,
                args.timeout_ms / 1000,
                **options,
            )
            active_servers.append(server)
            record["fixtures"][2] = fixture("loopback_tcp_udp", "available")
            process_count += 1
            max_live_servers = max(max_live_servers, len(active_servers))
            return server

        def finish(server, *, natural=False):
            nonlocal reaped, ports_reusable, stops_completed
            evidence = stop_server(server, natural=natural)
            if server in active_servers:
                active_servers.remove(server)
            reaped += int(evidence["process_exited"])
            ports_reusable = ports_reusable and evidence["port_reusable"]
            stops_completed = stops_completed and evidence["process_exited"] and not evidence["timed_out"]
            return evidence

        def echo_case(name, client, endpoint, server_identity, carrier, limits):
            result = call(
                client,
                pki,
                endpoint,
                carrier,
                "/echo",
                limits["client_config"],
                body_file=body_file,
                expect_file=body_file,
            )
            append_call(
                cases, name, client, server_identity, carrier, limits, result,
                expected_ok=True, expected_exact=True,
            )

        def echo_profiles(name, client, endpoint, server_identity, primary, limits):
            echo_case(name, client, endpoint, server_identity, primary, limits)
            for carrier in other_common_carriers:
                echo_case(f"{name}-{carrier}", client, endpoint, server_identity, carrier, limits)

        baseline_limits = make_limits(1024, 4096, 5000, 7000)
        baseline_server = add_server(
            baseline,
            baseline_tcp,
            baseline_limits["server_config"],
        )
        common_limits = make_limits(2048, 4096, 5000, 7000)
        echo_profiles(
            "candidate-client-to-baseline-server", candidate, baseline_server, baseline,
            common_carrier, common_limits,
        )

        refusal_limits = make_limits(1024, 4096, 5000, 7000)
        before_refusal = call(
            baseline,
            pki,
            baseline_server,
            common_carrier,
            "/status",
            baseline_limits["client_config"],
        )
        append_call(
            cases,
            "baseline-mutation-count-before-refusal",
            baseline,
            baseline,
            common_carrier,
            baseline_limits,
            before_refusal,
            expected_ok=True,
            expected_text="0",
        )
        refused = call(
            candidate,
            pki,
            baseline_server,
            unsupported_carrier,
            "/mutate",
            refusal_limits["client_config"],
        )
        refusal_name = (
            "candidate-only-carrier-refused-by-baseline"
            if args.adapter == TUNNEL_ADAPTER
            else "unsupported-carrier-refused-before-adapter-dispatch"
        )
        append_call(
            cases,
            refusal_name,
            candidate,
            baseline,
            unsupported_carrier,
            refusal_limits,
            refused,
            expected_ok=False,
        )
        baseline_count = call(
            baseline,
            pki,
            baseline_server,
            common_carrier,
            "/status",
            baseline_limits["client_config"],
        )
        append_call(
            cases,
            "refused-mutation-was-not-dispatched",
            baseline,
            baseline,
            common_carrier,
            baseline_limits,
            baseline_count,
            expected_ok=True,
            expected_text="0",
        )
        refusal_case = next(
            case for case in reversed(cases)
            if case["name"] == refusal_name
        )
        refusal_case["mutation_count_before"] = before_refusal.get("body_text")
        refusal_case["mutation_count_after"] = baseline_count.get("body_text")
        refusal_case["refusal_layer"] = (
            "peer_listener" if args.adapter == TUNNEL_ADAPTER else "fixture_capability_preflight"
        )
        refusal_case["wire_attempted"] = refused.get("wire_attempted", True)
        if not safe_refusal_observed(
            refused,
            before_refusal,
            baseline_count,
            refusal_limits["client_config"]["handshake_timeout_ms"],
        ):
            refusal_case["verdict"] = "failed"
            refusal_case["failure"] = (
                "unsupported-carrier refusal did not preserve the mutation count"
            )

        echo_profiles(
            "baseline-same-version-control", baseline, baseline_server, baseline,
            baseline_control_carrier, baseline_limits,
        )
        baseline_mutation = call(
            baseline,
            pki,
            baseline_server,
            baseline_control_carrier,
            "/mutate",
            baseline_limits["client_config"],
        )
        append_call(
            cases,
            "baseline-mutation-count-control",
            baseline,
            baseline,
            baseline_control_carrier,
            baseline_limits,
            baseline_mutation,
            expected_ok=True,
            expected_text="1",
        )
        baseline_after = call(
            baseline,
            pki,
            baseline_server,
            common_carrier,
            "/status",
            baseline_limits["client_config"],
        )
        append_call(
            cases,
            "baseline-mutation-count-is-one",
            baseline,
            baseline,
            common_carrier,
            baseline_limits,
            baseline_after,
            expected_ok=True,
            expected_text="1",
        )
        baseline_stop = finish(baseline_server)
        cases[-1]["server_stop"] = baseline_stop
        if baseline_stop["timed_out"] or not baseline_stop["port_reusable"]:
            cases[-1]["verdict"] = "failed"
            cases[-1]["failure"] = "baseline fixture process did not stop and release its port"

        candidate_limits = make_limits(2048, 8192, 8000, 4000)
        candidate_server = add_server(
            candidate,
            candidate_tcp,
            candidate_limits["server_config"],
        )
        forward_limits = make_limits(1024, 8192, 5000, 4000)
        echo_profiles(
            "baseline-client-to-candidate-server", baseline, candidate_server, candidate,
            common_carrier, forward_limits,
        )
        echo_profiles(
            "candidate-same-version-control", candidate, candidate_server, candidate,
            candidate_control_carrier, candidate_limits,
        )
        candidate_mutation = call(
            candidate,
            pki,
            candidate_server,
            candidate_control_carrier,
            "/mutate",
            candidate_limits["client_config"],
        )
        append_call(
            cases,
            "candidate-mutation-count-control",
            candidate,
            candidate,
            candidate_control_carrier,
            candidate_limits,
            candidate_mutation,
            expected_ok=True,
            expected_text="1",
        )
        candidate_after = call(
            candidate,
            pki,
            candidate_server,
            common_carrier,
            "/status",
            candidate_limits["client_config"],
        )
        append_call(
            cases,
            "candidate-mutation-count-is-one",
            candidate,
            candidate,
            common_carrier,
            candidate_limits,
            candidate_after,
            expected_ok=True,
            expected_text="1",
        )
        candidate_stop = finish(candidate_server)
        cases[-1]["server_stop"] = candidate_stop
        if candidate_stop["timed_out"] or not candidate_stop["port_reusable"]:
            cases[-1]["verdict"] = "failed"
            cases[-1]["failure"] = "candidate fixture process did not stop and release its port"

        rolling_limits = make_limits(2048, 4096, 8000, 8000)

        def rolling_case(*, counted_mutation):
            rolling_old = add_server(
                baseline,
                baseline_tcp,
                rolling_limits["server_config"],
                stop_after_first_ms=20,
                hold_ms=160,
            )
            payload = None if counted_mutation else body_file
            admitted = call(
                candidate,
                pki,
                rolling_old,
                common_carrier,
                "/hold-mutate" if counted_mutation else "/hold",
                rolling_limits["client_config"],
                body_file=payload,
                expect_file=payload,
                timeout_seconds=max(10, args.timeout_ms / 1000 + 3),
            )
            mode = "mutation" if counted_mutation else "read"
            append_call(
                cases,
                f"admitted-{mode}-drains-during-one-peer-replacement",
                candidate,
                baseline,
                common_carrier,
                rolling_limits,
                admitted,
                expected_ok=True,
                expected_exact=True if not counted_mutation else None,
                expected_text="1" if counted_mutation else None,
            )
            old_stop = finish(rolling_old, natural=True)
            cases[-1]["server_stop"] = old_stop
            stop_records = [
                item for item in old_stop["stdout_records"]
                if item.get("event") == "stopped"
            ]
            expected_mutations = int(counted_mutation)
            if (
                old_stop["exit_status"] != 0
                or old_stop["termination_requested"]
                or not old_stop["port_reusable"]
                or len(stop_records) != 1
                or stop_records[0].get("planned_shutdown") is not True
                or stop_records[0].get("accepted_mutations") != expected_mutations
            ):
                cases[-1]["verdict"] = "failed"
                cases[-1]["failure"] = "planned drain did not preserve the admitted operation count"

            successors = [
                (candidate, baseline, candidate_tcp, "candidate", "replacement"),
                (baseline, candidate, baseline_tcp, "baseline", "rollback"),
            ]
            for owner, caller, tcp_carriers, label, phase in successors:
                endpoint = add_server(
                    owner,
                    tcp_carriers,
                    rolling_limits["server_config"],
                    port=rolling_old.port,
                )
                if counted_mutation:
                    observed = call(
                        caller, pki, endpoint, common_carrier, "/status",
                        rolling_limits["client_config"],
                    )
                    append_call(
                        cases, f"{label}-mutation-count-after-{phase}-is-zero",
                        caller, owner, common_carrier, rolling_limits, observed,
                        expected_ok=True, expected_text="0",
                    )
                else:
                    echo_case(
                        f"{label}-serves-new-streams-after-{phase}",
                        caller, endpoint, owner, common_carrier, rolling_limits,
                    )
                stopped = finish(endpoint)
                cases[-1]["server_stop"] = stopped
                if (
                    not stopped["process_exited"]
                    or stopped["timed_out"]
                    or not stopped["port_reusable"]
                ):
                    cases[-1]["verdict"] = "failed"
                    cases[-1]["failure"] = f"{label} {phase} process did not stop cleanly"

        rolling_case(counted_mutation=False)
        rolling_case(counted_mutation=True)

        if args.consumer_rehearsal:
            rehearsal_started = time.monotonic()

            def rehearsal_elapsed_ms():
                return int((time.monotonic() - rehearsal_started) * 1000)

            healthy_server = add_server(
                candidate,
                candidate_tcp,
                rolling_limits["server_config"],
            )
            healthy_before = call(
                candidate, pki, healthy_server, common_carrier, "/echo",
                rolling_limits["client_config"],
                body_file=body_file, expect_file=body_file,
            )
            append_call(
                cases, "healthy-candidate-serves-before-rehearsal", candidate,
                candidate, common_carrier, rolling_limits, healthy_before,
                expected_ok=True, expected_exact=True,
            )

            affected_old = add_server(
                baseline,
                baseline_tcp,
                rolling_limits["server_config"],
                stop_after_first_ms=20,
                hold_ms=REHEARSAL_ACTIVE_HOLD_MS,
            )
            affected_port = affected_old.port
            active_call_started_ms = rehearsal_elapsed_ms()
            with ThreadPoolExecutor(max_workers=1) as executor:
                active_future = executor.submit(
                    call,
                    baseline,
                    pki,
                    affected_old,
                    common_carrier,
                    "/hold",
                    rolling_limits["client_config"],
                    body_file=body_file,
                    expect_file=body_file,
                    timeout_seconds=max(10, args.timeout_ms / 1000 + 3),
                )
                time.sleep(0.05)
                active_running_before_healthy = not active_future.done()
                healthy_during_started_ms = rehearsal_elapsed_ms()
                healthy_during = call(
                    candidate, pki, healthy_server, common_carrier, "/echo",
                    rolling_limits["client_config"],
                    body_file=body_file, expect_file=body_file,
                )
                healthy_during_completed_ms = rehearsal_elapsed_ms()
                active_running_after_healthy = not active_future.done()
                active_result = active_future.result()
            active_call_completed_ms = rehearsal_elapsed_ms()
            append_call(
                cases, "affected-baseline-active-read-drains-during-rehearsal",
                baseline, baseline, common_carrier, rolling_limits, active_result,
                expected_ok=True, expected_exact=True,
            )
            old_stop = finish(affected_old, natural=True)
            cases[-1]["server_stop"] = old_stop
            append_call(
                cases, "healthy-candidate-serves-during-affected-drain", candidate,
                candidate, common_carrier, rolling_limits, healthy_during,
                expected_ok=True, expected_exact=True,
            )
            cases[-1]["overlapped_active_affected_call"] = (
                active_running_before_healthy and active_running_after_healthy
            )
            if (
                old_stop["exit_status"] != 0
                or old_stop["termination_requested"]
                or not old_stop["port_reusable"]
                or len([
                    item for item in old_stop["stdout_records"]
                    if item.get("event") == "stopped"
                    and item.get("planned_shutdown") is True
                    and item.get("accepted_mutations") == 0
                ]) != 1
                or not active_running_before_healthy
                or not active_running_after_healthy
            ):
                cases[-1]["verdict"] = "failed"
                cases[-1]["failure"] = (
                    "healthy candidate call did not overlap a successful planned affected drain"
                )

            affected_candidate = add_server(
                candidate,
                candidate_tcp,
                rolling_limits["server_config"],
                port=affected_port,
            )
            echo_case(
                "affected-candidate-serves-after-rehearsal-upgrade",
                candidate, affected_candidate, candidate, common_carrier, rolling_limits,
            )
            rollback_started_ms = rehearsal_elapsed_ms()
            candidate_stop = finish(affected_candidate)
            cases[-1]["server_stop"] = candidate_stop
            if not candidate_stop["process_exited"] or not candidate_stop["port_reusable"]:
                cases[-1]["verdict"] = "failed"
                cases[-1]["failure"] = "affected candidate did not stop before rollback"

            affected_rollback = add_server(
                baseline,
                baseline_tcp,
                rolling_limits["server_config"],
                port=affected_port,
            )
            echo_case(
                "affected-baseline-serves-after-rehearsal-rollback",
                baseline, affected_rollback, baseline, common_carrier, rolling_limits,
            )
            rollback_probe_completed_ms = rehearsal_elapsed_ms()
            healthy_alive_after_rollback = healthy_server.process.poll() is None
            healthy_after = call(
                candidate, pki, healthy_server, common_carrier, "/echo",
                rolling_limits["client_config"],
                body_file=body_file, expect_file=body_file,
            )
            append_call(
                cases, "healthy-candidate-serves-after-affected-rollback", candidate,
                candidate, common_carrier, rolling_limits, healthy_after,
                expected_ok=True, expected_exact=True,
            )
            cases[-1]["server_alive_before_probe"] = healthy_alive_after_rollback
            if not healthy_alive_after_rollback:
                cases[-1]["verdict"] = "failed"
                cases[-1]["failure"] = "healthy candidate exited during affected rollback"

            rehearsal_cases = {case["name"]: case for case in cases}
            rehearsal_case_names = {
                "healthy_before": "healthy-candidate-serves-before-rehearsal",
                "affected_drain": "affected-baseline-active-read-drains-during-rehearsal",
                "healthy_during": "healthy-candidate-serves-during-affected-drain",
                "affected_candidate": "affected-candidate-serves-after-rehearsal-upgrade",
                "affected_rollback": "affected-baseline-serves-after-rehearsal-rollback",
                "healthy_after": "healthy-candidate-serves-after-affected-rollback",
            }
            rehearsal_checks = [
                rehearsal_cases[name]["verdict"] == "passed"
                for name in rehearsal_case_names.values()
            ]
            record["compatibility"]["consumer_rehearsal"] = {
                "schema_version": 1,
                "affected_consumer": args.affected_consumer,
                "healthy_consumer": args.healthy_consumer,
                "revision_sequence": {
                    "affected": [baseline["revision"], candidate["revision"], baseline["revision"]],
                    "healthy": [candidate["revision"], candidate["revision"], candidate["revision"]],
                },
                "phase_cases": rehearsal_case_names,
                "events_ms": {
                    "affected_call_started": active_call_started_ms,
                    "healthy_during_call_started": healthy_during_started_ms,
                    "healthy_during_call_completed": healthy_during_completed_ms,
                    "affected_call_completed": active_call_completed_ms,
                    "rollback_started": rollback_started_ms,
                    "rollback_probe_completed": rollback_probe_completed_ms,
                },
                "active_work_hold_ms": REHEARSAL_ACTIVE_HOLD_MS,
                "elapsed_recovery_ms": max(0, rollback_probe_completed_ms - rollback_started_ms),
                "payload": {
                    "bytes": len(payload),
                    "sha256": hashlib.sha256(payload).hexdigest(),
                },
                "duplicate_dispatch_cases": [
                    "admitted-mutation-drains-during-one-peer-replacement",
                    "candidate-mutation-count-after-replacement-is-zero",
                    "baseline-mutation-count-after-rollback-is-zero",
                ],
                "healthy_alive_after_rollback": healthy_alive_after_rollback,
                "verdict": "passed" if all(rehearsal_checks) else "failed",
            }
            finish(affected_rollback)
            finish(healthy_server)

    finally:
        run_finished = time.monotonic()
        for server in list(active_servers):
            evidence = stop_server(server)
            reaped += int(evidence["process_exited"])
            ports_reusable = ports_reusable and evidence["port_reusable"]
            stops_completed = stops_completed and evidence["process_exited"] and not evidence["timed_out"]
            active_servers.remove(server)
        cleanup["fixture_processes_reaped"] = process_count == reaped
        cleanup["fixture_stops_completed"] = stops_completed
        cleanup["loopback_ports_reusable"] = ports_reusable
        fixture_temp.cleanup()
        cleanup["temporary_directory_removed"] = not pathlib.Path(fixture_temp.name).exists()
        cleanup["pki_and_payload_removed"] = cleanup["temporary_directory_removed"]
        record["cleanup"]["teardown_completed"] = not active_servers
        record["cleanup"]["scratch_removed"] = cleanup["temporary_directory_removed"]
        cleanup_finished = time.monotonic()
        record["compatibility"]["resource_evidence"] = {
            "endpoint_processes_started": process_count,
            "endpoint_processes_reaped": reaped,
            "max_live_endpoint_servers": max_live_servers,
            "all_loopback_ports_reusable": ports_reusable,
            "all_server_stops_completed": stops_completed,
        }
        elapsed_ms = int((time.monotonic() - started) * 1000)
        record["phases_ms"]["setup"] = int((setup_finished - started) * 1000)
        record["phases_ms"]["run"] = int(max(0, run_finished - setup_finished) * 1000)
        record["phases_ms"]["teardown"] = int(max(0, cleanup_finished - run_finished) * 1000)
        record["load"] = {
            "offered": len(cases),
            "completed": sum(case["verdict"] == "passed" for case in cases),
            "concurrency": max_live_servers,
            "duration_ms": elapsed_ms,
        }
        record["success_count"] = record["load"]["completed"]
        record["failure_count"] = len(cases) - record["success_count"]
        cleanup_ok = all(cleanup.values())
        if record["failure_count"] == 0 and cleanup_ok:
            record["verdict"] = "passed"
            record["failure"] = None
        else:
            record["verdict"] = "failed"
            record["failure"] = "one or more compatibility cases or cleanup checks failed"


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--adapter",
        choices=(TUNNEL_ADAPTER, SHARED_H3_ADAPTER),
        default=TUNNEL_ADAPTER,
    )
    parser.add_argument("--baseline-bin", required=True)
    parser.add_argument("--candidate-bin", required=True)
    parser.add_argument("--baseline-revision", required=True)
    parser.add_argument("--candidate-revision", required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--timeout-ms", type=int, default=10000)
    parser.add_argument(
        "--consumer-rehearsal",
        action="store_true",
        help="also keep one candidate peer serving while an affected peer upgrades and rolls back",
    )
    parser.add_argument("--affected-consumer")
    parser.add_argument("--healthy-consumer")
    parser.add_argument("--output")
    args = parser.parse_args(argv)
    if args.timeout_ms < 500:
        parser.error("--timeout-ms must be at least 500")
    try:
        validate_consumer_rehearsal_args(
            args.consumer_rehearsal,
            args.affected_consumer,
            args.healthy_consumer,
        )
    except QualificationError as error:
        parser.error(str(error))
    for label, digest in (("baseline", args.baseline_sha256), ("candidate", args.candidate_sha256)):
        if len(digest) != 64 or any(character not in "0123456789abcdefABCDEF" for character in digest):
            parser.error(f"--{label}-sha256 must be exactly 64 hexadecimal digits")

    started = time.monotonic()
    record = base_record(args, started)
    baseline_fixture, candidate_fixture = fixture_names(args.adapter)
    preflight_finished = started
    try:
        baseline = describe_binary(
            args.baseline_bin,
            args.baseline_sha256,
            args.baseline_revision,
            args.adapter,
        )
        record["compatibility"]["baseline"] = baseline
        record["fixtures"][0] = fixture(baseline_fixture, "available")
        candidate = describe_binary(
            args.candidate_bin,
            args.candidate_sha256,
            args.candidate_revision,
            args.adapter,
        )
        record["compatibility"]["candidate"] = candidate
        record["fixtures"][1] = fixture(candidate_fixture, "available")
        errors = validate_identity_pair(baseline, candidate)
        if errors:
            raise QualificationError("; ".join(errors))
        preflight_finished = time.monotonic()
        record["toolchain"] = candidate["toolchain"]
        record["features"] = candidate["features"]
        record["execution"]["process_started"] = True
        run_matrix(args, baseline, candidate, record)
        record["execution"].update({
            "process_exited": record["cleanup"]["checks"]["fixture_processes_reaped"],
            "temporary_directory_removed": record["cleanup"]["checks"]["temporary_directory_removed"],
            "expected_verdict": "passed",
            "observed": record["verdict"] == "passed",
        })
    except (OSError, subprocess.SubprocessError, QualificationError, ValueError, KeyError) as error:
        preflight_finished = time.monotonic()
        record["failure"] = str(error)
        record["failure_count"] = max(record["failure_count"], 1)
        record["verdict"] = "failed"
        record["execution"]["observed"] = False
        if "baseline" not in record["compatibility"]:
            record["fixtures"][0] = fixture(baseline_fixture, "unavailable", str(error))
        if "candidate" not in record["compatibility"]:
            record["fixtures"][1] = fixture(candidate_fixture, "unavailable", str(error))
        if not record["execution"]["process_started"]:
            record["cleanup"]["teardown_completed"] = True
            record["cleanup"]["scratch_removed"] = True
            record["cleanup"]["checks"].update({
                "fixture_processes_reaped": True,
                "fixture_stops_completed": True,
                "loopback_ports_reusable": True,
                "temporary_directory_removed": True,
                "pki_and_payload_removed": True,
            })
        record["execution"]["process_exited"] = record["cleanup"]["checks"].get(
            "fixture_processes_reaped"
        )
        record["execution"]["temporary_directory_removed"] = record["cleanup"]["checks"].get(
            "temporary_directory_removed"
        )
    record["phases_ms"]["check"] = int((preflight_finished - started) * 1000)
    record["load"]["duration_ms"] = max(
        record["load"]["duration_ms"], int((time.monotonic() - started) * 1000)
    )
    record["execution"]["process_exited"] = record["execution"].get("process_exited")
    emit_report(record, args.output)
    print(
        f"mesh compatibility qualification {record['verdict']} "
        f"({record['success_count']} passed, {record['failure_count']} failed)",
        file=sys.stderr,
    )
    return 0 if record["verdict"] == "passed" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        print("mesh compatibility qualification interrupted", file=sys.stderr)
        raise SystemExit(130)
