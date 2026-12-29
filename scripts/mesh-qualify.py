#!/usr/bin/env python3
"""Run portable mesh qualification scenarios and verify runner cleanup.

The Rust scenario process owns one scenario at a time. This parent enforces a
hard wall-clock deadline, reaps a timed-out child, checks that its loopback
port can be rebound, and removes the temporary directory it created.
"""

import argparse
import json
import os
import pathlib
import platform
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time


ROOT = pathlib.Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "crates/mesh-test-support/Cargo.toml"
EXAMPLE = "mesh_qualify"
BUILTIN_CASES = {
    "fast",
    "socket",
    "coordination-model",
    "coordination-replay-failure",
    "redis-restart",
}


def run(command, *, timeout=120):
    return subprocess.run(
        command,
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    ).stdout.strip()


def revision():
    try:
        return run(["git", "rev-parse", "HEAD"], timeout=5)
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def toolchain_version(toolchain, override):
    if override:
        return override
    return run(["rustc", f"+{toolchain}", "--version"], timeout=10)


def build_binary(args):
    if args.binary:
        return pathlib.Path(args.binary).resolve()
    target = pathlib.Path(args.target_dir).resolve()
    command = [
        "cargo",
        f"+{args.rust_toolchain}",
        "build",
        "--locked",
        "--manifest-path",
        str(MANIFEST),
        "--target-dir",
        str(target),
        "--example",
        EXAMPLE,
    ]
    if args.crate_feature:
        command.extend(["--features", ",".join(args.crate_feature)])
    subprocess.run(command, cwd=ROOT, check=True, timeout=300)
    binary = target / "debug" / "examples" / EXAMPLE
    if os.name == "nt":
        binary = binary.with_suffix(".exe")
    return binary


def metadata_args(args, revision_value, toolchain_value):
    result = [
        "--seed",
        str(args.seed),
        "--revision",
        revision_value,
        "--toolchain",
        toolchain_value,
    ]
    if args.crate_feature:
        result.extend(["--features", ",".join(args.crate_feature)])
    return result


def parse_record(output, scenario):
    lines = [line for line in output.splitlines() if line.strip()]
    if not lines:
        raise RuntimeError(f"{scenario}: scenario process emitted no JSON report")
    try:
        row = json.loads(lines[-1])
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{scenario}: invalid JSON report: {error}\n{output}") from error
    if row.get("scenario") != scenario or row.get("schema_version") != 1:
        raise RuntimeError(f"{scenario}: unexpected report identity: {row}")
    return row


def attach_execution(row, *, timed_out=False, process_exited=True, expected="passed", status=None):
    row["execution"] = {
        "kind": "scenario",
        "timed_out": timed_out,
        "process_started": True,
        "process_exited": process_exited,
        "child_exit_status": status,
        "expected_verdict": expected,
        "observed": row.get("verdict") == expected,
    }
    return row


def environment_metadata():
    os_name = platform.system().lower()
    architecture = platform.machine().lower()
    return {
        "os": {"darwin": "macos"}.get(os_name, os_name),
        "arch": {"arm64": "aarch64", "amd64": "x86_64"}.get(architecture, architecture),
        "ci": os.environ.get("CI", "false"),
    }


def run_scenario(binary, name, args, revision_value, toolchain_value, *, timeout, expected=None):
    temp_root = pathlib.Path(tempfile.mkdtemp(prefix="mesh-qualify-"))
    try:
        scratch = temp_root / "scenario"
        command = [
            str(binary),
            "--case",
            name,
            *metadata_args(args, revision_value, toolchain_value),
            "--scratch-dir",
            str(scratch),
        ]
        if args.disable_loopback:
            command.append("--loopback-unavailable")
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=(os.name == "posix"),
        )
        timed_out = False
        try:
            stdout, stderr = process.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            stdout, stderr = terminate_process_tree(process)
        if timed_out:
            port_checks = scenario_port_checks(scratch)
            ports_reusable = all(port_checks.values())
            row = {
                "schema_version": 1,
                "scenario": name,
                "seed": args.seed,
                "revision": revision_value,
                "toolchain": toolchain_value,
                "features": list(args.crate_feature),
                "environment": environment_metadata(),
                "fixtures": [],
                "load": {"offered": 1, "completed": 0, "concurrency": 1, "duration_ms": timeout * 1000},
                "units": "operations",
                "timeout_ms": timeout * 1000,
                "success_count": 0,
                "failure_count": 1,
                "verdict": "failed",
                "failure": f"supervisor timeout after {timeout * 1000} ms",
                "phases_ms": {"setup": 0, "run": timeout * 1000, "check": 0, "teardown": 0},
                "cleanup": {
                    "teardown_completed": False,
                    "scratch_removed": False,
                    "checks": {
                        "scenario_process_exited": process.poll() is not None,
                        "owned_ports_reusable": ports_reusable,
                        **{f"port_{name}_reusable": passed for name, passed in port_checks.items()},
                    },
                },
                "execution": {
                    "kind": "scenario",
                    "timed_out": True,
                    "process_started": True,
                    "process_exited": process.poll() is not None,
                    "child_exit_status": process.returncode,
                    "expected_verdict": expected or "passed",
                    "observed": False,
                },
            }
        else:
            completed = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
            row = attach_execution(
                parse_record(completed.stdout, name),
                timed_out=False,
                process_exited=completed.returncode is not None,
                expected=expected or "passed",
                status=completed.returncode,
            )
            expected = expected or "passed"
            status_matches = completed.returncode == (1 if row.get("verdict") == "failed" else 0)
            row["execution"]["process_status_matches"] = status_matches
            row["execution"]["observed"] = row["execution"]["observed"] and status_matches
            scratch_removed = not scratch.exists()
            row["cleanup"].setdefault("checks", {})["scenario_scratch_removed"] = scratch_removed
            if not scratch_removed:
                row["cleanup"]["scratch_removed"] = False
                row["verdict"] = "failed"
                row["failure_count"] = max(1, row.get("failure_count", 0))
                row["failure"] = row.get("failure") or "scenario scratch directory survived teardown"
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)
    temp_removed = not temp_root.exists()
    row["execution"]["temporary_directory_removed"] = temp_removed
    row["cleanup"].setdefault("checks", {}).setdefault("scenario_scratch_removed", False)
    row["cleanup"].setdefault("checks", {})["temporary_directory_removed"] = temp_removed
    if not temp_removed:
        row["verdict"] = "failed"
        row["failure_count"] = max(1, row.get("failure_count", 0))
        row["failure"] = row.get("failure") or "supervisor temporary directory survived cleanup"
        row["execution"]["observed"] = False
    if row.get("verdict") != expected:
        row["execution"]["observed"] = False
    return row


def terminate_process_tree(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    except ProcessLookupError:
        pass
    try:
        return process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        return process.communicate(timeout=2)


def scenario_port_checks(scratch):
    checks = {}
    if not scratch.exists():
        return checks
    for marker in scratch.glob("*.port"):
        try:
            port = int(marker.read_text(encoding="ascii").strip())
        except (OSError, ValueError):
            checks[marker.name] = False
            continue
        checks[marker.name] = port_reusable(port)
    return checks


def skipped_record(name, args, revision_value, toolchain_value, reason):
    return {
        "schema_version": 1,
        "scenario": name,
        "seed": args.seed,
        "revision": revision_value,
        "toolchain": toolchain_value,
        "features": list(args.crate_feature),
        "environment": environment_metadata(),
        "fixtures": [
            {
                "name": "loopback_tcp",
                "required": False,
                "status": "skipped",
                "reason": reason,
            }
        ],
        "load": {"offered": 0, "completed": 0, "concurrency": 0, "duration_ms": 0},
        "units": "operations",
        "timeout_ms": 5000,
        "success_count": 0,
        "failure_count": 0,
        "verdict": "skipped",
        "failure": None,
        "phases_ms": {"setup": 0, "run": 0, "check": 0, "teardown": 0},
        "cleanup": {"teardown_completed": True, "scratch_removed": True, "checks": {}},
        "execution": {
            "kind": "scenario",
            "timed_out": False,
            "process_started": False,
            "process_exited": None,
            "temporary_directory_removed": True,
            "expected_verdict": "skipped",
            "observed": True,
        },
    }


def port_reusable(port):
    for _ in range(30):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", port))
            probe.listen(1)
            return True
        except OSError:
            time.sleep(0.02)
        finally:
            probe.close()
    return False


def timeout_probe(binary, args, revision_value, toolchain_value):
    timeout_seconds = args.timeout_ms / 1000
    started = time.monotonic()
    process = None
    with tempfile.TemporaryDirectory(prefix="mesh-qualify-timeout-") as temp_name:
        temp_root = pathlib.Path(temp_name)
        scratch = temp_root / "scenario"
        command = [
            str(binary),
            "--case",
            "hang",
            *metadata_args(args, revision_value, toolchain_value),
            "--scratch-dir",
            str(scratch),
        ]
        process = subprocess.Popen(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        marker = scratch / "listener.port"
        ready_deadline = time.monotonic() + 3
        while not marker.exists() and process.poll() is None and time.monotonic() < ready_deadline:
            time.sleep(0.01)
        port = None
        if marker.exists():
            try:
                port = int(marker.read_text(encoding="ascii").strip())
            except ValueError:
                port = None
        timed_out = False
        try:
            process.communicate(timeout=timeout_seconds if marker.exists() else 0.01)
        except subprocess.TimeoutExpired:
            timed_out = True
            process.terminate()
            try:
                process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate(timeout=2)
        process_exited = process.poll() is not None
        reusable = port_reusable(port) if process_exited and port is not None else False
        temp_removed = False
        # The Rust runner cannot run teardown after SIGTERM. Its supervisor
        # owns the temporary root and removes it after reaping the child.
        shutil.rmtree(temp_root)
        temp_removed = not temp_root.exists()
        elapsed_ms = int((time.monotonic() - started) * 1000)
        row = {
            "schema_version": 1,
            "scenario": "hang",
            "seed": args.seed,
            "revision": revision_value,
            "toolchain": toolchain_value,
            "features": list(args.crate_feature),
            "environment": environment_metadata(),
            "fixtures": [
                {
                    "name": "loopback_tcp",
                    "required": True,
                    "status": "available",
                    "reason": None,
                }
            ],
            "load": {"offered": 1, "completed": 0, "concurrency": 1, "duration_ms": elapsed_ms},
            "units": "operations",
            "timeout_ms": 60000,
            "success_count": 0,
            "failure_count": 1,
            "verdict": "failed",
            "failure": (
                f"supervisor timeout after {args.timeout_ms} ms"
                if timed_out
                else "timeout probe did not remain blocked until the supervisor deadline"
            ),
            "phases_ms": {"setup": 0, "run": elapsed_ms, "check": 0, "teardown": 0},
            "cleanup": {
                "teardown_completed": False,
                "scratch_removed": temp_removed,
                "checks": {
                    "process_exited": process_exited,
                    "socket_reusable": reusable,
                    "temporary_directory_removed": temp_removed,
                },
            },
            "execution": {
                "kind": "timeout_probe",
                "timed_out": timed_out,
                "process_started": True,
                "process_exited": process_exited,
                "temporary_directory_removed": temp_removed,
                "supervisor_timeout_ms": args.timeout_ms,
                "expected_verdict": "failed",
                "observed": timed_out and process_exited and reusable and temp_removed,
            },
        }
        return row


def failure_probe(binary, args, revision_value, toolchain_value):
    row = run_scenario(
        binary,
        "failure-socket",
        args,
        revision_value,
        toolchain_value,
        timeout=10,
        expected="failed",
    )
    cleanup = row["cleanup"]
    observed = (
        row.get("verdict") == "failed"
        and row["execution"].get("process_status_matches") is True
        and cleanup.get("teardown_completed") is True
        and cleanup.get("scratch_removed") is True
        and cleanup.get("checks", {}).get("server_thread_joined") is True
        and cleanup.get("checks", {}).get("socket_reusable") is True
        and cleanup.get("checks", {}).get("temporary_directory_removed") is True
    )
    row["execution"].update({
        "kind": "failure_probe",
        "timed_out": False,
        "process_started": True,
        "process_exited": True,
        "expected_verdict": "failed",
        "observed": observed,
    })
    row["execution"]["evidence_counts_present"] = (
        row.get("success_count", 0) >= 1 and row.get("failure_count", 0) >= 1
    )
    row["execution"]["observed"] = row["execution"]["observed"] and row["execution"]["evidence_counts_present"]
    return row


def run_requested(args, binary, revision_value, toolchain_value):
    records = []
    probes_ok = True
    if args.case:
        expected = "failed" if args.expect_failure else "passed"
        records.append(
            run_scenario(
                binary,
                args.case,
                args,
                revision_value,
                toolchain_value,
                timeout=args.case_timeout_seconds,
                expected=expected,
            )
        )
        return records, probes_ok

    records.append(run_scenario(binary, "fast", args, revision_value, toolchain_value, timeout=10))
    if args.with_socket:
        records.append(run_scenario(binary, "socket", args, revision_value, toolchain_value, timeout=10))
    else:
        records.append(
            skipped_record(
                "socket",
                args,
                revision_value,
                toolchain_value,
                "optional real-socket scenario was not requested",
            )
        )
    if args.probe_failures:
        records.append(failure_probe(binary, args, revision_value, toolchain_value))
        timeout = timeout_probe(binary, args, revision_value, toolchain_value)
        records.append(timeout)
        probes_ok = all(
            record.get("execution", {}).get("observed") is True
            for record in records
            if record.get("execution", {}).get("kind") in {"failure_probe", "timeout_probe"}
        )
    return records, probes_ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group(required=True)
    choice.add_argument(
        "--case",
        help="run one named scenario",
    )
    choice.add_argument("--suite", action="store_true", help="run the portable fast suite")
    choice.add_argument(
        "--smoke",
        action="store_true",
        help="run the portable suite plus failure and timeout cleanup probes",
    )
    parser.add_argument("--with-socket", action="store_true", help="include the optional real-socket echo case")
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--rust-toolchain", default="1.95.0")
    parser.add_argument("--toolchain-version", help="version string when using a prebuilt binary")
    parser.add_argument(
        "--case-timeout-seconds",
        type=int,
        default=10,
        help="supervisor deadline for one named scenario (default: 10)",
    )
    parser.add_argument("--crate-feature", action="append", default=[])
    parser.add_argument("--target-dir", default=str(ROOT / "target/mesh-qualification"))
    parser.add_argument("--binary", help="use an already built scenario executable")
    parser.add_argument("--output", help="write report records as JSONL to this path")
    parser.add_argument("--timeout-ms", type=int, default=250)
    parser.add_argument("--disable-loopback", action="store_true", help="exercise required-fixture failure")
    parser.add_argument(
        "--expect-failure",
        action="store_true",
        help="pass only when the requested case emits a failed scenario record and exits nonzero",
    )
    args = parser.parse_args()
    if args.case and not args.binary and args.case not in BUILTIN_CASES:
        parser.error("custom scenario names require --binary")
    if args.timeout_ms < 50:
        parser.error("--timeout-ms must be at least 50")
    if args.expect_failure and not args.case:
        parser.error("--expect-failure requires --case")
    if args.case in {"coordination-model", "coordination-replay-failure"} and not args.binary:
        parser.error("coordination cases require --binary from tests/mesh-coordination-model")
    if args.case_timeout_seconds < 1:
        parser.error("--case-timeout-seconds must be at least 1")
    if args.case == "redis-restart" and not args.binary:
        parser.error("redis-restart requires --binary from the mesh-coordination example")
    if args.case == "socket" and not args.with_socket:
        args.with_socket = True
    if args.smoke:
        args.probe_failures = True
    else:
        args.probe_failures = False

    binary = build_binary(args)
    revision_value = revision()
    toolchain_value = toolchain_version(args.rust_toolchain, args.toolchain_version)
    records, probes_ok = run_requested(args, binary, revision_value, toolchain_value)
    lines = [json.dumps(record, ensure_ascii=False, separators=(",", ":"), sort_keys=True) for record in records]
    for line in lines:
        print(line)
    if args.output:
        output = pathlib.Path(args.output).resolve()
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text("\n".join(lines) + "\n", encoding="utf-8")

    if args.case:
        required = records
        expected_verdict = "failed" if args.expect_failure else "passed"
    else:
        required = [record for record in records if record.get("scenario") == "fast"]
        if args.with_socket:
            required.extend(record for record in records if record.get("scenario") == "socket")
        expected_verdict = "passed"
    passed = bool(required) and all(
        record.get("verdict") == expected_verdict
        and record.get("execution", {}).get("observed") is True
        and all(record.get("cleanup", {}).get("checks", {}).values())
        for record in required
    ) and probes_ok
    if args.probe_failures:
        passed = passed and all(
            record.get("execution", {}).get("observed") is True
            for record in records
            if record.get("execution", {}).get("kind") in {"failure_probe", "timeout_probe"}
        )
    print(f"mesh qualification {'passed' if passed else 'failed'} ({len(records)} records)", file=sys.stderr)
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, subprocess.SubprocessError, RuntimeError, ValueError) as error:
        print(f"mesh qualification failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
