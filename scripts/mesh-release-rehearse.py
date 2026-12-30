#!/usr/bin/env python3
"""Run a development-only local consumer upgrade and rollback rehearsal.

This driver never builds binaries or changes release, consumer, Redis, or
authority state. It runs the pinned #362 peer fixture on loopback and retains
the fixture's original JSONL report beside its own summary.
"""

import argparse
import hashlib
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parent.parent
COMPAT_SCRIPT = pathlib.Path(__file__).with_name("mesh-compat-qualify.py")
CONSUMER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
FULL_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
FULL_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CHUNK_BYTES = 96 * 1024
ACTIVE_HOLD_MS = 750


class RehearsalError(RuntimeError):
    pass


def sha256_file(path):
    digest = hashlib.sha256()
    with pathlib.Path(path).open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def is_within(path, directory):
    try:
        pathlib.Path(path).relative_to(pathlib.Path(directory))
    except ValueError:
        return False
    return True


def verify_identity_args(args):
    for label, revision in (
        ("baseline", args.baseline_revision),
        ("candidate", args.candidate_revision),
    ):
        if not FULL_COMMIT.fullmatch(revision):
            raise RehearsalError(f"{label} revision must be a full lowercase 40-digit commit")
    if args.baseline_revision == args.candidate_revision:
        raise RehearsalError("baseline and candidate revisions must differ")
    for label, digest in (
        ("baseline", args.baseline_sha256.lower()),
        ("candidate", args.candidate_sha256.lower()),
    ):
        if not FULL_DIGEST.fullmatch(digest):
            raise RehearsalError(f"{label} SHA-256 must be exactly 64 hexadecimal digits")
    if args.baseline_sha256.lower() == args.candidate_sha256.lower():
        raise RehearsalError("baseline and candidate peer executable digests must differ")
    for label, consumer in (
        ("affected", args.affected_consumer),
        ("healthy", args.healthy_consumer),
    ):
        if not CONSUMER_ID.fullmatch(consumer):
            raise RehearsalError(f"{label} consumer ID has an invalid format")
    if args.affected_consumer == args.healthy_consumer:
        raise RehearsalError("affected and healthy consumer IDs must differ")

    for label, binary, expected_digest in (
        ("baseline", args.baseline_bin, args.baseline_sha256.lower()),
        ("candidate", args.candidate_bin, args.candidate_sha256.lower()),
    ):
        path = pathlib.Path(binary).resolve()
        if not path.is_file():
            raise RehearsalError(f"{label} fixture executable is unavailable: {path}")
        actual_digest = sha256_file(path)
        if actual_digest != expected_digest:
            raise RehearsalError(f"{label} fixture executable SHA-256 does not match its supplied pin")


def one_case(cases, name):
    matches = [case for case in cases if isinstance(case, dict) and case.get("name") == name]
    if len(matches) != 1:
        raise RehearsalError(f"fixture evidence must contain exactly one {name!r} case")
    case = matches[0]
    if case.get("verdict") != "passed" or case.get("failure") is not None:
        raise RehearsalError(f"fixture case {name!r} did not pass")
    result = case.get("result")
    if (
        not isinstance(result, dict)
        or result.get("ok") is not True
        or result.get("process_exit_status") != 0
        or result.get("timed_out") is not False
    ):
        raise RehearsalError(f"fixture case {name!r} has incomplete process evidence")
    return case


def require_peer_case(cases, name, client_revision, server_revision, *, exact=None, body_text=None):
    case = one_case(cases, name)
    if case.get("client_revision") != client_revision or case.get("server_revision") != server_revision:
        raise RehearsalError(f"fixture case {name!r} is bound to the wrong peer revisions")
    result = case["result"]
    if exact is not None and result.get("exact") is not exact:
        raise RehearsalError(f"fixture case {name!r} does not prove the exact expected payload")
    if body_text is not None and result.get("body_text") != body_text:
        raise RehearsalError(f"fixture case {name!r} has the wrong counted operation result")
    return case


def require_planned_stop(case, accepted_mutations):
    stop = case.get("server_stop")
    records = stop.get("stdout_records") if isinstance(stop, dict) else None
    stopped = [
        row for row in records or []
        if isinstance(row, dict) and row.get("event") == "stopped"
    ]
    if (
        not isinstance(stop, dict)
        or stop.get("process_exited") is not True
        or stop.get("exit_status") != 0
        or stop.get("termination_requested") is not False
        or stop.get("timed_out") is not False
        or stop.get("port_reusable") is not True
        or len(stopped) != 1
        or stopped[0].get("planned_shutdown") is not True
        or stopped[0].get("accepted_mutations") != accepted_mutations
    ):
        raise RehearsalError("#362 planned drain process evidence is incomplete or inconsistent")


def expected_payload_sha256(seed):
    payload = bytes(((index * 73 + seed) % 256) for index in range(CHUNK_BYTES))
    return hashlib.sha256(payload).hexdigest()


def validate_compatibility_report(
    report,
    *,
    adapter,
    seed,
    affected_consumer,
    healthy_consumer,
    baseline_revision,
    baseline_sha256,
    candidate_revision,
    candidate_sha256,
):
    if not isinstance(report, dict) or report.get("schema_version") != 1:
        raise RehearsalError("#362 fixture report is missing schema version 1")
    compatibility = report.get("compatibility")
    if not isinstance(compatibility, dict) or compatibility.get("adapter") != adapter:
        raise RehearsalError("#362 fixture report has the wrong adapter profile")
    baseline = compatibility.get("baseline")
    candidate = compatibility.get("candidate")
    for label, identity, revision, digest in (
        ("baseline", baseline, baseline_revision, baseline_sha256.lower()),
        ("candidate", candidate, candidate_revision, candidate_sha256.lower()),
    ):
        if not isinstance(identity, dict) or identity.get("revision") != revision or identity.get("sha256") != digest:
            raise RehearsalError(f"#362 report {label} identity does not match the supplied exact pin")

    cases = compatibility.get("cases")
    if not isinstance(cases, list) or not cases:
        raise RehearsalError("#362 fixture report has no compatibility case rows")
    if report.get("verdict") != "passed" or report.get("failure_count") != 0:
        raise RehearsalError("#362 compatibility matrix did not pass")
    if report.get("success_count") != len(cases) or any(
        not isinstance(case, dict) or case.get("verdict") != "passed" for case in cases
    ):
        raise RehearsalError("#362 summary counts do not match its passing case rows")
    cleanup = report.get("cleanup")
    cleanup_checks = cleanup.get("checks") if isinstance(cleanup, dict) else None
    if (
        not isinstance(cleanup_checks, dict)
        or not cleanup_checks
        or any(value is not True for value in cleanup_checks.values())
        or cleanup.get("teardown_completed") is not True
        or cleanup.get("scratch_removed") is not True
    ):
        raise RehearsalError("#362 fixture cleanup evidence is incomplete")

    require_peer_case(
        cases, "admitted-read-drains-during-one-peer-replacement",
        candidate_revision, baseline_revision, exact=True,
    )
    require_peer_case(
        cases, "candidate-serves-new-streams-after-replacement",
        baseline_revision, candidate_revision, exact=True,
    )
    require_peer_case(
        cases, "baseline-serves-new-streams-after-rollback",
        candidate_revision, baseline_revision, exact=True,
    )
    mutation = require_peer_case(
        cases, "admitted-mutation-drains-during-one-peer-replacement",
        candidate_revision, baseline_revision, body_text="1",
    )
    require_planned_stop(mutation, 1)
    require_peer_case(
        cases, "candidate-mutation-count-after-replacement-is-zero",
        baseline_revision, candidate_revision, body_text="0",
    )
    require_peer_case(
        cases, "baseline-mutation-count-after-rollback-is-zero",
        candidate_revision, baseline_revision, body_text="0",
    )

    rehearsal = compatibility.get("consumer_rehearsal")
    if not isinstance(rehearsal, dict) or rehearsal.get("schema_version") != 1:
        raise RehearsalError("#362 report lacks the requested consumer rehearsal evidence")
    if (
        rehearsal.get("affected_consumer") != affected_consumer
        or rehearsal.get("healthy_consumer") != healthy_consumer
        or rehearsal.get("verdict") != "passed"
    ):
        raise RehearsalError("#362 consumer rehearsal IDs or verdict do not match the request")
    expected_sequence = {
        "affected": [baseline_revision, candidate_revision, baseline_revision],
        "healthy": [candidate_revision, candidate_revision, candidate_revision],
    }
    if rehearsal.get("revision_sequence") != expected_sequence:
        raise RehearsalError("#362 consumer rehearsal changed an exact consumer revision pin")

    names = {
        "healthy_before": "healthy-candidate-serves-before-rehearsal",
        "affected_drain": "affected-baseline-active-read-drains-during-rehearsal",
        "healthy_during": "healthy-candidate-serves-during-affected-drain",
        "affected_candidate": "affected-candidate-serves-after-rehearsal-upgrade",
        "affected_rollback": "affected-baseline-serves-after-rehearsal-rollback",
        "healthy_after": "healthy-candidate-serves-after-affected-rollback",
    }
    if rehearsal.get("phase_cases") != names:
        raise RehearsalError("#362 consumer rehearsal is missing a required upgrade or rollback phase")
    phase_cases = {
        "healthy_before": require_peer_case(cases, names["healthy_before"], candidate_revision, candidate_revision, exact=True),
        "affected_drain": require_peer_case(cases, names["affected_drain"], baseline_revision, baseline_revision, exact=True),
        "healthy_during": require_peer_case(cases, names["healthy_during"], candidate_revision, candidate_revision, exact=True),
        "affected_candidate": require_peer_case(cases, names["affected_candidate"], candidate_revision, candidate_revision, exact=True),
        "affected_rollback": require_peer_case(cases, names["affected_rollback"], baseline_revision, baseline_revision, exact=True),
        "healthy_after": require_peer_case(cases, names["healthy_after"], candidate_revision, candidate_revision, exact=True),
    }
    if phase_cases["healthy_during"].get("overlapped_active_affected_call") is not True:
        raise RehearsalError("healthy candidate work did not overlap the affected active request")
    active_elapsed_ms = phase_cases["affected_drain"]["result"].get("elapsed_ms")
    if type(active_elapsed_ms) is not int or active_elapsed_ms < ACTIVE_HOLD_MS:
        raise RehearsalError("affected active work did not run for the fixture's declared hold interval")
    if phase_cases["healthy_after"].get("server_alive_before_probe") is not True:
        raise RehearsalError("healthy candidate server was not alive after affected rollback")
    require_planned_stop(phase_cases["affected_drain"], 0)

    events = rehearsal.get("events_ms")
    event_names = (
        "affected_call_started",
        "healthy_during_call_started",
        "healthy_during_call_completed",
        "affected_call_completed",
        "rollback_started",
        "rollback_probe_completed",
    )
    if (
        not isinstance(events, dict)
        or any(type(events.get(name)) is not int or events[name] < 0 for name in event_names)
        or set(events) != set(event_names)
    ):
        raise RehearsalError("consumer rehearsal timing evidence is incomplete")
    ordered = [events[name] for name in event_names]
    if ordered != sorted(ordered) or not (
        events["affected_call_started"]
        <= events["healthy_during_call_started"]
        < events["healthy_during_call_completed"]
        <= events["affected_call_completed"]
        <= events["rollback_started"]
        <= events["rollback_probe_completed"]
    ):
        raise RehearsalError("consumer rehearsal timing does not prove overlap and completed rollback")
    if events["affected_call_completed"] - events["affected_call_started"] < ACTIVE_HOLD_MS:
        raise RehearsalError("consumer rehearsal active-work window is shorter than the fixture hold")
    if rehearsal.get("active_work_hold_ms") != ACTIVE_HOLD_MS:
        raise RehearsalError("consumer rehearsal does not bind the active-work hold control")
    recovery_ms = events["rollback_probe_completed"] - events["rollback_started"]
    if recovery_ms < 1 or type(rehearsal.get("elapsed_recovery_ms")) is not int or rehearsal["elapsed_recovery_ms"] != recovery_ms:
        raise RehearsalError("consumer rehearsal elapsed recovery time is missing or inconsistent")
    if rehearsal.get("healthy_alive_after_rollback") is not True:
        raise RehearsalError("healthy consumer did not remain on the candidate through rollback")

    payload = rehearsal.get("payload")
    expected_payload = {"bytes": CHUNK_BYTES, "sha256": expected_payload_sha256(seed)}
    if payload != expected_payload:
        raise RehearsalError("consumer rehearsal payload evidence does not match the seeded fixture bytes")
    expected_duplicate_cases = [
        "admitted-mutation-drains-during-one-peer-replacement",
        "candidate-mutation-count-after-replacement-is-zero",
        "baseline-mutation-count-after-rollback-is-zero",
    ]
    if rehearsal.get("duplicate_dispatch_cases") != expected_duplicate_cases:
        raise RehearsalError("consumer rehearsal does not bind the #362 duplicate-dispatch controls")
    return {
        "rehearsal": rehearsal,
        "phase_cases": {
            key: {
                "name": case["name"],
                "client_revision": case["client_revision"],
                "server_revision": case["server_revision"],
                "result": case["result"],
            }
            for key, case in phase_cases.items()
        },
        "duplicate_dispatch_cases": [
            {
                "name": name,
                "client_revision": one_case(cases, name)["client_revision"],
                "server_revision": one_case(cases, name)["server_revision"],
                "result": one_case(cases, name)["result"],
                "accepted_mutations": 1 if name == expected_duplicate_cases[0] else 0,
            }
            for name in expected_duplicate_cases
        ],
    }


def report_line(report_bytes, stdout):
    lines = [line for line in stdout.splitlines() if line.strip()]
    if len(lines) != 1:
        raise RehearsalError("compatibility runner did not emit exactly one JSON report row")
    expected_bytes = lines[0].encode("utf-8") + b"\n"
    if report_bytes != expected_bytes:
        raise RehearsalError("compatibility runner stdout differs from its retained original report")
    try:
        report = json.loads(lines[0])
    except json.JSONDecodeError as error:
        raise RehearsalError(f"compatibility runner emitted invalid JSON: {error}") from error
    if not isinstance(report, dict):
        raise RehearsalError("compatibility runner report is not an object")
    return report


def install_once(path, data):
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink():
        raise RehearsalError(f"refusing to replace symbolic-link output: {path}")
    try:
        with path.open("xb") as destination:
            destination.write(data)
    except FileExistsError as error:
        raise RehearsalError(f"refusing to replace an existing output: {path}") from error


def run_compatibility_process(command):
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=(os.name == "posix"),
    )
    timeout = 300 if os.name == "posix" else None
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                stdout, stderr = process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
        else:
            process.kill()
            stdout, stderr = process.communicate()
        return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), True
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr), False


def prepare_outputs(output, binaries):
    output = pathlib.Path(output)
    if output.is_symlink():
        raise RehearsalError(f"refusing a symbolic-link output path: {output}")
    output = output.resolve()
    raw = output.with_name(output.name + ".compatibility.jsonl")
    if is_within(output, ROOT) or is_within(raw, ROOT):
        raise RehearsalError("save rehearsal evidence outside the source checkout")
    protected = [pathlib.Path(binary).resolve() for binary in binaries]
    protected.append(COMPAT_SCRIPT.resolve())
    if any(output == path or raw == path for path in protected):
        raise RehearsalError("rehearsal outputs must not replace an input artifact")
    if output.exists() or raw.exists() or output.is_symlink() or raw.is_symlink():
        raise RehearsalError("choose new output and compatibility artifact paths")
    return output, raw


def parser_for():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adapter", choices=("tunnel-transport", "mesh-transport-http3"), default="tunnel-transport")
    parser.add_argument("--baseline-bin", required=True, type=pathlib.Path)
    parser.add_argument("--baseline-revision", required=True)
    parser.add_argument("--baseline-sha256", required=True)
    parser.add_argument("--candidate-bin", required=True, type=pathlib.Path)
    parser.add_argument("--candidate-revision", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--affected-consumer", required=True)
    parser.add_argument("--healthy-consumer", required=True)
    parser.add_argument("--seed", type=int, default=741)
    parser.add_argument("--timeout-ms", type=int, default=10000)
    parser.add_argument(
        "--development-evidence",
        action="store_true",
        required=True,
        help="label this local fixture run as development evidence with no #380/#381 eligibility effect",
    )
    parser.add_argument("--output", required=True, type=pathlib.Path)
    return parser


def run(args):
    verify_identity_args(args)
    if args.timeout_ms < 500:
        raise RehearsalError("--timeout-ms must be at least 500")
    output, raw_output = prepare_outputs(
        args.output,
        (args.baseline_bin, args.candidate_bin),
    )
    runner_digest = sha256_file(COMPAT_SCRIPT)
    driver_digest = sha256_file(__file__)
    result = {
        "schema": 1,
        "kind": "agentuplink-mesh-release-rehearsal",
        "evidence_class": "development-only",
        "release_eligibility": "not-established; this evidence does not satisfy or modify #380/#381",
        "verdict": "failed",
        "failure": None,
        "requested_consumers": {
            "affected": {
                "id": args.affected_consumer,
                "expected_revisions": [args.baseline_revision, args.candidate_revision, args.baseline_revision],
            },
            "healthy": {
                "id": args.healthy_consumer,
                "expected_revisions": [args.candidate_revision, args.candidate_revision, args.candidate_revision],
            },
        },
        "consumers": None,
        "artifacts": {
            "baseline_peer": {
                "path": str(pathlib.Path(args.baseline_bin).resolve()),
                "sha256": args.baseline_sha256.lower(),
                "revision": args.baseline_revision,
            },
            "candidate_peer": {
                "path": str(pathlib.Path(args.candidate_bin).resolve()),
                "sha256": args.candidate_sha256.lower(),
                "revision": args.candidate_revision,
            },
            "compatibility_runner": {
                "path": str(COMPAT_SCRIPT.resolve()),
                "sha256": runner_digest,
            },
            "rehearsal_driver": {
                "path": str(pathlib.Path(__file__).resolve()),
                "sha256": driver_digest,
            },
        },
        "scope": {
            "fixture": "#362 independently prebuilt authenticated loopback peer fixture",
            "authority_and_redis_touched": False,
            "consumer_pins_changed": False,
            "real_consumer_or_application_state_recovery_proven": False,
        },
        "adapter": args.adapter,
        "seed": args.seed,
        "elapsed_recovery_ms": None,
        "payload": None,
        "phase_evidence": None,
        "duplicate_dispatch_evidence": None,
    }

    with tempfile.TemporaryDirectory(prefix="mesh-release-rehearsal-") as directory:
        temporary_report = pathlib.Path(directory) / "compatibility.jsonl"
        command = [
            sys.executable, "-I", "-B", str(COMPAT_SCRIPT),
            "--adapter", args.adapter,
            "--baseline-bin", str(pathlib.Path(args.baseline_bin).resolve()),
            "--baseline-revision", args.baseline_revision,
            "--baseline-sha256", args.baseline_sha256.lower(),
            "--candidate-bin", str(pathlib.Path(args.candidate_bin).resolve()),
            "--candidate-revision", args.candidate_revision,
            "--candidate-sha256", args.candidate_sha256.lower(),
            "--seed", str(args.seed),
            "--timeout-ms", str(args.timeout_ms),
            "--consumer-rehearsal",
            "--affected-consumer", args.affected_consumer,
            "--healthy-consumer", args.healthy_consumer,
            "--output", str(temporary_report),
        ]
        try:
            completed, timed_out = run_compatibility_process(command)
            if sha256_file(COMPAT_SCRIPT) != runner_digest:
                raise RehearsalError("compatibility runner changed while the rehearsal was active")
            if sha256_file(__file__) != driver_digest:
                raise RehearsalError("rehearsal driver changed while the compatibility run was active")
            if temporary_report.is_file():
                raw_bytes = temporary_report.read_bytes()
                install_once(raw_output, raw_bytes)
                result["artifacts"]["compatibility_report"] = {
                    "path": str(raw_output),
                    "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                }
                report = report_line(raw_bytes, completed.stdout)
                if timed_out:
                    raise RehearsalError("#362 fixture supervisor exceeded the 300 second wall-clock limit")
                if completed.returncode != 0:
                    raise RehearsalError(
                        f"#362 fixture exited {completed.returncode}: {report.get('failure') or 'failed'}"
                    )
                evidence = validate_compatibility_report(
                    report,
                    adapter=args.adapter,
                    seed=args.seed,
                    affected_consumer=args.affected_consumer,
                    healthy_consumer=args.healthy_consumer,
                    baseline_revision=args.baseline_revision,
                    baseline_sha256=args.baseline_sha256,
                    candidate_revision=args.candidate_revision,
                    candidate_sha256=args.candidate_sha256,
                )
                result["elapsed_recovery_ms"] = evidence["rehearsal"]["elapsed_recovery_ms"]
                result["payload"] = evidence["rehearsal"]["payload"]
                result["phase_evidence"] = evidence["phase_cases"]
                result["duplicate_dispatch_evidence"] = evidence["duplicate_dispatch_cases"]
                result["consumers"] = {
                    "affected": {
                        "id": args.affected_consumer,
                        "revision_sequence": evidence["rehearsal"]["revision_sequence"]["affected"],
                        "executable_sha256_sequence": [
                            args.baseline_sha256.lower(),
                            args.candidate_sha256.lower(),
                            args.baseline_sha256.lower(),
                        ],
                        "final_revision": args.baseline_revision,
                    },
                    "healthy": {
                        "id": args.healthy_consumer,
                        "revision_sequence": evidence["rehearsal"]["revision_sequence"]["healthy"],
                        "executable_sha256_sequence": [args.candidate_sha256.lower()] * 3,
                        "final_revision": args.candidate_revision,
                    },
                }
                result["verdict"] = "passed"
            else:
                if timed_out:
                    raise RehearsalError("#362 fixture supervisor exceeded the 300 second wall-clock limit")
                raise RehearsalError(
                    f"#362 fixture produced no report (exit {completed.returncode}): "
                    f"{completed.stderr.strip() or completed.stdout.strip() or 'no detail'}"
                )
        except (OSError, RehearsalError, json.JSONDecodeError) as error:
            result["failure"] = str(error)

    result_bytes = (json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")
    install_once(output, result_bytes)
    return 0 if result["verdict"] == "passed" else 1


def main(argv=None):
    args = parser_for().parse_args(argv)
    try:
        status = run(args)
    except RehearsalError as error:
        print(f"mesh release rehearsal: {error}", file=sys.stderr)
        return 2
    output = pathlib.Path(args.output).resolve()
    print(f"mesh release rehearsal {('passed' if status == 0 else 'failed')} ({output})", file=sys.stderr)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
