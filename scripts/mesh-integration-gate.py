#!/usr/bin/env python3
"""Build a commit-bound shared-mesh integration decision for #373.

The gate consumes schema-version-1 records from mesh-qualify.py and
mesh-compat-qualify.py. Cargo cases are run directly with an exact test
selector and their output is parsed as Rust's test-harness output. The input
plan names the concrete report rows and Cargo tests; it cannot mark a result
passed by itself.
"""

import argparse
import base64
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
FEATURE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}")
SCENARIO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}")
TEST_LINE = re.compile(r"^test ([^\s]+) \.\.\. (ok|FAILED|ignored)$")
TEST_SUMMARY = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
    r"(\d+) measured; (\d+) filtered out; finished in [0-9]+(?:\.[0-9]+)?s$"
)


def load_adapter(filename):
    registry_path = ROOT / "scripts" / filename
    spec = importlib.util.spec_from_file_location(registry_path.stem.replace("-", "_"), registry_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load integration adapter {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PLAN_REGISTRY = load_adapter("mesh-integration-plan.py")
MIXED_RELAY = load_adapter("mixed-relay-versions.py")
CARGO_CASES = PLAN_REGISTRY.CARGO_CASES
cargo_test_argv = PLAN_REGISTRY.cargo_test_argv


CASE_COVERAGE = {
    "issue-348-coordination": "coordination",
    "issue-370-composed-cache": "fault_cases",
    "issue-371-relay-forwarding": "dispatch_certainty",
    "issue-372-opt-in-catalog": "coordination",
    **{f"issue-{issue}-fault": "fault_cases" for issue in range(353, 361)},
    "issue-363-corrupt-cache": "fault_cases",
    "issue-364-budget-pressure": "fault_cases",
    "identity-isolation": "identity_isolation",
    "ownership-fencing": "ownership_fencing",
    "payload-integrity": "payload_integrity",
    "dispatch-certainty": "dispatch_certainty",
}

COMMON_CARRIERS = ("http3", "http1-plain")
COMPAT_CASE_COVERAGE = {}
COMPAT_DIRECTIONS = {}
COMPAT_EXACT_CASES = set()
COMPAT_TEXT_CASES = {}


def add_compat_case(name, coverage, client_role, server_role, *, exact=False, text=None):
    COMPAT_CASE_COVERAGE[name] = coverage
    COMPAT_DIRECTIONS[name] = (client_role, server_role)
    if exact:
        COMPAT_EXACT_CASES.add(name)
    if text is not None:
        COMPAT_TEXT_CASES[name] = text


for suffix in ("", *(f"-{carrier}" for carrier in COMMON_CARRIERS)):
    add_compat_case(
        f"candidate-client-to-baseline-server{suffix}",
        "candidate_to_prior",
        "candidate",
        "previous",
        exact=True,
    )
    add_compat_case(
        f"baseline-client-to-candidate-server{suffix}",
        "prior_to_candidate",
        "previous",
        "candidate",
        exact=True,
    )
    add_compat_case(
        f"baseline-same-version-control{suffix}",
        "mixed_version_matrix",
        "previous",
        "previous",
        exact=True,
    )
    add_compat_case(
        f"candidate-same-version-control{suffix}",
        "mixed_version_matrix",
        "candidate",
        "candidate",
        exact=True,
    )

for name in (
    "baseline-mutation-count-before-refusal",
    "refused-mutation-was-not-dispatched",
):
    add_compat_case(
        name,
        "dispatch_certainty",
        "previous",
        "previous",
        text="0",
    )
for name, client, server in (
    ("baseline-mutation-count-control", "previous", "previous"),
    ("baseline-mutation-count-is-one", "previous", "previous"),
    ("candidate-mutation-count-control", "candidate", "candidate"),
    ("candidate-mutation-count-is-one", "candidate", "candidate"),
):
    add_compat_case(
        name,
        "mixed_version_matrix",
        client,
        server,
        text="1",
    )
add_compat_case(
    "candidate-only-carrier-refused-by-baseline",
    "dispatch_certainty",
    "candidate",
    "previous",
)
add_compat_case(
    "admitted-read-drains-during-one-peer-replacement",
    "rolling_rollback",
    "candidate",
    "previous",
    exact=True,
)
add_compat_case(
    "admitted-mutation-drains-during-one-peer-replacement",
    "rolling_rollback",
    "candidate",
    "previous",
    text="1",
)
add_compat_case(
    "candidate-serves-new-streams-after-replacement",
    "rolling_rollback",
    "previous",
    "candidate",
    exact=True,
)
add_compat_case(
    "baseline-serves-new-streams-after-rollback",
    "rolling_rollback",
    "candidate",
    "previous",
    exact=True,
)
add_compat_case(
    "candidate-mutation-count-after-replacement-is-zero",
    "rolling_rollback",
    "previous",
    "candidate",
    text="0",
)
add_compat_case(
    "baseline-mutation-count-after-rollback-is-zero",
    "rolling_rollback",
    "candidate",
    "previous",
    text="0",
)

REQUIRED_COVERAGE = {
    "coordination",
    "fault_cases",
    "mixed_version_matrix",
    "candidate_to_prior",
    "prior_to_candidate",
    "rolling_rollback",
    "identity_isolation",
    "ownership_fencing",
    "payload_integrity",
    "dispatch_certainty",
}
REQUIRED_CASE_IDS = set(CASE_COVERAGE) | {
    f"compat:{name}" for name in COMPAT_CASE_COVERAGE
}
REQUIRED_COMPAT_CASES = set(COMPAT_CASE_COVERAGE)


class GateError(ValueError):
    """An integration plan or evidence row failed closed validation."""


def fail(message):
    raise GateError(message)


def differs(actual, expected):
    if isinstance(expected, bool):
        return actual is not expected
    return actual != expected


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def strict_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise GateError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def json_loads(data, label):
    try:
        return json.loads(data, object_pairs_hook=strict_object)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise GateError(f"{label} is not valid JSON: {error}") from error


def read_regular(path, label):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        fail(f"{label} is missing or is not a regular file: {path}")
    try:
        return path.read_bytes()
    except OSError as error:
        raise GateError(f"cannot read {label}: {error}") from error


def read_jsonl(path, label):
    data = read_regular(path, label)
    rows = []
    for line_number, line in enumerate(data.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        row = json_loads(line, f"{label} line {line_number}")
        if not isinstance(row, dict):
            fail(f"{label} line {line_number} is not a JSON object")
        rows.append((line_number, row))
    if not rows:
        fail(f"{label} contains no JSONL records")
    return data, rows


def validate_commit(value, label):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        fail(f"{label} must be a full lowercase 40-character Git commit")
    return value


def features(value, label):
    if (
        not isinstance(value, list)
        or not value
        or any(not isinstance(item, str) or not FEATURE.fullmatch(item) for item in value)
        or len(value) != len(set(value))
    ):
        fail(f"{label} must be a non-empty list of unique feature names")
    return sorted(value)


def optional_features(value, label):
    if value == []:
        return []
    return features(value, label)


def git(repository, *args, check=True):
    result = subprocess.run(
        ["git", "-C", str(repository), *args],
        capture_output=True,
        check=False,
    )
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        fail(detail or f"git {' '.join(args)} failed")
    return result


def validate_repository(repository, candidate, previous):
    repository = Path(repository).resolve()
    head = git(repository, "rev-parse", "--verify", "HEAD^{commit}").stdout.decode().strip()
    if head != candidate:
        fail(f"candidate commit {candidate} does not equal checkout HEAD {head}")
    resolved_candidate = git(
        repository, "rev-parse", "--verify", f"{candidate}^{{commit}}"
    ).stdout.decode().strip()
    resolved_previous = git(
        repository, "rev-parse", "--verify", f"{previous}^{{commit}}"
    ).stdout.decode().strip()
    if resolved_candidate != candidate or resolved_previous != previous:
        fail("candidate or previous peer does not resolve to its exact immutable commit")
    status = git(
        repository,
        "status",
        "--porcelain=v1",
        "--untracked-files=all",
    ).stdout
    if status.strip():
        fail("candidate checkout must be clean while the integration gate runs")
    ancestry = git(repository, "merge-base", "--is-ancestor", previous, candidate, check=False)
    if ancestry.returncode != 0:
        fail("previous supported peer must be an ancestor of the candidate")
    return repository


def plan_path(base, value, label):
    if not isinstance(value, str) or not value:
        fail(f"{label} must be a non-empty path")
    path = Path(value)
    if not path.is_absolute():
        path = base / path
    if path.is_symlink():
        fail(f"{label} must not be a symbolic link")
    return path.resolve()


def validate_plan(plan, plan_file, feature_set):
    if not isinstance(plan, dict) or plan.get("schema") != 1:
        fail("integration plan must use schema 1")
    if set(plan) != {"schema", "cases"} or not isinstance(plan.get("cases"), list):
        fail("integration plan must contain only schema and cases")
    seen = set()
    validated = []
    for index, item in enumerate(plan["cases"]):
        label = f"integration plan case {index + 1}"
        if not isinstance(item, dict):
            fail(f"{label} must be a JSON object")
        case_id = item.get("case_id")
        if case_id not in CASE_COVERAGE:
            fail(f"{label} has an unknown case_id")
        if case_id in seen:
            fail(f"integration plan contains duplicate case_id {case_id}")
        seen.add(case_id)
        if item.get("feature_set") != feature_set:
            fail(f"{case_id} has a different candidate feature_set")
        kind = item.get("kind")
        if kind == "mesh-qualify":
            if case_id in CARGO_CASES:
                fail(f"{case_id} requires its fixed Cargo test adapter")
            if set(item) != {
                "case_id",
                "kind",
                "feature_set",
                "scenario_features",
                "report",
                "scenario",
            }:
                fail(f"{case_id} has unsupported mesh-qualify plan fields")
            scenario = item.get("scenario")
            if not isinstance(scenario, str) or not SCENARIO.fullmatch(scenario):
                fail(f"{case_id} must name one exact mesh-qualify scenario")
            expected_scenario_features = optional_features(
                item.get("scenario_features"), f"{case_id} scenario_features"
            )
            fixed = PLAN_REGISTRY.SCENARIO_CASES.get(case_id)
            if fixed is None or (scenario, expected_scenario_features) != (
                fixed["scenario"], fixed["scenario_features"]
            ):
                fail(f"{case_id} does not match its fixed qualification scenario and features")
            report = plan_path(plan_file.parent, item.get("report"), f"{case_id} report")
            validated.append(
                {
                    **item,
                    "scenario_features": expected_scenario_features,
                    "report_path": report,
                }
            )
        elif kind == "cargo-test":
            spec = CARGO_CASES.get(case_id)
            if spec is None:
                fail(f"{case_id} has no fixed Cargo test adapter")
            cargo_features = optional_features(item.get("cargo_features"), f"{case_id} cargo_features")
            if cargo_features != spec["cargo_features"]:
                fail(f"{case_id} Cargo features differ from its fixed test registry")

            expected_tests = spec["tests"]
            case_fields = {"case_id", "kind", "feature_set", "cargo_features"}
            resolved_paths = {}
            if "mixed_version_report" in spec:
                case_fields.add("mixed_version_report")
                resolved_paths["mixed_version_path"] = plan_path(
                    plan_file.parent, item.get("mixed_version_report"), f"{case_id} mixed relay report"
                )
            if len(expected_tests) == 1:
                if set(item) != case_fields | {"argv", "test_name", "timeout_ms"}:
                    fail(f"{case_id} has unsupported cargo-test plan fields")
                invocations = [
                    {
                        "argv": item.get("argv"),
                        "test_name": item.get("test_name"),
                        "timeout_ms": item.get("timeout_ms"),
                    }
                ]
            else:
                if set(item) != case_fields | {"test_invocations"}:
                    fail(f"{case_id} has unsupported paired cargo-test plan fields")
                invocations = item.get("test_invocations")
                if not isinstance(invocations, list):
                    fail(f"{case_id} must contain its ordered fixed test invocations")
            if len(invocations) != len(expected_tests):
                fail(f"{case_id} does not contain the exact number of fixed test invocations")

            for index, (invocation, expected_test) in enumerate(
                zip(invocations, expected_tests, strict=True), 1
            ):
                invocation_label = f"{case_id} test invocation {index}"
                if not isinstance(invocation, dict) or set(invocation) != {
                    "argv",
                    "test_name",
                    "timeout_ms",
                }:
                    fail(f"{invocation_label} has unsupported fields")
                if invocation.get("test_name") != expected_test["test_name"]:
                    fail(f"{invocation_label} does not match the fixed ordered test identity")
                if invocation.get("timeout_ms") != spec["timeout_ms"]:
                    fail(f"{invocation_label} has a changed timeout")
                argv = invocation.get("argv")
                if (
                    not isinstance(argv, list)
                    or any(
                        not isinstance(argument, str) or not argument or "\x00" in argument
                        for argument in argv
                    )
                ):
                    fail(f"{invocation_label} argv must be a non-empty argument array")
                expected_argv = cargo_test_argv(spec, expected_test)
                if argv != expected_argv:
                    fail(
                        f"{invocation_label} command does not match its fixed test identity, "
                        "features, source, and ignored-test policy"
                    )
                validate_cargo_argv(
                    argv,
                    expected_test.get("cargo_features", cargo_features),
                    expected_test["test_name"],
                    case_id,
                    ignored=expected_test["ignored"],
                )

            validated.append(
                {
                    **item,
                    "cargo_features": cargo_features,
                    "test_invocations": invocations,
                    **resolved_paths,
                }
            )
        else:
            fail(f"{case_id} kind must be mesh-qualify or cargo-test")
    missing = set(CASE_COVERAGE) - seen
    if missing:
        fail(f"integration plan is missing required cases: {', '.join(sorted(missing))}")
    return validated


def validate_cargo_argv(argv, expected_features, test_name, case_id, *, ignored=False):
    if argv[0] != "cargo":
        fail(f"{case_id} must use the Cargo executable resolved from PATH")
    try:
        separator = argv.index("--")
    except ValueError:
        fail(f"{case_id} Cargo command must include an exact test-harness selector")
    cargo_args = argv[1:separator]
    test_args = argv[separator + 1 :]
    if "test" not in cargo_args or "--locked" not in cargo_args:
        fail(f"{case_id} Cargo command must run locked tests")
    if "--no-default-features" not in cargo_args:
        fail(f"{case_id} Cargo command must state --no-default-features explicitly")
    parsed_features = []
    index = 0
    while index < len(cargo_args):
        argument = cargo_args[index]
        if argument == "--features":
            if index + 1 >= len(cargo_args):
                fail(f"{case_id} --features has no value")
            parsed_features.extend(cargo_args[index + 1].split(","))
            index += 2
            continue
        if argument.startswith("--features="):
            parsed_features.extend(argument.split("=", 1)[1].split(","))
        if argument == "--all-features":
            fail(f"{case_id} cannot use --all-features in an exact feature profile")
        index += 1
    if sorted(parsed_features) != expected_features:
        fail(f"{case_id} Cargo feature flags do not match cargo_features")
    positional = [argument for argument in test_args if not argument.startswith("-")]
    expected_test_args = ["--show-output"] + (
        ["--ignored"] if ignored else []
    ) + ["--exact", test_name]
    if test_args != expected_test_args or positional != [test_name]:
        fail(f"{case_id} Cargo command must run only the exact test {test_name}")
    if "--ignored" in test_args and not ignored:
        fail(f"{case_id} Cargo command cannot opt into an unapproved ignored test")


def redis_restart_errors(row):
    """Check the observations emitted by the two real restart runs."""
    environment = row.get("environment")
    if not isinstance(environment, dict):
        return ["missing Redis restart observations"]
    facts = {k.removeprefix("observation."): v for k, v in environment.items()
             if k.startswith("observation.")}
    errors = []
    expected = {
        "redis_run_id_changed": "true",
        "independent_reconnected_clients": "3",
        "published_result_expired_independently": "true",
        "original_lease_expired": "true",
        "late_pre_restart_response": "applied_after_successor_publication",
        "successor_publication_preserved": "true",
        "lost_history_control": "safe_stop_before_acquire_or_publish",
        "lost_history_control_mutations": "0",
    }
    for name, value in expected.items():
        if facts.get(name) != value:
            errors.append(f"missing or wrong Redis restart observation {name}")

    def number(name):
        value = facts.get(name)
        if not isinstance(value, str) or not re.fullmatch(r"[0-9]{1,20}", value):
            errors.append(f"invalid Redis restart count {name}")
            return 0
        return int(value)

    before, after = (facts.get(f"redis_run_id_{side}") for side in ("before", "after"))
    if before == after or not all(
        isinstance(value, str) and re.fullmatch(r"[a-f0-9]{40}", value)
        for value in (before, after)
    ):
        errors.append("Redis restart needs two distinct run IDs")
    pids = [number(f"redis_pid_{side}") for side in ("before", "after")]
    if min(pids) < 1 or pids[0] == pids[1]:
        errors.append("Redis primary process was not replaced")
    for key in ("lease", "advertisement", "publication"):
        initial = number(f"{key}_ttl_before_restart_ms")
        remaining = number(f"{key}_ttl_after_restart_ms")
        if not 0 < remaining < initial:
            errors.append(f"Redis {key} TTL must decrease across restart")
    for key, event in (("lease", "expiry"), ("advertisement", "replacement")):
        initial = number(f"{key}_generation_before_restart")
        successor = number(f"{key}_generation_after_{event}")
        if not 0 < initial < successor:
            errors.append(f"Redis {key} generation did not advance")
    for name in ("restart_outage_ms", "reconnect_recovery_latency_ms"):
        number(name)

    fixtures = row.get("fixtures")
    required = {"redis_server", "scenario_process_group", "loopback_tcp"}
    if not isinstance(fixtures, list) or required != {
        f.get("name") for f in fixtures if isinstance(f, dict)
        and isinstance(f.get("name"), str) and f.get("required") is True
        and f.get("status") == "available"
    }:
        errors.append("Redis restart fixture set is incomplete")
    cleanup = row.get("cleanup")
    checks = cleanup.get("checks") if isinstance(cleanup, dict) else None
    required_checks = {
        "primary_process_reaped", "primary_port_reusable", "control_process_reaped",
        "control_port_reusable", "late_publish_task_joined", "late_reply_proxy_joined",
        "scenario_scratch_removed", "temporary_directory_removed",
    }
    if not isinstance(checks, dict) or not required_checks.issubset(checks):
        errors.append("missing Redis restart teardown checks")
    load = row.get("load")
    if (not isinstance(load, dict) or load.get("concurrency") != 3
            or load.get("offered") != 23 or load.get("completed") != 23
            or row.get("success_count") != 23):
        errors.append("Redis restart requires all 23 checks")
    return errors


def validate_qualification_record(row, scenario, candidate, scenario_features, case_id):
    errors = []
    if row.get("schema_version") != 1 or row.get("scenario") != scenario:
        errors.append("wrong shared qualification schema or scenario")
    if row.get("revision") != candidate:
        errors.append("stale or wrong candidate revision")
    try:
        actual_features = optional_features(row.get("features"), f"{case_id} report features")
    except GateError as error:
        errors.append(str(error))
        actual_features = None
    if actual_features != scenario_features:
        errors.append("wrong feature set")
    if row.get("verdict") == "skipped":
        errors.append("required scenario was skipped")
    elif row.get("verdict") != "passed":
        errors.append("scenario did not pass")
    if not isinstance(row.get("success_count"), int) or isinstance(row.get("success_count"), bool) or row["success_count"] < 1:
        errors.append("scenario has no successful checks")
    if not isinstance(row.get("failure_count"), int) or isinstance(row.get("failure_count"), bool) or row["failure_count"] != 0:
        errors.append("scenario reports failed checks")
    if not isinstance(row.get("timeout_ms"), int) or isinstance(row.get("timeout_ms"), bool) or row["timeout_ms"] < 1:
        errors.append("scenario has no positive timeout")

    execution = row.get("execution")
    if not isinstance(execution, dict):
        errors.append("scenario is missing supervisor execution evidence")
    else:
        if execution.get("kind") != "scenario":
            errors.append("scenario was not emitted by the mesh-qualify supervisor")
        if execution.get("timed_out") is not False:
            errors.append("scenario timed out or timeout evidence is missing")
        if execution.get("process_started") is not True or execution.get("process_exited") is not True:
            errors.append("scenario child did not start and exit cleanly")
        if execution.get("child_exit_status") != 0 or execution.get("process_status_matches") is not True:
            errors.append("scenario child process status did not match a successful result")
        if execution.get("expected_verdict") != "passed" or execution.get("observed") is not True:
            errors.append("scenario supervisor did not observe the required pass")
        if execution.get("temporary_directory_removed") is not True:
            errors.append("scenario supervisor temporary directory was not removed")

    cleanup = row.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("teardown_completed") is not True or cleanup.get("scratch_removed") is not True:
        errors.append("scenario teardown or scratch cleanup did not complete")
    elif (
        not isinstance(cleanup.get("checks"), dict)
        or not cleanup["checks"]
        or any(value is not True for value in cleanup["checks"].values())
    ):
        errors.append("scenario has a failed or missing cleanup check")

    fixtures = row.get("fixtures")
    if not isinstance(fixtures, list):
        errors.append("scenario fixture evidence is missing")
    else:
        for fixture in fixtures:
            if not isinstance(fixture, dict):
                errors.append("scenario has malformed fixture evidence")
                break
            if fixture.get("required") is True and fixture.get("status") != "available":
                errors.append(f"required fixture {fixture.get('name', '<unnamed>')} was not available")
    evidence = row.get("evidence")
    if scenario == "redis-restart":
        errors.extend(redis_restart_errors(row))
    elif not isinstance(evidence, dict) or not evidence:
        errors.append("scenario-specific evidence is missing")
    return errors


def cargo_invocation_record(invocation, repository, resolved_cargo):
    started = time.monotonic()
    timed_out = False
    process_started = True
    stdout_bytes = b""
    stderr_bytes = b""
    try:
        if resolved_cargo is None:
            raise OSError("cargo was not found on PATH")
        command = [resolved_cargo, *invocation["argv"][1:]]
        process = subprocess.Popen(
            command,
            cwd=repository,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=(os.name == "posix"),
        )
        try:
            stdout_bytes, stderr_bytes = process.communicate(
                timeout=invocation["timeout_ms"] / 1000
            )
        except subprocess.TimeoutExpired as error:
            timed_out = True
            stdout_bytes = error.stdout or b""
            stderr_bytes = error.stderr or b""
            final_stdout, final_stderr = terminate_process_tree(process)
            stdout_bytes = final_stdout or stdout_bytes
            stderr_bytes = final_stderr or stderr_bytes
            returncode = process.returncode
        else:
            returncode = process.returncode
    except OSError as error:
        process_started = False
        returncode = None
        stderr_bytes = str(error).encode()
    duration_ms = int((time.monotonic() - started) * 1000)
    stdout = stdout_bytes.decode("utf-8", errors="replace")
    observed_lines = []
    observed_tests = []
    summaries = []
    malformed_test_lines = []
    for line in stdout.splitlines():
        stripped = line.strip()
        summary_match = TEST_SUMMARY.match(stripped)
        if summary_match:
            summaries.append(line)
        elif stripped.startswith("test "):
            match = TEST_LINE.fullmatch(stripped)
            if match:
                observed_lines.append(line)
                observed_tests.append({"name": match.group(1), "result": match.group(2)})
            else:
                malformed_test_lines.append(line)
    expected_tests = [{"name": invocation["test_name"], "result": "ok"}]
    summary_matches = [TEST_SUMMARY.match(line.strip()) for line in summaries]
    summary_passed = (
        len(summaries) == 1
        and summary_matches[0].groups()[:4] == ("ok", "1", "0", "0")
    )
    passed = (
        not timed_out
        and returncode == 0
        and observed_tests == expected_tests
        and not malformed_test_lines
        and summary_passed
    )
    source = {
        "test_name": invocation["test_name"],
        "planned_command": invocation["argv"],
        "command": (
            [resolved_cargo, *invocation["argv"][1:]]
            if resolved_cargo
            else invocation["argv"]
        ),
        "ignored_opt_in": "--ignored" in invocation["argv"],
        "timeout_ms": invocation["timeout_ms"],
        "timed_out": timed_out,
        "process_started": process_started,
        "process_exited": returncode is not None,
        "exit_status": returncode,
        "duration_ms": duration_ms,
        "stdout_base64": base64.b64encode(stdout_bytes).decode("ascii"),
        "stderr_base64": base64.b64encode(stderr_bytes).decode("ascii"),
        "stdout_sha256": sha256(stdout_bytes),
        "stderr_sha256": sha256(stderr_bytes),
        "observed_test_lines": observed_lines,
        "observed_tests": observed_tests,
        "test_summary_lines": summaries,
        "malformed_test_lines": malformed_test_lines,
        "status": "passed" if passed else "failed",
    }
    errors = []
    if timed_out:
        errors.append("Cargo test timed out")
    if returncode != 0:
        errors.append(f"Cargo test exited with status {returncode}")
    if observed_tests != expected_tests:
        errors.append("Cargo output did not contain exactly the expected passing test")
    if malformed_test_lines:
        errors.append("Cargo output contained malformed or extra test lines")
    if not summary_passed:
        errors.append("Cargo output did not contain one passing test summary")
    source["failure"] = "; ".join(errors) if errors else None
    return source


def cargo_test_record(case, repository, candidate, previous, profile_features):
    started = time.monotonic()
    resolved_cargo = shutil.which("cargo")
    invocations = case.get("test_invocations")
    if invocations is None:
        invocations = [
            {
                "argv": case["argv"],
                "test_name": case["test_name"],
                "timeout_ms": case["timeout_ms"],
            }
        ]
    invocation_records = [
        cargo_invocation_record(invocation, repository, resolved_cargo)
        for invocation in invocations
    ]
    duration_ms = int((time.monotonic() - started) * 1000)
    passed = bool(invocation_records) and all(
        invocation["status"] == "passed" for invocation in invocation_records
    )
    stdout_bytes = b"".join(
        base64.b64decode(invocation["stdout_base64"])
        for invocation in invocation_records
    )
    stderr_bytes = b"".join(
        base64.b64decode(invocation["stderr_base64"])
        for invocation in invocation_records
    )
    source = {
        "kind": "cargo-test",
        "cargo_features": case["cargo_features"],
        "timed_out": any(invocation["timed_out"] for invocation in invocation_records),
        "process_started": all(invocation["process_started"] for invocation in invocation_records),
        "process_exited": all(invocation["process_exited"] for invocation in invocation_records),
        "duration_ms": duration_ms,
        "stdout_sha256": sha256(stdout_bytes),
        "stderr_sha256": sha256(stderr_bytes),
        "observed_test_lines": [
            line
            for invocation in invocation_records
            for line in invocation["observed_test_lines"]
        ],
        "observed_tests": [
            observed
            for invocation in invocation_records
            for observed in invocation["observed_tests"]
        ],
        "test_summary_lines": [
            line
            for invocation in invocation_records
            for line in invocation["test_summary_lines"]
        ],
        "test_invocations": invocation_records,
    }
    if len(invocation_records) == 1:
        invocation = invocation_records[0]
        source.update(
            {
                "planned_command": invocation["planned_command"],
                "command": invocation["command"],
                "test_name": invocation["test_name"],
                "timeout_ms": invocation["timeout_ms"],
                "exit_status": invocation["exit_status"],
            }
        )
    else:
        source.update(
            {
                "planned_command": [
                    invocation["planned_command"] for invocation in invocation_records
                ],
                "command": [invocation["command"] for invocation in invocation_records],
                "test_names": [
                    invocation["test_name"] for invocation in invocation_records
                ],
                "exit_statuses": [
                    invocation["exit_status"] for invocation in invocation_records
                ],
            }
        )
    errors = [
        f"{invocation['test_name']}: {invocation['failure']}"
        for invocation in invocation_records
        if invocation["failure"]
    ]
    if case["case_id"] == "issue-372-opt-in-catalog":
        try:
            data = read_regular(case["mixed_version_path"], "mixed relay report")
            report = json_loads(data, "mixed relay report")
            MIXED_RELAY.validate_report(report, candidate, previous)
            source["mixed_version_report"] = report
            source["mixed_version_sha256"] = sha256(data)
        except (KeyError, ValueError) as error:
            passed = False
            errors.append(f"mixed relay validation failed: {error}")
    return {
        "case_id": case["case_id"],
        "candidate_commit": candidate,
        "previous_commit": previous,
        "feature_set": profile_features,
        "coverage": CASE_COVERAGE[case["case_id"]],
        "status": "passed" if passed else "failed",
        "failure": None if passed else "; ".join(errors),
        "source_kind": "cargo-test",
        "source_record": source,
    }


def terminate_process_tree(process):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
    except ProcessLookupError:
        pass
    try:
        stdout, stderr = process.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            if os.name == "posix":
                os.killpg(process.pid, signal.SIGKILL)
            else:
                process.kill()
        except ProcessLookupError:
            pass
        stdout, stderr = process.communicate()
    return stdout, stderr


def compatibility_case_errors(case, name, previous, candidate):
    errors = []
    expected_client, expected_server = COMPAT_DIRECTIONS[name]
    identities = {"previous": previous, "candidate": candidate}
    if case.get("client_revision") != identities[expected_client]:
        errors.append("wrong client peer revision")
    if case.get("server_revision") != identities[expected_server]:
        errors.append("wrong server peer revision")
    if case.get("verdict") == "skipped":
        errors.append("compatibility case was skipped")
    elif case.get("verdict") != "passed":
        errors.append("compatibility case failed")
    result = case.get("result")
    if not isinstance(result, dict):
        errors.append("compatibility case has no result")
        return errors
    if result.get("timed_out") is not False:
        errors.append("compatibility case timed out or timeout evidence is missing")
    allowed = name != "candidate-only-carrier-refused-by-baseline"
    if result.get("ok") is not allowed:
        errors.append("compatibility case observed the wrong wire outcome")
    expected_exit = 0 if allowed else None
    if allowed and (
        not isinstance(result.get("process_exit_status"), int)
        or isinstance(result.get("process_exit_status"), bool)
        or result.get("process_exit_status") != expected_exit
    ):
        errors.append("successful compatibility call exited unsuccessfully")
    if not allowed and (
        not isinstance(result.get("process_exit_status"), int)
        or isinstance(result.get("process_exit_status"), bool)
        or result["process_exit_status"] == 0
    ):
        errors.append("incompatible peer was not refused by the client")
    if name in COMPAT_EXACT_CASES and result.get("exact") is not True:
        errors.append("compatibility payload did not match byte for byte")
    if name in COMPAT_TEXT_CASES and result.get("body_text") != COMPAT_TEXT_CASES[name]:
        errors.append("compatibility operation count did not match")
    if name == "candidate-only-carrier-refused-by-baseline":
        if result.get("timed_out") is not False:
            errors.append("incompatible-peer control timed out")
        elapsed_ms = result.get("elapsed_ms")
        deadline_ms = (case.get("client_limits") or {}).get("handshake_timeout_ms")
        if (
            not isinstance(elapsed_ms, (int, float))
            or isinstance(elapsed_ms, bool)
            or not isinstance(deadline_ms, (int, float))
            or elapsed_ms >= deadline_ms
        ):
            errors.append("incompatible-peer refusal was not observed before its deadline")
        if case.get("mutation_count_before") != "0" or case.get("mutation_count_after") != "0":
            errors.append("incompatible-peer refusal dispatched the mutation")
    return errors


def check_compatibility_report(report, candidate, previous, profile_features):
    errors = []
    if report.get("schema_version") != 1 or report.get("scenario") != "peer-wire-compatibility":
        errors.append("wrong shared compatibility schema or scenario")
    if report.get("revision") != candidate:
        errors.append("stale compatibility report candidate revision")
    if optional_features(report.get("features"), "compatibility report features") != profile_features:
        errors.append("compatibility report has the wrong candidate feature set")
    if (
        report.get("verdict") != "passed"
        or not isinstance(report.get("failure_count"), int)
        or isinstance(report.get("failure_count"), bool)
        or report.get("failure_count") != 0
    ):
        errors.append("compatibility qualification did not pass")
    load = report.get("load")
    if (
        not isinstance(load, dict)
        or any(
            isinstance(load.get(key), bool) or not isinstance(load.get(key), int)
            for key in ("offered", "completed")
        )
        or load.get("offered", 0) < 1
        or load.get("completed") != load.get("offered")
        or not isinstance(report.get("success_count"), int)
        or isinstance(report.get("success_count"), bool)
        or report.get("success_count") != load.get("completed")
    ):
        errors.append("compatibility case counts do not agree")
    execution = report.get("execution")
    if not isinstance(execution, dict) or any(
        differs(execution.get(key), expected)
        for key, expected in (
            ("kind", "compatibility_supervisor"),
            ("timed_out", False),
            ("process_started", True),
            ("process_exited", True),
            ("expected_verdict", "passed"),
            ("observed", True),
            ("temporary_directory_removed", True),
        )
    ):
        errors.append("compatibility supervisor evidence is incomplete or failed")
    cleanup = report.get("cleanup")
    if not isinstance(cleanup, dict) or cleanup.get("teardown_completed") is not True or cleanup.get("scratch_removed") is not True:
        errors.append("compatibility teardown did not complete")
    elif not isinstance(cleanup.get("checks"), dict) or not cleanup["checks"] or any(
        value is not True for value in cleanup["checks"].values()
    ):
        errors.append("compatibility cleanup has a failed or missing check")

    fixtures = report.get("fixtures")
    if not isinstance(fixtures, list):
        errors.append("compatibility fixture evidence is missing")
    else:
        fixture_names = [
            fixture.get("name")
            for fixture in fixtures
            if isinstance(fixture, dict) and isinstance(fixture.get("name"), str)
        ]
        fixture_by_name = {
            fixture.get("name"): fixture
            for fixture in fixtures
            if isinstance(fixture, dict) and isinstance(fixture.get("name"), str)
        }
        if len(fixture_names) != len(set(fixture_names)):
            errors.append("compatibility report duplicates fixture identities")
        required_fixtures = {
            "baseline_peer_compat_fixture",
            "candidate_peer_compat_fixture",
            "loopback_tcp_udp",
            "synthetic_mtls_pki",
        }
        if required_fixtures - set(fixture_by_name):
            errors.append("compatibility report is missing a required fixture")
        for name in required_fixtures.intersection(fixture_by_name):
            fixture = fixture_by_name[name]
            if fixture.get("required") is not True or fixture.get("status") != "available":
                errors.append(f"compatibility fixture {name} was not available")

    compatibility = report.get("compatibility")
    if not isinstance(compatibility, dict):
        errors.append("compatibility matrix is missing")
        return errors, [], "failed"
    if compatibility.get("application_scope") != "authenticated peer transport only":
        errors.append("compatibility report does not identify the authenticated peer transport scope")
    baseline = compatibility.get("baseline")
    candidate_peer = compatibility.get("candidate")
    if not isinstance(baseline, dict) or not isinstance(candidate_peer, dict):
        errors.append("compatibility peers are missing")
    else:
        if baseline.get("revision") != previous or candidate_peer.get("revision") != candidate:
            errors.append("compatibility report tested the wrong peer revisions")
        for label, identity in (("previous", baseline), ("candidate", candidate_peer)):
            try:
                peer_features = optional_features(identity.get("features"), f"{label} peer features")
            except GateError as error:
                errors.append(str(error))
                peer_features = None
            if peer_features != profile_features:
                errors.append(f"{label} peer has the wrong feature set")
            if not isinstance(identity.get("sha256"), str) or not re.fullmatch(r"[0-9a-f]{64}", identity["sha256"]):
                errors.append(f"{label} peer is missing its executable digest")
        if baseline.get("sha256") == candidate_peer.get("sha256"):
            errors.append("candidate and previous peer executables are byte-identical")

    raw_cases = compatibility.get("cases")
    if not isinstance(raw_cases, list):
        errors.append("compatibility cases are missing")
        raw_cases = []
    by_name = {}
    duplicate_names = set()
    for item in raw_cases:
        if not isinstance(item, dict) or not isinstance(item.get("name"), str):
            errors.append("compatibility report contains a malformed case")
            continue
        name = item["name"]
        if name in by_name:
            duplicate_names.add(name)
        else:
            by_name[name] = item
    if duplicate_names:
        errors.append(f"compatibility report duplicates cases: {', '.join(sorted(duplicate_names))}")
    missing = REQUIRED_COMPAT_CASES - set(by_name)
    if missing:
        errors.append(f"compatibility report is missing cases: {', '.join(sorted(missing))}")
    unexpected = set(by_name) - REQUIRED_COMPAT_CASES
    if unexpected:
        errors.append(f"compatibility report has unknown cases: {', '.join(sorted(unexpected))}")

    resource = compatibility.get("resource_evidence")
    if not isinstance(resource, dict) or any(
        resource.get(key) is not True
        for key in ("all_loopback_ports_reusable", "all_server_stops_completed")
    ):
        errors.append("compatibility process or port cleanup evidence is incomplete")
    if (
        not isinstance(resource, dict)
        or not isinstance(resource.get("endpoint_processes_started"), int)
        or not isinstance(resource.get("endpoint_processes_reaped"), int)
        or resource.get("endpoint_processes_started") != resource.get("endpoint_processes_reaped")
    ):
        errors.append("compatibility endpoint process counts do not balance")

    rows = []
    for name in sorted(COMPAT_CASE_COVERAGE):
        item = by_name.get(name)
        case_errors = ["required compatibility result is missing"] if item is None else compatibility_case_errors(
            item, name, previous, candidate
        )
        if name in duplicate_names:
            case_errors.append("duplicate compatibility result")
        if case_errors:
            errors.append(f"compatibility case {name}: {'; '.join(case_errors)}")
        rows.append(
            {
                "case_id": f"compat:{name}",
                "candidate_commit": candidate,
                "previous_commit": previous,
                "feature_set": profile_features,
                "coverage": COMPAT_CASE_COVERAGE[name],
                "status": "passed" if not case_errors else "failed",
                "failure": None if not case_errors else "; ".join(case_errors),
                "source_kind": "mesh-compat-qualify",
                "source_peer_digests": {
                    "previous": (baseline or {}).get("sha256") if isinstance(baseline, dict) else None,
                    "candidate": (candidate_peer or {}).get("sha256") if isinstance(candidate_peer, dict) else None,
                },
                "source_record": item,
            }
        )
    incompatible_row = next(
        row
        for row in rows
        if row["case_id"] == "compat:candidate-only-carrier-refused-by-baseline"
    )
    return errors, rows, "rejected" if incompatible_row["status"] == "passed" else "failed"


def validate_inventory(required_ids, observed_ids):
    if len(observed_ids) != len(set(observed_ids)):
        fail("duplicate integration result case_id")
    missing = set(required_ids) - set(observed_ids)
    extra = set(observed_ids) - set(required_ids)
    if missing:
        fail(f"missing required case: {sorted(missing)[0]}")
    if extra:
        fail(f"unexpected case: {sorted(extra)[0]}")


def missing_result_control(required_ids):
    removed = sorted(required_ids)[0]
    mutated = [case_id for case_id in sorted(required_ids) if case_id != removed]
    try:
        validate_inventory(required_ids, mutated)
    except GateError as error:
        return {
            "case_id": "control:missing-result",
            "removed_case_id": removed,
            "expected": "rejected",
            "observed": "rejected",
            "diagnostic": str(error),
            "status": "rejected",
        }
    return {
        "case_id": "control:missing-result",
        "removed_case_id": removed,
        "expected": "rejected",
        "observed": "passed",
        "diagnostic": "missing result was accepted",
        "status": "failed",
    }


def failed_row(case_id, candidate, previous, feature_set, coverage, source_kind, message, source_record=None):
    return {
        "case_id": case_id,
        "candidate_commit": candidate,
        "previous_commit": previous,
        "feature_set": feature_set,
        "coverage": coverage,
        "status": "failed",
        "failure": message,
        "source_kind": source_kind,
        "source_record": source_record,
    }


def collect_case_row(case, candidate, previous, profile_features, artifact_cache, used_sources):
    case_id = case["case_id"]
    coverage = CASE_COVERAGE[case_id]
    if case["kind"] == "cargo-test":
        row = cargo_test_record(case, artifact_cache["repository"], candidate, previous, profile_features)
        if case.get("feature_set") != profile_features:
            row["status"] = "failed"
            row["failure"] = "Cargo case is bound to the wrong candidate feature set"
        return row

    path = case["report_path"]
    try:
        if path not in artifact_cache["qualification_reports"]:
            data, records = read_jsonl(path, "mesh qualification report")
            artifact_cache["qualification_reports"][path] = {
                "data": data,
                "digest": sha256(data),
                "records": records,
                "name": path.name,
            }
        artifact = artifact_cache["qualification_reports"][path]
        matches = [
            (line_number, row)
            for line_number, row in artifact["records"]
            if row.get("scenario") == case["scenario"]
        ]
        if len(matches) != 1:
            if len(matches) > 1:
                message = f"duplicate results for scenario {case['scenario']}"
            else:
                message = f"missing result for scenario {case['scenario']}"
            return failed_row(case_id, candidate, previous, profile_features, coverage, "mesh-qualify", message)
        line_number, source_record = matches[0]
        source_key = (artifact["digest"], line_number)
        if source_key in used_sources:
            return failed_row(
                case_id,
                candidate,
                previous,
                profile_features,
                coverage,
                "mesh-qualify",
                "one raw qualification result was assigned to more than one required case",
                source_record,
            )
        used_sources.add(source_key)
        errors = validate_qualification_record(
            source_record,
            case["scenario"],
            candidate,
            case["scenario_features"],
            case_id,
        )
        if case["scenario"] == "redis-restart" and not errors:
            for side in ("before", "after"):
                run = ("redis-run", source_record["environment"][f"observation.redis_run_id_{side}"])
                if run in used_sources:
                    errors.append("one Redis process was reused across two restart cases")
                used_sources.add(run)
        if case_id in PLAN_REGISTRY.FIXTURES.CASE_SPECS:
            errors.extend(PLAN_REGISTRY.FIXTURES.case_evidence_errors(source_record, case_id, candidate))
            if not errors:
                run = ("fixture-run", source_record["evidence"]["run_id"])
                if run in used_sources:
                    errors.append("one fixture execution was reused across two integration cases")
                used_sources.add(run)
        return {
            "case_id": case_id,
            "candidate_commit": candidate,
            "previous_commit": previous,
            "feature_set": profile_features,
            "coverage": coverage,
            "status": "passed" if not errors else "failed",
            "failure": None if not errors else "; ".join(errors),
            "source_kind": "mesh-qualify",
            "source_file": artifact["name"],
            "source_report_sha256": artifact["digest"],
            "source_line": line_number,
            "source_record": source_record,
        }
    except (GateError, OSError, UnicodeDecodeError) as error:
        return failed_row(case_id, candidate, previous, profile_features, coverage, "mesh-qualify", str(error))


def check_compat_artifact(path, candidate, previous, feature_set, cache):
    try:
        data, rows = read_jsonl(path, "mesh compatibility report")
        if len(rows) != 1:
            fail("mesh compatibility report must contain exactly one schema record")
        report = rows[0][1]
        errors, compat_rows, incompatible = check_compatibility_report(
            report, candidate, previous, feature_set
        )
        artifact = {
            "kind": "mesh-compat-qualify-jsonl",
            "file": path.name,
            "sha256": sha256(data),
            "record": report,
        }
        for row in compat_rows:
            row["source_file"] = path.name
            row["source_report_sha256"] = artifact["sha256"]
            row["source_line"] = rows[0][0]
        return compat_rows, errors, incompatible, artifact
    except (GateError, OSError, UnicodeDecodeError) as error:
        rows = [
            failed_row(
                f"compat:{name}",
                candidate,
                previous,
                feature_set,
                COMPAT_CASE_COVERAGE[name],
                "mesh-compat-qualify",
                str(error),
            )
            for name in sorted(REQUIRED_COMPAT_CASES)
        ]
        return rows, [str(error)], "failed", None


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def build_artifacts(
    *,
    candidate,
    previous,
    feature_set,
    plan_data,
    plan_file,
    cases,
    compatibility_rows,
    compatibility_errors,
    incompatible_control,
    compatibility_artifact,
):
    rows = sorted(cases + compatibility_rows, key=lambda row: row.get("case_id", ""))
    expected_ids = sorted(REQUIRED_CASE_IDS)
    observed_ids = [row.get("case_id") for row in rows]
    inventory_errors = []
    try:
        validate_inventory(expected_ids, observed_ids)
    except GateError as error:
        inventory_errors.append(str(error))
    missing_control = missing_result_control(expected_ids)
    row_ids = [row.get("case_id") for row in rows]
    duplicate_ids = len(row_ids) != len(set(row_ids))
    coverage = {}
    for area in sorted(REQUIRED_COVERAGE):
        relevant = [row for row in rows if row.get("coverage") == area]
        coverage[area] = (
            "passed"
            if relevant and all(row.get("status") == "passed" for row in relevant)
            else "failed"
        )
    raw_bytes = b"".join(canonical_json(row) for row in rows)
    source_artifacts = [
        {
            "kind": "integration-plan",
            "file": plan_file.name,
            "sha256": sha256(plan_data),
        }
    ]
    if compatibility_artifact:
        source_artifacts.append(compatibility_artifact)
    source_artifacts.extend(
        {
            "kind": "mesh-qualify-jsonl",
            "file": artifact_file,
            "sha256": artifact_digest,
        }
        for artifact_file, artifact_digest in sorted(
            {
                (row.get("source_file"), row.get("source_report_sha256"))
                for row in cases
                if row.get("source_file") and row.get("source_report_sha256")
            }
        )
    )
    errors = [
        *inventory_errors,
        *compatibility_errors,
        *[row["failure"] for row in rows if row.get("failure")],
    ]
    passed = (
        not errors
        and not duplicate_ids
        and all(value == "passed" for value in coverage.values())
        and incompatible_control == "rejected"
        and missing_control["status"] == "rejected"
    )
    report = {
        "schema": 1,
        "gate": "mesh-integration",
        "status": "passed" if passed else "failed",
        "candidate_commit": candidate,
        "previous_commit": previous,
        "feature_set": feature_set,
        "tested_peer_commits": [candidate, previous],
        "coverage": coverage,
        "required_cases": expected_ids,
        "negative_controls": {
            "incompatible_peer": incompatible_control,
            "missing_result": missing_control["status"],
        },
        "negative_control_evidence": {
            "incompatible_peer": next(
                (
                    row.get("source_record")
                    for row in compatibility_rows
                    if row.get("case_id") == "compat:candidate-only-carrier-refused-by-baseline"
                ),
                None,
            ),
            "missing_result": missing_control,
        },
        "source_artifacts": source_artifacts,
        "raw_results_sha256": sha256(raw_bytes),
        "raw_result_count": len(rows),
        "errors": errors,
    }
    return canonical_json(report), raw_bytes, report


def atomic_write(path, data):
    path = Path(path)
    if path.is_symlink():
        fail(f"output path is a symbolic link: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        temporary.write_bytes(data)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--candidate", required=True, help="full candidate source commit")
    parser.add_argument("--previous-commit", required=True, help="full previous supported peer commit")
    parser.add_argument("--feature", action="append", required=True, dest="features")
    parser.add_argument("--plan", type=Path, required=True, help="strict integration case plan JSON")
    parser.add_argument("--compat-report", type=Path, required=True,
                        help="one JSONL record emitted by mesh-compat-qualify.py")
    parser.add_argument("--output-dir", type=Path, required=True,
                        help="directory for integration.json and integration.jsonl")
    args = parser.parse_args(argv)
    try:
        candidate = validate_commit(args.candidate, "candidate")
        previous = validate_commit(args.previous_commit, "previous peer")
        if candidate == previous:
            fail("candidate and previous peer commits must be distinct")
        profile_features = features(args.features, "candidate feature set")
        repository = validate_repository(args.repository, candidate, previous)
        if args.plan.is_symlink():
            fail("integration plan must not be a symbolic link")
        if args.compat_report.is_symlink():
            fail("compatibility report must not be a symbolic link")
        if args.output_dir.is_symlink():
            fail("integration output directory must not be a symbolic link")
        plan_path_value = args.plan.resolve()
        plan_data = read_regular(plan_path_value, "integration plan")
        plan = json_loads(plan_data, "integration plan")
        cases = validate_plan(plan, plan_path_value, profile_features)
        artifact_cache = {"repository": repository, "qualification_reports": {}}
        used_sources = set()
        case_rows = [
            collect_case_row(case, candidate, previous, profile_features, artifact_cache, used_sources)
            for case in cases
        ]
        compat_rows, compat_errors, incompatible_control, compat_artifact = check_compat_artifact(
            args.compat_report.resolve(), candidate, previous, profile_features, artifact_cache
        )
        validate_repository(repository, candidate, previous)
        report_data, raw_data, report = build_artifacts(
            candidate=candidate,
            previous=previous,
            feature_set=profile_features,
            plan_data=plan_data,
            plan_file=plan_path_value,
            cases=case_rows,
            compatibility_rows=compat_rows,
            compatibility_errors=compat_errors,
            incompatible_control=incompatible_control,
            compatibility_artifact=compat_artifact,
        )
        output_dir = args.output_dir.resolve()
        if output_dir == repository or repository in output_dir.parents:
            fail("integration evidence output must be outside the candidate checkout")
        atomic_write(output_dir / "integration.jsonl", raw_data)
        atomic_write(output_dir / "integration.json", report_data)
    except (GateError, OSError, TypeError, ValueError) as error:
        print(f"mesh integration gate failed before report generation: {error}", file=sys.stderr)
        return 2
    print(
        f"mesh integration gate {report['status']} for {candidate} "
        f"against {previous} ({len(report['required_cases'])} required cases)"
    )
    if report["status"] != "passed":
        for error in report["errors"]:
            print(f"  - {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
