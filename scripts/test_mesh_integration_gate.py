#!/usr/bin/env python3
"""Self-contained fixture tests for the #373 integration gate."""

import copy
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("mesh-integration-gate.py")
SPEC = importlib.util.spec_from_file_location("mesh_integration_gate", SCRIPT)
gate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gate)

CANDIDATE = "1" * 40
PREVIOUS = "2" * 40
PROFILE_FEATURES = ["peer-compat-fixture"]


def qualification_record(scenario="case", *, revision=CANDIDATE, features=None):
    return {
        "schema_version": 1,
        "scenario": scenario,
        "seed": 741,
        "revision": revision,
        "toolchain": "rustc 1.100.1",
        "features": [] if features is None else features,
        "environment": {"os": "fixture", "arch": "fixture"},
        "evidence": {"observed_checks": "4"},
        "fixtures": [],
        "load": {"offered": 4, "completed": 4, "concurrency": 1, "duration_ms": 2},
        "units": "operations",
        "timeout_ms": 1000,
        "success_count": 4,
        "failure_count": 0,
        "verdict": "passed",
        "failure": None,
        "phases_ms": {"setup": 0, "run": 1, "check": 1, "teardown": 0},
        "cleanup": {
            "teardown_completed": True,
            "scratch_removed": True,
            "checks": {"scenario_scratch_removed": True, "temporary_directory_removed": True},
        },
        "execution": {
            "kind": "scenario",
            "timed_out": False,
            "process_started": True,
            "process_exited": True,
            "child_exit_status": 0,
            "expected_verdict": "passed",
            "observed": True,
            "process_status_matches": True,
            "temporary_directory_removed": True,
        },
    }


def compatibility_case(name, candidate=CANDIDATE, previous=PREVIOUS):
    client_role, server_role = gate.COMPAT_DIRECTIONS[name]
    allowed = name != "candidate-only-carrier-refused-by-baseline"
    result = {
        "ok": allowed,
        "process_exit_status": 0 if allowed else 1,
        "timed_out": False,
    }
    if name in gate.COMPAT_EXACT_CASES:
        result["exact"] = True
    if name in gate.COMPAT_TEXT_CASES:
        result["body_text"] = gate.COMPAT_TEXT_CASES[name]
    row = {
        "name": name,
        "client_revision": candidate if client_role == "candidate" else previous,
        "server_revision": candidate if server_role == "candidate" else previous,
        "client_limits": {"handshake_timeout_ms": 5000},
        "result": result,
        "verdict": "passed",
        "failure": None,
    }
    if name == "candidate-only-carrier-refused-by-baseline":
        result["elapsed_ms"] = 3
        row["mutation_count_before"] = "0"
        row["mutation_count_after"] = "0"
    return row


def compatibility_report(candidate=CANDIDATE, previous=PREVIOUS, feature_set=PROFILE_FEATURES):
    return {
        "schema_version": 1,
        "scenario": "peer-wire-compatibility",
        "revision": candidate,
        "features": feature_set.copy(),
        "verdict": "passed",
        "success_count": len(gate.COMPAT_CASE_COVERAGE),
        "failure_count": 0,
        "load": {
            "offered": len(gate.COMPAT_CASE_COVERAGE),
            "completed": len(gate.COMPAT_CASE_COVERAGE),
            "concurrency": 8,
            "duration_ms": 7,
        },
        "execution": {
            "kind": "compatibility_supervisor",
            "timed_out": False,
            "process_started": True,
            "process_exited": True,
            "expected_verdict": "passed",
            "observed": True,
            "temporary_directory_removed": True,
        },
        "cleanup": {
            "teardown_completed": True,
            "scratch_removed": True,
            "checks": {
                "fixture_processes_reaped": True,
                "fixture_stops_completed": True,
                "loopback_ports_reusable": True,
                "temporary_directory_removed": True,
                "pki_and_payload_removed": True,
            },
        },
        "fixtures": [
            {"name": name, "required": True, "status": "available", "reason": None}
            for name in (
                "baseline_peer_compat_fixture",
                "candidate_peer_compat_fixture",
                "loopback_tcp_udp",
                "synthetic_mtls_pki",
            )
        ],
        "compatibility": {
            "baseline": {"revision": previous, "features": feature_set.copy(), "sha256": "a" * 64},
            "candidate": {"revision": candidate, "features": feature_set.copy(), "sha256": "b" * 64},
            "cases": [compatibility_case(name, candidate, previous) for name in sorted(gate.COMPAT_CASE_COVERAGE)],
            "application_scope": "authenticated peer transport only",
            "resource_evidence": {
                "endpoint_processes_started": 8,
                "endpoint_processes_reaped": 8,
                "all_loopback_ports_reusable": True,
                "all_server_stops_completed": True,
            },
        },
    }


def passing_case_rows():
    return [
        {
            "case_id": case_id,
            "candidate_commit": CANDIDATE,
            "previous_commit": PREVIOUS,
            "feature_set": PROFILE_FEATURES.copy(),
            "coverage": coverage,
            "status": "passed",
            "source_kind": "fixture",
            "source_record": {"observed": True},
        }
        for case_id, coverage in sorted(gate.CASE_COVERAGE.items())
    ]


def restart_record(case_id, revision=CANDIDATE):
    row = qualification_record("redis-restart", revision=revision, features=["redis"])
    row["evidence"] = {}
    row["load"].update(offered=23, completed=23, concurrency=3)
    row["success_count"] = 23
    row["fixtures"] = [
        {"name": name, "required": True, "status": "available"}
        for name in ("redis_server", "loopback_tcp", "scenario_process_group")
    ]
    row["cleanup"]["checks"].update(
        primary_process_reaped=True, control_process_reaped=True,
        primary_port_reusable=True, control_port_reusable=True,
        late_publish_task_joined=True, late_reply_proxy_joined=True,
    )
    facts = {
        "redis_pid_before": "12", "redis_pid_after": "13",
        "redis_run_id_before": gate.sha256((case_id + "-before").encode())[:40],
        "redis_run_id_after": gate.sha256((case_id + "-after").encode())[:40],
        "redis_run_id_changed": "true",
        "independent_reconnected_clients": "3",
        "published_result_expired_independently": "true",
        "original_lease_expired": "true",
        "late_pre_restart_response": "applied_after_successor_publication",
        "successor_publication_preserved": "true",
        "lost_history_control": "safe_stop_before_acquire_or_publish",
        "lost_history_control_mutations": "0",
        "lease_generation_before_restart": "1", "lease_generation_after_expiry": "2",
        "advertisement_generation_before_restart": "2",
        "advertisement_generation_after_replacement": "3",
        "restart_outage_ms": "25", "reconnect_recovery_latency_ms": "0",
    }
    for key in ("lease", "advertisement", "publication"):
        facts[f"{key}_ttl_before_restart_ms"] = "3000"
        facts[f"{key}_ttl_after_restart_ms"] = "2970"
    row["environment"].update({f"observation.{key}": v for key, v in facts.items()})
    return row


def mixed_report(candidate=CANDIDATE, previous=PREVIOUS):
    fixture = gate.load_adapter("test_mixed_relay_versions.py")
    acceptance, teardown = gate.MIXED_RELAY.acceptance_records(
        fixture.stdout_for(gate.MIXED_RELAY.EXPECTED_LANES)
    )
    return {
        "result": "passed",
        "pins": {
            "candidate": {"commit": candidate, "sha256": "1" * 64},
            "prior": {"commit": previous, "sha256": "2" * 64},
            "authority": {"sha256": "3" * 64},
            "harness": {"sha256": "4" * 64},
        },
        "acceptance": acceptance,
        "teardown": teardown,
    }


def complete_plan(plan_file):
    cases = []
    for case_id in sorted(gate.CASE_COVERAGE):
        if case_id in gate.CARGO_CASES:
            cases.append(
                gate.PLAN_REGISTRY.cargo_case(
                    case_id, gate.CARGO_CASES[case_id], PROFILE_FEATURES.copy()
                )
            )
        else:
            cases.append(
                {
                    "case_id": case_id,
                    "kind": "mesh-qualify",
                    "feature_set": PROFILE_FEATURES.copy(),
                    "scenario_features": gate.PLAN_REGISTRY.SCENARIO_CASES[case_id]["scenario_features"],
                    "report": f"{case_id}.jsonl",
                    "scenario": gate.PLAN_REGISTRY.SCENARIO_CASES[case_id]["scenario"],
                }
            )
    return {"schema": 1, "cases": cases}


class MeshIntegrationGateTests(unittest.TestCase):
    def test_no_other_scenario_or_cargo_source_can_replace_a_live_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan_file = Path(temporary) / "plan.json"
            plan = complete_plan(plan_file)
            cases = {case["case_id"]: case for case in plan["cases"]}
            first = cases["issue-348-coordination"]
            first["scenario"] = "complete-cache-stack"
            with self.assertRaisesRegex(gate.GateError, "fixed qualification scenario"):
                gate.validate_plan(plan, plan_file, PROFILE_FEATURES)
            first["scenario"] = "coordination-model"
            catalog = cases["issue-372-opt-in-catalog"]
            saved = catalog.pop("mixed_version_report")
            with self.assertRaisesRegex(gate.GateError, "mixed relay report"):
                gate.validate_plan(plan, plan_file, PROFILE_FEATURES)
            catalog["mixed_version_report"] = saved
            restart = catalog["test_invocations"][-1]["argv"]
            restart[restart.index("t3-connect")] = "public"
            with self.assertRaisesRegex(gate.GateError, "fixed test identity"):
                gate.validate_plan(plan, plan_file, PROFILE_FEATURES)

    def test_failed_teardown_or_unmatched_binaries_block_mixed_version_credit(self):
        report = mixed_report()
        gate.MIXED_RELAY.validate_report(report, CANDIDATE, PREVIOUS)
        for section, key, value in [
            ("teardown", "authority_reaped", False),
            ("acceptance", "admitted_receipts", 0),
            ("acceptance", "return_to_off_confirmed_for_every_relay", False),
            ("pins", "candidate", {"commit": CANDIDATE, "sha256": "2" * 64}),
            ("pins", "prior", {"commit": CANDIDATE, "sha256": "2" * 64}),
            ("pins", "harness", {"sha256": ""}),
        ]:
            changed = copy.deepcopy(report)
            changed[section][key] = value
            with self.subTest(section=section, key=key), self.assertRaises(ValueError):
                gate.MIXED_RELAY.validate_report(changed, CANDIDATE, PREVIOUS)

    def test_required_scope_maps_to_release_consumer_coverage(self):
        self.assertEqual(
            gate.REQUIRED_COVERAGE,
            {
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
            },
        )
        self.assertEqual(len(gate.CASE_COVERAGE), 18)
        self.assertEqual(len(gate.REQUIRED_COMPAT_CASES), 25)

    def test_mesh_qualify_schema_passes_only_for_exact_candidate_and_features(self):
        row = qualification_record("composed-cache", features=["redis"])
        self.assertEqual(
            gate.validate_qualification_record(row, "composed-cache", CANDIDATE, ["redis"], "issue-370-composed-cache"),
            [],
        )

    def test_mesh_qualify_rejects_stale_wrong_feature_skipped_timeout_and_failed_rows(self):
        base = qualification_record("case", features=["redis"])
        mutations = []
        stale = copy.deepcopy(base)
        stale["revision"] = PREVIOUS
        mutations.append(stale)
        wrong_feature = copy.deepcopy(base)
        wrong_feature["features"] = ["memory"]
        mutations.append(wrong_feature)
        skipped = copy.deepcopy(base)
        skipped["verdict"] = "skipped"
        mutations.append(skipped)
        timed_out = copy.deepcopy(base)
        timed_out["execution"]["timed_out"] = True
        mutations.append(timed_out)
        failed = copy.deepcopy(base)
        failed["verdict"] = "failed"
        failed["failure_count"] = 1
        mutations.append(failed)
        for row in mutations:
            with self.subTest(row=row):
                self.assertTrue(
                    gate.validate_qualification_record(row, "case", CANDIDATE, ["redis"], "case")
                )

    def test_restart_requires_real_identity_fence_ttl_and_control_observations(self):
        def errors(row):
            return gate.validate_qualification_record(
                row, "redis-restart", CANDIDATE, ["redis"], "issue-356-fault"
            )

        base = restart_record("issue-356-fault")
        self.assertEqual(errors(base), [])
        for key, value in (
            ("redis_pid_after", "12"),
            ("redis_run_id_before", base["environment"]["observation.redis_run_id_after"]),
            ("advertisement_ttl_after_restart_ms", "3001"),
            ("publication_ttl_after_restart_ms", "0"),
            ("lease_generation_after_expiry", "1"),
            ("lost_history_control_mutations", "1"),
            ("successor_publication_preserved", "false"),
            ("late_pre_restart_response", None),
            ("independent_reconnected_clients", True),
            ("restart_outage_ms", "-1"),
        ):
            with self.subTest(key=key):
                row = copy.deepcopy(base)
                row["evidence"] = {"unrelated": "cannot substitute for an observation"}
                row["environment"]["observation." + key] = value
                self.assertTrue(errors(row))
        for delete in (
            lambda row: row["cleanup"]["checks"].pop("late_publish_task_joined"),
            lambda row: row["fixtures"].pop(),
            lambda row: row["load"].pop("completed"),
        ):
            row = copy.deepcopy(base)
            delete(row)
            self.assertTrue(errors(row))

    def test_secondary_owner_case_cannot_reuse_redis_processes_with_a_new_seed(self):
        with tempfile.TemporaryDirectory() as directory:
            cache = {"qualification_reports": {}}
            sources = set()
            record = restart_record("issue-356-fault")
            for case_id in ("issue-356-fault", "ownership-fencing"):
                path = Path(directory) / f"{case_id}.jsonl"
                record["seed"] += 1
                path.write_text(json.dumps(record) + "\n")
                case = {
                    "case_id": case_id, "kind": "mesh-qualify",
                    "scenario": "redis-restart", "scenario_features": ["redis"],
                    "report_path": path,
                }
                result = gate.collect_case_row(
                    case, CANDIDATE, PREVIOUS, PROFILE_FEATURES, cache, sources
                )
                if case_id == "issue-356-fault":
                    self.assertEqual(result["status"], "passed")
                else:
                    self.assertEqual(result["status"], "failed")
                    self.assertIn("reused", result["failure"])

    def test_mesh_qualify_rejects_unavailable_fixture_or_cleanup_failure(self):
        row = qualification_record("case", features=[])
        row["fixtures"] = [{"name": "redis", "required": True, "status": "unavailable"}]
        self.assertTrue(gate.validate_qualification_record(row, "case", CANDIDATE, [], "case"))
        row = qualification_record("case", features=[])
        row["cleanup"]["checks"]["scenario_scratch_removed"] = False
        self.assertTrue(gate.validate_qualification_record(row, "case", CANDIDATE, [], "case"))

    def test_plan_requires_all_known_scopes_and_rejects_duplicate_or_missing_case(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan_file = Path(temporary) / "plan.json"
            plan = complete_plan(plan_file)
            validated = gate.validate_plan(plan, plan_file, PROFILE_FEATURES)
            self.assertEqual(len(validated), len(gate.CASE_COVERAGE))
            duplicate = copy.deepcopy(plan)
            duplicate["cases"].append(copy.deepcopy(duplicate["cases"][0]))
            with self.assertRaisesRegex(gate.GateError, "duplicate case_id"):
                gate.validate_plan(duplicate, plan_file, PROFILE_FEATURES)
            missing = copy.deepcopy(plan)
            missing["cases"].pop()
            with self.assertRaisesRegex(gate.GateError, "missing required cases"):
                gate.validate_plan(missing, plan_file, PROFILE_FEATURES)

    def test_plan_rejects_wrong_profile_and_cargo_feature_flags(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan_file = Path(temporary) / "plan.json"
            item = {
                "case_id": "issue-348-coordination",
                "kind": "mesh-qualify",
                "feature_set": ["other-profile"],
                "scenario_features": [],
                "report": "unused.jsonl",
                "scenario": "coordination-model",
            }
            with self.assertRaisesRegex(gate.GateError, "different candidate feature_set"):
                gate.validate_plan({"schema": 1, "cases": [item]}, plan_file, PROFILE_FEATURES)
        command = [
            "cargo",
            "test",
            "--locked",
            "--no-default-features",
            "--features",
            "memory",
            "-p",
            "mesh-cache",
            "--",
            "--exact",
            "cache::test",
        ]
        with self.assertRaisesRegex(gate.GateError, "feature flags do not match"):
            gate.validate_cargo_argv(command, ["redis"], "cache::test", "issue-348-coordination")

    def test_fixed_fault_plan_rejects_substitution_order_feature_source_and_ignored_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            plan_file = Path(temporary) / "plan.json"
            base = complete_plan(plan_file)

            mesh_substitution = copy.deepcopy(base)
            case = next(
                item for item in mesh_substitution["cases"]
                if item["case_id"] == "issue-357-fault"
            )
            case.clear()
            case.update(
                {
                    "case_id": "issue-357-fault",
                    "kind": "mesh-qualify",
                    "feature_set": PROFILE_FEATURES.copy(),
                    "scenario_features": [],
                    "report": "unused.jsonl",
                    "scenario": "redis-restart",
                }
            )
            with self.assertRaisesRegex(gate.GateError, "fixed Cargo test adapter"):
                gate.validate_plan(mesh_substitution, plan_file, PROFILE_FEATURES)

            reordered = copy.deepcopy(base)
            case = next(
                item for item in reordered["cases"]
                if item["case_id"] == "issue-360-fault"
            )
            case["test_invocations"].reverse()
            with self.assertRaisesRegex(gate.GateError, "ordered test identity"):
                gate.validate_plan(reordered, plan_file, PROFILE_FEATURES)

            substitutions = (
                ("issue-353-fault", 0, "origin_amplification_qualification_reports_redis_controls"),
                ("issue-357-fault", 0, "peer_process_child_entrypoint"),
                ("issue-360-fault", 1, "http3_large_reference_peer_disk_qualification"),
            )
            for case_id, invocation_index, replacement in substitutions:
                with self.subTest(case_id=case_id, replacement=replacement):
                    changed = copy.deepcopy(base)
                    case = next(
                        item for item in changed["cases"]
                        if item["case_id"] == case_id
                    )
                    if "test_invocations" in case:
                        case["test_invocations"][invocation_index]["test_name"] = replacement
                    else:
                        case["test_name"] = replacement
                    with self.assertRaisesRegex(gate.GateError, "ordered test identity"):
                        gate.validate_plan(changed, plan_file, PROFILE_FEATURES)

            altered_features = copy.deepcopy(base)
            case = next(
                item for item in altered_features["cases"]
                if item["case_id"] == "issue-353-fault"
            )
            case["cargo_features"] = ["coordination"]
            with self.assertRaisesRegex(gate.GateError, "fixed test registry"):
                gate.validate_plan(altered_features, plan_file, PROFILE_FEATURES)

            wrong_source = copy.deepcopy(base)
            case = next(
                item for item in wrong_source["cases"]
                if item["case_id"] == "issue-353-fault"
            )
            argv = case["test_invocations"][0]["argv"]
            argv[argv.index("--manifest-path") + 1] = "crates/mesh-cache/Cargo.toml"
            with self.assertRaisesRegex(gate.GateError, "fixed test identity, features, source"):
                gate.validate_plan(wrong_source, plan_file, PROFILE_FEATURES)

            unapproved_ignored = copy.deepcopy(base)
            case = next(
                item for item in unapproved_ignored["cases"]
                if item["case_id"] == "issue-360-fault"
            )
            argv = case["test_invocations"][0]["argv"]
            argv.insert(argv.index("--exact"), "--ignored")
            with self.assertRaisesRegex(gate.GateError, "fixed test identity, features, source"):
                gate.validate_plan(unapproved_ignored, plan_file, PROFILE_FEATURES)

            missing_required_ignored = copy.deepcopy(base)
            case = next(
                item for item in missing_required_ignored["cases"]
                if item["case_id"] == "issue-357-fault"
            )
            case["argv"].remove("--ignored")
            with self.assertRaisesRegex(gate.GateError, "fixed test identity, features, source"):
                gate.validate_plan(missing_required_ignored, plan_file, PROFILE_FEATURES)

    def test_cargo_adapter_runs_and_parses_one_exact_passing_test(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "cargo"
            executable.write_text(
                "#!/usr/bin/env python3\n"
                "print('test coordination::owner_fence ... ok')\n"
                "print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s')\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            case = {
                "case_id": "issue-348-coordination",
                "argv": [
                    "cargo",
                    "test",
                    "--locked",
                    "--no-default-features",
                    "--features",
                    "redis",
                    "-p",
                    "mesh-coordination",
                    "--",
                    "--exact",
                    "coordination::owner_fence",
                ],
                "test_name": "coordination::owner_fence",
                "cargo_features": ["redis"],
                "timeout_ms": 10000,
            }
            with patch.object(gate.shutil, "which", return_value=str(executable)):
                record = gate.cargo_test_record(case, Path(temporary), CANDIDATE, PREVIOUS, PROFILE_FEATURES)
            self.assertEqual(record["status"], "passed")
            self.assertEqual(record["source_record"]["observed_tests"], [
                {"name": "coordination::owner_fence", "result": "ok"}
            ])

    def test_cargo_adapter_rejects_an_ignored_test(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "cargo"
            executable.write_text(
                "#!/usr/bin/env python3\n"
                "print('test coordination::owner_fence ... ignored')\n"
                "print('test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s')\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            case = {
                "case_id": "issue-348-coordination",
                "argv": [
                    "cargo",
                    "test",
                    "--locked",
                    "--no-default-features",
                    "--features",
                    "redis",
                    "-p",
                    "mesh-coordination",
                    "--",
                    "--exact",
                    "coordination::owner_fence",
                ],
                "test_name": "coordination::owner_fence",
                "cargo_features": ["redis"],
                "timeout_ms": 10000,
            }
            with patch.object(gate.shutil, "which", return_value=str(executable)):
                record = gate.cargo_test_record(case, Path(temporary), CANDIDATE, PREVIOUS, PROFILE_FEATURES)
            self.assertEqual(record["status"], "failed")
            self.assertFalse(record["source_record"]["timed_out"])

    def test_cargo_adapter_observes_a_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            executable = Path(temporary) / "cargo"
            executable.write_text(
                "#!/usr/bin/env python3\n"
                "import time\n"
                "time.sleep(0.2)\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)
            case = {
                "case_id": "issue-348-coordination",
                "argv": [
                    "cargo",
                    "test",
                    "--locked",
                    "--no-default-features",
                    "--features",
                    "redis",
                    "-p",
                    "mesh-coordination",
                    "--",
                    "--exact",
                    "coordination::owner_fence",
                ],
                "test_name": "coordination::owner_fence",
                "cargo_features": ["redis"],
                "timeout_ms": 5,
            }
            with patch.object(gate.shutil, "which", return_value=str(executable)):
                record = gate.cargo_test_record(case, Path(temporary), CANDIDATE, PREVIOUS, PROFILE_FEATURES)
            self.assertEqual(record["status"], "failed")
            self.assertTrue(record["source_record"]["timed_out"])

    def test_ordered_cargo_pairs_run_every_exact_test_and_preserve_raw_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "cargo"
            run_log = root / "runs.txt"
            executable.write_text(
                "#!/usr/bin/env python3\n"
                "import os, sys\n"
                "args = sys.argv[1:]\n"
                "name = args[args.index('--exact') + 1]\n"
                "with open(os.environ['RUN_LOG'], 'a', encoding='utf-8') as output:\n"
                "    output.write(name + '\\n')\n"
                "print(f'test {name} ... ok')\n"
                "print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s')\n",
                encoding="utf-8",
            )
            executable.chmod(0o755)

            for case_id, expected_names in (
                (
                    "issue-353-fault",
                    [
                        "origin_amplification_qualification_reports_memory_controls",
                        "origin_amplification_qualification_reports_redis_controls",
                    ],
                ),
                (
                    "issue-360-fault",
                    [
                        "http2_cache_transfer_cancellation_qualification",
                        "http3_cache_transfer_cancellation_qualification",
                    ],
                ),
            ):
                case = gate.PLAN_REGISTRY.cargo_case(
                    case_id, gate.CARGO_CASES[case_id], PROFILE_FEATURES.copy()
                )
                with (
                    patch.object(gate.shutil, "which", return_value=str(executable)),
                    patch.dict(gate.os.environ, {"RUN_LOG": str(run_log)}),
                ):
                    record = gate.cargo_test_record(
                        case, root, CANDIDATE, PREVIOUS, PROFILE_FEATURES
                    )
                self.assertEqual(record["status"], "passed")
                self.assertEqual(record["source_record"]["test_names"], expected_names)
                self.assertEqual(
                    [item["test_name"] for item in record["source_record"]["test_invocations"]],
                    expected_names,
                )
                for item in record["source_record"]["test_invocations"]:
                    expected_raw = (
                        f"test {item['test_name']} ... ok\n"
                        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
                        "0 filtered out; finished in 0.01s\n"
                    ).encode()
                    self.assertEqual(
                        gate.base64.b64decode(item["stdout_base64"]), expected_raw
                    )
                self.assertEqual(
                    run_log.read_text(encoding="utf-8").splitlines(), expected_names
                )
                run_log.unlink()

            redis_case = gate.PLAN_REGISTRY.cargo_case(
                "issue-353-fault",
                gate.CARGO_CASES["issue-353-fault"],
                PROFILE_FEATURES.copy(),
            )
            self.assertNotIn("--ignored", redis_case["test_invocations"][0]["argv"])
            self.assertIn("--ignored", redis_case["test_invocations"][1]["argv"])

    def test_cargo_adapter_rejects_missing_extra_failed_and_still_ignored_output(self):
        modes = {
            "missing": (
                "print('test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out; finished in 0.00s')\n"
            ),
            "extra": (
                "print('test expected::case ... ok')\n"
                "print('test extra::case ... ok')\n"
                "print('test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s')\n"
            ),
            "failed": (
                "print('test expected::case ... FAILED')\n"
                "print('test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s')\n"
            ),
            "still-ignored": (
                "print('test expected::case ... ignored')\n"
                "print('test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.00s')\n"
            ),
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            executable = root / "cargo"
            case = {
                "case_id": "issue-348-coordination",
                "argv": ["cargo", "test", "--locked", "--no-default-features", "--", "--exact", "expected::case"],
                "test_name": "expected::case",
                "cargo_features": [],
                "timeout_ms": 10000,
            }
            for mode, output_code in modes.items():
                with self.subTest(mode=mode):
                    executable.write_text(
                        "#!/usr/bin/env python3\n" + output_code, encoding="utf-8"
                    )
                    executable.chmod(0o755)
                    with patch.object(
                        gate.shutil, "which", return_value=str(executable)
                    ):
                        record = gate.cargo_test_record(
                            case, root, CANDIDATE, PREVIOUS, PROFILE_FEATURES
                        )
                    self.assertEqual(record["status"], "failed")

    def test_mesh_report_duplicate_scenario_is_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "mesh.jsonl"
            path.write_text(
                json.dumps(qualification_record("same", features=[])) + "\n"
                + json.dumps(qualification_record("same", features=[])) + "\n",
                encoding="utf-8",
            )
            case = {
                "case_id": "issue-348-coordination",
                "kind": "mesh-qualify",
                "report_path": path,
                "scenario": "same",
                "scenario_features": [],
            }
            result = gate.collect_case_row(
                case,
                CANDIDATE,
                PREVIOUS,
                PROFILE_FEATURES,
                {"repository": Path(temporary), "qualification_reports": {}},
                set(),
            )
            self.assertEqual(result["status"], "failed")
            self.assertIn("duplicate", result["failure"])

    def test_compatibility_schema_checks_direction_features_timeout_and_refusal(self):
        report = compatibility_report()
        errors, rows, incompatible = gate.check_compatibility_report(
            report, CANDIDATE, PREVIOUS, PROFILE_FEATURES
        )
        self.assertEqual(errors, [])
        self.assertEqual(incompatible, "rejected")
        self.assertTrue(all(row["status"] == "passed" for row in rows))

        wrong_peer = copy.deepcopy(report)
        next(case for case in wrong_peer["compatibility"]["cases"] if case["name"] == "candidate-client-to-baseline-server")["server_revision"] = CANDIDATE
        errors, rows, _ = gate.check_compatibility_report(wrong_peer, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(errors)
        self.assertEqual(next(row for row in rows if row["case_id"] == "compat:candidate-client-to-baseline-server")["status"], "failed")

        wrong_feature = copy.deepcopy(report)
        wrong_feature["compatibility"]["candidate"]["features"] = ["memory"]
        errors, _, _ = gate.check_compatibility_report(wrong_feature, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(any("wrong feature set" in error for error in errors))

        timeout = copy.deepcopy(report)
        next(case for case in timeout["compatibility"]["cases"] if case["name"] == "candidate-same-version-control")["result"]["timed_out"] = True
        errors, rows, _ = gate.check_compatibility_report(timeout, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(errors)
        self.assertEqual(next(row for row in rows if row["case_id"] == "compat:candidate-same-version-control")["status"], "failed")

        failed = copy.deepcopy(report)
        next(case for case in failed["compatibility"]["cases"] if case["name"] == "candidate-same-version-control")["verdict"] = "failed"
        errors, rows, _ = gate.check_compatibility_report(failed, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(errors)
        self.assertEqual(next(row for row in rows if row["case_id"] == "compat:candidate-same-version-control")["status"], "failed")

        incompatible = copy.deepcopy(report)
        refusal = next(case for case in incompatible["compatibility"]["cases"] if case["name"] == "candidate-only-carrier-refused-by-baseline")
        refusal["mutation_count_after"] = "1"
        errors, rows, control = gate.check_compatibility_report(incompatible, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(errors)
        self.assertEqual(control, "failed")
        self.assertEqual(next(row for row in rows if row["case_id"] == "compat:candidate-only-carrier-refused-by-baseline")["status"], "failed")

    def test_compatibility_rejects_missing_duplicate_and_stale_results(self):
        missing = compatibility_report()
        missing["compatibility"]["cases"].pop()
        errors, rows, _ = gate.check_compatibility_report(missing, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(any("missing cases" in error for error in errors))
        self.assertTrue(any(row["status"] == "failed" for row in rows))

        duplicate = compatibility_report()
        duplicate["compatibility"]["cases"].append(copy.deepcopy(duplicate["compatibility"]["cases"][0]))
        errors, _, _ = gate.check_compatibility_report(duplicate, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(any("duplicates cases" in error for error in errors))

        stale = compatibility_report()
        stale["revision"] = PREVIOUS
        errors, _, _ = gate.check_compatibility_report(stale, CANDIDATE, PREVIOUS, PROFILE_FEATURES)
        self.assertTrue(any("stale" in error for error in errors))

    def test_missing_result_control_executes_and_observes_rejection(self):
        control = gate.missing_result_control(gate.REQUIRED_CASE_IDS)
        self.assertEqual(control["expected"], "rejected")
        self.assertEqual(control["observed"], "rejected")
        self.assertIn("missing required case", control["diagnostic"])

    def test_outputs_match_mesh_candidate_release_consumer(self):
        compat_errors, compat_rows, incompatible = gate.check_compatibility_report(
            compatibility_report(), CANDIDATE, PREVIOUS, PROFILE_FEATURES
        )
        self.assertEqual(compat_errors, [])
        report_data, raw_data, report = gate.build_artifacts(
            candidate=CANDIDATE,
            previous=PREVIOUS,
            feature_set=PROFILE_FEATURES,
            plan_data=b'{"schema":1,"cases":[]}\n',
            plan_file=Path("integration-plan.json"),
            cases=passing_case_rows(),
            compatibility_rows=compat_rows,
            compatibility_errors=[],
            incompatible_control=incompatible,
            compatibility_artifact={"kind": "mesh-compat-qualify-jsonl", "file": "compat.jsonl", "sha256": "c" * 64},
        )
        report = json.loads(report_data)
        self.assertEqual(report["status"], "passed")
        self.assertEqual(set(report["coverage"]), gate.REQUIRED_COVERAGE)
        self.assertEqual(report["negative_controls"], {"incompatible_peer": "rejected", "missing_result": "rejected"})
        self.assertEqual(report["raw_results_sha256"], gate.sha256(raw_data))
        raw_case_ids = [json.loads(line)["case_id"] for line in raw_data.splitlines()]
        self.assertNotIn("control:missing-result", raw_case_ids)
        self.assertEqual(set(report["required_cases"]), set(raw_case_ids))

        consumer_spec = importlib.util.spec_from_file_location(
            "mesh_candidate_release", SCRIPT.with_name("mesh-candidate-release.py")
        )
        consumer = importlib.util.module_from_spec(consumer_spec)
        consumer_spec.loader.exec_module(consumer)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            report_path = root / "integration.json"
            raw_path = root / "integration.jsonl"
            report_path.write_bytes(report_data)
            raw_path.write_bytes(raw_data)
            checked_report, checked_raw = consumer.check_integration(
                report_path, raw_path, CANDIDATE, PREVIOUS
            )
            self.assertEqual(checked_report["status"], "passed")
            self.assertEqual(checked_raw, raw_data)

    def test_cli_binds_clean_candidate_checkout_and_writes_consumer_artifacts(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            repository = root / "candidate"
            repository.mkdir()
            subprocess.run(["git", "init", "-q", str(repository)], check=True)
            subprocess.run(["git", "-C", str(repository), "config", "user.name", "Mesh Fixture"], check=True)
            subprocess.run(["git", "-C", str(repository), "config", "user.email", "mesh-fixture@example.invalid"], check=True)
            marker = repository / "revision.txt"
            marker.write_text("previous\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "revision.txt"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "-q", "-m", "previous"], check=True)
            previous = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            marker.write_text("candidate\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repository), "add", "revision.txt"], check=True)
            subprocess.run(["git", "-C", str(repository), "commit", "-q", "-m", "candidate"], check=True)
            candidate = subprocess.run(
                ["git", "-C", str(repository), "rev-parse", "HEAD"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()

            evidence = root / "inputs"
            evidence.mkdir()
            plan_path = evidence / "plan.json"
            plan = complete_plan(plan_path)
            (evidence / "mixed-relay-versions.json").write_text(
                json.dumps(mixed_report(candidate, previous)), encoding="utf-8"
            )
            for case in plan["cases"]:
                if case["kind"] != "mesh-qualify":
                    continue
                spec = gate.PLAN_REGISTRY.SCENARIO_CASES.get(case["case_id"], {})
                scenario = spec.get("scenario", case["case_id"])
                scenario_features = spec.get("scenario_features", [])
                qualification_path = evidence / f"{case['case_id']}.jsonl"
                row = qualification_record(
                    scenario,
                    revision=candidate,
                    features=scenario_features,
                )
                case_id = case["case_id"]
                if case_id in gate.PLAN_REGISTRY.FIXTURES.CASE_SPECS:
                    fixtures = gate.load_adapter("test_mesh_integration_fixtures.py")
                    if case_id == "issue-354-fault":
                        with patch.object(fixtures, "CANDIDATE", candidate):
                            records = fixtures.hedge_source_records()
                    else:
                        records = [fixtures.identity_child(protocol, candidate) for protocol in ("http2", "http3")]
                    row = fixtures.fixtures.build_qualification_record(
                        case_id, candidate, fixtures.raw_jsonl(records).encode(),
                        timeout_ms=300_000, elapsed_ms=100, run_id=gate.sha256(case_id.encode())[:32],
                    )
                if scenario == "redis-restart":
                    row = restart_record(case_id, candidate)
                else:
                    row["evidence"]["case_id"] = case_id
                case["scenario"] = scenario
                case["scenario_features"] = scenario_features
                case["report"] = qualification_path.name
                qualification_path.write_text(
                    json.dumps(row) + "\n",
                    encoding="utf-8",
                )
            plan_path.write_text(json.dumps(plan), encoding="utf-8")
            compatibility_path = evidence / "compat.jsonl"
            compatibility_path.write_text(json.dumps(compatibility_report(candidate, previous)) + "\n", encoding="utf-8")
            output_dir = root / "output"
            fake_cargo = root / "fake-cargo"
            fake_cargo.write_text(
                "#!/usr/bin/env python3\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "name = args[args.index('--exact') + 1]\n"
                "print(f'test {name} ... ok')\n"
                "print('test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s')\n",
                encoding="utf-8",
            )
            fake_cargo.chmod(0o755)

            with patch.object(gate.shutil, "which", return_value=str(fake_cargo)):
                result = gate.main([
                    "--repository", str(repository),
                    "--candidate", candidate,
                    "--previous-commit", previous,
                    "--feature", PROFILE_FEATURES[0],
                    "--plan", str(plan_path),
                    "--compat-report", str(compatibility_path),
                    "--output-dir", str(output_dir),
                ])
            self.assertEqual(result, 0)
            self.assertEqual(json.loads((output_dir / "integration.json").read_text())["status"], "passed")
            consumer_spec = importlib.util.spec_from_file_location(
                "mesh_candidate_release_cli", SCRIPT.with_name("mesh-candidate-release.py")
            )
            consumer = importlib.util.module_from_spec(consumer_spec)
            consumer_spec.loader.exec_module(consumer)
            checked_report, _ = consumer.check_integration(
                output_dir / "integration.json",
                output_dir / "integration.jsonl",
                candidate,
                previous,
            )
            self.assertEqual(checked_report["status"], "passed")


if __name__ == "__main__":
    unittest.main()
