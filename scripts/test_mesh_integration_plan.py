"""Tests for the fixed #373 integration-plan inventory and renderer."""

import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("mesh-integration-plan.py")
SPEC = importlib.util.spec_from_file_location("mesh_integration_plan", SCRIPT)
plan = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(plan)


class MeshIntegrationPlanTests(unittest.TestCase):
    def test_fixed_inventory_is_fully_mapped_once(self):
        mapped = set(plan.SCENARIO_CASES) | set(plan.CARGO_CASES)
        self.assertEqual(len(plan.CASE_IDS), 18)
        self.assertEqual(len(set(plan.CASE_IDS)), 18)
        self.assertFalse(set(plan.SCENARIO_CASES) & set(plan.CARGO_CASES))
        self.assertEqual(mapped, set(plan.CASE_IDS))

    def test_profile_features_are_separate_from_scenario_and_cargo_features(self):
        with tempfile.TemporaryDirectory() as temporary:
            report_dir = Path(temporary) / "reports"
            output = Path(temporary) / "plan.json"
            result = plan.build_plan(["peer-compat-fixture"], report_dir, output)

        cases = {case["case_id"]: case for case in result["cases"]}
        outage = cases["issue-355-fault"]
        cache = cases["issue-370-composed-cache"]
        self.assertEqual(outage["feature_set"], ["peer-compat-fixture"])
        self.assertEqual(outage["cargo_features"], ["coordination"])
        self.assertEqual(cache["feature_set"], ["peer-compat-fixture"])
        self.assertEqual(cache["scenario_features"], ["cache-stack-qualification"])

    def test_scenario_cases_use_the_real_case_and_report_identities(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = plan.build_plan(
                ["peer-compat-fixture"], root / "reports", root / "plan.json"
            )
        cases = {case["case_id"]: case for case in result["cases"]}
        expected = {
            "issue-348-coordination": ("coordination-model", []),
            "issue-370-composed-cache": (
                "complete-cache-stack",
                ["cache-stack-qualification"],
            ),
            "issue-356-fault": ("redis-restart", ["redis"]),
            "ownership-fencing": ("redis-restart", ["redis"]),
        }
        for case_id, (scenario, scenario_features) in expected.items():
            with self.subTest(case_id=case_id):
                self.assertEqual(cases[case_id]["scenario"], scenario)
                self.assertEqual(cases[case_id]["scenario_features"], scenario_features)
                self.assertEqual(cases[case_id]["kind"], "mesh-qualify")
        self.assertNotEqual(
            cases["issue-356-fault"]["report"], cases["ownership-fencing"]["report"]
        )

    def test_cargo_cases_are_the_fixed_real_case_tests(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = plan.build_plan(
                ["peer-compat-fixture"], root / "reports", root / "plan.json"
            )
        cases = {case["case_id"]: case for case in result["cases"]}
        expected = {
            "issue-353-fault": (
                ["coordination", "redis"],
                "coordination",
                [
                    "origin_amplification_qualification_reports_memory_controls",
                    "origin_amplification_qualification_reports_redis_controls",
                ],
            ),
            "issue-355-fault": (
                ["coordination"],
                "redis_outage_qualification",
                ["redis_owner_outage_qualification_reports_bounded_recovery"],
            ),
            "issue-357-fault": (
                ["coordination", "redis"],
                "process_peer_crash_qualification",
                ["abrupt_peer_process_crash_recovers_bounded_work"],
            ),
            "issue-360-fault": (
                ["cache-cancellation-qualification"],
                "cache_cancellation_qualification",
                [
                    "http2_cache_transfer_cancellation_qualification",
                    "http3_cache_transfer_cancellation_qualification",
                ],
            ),
            "issue-363-corrupt-cache": (
                ["disk"],
                "engine",
                ["corruption::corruption_qualification_joins_faults_fallback_cleanup_and_restart"],
            ),
            "issue-364-budget-pressure": (
                ["disk", "pending", "store", "tables", "turn"],
                "pressure_qualification",
                ["shared_memory_and_disk_pressure_emits_a_reproducible_report"],
            ),
            "payload-integrity": (
                ["cache-cancellation-qualification"],
                "cache_cancellation_qualification",
                ["http3_large_reference_peer_disk_qualification"],
            ),
        }
        for case_id, (features, target, test_names) in expected.items():
            with self.subTest(case_id=case_id):
                self.assertEqual(cases[case_id]["cargo_features"], features)
                if len(test_names) == 1:
                    invocations = [cases[case_id]]
                else:
                    invocations = cases[case_id]["test_invocations"]
                self.assertEqual(
                    [invocation["test_name"] for invocation in invocations], test_names
                )
                for invocation in invocations:
                    self.assertEqual(
                        invocation["argv"][
                            invocation["argv"].index("--test") + 1
                        ],
                        target,
                    )

    def test_every_cargo_entry_is_locked_and_selects_only_its_fixed_ordered_tests(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = plan.build_plan(
                ["peer-compat-fixture"], Path(temporary) / "reports", Path(temporary) / "plan.json"
            )
        cargo_cases = [case for case in result["cases"] if case["kind"] == "cargo-test"]
        self.assertEqual(len(cargo_cases), 11)
        for case in cargo_cases:
            with self.subTest(case_id=case["case_id"]):
                spec = plan.CARGO_CASES[case["case_id"]]
                invocations = case.get("test_invocations")
                if invocations is None:
                    invocations = [case]
                self.assertEqual(len(invocations), len(spec["tests"]))
                for invocation, fixed_test in zip(
                    invocations, spec["tests"], strict=True
                ):
                    self.assertEqual(
                        invocation["argv"], plan.cargo_test_argv(spec, fixed_test)
                    )
                    self.assertNotIn("+1.100.1", invocation["argv"])
                    self.assertIn("--show-output", invocation["argv"])
                    self.assertNotIn("--nocapture", invocation["argv"])
                    self.assertEqual(
                        "--ignored" in invocation["argv"], fixed_test["ignored"]
                    )

    def test_relay_commands_cover_the_production_path_and_real_carriers(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cases = {
                case["case_id"]: case for case in plan.build_plan(
                    ["peer-compat-fixture"], root / "reports", root / "plan.json"
                )["cases"]
            }
        expected = {
            "issue-359-fault": (
                "a_transport_that_stops_after_its_handshake_is_not_chosen",
                "asymmetric_tcp_directions_hold_independently_and_heal",
                "a_cut_after_dispatch_is_not_replayed_on_another_carrier",
                "one_way_recovery_and_owner_fencing",
            ),
            "issue-371-relay-forwarding": (
                "production_forwarding", "pin_withdrawal_during_rotation", "cancellation_under_pressure",
                "a_list_reaches_each_relay_over_the_first_transport_that_works",
                "quic_that_never_gets_to_http3_is_not_chosen",
                "a_replaced_key_is_used_for_new_requests_while_old_ones_finish",
                "withdrawing_a_key_ends_its_streams_at_once",
                "a_write_that_is_dropped_part_way_ends_its_own_stream_alone",
            ),
            "dispatch-certainty": ("admission_before_dispatch", "owner_loss_after_effect"),
        }
        for case_id, names in expected.items():
            commands = cases[case_id]["test_invocations"]
            self.assertEqual(tuple(test["test_name"] for test in commands), names)
            for test in commands:
                argv = test["argv"]
                target = argv[argv.index("--test") + 1]
                self.assertIn(target, ("mesh_relay_qualification", "peer_carriers"))
                self.assertEqual("--ignored" in argv, target == "mesh_relay_qualification")
        catalog = cases["issue-372-opt-in-catalog"]
        self.assertEqual(catalog["mixed_version_report"], "reports/mixed-relay-versions.json")
        self.assertEqual(len(catalog["test_invocations"]), 7)
        restart = catalog["test_invocations"][-1]
        self.assertIn("t3-connect", restart["argv"])
        self.assertEqual(restart["test_name"], "restart::redis_transport_switch_survives_restart_and_returns_to_default")

    def test_report_paths_are_relative_to_plan_and_each_receipt_is_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = plan.build_plan(
                ["peer-compat-fixture"], root / "reports", root / "out" / "plan.json"
            )
            reports = [case["report"] for case in result["cases"] if case["kind"] == "mesh-qualify"]
            self.assertEqual(len(reports), 7)
            self.assertEqual(len(set(reports)), 7)
            for report in reports:
                self.assertFalse(Path(report).is_absolute())
                self.assertEqual((root / "out" / report).resolve().parent, (root / "reports").resolve())

    def test_profile_feature_validation_rejects_duplicates_and_malformed_values(self):
        for values in ([], ["redis", "redis"], ["bad feature"]):
            with self.subTest(values=values), self.assertRaises(ValueError):
                plan.profile_features(values)

    def test_output_plan_cannot_overwrite_qualification_reports(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with self.assertRaisesRegex(ValueError, "inside the report directory"):
                plan.build_plan(
                    ["peer-compat-fixture"],
                    root / "reports",
                    root / "reports" / "coordination-model.jsonl",
                )

    def test_cli_writes_the_complete_plan_and_detects_an_unmapped_scope(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            output = root / "plan.json"
            result = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-B",
                    str(SCRIPT),
                    "--feature",
                    "peer-compat-fixture",
                    "--report-dir",
                    str(root / "reports"),
                    "--output",
                    str(output),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("complete #373 plan", result.stdout)
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema"], 1)
            self.assertEqual(
                [case["case_id"] for case in saved["cases"]], list(plan.CASE_IDS)
            )
            from unittest.mock import patch
            with patch.object(plan, "CASE_IDS", (*plan.CASE_IDS, "unknown-case")):
                with self.assertRaisesRegex(ValueError, "no qualification adapter"):
                    plan.build_plan(["peer-compat-fixture"], root / "reports", output)


if __name__ == "__main__":
    unittest.main()
