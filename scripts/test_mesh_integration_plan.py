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
    def test_fixed_inventory_has_only_explicitly_mapped_or_blocked_cases(self):
        mapped = set(plan.SCENARIO_CASES) | set(plan.CARGO_CASES)
        blocked = set(plan.BLOCKED_CASES)
        self.assertEqual(len(plan.CASE_IDS), 18)
        self.assertEqual(len(set(plan.CASE_IDS)), 18)
        self.assertFalse(mapped & blocked)
        self.assertEqual(mapped | blocked, set(plan.CASE_IDS))
        self.assertEqual(len(mapped), 11)
        self.assertEqual(len(blocked), 7)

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
        self.assertEqual(len(cargo_cases), 7)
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
                    self.assertEqual(
                        "--ignored" in invocation["argv"], fixed_test["ignored"]
                    )

    def test_report_paths_are_relative_to_plan_and_each_receipt_is_distinct(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = plan.build_plan(
                ["peer-compat-fixture"], root / "reports", root / "out" / "plan.json"
            )
            reports = [case["report"] for case in result["cases"] if case["kind"] == "mesh-qualify"]
            self.assertEqual(len(reports), 4)
            self.assertEqual(len(set(reports)), 4)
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

    def test_cli_writes_only_real_cases_and_exits_nonzero_for_unmapped_scopes(self):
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
            self.assertEqual(result.returncode, 2)
            self.assertIn("11 of 18", result.stderr)
            self.assertIn("BLOCKED issue-371-relay-forwarding", result.stderr)
            self.assertIn("BLOCKED identity-isolation", result.stderr)
            saved = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(saved["schema"], 1)
            self.assertEqual(
                {case["case_id"] for case in saved["cases"]},
                set(plan.SCENARIO_CASES) | set(plan.CARGO_CASES),
            )
            self.assertTrue(
                set(plan.BLOCKED_CASES).isdisjoint(
                    {case["case_id"] for case in saved["cases"]}
                )
            )


if __name__ == "__main__":
    unittest.main()
