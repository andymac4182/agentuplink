"""Offline Git fixtures for shared-mesh recovery planning and withdrawal."""

import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = SCRIPT_DIR / "mesh-release-recovery-plan.py"
sys.path.insert(0, str(SCRIPT_DIR))
import test_mesh_candidate_release as candidate_fixture  # noqa: E402


class MeshReleaseRecoveryPlanTests(unittest.TestCase):
    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        return path

    def git(self, *args, check=True):
        result = subprocess.run(
            ["git", "-C", str(self.source), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        if check and result.returncode:
            self.fail(result.stderr)
        return result.stdout.strip()

    def setUp(self):
        self.fixture = candidate_fixture.MeshCandidateReleaseTests("test_dry_run_checks_docs_and_retries_after_interrupted_stage")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.source = self.fixture.fixture.source
        self.root = self.fixture.root
        self.bundle = self.root / "candidate-bundle"
        result = self.fixture.run_candidate(self.bundle)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.record = json.loads((self.bundle / "candidate.json").read_text(encoding="utf-8"))
        self.manifest = json.loads((self.bundle / "mesh-release.json").read_text(encoding="utf-8"))
        self.pins = self.write_json(self.root / "consumer-pins.json", {
            "schema": 1,
            "consumers": [
                {
                    "consumer": "affected",
                    "release": self.record["release"],
                    "source_commit": self.record["source_commit"],
                    "manifest_sha256": self.record["manifest_sha256"],
                },
                {
                    "consumer": "healthy",
                    "release": self.record["release"],
                    "source_commit": self.record["source_commit"],
                    "manifest_sha256": self.record["manifest_sha256"],
                },
            ],
        })

    def state(self, **changes):
        assessment = {
            "schema": 1,
            "consumer": "affected",
            "candidate_release": self.record["release"],
            "candidate_commit": self.record["source_commit"],
            "previous_release": self.manifest["previous"]["release"],
            "previous_commit": self.manifest["previous"]["source_commit"],
            "status": "passed",
            "provenance": "synthetic",
            "checks": {
                "cache_format": "compatible",
                "redis_state": "compatible",
                "identity": "unchanged",
                "protocol": "compatible",
            },
        }
        assessment.update(changes)
        return self.write_json(self.root / "state-assessment.json", assessment)

    def run_plan(self, bundle=None, pins=None, assessment=None, output=None, marker=None):
        output = output or self.root / "recovery-plan.json"
        marker = marker or self.root / "withdrawal-marker.json"
        arguments = [
            sys.executable,
            SCRIPT,
            "--repository", self.source,
            "--release-bundle", bundle or self.bundle,
            "--consumer-pins", pins or self.pins,
            "--consumer", "affected",
            "--reason", "Synthetic candidate failed a recovery control.",
            "--output", output,
            "--withdrawal-marker", marker,
        ]
        if assessment is not None:
            arguments.extend(("--state-assessment", assessment))
        result = subprocess.run(arguments, capture_output=True, text=True)
        return result, Path(output), Path(marker)

    def test_pinned_dry_run_resolves_predecessor_lock_and_feature_profiles(self):
        original_tags = self.git("show-ref", "--tags", check=False)
        bundle_digest = candidate_fixture.CANDIDATE.directory_digest(self.bundle)
        result, output, marker_path = self.run_plan(assessment=self.state())
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(output.read_text(encoding="utf-8"))
        marker = json.loads(marker_path.read_text(encoding="utf-8"))
        predecessor = self.manifest["previous"]
        lock = subprocess.check_output(
            ["git", "-C", str(self.source), "show", f"{predecessor['source_commit']}:Cargo.lock"]
        )
        self.assertEqual(plan["consumer"]["planned_action"], "controlled-rollback-plan")
        self.assertEqual(plan["consumer"]["pin_after"]["release"], predecessor["release"])
        self.assertEqual(plan["consumer"]["pin_after"]["source_commit"], predecessor["source_commit"])
        self.assertEqual(plan["consumer"]["pin_after"]["workspace_lock_sha256"], hashlib.sha256(lock).hexdigest())
        self.assertIn("mesh-cache-default-consumer", plan["predecessor_evidence"]["compatibility_profiles"])
        self.assertEqual(plan["predecessor_evidence"]["mixed_version_coverage"]["rolling_rollback"], "passed")
        self.assertTrue(plan["planning_only"])
        self.assertTrue(plan["external_rehearsal_required"])
        self.assertEqual(marker["kind"], "agentuplink-mesh-release-withdrawal")
        self.assertEqual(marker["source_commit"], self.record["source_commit"])
        self.assertEqual(marker["manifest_sha256"], self.record["manifest_sha256"])
        self.assertIn("future-upgrade-proposals", marker["updater_policy"])
        self.assertEqual(bundle_digest, candidate_fixture.CANDIDATE.directory_digest(self.bundle))
        self.assertEqual(original_tags, self.git("show-ref", "--tags", check=False))

    def test_healthy_consumer_stays_pinned_while_selected_consumer_gets_a_plan(self):
        result, output, _ = self.run_plan(assessment=self.state())
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(plan["consumer"]["id"], "affected")
        self.assertEqual(plan["consumer"]["planned_action"], "controlled-rollback-plan")
        self.assertEqual(len(plan["other_consumers"]), 1)
        healthy = plan["other_consumers"][0]
        self.assertEqual(healthy["consumer"], "healthy")
        self.assertEqual(healthy["planned_action"], "unchanged")
        self.assertEqual(healthy["release"], self.record["release"])
        self.assertEqual(healthy["source_commit"], self.record["source_commit"])

    def test_incompatible_redis_state_requires_forward_recovery(self):
        assessment = self.state(checks={
            "cache_format": "compatible",
            "redis_state": "incompatible",
            "identity": "unchanged",
            "protocol": "compatible",
        })
        result, output, _ = self.run_plan(assessment=assessment)
        self.assertEqual(result.returncode, 0, result.stderr)
        plan = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(plan["consumer"]["planned_action"], "forward-recovery-required")
        self.assertIsNone(plan["consumer"]["pin_after"])
        self.assertIn("redis_state", plan["forward_recovery_reasons"])
        self.assertIn("fencing state", plan["recovery_rule"])

    def test_missing_and_invalid_predecessor_pins_fail_closed(self):
        missing = self.root / "missing-predecessor"
        shutil.copytree(self.bundle, missing)
        receipt_path = missing / "candidate.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt.pop("previous_release")
        self.write_json(receipt_path, receipt)
        result, _, _ = self.run_plan(bundle=missing)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing the exact previously supported release pin", result.stderr)

        invalid = self.root / "invalid-predecessor"
        shutil.copytree(self.bundle, invalid)
        receipt_path = invalid / "candidate.json"
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        receipt["previous_release"]["source_commit"] = "not-a-commit"
        self.write_json(receipt_path, receipt)
        result, _, _ = self.run_plan(bundle=invalid)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing the exact previously supported release pin", result.stderr)

    def test_missing_state_defaults_to_forward_recovery_and_marker_is_idempotent(self):
        result, output, marker = self.run_plan()
        self.assertEqual(result.returncode, 0, result.stderr)
        first_plan = output.read_bytes()
        first_marker = marker.read_bytes()
        plan = json.loads(first_plan)
        self.assertEqual(plan["consumer"]["planned_action"], "forward-recovery-required")
        repeated, _, _ = self.run_plan()
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(first_plan, output.read_bytes())
        self.assertEqual(first_marker, marker.read_bytes())

    def test_outputs_cannot_replace_read_only_state_evidence(self):
        assessment = self.state()
        original = assessment.read_bytes()
        result, _, _ = self.run_plan(
            assessment=assessment,
            output=assessment,
            marker=self.root / "safe-marker.json",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("outside their read-only inputs", result.stderr)
        self.assertEqual(original, assessment.read_bytes())

    def test_install_preserves_output_created_by_a_concurrent_planner(self):
        spec = importlib.util.spec_from_file_location("mesh_release_recovery_plan", SCRIPT)
        planner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(planner)
        destination = self.root / "competing-plan.json"
        link = planner.os.link

        def competing_writer(source, target):
            target.write_bytes(b"earlier plan")
            link(source, target)

        with patch.object(planner.os, "link", side_effect=competing_writer):
            with self.assertRaisesRegex(planner.RecoveryPlanError, "existing output has different contents"):
                planner.install_once(destination, b"this plan", self.source, [self.bundle])
        self.assertEqual(destination.read_bytes(), b"earlier plan")


if __name__ == "__main__":
    unittest.main()
