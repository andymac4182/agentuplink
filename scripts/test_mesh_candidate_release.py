"""Fixture-only controls for the shared-mesh candidate release dry run."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


SCRIPT_DIR = Path(__file__).resolve().parent
SCRIPT = SCRIPT_DIR / "mesh-candidate-release.py"
sys.path.insert(0, str(SCRIPT_DIR))
import test_mesh_release_manifest as manifest_fixture  # noqa: E402


SPEC = importlib.util.spec_from_file_location("mesh_candidate_release", SCRIPT)
CANDIDATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CANDIDATE)


class MeshCandidateReleaseTests(unittest.TestCase):
    def write(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, bytes):
            path.write_bytes(data)
        else:
            path.write_text(data, encoding="utf-8")
        return path

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.fixture.source), *args], text=True
        ).strip()

    def setup_committed_source(self):
        for path in (
            "docs/shared-mesh.md",
            "docs/reusable-crates.md",
            "crates/mesh-cache/README.md",
            "crates/mesh-cache-distributed/README.md",
            "crates/mesh-coordination/README.md",
            "crates/mesh-cache-distributed/examples/custom_store.rs",
            "crates/mesh-cache-distributed/examples/redis.rs",
            "crates/mesh-cache-distributed/Cargo.toml",
            "crates/mesh-coordination/Cargo.toml",
            "crates/mesh-http/Cargo.toml",
            "crates/redis-transport/Cargo.toml",
            "vendor/h3-quinn/Cargo.toml",
            "vendor/quinn-proto/Cargo.toml",
        ):
            if not (self.fixture.source / path).exists():
                content = (
                    '[package]\nname = "' + Path(path).parent.name +
                    '"\nversion = "0.1.0"\nrust-version = "1.95"\n'
                    if path.endswith("Cargo.toml") else f"# Synthetic {path}\n"
                )
                self.write(self.fixture.source / path, content)
        self.fixture.candidate = self.fixture.commit()
        self.fixture.report["candidate"]["commit"] = self.fixture.candidate
        for relative in self.fixture.report["candidate"]["source_sha256"]:
            digest = hashlib.sha256()
            root = self.fixture.source / relative
            for path in sorted(item for item in root.rglob("*") if item.is_file()):
                if {"target", "__pycache__"}.intersection(path.parts):
                    continue
                digest.update(path.relative_to(self.fixture.source).as_posix().encode())
                digest.update(b"\0")
                digest.update(path.read_bytes())
                digest.update(b"\0")
            self.fixture.report["candidate"]["source_sha256"][relative] = digest.hexdigest()
        self.fixture.compatibility.write_text(json.dumps(self.fixture.report), encoding="utf-8")
        self.fixture.benchmark.write_text(json.dumps({
            "source_commit": self.fixture.candidate,
            "source_clean": True,
            "variant": "synthetic-http3",
        }) + "\n", encoding="utf-8")

    def setup_rustdoc(self):
        self.rustdoc = self.evidence / "rustdoc"
        packages = ("mesh-cache", "mesh-transport", "ninep-wire", "redis-transport", "mesh-redis")
        for package in packages:
            self.write(
                self.rustdoc / package.replace("-", "_") / "index.html",
                f'<!doctype html><h1 id="{package}">{package}</h1>\n',
            )
        self.write(self.rustdoc / "static.css", "body {}\n")

    def source_digest(self, relative):
        digest = hashlib.sha256()
        root = self.fixture.source / relative
        for path in sorted(item for item in root.rglob("*") if item.is_file()):
            if {"target", "__pycache__"}.intersection(path.parts):
                continue
            digest.update(path.relative_to(self.fixture.source).as_posix().encode())
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        return digest.hexdigest()

    def write_evidence(self):
        candidate = self.fixture.candidate
        previous = self.fixture.previous
        integration_cases = [f"case-{name}" for name in sorted(CANDIDATE.REQUIRED_INTEGRATION_COVERAGE)]
        raw_integration = "".join(
            json.dumps({"case_id": f"case-{coverage}", "candidate_commit": candidate,
                        "coverage": coverage, "status": "passed"}) + "\n"
            for coverage in sorted(CANDIDATE.REQUIRED_INTEGRATION_COVERAGE)
        ).encode()
        self.write(self.evidence / "integration.jsonl", raw_integration)
        self.write(self.evidence / "integration.json", json.dumps({
            "schema": 1,
            "gate": "mesh-integration",
            "status": "passed",
            "candidate_commit": candidate,
            "previous_commit": previous,
            "feature_set": ["default", "http2", "http3"],
            "tested_peer_commits": [candidate, previous],
            "coverage": {name: "passed" for name in CANDIDATE.REQUIRED_INTEGRATION_COVERAGE},
            "negative_controls": CANDIDATE.REQUIRED_INTEGRATION_CONTROLS,
            "required_cases": integration_cases,
            "raw_results_sha256": hashlib.sha256(raw_integration).hexdigest(),
        }))

        raw_benchmark = self.fixture.benchmark.read_bytes()
        self.write(self.evidence / "benchmark.jsonl", raw_benchmark)
        metrics = {}
        for name, direction in CANDIDATE.REQUIRED_PERFORMANCE_METRICS.items():
            candidate_value = 100.0 if direction == "higher" else 10.0
            metrics[name] = {
                "status": "passed",
                "direction": direction,
                "candidate": candidate_value,
                "baseline": 90.0 if direction == "higher" else 12.0,
                "budget": 95.0 if direction == "higher" else 15.0,
            }
        self.write(self.evidence / "performance.json", json.dumps({
            "schema": 1,
            "gate": "mesh-performance",
            "status": "passed",
            "candidate_commit": candidate,
            "baseline_commit": previous,
            "metrics": metrics,
            "candidate_counts": {name: 0 for name in CANDIDATE.REQUIRED_PERFORMANCE_COUNTS},
            "negative_controls": CANDIDATE.REQUIRED_PERFORMANCE_CONTROLS,
            "raw_results_sha256": hashlib.sha256(raw_benchmark).hexdigest(),
        }))

        mesh_inventory = self.fixture.source.joinpath("Cargo.toml").read_text(encoding="utf-8")
        import tomllib
        inventory = tomllib.loads(mesh_inventory)["workspace"]["metadata"]["mesh-libraries"]
        source_paths = sorted(CANDIDATE.MSRV_SOURCE_PATHS)
        self.write(self.evidence / "mesh-msrv.json", json.dumps({
            "schema": 1,
            "status": "passed",
            "toolchain": "1.95.0",
            "rustc": "rustc 1.95.0 (fixture)",
            "cargo": "cargo 1.95.0 (fixture)",
            "target": None,
            "compile": True,
            "workspace_manifest_sha256": hashlib.sha256((self.fixture.source / "Cargo.toml").read_bytes()).hexdigest(),
            "workspace_lock_sha256": hashlib.sha256((self.fixture.source / "Cargo.lock").read_bytes()).hexdigest(),
            "workspace_mesh_libraries": {name: list(value) for name, value in sorted(inventory.items())},
            "candidate": {
                "commit": candidate,
                "source_sha256": {relative: self.source_digest(relative) for relative in source_paths},
            },
            "profiles": [
                {"name": name, "status": "passed", "compile": True, "target": "host"}
                for name in sorted(CANDIDATE.REQUIRED_MSRV_PROFILES)
            ],
            "pending_profiles": [],
            "required_profiles_missing": [],
        }))
        self.write(self.evidence / "mesh-compatibility.json", self.fixture.compatibility.read_bytes())
        self.setup_rustdoc()

        cargo = self.root / "cargo-fixture"
        self.write(cargo, "#!/bin/sh\nexit 0\n")
        cargo.chmod(0o755)
        self.cargo = cargo

    def run_candidate(self, output=None):
        output = output or self.root / "candidate-bundle"
        return subprocess.run([
            sys.executable,
            SCRIPT,
            "--repository", self.fixture.source,
            "--evidence-dir", self.evidence,
            "--release", "test-2",
            "--candidate", self.fixture.candidate,
            "--previous-release", "test-1",
            "--previous-commit", self.fixture.previous,
            "--notes", self.fixture.notes,
            "--output", output,
            "--cargo", self.cargo,
        ], capture_output=True, text=True)

    def setUp(self):
        self.fixture = manifest_fixture.MeshReleaseManifestTests()
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root = self.fixture.root
        self.setup_committed_source()
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.write_evidence()

    def test_dry_run_checks_docs_and_retries_after_interrupted_stage(self):
        output = self.root / "candidate-bundle"
        first = self.run_candidate(output)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertIn("publication not performed", first.stdout)
        self.assertEqual(self.git("tag", "--list"), "")
        record = json.loads((output / "candidate.json").read_text(encoding="utf-8"))
        self.assertEqual(record["publication"], "not-performed")
        self.assertEqual(record["source_commit"], self.fixture.candidate)
        self.assertTrue((output / "docs" / "staging.html").is_file())
        before = CANDIDATE.directory_digest(output)

        interrupted = self.root / ".test-2.candidate-interrupted"
        self.write(interrupted / "partial", "incomplete staged write\n")
        retry = self.run_candidate(output)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(before, CANDIDATE.directory_digest(output))
        self.assertTrue(interrupted.is_dir())

    def test_missing_evidence_fails_closed(self):
        (self.evidence / "integration.json").unlink()
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("integration evidence is missing", result.stderr)

    def test_failed_evidence_fails_closed(self):
        report_path = self.evidence / "performance.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["status"] = "failed"
        report_path.write_text(json.dumps(report), encoding="utf-8")
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("performance evidence is missing, failed", result.stderr)

    def test_incompatible_or_revision_drifted_evidence_fails_closed(self):
        path = self.evidence / "integration.json"
        report = json.loads(path.read_text(encoding="utf-8"))
        report["tested_peer_commits"] = [self.fixture.candidate]
        path.write_text(json.dumps(report), encoding="utf-8")
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("candidate and previous release", result.stderr)

        report["tested_peer_commits"] = [self.fixture.candidate, self.fixture.previous]
        report["candidate_commit"] = self.fixture.previous
        path.write_text(json.dumps(report), encoding="utf-8")
        drift = self.run_candidate()
        self.assertNotEqual(drift.returncode, 0)
        self.assertIn("another revision", drift.stderr)

    def test_report_cannot_claim_all_coverage_from_an_arbitrary_case(self):
        raw = json.dumps({
            "case_id": "one-unrelated-case",
            "candidate_commit": self.fixture.candidate,
            "coverage": "coordination",
            "status": "passed",
        }) + "\n"
        self.write(self.evidence / "integration.jsonl", raw)
        report_path = self.evidence / "integration.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["raw_results_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
        report["required_cases"] = ["one-unrelated-case"]
        report_path.write_text(json.dumps(report), encoding="utf-8")
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("do not independently cover every required integration area", result.stderr)

    def test_failed_budget_or_incomplete_msrv_profile_fails_closed(self):
        performance_path = self.evidence / "performance.json"
        performance = json.loads(performance_path.read_text(encoding="utf-8"))
        performance["metrics"]["tail_latency"]["candidate"] = 1000
        performance_path.write_text(json.dumps(performance), encoding="utf-8")
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exceeds its reviewed budget", result.stderr)

        self.write_evidence()
        msrv_path = self.evidence / "mesh-msrv.json"
        msrv = json.loads(msrv_path.read_text(encoding="utf-8"))
        msrv["candidate"]["commit"] = self.fixture.previous
        msrv_path.write_text(json.dumps(msrv), encoding="utf-8")
        drift = self.run_candidate()
        self.assertNotEqual(drift.returncode, 0)
        self.assertIn("another candidate commit", drift.stderr)

    def test_existing_identical_annotated_tag_passes_and_changed_contents_fail(self):
        output = self.root / "first-bundle"
        first = self.run_candidate(output)
        self.assertEqual(first.returncode, 0, first.stderr)
        receipt = hashlib.sha256((output / "candidate.json").read_bytes()).hexdigest()
        tag = "agentuplink-mesh-test-2"
        message = CANDIDATE.tag_message("test-2", self.fixture.candidate, receipt)
        subprocess.run(
            ["git", "-C", str(self.fixture.source), "tag", "-a", tag,
             self.fixture.candidate, "-m", message], check=True
        )
        identical = self.run_candidate(self.root / "retry-bundle")
        self.assertEqual(identical.returncode, 0, identical.stderr)
        self.assertIn("tag identical", identical.stdout)

        raw_path = self.evidence / "integration.jsonl"
        raw = "".join(
            json.dumps({"case_id": case_id, "candidate_commit": self.fixture.candidate,
                        "coverage": coverage, "status": "passed"}) + "\n"
            for case_id, coverage in (
                (f"case-{name}", name) for name in sorted(CANDIDATE.REQUIRED_INTEGRATION_COVERAGE)
            )
        ) + json.dumps({"case_id": "additional-confirmed-case", "candidate_commit": self.fixture.candidate,
                        "coverage": "fault_cases", "status": "passed"}) + "\n"
        self.write(raw_path, raw)
        report_path = self.evidence / "integration.json"
        report = json.loads(report_path.read_text(encoding="utf-8"))
        report["raw_results_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
        report["required_cases"].append("additional-confirmed-case")
        report_path.write_text(json.dumps(report), encoding="utf-8")
        changed = self.run_candidate(self.root / "changed-bundle")
        self.assertNotEqual(changed.returncode, 0)
        self.assertIn("conflicting candidate contents", changed.stderr)

    def test_existing_tag_at_another_commit_is_rejected(self):
        tag = "agentuplink-mesh-test-2"
        subprocess.run(
            ["git", "-C", str(self.fixture.source), "tag", "-a", tag,
             self.fixture.previous, "-m", "conflicting version\n"], check=True
        )
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting commit", result.stderr)

    def test_tag_with_matching_receipt_prefix_and_extra_message_is_rejected(self):
        output = self.root / "first-bundle"
        first = self.run_candidate(output)
        self.assertEqual(first.returncode, 0, first.stderr)
        receipt = hashlib.sha256((output / "candidate.json").read_bytes()).hexdigest()
        message = CANDIDATE.tag_message("test-2", self.fixture.candidate, receipt)
        subprocess.run(
            ["git", "-C", str(self.fixture.source), "tag", "-a",
             "agentuplink-mesh-test-2", self.fixture.candidate,
             "-m", message + "extra conflicting claim\n"], check=True
        )
        result = self.run_candidate(self.root / "second-bundle")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting candidate contents", result.stderr)

    def test_incomplete_rustdoc_does_not_stage_a_candidate(self):
        (self.evidence / "rustdoc" / "mesh_redis" / "index.html").unlink()
        result = self.run_candidate()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("rustdoc output is missing", result.stderr)
        self.assertFalse((self.root / "candidate-bundle").exists())


if __name__ == "__main__":
    unittest.main()
