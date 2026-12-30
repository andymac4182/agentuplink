#!/usr/bin/env python3
"""Exercise API-gate policy and invocation with a disposable reviewed baseline."""

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("check-mesh-api-compatibility.py")


class MeshApiCompatibilityTests(unittest.TestCase):
    def write(self, relative, content):
        path = self.source / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.source, *args], text=True).strip()

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def package(self, name, version="0.1.0", source="pub fn fixture() {}\n", features=""):
        self.write(f"crates/{name}/Cargo.toml", f'''[package]
name = "{name}"
version = "{version}"
rust-version = "1.95"
edition = "2024"
publish = false
{features}''')
        self.write(f"crates/{name}/src/lib.rs", source)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mesh-api-compatibility-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Mesh API compatibility fixture")
        names = ["mesh-cache", "mesh-transport", "ninep-wire", "redis-transport", "mesh-redis", "mesh-test-support"]
        patches = ["h3", "h3-quinn", "quinn-proto"]
        self.write("Cargo.toml", "\n".join([
            "[workspace]", 'resolver = "3"',
            f"members = {json.dumps([f'crates/{name}' for name in names])}",
            "[workspace.metadata.mesh-libraries]",
            f"libraries = {json.dumps(names[:4])}",
            'compatibility = ["mesh-redis"]', 'fixtures = ["mesh-test-support"]',
            f"protocol-patches = {json.dumps(patches)}", "[patch.crates-io]",
            *[f'{name} = {{ path = "vendor/{name}" }}' for name in patches],
        ]) + "\n")
        cache_features = '\n[features]\ndefault = ["store"]\nstore = []\ndisk = []\n'
        transport_features = '\n[features]\ndefault = ["http3"]\nhttp2 = []\nhttp3 = []\nquic = []\n'
        self.package("mesh-cache", source="pub fn stable() {}\n", features=cache_features)
        self.package("mesh-transport", source="pub fn transport() {}\n", features=transport_features)
        for name in names[2:]:
            self.package(name)
        for name in patches:
            self.write(f"vendor/{name}/Cargo.toml", f'''[package]
name = "{name}"
version = "0.1.0"
rust-version = "1.95"
edition = "2024"
publish = false
''')
        self.write("Cargo.lock", "version = 4\n")
        self.baseline = self.commit("compatibility baseline fixture")
        self.review_path = "docs/mesh-compatibility-baselines/synthetic.json"
        self.notes_path = "docs/mesh-release-notes.md"
        self.calls = self.root / "calls.log"
        if os.name == "nt":
            self.cargo = self.root / "fake-cargo.cmd"
            self.cargo.write_text('''@echo off
if "%~1"=="metadata" exit /b 0
if "%~3"=="--version" (
  echo cargo-semver-checks 0.52.0
  exit /b 0
)
>>"%MESH_API_COMPAT_TEST_LOG%" echo %*
if "%MESH_API_COMPAT_FAKE_BREAK%"=="1" if not "%MESH_API_COMPAT_FAKE_BREAK_ALLOWED%"=="1" (
  echo synthetic breaking API example 1>&2
  exit /b 1
)
exit /b 0
''', encoding="utf-8")
            return
        self.cargo = self.root / "fake-cargo"
        self.cargo.write_text('''#!/bin/sh
if [ "$1" = metadata ]; then exit 0; fi
if [ "$3" = --version ]; then echo "cargo-semver-checks 0.52.0"; exit 0; fi
echo "$*" >> "$MESH_API_COMPAT_TEST_LOG"
if [ "${MESH_API_COMPAT_FAKE_BREAK:-0}" = 1 ] && [ "${MESH_API_COMPAT_FAKE_BREAK_ALLOWED:-0}" != 1 ]; then
  echo "synthetic breaking API example" >&2
  exit 1
fi
exit 0
''', encoding="utf-8")
        self.cargo.chmod(0o755)

    def candidate(self, version="0.1.1", source="pub fn stable() {}\npub fn added() {}\n", notes=None,
                  cache_features='\n[features]\ndefault = ["store"]\nstore = []\ndisk = []\n'):
        self.git("reset", "--hard", self.baseline)
        self.package("mesh-cache", version=version, source=source, features=cache_features)
        self.write(self.review_path, json.dumps({
            "schema": 1, "decision": "approved", "baseline_commit": self.baseline,
            "reviewed_by": ["fixture-reviewer"], "reviewed_at": "2026-12-29T10:00:00+10:00",
            "scope": "Synthetic shared crate API baseline.",
            "rationale": "This fixture is an intentionally reviewed immutable baseline.",
        }, sort_keys=True) + "\n")
        if notes is not None:
            self.write(self.notes_path, notes)
        return self.commit("compatibility candidate fixture")

    def check(self, candidate, migration_notes=False, breaking=False, allowed_break=False):
        output = self.root / "compatibility.json"
        environment = os.environ.copy()
        environment["MESH_API_COMPAT_TEST_LOG"] = str(self.calls)
        environment["MESH_API_COMPAT_FAKE_BREAK"] = "1" if breaking else "0"
        environment["MESH_API_COMPAT_FAKE_BREAK_ALLOWED"] = "1" if allowed_break else "0"
        command = [sys.executable, SCRIPT, "--repository", self.source,
                   "--candidate-commit", candidate, "--baseline-commit", self.baseline,
                   "--baseline-review", self.review_path]
        if migration_notes:
            command += ["--migration-notes", self.notes_path]
        command += ["--output", output, "--target-dir", self.root / "target", "--cargo", self.cargo]
        result = subprocess.run(command, capture_output=True, text=True, env=environment)
        return result, json.loads(output.read_text())

    def test_manifest_consumes_the_driver_report_and_requires_new_feature_profiles(self):
        self.candidate(notes="Synthetic release notes.")
        self.package("mesh-redis", features="\n[features]\noptional = []\n")
        candidate = self.commit("add an optional consumer feature")
        result, report = self.check(candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        names = {item["name"] for item in report["profiles"]}
        self.assertEqual(len(names), 14)
        self.assertTrue({"mesh-redis-default", "mesh-redis-minimal", "mesh-redis-all-features"} <= names)
        benchmark = self.root / "benchmark.jsonl"
        benchmark.write_text(json.dumps({
            "source_commit": candidate, "source_clean": True, "variant": "synthetic",
        }))
        comparison = self.root / "compatibility.json"
        command = [
            sys.executable, SCRIPT.with_name("mesh-release-manifest.py"), "--repository", self.source,
            "--release", "test-2", "--candidate", candidate, "--previous-release", "test-1",
            "--previous-commit", self.baseline, "--notes", self.notes_path,
            "--compatibility", comparison, "--benchmark", benchmark,
        ]
        release = subprocess.run(command, capture_output=True, text=True)
        self.assertEqual(release.returncode, 0, release.stderr)
        self.assertEqual(set(json.loads(release.stdout)["compatibility"]["profiles"]), names)
        report["profiles"] = [p for p in report["profiles"] if p["name"] != "mesh-redis-minimal"]
        comparison.write_text(json.dumps(report))
        rejected = subprocess.run(command, capture_output=True, text=True)
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("mesh-redis-minimal", rejected.stderr)

    def test_additive_fixture_and_explicit_baseline_invocation(self):
        candidate = self.candidate()
        result, report = self.check(candidate)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(report["baseline"]["commit"], self.baseline)
        self.assertEqual(report["candidate"]["commit"], candidate)
        names = {item["name"] for item in report["profiles"]}
        self.assertTrue({
            "mesh-cache-default-consumer", "mesh-cache-minimal-consumer",
            "mesh-transport-http2-consumer", "mesh-transport-http3-consumer",
            "mesh-transport-http2-http3-consumer",
        }.issubset(names))
        calls = self.calls.read_text()
        self.assertIn("--baseline-rev " + self.baseline, calls)
        self.assertIn("--only-explicit-features", calls)
        flags = [line.rsplit(" ", 1)[-1] for line in calls.splitlines() if "--features" in line]
        self.assertEqual(set(flags), {"http2", "http3", "http2,http3"})
        self.assertIn("--default-features", calls)
        self.assertNotIn("--target", calls)
        self.assertTrue(all(item["target"] == "host" for item in report["profiles"]))

    def test_breaking_fixture_is_blocked_without_required_version_bump(self):
        candidate = self.candidate(version="0.1.1", source="pub fn added() {}\n", notes="# Migration\n")
        result, report = self.check(candidate, migration_notes=True, breaking=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(report["status"], "failed")
        self.assertTrue(any(item["package"] == "mesh-cache" and item["exit_code"] for item in report["profiles"]))

    def test_intentional_break_requires_breaking_version_and_notes(self):
        candidate = self.candidate(version="0.2.0", source="pub fn added() {}\n")
        missing, report = self.check(candidate, breaking=True, allowed_break=True)
        self.assertNotEqual(missing.returncode, 0)
        self.assertIn("migration notes", " ".join(report["errors"]))

        candidate = self.candidate(version="0.2.0", source="pub fn added() {}\n", notes="# Mesh 0.2 migration\n")
        result, report = self.check(candidate, migration_notes=True, breaking=True, allowed_break=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mesh-cache", report["version_breaks"])
        self.assertEqual(report["migration_notes"]["path"], self.notes_path)

    def test_removed_feature_requires_breaking_version_increment(self):
        candidate = self.candidate(
            version="0.1.1", cache_features='\n[features]\ndefault = ["store"]\nstore = []\n',
        )
        result, report = self.check(candidate)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("prescribed breaking version increment", " ".join(report["errors"]))


if __name__ == "__main__":
    unittest.main()
