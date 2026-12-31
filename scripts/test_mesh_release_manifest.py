"""Exercise mesh manifest generation and rejection from a clean consumer checkout."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("mesh-release-manifest.py")
MANIFEST_SPEC = importlib.util.spec_from_file_location("mesh_release_manifest_test", SCRIPT)
MANIFEST = importlib.util.module_from_spec(MANIFEST_SPEC)
MANIFEST_SPEC.loader.exec_module(MANIFEST)


class MeshReleaseManifestTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(["git", "-C", self.source, *args], text=True).strip()

    def write(self, root, file, content):
        path = root / file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        return path

    def commit(self):
        self.git("add", ".")
        self.git("commit", "-qm", "synthetic release source")
        return self.git("rev-parse", "HEAD")

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mesh-release-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = self.root / "source"
        self.source.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "fixture@example.invalid")
        self.git("config", "user.name", "Mesh release fixture")
        packages = ["mesh-cache", "mesh-transport", "ninep-wire", "redis-transport", "mesh-redis", "mesh-test-support"]
        patches = ["h3", "h3-quinn", "quinn-proto"]
        cargo = self.write(self.source, "Cargo.toml", "\n".join([
            "[workspace]",
            f"members = {json.dumps([f'crates/{name}' for name in packages])}",
            "[workspace.metadata.mesh-libraries]",
            f"libraries = {json.dumps(packages[:4])}",
            'compatibility = ["mesh-redis"]',
            'fixtures = ["mesh-test-support"]',
            f"protocol-patches = {json.dumps(patches)}",
            "[patch.crates-io]",
            *[f'{name} = {{ path = "vendor/{name}" }}' for name in patches],
        ]))
        features = {
            "mesh-cache": '[features]\ndefault = ["store"]\nstore = []\n',
            "mesh-transport": '[features]\ndefault = ["http3"]\nhttp2 = []\nhttp3 = []\n',
        }
        for group, names in [("crates", packages), ("vendor", patches)]:
            for name in names:
                self.write(self.source, f"{group}/{name}/Cargo.toml", f'''[package]
name = "{name}"
version = "0.1.0"
rust-version = "1.95"
publish = false
''' + features.get(name, ''))
        lock = self.write(self.source, "Cargo.lock", "version = 4\n")
        self.previous = self.commit()
        self.write(self.source, "vendor/quinn-proto/src/lib.rs", "// Patched candidate\n")
        self.notes = "docs/mesh-release-notes.md"
        self.write(self.source, self.notes, "# Synthetic candidate notes\n")
        self.baseline_review = "docs/mesh-compatibility-baselines/test.json"
        self.write(self.source, self.baseline_review, json.dumps({
            "schema": 1,
            "decision": "approved",
            "baseline_commit": self.previous,
            "reviewed_by": ["fixture-reviewer"],
            "reviewed_at": "2026-12-29T10:00:00+10:00",
            "scope": "Synthetic shared Rust API baseline.",
            "rationale": "The fixture baseline is intentionally reviewed for manifest tests.",
        }) + "\n")
        self.candidate = self.commit()

        sources = {}
        for relative in ("crates/mesh-cache", "crates/mesh-transport", "crates/ninep-wire",
                         "crates/redis-transport", "crates/mesh-redis",
                         *(f"vendor/{name}" for name in patches)):
            digest = hashlib.sha256()
            for source in sorted((self.source / relative).rglob("*")):
                if source.is_file():
                    digest.update(source.relative_to(self.source).as_posix().encode("utf-8"))
                    digest.update(b"\0")
                    digest.update(source.read_bytes())
                    digest.update(b"\0")
            sources[relative] = digest.hexdigest()
        self.compatibility = self.root / "compatibility.json"
        peer_features = {
            "mesh-transport-http2-consumer": ["http2"],
            "mesh-transport-http3-consumer": ["http3"],
            "mesh-transport-http2-http3-consumer": ["http2", "http3"],
        }
        self.report = {
            "schema": 2,
            "status": "passed",
            "compile": True,
            "pending_profiles": [],
            "required_profiles_missing": [],
            "candidate": {"commit": self.candidate, "source_sha256": sources},
            "baseline": {
                "commit": self.previous,
                "review": {
                    "path": self.baseline_review,
                    "sha256": hashlib.sha256((self.source / self.baseline_review).read_bytes()).hexdigest(),
                    "reviewed_by": ["fixture-reviewer"],
                    "reviewed_at": "2026-12-29T10:00:00+10:00",
                },
            },
            "tool": {
                "name": "cargo-semver-checks",
                "version": "0.52.0",
                "reported_version": "cargo-semver-checks 0.52.0",
            },
            "version_breaks": {},
            "migration_notes": None,
            "workspace_manifest_sha256": hashlib.sha256(cargo.read_bytes()).hexdigest(),
            "workspace_lock_sha256": hashlib.sha256(lock.read_bytes()).hexdigest(),
            "toolchain": "1.95.0",
            "rustc": "rustc 1.95.0",
            "profiles": [
                {
                    "name": name,
                    "package": package,
                    "baseline_commit": self.previous,
                    "exit_code": 0,
                    "command": [
                        "+1.95.0", "semver-checks", "check-release",
                        "--manifest-path", f"crates/{package}/Cargo.toml",
                        "--package", package,
                        "--baseline-rev", self.previous,
                        "--verbose",
                        *(
                            ["--default-features"]
                            if name.endswith("-default") or name == "mesh-cache-default-consumer"
                            else ["--all-features"]
                            if name.endswith("-all-features")
                            else ["--only-explicit-features", "--features", ",".join(peer_features[name])]
                            if name in peer_features
                            else ["--only-explicit-features"]
                        ),
                    ],
                    "compile": True,
                    "status": "passed",
                    "features": peer_features.get(name, []),
                    "default_features": name.endswith("-default") or name == "mesh-cache-default-consumer",
                    "dependencies": [],
                    "target": "host",
                }
                for name, package in (
                    ("mesh-cache-default-consumer", "mesh-cache"),
                    ("mesh-cache-minimal-consumer", "mesh-cache"),
                    ("mesh-transport-http2-consumer", "mesh-transport"),
                    ("mesh-transport-http3-consumer", "mesh-transport"),
                    ("mesh-transport-http2-http3-consumer", "mesh-transport"),
                    ("mesh-cache-all-features", "mesh-cache"),
                    ("mesh-transport-default", "mesh-transport"),
                    ("mesh-transport-minimal", "mesh-transport"),
                    ("mesh-transport-all-features", "mesh-transport"),
                    ("ninep-wire-default", "ninep-wire"),
                    ("redis-transport-default", "redis-transport"),
                    ("mesh-redis-default", "mesh-redis"),
                )
            ],
        }
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        self.benchmark = self.write(self.root, "benchmark.jsonl", json.dumps({
            "source_commit": self.candidate, "source_clean": True, "variant": "http3",
        }))
        self.consumer = self.root / "consumer"
        subprocess.run(["git", "clone", "-q", "--no-local", self.source, self.consumer], check=True)

    def run_manifest(self, *extra, repository=None, candidate=None):
        return subprocess.run([
            sys.executable, SCRIPT, "--repository", repository or self.consumer,
            "--release", "test-2", "--candidate", candidate or self.candidate,
            "--previous-release", "test-1", "--previous-commit", self.previous,
            "--notes", self.notes, "--compatibility", self.compatibility,
            "--benchmark", self.benchmark, *extra,
        ], capture_output=True, text=True)

    def test_clean_checkout_regenerates_the_same_manifest(self):
        local = self.run_manifest(repository=self.source)
        self.assertEqual(local.returncode, 0, local.stderr)
        consumer = self.run_manifest()
        self.assertEqual(consumer.returncode, 0, consumer.stderr)
        self.assertEqual(local.stdout, consumer.stdout)
        result = json.loads(local.stdout)
        self.assertEqual(
            result["workspace_manifest_sha256"],
            hashlib.sha256((self.source / "Cargo.toml").read_bytes()).hexdigest(),
        )
        self.assertEqual(result["previous"]["source_commit"], self.previous)
        self.assertNotEqual(
            result["previous"]["protocol_patches"]["quinn-proto"]["tree"],
            result["protocol_patches"]["quinn-proto"]["tree"],
        )
        manifest = self.write(self.root, "release.json", local.stdout)
        checked = self.run_manifest("--check", manifest)
        self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_missing_library_or_incompatible_patch_is_rejected(self):
        original = self.run_manifest()
        self.assertEqual(original.returncode, 0, original.stderr)
        for key, entry in [("packages", "mesh-cache"), ("protocol_patches", "h3-quinn")]:
            with self.subTest(entry=entry):
                result = json.loads(original.stdout)
                entry_data = result[key].pop(entry)
                if key == "protocol_patches":
                    result[key][entry] = {**entry_data, "tree": "0" * 40}
                manifest = self.write(self.root, "tampered.json", json.dumps(result))
                checked = self.run_manifest("--check", manifest)
                self.assertIn("differs", checked.stderr)
                self.assertNotEqual(checked.returncode, 0)

    def test_check_preserves_json_value_types(self):
        original = self.run_manifest()
        self.assertEqual(original.returncode, 0, original.stderr)
        for schema in (True, 1.0):
            with self.subTest(schema=schema):
                changed = {**json.loads(original.stdout), "schema": schema}
                manifest = self.write(self.root, "tampered.json", json.dumps(changed))
                checked = self.run_manifest("--check", manifest)
                self.assertNotEqual(checked.returncode, 0)
                self.assertIn("differs", checked.stderr)

    def test_candidate_cannot_drop_a_baseline_library(self):
        workspace = self.source / "Cargo.toml"
        old = workspace.read_text(encoding="utf-8")
        changed = old.replace('compatibility = ["mesh-redis"]', 'compatibility = []')
        changed = changed.replace('fixtures = [', 'fixtures = ["mesh-redis", ')
        workspace.write_text(changed, encoding="utf-8")
        result = self.run_manifest(repository=self.source, candidate=self.commit())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("supported package inventory changed", result.stderr)

    def test_comparison_requires_empty_pending_and_missing_lists(self):
        for field in ("pending_profiles", "required_profiles_missing"):
            with self.subTest(field=field):
                self.compatibility.write_text(json.dumps({**self.report, field: False}))
                self.assertNotEqual(self.run_manifest().returncode, 0)

    def test_reports_from_another_commit_cannot_qualify_candidate(self):
        self.report["candidate"]["commit"] = self.previous
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        self.assertIn("successful Rust 1.95 source comparison", self.run_manifest().stderr)
        self.report["candidate"]["commit"] = self.candidate
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        self.benchmark.write_text(json.dumps({"source_commit": self.previous, "source_clean": True, "variant": "http3"}))
        self.assertIn("benchmark evidence must contain successful samples", self.run_manifest().stderr)

    def test_every_compared_profile_is_required(self):
        for name in ("mesh-cache-all-features", "mesh-transport-minimal", "mesh-transport-default",
                     "mesh-transport-all-features", "mesh-redis-default"):
            with self.subTest(name=name):
                remaining = [p for p in self.report["profiles"] if p["name"] != name]
                self.compatibility.write_text(json.dumps({**self.report, "profiles": remaining}))
                result = self.run_manifest()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(name, result.stderr)

    def test_rejects_untested_configuration_on_non_consumer_profile(self):
        for change in ({"dependencies": ["unverified"]}, {"exit_code": False}, {"features": ["extra"]}):
            with self.subTest(change=change):
                profiles = [{**p, **change} if p["name"] == "ninep-wire-default" else p
                            for p in self.report["profiles"]]
                self.compatibility.write_text(json.dumps({**self.report, "profiles": profiles}))
                self.assertIn("invalid or incomplete compatibility profile ninep-wire-default",
                              self.run_manifest().stderr)

    def test_rejects_profile_not_selected_by_the_source_matrix(self):
        extra = next(p.copy() for p in self.report["profiles"] if p["name"] == "ninep-wire-default")
        extra.update(name="ninep-wire-minimal", default_features=False,
                     command=[*extra["command"][:-1], "--only-explicit-features"])
        self.report["profiles"].append(extra)
        self.compatibility.write_text(json.dumps(self.report))
        self.assertIn("invalid or incomplete compatibility profile ninep-wire-minimal",
                      self.run_manifest().stderr)

    def test_http2_profile_must_enable_http2(self):
        profile = next(
            item for item in self.report["profiles"]
            if item["name"] == "mesh-transport-http2-consumer"
        )
        profile["features"] = []
        profile["command"] = profile["command"][:-2]
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        result = self.run_manifest()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid or incomplete compatibility profile mesh-transport-http2-consumer", result.stderr)

    def test_claimed_http2_must_be_declared_in_the_tested_source(self):
        path = "crates/mesh-transport"
        cargo = self.source / path / "Cargo.toml"
        cargo.write_text(cargo.read_text().replace("http2 = []\n", ""), encoding="utf-8")
        commit = self.commit()
        candidate = self.report["candidate"]
        candidate["commit"] = commit
        candidate["source_sha256"][path] = MANIFEST.source_digest(self.source, commit, path)
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        self.benchmark.write_text(json.dumps({
            "source_commit": commit, "source_clean": True, "variant": "http3",
        }), encoding="utf-8")
        result = self.run_manifest(repository=self.source, candidate=commit)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("mesh-transport-http2-consumer names a feature absent", result.stderr)

    def test_dirty_compatibility_source_and_benchmark_are_rejected(self):
        self.benchmark.write_text(json.dumps({
            "source_commit": self.candidate, "source_clean": False, "variant": "http3",
        }))
        self.assertIn("benchmark evidence must contain successful samples", self.run_manifest().stderr)
        self.report["candidate"]["source_sha256"]["vendor/h3"] = "0" * 64
        self.compatibility.write_text(json.dumps(self.report), encoding="utf-8")
        self.assertIn("tested different source at vendor/h3", self.run_manifest().stderr)

    def test_branch_and_unresolvable_previous_release_are_rejected(self):
        self.assertIn("expected a full immutable Git commit", self.run_manifest(candidate="HEAD").stderr)
        self.previous = "0" * 40
        self.assertNotEqual(self.run_manifest().returncode, 0)

    def test_publishable_mesh_package_is_rejected_from_source(self):
        package = self.source / "crates/mesh-cache/Cargo.toml"
        package.write_text(package.read_text(encoding="utf-8").replace("publish = false", "publish = true"), encoding="utf-8")
        commit = self.commit()
        with self.assertRaisesRegex(ValueError, "publish = false"):
            MANIFEST.source_inventory(self.source, commit)

    def test_opted_in_registry_package_keeps_its_source_identity(self):
        workspace = self.source / "Cargo.toml"
        original = workspace.read_text(encoding="utf-8")
        workspace.write_text(
            original + '\n[workspace.metadata.mesh-libraries.package-names]\nmesh-cache = "meshmallow-cache"\n',
            encoding="utf-8",
        )
        workspace.write_text(workspace.read_text(encoding="utf-8").replace(
            '[patch.crates-io]', 'registry-libraries = ["mesh-cache"]\n[patch.crates-io]',
        ), encoding="utf-8")
        package = self.source / "crates/mesh-cache/Cargo.toml"
        package.write_text(package.read_text(encoding="utf-8").replace(
            'name = "mesh-cache"', 'name = "meshmallow-cache"',
        ).replace('publish = false', 'publish = ["crates-io"]'), encoding="utf-8")
        commit = self.commit()
        packages, _, _, _ = MANIFEST.source_inventory(self.source, commit)
        self.assertEqual(packages["mesh-cache"]["package_name"], "meshmallow-cache")

    def test_committed_inventory_requires_the_complete_protocol_patch_set(self):
        workspace = self.source / "Cargo.toml"
        original = workspace.read_text(encoding="utf-8")
        workspace.write_text(
            original.replace(
                'protocol-patches = ["h3", "h3-quinn", "quinn-proto"]',
                'protocol-patches = ["h3", "h3-quinn"]',
            ),
            encoding="utf-8",
        )
        commit = self.commit()
        with self.assertRaisesRegex(ValueError, "all coupled protocol patches"):
            MANIFEST.source_inventory(self.source, commit)


if __name__ == "__main__":
    unittest.main()
