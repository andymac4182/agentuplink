"""Static staging checks using an isolated synthetic committed candidate."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("stage-mesh-docs.py")
GUIDES = (
    "docs/shared-mesh.md",
    "docs/reusable-crates.md",
    "crates/mesh-cache/README.md",
    "crates/mesh-cache-distributed/README.md",
    "crates/mesh-coordination/README.md",
    "crates/mesh-cache-distributed/examples/custom_store.rs",
    "crates/mesh-cache-distributed/examples/redis.rs",
)
PROFILES = (
    "mesh-cache-default-consumer",
    "mesh-cache-minimal-consumer",
    "mesh-transport-http2-consumer",
    "mesh-transport-http3-consumer",
    "mesh-transport-http2-http3-consumer",
)


class MeshDocsStageTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repository), *args], text=True).strip()

    def write(self, root, relative, value):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def package(self, commit):
        tree = self.git("rev-parse", f"{commit}:crates/mesh-cache")
        return {
            "mesh-cache": {
                "group": "libraries",
                "version": "0.1.0",
                "rust_version": "1.95",
                "tree": tree,
            }
        }

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="mesh-doc-stage-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        subprocess.run(["git", "init", "-q", str(self.repository)], check=True)
        self.git("config", "user.name", "Mesh doc fixture")
        self.git("config", "user.email", "mesh-doc-fixture@example.invalid")
        self.write(
            self.repository,
            "Cargo.toml",
            '''[workspace]
members = ["crates/mesh-cache"]
[workspace.metadata.mesh-libraries]
libraries = ["mesh-cache"]
compatibility = []
fixtures = []
protocol-patches = ["h3"]
[patch.crates-io]
h3 = { path = "vendor/h3" }
''',
        )
        self.write(self.repository, "Cargo.lock", "version = 4\n")
        self.write(
            self.repository,
            "crates/mesh-cache/Cargo.toml",
            '''[package]
name = "mesh-cache"
version = "0.1.0"
rust-version = "1.95"
''',
        )
        self.write(self.repository, "vendor/h3/Cargo.toml",
                   '[package]\nname = "h3"\nversion = "0.0.9"\n')
        for path in GUIDES:
            self.write(self.repository, path, f"# {path}\n")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Ancestor notes\n")
        self.base = self.commit("older supported source")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Previous notes\n")
        self.previous = self.commit("previous supported release")
        self.write(self.repository, "crates/mesh-cache/src/lib.rs", "//! Candidate API.\n")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Candidate notes\n")
        self.candidate = self.commit("candidate API")
        previous_packages = self.package(self.previous)
        candidate_packages = self.package(self.candidate)
        notes = self.repository / "docs/mesh-release-notes.md"
        self.manifest = {
            "schema": 1,
            "release": "0.1.1",
            "source_commit": self.candidate,
            "packages": candidate_packages,
            "protocol_patches": {
                "h3": {
                    "path": "vendor/h3",
                    "version": "0.0.9",
                    "tree": self.git("rev-parse", f"{self.candidate}:vendor/h3"),
                },
            },
            "workspace_manifest_sha256": hashlib.sha256((self.repository / "Cargo.toml").read_bytes()).hexdigest(),
            "workspace_lock_sha256": hashlib.sha256((self.repository / "Cargo.lock").read_bytes()).hexdigest(),
            "previous": {
                "release": "0.1.0",
                "source_commit": self.previous,
                "packages": previous_packages,
                "protocol_patches": {},
            },
            "notes": {
                "path": "docs/mesh-release-notes.md",
                "sha256": hashlib.sha256(notes.read_bytes()).hexdigest(),
            },
            "compatibility": {
                "toolchain": "rustc 1.95.0",
                "profiles": {name: {"features": [], "default_features": {}} for name in PROFILES},
            },
            "benchmark": {"samples": 1},
        }
        self.manifest_path = self.root / "release.json"
        self.write(self.root, "release.json", json.dumps(self.manifest, sort_keys=True, indent=2) + "\n")
        self.rustdoc = self.root / "rustdoc"
        self.write(self.rustdoc, "index.html", '<!doctype html><a href="mesh_cache/index.html">mesh-cache</a>')
        self.write(self.rustdoc, "static.css", "body {}\n")
        self.write(
            self.rustdoc,
            "mesh_cache/index.html",
            '<!doctype html><link rel="stylesheet" href="../static.css"><h1 id="mesh-cache">mesh-cache</h1>',
        )
        self.output = self.root / "staging"
        old = self.output / "versions" / "0.1.0"
        old_manifest = {
            "release": "0.1.0",
            "source_commit": self.previous,
            "packages": {"mesh-cache": {}},
        }
        self.write(old, "release-manifest.json", json.dumps(old_manifest))
        self.write(old, "index.html", '<!doctype html><a href="api/mesh_cache/index.html">old API</a>')
        self.write(old / "api" / "mesh_cache", "index.html", '<!doctype html><h1>old API</h1>')

    def run_stage(self, *extra):
        return subprocess.run(
            [
                sys.executable,
                SCRIPT,
                "--repository",
                self.repository,
                "--manifest",
                self.manifest_path,
                "--rustdoc",
                self.rustdoc,
                "--output",
                self.output,
                *extra,
            ],
            capture_output=True,
            text=True,
        )

    def test_stages_candidate_and_preserves_previous_version(self):
        old_page = self.output / "versions" / "0.1.0" / "index.html"
        old_before = old_page.read_bytes()
        staged = self.run_stage()
        self.assertEqual(staged.returncode, 0, staged.stderr)
        self.assertEqual(old_page.read_bytes(), old_before)
        candidate = self.output / "versions" / "0.1.1"
        self.assertTrue((candidate / "api" / "mesh_cache" / "index.html").is_file())
        page = (candidate / "index.html").read_text(encoding="utf-8")
        self.assertIn(self.candidate, page)
        self.assertIn(f"/blob/{self.candidate}/docs/shared-mesh.md", page)
        self.assertIn("../../staging.html", page)
        selector = (self.output / "staging.html").read_text(encoding="utf-8")
        self.assertIn("versions/0.1.0/index.html", selector)
        self.assertIn("versions/0.1.1/index.html", selector)
        self.assertIn("local release review", selector)

    def test_check_verifies_version_links_and_selector(self):
        staged = self.run_stage()
        self.assertEqual(staged.returncode, 0, staged.stderr)
        checked = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)
        selector = self.output / "staging.html"
        selector.write_text('<select id="mesh-version-selector"><option value="versions/missing/index.html"></option></select>')
        rejected = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("version selector", rejected.stderr)

    def test_staging_requires_clean_head_and_rejects_version_mutation(self):
        self.write(self.repository, "untracked.txt", "dirty\n")
        dirty = self.run_stage()
        self.assertNotEqual(dirty.returncode, 0)
        self.assertIn("worktree must be clean", dirty.stderr)
        (self.repository / "untracked.txt").unlink()

        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.manifest["benchmark"]["samples"] = 2
        self.write(self.root, "release.json", json.dumps(self.manifest, sort_keys=True, indent=2) + "\n")
        conflict = self.run_stage()
        self.assertNotEqual(conflict.returncode, 0)
        self.assertIn("different release identity", conflict.stderr)

    def test_restage_remains_identical_after_another_version_is_added(self):
        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        page = self.output / "versions" / "0.1.1" / "index.html"
        original = page.read_bytes()
        manifest = self.manifest_path.read_text()
        self.manifest["release"] = "0.1.2"
        self.manifest_path.write_text(json.dumps(self.manifest))
        added = self.run_stage()
        self.assertEqual(added.returncode, 0, added.stderr)

        self.manifest_path.write_text(manifest)
        repeat = self.run_stage()
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertEqual(page.read_bytes(), original)
        self.assertTrue((self.output / "versions" / "0.1.2").is_dir())

    def test_bad_local_link_leaves_the_existing_stage_intact(self):
        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        selector = self.output / "staging.html"
        original = selector.read_bytes()
        self.manifest["release"] = "0.1.2"
        self.manifest_path.write_text(json.dumps(self.manifest))
        page = self.rustdoc / "mesh_cache" / "index.html"
        page.write_text(page.read_text() + '<a href="missing.html">Missing</a>')
        rejected = self.run_stage()

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("broken local documentation link", rejected.stderr)
        self.assertEqual(selector.read_bytes(), original)
        self.assertFalse((self.output / "versions" / "0.1.2").exists())

    def test_manifest_rejects_a_different_protocol_patch_tree(self):
        self.manifest["protocol_patches"]["h3"]["tree"] = "0" * 40
        self.manifest_path.write_text(json.dumps(self.manifest))
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("protocol patch differs for h3", rejected.stderr)
        self.assertFalse((self.output / "versions" / "0.1.1").exists())

    def test_manifest_for_another_committed_revision_is_rejected(self):
        wrong = dict(self.manifest)
        wrong["source_commit"] = self.previous
        wrong["packages"] = self.package(self.previous)
        previous_notes = subprocess.check_output(
            ["git", "-C", str(self.repository), "show", f"{self.previous}:docs/mesh-release-notes.md"]
        )
        wrong["notes"] = {
            "path": "docs/mesh-release-notes.md",
            "sha256": hashlib.sha256(previous_notes).hexdigest(),
        }
        wrong["previous"] = {
            "release": "0.0.9",
            "source_commit": self.base,
            "packages": self.package(self.base),
            "protocol_patches": {},
        }
        self.write(self.root, "release.json", json.dumps(wrong, sort_keys=True, indent=2) + "\n")
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("candidate identity must equal committed HEAD", rejected.stderr)


if __name__ == "__main__":
    unittest.main()
