"""Offline staging checks using a synthetic committed candidate and Rustdoc tree."""

import hashlib
import importlib.util
import json
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

SCRIPT = Path(__file__).resolve().with_name("stage-mesh-docs.py")
MANIFEST_SPEC = importlib.util.spec_from_file_location(
    "mesh_release_manifest_stage_test", SCRIPT.with_name("mesh-release-manifest.py")
)
MANIFEST = importlib.util.module_from_spec(MANIFEST_SPEC)
MANIFEST_SPEC.loader.exec_module(MANIFEST)
SOURCE_LINKS = (
    "docs/shared-mesh.md",
    "docs/reusable-crates.md",
    "crates/mesh-cache/README.md",
    "crates/mesh-cache-distributed/README.md",
    "crates/mesh-cache-distributed/examples/README.md",
    "crates/mesh-coordination/README.md",
    "crates/mesh-cache-distributed/examples/minimal.rs",
    "crates/mesh-cache-distributed/examples/custom_store.rs",
    "crates/mesh-cache-distributed/examples/disk_tier.rs",
    "crates/mesh-cache-distributed/examples/redis.rs",
    "crates/mesh-cache-distributed/examples/redis_singleflight.rs",
    "crates/mesh-cache-distributed/examples/cache_stack_qualification.rs",
    "crates/mesh-transport/examples/README.md",
    "crates/mesh-transport/examples/authenticated_http2.rs",
    "crates/mesh-cache/Cargo.toml",
    "crates/mesh-transport/Cargo.toml",
)
PROFILE_CONFIGS = {
    name: {
        "features": list(features),
        "default_features": uses_defaults,
        "dependencies": [],
        "target": "host",
    }
    for name, (_, features, uses_defaults) in MANIFEST.REQUIRED_PROFILE_SPECS.items()
}


class MeshDocsStageTests(unittest.TestCase):
    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repository), *args], text=True).strip()

    def git_bytes(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repository), *args])

    def write(self, root, relative, value):
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value, encoding="utf-8")
        return path

    def commit(self, message):
        self.git("add", ".")
        self.git("commit", "-qm", message)
        return self.git("rev-parse", "HEAD")

    def package_snapshot(self, commit):
        return {
            name: {
                "group": "libraries",
                "version": "0.1.0",
                "rust_version": "1.95",
                "tree": self.git("rev-parse", f"{commit}:crates/{name}"),
            }
            for name in ("mesh-cache", "mesh-transport")
        }

    def patch_snapshot(self, commit):
        return {
            name: {
                "path": f"vendor/{name}",
                "version": "0.0.9",
                "tree": self.git("rev-parse", f"{commit}:vendor/{name}"),
            }
            for name in ("h3", "h3-quinn", "quinn-proto")
        }

    def manifest_for(self, release, source, previous, previous_release):
        notes = self.git_bytes("show", f"{source}:docs/mesh-release-notes.md")
        workspace = self.git_bytes("show", f"{source}:Cargo.toml")
        lock = self.git_bytes("show", f"{source}:Cargo.lock")
        return {
            "schema": 1,
            "release": release,
            "source_commit": source,
            "packages": self.package_snapshot(source),
            "protocol_patches": self.patch_snapshot(source),
            "workspace_manifest_sha256": hashlib.sha256(workspace).hexdigest(),
            "workspace_lock_sha256": hashlib.sha256(lock).hexdigest(),
            "previous": {
                "release": previous_release,
                "source_commit": previous,
                "packages": self.package_snapshot(previous),
                "protocol_patches": self.patch_snapshot(previous),
            },
            "notes": {
                "path": "docs/mesh-release-notes.md",
                "sha256": hashlib.sha256(notes).hexdigest(),
            },
            "compatibility": {
                "toolchain": "rustc 1.95.0",
                "profiles": deepcopy(PROFILE_CONFIGS),
            },
            "benchmark": {"samples": 1},
        }

    def write_manifest(self, manifest):
        self.manifest = manifest
        self.write(self.root, "release.json", json.dumps(manifest, sort_keys=True, indent=2) + "\n")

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
members = ["crates/mesh-cache", "crates/mesh-transport"]

[workspace.package]
publish = false

[workspace.metadata.mesh-libraries]
libraries = ["mesh-cache", "mesh-transport"]
compatibility = []
fixtures = ["ninep-wire", "redis-transport"]
protocol-patches = ["h3", "h3-quinn", "quinn-proto"]

[patch.crates-io]
h3 = { path = "vendor/h3" }
h3-quinn = { path = "vendor/h3-quinn" }
quinn-proto = { path = "vendor/quinn-proto" }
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
publish = false

[features]
default = ["store"]
store = []
''',
        )
        self.write(
            self.repository,
            "crates/mesh-transport/Cargo.toml",
            '''[package]
name = "mesh-transport"
version = "0.1.0"
rust-version = "1.95"
publish.workspace = true

[features]
default = ["http3"]
http2 = []
http3 = []
''',
        )
        for name in ("h3", "h3-quinn", "quinn-proto"):
            self.write(
                self.repository,
                f"vendor/{name}/Cargo.toml",
                f'[package]\nname = "{name}"\nversion = "0.0.9"\n',
            )
        for path in SOURCE_LINKS:
            if path not in {"crates/mesh-cache/Cargo.toml", "crates/mesh-transport/Cargo.toml"}:
                self.write(self.repository, path, f"# {path}\n")
        self.write(self.repository, "crates/mesh-cache/src/lib.rs", "//! Initial cache API.\n")
        self.write(self.repository, "crates/mesh-transport/src/lib.rs", "//! Initial transport API.\n")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Ancestor notes\n")
        self.base = self.commit("older supported source")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Predecessor notes\n")
        self.previous = self.commit("manifest predecessor source")
        self.write(self.repository, "crates/mesh-cache/src/lib.rs", "//! Candidate cache API.\n")
        self.write(self.repository, "docs/mesh-release-notes.md", "# Candidate notes\n")
        self.candidate = self.commit("candidate API")

        self.rustdoc = self.root / "rustdoc"
        self.write(
            self.rustdoc,
            "index.html",
            '<!doctype html><a href="mesh_cache/index.html#cache">cache</a>'
            '<a href="mesh_transport/index.html#identity">transport</a>',
        )
        self.write(self.rustdoc, "static.files/rustdoc.css", "body {}\n")
        self.write(
            self.rustdoc,
            "mesh_cache/index.html",
            '<!doctype html><link rel="stylesheet" href="../static.files/rustdoc.css">'
            '<a href="../mesh_transport/index.html#identity">transport</a>'
            '<a href="https://docs.rs/bytes/1.0.0/bytes/">bytes dependency</a>'
            '<h1 id="cache">mesh-cache</h1>',
        )
        self.write(
            self.rustdoc,
            "mesh_transport/index.html",
            '<!doctype html><link rel="stylesheet" href="../static.files/rustdoc.css">'
            '<a href="../mesh_cache/index.html#cache">cache</a>'
            '<h1 id="identity">mesh-transport</h1>',
        )
        self.output = self.root / "staging"
        self.manifest_path = self.root / "release.json"

        self.git("checkout", "-q", self.previous)
        self.write_manifest(self.manifest_for("0.1.0", self.previous, self.base, "0.0.9"))
        staged_old = self.run_stage()
        self.assertEqual(staged_old.returncode, 0, staged_old.stderr)
        old_page = self.output / "versions" / "0.1.0" / "index.html"
        older_source_link = (
            f'<li><a href="https://github.com/andymac4182/agentuplink/blob/{self.previous}/'
            'crates/mesh-transport/examples/authenticated_http2.rs">Authenticated HTTP/2 example</a></li>'
        )
        old_contents = old_page.read_text(encoding="utf-8")
        self.assertIn(older_source_link, old_contents)
        old_contents = old_contents.replace('<meta name="mesh-doc-stage-schema" content="2">\n', "")
        old_page.write_text(old_contents.replace(older_source_link, ""), encoding="utf-8")
        self.git("checkout", "-q", self.candidate)
        self.write_manifest(self.manifest_for("0.1.1", self.candidate, self.previous, "0.1.0"))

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
        self.assertIn("mesh-cache-minimal-consumer", page)
        self.assertIn('Enabled defaults</th>', page)
        self.assertIn('<td><code>[]</code></td><td><code>[&quot;http2&quot;]</code></td>', page)
        self.assertIn("publish = false", page)
        self.assertIn("not evidence of a published", page)
        for path in SOURCE_LINKS:
            self.assertIn(f"/blob/{self.candidate}/{path}", page)

        selector = (self.output / "staging.html").read_text(encoding="utf-8")
        self.assertIn("versions/0.1.0/index.html", selector)
        self.assertIn('value="versions/0.1.1/index.html" selected', selector)
        self.assertIn('name="mesh-doc-selected-release" content="0.1.1"', selector)
        self.assertEqual(selector.count(" selected>"), 1)
        self.assertIn("local Git-source review", selector)

    def test_check_verifies_version_links_and_exactly_one_selected_version(self):
        staged = self.run_stage()
        self.assertEqual(staged.returncode, 0, staged.stderr)
        checked = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(checked.returncode, 0, checked.stderr)

        selector = self.output / "staging.html"
        original_selector = selector.read_bytes()
        selector.write_text(
            '<select id="mesh-version-selector">'
            '<option value="versions/0.1.0/index.html" selected></option>'
            '<option value="versions/0.1.1/index.html" selected></option>'
            "</select>",
            encoding="utf-8",
        )
        rejected = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("select exactly one staged version", rejected.stderr)

        selector.write_text(
            '<select id="mesh-version-selector">'
            '<option value="versions/missing/index.html" selected></option>'
            "</select>",
            encoding="utf-8",
        )
        rejected = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("version selector", rejected.stderr)

        selector.write_text(
            '<meta name="mesh-doc-selector-schema" content="2">'
            '<meta name="mesh-doc-selected-release" content="0.1.1">'
            '<select id="mesh-version-selector">'
            '<option value="versions/0.1.0/index.html" selected></option>'
            '<option value="versions/0.1.1/index.html"></option>'
            "</select>",
            encoding="utf-8",
        )
        rejected = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("selected version differs", rejected.stderr)

        selector.write_bytes(original_selector)
        page = self.output / "versions" / "0.1.1" / "index.html"
        page_text = page.read_text(encoding="utf-8")
        page_text = page_text.replace(
            f"/blob/{self.candidate}/docs/shared-mesh.md",
            f"/blob/{self.previous}/docs/shared-mesh.md",
        )
        page.write_text(page_text, encoding="utf-8")
        rejected = subprocess.run(
            [sys.executable, SCRIPT, "--repository", self.repository, "--output", self.output, "--check"],
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("version source link is not bound", rejected.stderr)

    def test_staging_requires_clean_head_and_rejects_version_mutation(self):
        self.write(self.repository, "untracked.txt", "dirty\n")
        dirty = self.run_stage()
        self.assertNotEqual(dirty.returncode, 0)
        self.assertIn("worktree must be clean", dirty.stderr)
        (self.repository / "untracked.txt").unlink()

        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        self.manifest["benchmark"]["samples"] = 2
        self.write_manifest(self.manifest)
        conflict = self.run_stage()
        self.assertNotEqual(conflict.returncode, 0)
        self.assertIn("different release identity", conflict.stderr)

    def test_restage_keeps_historical_pages_and_selects_the_requested_version(self):
        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        page = self.output / "versions" / "0.1.1" / "index.html"
        original = page.read_bytes()
        original_manifest = json.loads(self.manifest_path.read_bytes())

        newer = dict(original_manifest)
        newer["release"] = "0.1.2"
        self.write_manifest(newer)
        added = self.run_stage()
        self.assertEqual(added.returncode, 0, added.stderr)
        self.assertTrue((self.output / "versions" / "0.1.2").is_dir())

        self.write_manifest(original_manifest)
        repeat = self.run_stage()
        self.assertEqual(repeat.returncode, 0, repeat.stderr)
        self.assertEqual(page.read_bytes(), original)
        selector = (self.output / "staging.html").read_text(encoding="utf-8")
        self.assertIn('value="versions/0.1.1/index.html" selected', selector)
        self.assertEqual(selector.count(" selected>"), 1)

    def test_cargo_rustdoc_links_to_the_pinned_sources_and_dependency_docs(self):
        self.write(
            self.repository, "Cargo.lock",
            'version = 4\n[[package]]\nname = "tracing"\nversion = "0.1.45"\n'
            '[[package]]\nname = "tokio"\nversion = "1.55.1"\n',
        )
        self.write(self.repository, "crates/mesh-cache/README.md",
                   "[transport](../mesh-transport) and [store](src/lib.rs)\n")
        pin = self.commit("source links for the embedded readme")
        self.write_manifest(self.manifest_for("0.1.2", pin, self.candidate, "0.1.1"))
        self.rustdoc.joinpath("index.html").unlink()
        self.write(self.rustdoc, "help.html", '<a href="./index.html">crates</a>')
        content = (
            '<meta name="generator" content="rustdoc">'
            '<h1 id="cache">cache</h1>'
            '<a href="../mesh-transport">transport</a><a href="src/lib.rs">store</a>'
            '<a href="dispatcher#setting-the-default-subscriber">default</a>'
            '<a href="super::Subscriber">Subscriber</a>'
            '<a href="AsyncWrite::poll_write">poll_write</a>'
            '<a href="#impl-Borrow%3CT%3E" id="impl-Borrow%3CT%3E">impl</a>'
            '<a href="../src/mesh_cache/lib.rs.html#3-4">source</a>'
        )
        self.write(self.rustdoc, "mesh_cache/index.html", content)
        self.write(self.rustdoc, "src/mesh_cache/lib.rs.html",
                   '<meta name="generator" content="rustdoc"><a id=3></a><a id=4></a>')
        trait = ('<meta name="generator" content="rustdoc"><div id="implementors-list"></div>'
                 '<script src="../trait.impl/mesh_cache/trait.Store.js" async></script>')
        self.write(self.rustdoc, "mesh_cache/trait.Store.html", trait)
        for _ in range(2):
            result = self.run_stage()
            self.assertEqual(result.returncode, 0, result.stderr)
        api = self.output / "versions/0.1.2/api"
        self.assertFalse((self.rustdoc / "index.html").exists())
        self.assertEqual((self.rustdoc / "mesh_cache/index.html").read_text(), content)
        self.assertIn('href="mesh_cache/index.html"', (api / "index.html").read_text())
        staged = (api / "mesh_cache/index.html").read_text()
        self.assertIn(f"/tree/{pin}/crates/mesh-transport", staged)
        self.assertIn(f"/blob/{pin}/crates/mesh-cache/src/lib.rs", staged)
        self.assertIn("/tracing/0.1.45/tracing/dispatcher/index.html#setting-the-default-subscriber", staged)
        self.assertIn("/tracing/0.1.45/tracing/trait.Subscriber.html", staged)
        self.assertIn("/tokio/1.55.1/tokio/io/trait.AsyncWrite.html#tymethod.poll_write", staged)
        self.assertNotIn("trait.Store.js", (api / "mesh_cache/trait.Store.html").read_text())

    def test_dependency_links_require_a_known_path_and_a_unique_pin(self):
        for href, message in (("super::Subscriber", "no unique locked dependency"),
                              ("UnknownTrait::write", "unresolved Rustdoc path")):
            with self.subTest(href=href):
                self.write(self.rustdoc, "mesh_cache/trait.Store.html",
                           f'<meta name="generator" content="rustdoc"><a href="{href}">ref</a>')
                result = self.run_stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)

    def test_readme_must_point_at_a_committed_source(self):
        self.write(self.repository, "crates/mesh-cache/README.md", "[missing](src/missing.rs)\n")
        pin = self.commit("broken embedded source link")
        self.write_manifest(self.manifest_for("0.1.2", pin, self.candidate, "0.1.1"))
        self.write(self.rustdoc, "mesh_cache/index.html",
                   '<meta name="generator" content="rustdoc"><a href="src/missing.rs">missing</a>')
        result = self.run_stage()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("src/missing.rs", result.stderr)
        self.assertFalse((self.output / "versions/0.1.2").exists())

    def test_supplied_index_and_real_trait_scripts_are_preserved(self):
        page = ('<meta name="generator" content="rustdoc"><div id="implementors-list"></div>'
                '<script src="../trait.impl/mesh_cache/trait.Store.js" async></script>')
        self.write(self.rustdoc, "mesh_cache/trait.Store.html", page)
        self.write(self.rustdoc, "trait.impl/mesh_cache/trait.Store.js", "registerImplementors({})")
        staged = self.run_stage()
        self.assertEqual(staged.returncode, 0, staged.stderr)
        api = self.output / "versions/0.1.1/api"
        self.assertEqual((api / "index.html").read_bytes(), (self.rustdoc / "index.html").read_bytes())
        self.assertEqual((api / "mesh_cache/trait.Store.html").read_text(), page)

    def test_real_source_range_checks_both_endpoints_and_order(self):
        source = '<meta name="generator" content="rustdoc"><a id=1></a><a id=3></a>'
        self.write(self.rustdoc, "src/mesh_cache/lib.rs.html", source)
        for fragment in ("1-4", "2-3", "3-1"):
            with self.subTest(fragment=fragment):
                self.write(self.rustdoc, "help.html",
                           f'<a href="src/mesh_cache/lib.rs.html#{fragment}">invalid</a>')
                result = self.run_stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("broken local documentation anchor", result.stderr)

    def test_missing_trait_assets_and_unrelated_source_paths_still_fail(self):
        for link in ('<script src="../trait.impl/mesh_cache/trait.Other.js" async></script>',
                     '<script src="../static.files/missing.js" async></script>',
                     '<a href="src/missing.rs">missing source</a>'):
            with self.subTest(link=link):
                self.write(self.rustdoc, "mesh_cache/trait.Store.html",
                           '<meta name="generator" content="rustdoc">'
                           '<div id="implementors-list"></div>' + link)
                result = self.run_stage()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("broken local documentation link", result.stderr)

    def test_rustdoc_cross_crate_missing_link_rolls_back_the_selector(self):
        first = self.run_stage()
        self.assertEqual(first.returncode, 0, first.stderr)
        selector = self.output / "staging.html"
        original = selector.read_bytes()
        newer = dict(self.manifest)
        newer["release"] = "0.1.2"
        self.write_manifest(newer)
        page = self.rustdoc / "mesh_cache" / "index.html"
        page.write_text(
            page.read_text(encoding="utf-8")
            + '<a href="../mesh_transport/missing.html#identity">missing crate page</a>',
            encoding="utf-8",
        )
        rejected = self.run_stage()

        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("broken local documentation link", rejected.stderr)
        self.assertEqual(selector.read_bytes(), original)
        self.assertFalse((self.output / "versions" / "0.1.2").exists())

    def test_manifest_rejects_a_different_current_protocol_patch_tree(self):
        self.manifest["protocol_patches"]["h3"]["tree"] = "0" * 40
        self.write_manifest(self.manifest)
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("protocol patch differs for h3", rejected.stderr)
        self.assertFalse((self.output / "versions" / "0.1.1").exists())

    def test_manifest_rejects_profile_names_that_do_not_match_actual_features(self):
        self.manifest["compatibility"]["profiles"]["mesh-transport-http2-consumer"]["features"] = ["http3"]
        self.write_manifest(self.manifest)
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("Git-source consumer configuration", rejected.stderr)
        self.assertFalse((self.output / "versions" / "0.1.1").exists())

    def test_manifest_rejects_stale_candidate_and_unbound_predecessor_snapshot(self):
        stale = self.manifest_for("0.1.1", self.previous, self.base, "0.0.9")
        self.write_manifest(stale)
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("candidate identity must equal committed HEAD", rejected.stderr)

        self.write_manifest(self.manifest_for("0.1.1", self.candidate, self.previous, "0.1.0"))
        self.manifest["previous"]["packages"]["mesh-cache"]["version"] = "9.9.9"
        self.write_manifest(self.manifest)
        rejected = self.run_stage()
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn("predecessor package snapshot differs", rejected.stderr)
        self.assertFalse((self.output / "versions" / "0.1.1").exists())


if __name__ == "__main__":
    unittest.main()
