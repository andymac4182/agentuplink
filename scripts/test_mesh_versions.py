#!/usr/bin/env python3
"""Exercise mesh version rules with a disposable Cargo workspace."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest

CHECK = runpy.run_path(str(Path(__file__).with_name("check-mesh-versions.py")))["check"]


class MeshVersionTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.root.joinpath("Cargo.toml").write_text(
            """[workspace]
resolver = "3"
members = ["crates/mesh-cache", "crates/ninep-wire", "crates/redis-transport"]
[workspace.metadata.mesh-libraries]
libraries = ["mesh-cache", "ninep-wire", "redis-transport"]
compatibility = []
fixtures = []
protocol-patches = []
""",
            encoding="utf-8",
        )
        self.package("mesh-cache", 'version = "0.1.0"')
        self.package("ninep-wire", 'version = "0.1.0"')
        self.dependent("0.1.0", "0.1.0")
        self.lock()

    def package(self, name, version, dependencies=""):
        crate = self.root / "crates" / name
        (crate / "src").mkdir(parents=True, exist_ok=True)
        (crate / "src" / "lib.rs").touch()
        (crate / "Cargo.toml").write_text(
            f'[package]\nname = "{name}"\n{version}\nedition = "2024"\n{dependencies}',
            encoding="utf-8",
        )

    def dependent(self, version, requirement):
        self.package(
            "redis-transport",
            f'version = "{version}"',
            f'[dependencies]\nmesh-cache = {{ path = "../mesh-cache", version = "{requirement}" }}\n',
        )

    def lock(self):
        subprocess.run(["cargo", "generate-lockfile", "--offline"], cwd=self.root, check=True)

    def checked(self):
        with redirect_stdout(StringIO()):
            CHECK(self.root, "cargo")

    def test_patch_changes_only_one_package(self):
        original = self.root / "crates" / "redis-transport" / "Cargo.toml"
        before = original.read_bytes()
        self.package("mesh-cache", 'version = "0.1.1"')
        self.lock()
        self.checked()
        self.assertEqual(original.read_bytes(), before)

    def test_break_requires_affected_dependent_to_advance(self):
        self.package("mesh-cache", 'version = "0.2.0"')
        with self.assertRaisesRegex(ValueError, "failed to select a version"):
            self.checked()

        self.dependent("0.2.0", "0.2.0")
        self.lock()
        self.checked()

    def test_rejects_inherited_release_versions(self):
        self.package("mesh-cache", "version.workspace = true")
        with self.assertRaisesRegex(ValueError, "explicit, independent package version"):
            self.checked()

    def test_renamed_package_keeps_its_source_directory(self):
        root_manifest = self.root / "Cargo.toml"
        with root_manifest.open("a", encoding="utf-8") as manifest:
            manifest.write('\n[workspace.metadata.mesh-libraries.package-names]\nmesh-cache = "meshmallow-cache"\n')
        cache_manifest = self.root / "crates/mesh-cache/Cargo.toml"
        cache_manifest.write_text(cache_manifest.read_text().replace('name = "mesh-cache"', 'name = "meshmallow-cache"'))
        consumer_manifest = self.root / "crates/redis-transport/Cargo.toml"
        consumer_manifest.write_text(
            consumer_manifest.read_text().replace("mesh-cache = {", 'mesh-cache = { package = "meshmallow-cache",')
        )
        self.lock()
        self.checked()

    def test_path_dependency_requires_a_version_requirement(self):
        self.package("redis-transport", 'version = "0.1.0"',
                     '[dependencies]\nmesh-cache = { path = "../mesh-cache" }\n')
        with self.assertRaisesRegex(ValueError, "path and version requirement"):
            self.checked()


if __name__ == "__main__":
    unittest.main()
