"""Controls for the persistent Cargo target used by crate boundary checks."""

from dataclasses import replace
import json
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
import tomllib
import unittest


SCRIPT = Path(__file__).with_name("check-crate-boundaries.py")
GATE = runpy.run_path(str(SCRIPT))
persistent_target = GATE["persistent_target"]


class PersistentTargetTests(unittest.TestCase):
    def test_context_change_keeps_existing_artifacts(self):
        with TemporaryDirectory() as directory:
            target = Path(directory)
            artifact = target / "existing-library"
            artifact.write_text("cached", encoding="utf-8")

            with persistent_target(target, {"toolchain": "first"}):
                pass
            with persistent_target(target, {"toolchain": "second"}):
                self.assertEqual(artifact.read_text(encoding="utf-8"), "cached")
                marker = target / GATE["TARGET_CONTEXT"]
                self.assertEqual(
                    json.loads(marker.read_text(encoding="utf-8")),
                    {"toolchain": "second"},
                )

    def test_only_new_targets_receive_a_cache_tag(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with persistent_target(root, {}):
                self.assertFalse((root / "CACHEDIR.TAG").exists())
            with persistent_target(root / "new", {}) as created:
                tag = created / "CACHEDIR.TAG"
                self.assertTrue(tag.read_bytes().startswith(b"Signature: 8a477f597d28d172789f06886806bc55"))
                tag.write_text("custom", encoding="utf-8")
            with persistent_target(root / "new", {}):
                self.assertEqual(tag.read_text(encoding="utf-8"), "custom")

    def test_consumer_manifests_use_stable_inputs_outside_the_target(self):
        root = GATE["ROOT"]
        for fixture in (*GATE["FIXTURES"], *GATE["MESH_FIXTURES"]):
            with self.subTest(name=fixture.name):
                manifest = GATE["manifest"](fixture)
                binary, = tomllib.loads(manifest)["bin"]
                self.assertEqual(binary["name"], fixture.name)
                source = Path(binary["path"])
                self.assertEqual(source, fixture.source)
                self.assertTrue(source.is_absolute())
                self.assertTrue(
                    source.is_relative_to(GATE["CONSUMERS"])
                    or source.is_relative_to(root / "crates")
                )
                self.assertIn("fn main(", source.read_text(encoding="utf-8"))
                self.assertEqual(manifest, GATE["manifest"](fixture))

    def test_missing_source_names_the_affected_consumer(self):
        first = GATE["MESH_FIXTURES"][0]
        with TemporaryDirectory() as directory:
            missing = replace(first, source=Path(directory) / "missing.rs")
            with self.assertRaisesRegex(GATE["GateError"], first.name):
                GATE["manifest"](missing)

    def test_active_writer_blocks_a_second_process(self):
        program = """
from pathlib import Path
import runpy
import tomllib
import sys

gate = runpy.run_path(sys.argv[1])
try:
    with gate["persistent_target"](Path(sys.argv[2]), {"toolchain": "second"}):
        pass
except gate["GateError"] as error:
    raise SystemExit(str(error))
"""
        with TemporaryDirectory() as directory:
            with persistent_target(Path(directory), {"toolchain": "first"}):
                second = subprocess.run(
                    [sys.executable, "-I", "-B", "-c", program, str(SCRIPT), directory],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(second.returncode, 1, second.stderr)
                self.assertIn("another active writer", second.stderr)

            with persistent_target(Path(directory), {"toolchain": "second"}):
                pass


if __name__ == "__main__":
    unittest.main()
