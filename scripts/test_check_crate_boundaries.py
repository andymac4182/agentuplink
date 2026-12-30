"""Controls for the persistent Cargo target used by crate boundary checks."""

from dataclasses import replace
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory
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

    def test_reuse_preserves_mtime_and_source_edits_replace_only_one_profile(self):
        first, second = GATE["MESH_FIXTURES"][:2]
        source = GATE["consumer_source"]
        with TemporaryDirectory() as directory:
            with persistent_target(Path(directory), {}) as target:
                a = source(target, first)
                b = source(target, second)
                os.utime(a, (1, 1))
                os.utime(b, (1, 1))
                self.assertEqual(source(target, first).stat().st_mtime, 1)
                edited = replace(first, source=first.source + "\n// changed\n")
                self.assertEqual(source(target, edited), a)
                self.assertEqual(a.read_text(encoding="utf-8"), edited.source)
                self.assertGreater(a.stat().st_mtime, 1)
                self.assertEqual(source(target, second).stat().st_mtime, 1)
                self.assertEqual(source(target, first).read_text(encoding="utf-8"), first.source)

    @unittest.skipIf(os.name == "nt", "local symlink controls")
    def test_restored_target_cannot_redirect_a_consumer_source(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with persistent_target(root / "cache", {}) as target:
                (target / ".boundary-consumers").symlink_to(root, target_is_directory=True)
                with self.assertRaises(GATE["GateError"]):
                    GATE["consumer_source"](target, GATE["MESH_FIXTURES"][0])

    def test_active_writer_blocks_a_second_process(self):
        program = """
from pathlib import Path
import runpy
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
