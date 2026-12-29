"""Controls for the persistent Cargo target used by crate boundary checks."""

import json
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
