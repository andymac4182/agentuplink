"""Check the standalone command plan without starting Cargo."""

from pathlib import Path
import runpy
import tempfile
import unittest


GATE = runpy.run_path(str(Path(__file__).with_name("check-standalone-packages.py")))


class PackageChecks(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.packages = {}
        for name in (*GATE["PROFILES"], "future-tool"):
            manifest = Path(temporary.name) / name / "Cargo.toml"
            manifest.parent.mkdir()
            manifest.touch()
            manifest.with_name("Cargo.lock").touch()
            self.packages[name] = manifest

    def test_every_new_package_is_formatted_then_linted_without_target_overrides(self):
        plan = list(GATE["commands"](self.packages))
        formatting = list(GATE["commands"](self.packages, format_only=True))
        self.assertEqual(plan[:len(formatting)], formatting)
        self.assertEqual(len(formatting), len(self.packages))
        for manifest in self.packages.values():
            self.assertIn(["cargo", "fmt", "--manifest-path", str(manifest), "--", "--check"],
                          formatting)
            lint = [cmd for cmd in plan[len(formatting):] if str(manifest) in cmd]
            self.assertTrue(lint)
            for cmd in lint:
                self.assertEqual(cmd[:2], ["cargo", "clippy"])
                self.assertIn("--locked", cmd)
                self.assertIn("--all-targets", cmd)
                self.assertNotIn("--target-dir", cmd)
                self.assertEqual(cmd[-3:], ["--", "-D", "warnings"])

    def test_mutually_exclusive_contract_clients_get_separate_checks(self):
        manifest = str(self.packages["redis-contract-probe"])
        lint = [cmd for cmd in GATE["commands"](self.packages)
                if "clippy" in cmd and manifest in cmd]
        self.assertEqual([cmd[cmd.index("--features") + 1] for cmd in lint],
                         ["upstream", "upstream,transport"])

    def test_empty_inventory_stale_profile_and_missing_lock_fail(self):
        with self.assertRaisesRegex(SystemExit, "Missing standalone"):
            list(GATE["commands"]({}))
        lock = self.packages["future-tool"].with_name("Cargo.lock")
        lock.unlink()
        with self.assertRaisesRegex(SystemExit, "Cargo.lock for future-tool"):
            list(GATE["commands"](self.packages))
        del self.packages["redis-contract-probe"]
        with self.assertRaisesRegex(SystemExit, "redis-contract-probe"):
            list(GATE["commands"](self.packages))


if __name__ == "__main__":
    unittest.main()
