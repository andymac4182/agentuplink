"""Check the optional Mac launchers in a disposable home directory."""

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
SPEC = importlib.util.spec_from_file_location("demo_operator", ROOT / "operator.py")
demo = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo)


class TerminalShortcuts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve()
        self.enterContext(patch.object(Path, "home", return_value=self.home))
        self.bin = self.home / ".local/bin"
        self.bundle = self.home / "a demo with spaces"
        self.bundle.mkdir(mode=0o700)

    def test_existing_finder_launchers_remain_the_targets_after_an_update(self):
        for label in demo.TERMINAL_NAMES:
            command = self.bundle / (label + ".command")
            command.write_text("#!/bin/sh\nexit 0\n")
            command.chmod(0o700)
        demo.install_terminal_shortcuts(self.bundle, demo.TERMINAL_NAMES)
        demo._put(self.bundle / "Approve phone.command", "#!/bin/sh\necho updated\n", 0o700)
        demo.install_terminal_shortcuts(self.bundle, demo.TERMINAL_NAMES)
        for label, name in demo.TERMINAL_NAMES.items():
            self.assertRegex(name, r"^agentuplink-[a-z-]+$")
            self.assertTrue((self.bin / name).samefile(self.bundle / (label + ".command")))
        result = subprocess.check_output(["agentuplink-approve"], cwd=self.home,
                                         env={"PATH": str(self.bin)}, text=True)
        self.assertEqual(result, "updated\n")

    def test_preserve_unrelated_files_and_links_even_if_the_target_is_missing(self):
        self.bin.mkdir(mode=0o700, parents=True)
        taken = self.bin / "agentuplink-call"
        for dangling in (False, True):
            if dangling:
                taken.symlink_to(self.home / "absent")
            else:
                taken.write_text("existing")
            with self.assertRaises(FileExistsError):
                demo.install_terminal_shortcuts(self.bundle, ["Approve phone", "Call hosted group"])
            self.assertEqual(list(self.bin.iterdir()), [taken])
            self.assertEqual(taken.is_symlink(), dangling)
            if not dangling:
                self.assertEqual(taken.read_text(), "existing")
            taken.unlink()

    def test_no_install_into_redirected_or_shared_directories(self):
        local = self.home / ".local"
        local.symlink_to(self.bundle, target_is_directory=True)
        with self.assertRaises(ValueError):
            demo.install_terminal_shortcuts(self.bundle, ["Approve phone"])
        self.assertFalse((self.bundle / "bin").exists())
        local.unlink()
        self.bin.mkdir(parents=True)
        self.bin.chmod(0o777)
        with self.assertRaises(ValueError):
            demo.install_terminal_shortcuts(self.bundle, ["Approve phone"])
        self.assertEqual(list(self.bin.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
