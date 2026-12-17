"""Check the optional Mac launchers in a disposable home directory."""

import importlib.util
from pathlib import Path
import shutil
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


class HostedGroup(unittest.TestCase):
    def run_shortcut(self, backend):
        group = "77777777-7777-4777-8777-777777777777"
        service = "88888888-8888-4888-8888-888888888888"
        # Test the generated body on the Mac's actual shell where available.
        # Stub the issuer and HTTP client so this never needs a private bundle.
        shell = shutil.which("zsh") or "/bin/bash"
        checks = r"""
set -euo pipefail
scripts=.
python3() {
  echo 'issuer ran' >&2
  echo synthetic
}
curl() {
  if [[ "$*" == "-q --version" ]]; then
    echo "curl 8.20.0 (test) libcurl/8.20.0 $backend"
    return
  fi
  [[ "$1" == -q && "$*" == *"--proto =https"* && "$*" == *"--tlsv1.3"* ]]
  [[ "$*" == *"--curves X25519MLKEM768"* && "$*" == *"-H @-"* ]]
  [[ "$*" != *"synthetic"* && -z "${SSLKEYLOGFILE-}" ]]
  [[ "$*" == *"X-Exit-Node-Group-ID: $group"* && "$*" == *"X-Service-ID: $service"* ]]
  [[ "$*" == *"https://demo.example.test:8443/status?detail=1" ]]
  IFS= read -r header
  [[ "$header" == "Authorization: Bearer synthetic" ]]
  echo 'request passed'
}
"""
        command = demo._group_command("demo.example.test", group, service)
        return subprocess.run([shell, "-f", "-c", checks + command],
                              env={"PATH": "/usr/bin:/bin", "group": group, "service": service,
                                   "backend": backend, "SSLKEYLOGFILE": "unexpected"},
                              capture_output=True, text=True, timeout=5)

    def test_hybrid_curl_sends_two_group_requests(self):
        result = self.run_shortcut("OpenSSL/3.6.4")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("request passed"), 2)
        self.assertEqual(result.stderr.count("issuer ran"), 2)

    def test_unsupported_tls_backend_never_issues_a_token(self):
        for backend in ("LibreSSL/3.3.6", "OpenSSL/3.4.1"):
            with self.subTest(backend=backend):
                result = self.run_shortcut(backend)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("OpenSSL 3.5", result.stderr)
                self.assertNotIn("issuer ran", result.stderr)
                self.assertNotIn("request passed", result.stdout)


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
