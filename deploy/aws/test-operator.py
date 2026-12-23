"""Check the optional Mac launchers in a disposable home directory."""

import importlib.util
import json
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

    def test_load_upgrade_is_private_and_does_not_start_a_test(self):
        group = "77777777-7777-4777-8777-777777777777"
        service = "88888888-8888-4888-8888-888888888888"
        (self.bundle / "manifest.json").write_text('{"synthetic":true}')
        old = self.bundle / "Check hosted demo.command"
        old.write_text("keep")
        for bad_host in ("other.example.test", "demo.agentuplink.dev.example.test"):
            with self.assertRaises(ValueError):
                demo.install_load(self.bundle, bad_host, group, service)
        for _ in range(2):
            demo.install_load(self.bundle, demo.LOAD_DOMAIN, group, service, terminal_shortcuts=True)
        meta = self.bundle / "load-targets.json"
        self.assertEqual(meta.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(meta.read_text()), dict(domain=demo.LOAD_DOMAIN, group=group, service=service))
        self.assertEqual(old.read_text(), "keep")
        self.assertEqual((self.bin / "agentuplink-load").stat().st_mode & 0o777, 0o700)
        script = self.bundle / "app/http-load/scripts/http-load.py"
        # Help does not load optional fixtures. Check the upgraded bundle
        # contains the same modules outside the source checkout.
        for name in ("http_load_udp.py", "http_load_redis_probe.py"):
            helper = script.with_name(name)
            self.assertEqual(helper.read_bytes(), (ROOT.parents[1] / "scripts" / name).read_bytes())
        help_text = subprocess.check_output([sys.executable, "-IB", str(script), "--help"], text=True)
        self.assertIn("local,aws,laptop", help_text)
        self.assertIn("--tunnel-transport", help_text)
        self.assertIn("--redis-probe", help_text)
        self.assertIn("capacity", help_text)
        self.assertIn("recovery --help", help_text)
        command = [sys.executable, "-IB", str(script)]
        if Path("/bin/zsh").exists():
            subprocess.run(["/bin/zsh", "-n", str(self.bin / "agentuplink-load")], check=True)
            if sys.platform == "darwin":
                command = [str(self.bin / "agentuplink-load")]
        recovery = subprocess.check_output([*command, "recovery", "--help"], text=True)
        self.assertIn("--after-kib", recovery)
        self.assertIn("--http-window-kib", recovery)
        fleet = subprocess.check_output([*command, "fleet", "--help"], text=True)
        self.assertIn("--connected", fleet)
        loss = subprocess.check_output([*command, "fleet", "recovery", "--help"], text=True)
        self.assertIn("--after-kib", loss)
        self.assertIn("--connected", loss)

    def test_local_release_pair_is_separate_verified_and_switches_together(self):
        args = (self.bundle, demo.LOAD_DOMAIN, "77777777-7777-4777-8777-777777777777",
                "88888888-8888-4888-8888-888888888888")
        (self.bundle / "manifest.json").write_text('{"synthetic":true}')
        source = self.home / "bin"
        source.mkdir()
        for name in ("tunnel-exit-node", "tunnel-relay"):
            (source / name).write_bytes(b"first")
            (source / name).chmod(0o700)
        for _ in range(2):
            demo.install_load(*args, binary_dir=source)
        launcher = self.bundle / "Test HTTP load.command"
        original = launcher.read_text()
        first, = (self.bundle / "app/http-load").glob("bin-*")
        self.assertIn(first.name, original)
        self.assertFalse((self.bundle / "app/target").exists())
        (source / "tunnel-relay").write_bytes(b"second")
        demo.install_load(*args, binary_dir=source)
        self.assertNotIn(first.name, launcher.read_text())
        self.assertEqual((first / "tunnel-relay").read_bytes(), b"first")
        (first / "tunnel-relay").write_bytes(b"wrong")
        (source / "tunnel-relay").write_bytes(b"first")
        with self.assertRaises(ValueError):
            demo.install_load(*args, binary_dir=source)
        self.assertNotIn(first.name, launcher.read_text())

    def test_fleet_worker_is_opt_in_and_part_of_the_binary_selection(self):
        args = (self.bundle, demo.LOAD_DOMAIN, "77777777-7777-4777-8777-777777777777",
                "88888888-8888-4888-8888-888888888888")
        (self.bundle / "manifest.json").write_text('{"synthetic":true}')
        source = self.home / "release"
        (source / "examples").mkdir(parents=True)
        for name in ("tunnel-relay", "tunnel-exit-node"):
            (source / name).write_bytes(b"release")
            (source / name).chmod(0o700)
        with self.assertRaises(ValueError):
            demo.install_load(*args, with_fleet=True)
        with self.assertRaises(ValueError):
            demo.install_load(*args, binary_dir=source, with_fleet=True)
        helper = source / "examples/http_fleet"
        helper.write_bytes(b"worker")
        helper.chmod(0o700)
        demo.install_load(*args, binary_dir=source)
        launcher = self.bundle / "Test HTTP load.command"
        root = self.bundle / "app/http-load"
        pair, = root.glob("bin-*")
        self.assertFalse((pair / "examples").exists())
        for _ in range(2):
            demo.install_load(*args, binary_dir=source, with_fleet=True)
        first, = root.glob("bin-*/examples/http_fleet")
        self.assertEqual(first.read_bytes(), helper.read_bytes())
        self.assertEqual(first.stat().st_mode & 0o777, 0o700)
        self.assertEqual(first.parent.stat().st_mode & 0o777, 0o700)
        self.assertIn(first.parent.parent.name, launcher.read_text())
        self.assertNotIn(pair.name, launcher.read_text())
        helper.write_bytes(b"replacement")
        demo.install_load(*args, binary_dir=source, with_fleet=True)
        selected = launcher.read_text()
        self.assertNotIn(first.parent.parent.name, selected)
        self.assertEqual(first.read_bytes(), b"worker")
        helper.write_bytes(b"worker")
        first.write_bytes(b"wrong")
        with self.assertRaises(ValueError):
            demo.install_load(*args, binary_dir=source, with_fleet=True)
        first.parent.rename(first.parent.parent / "retired")
        first.parent.symlink_to(helper.parent, target_is_directory=True)
        with self.assertRaises(ValueError):
            demo.install_load(*args, binary_dir=source, with_fleet=True)
        self.assertEqual(launcher.read_text(), selected)
        self.assertFalse((self.bundle / "app/target").exists())

    def test_load_installer_checks_manifest_and_destination_before_copying(self):
        values = (self.bundle, demo.LOAD_DOMAIN, "77777777-7777-4777-8777-777777777777",
                  "88888888-8888-4888-8888-888888888888")
        manifest = self.bundle / "manifest.json"
        manifest.write_text('{"synthetic":false}')
        with self.assertRaises(ValueError):
            demo.install_load(*values)
        manifest.write_text('{"synthetic":true}')
        (self.bundle / "app").symlink_to(self.home)
        with self.assertRaises(ValueError):
            demo.install_load(*values)
        self.assertFalse((self.home / "http-load").exists())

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
