#!/usr/bin/env python3
"""Offline setup and certificate-profile checks for local_demo.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import prepare  # noqa: E402


def _load_local_demo():
    path = SCRIPT_DIR / "local_demo.py"
    spec = importlib.util.spec_from_file_location("aws_local_demo", path)
    if spec is None or spec.loader is None:
        raise RuntimeError("could not load local_demo.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


local_demo = _load_local_demo()


class SetupFailureTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path("fixture-private")
        self.records = root / "sensitive-record.toml"
        self.demo = local_demo.LocalDemo(SimpleNamespace(root=root, relay_binary=root / "private-name"))

    def test_setup_failure_names_only_the_stage_and_exit_status(self) -> None:
        for dry_run in (True, False):
            with self.subTest(dry_run=dry_run), patch.object(local_demo.subprocess, "run") as run:
                run.return_value = subprocess.CompletedProcess([], 23, b"hidden-stdout", b"hidden-stderr")
                with self.assertRaises(local_demo.DemoError) as failure:
                    self.demo._relay_command("set-grant", self.records, dry_run=dry_run)
                stage = "set-grant (dry run)" if dry_run else "set-grant"
                self.assertEqual(str(failure.exception), f"Local relay setup failed at {stage} with exit status 23.")
                run.assert_called_once()
                self.assertEqual("--dry-run" in run.call_args.args[0], dry_run)
                for stream in ("stdin", "stdout", "stderr"):
                    self.assertEqual(run.call_args.kwargs[stream], subprocess.DEVNULL)

    def test_setup_errors_hide_paths_and_subprocess_arguments(self) -> None:
        for error, detail in [
            (FileNotFoundError("private-name"), "because the executable is missing"),
            (PermissionError("fixture-private"), "because the executable could not run"),
            (subprocess.TimeoutExpired(["private-name", "private-arg"], 60), "after a timeout"),
        ]:
            with self.subTest(detail=detail), patch.object(local_demo.subprocess, "run", side_effect=error):
                with self.assertRaises(local_demo.DemoError) as failure:
                    self.demo._relay_command("activate-first-incarnation")
                self.assertEqual(str(failure.exception),
                                 f"Local relay setup failed at activate-first-incarnation {detail}.")

    def test_unknown_subcommand_is_never_printed(self) -> None:
        with patch.object(local_demo.subprocess, "run", return_value=subprocess.CompletedProcess([], -9)):
            with self.assertRaises(local_demo.DemoError) as failure:
                self.demo._relay_command("not-for-display")
            self.assertEqual(str(failure.exception), "Local relay setup failed at an unknown step on signal 9.")


class LocalDemoTests(unittest.TestCase):
    def test_direct_device_and_public_consumer_tls_use_separate_profiles(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-local-demo-") as temporary:
            root = Path(temporary)
            for path in (root / "private-ca", root / "relay/credentials"):
                path.mkdir(parents=True)
            with tempfile.TemporaryDirectory(dir=root / "private-ca") as scratch:
                device_ca, consumer_ca = local_demo._write_server_tls(root, Path(scratch))

            device_cert = prepare._run_openssl(
                [
                    "x509",
                    "-in",
                    str(root / "relay/credentials/device-server-chain.pem"),
                    "-noout",
                    "-text",
                ]
            ).decode("utf-8")
            consumer_cert = prepare._run_openssl(
                [
                    "x509",
                    "-in",
                    str(root / "relay/credentials/consumer-server-chain.pem"),
                    "-noout",
                    "-text",
                ]
            ).decode("utf-8")

            self.assertEqual(device_ca.name, "local-device-ca.pem")
            self.assertEqual(consumer_ca.name, "local-consumer-ca.pem")
            self.assertIn("Public Key Algorithm: ML-DSA-65", device_cert)
            self.assertIn("Signature Algorithm: ML-DSA-65", device_cert)
            self.assertIn("Public Key Algorithm: id-ecPublicKey", consumer_cert)
            self.assertIn("Signature Algorithm: ecdsa-with-SHA256", consumer_cert)
            self.assertNotEqual(device_ca.read_bytes(), consumer_ca.read_bytes())


if __name__ == "__main__":
    unittest.main()
