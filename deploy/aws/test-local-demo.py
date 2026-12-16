#!/usr/bin/env python3
"""Offline certificate-profile checks for local_demo.py."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest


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
