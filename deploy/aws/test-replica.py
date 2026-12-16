#!/usr/bin/env python3
"""Offline fixture tests for replica.py."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))

import pair  # noqa: E402
import prepare  # noqa: E402
import replica  # noqa: E402


class ReplicaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="agent-uplink-replica-test-", dir="/tmp")
        root = Path(cls.temporary.name)
        cls.host = prepare.prepare_bundle(str(root / "host"), role="host")
        public = prepare.prepare_bundle(
            str(root / "public"),
            hostname="dtest.cloudfront.net",
            upstream="http://127.0.0.1:19485",
            role="client",
        )
        with patch.object(pair, "viewer_roots", return_value="synthetic viewer roots\n"):
            pair.pair(cls.host, public / "relay", "dtest.cloudfront.net")
        cls.original_client = (cls.host / "device/client.toml").read_bytes()
        cls.original_service = (cls.host / "relay/add-service.toml").read_bytes()
        cls.output = replica.prepare_replica(
            cls.host,
            edge_domain="dother.cloudfront.net",
            demo_domain="demo.dexample.net",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_shared_group_artifacts_and_four_targets(self) -> None:
        primary = tomllib.loads((self.output / "primary/client.toml").read_text())
        secondary = tomllib.loads((self.output / "device/client.toml").read_text())
        service_a = tomllib.loads((self.output / "relay/service-a.toml").read_text())["service"]
        service_b = tomllib.loads((self.output / "relay/service-b.toml").read_text())["service"]
        grant_a = tomllib.loads((self.output / "relay/grant-a.toml").read_text())["grant"]
        grant_b = tomllib.loads((self.output / "relay/grant-b.toml").read_text())["grant"]
        add_replica = tomllib.loads((self.output / "relay/add-replica.toml").read_text())["device"]
        targets = json.loads((self.output / "phone/tester.json").read_text())["targets"]

        self.assertEqual(service_a["id"], service_b["id"])
        self.assertEqual(service_a["exit_node_group_id"], service_b["exit_node_group_id"])
        self.assertNotEqual(service_a["device"], service_b["device"])
        self.assertEqual(grant_a["service"], grant_b["service"])
        self.assertEqual(grant_a["device"], service_a["device"])
        self.assertEqual(grant_b["device"], service_b["device"])
        self.assertEqual(add_replica["id"], service_b["device"])
        self.assertEqual(primary["exports"][service_a["id"]]["proxy"]["upstream"], "http://127.0.0.1:19485")
        self.assertEqual(secondary["exports"][service_b["id"]]["proxy"]["upstream"], "http://127.0.0.1:19486")
        self.assertEqual(primary["relay_url"], "wss://dother.cloudfront.net/v1/tunnel/control")
        self.assertEqual(secondary["relay_url"], "wss://dother.cloudfront.net/v1/tunnel/control")
        self.assertEqual(
            json.loads((self.output / "phone/tester.json").read_text())["domain"],
            "demo.dexample.net",
        )
        self.assertEqual(len(targets), 4)
        self.assertEqual(set(targets[0]), {"name", "group", "service"})
        self.assertTrue(all(set(target) == {"name", "device", "service"} for target in targets[1:]))
        self.assertEqual(targets[0]["group"], service_a["exit_node_group_id"])

    def test_original_pair_files_are_preserved_and_output_is_single_use(self) -> None:
        self.assertEqual((self.host / "device/client.toml").read_bytes(), self.original_client)
        self.assertEqual((self.host / "relay/add-service.toml").read_bytes(), self.original_service)
        with self.assertRaises(replica.ReplicaError):
            replica.prepare_replica(self.host)

    def test_demo_domain_uses_environment_when_flag_is_omitted(self) -> None:
        with patch.dict(replica.os.environ, {"DEMO_DOMAIN": "env.dexample.net"}):
            self.assertEqual(replica._demo_domain(None), "env.dexample.net")
            self.assertEqual(replica._demo_domain("flag.dexample.net"), "flag.dexample.net")
        with patch.dict(replica.os.environ, {}, clear=True):
            with self.assertRaises(replica.ReplicaError):
                replica._demo_domain(None)

    def test_edge_override_cannot_change_the_existing_credential_profile(self) -> None:
        import shutil

        with tempfile.TemporaryDirectory(prefix="agent-uplink-override-", dir="/tmp") as temporary:
            host = Path(temporary) / "host"
            shutil.copytree(self.host, host, ignore=shutil.ignore_patterns("replica"))
            with self.assertRaisesRegex(replica.ReplicaError, "certificate profile"):
                replica.prepare_replica(host, "direct.example.net", "demo.example.net")
            self.assertFalse((host / "replica").exists())

    def test_replica_key_and_certificate_stay_in_staging(self) -> None:
        key = self.output / "device/credentials/device-key.pem"
        chain = self.output / "device/credentials/device-cert-chain.pem"
        relay_cert = self.output / "relay/credentials/replica-cert.pem"
        trust = self.output / "relay/device-ca.pem"
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertTrue(chain.is_file())
        self.assertTrue(relay_cert.is_file())
        self.assertGreaterEqual(chain.read_text().count("BEGIN CERTIFICATE"), 2)
        self.assertGreaterEqual(trust.read_text().count("BEGIN CERTIFICATE"), 3)
        certificate_text = prepare._run_openssl(
            ["x509", "-in", str(relay_cert), "-noout", "-text"]
        ).decode()
        self.assertIn("Public Key Algorithm: id-ecPublicKey", certificate_text)
        self.assertIn("Signature Algorithm: ecdsa-with-SHA256", certificate_text)


if __name__ == "__main__":
    unittest.main()
