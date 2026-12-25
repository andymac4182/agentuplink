#!/usr/bin/env python3
"""Offline regression tests for deploy/aws/prepare.py."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import tomllib


SCRIPT = Path(__file__).with_name("prepare.py").resolve()
SPEC = importlib.util.spec_from_file_location("aws_prepare", SCRIPT)
assert SPEC and SPEC.loader
prepare = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = prepare
SPEC.loader.exec_module(prepare)


def _openssl(*args: str, input_bytes: bytes | None = None) -> bytes:
    result = subprocess.run(
        ["openssl", *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=30,
    )
    return result.stdout


class PrepareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.parent = tempfile.TemporaryDirectory(prefix="agent-uplink-prepare-test-")
        cls.bundle = prepare.prepare_bundle(
            str(Path(cls.parent.name) / "bundle"),
            hostname="d123.cloudfront.net",
            upstream="https://api.example.com",
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.parent.cleanup()

    def test_bundle_is_restricted_and_private_material_is_separated(self) -> None:
        self.assertEqual(self.bundle.stat().st_mode & 0o777, 0o700)
        for relative in ("private-ca", "import-to-acm", "device", "relay", "relay/redis"):
            self.assertEqual((self.bundle / relative).stat().st_mode & 0o777, 0o700)

        forbidden = {
            "device-ca-key.pem",
            "origin-client-ca-key.pem",
            "redis-ca-key.pem",
            "oidc-issuer-key.pem",
            "cloudfront-origin-client-key.pem",
            "device-key.pem",
        }
        relay_files = [path for path in (self.bundle / "relay").rglob("*") if path.is_file()]
        self.assertFalse(forbidden.intersection(path.name for path in relay_files))
        self.assertEqual(
            {path.name for path in (self.bundle / "relay/redis").glob("*-key.pem")},
            {"redis-client-key.pem", "redis-server-key.pem"},
        )
        self.assertFalse(
            (self.bundle / "relay/operator-supplied/device-server-key.pem").exists()
        )
        self.assertFalse(
            (self.bundle / "device/credentials/viewer-server-roots.pem").exists()
        )

    def test_profiles_and_records_are_matched_and_listener_paths_are_external(self) -> None:
        client = tomllib.loads((self.bundle / "device/client.toml").read_text())
        records = tomllib.loads((self.bundle / "relay/records.toml").read_text())
        relay = tomllib.loads((self.bundle / "relay/relay.toml").read_text())
        service_id = records["service"]["id"]
        self.assertEqual(client["device_id"], records["device"]["id"])
        self.assertIn(service_id, client["exports"])
        self.assertEqual(
            client["exports"][service_id]["proxy"]["upstream"],
            "https://api.example.com",
        )
        self.assertEqual(client["relay_url"], "wss://d123.cloudfront.net/v1/tunnel/control")
        self.assertEqual(relay["redis_url"], "rediss://127.0.0.1:6379/0")
        self.assertEqual(relay["redis_restart_continuity_seconds"], 5)
        self.assertEqual(relay["http_forward"]["profiles"], ["http-proxy-v1"])
        self.assertEqual(
            relay["device_tls_cert_chain"],
            "relay/operator-supplied/device-server-fullchain.pem",
        )
        self.assertEqual(
            relay["consumer_tls_private_key"],
            "relay/operator-supplied/consumer-server-key.pem",
        )
        self.assertTrue(relay["redis_namespace"].startswith("agent-tunnel-aws-"))
        self.assertNotEqual(relay["deployment_incarnation"], "replace-with-deployment-id")

    def test_certificate_algorithm_is_explicit_per_runtime_profile(self) -> None:
        cloudfront = self.bundle / "device/client.toml"
        self.assertEqual(prepare._config_certificate_algorithm(cloudfront), prepare.CLASSICAL_P256)
        with tempfile.TemporaryDirectory(prefix="agent-uplink-direct-profile-") as temporary:
            direct = Path(temporary) / "client.toml"
            direct.write_text(
                cloudfront.read_text().replace(
                    "wss://d123.cloudfront.net/v1/tunnel/control",
                    "wss://127.0.0.1:9443/v1/tunnel/control",
                ),
                encoding="utf-8",
            )
            self.assertEqual(prepare._config_certificate_algorithm(direct), prepare.ML_DSA_65)

    def test_certificates_have_expected_roles_and_pin(self) -> None:
        manifest = json.loads((self.bundle / "manifest.json").read_text())
        self.assertEqual(manifest["acm_region"], "us-east-1")
        self.assertEqual(manifest["certificate_days"], 45)
        device_cert = self.bundle / "device/credentials/device-cert.pem"
        device_ca = self.bundle / "private-ca/device-ca.pem"
        origin_cert = self.bundle / "import-to-acm/cloudfront-origin-client-cert.pem"
        origin_ca = self.bundle / "private-ca/origin-client-ca.pem"
        _openssl("verify", "-CAfile", str(device_ca), str(device_cert))
        _openssl("verify", "-CAfile", str(origin_ca), str(origin_cert))

        device_text = _openssl("x509", "-in", str(device_cert), "-noout", "-text").decode()
        origin_text = _openssl("x509", "-in", str(origin_cert), "-noout", "-text").decode()
        records = tomllib.loads((self.bundle / "relay/records.toml").read_text())
        self.assertIn(
            f"URI:urn:agent-tunnel:device:{records['device']['id']}",
            device_text,
        )
        self.assertIn("Public Key Algorithm: id-ecPublicKey", device_text)
        self.assertIn("Signature Algorithm: ecdsa-with-SHA256", device_text)
        self.assertIn("TLS Web Client Authentication", device_text)
        self.assertIn("TLS Web Client Authentication", origin_text)
        self.assertIn("Public Key Algorithm: id-ecPublicKey", origin_text)
        self.assertIn("Signature Algorithm: ecdsa-with-SHA256", origin_text)
        device_ca_text = _openssl(
            "x509", "-in", str(device_ca), "-noout", "-text"
        ).decode()
        self.assertIn("Public Key Algorithm: id-ecPublicKey", device_ca_text)
        self.assertEqual(
            tomllib.loads((self.bundle / "relay/relay.toml").read_text())["cloudfront"][
                "origin_client_spki_sha256"
            ][0],
            prepare._spki_from_certificate(origin_cert),
        )

        dates = _openssl("x509", "-in", str(origin_cert), "-noout", "-dates").decode().splitlines()
        parsed = {
            name: datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            for name, value in (line.split("=", 1) for line in dates)
        }
        lifetime = (parsed["notAfter"] - parsed["notBefore"]).total_seconds()
        self.assertGreaterEqual(lifetime, 44 * 24 * 60 * 60)
        self.assertLessEqual(lifetime, 46 * 24 * 60 * 60)

    def test_redis_is_loopback_tls_only_and_mutual(self) -> None:
        config = (self.bundle / "relay/redis/redis.conf").read_text()
        self.assertIn("bind 127.0.0.1 ::1", config)
        self.assertIn("port 0", config)
        self.assertIn("tls-port 6379", config)
        self.assertIn("tls-auth-clients yes", config)
        self.assertNotIn("\nport 6379\n", "\n" + config)
        self.assertIn('tls-protocols "TLSv1.3"', config)
        self.assertNotIn("TLSv1.2", config)
        for leaf in ("redis-ca.pem", "redis-server-cert.pem", "redis-client-cert.pem"):
            with self.subTest(leaf=leaf):
                text = _openssl(
                    "x509", "-in", str(self.bundle / "relay/redis" / leaf), "-noout", "-text"
                ).decode()
                self.assertIn("Public Key Algorithm: ML-DSA-65", text)
                self.assertIn("Signature Algorithm: ML-DSA-65", text)

    def test_token_subcommand_mints_only_the_single_scoped_identity(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-P",
                str(SCRIPT),
                "token",
                "--bundle",
                str(self.bundle),
                "--ttl",
                "120",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=True,
        )
        token = result.stdout.strip()
        parts = token.split(".")
        self.assertEqual(len(parts), 3)
        header = json.loads(base64.urlsafe_b64decode(parts[0] + "=="))
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=="))
        self.assertEqual(header["alg"], "RS256")
        self.assertEqual(claims["aud"], "agent-tunnel")
        self.assertEqual(claims["scope"], "http:invoke")
        self.assertEqual(claims["sub"], "http-demo-user")
        self.assertEqual(claims["exp"] - claims["iat"], 120)

        with tempfile.TemporaryDirectory(prefix="agent-uplink-jwt-verify-") as temporary:
            temporary = Path(temporary)
            signing_input = temporary / "input"
            signature = temporary / "signature"
            public_key = temporary / "public.pem"
            signing_input.write_text(".".join(parts[:2]))
            signature.write_bytes(base64.urlsafe_b64decode(parts[2] + "=="))
            _openssl(
                "rsa",
                "-in",
                str(self.bundle / "private-ca/oidc-issuer-key.pem"),
                "-pubout",
                "-out",
                str(public_key),
            )
            _openssl(
                "dgst",
                "-sha256",
                "-verify",
                str(public_key),
                "-signature",
                str(signature),
                str(signing_input),
            )

    def test_token_refuses_a_terminal(self) -> None:
        class Tty:
            def isatty(self) -> bool:
                return True

        with patch.object(prepare.sys, "stdout", Tty()):
            with self.assertRaises(prepare.PrepareError):
                prepare._token(self.bundle, 300)

    def test_split_enrollment_and_hosted_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host = prepare.prepare_bundle(str(root / "host"), role="host")
            client = prepare.prepare_bundle(
                str(root / "client"), hostname="dtest.cloudfront.net",
                upstream="http://127.0.0.1:19485", role="client",
            )
            self.assertFalse((host / "device").exists())
            self.assertFalse((host / "private-ca/oidc-issuer-key.pem").exists())
            self.assertFalse((client / "import-to-acm").exists())
            self.assertFalse(list((client / "relay").rglob("*key.pem")))
            self.assertEqual(len([p for p in (client / "relay").rglob("*") if p.is_file()]), 4)
            with patch("sys.path", [str(SCRIPT.parent), *sys.path]):
                import pair
            with patch.object(pair, "viewer_roots", return_value="synthetic"):
                device, service = pair.pair(host, client / "relay", "dtest.cloudfront.net")
            first = tomllib.loads((client / "relay/records.toml").read_text())
            grant = tomllib.loads((host / "relay/set-grant.toml").read_text())["grant"]
            self.assertEqual(grant["tenant"], first["tenant"]["id"])
            self.assertEqual(grant["user"], first["user"]["id"])
            self.assertEqual([grant["device"], grant["service"]], [device, service])
            self.assertNotEqual(first["device"]["id"], device)
            self.assertNotEqual(first["service"]["id"], service)
            self.assertEqual(grant["operations"], ["http:invoke"])
            self.assertFalse((host / "private-ca/oidc-issuer-key.pem").exists())
            ca = host / "relay/credentials/device-ca.pem"
            for name in ("device-cert.pem", "hosted-cert.pem"):
                _openssl("verify", "-purpose", "sslclient", "-CAfile", str(ca),
                         str(host / "relay/credentials" / name))
            relay = prepare.REPO_ROOT / "target/debug/tunnel-relay"
            if relay.is_file():
                for action in ["provision-catalog", "add-device", "add-service", "set-grant"]:
                    name = "records" if action == "provision-catalog" else action
                    subprocess.run([str(relay), action, "--config", "relay/relay.toml",
                                    "--records", f"relay/{name}.toml", "--dry-run"],
                                   cwd=host, stdout=subprocess.DEVNULL, check=True, timeout=20)

    def test_rejects_invalid_hosts_and_origins_without_a_client_binary(self) -> None:
        for host in ('d.example.com"', "d.bad..net", "https://d.example.com/"):
            with self.assertRaises(prepare.PrepareError):
                prepare._validate_host(host)
        for origin in ("https://", "http://user@localhost", "http://127.0.0.1:65536",
                       "https://name.example/a", "http://169.254.169.254", "http://[::",
                       "http://127.0.0.1:0", "http://a.invalid#"):
            with self.assertRaises(prepare.PrepareError):
                prepare._validate_upstream(origin)

    def test_checkout_and_existing_output_are_refused(self) -> None:
        checkout_output = prepare.REPO_ROOT / "deploy/aws/.prepare-regression-output"
        self.assertFalse(checkout_output.exists())
        result = subprocess.run(
            [sys.executable, "-P", str(SCRIPT), "--output", str(checkout_output)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertFalse(checkout_output.exists())

        with tempfile.TemporaryDirectory(prefix="agent-uplink-existing-") as temporary:
            with self.assertRaises(prepare.PrepareError):
                prepare.prepare_bundle(temporary)


if __name__ == "__main__":
    unittest.main()
