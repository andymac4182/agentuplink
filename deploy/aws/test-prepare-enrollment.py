#!/usr/bin/env python3
"""Offline tests for prepare-enrollment.py and its installer contract."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parent))

import pair  # noqa: E402
import prepare  # noqa: E402
import replica  # noqa: E402


_MODULE_PATH = Path(__file__).with_name("prepare-enrollment.py")
_SPEC = importlib.util.spec_from_file_location("prepare_enrollment", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
prepare_enrollment = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(prepare_enrollment)


class EnrollmentPreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(
            prefix="agent-uplink-prepare-enrollment-", dir="/tmp"
        )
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
        replica.prepare_replica(
            cls.host,
            edge_domain="edge.cloudfront.net",
            demo_domain="demo.dexample.net",
        )
        cls.output = prepare_enrollment.prepare_enrollment(
            cls.host, "edge.cloudfront.net"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_scoped_metadata_and_add_user_are_consistent(self) -> None:
        metadata = json.loads((self.output / "metadata.json").read_text())
        self.assertEqual(
            set(metadata), {"edge", "tenant", "owner", "service", "group", "kid"}
        )
        self.assertEqual(metadata["edge"], "edge.cloudfront.net")
        self.assertEqual(metadata["kid"], prepare_enrollment.ENROLLMENT_KID)
        for field in ("tenant", "owner", "service", "group"):
            self.assertRegex(
                metadata[field],
                r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
            )
        user = tomllib.loads((self.output / "relay/add-user.toml").read_text())["user"]
        self.assertEqual(user["tenant"], metadata["tenant"])
        self.assertEqual(user["id"], metadata["owner"])
        self.assertEqual(user["display_name"], "Demo enrollment tester")
        self.assertEqual(user["oidc_subject"], "demo-enrollment-tester")
        self.assertEqual(user["role"], "member")

    def test_enrollment_ca_is_p256_pathlen_zero_and_limited(self) -> None:
        certificate = self.output / "private-ca/demo-enrollment-ca.pem"
        result = subprocess.run(
            ["openssl", "x509", "-in", str(certificate), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=True,
        )
        text = result.stdout
        self.assertIn("Public Key Algorithm: id-ecPublicKey", text)
        self.assertIn("CA:TRUE, pathlen:0", text)
        self.assertIn("Certificate Sign, CRL Sign", text)
        self.assertNotIn("Digital Signature", text)
        self.assertEqual(
            (self.output / "private-ca/demo-enrollment-ca-key.pem").stat().st_mode & 0o777,
            0o600,
        )

    def test_trust_bundle_and_jwks_keep_the_existing_material(self) -> None:
        original_ca = (self.host / "replica/relay/device-ca.pem").read_text()
        merged_ca = (self.output / "relay/device-ca.pem").read_text()
        self.assertGreaterEqual(merged_ca.count("BEGIN CERTIFICATE"), original_ca.count("BEGIN CERTIFICATE") + 1)

        original = json.loads(
            (self.host / "relay/credentials/oidc-jwks.json").read_text()
        )
        merged = json.loads((self.output / "relay/oidc-jwks.json").read_text())
        self.assertEqual(len(merged["keys"]), len(original["keys"]) + 1)
        added = [
            item
            for item in merged["keys"]
            if item.get("kid") == prepare_enrollment.ENROLLMENT_KID
        ]
        self.assertEqual(len(added), 1)
        self.assertEqual(
            {added[0]["kty"], added[0]["alg"], added[0]["use"]},
            {"RSA", "RS256", "sig"},
        )
        self.assertEqual(added[0]["e"], "AQAB")

    def test_edge_domain_can_come_from_environment_and_output_is_single_use(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="agent-uplink-enrollment-env-", dir="/tmp"
        ) as scratch:
            root = Path(scratch)
            host = prepare.prepare_bundle(str(root / "host"), role="host")
            with patch.dict(prepare_enrollment.os.environ, {"EDGE_DOMAIN": "eenv.cloudfront.net"}):
                with self.assertRaises(prepare_enrollment.EnrollmentError):
                    prepare_enrollment.prepare_enrollment(host)
        with self.assertRaises(prepare_enrollment.EnrollmentError):
            prepare_enrollment.prepare_enrollment(self.host, "edge.cloudfront.net")

    def test_invalid_edge_domain_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="agent-uplink-enrollment-invalid-", dir="/tmp"
        ) as scratch:
            root = Path(scratch)
            host = prepare.prepare_bundle(str(root / "host"), role="host")
            with self.assertRaises(prepare_enrollment.EnrollmentError):
                prepare_enrollment.prepare_enrollment(host, "demo.example.com")

    def test_installer_contract_is_private_and_one_shot(self) -> None:
        text = Path(__file__).with_name("install-enrollment.sh").read_text()
        for required in (
            'test -f "$root/activation-started/catalog-ready"',
            'test -f "$root/replica-started/services-ready"',
            'test ! -e "$commit"',
            'ENROLLMENT_VERIFIER',
            '--dry-run',
            "add-user",
            "agentuplink-enrollment.socket",
            "ListenStream=/run/agentuplink-enrollment.sock",
            "SocketUser=au-phone",
            "SocketMode=0600",
            "Accept=yes",
            "MaxConnections=1",
            "Backlog=16",
            "User=au-enroll",
            "StateDirectory=agentuplink-enrollment",
            "StandardInput=socket",
            "RuntimeMaxSec=15s",
            "demo-enrollment --settings /etc/agentuplink/enrollment/settings.json",
            "IPAddressDeny=any",
            "IPAddressAllow=localhost",
            "redis-client-key.pem",
            "stat -c '%a' \"$private\"",
            "enroll_script=$root/enroll.sh",
            "enroll_template=$src/enroll.sh.in",
            "test ! -L \"$enroll_script\"",
            "stat -c '%u' \"$enroll_script\"",
            "bash -n \"$enroll_script\"",
            "expected_sha256='([0-9a-f]{64})'",
            "@SHA256_",
            "DEMO_DOMAIN='$DEMO_DOMAIN'",
            "RELEASE_TAG",
            "install -m 644 -o root -g root \"$enroll_script\" \"$bin/phone/enroll.sh\"",
            "https://$DEMO_DOMAIN/enroll.sh",
            "cmp -s \"$bin/phone/enroll.sh\" \"$incoming/enroll.sh\"",
            "--retry-delay 1",
            "cmp -s",
            "https://$DEMO_DOMAIN/enroll",
            '{"kind":"inventory"}',
            "demo enrollment installed",
        ):
            with self.subTest(required=required):
                self.assertIn(required, text)
        self.assertNotIn("activate-first-incarnation", text)
        self.assertNotIn("provision-catalog", text)
        self.assertNotIn("package-enrollment.py", text)
        self.assertNotIn("agentuplink-enroll.pyz", text)

        template = Path(__file__).with_name("enroll.sh.in").read_text()
        for token in (
            "@DEMO_DOMAIN@",
            "@RELEASE_TAG@",
            "@SHA256_AARCH64_APPLE_DARWIN@",
            "@SHA256_X86_64_APPLE_DARWIN@",
            "@SHA256_AARCH64_UNKNOWN_LINUX_GNU@",
            "@SHA256_X86_64_UNKNOWN_LINUX_GNU@",
        ):
            with self.subTest(template_token=token):
                self.assertIn(token, template)


if __name__ == "__main__":
    unittest.main()
