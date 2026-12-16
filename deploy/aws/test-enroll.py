#!/usr/bin/env python3
"""Offline tests for the enrollment helper.

These tests use synthetic responses and temporary files only.  No enrollment
host, tunnel client, user credential, or network service is contacted.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import zipfile
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).parent))

import enroll  # noqa: E402

_PACKAGE_PATH = Path(__file__).with_name("package-enrollment.py")
_PACKAGE_SPEC = importlib.util.spec_from_file_location("package_enrollment", _PACKAGE_PATH)
assert _PACKAGE_SPEC is not None and _PACKAGE_SPEC.loader is not None
package_enrollment = importlib.util.module_from_spec(_PACKAGE_SPEC)
_PACKAGE_SPEC.loader.exec_module(package_enrollment)


class FakeResponse:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self, limit: int) -> bytes:
        return self._body[:limit]


class FakeConnection:
    response = FakeResponse(302, b'{"location":"https://other.invalid"}')
    instances: list["FakeConnection"] = []

    def __init__(self, host, port, *, context, timeout):
        self.host = host
        self.port = port
        self.context = context
        self.timeout = timeout
        self.request_args = None
        self.closed = False
        self.instances.append(self)

    def request(self, method, endpoint, *, body, headers):
        self.request_args = (method, endpoint, body, headers)

    def getresponse(self):
        return self.response

    def close(self):
        self.closed = True


class DummyStatus:
    def __init__(self, label: str, port: int = 0):
        self.label = label
        self.port = port or 41321

    def close(self):
        pass


class EnrollmentTests(unittest.TestCase):
    def test_invitation_normalization_and_rejection(self):
        self.assertEqual(
            enroll.normalize_invitation("0123-abcd-4567-89AB-cdef-0123"),
            "0123-ABCD-4567-89AB-CDEF-0123",
        )
        self.assertEqual(
            enroll.normalize_invitation("0123abcd456789abcdef0123456789ab"[:24]),
            "0123-ABCD-4567-89AB-CDEF-0123",
        )
        for value in ("", "0123", "0123-4567-89ab", "0123_4567_89ab_cdef_0123_4567"):
            with self.assertRaises(enroll.EnrollError):
                enroll.normalize_invitation(value)

    def test_server_url_is_https_canonical_and_trusted(self):
        self.assertEqual(
            enroll.validate_server_url("https://demo.agentuplink.dev"),
            "https://demo.agentuplink.dev",
        )
        for value in (
            "http://demo.agentuplink.dev",
            "https://demo.agentuplink.dev/",
            "https://demo.agentuplink.dev/api",
            "https://demo.agentuplink.dev?x=1",
            "https://user@demo.agentuplink.dev",
            "https://demo.agentuplink.dev:443",
            "https://evil.example",
            "https://demo.agentuplink.dev.evil.example",
        ):
            with self.subTest(value=value):
                with self.assertRaises(enroll.EnrollError):
                    enroll.validate_server_url(value)

    def test_client_binary_requires_explicit_path_or_path_lookup(self):
        with patch.object(enroll.shutil, "which", return_value=None):
            with self.assertRaises(enroll.EnrollError):
                enroll._client_binary(None)

    def test_post_does_not_follow_redirects_or_use_proxy(self):
        FakeConnection.instances.clear()
        with patch.object(enroll.http.client, "HTTPSConnection", FakeConnection):
            client = enroll.EnrollmentClient("https://demo.agentuplink.dev")
            with self.assertRaises(enroll.EnrollError):
                client.post_json("/api/enroll/claim", {"invitation": "ABCD"})
        connection = FakeConnection.instances[0]
        self.assertEqual(connection.host, "demo.agentuplink.dev")
        self.assertEqual(connection.port, 443)
        self.assertTrue(connection.closed)
        method, endpoint, body, headers = connection.request_args
        self.assertEqual((method, endpoint), ("POST", "/api/enroll/claim"))
        self.assertEqual(headers["Content-Length"], str(len(body)))
        self.assertEqual(headers["Connection"], "close")

    def test_claim_payload_compacts_grouped_display_invitation(self):
        response = {
            "device": "11111111-1111-4111-8111-111111111111",
            "service": "22222222-2222-4222-8222-222222222222",
            "group": None,
            "edge": "dexample.cloudfront.net",
            "claim": "a" * 64,
            "expires_at": int(time.time()) + 60,
        }
        client = enroll.EnrollmentClient("https://demo.agentuplink.dev")
        with patch.object(client, "post_json", return_value=response) as post:
            client.claim_invitation("0123-abcd-4567-89ab-cdef-0123")
        post.assert_called_once_with(
            "/api/enroll/claim", {"invitation": "0123ABCD456789ABCDEF0123"}
        )

    def test_enroll_only_uses_rust_cli_and_never_sends_key(self):
        claim = enroll.EnrollmentClaim(
            device="11111111-1111-4111-8111-111111111111",
            service="22222222-2222-4222-8222-222222222222",
            group=None,
            edge="dexample.cloudfront.net",
            claim="a" * 64,
            expires_at=int(time.time()) + 120,
        )
        with tempfile.TemporaryDirectory(prefix="agent-uplink-enroll-test-", dir="/tmp") as scratch:
            root = Path(scratch)
            output = root / "new-device"
            fake_binary = root / "tunnel-exit-node"
            fake_binary.write_text("synthetic", encoding="ascii")
            fake_binary.chmod(0o700)
            submitted: list[str] = []

            class FakeClient:
                def __init__(self, server):
                    self.server = server

                def claim_invitation(self, invitation):
                    self.invitation = invitation
                    return claim

                def submit_csr(self, received_claim, csr):
                    self.assert_claim(received_claim)
                    submitted.append(csr)

                def assert_claim(self, received_claim):
                    if received_claim != claim:
                        raise AssertionError("wrong claim")

                def collect_certificate(self, received_claim):
                    self.assert_claim(received_claim)
                    return "-----BEGIN CERTIFICATE-----\nsynthetic\n-----END CERTIFICATE-----\n"

            def fake_run(binary, arguments, cwd, *, timeout=45.0):
                self.assertEqual(binary, fake_binary.resolve())
                if arguments[:2] == ["credentials", "create"]:
                    (cwd / "credentials/device-key.pem").write_bytes(b"-----BEGIN " + b"PRIVATE KEY-----\n")
                    csr = Path(arguments[arguments.index("--csr-out") + 1])
                    csr.write_text(
                        "-----BEGIN CERTIFICATE REQUEST-----\nsynthetic\n"
                        "-----END CERTIFICATE REQUEST-----\n",
                        encoding="ascii",
                    )
                elif arguments[:2] == ["credentials", "import"]:
                    source = Path(arguments[arguments.index("--certificate") + 1])
                    destination = cwd / "credentials/device-cert-chain.pem"
                    shutil.copyfile(source, destination)

            args = enroll.build_parser().parse_args(
                [
                    "--server",
                    "https://demo.agentuplink.dev",
                    "--client",
                    str(fake_binary),
                    "--out",
                    str(output),
                    "--enroll-only",
                ]
            )
            with (
                patch.object(enroll, "EnrollmentClient", FakeClient),
                patch.object(
                    enroll.getpass,
                    "getpass",
                    return_value="0123-abcd-4567-89ab-cdef-0123",
                ),
                patch.object(
                    enroll,
                    "viewer_roots",
                    return_value="-----BEGIN CERTIFICATE-----\nroot\n",
                ),
                patch.object(enroll, "StatusFixture", DummyStatus),
                patch.object(enroll, "_spki_fingerprint", return_value="01234567" + "A" * 56),
                patch.object(enroll, "_run_client", side_effect=fake_run),
            ):
                self.assertEqual(enroll._enroll(args), 0)

            self.assertEqual(len(submitted), 1)
            self.assertNotIn("PRIVATE KEY", submitted[0])
            self.assertTrue((output / "client.toml").is_file())
            self.assertEqual((output / "client.toml").stat().st_mode & 0o777, 0o600)
            self.assertTrue((output / "credentials/device-cert-chain.pem").is_file())
            self.assertFalse((output / "credentials/.issued-chain.pem").exists())
            metadata = (output / "enrollment.json").read_text(encoding="utf-8")
            self.assertNotIn(claim.claim, metadata)

    def test_policy_check_happens_before_using_an_invitation(self):
        args = enroll.build_parser().parse_args([
            "--server", "https://demo.agentuplink.dev",
            "--client", sys.executable, "--key-policy", "require-hardware",
        ])
        def fail(_binary, arguments, cwd):
            self.assertEqual(arguments[:2], ["config", "check"])
            self.assertIn('key_policy = "require-hardware"', (cwd / "client.toml").read_text())
            raise enroll.EnrollError("unsupported client")
        with (
            patch.object(enroll, "_run_client", side_effect=fail),
            patch.object(enroll, "EnrollmentClient") as client,
            patch.object(enroll.getpass, "getpass") as prompt,
        ):
            with self.assertRaisesRegex(enroll.EnrollError, "still unused"):
                enroll._enroll(args)
            prompt.assert_not_called()
            client.return_value.claim_invitation.assert_not_called()

    def test_reject_unexpected_software_or_hardware_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "key"
            for header, kind, disallow in [
                (b"AGENTUPLINK-HARDWARE-P256\0", "hardware", "software"),
                (b"-----BEGIN " + b"PRIVATE KEY-----", "software", "require-hardware"),
            ]:
                path.write_bytes(header)
                self.assertEqual(enroll._key_storage(path, "prefer-hardware"), kind)
                with self.assertRaises(enroll.EnrollError):
                    enroll._key_storage(path, disallow)

    def test_resume_accepts_saved_config_and_private_credentials(self):
        claim = enroll.EnrollmentClaim(
            device="33333333-3333-4333-8333-333333333333",
            service="44444444-4444-4444-8444-444444444444",
            group=None,
            edge="dexample.cloudfront.net",
            claim="b" * 64,
            expires_at=int(time.time()) + 120,
        )
        with tempfile.TemporaryDirectory(prefix="agent-uplink-resume-test-", dir="/tmp") as scratch:
            root = Path(scratch)
            credentials = root / "credentials"
            credentials.mkdir(mode=0o700)
            config = root / "client.toml"
            enroll._write_private(config, enroll._client_config(claim, 41322, root / "s.sock"))
            for name in ("device-cert-chain.pem", "device-key.pem", "viewer-server-roots.pem"):
                enroll._write_private(credentials / name, "synthetic")
            binary = root / "tunnel-exit-node"
            binary.write_text("synthetic", encoding="ascii")
            binary.chmod(0o700)
            args = enroll.build_parser().parse_args(
                ["--resume", str(config), "--client", str(binary)]
            )
            with (
                patch.object(enroll, "StatusFixture", DummyStatus),
                patch.object(enroll, "_start_connect") as connect,
            ):
                self.assertEqual(enroll._resume(args), 0)
            connect.assert_called_once_with(binary.resolve(), config.resolve())

    def test_zipapp_is_reproducible_and_runs_from_another_directory(self):
        with tempfile.TemporaryDirectory(prefix="agent-uplink-pyz-test-", dir="/tmp") as scratch:
            root = Path(scratch)
            first = root / "enroll.pyz"
            second = root / "enroll-copy.pyz"
            package_enrollment.build(first)
            package_enrollment.build(second)
            self.assertEqual(first.read_bytes(), second.read_bytes())
            with zipfile.ZipFile(first) as archive:
                self.assertEqual(
                    archive.namelist(), ["__main__.py", "status.py", "viewer_roots.py"]
                )
                self.assertTrue(
                    all(
                        item.date_time == package_enrollment.ZIP_EPOCH
                        for item in archive.infolist()
                    )
                )
                self.assertEqual(
                    archive.read("__main__.py"),
                    (Path(__file__).parent / "enroll.py").read_bytes(),
                )
            other = root / "elsewhere"
            other.mkdir()
            (other / "status.py").write_text("raise RuntimeError('wrong module')", encoding="ascii")
            result = subprocess.run(
                [sys.executable, "-I", "-B", str(first), "--help"],
                cwd=other,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--server SERVER", result.stdout)


if __name__ == "__main__":
    unittest.main()
