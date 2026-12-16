#!/usr/bin/env python3
"""Offline regression checks for verify-enrollment.py certificate profiles."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import tomllib
import unittest
import uuid


SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

import local_demo  # noqa: E402
import prepare  # noqa: E402


_SCRIPT = SCRIPT_DIR / "verify-enrollment.py"
_SPEC = importlib.util.spec_from_file_location("verify_enrollment_test_module", _SCRIPT)
assert _SPEC is not None and _SPEC.loader is not None
verify_enrollment = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = verify_enrollment
_SPEC.loader.exec_module(verify_enrollment)


class VerifyEnrollmentTests(unittest.TestCase):
    def _layout(self, root: Path) -> local_demo.Layout:
        for relative in ("private-ca", "relay/credentials", "import-to-acm"):
            (root / relative).mkdir(parents=True)

        base_key = root / "private-ca/device-ca-key.pem"
        base_ca = root / "private-ca/device-ca.pem"
        prepare._ca(
            base_key,
            base_ca,
            "Agent Uplink direct device CA",
            algorithm=prepare.ML_DSA_65,
        )
        (root / "relay/credentials/device-ca.pem").write_bytes(base_ca.read_bytes())

        origin_ca_key = root / "private-ca/origin-ca-key.pem"
        origin_ca = root / "private-ca/origin-ca.pem"
        prepare._ca(
            origin_ca_key,
            origin_ca,
            "Synthetic origin CA",
            algorithm=prepare.CLASSICAL_P256,
        )
        prepare._issue_leaf(
            root / "import-to-acm/origin-key.pem",
            root / "private-ca/origin.csr",
            root / "import-to-acm/cloudfront-origin-client-cert.pem",
            "cloudfront-origin-client",
            origin_ca,
            origin_ca_key,
            root / "private-ca",
            "client",
            "DNS:origin.invalid",
            algorithm=prepare.CLASSICAL_P256,
        )

        (root / "relay/relay.toml").write_text(
            'device_tls_client_ca = "relay/credentials/device-ca.pem"\n',
            encoding="utf-8",
        )
        tenant = str(uuid.uuid4())
        (root / "records.toml").write_text(
            f"[tenant]\nid = \"{tenant}\"\n",
            encoding="utf-8",
        )
        return local_demo.Layout(
            root=root,
            consumer_port=1,
            device_port=2,
            redis_port=3,
            status_a_port=4,
            status_b_port=5,
            relay_ca=base_ca,
            service_id=str(uuid.uuid4()),
            client_a_id=str(uuid.uuid4()),
            client_b_id=str(uuid.uuid4()),
            group_id=str(uuid.uuid4()),
            consumer_ca=base_ca,
            client_a_config=root / "client-a.toml",
            client_b_config=root / "client-b.toml",
            records=root / "records.toml",
            add_device=root / "add-device.toml",
            add_service=root / "add-service.toml",
            set_grant=root / "set-grant.toml",
        )

    def test_direct_and_cloudfront_issuers_use_separate_root_profiles(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-verify-enrollment-") as raw:
            root = Path(raw)
            layout = self._layout(root)
            fixture = verify_enrollment._prepare_enrollment(layout)

            direct_settings = json.loads(fixture.settings.read_text(encoding="utf-8"))
            cloudfront_settings = json.loads(
                fixture.cloudfront_settings.read_text(encoding="utf-8")
            )
            self.assertEqual(direct_settings["issuance_profile"], "ml-dsa-65")
            self.assertEqual(
                cloudfront_settings["issuance_profile"], "cloudfront-classical-p256"
            )

            direct_bundle = (
                root / "relay/credentials/device-ca-with-enrollment.pem"
            ).read_bytes()
            cloudfront_ca = (
                root / "private-ca/demo-cloudfront-enrollment-ca.pem"
            ).read_bytes().rstrip()
            self.assertNotIn(cloudfront_ca, direct_bundle)
            self.assertIn(
                (root / "private-ca/demo-enrollment-ca.pem")
                .read_bytes()
                .rstrip(),
                direct_bundle,
            )

            cloudfront_bundle = (
                root / "relay/credentials/device-ca-with-cloudfront-enrollment.pem"
            ).read_bytes()
            self.assertEqual(cloudfront_bundle.rstrip(), cloudfront_ca)

            direct_relay = (root / "relay/relay.toml").read_text(encoding="utf-8")
            cloudfront_relay = (
                root / "relay/cloudfront-relay.toml"
            ).read_text(encoding="utf-8")
            self.assertIn("device-ca-with-enrollment.pem", direct_relay)
            self.assertIn("device-ca-with-cloudfront-enrollment.pem", cloudfront_relay)
            self.assertIn("[cloudfront]", cloudfront_relay)
            self.assertEqual(
                tomllib.loads(direct_relay)["device_tls_client_ca"],
                "relay/credentials/device-ca-with-enrollment.pem",
            )


if __name__ == "__main__":
    unittest.main()
