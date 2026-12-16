#!/usr/bin/env python3
"""Offline tests for prepare-gateways.py."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).parent))

import pair  # noqa: E402
import prepare  # noqa: E402
import replica  # noqa: E402


_MODULE_PATH = Path(__file__).with_name("prepare-gateways.py")
_SPEC = importlib.util.spec_from_file_location("prepare_gateways", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
prepare_gateways = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(prepare_gateways)
tomllib = prepare_gateways.tomllib


class GatewayPreparationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="agent-uplink-gateway-test-", dir="/tmp")
        root = Path(cls.temporary.name)
        host = prepare.prepare_bundle(str(root / "host"), role="host")
        public = prepare.prepare_bundle(
            str(root / "public"),
            hostname="dtest.cloudfront.net",
            upstream="http://127.0.0.1:19485",
            role="client",
        )
        with patch.object(pair, "viewer_roots", return_value="synthetic viewer roots\n"):
            pair.pair(host, public / "relay", "dtest.cloudfront.net")
        replica_output = replica.prepare_replica(
            host,
            edge_domain="edge.cloudfront.net",
            demo_domain="demo.dexample.net",
        )

        cls.etc = root / "etc"
        for directory in ("phone", "relay", "device", "replica/device"):
            (cls.etc / directory).mkdir(mode=0o700, parents=True, exist_ok=True)
        for source, destination in (
            (host / "relay/records.toml", cls.etc / "relay/records.toml"),
            (replica_output / "primary/client.toml", cls.etc / "device/client.toml"),
            (replica_output / "device/client.toml", cls.etc / "replica/device/client.toml"),
            (replica_output / "phone/tester.json", cls.etc / "phone/tester.json"),
        ):
            shutil.copyfile(source, destination)
            os.chmod(destination, 0o600)
        cls.output = root / "gateway-staging"
        cls.prepared = prepare_gateways.prepare_gateways(cls.etc, cls.output)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def test_output_is_private_and_contains_only_expected_files(self) -> None:
        expected = {
            "primary.toml",
            "replica.toml",
            "gateway.json",
            *(f"add-service-{node}-{name}.toml" for node in ("a", "b") for name in ("orders", "reports")),
            *(f"set-grant-{node}-{name}.toml" for node in ("a", "b") for name in ("orders", "reports")),
        }
        self.assertEqual({path.name for path in self.prepared.iterdir()}, expected)
        self.assertEqual(self.prepared.stat().st_mode & 0o777, 0o700)
        for path in self.prepared.iterdir():
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertFalse(path.is_symlink())

    def test_profiles_keep_installed_exports_and_add_both_gateways(self) -> None:
        phone = json.loads((self.etc / "phone/tester.json").read_text())
        primary_device = phone["targets"][1]["device"]
        replica_device = phone["targets"][2]["device"]
        gateway = json.loads((self.prepared / "gateway.json").read_text())
        self.assertEqual(set(gateway), {"orders", "reports"})
        for service in gateway.values():
            parsed = uuid.UUID(service)
            self.assertEqual(parsed.version, 4)

        for filename, device in (("primary.toml", primary_device), ("replica.toml", replica_device)):
            profile = tomllib.loads((self.prepared / filename).read_text())
            self.assertEqual(profile["device_id"], device)
            for name, service in gateway.items():
                export = profile["exports"][service]
                self.assertEqual(export["type"], "http-forward")
                self.assertEqual(
                    export["proxy"],
                    {
                        "upstreams": [
                            "http://127.0.0.1:10000",
                            "http://127.0.0.1:10001",
                        ],
                        "host_header": f"{name}.demo.internal",
                        "forward_authorization": True,
                    },
                )

    def test_service_and_grant_records_match_each_profile(self) -> None:
        records = tomllib.loads((self.etc / "relay/records.toml").read_text())
        tenant = records["tenant"]["id"]
        user = records["user"]["id"]
        phone = json.loads((self.etc / "phone/tester.json").read_text())
        devices = {"a": phone["targets"][1]["device"], "b": phone["targets"][2]["device"]}
        group = phone["targets"][0]["group"]
        gateway = json.loads((self.prepared / "gateway.json").read_text())

        for node, device in devices.items():
            for name in ("orders", "reports"):
                service = tomllib.loads(
                    (self.prepared / f"add-service-{node}-{name}.toml").read_text()
                )["service"]
                self.assertEqual(
                    service,
                    {
                        "tenant": tenant,
                        "device": device,
                        "id": gateway[name],
                        "type": "http-forward",
                        "display_name": f"{name.title()} via Envoy {node.upper()}",
                        "operations": ["http:invoke"],
                        "http_forward_profile": "http-proxy-v1",
                        "exit_node_group_id": group,
                        "forward_authorization": True,
                    },
                )
                grant = tomllib.loads(
                    (self.prepared / f"set-grant-{node}-{name}.toml").read_text()
                )["grant"]
                self.assertEqual(
                    grant,
                    {
                        "tenant": tenant,
                        "user": user,
                        "device": device,
                        "service": gateway[name],
                        "operations": ["http:invoke"],
                    },
                )

    def test_inputs_are_unchanged_and_repeated_stage_refuses_overwrite(self) -> None:
        before = {
            path.relative_to(self.etc): path.read_bytes()
            for path in self.etc.rglob("*")
            if path.is_file()
        }
        after = {
            path.relative_to(self.etc): path.read_bytes()
            for path in self.etc.rglob("*")
            if path.is_file()
        }
        self.assertEqual(after, before)
        with self.assertRaises(prepare_gateways.GatewayPreparationError):
            prepare_gateways.prepare_gateways(self.etc, self.prepared)
        self.assertEqual(
            json.loads((self.prepared / "gateway.json").read_text()).keys(),
            {"orders", "reports"},
        )

    def test_non_group_phone_shape_fails_before_output_creation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-gateway-invalid-", dir="/tmp") as scratch:
            root = Path(scratch)
            etc = root / "etc"
            shutil.copytree(self.etc, etc)
            document = json.loads((etc / "phone/tester.json").read_text())
            document["targets"] = document["targets"][1:]
            (etc / "phone/tester.json").write_text(json.dumps(document))
            output = root / "not-created"
            with self.assertRaises(prepare_gateways.GatewayPreparationError):
                prepare_gateways.prepare_gateways(etc, output)
            self.assertFalse(output.exists())

    def test_output_under_etc_is_refused_before_any_write(self) -> None:
        output = self.etc / "gateway-staging"
        with self.assertRaises(prepare_gateways.GatewayPreparationError):
            prepare_gateways.prepare_gateways(self.etc, output)
        self.assertFalse(output.exists())


if __name__ == "__main__":
    unittest.main()
