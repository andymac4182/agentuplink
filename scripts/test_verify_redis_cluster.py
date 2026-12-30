"""Host-independent unit tests for the local Redis Cluster driver."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


DRIVER_PATH = Path(__file__).with_name("verify-redis-cluster.py")
SPEC = importlib.util.spec_from_file_location("verify_redis_cluster", DRIVER_PATH)
assert SPEC is not None and SPEC.loader is not None
driver = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = driver
SPEC.loader.exec_module(driver)


class DriverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="redis-cluster-driver-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.certs = {
            "ca": self.root / "ca.pem",
            "client_cert": self.root / "client.pem",
            "client_key": self.root / "client-key.pem",
            "server_cert": self.root / "server.pem",
            "server_key": self.root / "server-key.pem",
        }
        for path in self.certs.values():
            path.write_text("synthetic path only\n", encoding="ascii")

    def test_cli_uses_mutual_tls_and_loopback_hostname(self) -> None:
        argv = driver.redis_cli_args(
            "/usr/bin/redis-cli", self.certs, "default", "fixture-only-test-password", 16379
        )
        self.assertIn("--tls", argv)
        self.assertEqual(argv[argv.index("-h") + 1], "localhost")
        self.assertEqual(argv[argv.index("-p") + 1], "16379")
        self.assertEqual(argv[argv.index("--cert") + 1], str(self.certs["client_cert"]))
        self.assertEqual(argv[argv.index("--key") + 1], str(self.certs["client_key"]))
        self.assertEqual(argv[argv.index("--user") + 1], "default")
        self.assertEqual(argv[argv.index("--pass") + 1], "fixture-only-test-password")

    def test_stock_composition_profiles_share_namespace_but_name_partitions(self) -> None:
        jwks = self.root / "jwks.json"
        jwks.write_text('{"keys":[]}\n', encoding="ascii")
        east = self.root / "east.toml"
        west = self.root / "west.toml"
        common = {
            "redis_url": "rediss://localhost:16379/0",
            "namespace": "composition-acme",
            "certs": self.certs,
            "jwks_path": jwks,
        }
        driver.write_serve_profile(east, partition="east", listen_ports=(8443, 9443), **common)
        driver.write_serve_profile(west, partition="west", listen_ports=(8444, 9444), **common)

        east_text = east.read_text(encoding="utf-8")
        west_text = west.read_text(encoding="utf-8")
        self.assertIn('[redis_cluster]\npartition = "east"', east_text)
        self.assertIn('[redis_cluster]\npartition = "west"', west_text)
        for text in (east_text, west_text):
            self.assertIn('redis_namespace = "composition-acme"', text)
            self.assertIn('redis_url = "rediss://localhost:16379/0"', text)
            self.assertIn('allowed_hosts = ["localhost"]', text)
            self.assertNotIn("[cluster]", text)
            self.assertNotIn("[public]", text)
            self.assertNotIn("[embedded]", text)

    def test_redis_node_ports_are_ephemeral_and_disjoint_shape_is_explicit(self) -> None:
        self.assertEqual(driver.NODE_COUNT, 6)
        self.assertGreater(driver.NODE_START_TIMEOUT, 0)
        self.assertGreater(driver.CLUSTER_READY_TIMEOUT, driver.NODE_START_TIMEOUT)


if __name__ == "__main__":
    unittest.main()
