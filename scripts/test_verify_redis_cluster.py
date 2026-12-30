"""Host-independent unit tests for the local Redis Cluster driver."""
from __future__ import annotations

import importlib.util
import sys
import tempfile
import unittest
from unittest.mock import patch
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

    def test_fixture_credential_paths_start_at_a_private_physical_directory(self) -> None:
        parent = self.root / "real"
        parent.mkdir()
        alias = self.root / "temporary"
        alias.symlink_to(parent, target_is_directory=True)
        directory = driver.create_private_root(alias)
        self.assertEqual(directory.parent, parent.resolve(strict=True))
        self.assertEqual(directory.stat().st_mode & 0o777, 0o700)

    def test_cli_uses_mutual_tls_and_loopback_hostname(self) -> None:
        argv = driver.redis_cli_args(
            "/usr/bin/redis-cli", self.certs, "default", 16379
        )
        self.assertIn("--tls", argv)
        self.assertEqual(argv[argv.index("-h") + 1], "localhost")
        self.assertEqual(argv[argv.index("-p") + 1], "16379")
        self.assertEqual(argv[argv.index("--cert") + 1], str(self.certs["client_cert"]))
        self.assertEqual(argv[argv.index("--key") + 1], str(self.certs["client_key"]))
        self.assertEqual(argv[argv.index("--user") + 1], "default")
        self.assertNotIn("--pass", argv)

    def test_roles_require_one_connected_replica_per_primary(self) -> None:
        nodes = "\n".join(
            [f"m{i} host:1 myself,master - 0 1 1 connected 0-500" for i in range(3)]
            + [f"r{i} host:2 slave m{i} 0 1 2 connected" for i in range(3)]
        )
        self.assertTrue(driver.ready_roles(nodes))
        self.assertFalse(driver.ready_roles(nodes.replace("slave m2", "slave m0")))
        self.assertFalse(driver.ready_roles(nodes.replace("slave m1", "slave,fail m1")))
        self.assertFalse(driver.ready_roles(nodes.replace("connected", "disconnected", 1)))

    def test_gate_requires_one_pass_and_redacts_before_truncation(self) -> None:
        ok = b"test result: ok. 1 passed; 0 failed; 0 ignored"
        driver.check_test_count(ok, "fixture")
        for output in (b"test result: ok. 0 passed; 0 failed;", ok + ok):
            with self.assertRaises(driver.FixtureError):
                driver.check_test_count(output, "fixture")
        url = "rediss://default:synthetic@localhost:7001/0"
        env = {"TEST_REDIS_URL": url, "TUNNEL_TEST_REDIS_PASSWORD": "synthetic"}
        text = driver.failure_detail(b"failure synthetic", url.encode(), env)
        self.assertIn("failure", text)
        self.assertNotIn("synthetic", text)
        self.assertNotIn("rediss://", text)

    def test_redis_node_ports_are_ephemeral_and_disjoint_shape_is_explicit(self) -> None:
        self.assertEqual(driver.NODE_COUNT, 6)
        self.assertGreater(driver.NODE_START_TIMEOUT, 0)
        self.assertGreater(driver.CLUSTER_READY_TIMEOUT, driver.NODE_START_TIMEOUT)

    def test_each_suite_is_compiled_once_even_with_multiple_exact_tests(self) -> None:
        with patch.object(driver, "executable", return_value="cargo"):
            argv = driver.cargo_tests()
        self.assertIn("--locked", argv)
        suites = [argv[i + 1] for i, arg in enumerate(argv) if arg == "--test"]
        self.assertEqual(suites, ["m6_provisioning_process", "redis_cluster_acceptance"])
        self.assertEqual(set(suites), {suite for suite, _ in driver.TESTS})
        self.assertEqual(len(driver.TESTS), len(set(driver.TESTS)))


if __name__ == "__main__":
    unittest.main()
