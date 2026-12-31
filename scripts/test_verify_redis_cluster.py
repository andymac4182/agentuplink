"""Host-independent unit tests for the local Redis Cluster driver."""
from __future__ import annotations

import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch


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
        url = "rediss://" "default:synthetic@localhost:7001/0"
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

    def test_cargo_must_report_one_matching_executable(self) -> None:
        binary = self.root / "custom-target" / "suite-build-id"
        binary.parent.mkdir()
        binary.touch(mode=0o700)

        def message(path, kind="test", test=True):
            return json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": "suite", "kind": [kind]},
                "profile": {"test": test},
                "executable": path,
            }).encode() + b"\n"

        good = message(str(binary))
        unrelated = (b'wrapper output\n{"reason":"build-finished"}\n'
                     + message(str(binary), kind="bin") + message(str(binary), test=False))
        self.assertEqual(driver.artifact(unrelated + good, "suite", "test"), str(binary))
        for output in (unrelated, good + good, message(None), message(str(binary.parent)),
                       message(binary.name), message(str(self.root / "absent"))):
            with self.assertRaises(driver.FixtureError):
                driver.artifact(output, "suite", "test")
        binary.chmod(0o600)
        with self.assertRaises(driver.FixtureError):
            driver.artifact(good, "suite", "test")

    def test_all_builds_resolve_cargo_paths_before_starting_the_cluster(self) -> None:
        def reported(name, kind):
            path = self.root / f"{name}-pinned"
            path.touch(mode=0o700)
            return json.dumps({
                "reason": "compiler-artifact",
                "target": {"name": name, "kind": [kind]},
                "profile": {"test": kind == "test"},
                "executable": str(path),
            }).encode() + b"\n"

        suites = set(suite for suite, _ in driver.TESTS)
        builds = [
            reported("tunnel-exit-node", "bin"),
            reported("caller_verifier", "example"),
            b"".join(reported(suite, "test") for suite in suites),
        ]
        results = [SimpleNamespace(stdout=output) for output in builds]
        with patch.object(driver, "executable", return_value="cargo"), \
                patch.object(driver, "command", side_effect=results) as run, patch("builtins.print"):
            paths = driver.prepare_binaries(self.root, SimpleNamespace(cargo_timeout=12))
        names = {"tunnel-exit-node", "caller_verifier", *suites}
        self.assertEqual(paths, {name: str(self.root / f"{name}-pinned") for name in names})
        self.assertEqual(run.call_count, 3)
        for invocation in run.call_args_list:
            argv = invocation.args[0]
            self.assertIn("--locked", argv)
            self.assertIn("--message-format=json-render-diagnostics", argv)
            self.assertNotIn("env", invocation.kwargs)
        self.assertIn("--no-run", run.call_args.args[0])

    def test_build_error_excludes_artifacts_and_redacts_inherited_redis_url(self) -> None:
        url = "rediss://" "default:synthetic@localhost:7001/0"
        failed = SimpleNamespace(returncode=1, stdout=b"artifact" * 512,
                                 stderr=f"compile error {url}".encode())
        with patch.dict(os.environ, TUNNEL_CATALOG_REDIS_URL=url), \
                patch.object(driver.subprocess, "run", return_value=failed), \
                self.assertRaises(driver.FixtureError) as error:
            driver.command(["cargo", "build", "--message-format=json-render-diagnostics"],
                           label="build", timeout_seconds=12)
        self.assertIn("compile error [redacted]", str(error.exception))
        self.assertNotIn("artifact", str(error.exception))
        self.assertNotIn("synthetic", str(error.exception))

    def test_cluster_credentials_are_only_passed_to_exact_test_executables(self) -> None:
        fixture = SimpleNamespace(
            username="test", password="synthetic", ports=[driver.NodePorts(30000, 40000)],
            certs=self.certs, redis_cli="redis-cli",
        )
        binaries = {name: str(self.root / name) for name in
                    ["tunnel-exit-node", "caller_verifier", *(s for s, _ in driver.TESTS)]}
        result = SimpleNamespace(stdout=b"test result: ok. 1 passed; 0 failed;")
        with patch.dict(os.environ, TUNNEL_RELAY_BIN="/stale", M6C21_KEEP_WORKDIR="1"), \
                patch.object(driver, "command", return_value=result) as run, patch("builtins.print"):
            driver.run_tests(self.root, fixture, SimpleNamespace(cargo_timeout=12), binaries)
        self.assertEqual(run.call_count, len(driver.TESTS))
        for invocation, (suite, name) in zip(run.call_args_list, driver.TESTS):
            self.assertEqual(invocation.args[0], [binaries[suite], "--ignored", "--exact", name])
            env = invocation.kwargs["env"]
            self.assertEqual(env["TUNNEL_EXIT_NODE_BIN"], binaries["tunnel-exit-node"])
            self.assertEqual(env["TUNNEL_CALLER_VERIFIER_BIN"], binaries["caller_verifier"])
            self.assertNotIn("TUNNEL_RELAY_BIN", env)
            self.assertNotIn("M6C21_KEEP_WORKDIR", env)
            self.assertEqual(env["TEST_REDIS_URL"], "rediss://" "test:synthetic@localhost:30000/0")
            self.assertEqual(env["TUNNEL_CATALOG_REDIS_URL"], env["TEST_REDIS_URL"])
            self.assertTrue(invocation.kwargs["own_process_group"])
            self.assertEqual(invocation.kwargs["timeout_seconds"], 12)


if __name__ == "__main__":
    unittest.main()
