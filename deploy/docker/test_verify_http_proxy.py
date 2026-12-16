#!/usr/bin/env python3
"""Offline unit tests for verify-http-proxy.py.

These tests intentionally never invoke Docker, OpenSSL, Redis, a relay image,
or a network socket. The real image gate is run separately by an operator with
already-loaded, digest-pinned images.
"""

from __future__ import annotations

from contextlib import contextmanager
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("verify-http-proxy.py")
SPEC = importlib.util.spec_from_file_location("verify_http_proxy_gate_tested", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("could not load verify-http-proxy.py")
GATE = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = GATE
SPEC.loader.exec_module(GATE)


class VerifyHttpProxyTests(unittest.TestCase):
    def test_image_references_must_be_lowercase_immutable_digests(self) -> None:
        valid = "registry.example.test/agentuplink/relay@sha256:" + "a" * 64
        self.assertEqual(GATE.validate_image_ref(valid, option="--relay-image"), valid)
        for value in (
            "relay:latest",
            "relay@sha256:" + "A" * 64,
            "relay@sha256:" + "a" * 63,
            "relay@sha256:" + "a" * 65,
            " relay@sha256:" + "a" * 64,
            "https://relay@sha256:" + "a" * 64,
        ):
            with self.subTest(value=value), self.assertRaises(GATE.GateError):
                GATE.validate_image_ref(value, option="--relay-image")

    def test_runtime_hardening_is_nonroot_and_pull_free(self) -> None:
        flags = GATE._hardened()
        self.assertIn("--pull=never", flags)
        self.assertIn("--read-only", flags)
        self.assertIn("--cap-drop=ALL", flags)
        self.assertIn("--security-opt=no-new-privileges=true", flags)
        self.assertIn("--user", flags)
        self.assertIn("65532:65532", flags)

    def test_origin_has_no_credentials_or_host_ports(self) -> None:
        resources = GATE.Resources("nonce", network="test")
        with patch.object(GATE, "_docker", return_value="id") as docker:
            GATE._start(resources, "test", "test", ["origin"])
        args = docker.call_args.args[0]
        self.assertNotIn("--publish", args)
        self.assertNotIn("--mount", args)
        self.assertIn("--network", args)

    def test_redis_access_is_read_only_except_for_its_disposable_data(self) -> None:
        resources = GATE.Resources("nonce", network="test",
                                   volumes={"redis": "config", "redis-data": "catalog"})
        with patch.object(GATE, "_docker", return_value="id") as docker:
            GATE._start(resources, "test", "test", ["redis-server"], role="redis")
        args = docker.call_args.args[0]
        self.assertIn("type=volume,src=config,dst=/etc/agentuplink,volume-nocopy,readonly", args)
        self.assertIn("type=volume,src=catalog,dst=/data,volume-nocopy", args)
        self.assertIn("--read-only", args)
        self.assertNotIn("--publish", args)

    def test_image_metadata_requires_shipped_entrypoint_and_uid(self) -> None:
        config = {"User": "65532:65532", "Entrypoint": ["/usr/local/bin/tunnel-relay"]}
        with patch.object(GATE, "_docker", return_value=json.dumps(config)) as docker:
            GATE._inspect_image("relay@sha256:" + "b" * 64, "relay")
        docker.assert_called_once()
        bad = {"User": "0:0", "Entrypoint": ["/usr/local/bin/tunnel-relay"]}
        with patch.object(GATE, "_docker", return_value=json.dumps(bad)):
            with self.assertRaises(GATE.GateError):
                GATE._inspect_image("relay@sha256:" + "b" * 64, "relay")

    def test_cleanup_only_removes_owned_exact_resources(self) -> None:
        resources = GATE.Resources(
            "nonce",
            network="agent-uplink-http-nonce",
            volumes={"relay": "agent-uplink-http-stage-nonce"},
            containers=["upstream-a-nonce", "relay-nonce"],
        )
        calls: list[list[str]] = []
        with patch.object(GATE, "_docker", side_effect=lambda args, **_: calls.append(args)):
            resources.cleanup()
        self.assertEqual(
            calls,
            [
                ["rm", "--force", "relay-nonce"],
                ["rm", "--force", "upstream-a-nonce"],
                ["volume", "rm", "agent-uplink-http-stage-nonce"],
                ["network", "rm", "agent-uplink-http-nonce"],
            ],
        )
        self.assertFalse(any("prune" in argument for call in calls for argument in call))
        self.assertFalse(any("ps" == argument for call in calls for argument in call))

    def test_cleanup_failure_is_reported_after_all_resources_are_attempted(self) -> None:
        resources = GATE.Resources("fixture", network="net", volumes={"relay": "vol"}, containers=["exit"])
        with patch.object(GATE, "_docker", side_effect=[GATE.GateError("failed"), "", ""]) as docker:
            with self.assertRaisesRegex(GATE.GateError, "cleanup incomplete"):
                resources.cleanup()
        self.assertEqual(docker.call_count, 3)

    def test_synthetic_credentials_do_not_cross_roles_or_enter_argv(self) -> None:
        with patch.object(Path, "read_text", lambda path, **_: path.name):
            files = json.loads(GATE._stage_payload(Path("/synthetic")))
        for role, paths in files.items():
            self.assertFalse(any("private-ca" in path for path in paths))
            if role.startswith("device"):
                self.assertTrue(all(path.startswith(role + "/") for path in paths))
        self.assertNotIn("relay/redis/redis-client-key.pem", files["redis"])
        self.assertNotIn("relay/redis/redis-server-key.pem", files["relay"])
        with patch.object(Path, "read_text", return_value="ca"), patch.object(
            GATE, "_docker", return_value='{"status":200,"label":"upstream-a"}'
        ) as docker:
            result = GATE._request("caller", Path("ca"), token=b"fixture-only", service="id",
                                   selector_header=GATE.EXIT_HEADER, selector="a")
        self.assertEqual(result.label, "upstream-a")
        self.assertNotIn("fixture-only", " ".join(docker.call_args.args[0]))
        self.assertIn("fixture-only", docker.call_args.kwargs["payload"])

    def test_exercise_covers_direct_group_and_unauthorized_paths(self) -> None:
        ids = GATE.ProxyIds("tenant", "user", "device-a", "device-b", "service", "group")
        responses = [
            GATE.HttpResponse(200, "upstream-a"),
            GATE.HttpResponse(200, "upstream-b"),
            *(
                GATE.HttpResponse(200, "upstream-a")
                if index % 2 == 0
                else GATE.HttpResponse(200, "upstream-b")
                for index in range(12)
            ),
            GATE.HttpResponse(401, None),
            GATE.HttpResponse(404, None),
        ]
        seen: list[tuple[str, str, str | None]] = []

        def request(*_args, **kwargs):
            seen.append(
                (
                    kwargs["selector_header"],
                    kwargs["selector"],
                    kwargs["token"],
                )
            )
            return responses.pop(0)

        with patch.object(GATE, "_request", side_effect=request):
            GATE._exercise("caller", Path("/tmp/synthetic-ca.pem"), b"synthetic-token", ids)
        self.assertEqual(len(seen), 16)
        self.assertEqual(seen[0][:2], (GATE.EXIT_HEADER, "device-a"))
        self.assertEqual(seen[1][:2], (GATE.EXIT_HEADER, "device-b"))
        self.assertEqual(seen[2][0], GATE.GROUP_HEADER)
        self.assertIsNone(seen[-2][2])
        self.assertEqual(seen[-1][0], GATE.GROUP_HEADER)

    def test_upstream_and_staging_scripts_are_network_and_payload_bounded(self) -> None:
        for script in (GATE.UPSTREAM_SCRIPT, GATE.STAGE_SCRIPT, GATE.CALLER_SCRIPT):
            compile(script, "fixture", "exec")
        self.assertIn("Groups = X25519MLKEM768", GATE.CALLER_SCRIPT)
        self.assertIn("SignatureAlgorithms = mldsa65", GATE.CALLER_SCRIPT)
        self.assertIn('ThreadingHTTPServer(("0.0.0.0", 8080)', GATE.UPSTREAM_SCRIPT)
        self.assertIn("log_message(self, *_args)", GATE.UPSTREAM_SCRIPT)
        self.assertIn("os.chown(path, 65532, 65532)", GATE.STAGE_SCRIPT)
        self.assertIn('os.chmod(path, 0o600)', GATE.STAGE_SCRIPT)


if __name__ == "__main__":
    raise SystemExit(unittest.main())
