#!/usr/bin/env python3
"""Offline synthetic tests for migrate-exit-node-groups.py."""

from __future__ import annotations

import copy
import fnmatch
import importlib.util
from pathlib import Path
import sys
import unittest


SCRIPT = Path(__file__).with_name("migrate-exit-node-groups.py")
SPEC = importlib.util.spec_from_file_location("migrate_exit_node_groups", SCRIPT)
if SPEC is None or SPEC.loader is None:  # pragma: no cover - import failure
    raise RuntimeError("could not load migration module")
MIGRATION = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MIGRATION
SPEC.loader.exec_module(MIGRATION)


class MemoryRedis:
    """Small synthetic Redis authority with the commands the migration reads."""

    def __init__(self) -> None:
        self.strings: dict[str, bytes] = {}
        self.hashes: dict[str, dict[str, bytes]] = {}
        self.sets: dict[str, set[bytes]] = {}
        self.run_id = "synthetic-run"

    def string(self, key: str, value: str) -> None:
        self.strings[key] = value.encode()

    def hash(self, key: str, **values: str) -> None:
        self.hashes[key] = {field: value.encode() for field, value in values.items()}

    def add(self, key: str, *values: str) -> None:
        self.sets.setdefault(key, set()).update(value.encode() for value in values)

    def snapshot(self) -> tuple[dict[str, bytes], dict[str, dict[str, bytes]], dict[str, set[bytes]]]:
        return copy.deepcopy((self.strings, self.hashes, self.sets))

    def call(self, command: str, *arguments: object) -> object:
        command = command.upper()
        if command == "PING":
            return b"PONG"
        if command == "GET":
            return self.strings.get(str(arguments[0]))
        if command == "INFO":
            return f"# Server\r\nrun_id:{self.run_id}\r\n".encode()
        if command == "TYPE":
            key = str(arguments[0])
            if key in self.hashes:
                return b"hash"
            if key in self.sets:
                return b"set"
            if key in self.strings:
                return b"string"
            return b"none"
        if command == "SMEMBERS":
            return sorted(self.sets.get(str(arguments[0]), set()))
        if command == "HMGET":
            key = str(arguments[0])
            record = self.hashes.get(key, {})
            return [record.get(str(field)) for field in arguments[1:]]
        if command == "SCAN":
            pattern = str(arguments[2])
            keys = sorted(
                key
                for key in set(self.strings) | set(self.hashes) | set(self.sets)
                if fnmatch.fnmatchcase(key, pattern)
            )
            return [b"0", [key.encode() for key in keys]]
        if command == "EVAL":
            return self._eval(arguments)
        raise AssertionError(f"unexpected synthetic Redis command: {command}")

    def _eval(self, arguments: tuple[object, ...]) -> list[bytes]:
        _script, key_count_value, *rest = arguments
        key_count = int(str(key_count_value))
        keys = [str(value) for value in rest[:key_count]]
        values = list(rest[key_count:])
        prefix = str(values[0])
        generation = str(values[1])
        count = int(str(values[2]))
        generation_key = keys[0]
        if self.strings.get(generation_key) != generation.encode():
            return [b"generation"]
        if any(key.startswith(f"{prefix}coord:beacon:") for key in self.strings):
            return [b"writers"]
        if any(key.startswith(f"{prefix}coord:owner:") for key in self.strings):
            return [b"writers"]
        if len(keys) != count + 1:
            return [b"shape"]
        for index, key in enumerate(keys[1:]):
            offset = 3 + index * 3
            expected = _bytes(values[offset])
            version = str(values[offset + 2]).encode()
            record = self.hashes.get(key, {})
            if record.get("capabilities") != expected or record.get("version") != version:
                return [b"conflict"]
        for index, key in enumerate(keys[1:]):
            offset = 3 + index * 3
            self.hashes[key]["capabilities"] = _bytes(values[offset + 1])
        next_generation = str(int(generation) + 1).encode()
        self.strings[generation_key] = next_generation
        return [b"ok", str(count).encode(), next_generation]


def _bytes(value: object) -> bytes:
    return value if isinstance(value, bytes) else str(value).encode()


def _settings() -> MIGRATION.Settings:
    return MIGRATION.Settings(
        config_path=Path("/synthetic/relay/relay.toml"),
        redis_url="redis://127.0.0.1:6379/0",
        redis_namespace="agent-tunnel-aws-synthetic",
        deployment_incarnation="demo-incarnation",
        redis_tls_root_ca_path=None,
        redis_tls_client_cert_path=None,
        redis_tls_client_key_path=None,
    )


def _fixture() -> tuple[MemoryRedis, MIGRATION.Settings, str, str, str]:
    redis = MemoryRedis()
    settings = _settings()
    prefix = settings.prefix
    tenant_a = "11111111-1111-4111-8111-111111111111"
    tenant_b = "22222222-2222-4222-8222-222222222222"
    device_a = "33333333-3333-4333-8333-333333333333"
    device_b = "44444444-4444-4444-8444-444444444444"
    service = "55555555-5555-4555-8555-555555555555"
    group = "66666666-6666-4666-8666-666666666666"
    principal = "77777777-7777-4777-8777-777777777777"
    redis.string(f"{prefix}meta:fixture_seeded", "1")
    redis.string(f"{prefix}meta:active_incarnation", settings.deployment_incarnation)
    redis.string(f"{prefix}meta:redis_run_id", redis.run_id)
    redis.string(f"{prefix}meta:catalog_generation", "7")
    redis.hash(
        f"{prefix}membership:{tenant_a}:{principal}",
        tenant_id=tenant_a,
        user_id=principal,
        role="member",
        active="1",
    )
    redis.add(f"{prefix}idx:tenants", tenant_a, tenant_b)
    for tenant, device in ((tenant_a, device_a), (tenant_b, device_b)):
        redis.hash(f"{prefix}tenant:{tenant}", tenant_id=tenant, active="1" if tenant == tenant_a else "0")
        redis.add(f"{prefix}idx:devices:{tenant}", device)
        redis.hash(
            f"{prefix}device:{tenant}:{device}",
            tenant_id=tenant,
            device_id=device,
            active="1" if device == device_a else "0",
        )
        redis.add(f"{prefix}idx:services:{tenant}:{device}", service)
        raw = (
            '{ "operations": ["http:invoke"], '
            '"http_forward_profile":"http-proxy-v1", '
            f'"client_group_id":"{group}", "forward_authorization":true }}'
        )
        redis.hash(
            f"{prefix}service:{tenant}:{device}:{service}",
            tenant_id=tenant,
            device_id=device,
            service_id=service,
            service_type="http-forward",
            capabilities=raw,
            version="3" if device == device_a else "9",
            active="1" if device == device_a else "0",
        )
    redis.hash(
        f"{prefix}grant:{tenant_a}:{principal}:{device_a}:{service}",
        tenant_id=tenant_a,
        principal_id=principal,
        device_id=device_a,
        service_id=service,
        revision="2",
        permissions='["http:invoke"]',
        active="1",
    )
    return redis, settings, tenant_a, device_a, service


class MigrationTests(unittest.TestCase):
    def test_dry_run_apply_and_inverse_preserve_versions_and_group(self) -> None:
        redis, settings, tenant_a, device_a, service = _fixture()
        prefix = settings.prefix
        before = redis.snapshot()
        grant_key = (
            f"{prefix}grant:11111111-1111-4111-8111-111111111111:"
            f"77777777-7777-4777-8777-777777777777:"
            f"33333333-3333-4333-8333-333333333333:"
            f"55555555-5555-4555-8555-555555555555"
        )
        grant_before = copy.deepcopy(redis.hashes[grant_key])
        plan = MIGRATION.build_plan(redis, settings)
        self.assertEqual(len(plan.mutations), 2)
        self.assertEqual(plan.already_converted, 0)
        self.assertEqual(plan.writer_keys, 0)
        self.assertEqual(redis.snapshot(), before)

        self.assertEqual(MIGRATION.apply_plan(redis, plan, writers_stopped=True), 2)
        migrated = redis.hashes[f"{prefix}service:{tenant_a}:{device_a}:{service}"]
        self.assertIn(b'"exit_node_group_id"', migrated["capabilities"])
        self.assertNotIn(b'"client_group_id"', migrated["capabilities"])
        self.assertEqual(migrated["version"], b"3")
        self.assertEqual(redis.strings[f"{prefix}meta:catalog_generation"], b"8")
        self.assertEqual(redis.hashes[grant_key], grant_before)

        second = MIGRATION.build_plan(redis, settings)
        self.assertEqual(len(second.mutations), 0)
        self.assertEqual(second.already_converted, 2)
        self.assertEqual(MIGRATION.apply_plan(redis, second, writers_stopped=True), 0)

        rollback = MIGRATION.build_plan(redis, settings, rollback=True)
        self.assertEqual(len(rollback.mutations), 2)
        self.assertEqual(MIGRATION.apply_plan(redis, rollback, writers_stopped=True), 2)
        restored = redis.hashes[f"{prefix}service:{tenant_a}:{device_a}:{service}"]["capabilities"]
        self.assertIn(b'"client_group_id"', restored)
        self.assertNotIn(b'"exit_node_group_id"', restored)
        self.assertEqual(redis.strings[f"{prefix}meta:catalog_generation"], b"9")

    def test_inactive_demo_tenant_and_revoked_device_are_included(self) -> None:
        redis, settings, tenant_a, device_a, service = _fixture()
        plan = MIGRATION.build_plan(redis, settings)
        self.assertEqual(len(plan.mutations), 2)
        self.assertTrue(
            any(
                mutation.key.endswith(
                    "22222222-2222-4222-8222-222222222222:"
                    "44444444-4444-4444-8444-444444444444:"
                    "55555555-5555-4555-8555-555555555555"
                )
                for mutation in plan.mutations
            )
        )
        self.assertTrue(
            any(mutation.key.endswith(f"{tenant_a}:{device_a}:{service}") for mutation in plan.mutations)
        )

    def test_conflicting_scope_and_malformed_json_refuse_without_writes(self) -> None:
        redis, settings, tenant_a, device_a, service = _fixture()
        key = f"{settings.prefix}service:{tenant_a}:{device_a}:{service}"
        redis.hashes[key]["capabilities"] = b'{"client_group_id":"66666666-6666-4666-8666-666666666666",' \
            b'"exit_node_group_id":"66666666-6666-4666-8666-666666666666",' \
            b'"http_forward_profile":"http-proxy-v1","operations":["http:invoke"]}'
        before = redis.snapshot()
        with self.assertRaises(MIGRATION.MigrationError):
            MIGRATION.build_plan(redis, settings)
        self.assertEqual(redis.snapshot(), before)

        redis, settings, tenant_a, device_a, service = _fixture()
        key = f"{settings.prefix}service:{tenant_a}:{device_a}:{service}"
        redis.hashes[key]["capabilities"] = b"{malformed"
        with self.assertRaises(MIGRATION.MigrationError):
            MIGRATION.build_plan(redis, settings)

    def test_unexpected_group_scope_and_orphan_service_refuse(self) -> None:
        redis, settings, tenant_a, device_a, service = _fixture()
        key = f"{settings.prefix}service:{tenant_a}:{device_a}:{service}"
        redis.hashes[key]["capabilities"] = (
            b'{"operations":["http:invoke"],"http_forward_profile":"mcp-2025-11-25",'
            b'"client_group_id":"66666666-6666-4666-8666-666666666666"}'
        )
        with self.assertRaisesRegex(MIGRATION.MigrationError, "unexpected service scope"):
            MIGRATION.build_plan(redis, settings)

        redis, settings, tenant_a, device_a, service = _fixture()
        orphan = f"{settings.prefix}service:{tenant_a}:{device_a}:77777777-7777-4777-8777-777777777777"
        redis.hash(
            orphan,
            tenant_id=tenant_a,
            device_id=device_a,
            service_id="77777777-7777-4777-8777-777777777777",
            service_type="echo",
            capabilities="{}",
            version="1",
            active="0",
        )
        with self.assertRaisesRegex(MIGRATION.MigrationError, "does not match"):
            MIGRATION.build_plan(redis, settings)

    def test_generation_and_writer_cas_refuse_races(self) -> None:
        redis, settings, *_ = _fixture()
        plan = MIGRATION.build_plan(redis, settings)
        redis.strings[f"{settings.prefix}meta:catalog_generation"] = b"8"
        with self.assertRaisesRegex(MIGRATION.MigrationError, "catalog changed"):
            MIGRATION.apply_plan(redis, plan, writers_stopped=True)

        redis, settings, *_ = _fixture()
        plan = MIGRATION.build_plan(redis, settings)
        redis.string(f"{settings.prefix}coord:owner:demo-incarnation:111:222", "lease")
        with self.assertRaisesRegex(MIGRATION.MigrationError, "writer appeared"):
            MIGRATION.apply_plan(redis, plan, writers_stopped=True)

    def test_namespace_and_apply_acknowledgement_are_explicit(self) -> None:
        redis, settings, *_ = _fixture()
        bad = MIGRATION.Settings(
            config_path=settings.config_path,
            redis_url=settings.redis_url,
            redis_namespace="agent-tunnel-production",
            deployment_incarnation=settings.deployment_incarnation,
            redis_tls_root_ca_path=None,
            redis_tls_client_cert_path=None,
            redis_tls_client_key_path=None,
        )
        with self.assertRaises(MIGRATION.MigrationError):
            MIGRATION.build_plan(redis, bad)
        plan = MIGRATION.build_plan(redis, settings)
        with self.assertRaisesRegex(MIGRATION.MigrationError, "writers-stopped"):
            MIGRATION.apply_plan(redis, plan, writers_stopped=False)


if __name__ == "__main__":
    unittest.main()
