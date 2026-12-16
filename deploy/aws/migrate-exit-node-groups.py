#!/usr/bin/env python3
"""Migrate the demo catalog's HTTP group capability name.

The AWS demo used ``client_group_id`` before the capability was renamed to
``exit_node_group_id``.  This command is deliberately a one-time, narrow
catalog migration.  It reads the relay configuration, defaults to a dry run,
and changes only the ``capabilities`` field of indexed HTTP proxy service
hashes.  It never rewrites a service version, a grant, a device, a lease, or
an index.

The migration is scoped to the generated AWS demo namespace (the
``agent-tunnel-aws-`` prefix).  A single Redis Lua transaction checks the
catalog generation, every service's expected capability bytes and version,
and the absence of active relay/device coordination keys before changing any
record.  ``--writers-stopped`` is an explicit operator acknowledgement for an
apply; the Lua check remains the authority if a writer races the command.

Examples::

    python3 deploy/aws/migrate-exit-node-groups.py \
        --config /etc/agentuplink/relay/relay.toml
    python3 deploy/aws/migrate-exit-node-groups.py \
        --config /etc/agentuplink/relay/relay.toml \
        --apply --writers-stopped
    python3 deploy/aws/migrate-exit-node-groups.py \
        --config /etc/agentuplink/relay/relay.toml \
        --rollback --apply --writers-stopped

The Redis URL and TLS material are read only from the relay configuration;
they are never accepted as command-line arguments or printed.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import re
import socket
import ssl
import sys
from pathlib import Path
from typing import Any, Iterable, NoReturn
import uuid
from urllib.parse import unquote, urlsplit

import tomllib


OLD_CAPABILITY = "client_group_id"
NEW_CAPABILITY = "exit_node_group_id"
HTTP_SERVICE_TYPE = "http-forward"
HTTP_PROXY_PROFILE = "http-proxy-v1"
AWS_NAMESPACE_PREFIX = "agent-tunnel-aws-"

MAX_NAMESPACE_BYTES = 96
MAX_IDENTIFIER_BYTES = 128
MAX_TENANTS = 256
MAX_DEVICES = 2_048
MAX_SERVICES = 4_096
MAX_SCAN_KEYS = 8_192
MAX_CAPABILITIES_BYTES = 512 * 1024
MAX_MIGRATION_BYTES = 8 * 1024 * 1024
MAX_RESP_LINE = 64 * 1024
MAX_RESP_BULK = 4 * 1024 * 1024
MAX_RESP_ARRAY = 16_384
REDIS_TIMEOUT_SECONDS = 5.0


class MigrationError(RuntimeError):
    """A safe, operator-facing refusal without Redis payloads."""


def _fail(message: str) -> NoReturn:
    raise MigrationError(message)


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    _fail("Redis returned an invalid value")


def _as_text(value: Any, label: str) -> str:
    try:
        return _as_bytes(value).decode("utf-8")
    except (UnicodeDecodeError, MigrationError):
        _fail(f"Redis returned invalid {label}")


def _optional_text(value: Any, label: str) -> str | None:
    if value is None:
        return None
    return _as_text(value, label)


def _canonical_uuid(value: Any, label: str) -> str:
    text = _as_text(value, label)
    try:
        parsed = uuid.UUID(text)
    except (ValueError, AttributeError):
        _fail(f"invalid {label}")
    if parsed.int == 0 or str(parsed) != text:
        _fail(f"invalid {label}")
    return text


def _valid_decimal(value: str) -> bool:
    return bool(re.fullmatch(r"(?:0|[1-9][0-9]*)", value))


def _canonical_identifier(value: Any, label: str) -> str:
    text = _as_text(value, label)
    if not text or len(text.encode("utf-8")) > MAX_IDENTIFIER_BYTES:
        _fail(f"invalid {label}")
    if any(ord(char) < 0x20 or char.isspace() for char in text):
        _fail(f"invalid {label}")
    return text


def _duplicate_reject(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            _fail("service capabilities contain duplicate JSON fields")
        result[key] = value
    return result


def _reject_json_constant(_constant: str) -> NoReturn:
    raise ValueError("non-finite JSON number")


def _parse_capabilities(raw: bytes) -> dict[str, Any]:
    if not raw or len(raw) > MAX_CAPABILITIES_BYTES:
        _fail("service capabilities are missing or too large")
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_duplicate_reject,
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, ValueError, json.JSONDecodeError, TypeError, RecursionError):
        _fail("service capabilities contain malformed JSON")
    if not isinstance(value, dict):
        _fail("service capabilities must be a JSON object")
    return value


def _top_level_key_spans(text: str) -> dict[str, tuple[int, int]]:
    """Return top-level object key token spans without reformatting values."""

    decoder = json.JSONDecoder()
    spans: dict[str, tuple[int, int]] = {}
    index = 0

    def skip_space(position: int) -> int:
        while position < len(text) and text[position].isspace():
            position += 1
        return position

    index = skip_space(index)
    if index >= len(text) or text[index] != "{":
        _fail("service capabilities must be a JSON object")
    index = skip_space(index + 1)
    if index < len(text) and text[index] == "}":
        return spans
    while True:
        index = skip_space(index)
        key_start = index
        try:
            key, key_end = decoder.raw_decode(text, index)
        except (ValueError, json.JSONDecodeError, RecursionError):
            _fail("service capabilities contain malformed JSON")
        if not isinstance(key, str):
            _fail("service capabilities contain a non-string field name")
        if key in spans:
            _fail("service capabilities contain duplicate JSON fields")
        spans[key] = (key_start, key_end)
        index = skip_space(key_end)
        if index >= len(text) or text[index] != ":":
            _fail("service capabilities contain malformed JSON")
        index = skip_space(index + 1)
        try:
            _unused, index = decoder.raw_decode(text, index)
        except (ValueError, json.JSONDecodeError, RecursionError):
            _fail("service capabilities contain malformed JSON")
        index = skip_space(index)
        if index >= len(text):
            _fail("service capabilities contain malformed JSON")
        if text[index] == "}":
            return spans
        if text[index] != ",":
            _fail("service capabilities contain malformed JSON")
        index += 1


def _rename_capability(raw: bytes, old: str, new: str) -> bytes:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        _fail("service capabilities contain invalid UTF-8")
    spans = _top_level_key_spans(text)
    span = spans.get(old)
    if span is None:
        _fail("service capability rename target is missing")
    replacement = json.dumps(new, ensure_ascii=True, separators=(",", ":"))
    return (text[: span[0]] + replacement + text[span[1] :]).encode("utf-8")


@dataclass(frozen=True)
class Settings:
    config_path: Path
    redis_url: str
    redis_namespace: str
    deployment_incarnation: str
    redis_tls_root_ca_path: Path | None
    redis_tls_client_cert_path: Path | None
    redis_tls_client_key_path: Path | None

    @property
    def prefix(self) -> str:
        return f"tunnel-catalog:{self.redis_namespace}:"


@dataclass(frozen=True)
class ServiceMutation:
    key: str
    expected_capabilities: bytes
    replacement_capabilities: bytes
    version: str


@dataclass(frozen=True)
class MigrationPlan:
    settings: Settings
    generation: str
    mutations: tuple[ServiceMutation, ...]
    already_converted: int
    writer_keys: int


class RedisCommandError(RuntimeError):
    """A Redis error intentionally kept out of operator diagnostics."""


class RespProtocolError(RuntimeError):
    """A bounded RESP decoding error."""


class RespConnection:
    """Small bounded RESP2 client using only the Python standard library."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._socket: socket.socket | ssl.SSLSocket | None = None
        self._buffer = bytearray()

    def __enter__(self) -> "RespConnection":
        self.open()
        return self

    def __exit__(self, _type: Any, _value: Any, _traceback: Any) -> None:
        self.close()

    def open(self) -> None:
        if self._socket is not None:
            return
        parts = urlsplit(self._settings.redis_url)
        host = parts.hostname
        port = parts.port or 6379
        if not host:
            _fail("Redis configuration has no host")
        try:
            raw = socket.create_connection((host, port), timeout=REDIS_TIMEOUT_SECONDS)
            raw.settimeout(REDIS_TIMEOUT_SECONDS)
            if parts.scheme == "rediss":
                context = ssl.create_default_context(
                    cafile=(
                        str(self._settings.redis_tls_root_ca_path)
                        if self._settings.redis_tls_root_ca_path
                        else None
                    )
                )
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                if self._settings.redis_tls_client_cert_path:
                    context.load_cert_chain(
                        str(self._settings.redis_tls_client_cert_path),
                        str(self._settings.redis_tls_client_key_path),
                    )
                wrapped: ssl.SSLSocket = context.wrap_socket(raw, server_hostname=host)
                wrapped.settimeout(REDIS_TIMEOUT_SECONDS)
                self._socket = wrapped
            else:
                self._socket = raw
        except (OSError, ssl.SSLError, ValueError) as error:
            self.close()
            raise MigrationError("could not connect to the configured Redis authority") from error
        try:
            if parts.password is not None:
                username = unquote(parts.username) if parts.username else None
                password = unquote(parts.password)
                if username is None:
                    self.call("AUTH", password)
                else:
                    self.call("AUTH", username, password)
            if _redis_database(self._settings.redis_url) != 0:
                self.call("SELECT", str(_redis_database(self._settings.redis_url)))
            self.call("PING")
        except (RedisCommandError, RespProtocolError, OSError, TimeoutError) as error:
            self.close()
            raise MigrationError("Redis authority did not accept the connection") from error

    def close(self) -> None:
        if self._socket is not None:
            try:
                self._socket.close()
            except OSError:
                pass
        self._socket = None
        self._buffer.clear()

    def _read_exact(self, size: int) -> bytes:
        if size < 0 or size > MAX_RESP_BULK:
            raise RespProtocolError("RESP bulk bound")
        while len(self._buffer) < size:
            if self._socket is None:
                raise RespProtocolError("closed Redis connection")
            chunk = self._socket.recv(min(64 * 1024, size - len(self._buffer)))
            if not chunk:
                raise RespProtocolError("truncated Redis reply")
            self._buffer.extend(chunk)
        result = bytes(self._buffer[:size])
        del self._buffer[:size]
        return result

    def _read_line(self) -> bytes:
        while True:
            marker = self._buffer.find(b"\r\n")
            if marker >= 0:
                if marker > MAX_RESP_LINE:
                    raise RespProtocolError("RESP line bound")
                result = bytes(self._buffer[:marker])
                del self._buffer[: marker + 2]
                return result
            if len(self._buffer) > MAX_RESP_LINE:
                raise RespProtocolError("RESP line bound")
            if self._socket is None:
                raise RespProtocolError("closed Redis connection")
            chunk = self._socket.recv(64 * 1024)
            if not chunk:
                raise RespProtocolError("truncated Redis reply")
            self._buffer.extend(chunk)

    def _read_reply(self) -> Any:
        if not self._buffer:
            if self._socket is None:
                raise RespProtocolError("closed Redis connection")
            chunk = self._socket.recv(64 * 1024)
            if not chunk:
                raise RespProtocolError("truncated Redis reply")
            self._buffer.extend(chunk)
        prefix = bytes(self._buffer[:1])
        del self._buffer[:1]
        if prefix in (b"+", b"-"):
            line = self._read_line()
            if prefix == b"-":
                raise RedisCommandError("Redis command refused")
            return line
        if prefix == b":":
            line = self._read_line()
            try:
                return int(line)
            except ValueError as error:
                raise RespProtocolError("invalid RESP integer") from error
        if prefix == b"$":
            line = self._read_line()
            try:
                size = int(line)
            except ValueError as error:
                raise RespProtocolError("invalid RESP bulk length") from error
            if size == -1:
                return None
            if size < 0 or size > MAX_RESP_BULK:
                raise RespProtocolError("RESP bulk bound")
            value = self._read_exact(size)
            if self._read_exact(2) != b"\r\n":
                raise RespProtocolError("invalid RESP bulk terminator")
            return value
        if prefix == b"*":
            line = self._read_line()
            try:
                count = int(line)
            except ValueError as error:
                raise RespProtocolError("invalid RESP array length") from error
            if count == -1:
                return None
            if count < 0 or count > MAX_RESP_ARRAY:
                raise RespProtocolError("RESP array bound")
            return [self._read_reply() for _ in range(count)]
        raise RespProtocolError("invalid RESP reply type")

    def call(self, command: str, *arguments: Any) -> Any:
        if self._socket is None:
            raise RespProtocolError("Redis connection is closed")
        encoded = [command.encode("ascii")]
        for argument in arguments:
            if isinstance(argument, bytes):
                value = argument
            elif isinstance(argument, bytearray):
                value = bytes(argument)
            else:
                value = str(argument).encode("utf-8")
            if len(value) > MAX_RESP_BULK:
                raise RespProtocolError("Redis argument bound")
            encoded.append(value)
        payload = b"*" + str(len(encoded)).encode("ascii") + b"\r\n"
        for value in encoded:
            payload += b"$" + str(len(value)).encode("ascii") + b"\r\n" + value + b"\r\n"
        try:
            self._socket.sendall(payload)
            return self._read_reply()
        except (OSError, TimeoutError) as error:
            raise RedisCommandError("Redis command transport failure") from error


def _redis_database(url: str) -> int:
    parts = urlsplit(url)
    path = parts.path or "/0"
    if path == "/":
        return 0
    try:
        database = int(path[1:]) if path.startswith("/") else -1
    except ValueError:
        database = -1
    return database


def _resolve_config_path(config_path: Path, value: str) -> Path:
    path = Path(value).expanduser()
    if path.is_absolute():
        return path
    # AWS installs run relay commands from /etc/agentuplink while the TOML is
    # under /etc/agentuplink/relay.  Match that existing service convention.
    if config_path.parent.name == "relay" and config_path.name == "relay.toml":
        return (config_path.parent.parent / path).resolve()
    return (Path.cwd() / path).resolve()


def _load_settings(config_path: Path) -> Settings:
    try:
        document = tomllib.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise MigrationError("could not read the relay configuration") from error
    if not isinstance(document, dict):
        _fail("relay configuration has an invalid root")
    redis_url = document.get("redis_url")
    namespace = document.get("redis_namespace")
    incarnation = document.get("deployment_incarnation")
    if not all(isinstance(value, str) for value in (redis_url, namespace, incarnation)):
        _fail("relay configuration is missing Redis or deployment settings")
    if len(redis_url) > 512 or any(ord(char) < 0x20 or char.isspace() for char in redis_url):
        _fail("Redis URL is too long or contains whitespace")
    namespace = _canonical_identifier(namespace, "Redis namespace")
    if len(namespace.encode("ascii", errors="ignore")) != len(namespace) or len(namespace) > MAX_NAMESPACE_BYTES:
        _fail("invalid Redis namespace")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", namespace) or not namespace.startswith(AWS_NAMESPACE_PREFIX):
        _fail("migration is limited to an agent-tunnel-aws demo namespace")
    incarnation = _canonical_identifier(incarnation, "deployment incarnation")
    try:
        parts = urlsplit(redis_url)
    except ValueError as error:
        raise MigrationError("Redis URL has an invalid authority") from error
    if parts.scheme not in {"redis", "rediss"} or parts.query or parts.fragment:
        _fail("Redis URL must be a bounded redis:// or rediss:// endpoint")
    try:
        host = parts.hostname
        port = parts.port or 6379
    except ValueError as error:
        raise MigrationError("Redis URL has an invalid authority") from error
    if not host or not 1 <= port <= 65535 or any(ord(char) < 0x20 or char.isspace() for char in host):
        _fail("Redis URL has an invalid authority")
    database = _redis_database(redis_url)
    if database < 0 or database > 1024 or parts.path not in {"", "/", f"/{database}"}:
        _fail("Redis URL has an invalid database")
    if parts.scheme == "redis" and host.lower().strip("[]") not in {"localhost", "127.0.0.1", "::1"}:
        _fail("plaintext Redis is limited to loopback")
    root_value = document.get("redis_tls_root_ca_path")
    cert_value = document.get("redis_tls_client_cert_path")
    key_value = document.get("redis_tls_client_key_path")
    if any(value is not None and not isinstance(value, str) for value in (root_value, cert_value, key_value)):
        _fail("Redis TLS paths must be strings")
    if any(value == "" for value in (root_value, cert_value, key_value)):
        _fail("Redis TLS paths must not be empty")
    if (cert_value is None) != (key_value is None):
        _fail("Redis TLS client certificate and key must be supplied together")
    if parts.scheme != "rediss" and any(value is not None for value in (root_value, cert_value, key_value)):
        _fail("Redis TLS paths require rediss://")
    root = _resolve_config_path(config_path, root_value) if root_value else None
    cert = _resolve_config_path(config_path, cert_value) if cert_value else None
    key = _resolve_config_path(config_path, key_value) if key_value else None
    return Settings(
        config_path=config_path,
        redis_url=redis_url,
        redis_namespace=namespace,
        deployment_incarnation=incarnation,
        redis_tls_root_ca_path=root,
        redis_tls_client_cert_path=cert,
        redis_tls_client_key_path=key,
    )


def _call(redis: Any, command: str, *arguments: Any) -> Any:
    try:
        return redis.call(command, *arguments)
    except MigrationError:
        raise
    except (RedisCommandError, RespProtocolError, OSError, TimeoutError, ValueError) as error:
        raise MigrationError("Redis authority refused a required catalog read") from error


def _members(redis: Any, key: str, label: str, bound: int) -> list[str]:
    reply = _call(redis, "SMEMBERS", key)
    if not isinstance(reply, (list, tuple)) or len(reply) > bound:
        _fail(f"{label} index exceeds the migration bound")
    values = [_as_text(value, label) for value in reply]
    if len(set(values)) != len(values):
        _fail(f"{label} index contains duplicate entries")
    return sorted(values)


def _scan(redis: Any, pattern: str, label: str) -> list[str]:
    cursor = "0"
    values: list[str] = []
    rounds = 0
    while True:
        rounds += 1
        if rounds > MAX_SCAN_KEYS:
            _fail(f"{label} scan exceeds the migration bound")
        reply = _call(redis, "SCAN", cursor, "MATCH", pattern, "COUNT", 128)
        if not isinstance(reply, (list, tuple)) or len(reply) != 2:
            _fail(f"Redis returned an invalid {label} scan")
        cursor = _as_text(reply[0], f"{label} scan cursor")
        batch = reply[1]
        if not isinstance(batch, (list, tuple)):
            _fail(f"Redis returned an invalid {label} scan")
        values.extend(_as_text(value, label) for value in batch)
        if len(values) > MAX_SCAN_KEYS:
            _fail(f"{label} scan exceeds the migration bound")
        if cursor == "0":
            return sorted(set(values))


def _hash_fields(redis: Any, key: str, fields: Iterable[str], label: str) -> list[str | None]:
    field_names = tuple(fields)
    reply = _call(redis, "HMGET", key, *field_names)
    if not isinstance(reply, (list, tuple)) or len(reply) != len(field_names):
        _fail(f"Redis returned an invalid {label} record")
    return [_optional_text(value, label) for value in reply]


def _require_hash(redis: Any, key: str, label: str) -> None:
    value = _call(redis, "TYPE", key)
    kind = _as_text(value, f"{label} type")
    if kind != "hash":
        _fail(f"{label} record is missing or has an unexpected type")


def _validate_tenant(redis: Any, prefix: str, tenant_id: str) -> None:
    key = f"{prefix}tenant:{tenant_id}"
    _require_hash(redis, key, "tenant")
    fields = _hash_fields(redis, key, ("tenant_id", "active"), "tenant")
    if fields[0] != tenant_id or fields[1] not in {"0", "1"}:
        _fail("tenant record has an unexpected scope")


def _validate_device(redis: Any, prefix: str, tenant_id: str, device_id: str) -> None:
    key = f"{prefix}device:{tenant_id}:{device_id}"
    _require_hash(redis, key, "device")
    fields = _hash_fields(redis, key, ("tenant_id", "device_id", "active"), "device")
    if fields[0] != tenant_id or fields[1] != device_id or fields[2] not in {"0", "1"}:
        _fail("device record has an unexpected scope")


def _service_mutation(
    redis: Any,
    prefix: str,
    tenant_id: str,
    device_id: str,
    service_id: str,
    rollback: bool,
) -> tuple[ServiceMutation | None, bool]:
    key = f"{prefix}service:{tenant_id}:{device_id}:{service_id}"
    _require_hash(redis, key, "service")
    fields = _hash_fields(
        redis,
        key,
        ("tenant_id", "device_id", "service_id", "service_type", "capabilities", "version", "active"),
        "service",
    )
    expected_tenant, expected_device, expected_service, service_type, raw, version, active = fields
    if (
        expected_tenant != tenant_id
        or expected_device != device_id
        or expected_service != service_id
        or service_type is None
        or raw is None
        or version is None
        or active not in {"0", "1"}
        or not _valid_decimal(version)
    ):
        _fail("service record has an unexpected scope or version")
    capabilities = _parse_capabilities(raw.encode("utf-8"))
    has_old = OLD_CAPABILITY in capabilities
    has_new = NEW_CAPABILITY in capabilities
    if has_old and has_new:
        _fail("service capabilities contain both group capability names")
    if not has_old and not has_new:
        return None, False
    if service_type != HTTP_SERVICE_TYPE or capabilities.get("http_forward_profile") != HTTP_PROXY_PROFILE:
        _fail("group capability is attached to an unexpected service scope")
    if capabilities.get("operations") != ["http:invoke"]:
        _fail("group capability has unexpected HTTP operations")
    group_value = capabilities.get(OLD_CAPABILITY if has_old else NEW_CAPABILITY)
    if not isinstance(group_value, str):
        _fail("group capability is not a canonical UUID")
    _canonical_uuid(group_value, "group capability")
    if rollback:
        if has_old:
            return None, False
        replacement = _rename_capability(raw.encode("utf-8"), NEW_CAPABILITY, OLD_CAPABILITY)
        return ServiceMutation(key, raw.encode("utf-8"), replacement, version), False
    if has_new:
        return None, True
    replacement = _rename_capability(raw.encode("utf-8"), OLD_CAPABILITY, NEW_CAPABILITY)
    return ServiceMutation(key, raw.encode("utf-8"), replacement, version), False


def _enumerate_services(redis: Any, settings: Settings, rollback: bool) -> tuple[list[ServiceMutation], int]:
    prefix = settings.prefix
    tenants = _members(redis, f"{prefix}idx:tenants", "tenant", MAX_TENANTS)
    indexed_service_keys: set[str] = set()
    mutations: list[ServiceMutation] = []
    already_converted = 0
    device_total = 0
    service_total = 0
    for tenant_id_raw in tenants:
        tenant_id = _canonical_uuid(tenant_id_raw, "tenant index entry")
        _validate_tenant(redis, prefix, tenant_id)
        devices = _members(redis, f"{prefix}idx:devices:{tenant_id}", "device", MAX_DEVICES)
        device_total += len(devices)
        if device_total > MAX_DEVICES:
            _fail("device indexes exceed the migration bound")
        for device_id_raw in devices:
            device_id = _canonical_uuid(device_id_raw, "device index entry")
            _validate_device(redis, prefix, tenant_id, device_id)
            services = _members(
                redis,
                f"{prefix}idx:services:{tenant_id}:{device_id}",
                "service",
                MAX_SERVICES,
            )
            service_total += len(services)
            if service_total > MAX_SERVICES:
                _fail("service indexes exceed the migration bound")
            for service_id_raw in services:
                service_id = _canonical_uuid(service_id_raw, "service index entry")
                key = f"{prefix}service:{tenant_id}:{device_id}:{service_id}"
                indexed_service_keys.add(key)
                mutation, already = _service_mutation(
                    redis,
                    prefix,
                    tenant_id,
                    device_id,
                    service_id,
                    rollback,
                )
                if mutation is not None:
                    mutations.append(mutation)
                if already:
                    already_converted += 1
    all_service_keys = _scan(redis, f"{prefix}service:*", "service")
    if set(all_service_keys) != indexed_service_keys:
        _fail("service key enumeration does not match the catalog index")
    return mutations, already_converted


def _authority_state(redis: Any, settings: Settings) -> str:
    prefix = settings.prefix
    if _optional_text(_call(redis, "GET", f"{prefix}meta:fixture_seeded"), "fixture marker") != "1":
        _fail("catalog is not provisioned")
    active = _optional_text(_call(redis, "GET", f"{prefix}meta:active_incarnation"), "active incarnation")
    if active != settings.deployment_incarnation:
        _fail("configured deployment incarnation is not active")
    bound_run = _optional_text(_call(redis, "GET", f"{prefix}meta:redis_run_id"), "Redis run binding")
    if not bound_run:
        _fail("catalog has no Redis run binding")
    info = _as_text(_call(redis, "INFO", "server"), "Redis server info")
    run_id = None
    for line in info.splitlines():
        if line.startswith("run_id:"):
            run_id = line.partition(":")[2]
            break
    if not run_id or run_id != bound_run:
        _fail("Redis authority run does not match the catalog binding")
    generation = _optional_text(_call(redis, "GET", f"{prefix}meta:catalog_generation"), "catalog generation")
    if generation is None or not _valid_decimal(generation):
        _fail("catalog generation is malformed")
    return generation


def _writer_keys(redis: Any, prefix: str) -> list[str]:
    beacons = _scan(redis, f"{prefix}coord:beacon:*", "relay beacon")
    owners = _scan(redis, f"{prefix}coord:owner:*", "owner lease")
    return sorted(set(beacons + owners))


def build_plan(redis: Any, settings: Settings, *, rollback: bool = False) -> MigrationPlan:
    """Read and validate one complete migration plan without writing Redis."""

    generation = _authority_state(redis, settings)
    mutations, already_converted = _enumerate_services(redis, settings, rollback)
    if len(mutations) > MAX_SERVICES:
        _fail("migration candidates exceed the migration bound")
    migration_bytes = sum(
        len(mutation.key.encode("utf-8"))
        + len(mutation.expected_capabilities)
        + len(mutation.replacement_capabilities)
        + len(mutation.version.encode("ascii"))
        for mutation in mutations
    )
    if migration_bytes > MAX_MIGRATION_BYTES:
        _fail("migration payload exceeds the migration bound")
    return MigrationPlan(
        settings=settings,
        generation=generation,
        mutations=tuple(mutations),
        already_converted=already_converted,
        writer_keys=len(_writer_keys(redis, settings.prefix)),
    )


MIGRATION_LUA = r"""
local function decimal_increment(value)
  if not value or #value == 0 or #value > 128
     or string.match(value, '^[0-9]+$') == nil
     or (#value > 1 and string.sub(value, 1, 1) == '0') then
    return nil
  end
  local digits = {}
  for index = 1, #value do digits[index] = string.byte(value, index) - 48 end
  local index = #digits
  while index >= 1 and digits[index] == 9 do
    digits[index] = 0
    index = index - 1
  end
  if index == 0 then
    if #digits >= 128 then return nil end
    table.insert(digits, 1, 1)
  else
    digits[index] = digits[index] + 1
  end
  local output = {}
  for _, digit in ipairs(digits) do output[#output + 1] = string.char(48 + digit) end
  return table.concat(output)
end

local function clear_or_refused(pattern, bound)
  local cursor = '0'
  local examined = 0
  local rounds = 0
  repeat
    rounds = rounds + 1
    if rounds > bound then return 'bound' end
    local result = redis.call('SCAN', cursor, 'MATCH', pattern, 'COUNT', 128)
    cursor = result[1]
    for _, key in ipairs(result[2]) do
      examined = examined + 1
      if examined > bound then return 'bound' end
      return 'writers'
    end
  until cursor == '0'
  return 'clear'
end

local count = tonumber(ARGV[3])
if not count or count < 1 or count > 4096 or #KEYS - 1 ~= count then return {'shape'} end
local generation = redis.call('GET', KEYS[1])
if generation ~= ARGV[2] then return {'generation'} end
local next_generation = decimal_increment(generation)
if not next_generation then return {'overflow'} end
local beacon_state = clear_or_refused(ARGV[1] .. 'coord:beacon:*', 8192)
if beacon_state ~= 'clear' then return {beacon_state} end
local owner_state = clear_or_refused(ARGV[1] .. 'coord:owner:*', 8192)
if owner_state ~= 'clear' then return {owner_state} end

for index = 2, #KEYS do
  local offset = 4 + (index - 2) * 3
  local capabilities = redis.call('HGET', KEYS[index], 'capabilities')
  local version = redis.call('HGET', KEYS[index], 'version')
  if capabilities ~= ARGV[offset] or version ~= ARGV[offset + 2] then return {'conflict'} end
end
for index = 2, #KEYS do
  local offset = 4 + (index - 2) * 3
  redis.call('HSET', KEYS[index], 'capabilities', ARGV[offset + 1])
end
redis.call('SET', KEYS[1], next_generation)
return {'ok', tostring(count), next_generation}
"""


def apply_plan(redis: Any, plan: MigrationPlan, *, writers_stopped: bool) -> int:
    """Apply a previously read plan using one bounded Redis Lua CAS."""

    if not writers_stopped:
        _fail("apply requires the explicit --writers-stopped acknowledgement")
    if plan.writer_keys:
        _fail("active relay or device writers are still present")
    if not plan.mutations:
        return 0
    keys = [f"{plan.settings.prefix}meta:catalog_generation"] + [mutation.key for mutation in plan.mutations]
    arguments: list[Any] = [plan.settings.prefix, plan.generation, len(plan.mutations)]
    for mutation in plan.mutations:
        arguments.extend(
            [
                mutation.expected_capabilities,
                mutation.replacement_capabilities,
                mutation.version,
            ]
        )
    reply = _call(redis, "EVAL", MIGRATION_LUA, len(keys), *keys, *arguments)
    if not isinstance(reply, (list, tuple)) or not reply:
        _fail("migration returned an invalid Redis reply")
    status = _as_text(reply[0], "migration reply")
    failures = {
        "generation": "catalog changed during migration; run a fresh dry run",
        "writers": "a relay or device writer appeared during migration",
        "bound": "coordination-key scan exceeded the migration bound",
        "conflict": "a service changed during migration; run a fresh dry run",
        "shape": "migration candidate shape exceeded the migration bound",
        "overflow": "catalog generation would overflow",
    }
    if status != "ok":
        _fail(failures.get(status, "Redis refused the migration"))
    if len(reply) != 3:
        _fail("migration returned an invalid Redis reply")
    try:
        changed = int(_as_text(reply[1], "migration count"))
    except ValueError as error:
        raise MigrationError("migration returned an invalid Redis count") from error
    if changed != len(plan.mutations):
        _fail("migration returned an unexpected change count")
    return changed


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="dry-run or atomically rename the AWS demo HTTP group capability"
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=Path("/etc/agentuplink/relay/relay.toml"),
        help="relay TOML containing the Redis authority settings",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--apply",
        action="store_true",
        help="commit the bounded migration (dry-run is the default)",
    )
    mode.add_argument(
        "--dry-run",
        action="store_true",
        help="inspect the plan without changing Redis (the default)",
    )
    parser.add_argument(
        "--rollback",
        action="store_true",
        help="plan/apply the inverse rename, exit_node_group_id -> client_group_id",
    )
    parser.add_argument(
        "--writers-stopped",
        action="store_true",
        help="acknowledge that relay and device writers were stopped before --apply",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    if args.writers_stopped and not args.apply:
        print("migrate-exit-node-groups: --writers-stopped requires --apply", file=sys.stderr)
        return 2
    try:
        config_path = args.config.expanduser().resolve()
        settings = _load_settings(config_path)
        with RespConnection(settings) as redis:
            plan = build_plan(redis, settings, rollback=args.rollback)
            mode = "rollback" if args.rollback else "migration"
            if not args.apply:
                print(
                    f"migrate-exit-node-groups: dry-run {mode}: "
                    f"candidates={len(plan.mutations)} already_converted={plan.already_converted} "
                    f"writers_present={plan.writer_keys}"
                )
                return 0
            changed = apply_plan(redis, plan, writers_stopped=args.writers_stopped)
            print(f"migrate-exit-node-groups: applied {mode}: changed={changed}")
            return 0
    except MigrationError as error:
        print(f"migrate-exit-node-groups: refused: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
