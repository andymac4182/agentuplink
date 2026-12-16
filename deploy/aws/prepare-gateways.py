#!/usr/bin/env python3
"""Stage two loopback Envoy exports for the installed AWS demo clients.

This command is deliberately input-only with respect to the host.  It reads
the installed public client profiles, tenant/user metadata and the phone's
four-target description, then writes a fresh private staging directory.  It
never opens a credential path, contacts Redis, starts a service, or modifies
``--etc``.  The directory is intentionally left in place if a write is
interrupted so the operator can reconcile or discard that exact staging
attempt rather than silently generating a new set of service IDs.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat
import sys
import uuid

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - only for the documented 3.9 fallback
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError as error:  # pragma: no cover
        raise SystemExit("prepare-gateways.py requires Python 3.11+ or the tomli package") from error


MAX_FILE_BYTES = 1 << 20
UPSTREAMS = ["http://127.0.0.1:10000", "http://127.0.0.1:10001"]
SERVICE_NAMES = ("orders", "reports")
HOST_HEADERS = {
    "orders": "orders.demo.internal",
    "reports": "reports.demo.internal",
}
HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+")


class GatewayPreparationError(RuntimeError):
    """A safe, payload-free staging failure."""


def _fail(message: str) -> None:
    raise GatewayPreparationError(message)


def _regular_file(path: Path, label: str) -> Path:
    try:
        information = path.lstat()
    except OSError as error:
        raise GatewayPreparationError(f"missing {label}") from error
    if stat.S_ISLNK(information.st_mode) or not stat.S_ISREG(information.st_mode):
        _fail(f"{label} is not a regular file")
    return path


def _read_text(path: Path, label: str) -> str:
    _regular_file(path, label)
    try:
        with path.open("rb") as source:
            data = source.read(MAX_FILE_BYTES + 1)
    except OSError as error:
        raise GatewayPreparationError(f"could not read {label}") from error
    if len(data) > MAX_FILE_BYTES:
        _fail(f"{label} is too large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as error:
        raise GatewayPreparationError(f"{label} is not UTF-8") from error


def _read_json(path: Path, label: str) -> object:
    text = _read_text(path, label)

    def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
        value: dict[str, object] = {}
        for key, item in pairs:
            if key in value:
                raise ValueError("duplicate JSON key")
            value[key] = item
        return value

    try:
        return json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except (ValueError, json.JSONDecodeError) as error:
        raise GatewayPreparationError(f"invalid {label}") from error


def _read_toml(path: Path, label: str) -> dict[str, object]:
    text = _read_text(path, label)
    try:
        value = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        raise GatewayPreparationError(f"invalid {label}") from error
    if not isinstance(value, dict):
        _fail(f"invalid {label}")
    return value


def _canonical_uuid(value: object, label: str, *, version: int | None = None) -> str:
    if not isinstance(value, str):
        _fail(f"{label} is missing")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise GatewayPreparationError(f"{label} is invalid") from error
    if parsed.int == 0 or str(parsed) != value:
        _fail(f"{label} is not a canonical UUID")
    if version is not None and parsed.version != version:
        _fail(f"{label} is not a version {version} UUID")
    return value


def _name(value: object, label: str) -> str:
    if not isinstance(value, str) or not 0 < len(value) <= 128 or any(
        character in value for character in "\r\n"
    ):
        _fail(f"{label} is invalid")
    return value


def _table(document: dict[str, object], name: str, label: str) -> dict[str, object]:
    value = document.get(name)
    if not isinstance(value, dict):
        _fail(f"{label} has no {name} table")
    return value


def _validate_phone(path: Path) -> tuple[str, str, str, str, str]:
    document = _read_json(path, "phone tester")
    if not isinstance(document, dict) or set(document) != {"domain", "targets"}:
        _fail("phone tester must contain only domain and targets")
    domain = document.get("domain")
    if not isinstance(domain, str) or len(domain) > 253 or not HOST_RE.fullmatch(domain):
        _fail("phone tester domain is invalid")
    targets = document.get("targets")
    if not isinstance(targets, list) or len(targets) != 4:
        _fail("phone tester must contain exactly four targets")

    group_target = targets[0]
    if not isinstance(group_target, dict) or set(group_target) != {"name", "group", "service"}:
        _fail("phone tester first target is not a hosted group")
    _name(group_target.get("name"), "phone tester group name")
    group = _canonical_uuid(group_target.get("group"), "phone tester group")
    group_service = _canonical_uuid(group_target.get("service"), "phone tester group service")

    direct: list[tuple[str, str]] = []
    for index, target in enumerate(targets[1:], start=1):
        if not isinstance(target, dict) or set(target) != {"name", "device", "service"}:
            _fail(f"phone tester target {index} is not a direct target")
        _name(target.get("name"), f"phone tester target {index} name")
        device = _canonical_uuid(target.get("device"), f"phone tester target {index} device")
        service = _canonical_uuid(target.get("service"), f"phone tester target {index} service")
        direct.append((device, service))

    if direct[0][1] != group_service or direct[1][1] != group_service:
        _fail("phone tester hosted targets do not share the group service")
    if direct[2][1] == group_service:
        _fail("phone tester laptop target uses the hosted group service")
    if len({item[0] for item in direct}) != 3:
        _fail("phone tester direct targets reuse a device")
    return domain, group, group_service, direct[0][0], direct[1][0]


def _validate_records(path: Path) -> tuple[str, str]:
    document = _read_toml(path, "relay records")
    tenant = _canonical_uuid(_table(document, "tenant", "relay records").get("id"), "tenant")
    user = _canonical_uuid(_table(document, "user", "relay records").get("id"), "user")
    return tenant, user


def _validate_profile(path: Path, label: str, expected_device: str, expected_service: str) -> str:
    text = _read_text(path, label)
    document = _read_toml(path, label)
    device = _canonical_uuid(document.get("device_id"), f"{label} device")
    if device != expected_device:
        _fail(f"{label} names the wrong installed device")
    exports = document.get("exports")
    if not isinstance(exports, dict):
        _fail(f"{label} has no exports table")
    existing_ids: set[str] = set()
    for service_id in exports:
        existing_ids.add(_canonical_uuid(service_id, f"{label} export"))
    if expected_service not in existing_ids:
        _fail(f"{label} has no hosted group export")
    return text


def _fresh_service_ids(existing: set[str]) -> dict[str, str]:
    result: dict[str, str] = {}
    occupied = set(existing)
    for name in SERVICE_NAMES:
        while True:
            candidate = str(uuid.uuid4())
            if candidate not in occupied and uuid.UUID(candidate).version == 4:
                break
        result[name] = candidate
        occupied.add(candidate)
    return result


def _profile_with_gateways(text: str, service_ids: dict[str, str]) -> str:
    profile = text if text.endswith("\n") else text + "\n"
    if not profile.endswith("\n\n"):
        profile += "\n"
    for name in SERVICE_NAMES:
        service = service_ids[name]
        profile += (
            f'[exports."{service}"]\n'
            'type = "http-forward"\n\n'
            f'[exports."{service}".proxy]\n'
            f"upstreams = {json.dumps(UPSTREAMS)}\n"
            f'host_header = "{HOST_HEADERS[name]}"\n'
            "forward_authorization = true\n\n"
        )
    return profile


def _service_record(
    tenant: str,
    device: str,
    service: str,
    name: str,
    node: str,
    group: str,
) -> str:
    display_name = f"{name.title()} via Envoy {node.upper()}"
    return (
        "[service]\n"
        f'tenant = "{tenant}"\n'
        f'device = "{device}"\n'
        f'id = "{service}"\n'
        'type = "http-forward"\n'
        f'display_name = "{display_name}"\n'
        'operations = ["http:invoke"]\n'
        'http_forward_profile = "http-proxy-v1"\n'
        f'exit_node_group_id = "{group}"\n'
        "forward_authorization = true\n"
    )


def _grant_record(tenant: str, user: str, device: str, service: str) -> str:
    return (
        "[grant]\n"
        f'tenant = "{tenant}"\n'
        f'user = "{user}"\n'
        f'device = "{device}"\n'
        f'service = "{service}"\n'
        'operations = ["http:invoke"]\n'
    )


def _write_private(path: Path, text: str) -> None:
    try:
        with path.open("x", encoding="utf-8", newline="") as destination:
            os.fchmod(destination.fileno(), 0o600)
            destination.write(text)
            destination.flush()
            os.fsync(destination.fileno())
    except OSError as error:
        raise GatewayPreparationError(f"could not write {path.name}") from error


def prepare_gateways(etc: Path, output: Path) -> Path:
    """Prepare gateway profiles and catalog records without touching ``etc``."""
    etc = etc.expanduser()
    output = output.expanduser()
    if not etc.is_dir() or etc.is_symlink():
        _fail("--etc must name a directory")
    if os.path.lexists(output):
        _fail("refusing to overwrite an existing gateway staging directory")
    if not output.parent.is_dir() or output.parent.is_symlink():
        _fail("the gateway staging parent must be an existing directory")
    try:
        etc_root = etc.resolve(strict=True)
        output_parent = output.parent.resolve(strict=True)
        output_parent.relative_to(etc_root)
    except ValueError:
        pass
    except OSError as error:
        raise GatewayPreparationError("could not resolve the gateway staging parent") from error
    else:
        _fail("gateway staging must be outside --etc")

    phone = _validate_phone(etc / "phone/tester.json")
    _, group, group_service, primary_device, replica_device = phone
    tenant, user = _validate_records(etc / "relay/records.toml")
    primary_text = _validate_profile(
        etc / "device/client.toml", "primary client profile", primary_device, group_service
    )
    replica_text = _validate_profile(
        etc / "replica/device/client.toml", "replica client profile", replica_device, group_service
    )
    primary_document = tomllib.loads(primary_text)
    replica_document = tomllib.loads(replica_text)
    existing_exports = set(primary_document["exports"]) | set(replica_document["exports"])
    service_ids = _fresh_service_ids(existing_exports | {group_service})

    # Creation happens only after every /etc input has been read and validated.
    # No exception handler removes this directory: an interrupted operation
    # leaves the original attempt and its IDs available for reconciliation.
    try:
        output.mkdir(mode=0o700)
        os.chmod(output, 0o700)
    except OSError as error:
        raise GatewayPreparationError("could not create gateway staging directory") from error

    _write_private(output / "primary.toml", _profile_with_gateways(primary_text, service_ids))
    _write_private(output / "replica.toml", _profile_with_gateways(replica_text, service_ids))
    for node, device in (("a", primary_device), ("b", replica_device)):
        for name in SERVICE_NAMES:
            service = service_ids[name]
            _write_private(
                output / f"add-service-{node}-{name}.toml",
                _service_record(tenant, device, service, name, node, group),
            )
            _write_private(
                output / f"set-grant-{node}-{name}.toml",
                _grant_record(tenant, user, device, service),
            )
    _write_private(output / "gateway.json", json.dumps(service_ids, separators=(",", ":")) + "\n")
    return output


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="stage loopback Envoy gateway exports")
    parser.add_argument("--etc", required=True, type=Path, help="installed Agent Uplink configuration root")
    parser.add_argument("--out", required=True, type=Path, help="new private staging directory")
    return parser


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    try:
        prepare_gateways(args.etc, args.out)
    except (GatewayPreparationError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"prepare-gateways.py: {error}", file=sys.stderr)
        return 2
    print("demo gateways staged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
