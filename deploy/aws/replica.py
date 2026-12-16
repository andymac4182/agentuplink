#!/usr/bin/env python3
"""Stage a second hosted HTTP-proxy client for the AWS demo.

This command only reads the paired host bundle's public enrollment material and
configuration.  It creates the replica key and certificate in a new
``host/replica`` tree, writes catalog documents for a shared active-active
service, and starts nothing.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import tomllib
from urllib.parse import urlsplit
import uuid

sys.dont_write_bytecode = True

import prepare  # noqa: E402


PROFILE_ID = "http-proxy-v1"
REPLICA_PORT = 19486
PRIMARY_PORT = 19485


class ReplicaError(RuntimeError):
    """A safe, user-facing staging failure."""


def _fail(message: str) -> None:
    raise ReplicaError(message)


def _read_toml(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ReplicaError(f"invalid paired host record: {path.name}") from error


def _file(path: Path) -> Path:
    if not path.is_file():
        _fail(f"paired host bundle is missing {path.relative_to(path.parents[2])}")
    return path


def _canonical_uuid(value: object, label: str) -> str:
    if not isinstance(value, str):
        _fail(f"paired host record has no {label}")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise ReplicaError(f"paired host record has an invalid {label}") from error
    if parsed.int == 0 or str(parsed) != value:
        _fail(f"paired host record has a non-canonical {label}")
    return value


def _relative_path(value: object, label: str) -> str:
    if not isinstance(value, str):
        _fail(f"paired client configuration has no {label}")
    path = Path(value)
    if path.is_absolute() or ".." in path.parts:
        _fail(f"paired client configuration has an unsafe {label}")
    return value


def _replace_line(text: str, pattern: str, replacement: str, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        _fail(f"paired client configuration has no {label}")
    return updated


def _edge(bundle: Path, override: str | None) -> tuple[str, str]:
    client_path = _file(bundle / "device/client.toml")
    client = _read_toml(client_path)
    relay_url = client.get("relay_url")
    if not isinstance(relay_url, str):
        _fail("paired client configuration has no relay_url")
    parsed = urlsplit(relay_url)
    if parsed.scheme != "wss" or parsed.username or parsed.password or parsed.port not in (None, 443):
        _fail("paired client relay_url is not a CloudFront WSS URL")
    if parsed.query or parsed.fragment or not parsed.path:
        _fail("paired client relay_url has an unexpected target")
    host = override or parsed.hostname
    if not host:
        _fail("supply --edge-domain because relay_url has no hostname")
    try:
        host = prepare._validate_host(host)
    except prepare.PrepareError as error:
        raise ReplicaError("edge domain must be a bare lower-case hostname") from error
    return host, parsed.path


def _demo_domain(override: str | None) -> str:
    """Validate the public hostname used by the phone tester.

    The device relay URL is intentionally a CloudFront hostname, while the
    phone UI is served from the demo's public HTTPS hostname.  They are often
    different, so never derive the latter from ``device/client.toml``.
    """
    value = override if override is not None else os.environ.get("DEMO_DOMAIN")
    if not value:
        _fail("supply --demo-domain or set DEMO_DOMAIN for the phone tester")
    try:
        return prepare._validate_host(value)
    except prepare.PrepareError as error:
        raise ReplicaError("demo domain must be a bare lower-case hostname") from error


@dataclass(frozen=True)
class SourceIds:
    tenant: str
    user: str
    laptop_device: str
    laptop_service: str
    primary_device: str
    primary_service: str


def _source_ids(client: dict, records: dict, primary_device: dict, primary_service: dict) -> SourceIds:
    tenant = _canonical_uuid(records.get("tenant", {}).get("id"), "tenant")
    user = _canonical_uuid(records.get("user", {}).get("id"), "user")
    laptop_device = _canonical_uuid(records.get("device", {}).get("id"), "laptop device")
    laptop_service = _canonical_uuid(records.get("service", {}).get("id"), "laptop service")
    primary_device_id = _canonical_uuid(primary_device.get("id"), "paired device")
    primary_service_id = _canonical_uuid(primary_service.get("id"), "paired service")
    if _canonical_uuid(client.get("device_id"), "paired client device") != primary_device_id:
        _fail("paired client and add-device records name different devices")
    if primary_device.get("tenant") != tenant or primary_service.get("tenant") != tenant:
        _fail("paired records do not share one tenant")
    if primary_device.get("owner") != user:
        _fail("paired hosted device is not owned by the primary user")
    if primary_service.get("device") != primary_device_id:
        _fail("paired service does not belong to the paired device")
    if primary_service_id == laptop_service:
        _fail("paired hosted service must differ from the laptop service")
    exports = client.get("exports")
    if not isinstance(exports, dict) or primary_service_id not in exports:
        _fail("paired client does not export its paired service")
    return SourceIds(
        tenant=tenant,
        user=user,
        laptop_device=laptop_device,
        laptop_service=laptop_service,
        primary_device=primary_device_id,
        primary_service=primary_service_id,
    )


def _client_paths(client: dict) -> tuple[str, str, str]:
    credentials = client.get("credentials")
    if not isinstance(credentials, dict):
        _fail("paired client configuration has no credentials table")
    certificate = _relative_path(credentials.get("client_certificate"), "client certificate")
    key = _relative_path(credentials.get("client_key"), "client key")
    server_ca = _relative_path(credentials.get("server_ca"), "server CA")
    if certificate != "credentials/device-cert-chain.pem" or key != "credentials/device-key.pem":
        _fail("paired client uses unsupported credential paths")
    return certificate, key, server_ca


def _relay_url(domain: str, path: str) -> str:
    return f"wss://{domain}{path}"


def _primary_config(
    source: Path,
    destination: Path,
    *,
    domain: str,
    relay_path: str,
    primary_service: str,
    group_service: str,
) -> None:
    text = source.read_text(encoding="utf-8")
    text = _replace_line(
        text,
        r'^relay_url = "[^"]+"$',
        f'relay_url = "{_relay_url(domain, relay_path)}"',
        "relay_url",
    )
    service_pattern = rf'(\[exports\."{re.escape(primary_service)}"\.proxy\]\s+upstream = ")[^"]+("\s*)'
    text, count = re.subn(
        service_pattern,
        rf'\1http://127.0.0.1:{PRIMARY_PORT}\2',
        text,
        count=1,
    )
    if count != 1:
        _fail("paired client has no fixed origin for its existing service")
    if f'[exports."{group_service}"]' in text:
        _fail("generated group service collides with the paired client configuration")
    text = text.rstrip() + f'''\n\n[exports."{group_service}"]
type = "http-forward"

[exports."{group_service}".proxy]
upstream = "http://127.0.0.1:{PRIMARY_PORT}"
'''
    prepare._write(destination, text)


def _replica_config(
    destination: Path,
    *,
    device_id: str,
    domain: str,
    relay_path: str,
    server_ca: str,
    connection: dict,
    service_id: str,
) -> None:
    transport = connection.get("transport", "websocket")
    device_auth = connection.get("device_auth", "mtls")
    if transport != "websocket" or device_auth != "mtls":
        _fail("paired client must use direct mTLS WebSockets")
    prepare._write(
        destination,
        f'''device_id = "{device_id}"
relay_url = "{_relay_url(domain, relay_path)}"

[connection]
transport = "websocket"
device_auth = "mtls"

[credentials]
client_certificate = "credentials/device-cert-chain.pem"
client_key = "credentials/device-key.pem"
server_ca = "{server_ca}"

[exports."{service_id}"]
type = "http-forward"

[exports."{service_id}".proxy]
upstream = "http://127.0.0.1:{REPLICA_PORT}"
''',
    )


def _stage_replica_credential(
    bundle: Path,
    output: Path,
    *,
    device_id: str,
    client_config: Path,
) -> None:
    device = output / "device"
    device_credentials = device / "credentials"
    relay = output / "relay"
    relay_credentials = relay / "credentials"
    device_ca = bundle / "relay/credentials/device-ca.pem"
    _file(device_ca)
    with tempfile.TemporaryDirectory(prefix="agent-uplink-replica-ca-") as temporary:
        scratch = Path(temporary)
        ca_key = scratch / "replica-device-ca-key.pem"
        ca_certificate = scratch / "replica-device-ca.pem"
        algorithm = prepare._config_certificate_algorithm(client_config)
        prepare._ca(
            ca_key,
            ca_certificate,
            "Agent Uplink replica device CA",
            algorithm=algorithm,
        )
        csr = prepare._make_device_key(device, client_config)
        certificate = device_credentials / "device-cert.pem"
        prepare._sign(
            csr,
            ca_certificate,
            ca_key,
            certificate,
            prepare._extensions(
                "client",
                f"URI:urn:agent-tunnel:device:{device_id}",
                algorithm=algorithm,
            ),
            scratch,
        )
        csr.unlink(missing_ok=True)
        prepare._write(
            device_credentials / "device-cert-chain.pem",
            certificate.read_bytes() + ca_certificate.read_bytes(),
        )
        existing_trust = device_ca.read_bytes().rstrip() + b"\n"
        prepare._write(relay / "device-ca.pem", existing_trust + ca_certificate.read_bytes())
        prepare._copy(certificate, relay_credentials / "replica-cert.pem")


def _stage_records(output: Path, ids: SourceIds, replica_device: str, service: str, group: str) -> None:
    relay = output / "relay"
    prepare._write(
        relay / "add-replica.toml",
        f'''[device]
tenant = "{ids.tenant}"
owner = "{ids.user}"
id = "{replica_device}"
display_name = "Hosted replica client"
certificate = "credentials/replica-cert.pem"
''',
    )
    for name, device, label in (
        ("service-a.toml", ids.primary_device, "Hosted group service A"),
        ("service-b.toml", replica_device, "Hosted group service B"),
    ):
        prepare._write(
            relay / name,
            f'''[service]
tenant = "{ids.tenant}"
device = "{device}"
id = "{service}"
type = "http-forward"
display_name = "{label}"
operations = ["http:invoke"]
http_forward_profile = "{PROFILE_ID}"
exit_node_group_id = "{group}"
''',
        )
    for name, device in (("grant-a.toml", ids.primary_device), ("grant-b.toml", replica_device)):
        prepare._write(
            relay / name,
            f'''[grant]
tenant = "{ids.tenant}"
user = "{ids.user}"
device = "{device}"
service = "{service}"
operations = ["http:invoke"]
''',
        )


def _stage_phone(
    output: Path,
    demo_domain: str,
    ids: SourceIds,
    replica_device: str,
    service: str,
    group: str,
) -> None:
    targets = [
        {"name": "Hosted group", "group": group, "service": service},
        {"name": "Hosted A", "device": ids.primary_device, "service": service},
        {"name": "Hosted B", "device": replica_device, "service": service},
        {"name": "Laptop direct", "device": ids.laptop_device, "service": ids.laptop_service},
    ]
    prepare._write(
        output / "phone/tester.json",
        json.dumps({"domain": demo_domain, "targets": targets}, indent=2) + "\n",
    )


def prepare_replica(
    bundle: Path,
    edge_domain: str | None = None,
    demo_domain: str | None = None,
) -> Path:
    """Create a fresh ``bundle/replica`` staging tree without starting services."""
    bundle = bundle.expanduser().resolve()
    if not bundle.is_dir():
        _fail("--bundle must name an existing paired host directory")
    output = bundle / "replica"
    if output.exists():
        _fail("refusing to overwrite an existing host/replica directory")

    records = _read_toml(_file(bundle / "relay/records.toml"))
    add_device = _read_toml(_file(bundle / "relay/add-device.toml"))["device"]
    add_service = _read_toml(_file(bundle / "relay/add-service.toml"))["service"]
    grant = _read_toml(_file(bundle / "relay/set-grant.toml"))["grant"]
    client_path = _file(bundle / "device/client.toml")
    client = _read_toml(client_path)
    ids = _source_ids(client, records, add_device, add_service)
    if grant.get("tenant") != ids.tenant or grant.get("user") != ids.user:
        _fail("paired grant does not belong to the primary tenant user")
    if grant.get("device") != ids.primary_device or grant.get("service") != ids.primary_service:
        _fail("paired grant does not belong to the paired service")
    _, _, server_ca = _client_paths(client)
    server_ca_source = _file(bundle / "device" / server_ca)
    edge, relay_path = _edge(bundle, edge_domain)
    phone_domain = _demo_domain(demo_domain)

    replica_device = str(uuid.uuid4())
    group_service = str(uuid.uuid4())
    group_id = str(uuid.uuid4())
    try:
        output.mkdir(mode=0o700)
        for name in ("device", "device/credentials", "primary", "relay", "relay/credentials", "phone"):
            prepare._mkdir(output / name)
        primary_config = output / "primary/client.toml"
        _primary_config(
            client_path,
            primary_config,
            domain=edge,
            relay_path=relay_path,
            primary_service=ids.primary_service,
            group_service=group_service,
        )
        replica_config = output / "device/client.toml"
        replica_server_ca = _relative_path(server_ca, "server CA")
        _replica_config(
            replica_config,
            device_id=replica_device,
            domain=edge,
            relay_path=relay_path,
            server_ca=replica_server_ca,
            connection=client.get("connection", {}),
            service_id=group_service,
        )
        if prepare._config_certificate_algorithm(client_path) != prepare._config_certificate_algorithm(replica_config):
            _fail("edge override changes the primary certificate profile, prepare a new pair")
        prepare._copy(server_ca_source, output / "device" / server_ca)
        _stage_replica_credential(bundle, output, device_id=replica_device, client_config=replica_config)
        _stage_records(output, ids, replica_device, group_service, group_id)
        _stage_phone(output, phone_domain, ids, replica_device, group_service, group_id)
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise
    return output


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="stage a second hosted HTTP proxy client")
    parser.add_argument("--bundle", required=True, type=Path, help="already paired host directory")
    parser.add_argument("--edge-domain", help="override the CloudFront hostname from device/client.toml")
    parser.add_argument(
        "--demo-domain",
        help="public HTTPS hostname for phone/tester.json (or set DEMO_DOMAIN)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    try:
        output = prepare_replica(args.bundle, args.edge_domain, args.demo_domain)
    except (ReplicaError, prepare.PrepareError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"replica.py: {error}", file=sys.stderr)
        return 2
    print(f"Prepared replica staging: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
