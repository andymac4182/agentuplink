#!/usr/bin/env python3
"""Stage the isolated operator-enrollment material for the AWS demo.

The host bundle is already paired and has the replica trust/JWKS material.  This
command only creates disposable local files; it does not contact Redis, AWS or
the network and does not start a service.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import tomllib
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import prepare  # noqa: E402


ENROLLMENT_KID = "demo-enrollment-test-1"
ENROLLMENT_SUBJECT = "demo-enrollment-tester"
ENROLLMENT_CA_COMMON_NAME = "Agent Uplink demo enrollment CA"
EDGE_PATTERN = re.compile(r"[a-z0-9]{3,63}\.cloudfront\.net")


class EnrollmentError(RuntimeError):
    """A bounded, user-facing staging failure."""


def _fail(message: str) -> None:
    raise EnrollmentError(message)


def _required_file(path: Path, label: str) -> Path:
    if not path.is_file() or path.is_symlink():
        _fail(f"enrollment staging is missing {label}")
    return path


def _read_toml(path: Path, label: str) -> dict:
    try:
        return tomllib.loads(_required_file(path, label).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise EnrollmentError(f"enrollment staging has an invalid {label}") from error


def _canonical_uuid(value: object, label: str) -> str:
    if not isinstance(value, str):
        _fail(f"enrollment staging has no {label}")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError) as error:
        raise EnrollmentError(f"enrollment staging has an invalid {label}") from error
    if parsed.int == 0 or str(parsed) != value:
        _fail(f"enrollment staging has a non-canonical {label}")
    return value


def _edge_domain(override: str | None) -> str:
    value = override if override is not None else os.environ.get("EDGE_DOMAIN")
    if not value:
        _fail("supply --edge-domain or set EDGE_DOMAIN")
    try:
        value = prepare._validate_host(value)
    except prepare.PrepareError as error:
        raise EnrollmentError("edge domain must be a bare lower-case hostname") from error
    if not EDGE_PATTERN.fullmatch(value):
        _fail("edge domain must be a CloudFront hostname")
    return value


def _write_enrollment_ca(key: Path, certificate: Path) -> None:
    prepare._run_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-sha256",
            "-days",
            str(prepare.CERT_DAYS),
            "-subj",
            f"/CN={ENROLLMENT_CA_COMMON_NAME}",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-addext",
            "subjectKeyIdentifier=hash",
            "-keyout",
            str(key),
            "-out",
            str(certificate),
        ]
    )
    os.chmod(key, 0o600)
    os.chmod(certificate, 0o644)


def _merge_jwks(source: Path, signer: Path, destination: Path) -> None:
    try:
        current = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise EnrollmentError("enrollment staging has an invalid relay JWKS") from error
    if not isinstance(current, dict) or not isinstance(current.get("keys"), list):
        _fail("enrollment staging has an invalid relay JWKS")
    keys = current["keys"]
    if any(not isinstance(item, dict) for item in keys):
        _fail("enrollment staging has an invalid relay JWKS")
    if any(item.get("kid") == ENROLLMENT_KID for item in keys):
        _fail("enrollment signer kid is already present")

    with tempfile.TemporaryDirectory(prefix="agent-uplink-enrollment-jwks-") as temporary:
        generated = Path(temporary) / "jwks.json"
        prepare._jwks(signer, generated)
        try:
            generated_document = json.loads(generated.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise EnrollmentError("enrollment signer JWKS generation failed") from error
    generated_keys = generated_document.get("keys") if isinstance(generated_document, dict) else None
    if not isinstance(generated_keys, list) or len(generated_keys) != 1:
        _fail("enrollment signer JWKS generation failed")
    candidate = generated_keys[0]
    if not isinstance(candidate, dict):
        _fail("enrollment signer JWKS generation failed")
    candidate = dict(candidate)
    candidate["kid"] = ENROLLMENT_KID
    keys.append(candidate)
    prepare._write(destination, json.dumps(current, separators=(",", ":")) + "\n")


def _tenant(bundle: Path) -> str:
    records = _read_toml(bundle / "relay/records.toml", "host catalog records")
    tenant = records.get("tenant")
    if not isinstance(tenant, dict):
        _fail("host catalog records have no tenant")
    return _canonical_uuid(tenant.get("id"), "tenant identifier")


def _write_add_user(destination: Path, tenant: str, owner: str) -> None:
    prepare._write(
        destination,
        f'''[user]
tenant = "{tenant}"
id = "{owner}"
display_name = "Demo enrollment tester"
oidc_subject = "{ENROLLMENT_SUBJECT}"
role = "member"
''',
    )


def prepare_enrollment(bundle: Path, edge_domain: str | None = None) -> Path:
    """Create a fresh ``bundle/enrollment`` staging tree."""

    bundle = bundle.expanduser().resolve()
    if not bundle.is_dir():
        _fail("--bundle must name an existing paired host directory")
    output = bundle / "enrollment"
    if output.exists():
        _fail("refusing to overwrite an existing host/enrollment directory")

    tenant = _tenant(bundle)
    edge = _edge_domain(edge_domain)
    base_device_ca = _required_file(
        bundle / "replica/relay/device-ca.pem", "replica device CA bundle"
    )
    base_jwks = _required_file(
        bundle / "relay/credentials/oidc-jwks.json", "relay JWKS"
    )
    _required_file(bundle / "relay/relay.toml", "relay configuration")

    owner = str(uuid.uuid4())
    service = str(uuid.uuid4())
    group = str(uuid.uuid4())
    if service == group:
        group = str(uuid.uuid4())
    try:
        output.mkdir(mode=0o700)
        private = output / "private-ca"
        relay = output / "relay"
        prepare._mkdir(private)
        prepare._mkdir(relay)

        ca_key = private / "demo-enrollment-ca-key.pem"
        ca_certificate = private / "demo-enrollment-ca.pem"
        token_key = private / f"{ENROLLMENT_KID}-key.pem"
        _write_enrollment_ca(ca_key, ca_certificate)
        prepare._rsa_key(token_key)

        trusted = base_device_ca.read_bytes().rstrip() + b"\n" + ca_certificate.read_bytes()
        prepare._write(relay / "device-ca.pem", trusted)
        _merge_jwks(base_jwks, token_key, relay / "oidc-jwks.json")
        _write_add_user(relay / "add-user.toml", tenant, owner)
        prepare._write(
            output / "metadata.json",
            json.dumps(
                {
                    "edge": edge,
                    "tenant": tenant,
                    "owner": owner,
                    "service": service,
                    "group": group,
                    "kid": ENROLLMENT_KID,
                },
                separators=(",", ":"),
            )
            + "\n",
        )
    except BaseException:
        shutil.rmtree(output, ignore_errors=True)
        raise
    return output


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", required=True, type=Path, help="paired host bundle")
    parser.add_argument(
        "--edge-domain", help="CloudFront hostname (or set EDGE_DOMAIN)"
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    os.umask(0o077)
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    try:
        prepare_enrollment(args.bundle, args.edge_domain)
    except (EnrollmentError, prepare.PrepareError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"prepare-enrollment.py: {error}", file=sys.stderr)
        return 2
    print("demo enrollment staged")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
