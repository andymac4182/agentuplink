#!/usr/bin/env python3
"""Prepare an offline, synthetic HTTP-only CloudFront demo bundle.

This helper deliberately does not call AWS, Redis, Cargo, a package manager or
the network. The generated directory is a disposable teaching bundle: the
relay listener certificate and key, and the device's CloudFront trust roots,
remain explicitly operator-supplied files.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from typing import NoReturn
from urllib.parse import urlsplit
from ipaddress import ip_address

import tomllib


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BIN_DIR = REPO_ROOT / "target/debug"
CERT_DAYS = 45
DEFAULT_HOST = "dexample.cloudfront.net"
DEFAULT_UPSTREAM = "https://api.example.com"
OIDC_ISSUER = "https://issuer.demo.invalid/"
OIDC_AUDIENCE = "agent-tunnel"
OIDC_SUBJECT = "http-demo-user"
OIDC_SCOPE = "http:invoke"
OIDC_KID = "offline-demo-issuer-1"
ML_DSA_65 = "ML-DSA-65"
CLASSICAL_P256 = "P-256"


class PrepareError(RuntimeError):
    """A safe, user-facing preparation failure."""


def _fail(message: str) -> NoReturn:
    raise PrepareError(message)


def _write(path: Path, data: str | bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    os.chmod(path, mode)


def _copy(source: Path, target: Path, mode: int = 0o644) -> None:
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    shutil.copyfile(source, target)
    os.chmod(target, mode)


def _run_openssl(args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    try:
        result = subprocess.run(
            ["openssl", *args],
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=30,
        )
    except FileNotFoundError as error:
        raise PrepareError("openssl is required") from error
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
        raise PrepareError("openssl could not generate the synthetic material") from error
    return result.stdout


def _run_binary(binary: Path, args: list[str], *, cwd: Path = REPO_ROOT) -> None:
    try:
        result = subprocess.run(
            [str(binary), *args],
            cwd=cwd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise PrepareError(f"{binary.name} configuration check failed") from error
    if result.returncode != 0:
        raise PrepareError(f"{binary.name} configuration check failed")


def _replace(text: str, old: str, new: str, *, all_occurrences: bool = False) -> str:
    count = text.count(old)
    if count == 0 or (not all_occurrences and count != 1):
        _fail(f"template replacement was not unique for {old!r}")
    return text.replace(old, new)


def _derive(relative: str, replacements: list[tuple[str, str, bool]]) -> str:
    text = (REPO_ROOT / relative).read_text(encoding="utf-8")
    for old, new, all_occurrences in replacements:
        text = _replace(text, old, new, all_occurrences=all_occurrences)
    return text


def _mkdir(path: Path) -> None:
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)


def _new_output(raw: str) -> Path:
    output = Path(raw).expanduser()
    if not output.is_absolute():
        output = Path.cwd() / output
    output = output.resolve()
    try:
        output.relative_to(REPO_ROOT)
    except ValueError:
        pass
    else:
        _fail("output must be outside the repository checkout")
    if output.exists():
        _fail("output must name a brand new directory")
    if not output.parent.is_dir():
        _fail("output parent must already exist")
    try:
        output.mkdir(mode=0o700)
    except FileExistsError as error:
        raise PrepareError("output must name a brand new directory") from error
    os.chmod(output, 0o700)
    return output


def _ca(
    key: Path,
    certificate: Path,
    common_name: str,
    *,
    algorithm: str = ML_DSA_65,
    pathlen: int = 0,
) -> None:
    if algorithm == ML_DSA_65:
        key_args = ["-newkey", "ML-DSA-65"]
        digest_args: list[str] = []
    elif algorithm == CLASSICAL_P256:
        key_args = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ]
        digest_args = ["-sha256"]
    else:
        _fail("unsupported synthetic certificate algorithm")
    subject = common_name.replace("/", r"\/")
    _run_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-nodes",
            *key_args,
            *digest_args,
            "-days",
            str(CERT_DAYS),
            "-subj",
            f"/CN={subject}",
            "-addext",
            f"basicConstraints=critical,CA:TRUE,pathlen:{pathlen}",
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


def _rsa_key(path: Path) -> None:
    _run_openssl(
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(path),
        ]
    )
    os.chmod(path, 0o600)


def _openssl_key_csr(
    key: Path,
    csr: Path,
    common_name: str,
    *,
    algorithm: str = ML_DSA_65,
) -> None:
    if algorithm == ML_DSA_65:
        key_args = ["-newkey", "ML-DSA-65"]
        digest_args: list[str] = []
    elif algorithm == CLASSICAL_P256:
        key_args = [
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ]
        digest_args = ["-sha256"]
    else:
        _fail("unsupported synthetic certificate algorithm")
    subject = common_name.replace("/", r"\/")
    _run_openssl(
        [
            "req",
            "-new",
            "-nodes",
            *key_args,
            *digest_args,
            "-subj",
            f"/CN={subject}",
            "-keyout",
            str(key),
            "-out",
            str(csr),
        ]
    )
    os.chmod(key, 0o600)
    os.chmod(csr, 0o644)


def _csr_algorithm(csr: Path) -> str | None:
    try:
        text = _run_openssl(["req", "-in", str(csr), "-noout", "-text"]).decode(
            "utf-8"
        )
    except (PrepareError, UnicodeDecodeError):
        return None
    fields = {line.strip() for line in text.splitlines()}
    if "Public Key Algorithm: ML-DSA-65" in fields:
        return ML_DSA_65
    if "Public Key Algorithm: id-ecPublicKey" in fields and "ASN1 OID: prime256v1" in fields:
        return CLASSICAL_P256
    return None


def _config_is_cloudfront(client_config: Path) -> bool:
    """Recognize only the explicit legacy CloudFront viewer profile."""
    try:
        document = tomllib.loads(client_config.read_text(encoding="utf-8"))
        relay_url = document.get("relay_url")
        connection = document.get("connection", {})
        if not isinstance(relay_url, str) or not isinstance(connection, dict):
            return False
        parsed = urlsplit(relay_url)
        port = parsed.port
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError, ValueError):
        return False
    host = parsed.hostname
    prefix = host.removesuffix(".cloudfront.net") if isinstance(host, str) else ""
    return (
        connection.get("transport", "websocket") == "websocket"
        and connection.get("device_auth", "mtls") == "mtls"
        and connection.get("proxy") is None
        and parsed.scheme == "wss"
        and parsed.username is None
        and parsed.password is None
        and port in (None, 443)
        and parsed.query == ""
        and parsed.fragment == ""
        and parsed.path == "/v1/tunnel/control"
        and isinstance(host, str)
        and host == host.lower()
        and host.endswith(".cloudfront.net")
        and 3 <= len(prefix) <= 63
        and prefix[0].isascii()
        and prefix[0].isalnum()
        and prefix[-1].isascii()
        and prefix[-1].isalnum()
        and all(
            char.isascii() and (char.islower() or char.isdigit() or char == "-")
            for char in prefix
        )
    )


def _config_certificate_algorithm(client_config: Path) -> str:
    """Select the named CloudFront exception or the direct ML-DSA profile."""
    return CLASSICAL_P256 if _config_is_cloudfront(client_config) else ML_DSA_65


def _config_device_name(client_config: Path) -> str:
    try:
        document = tomllib.loads(client_config.read_text(encoding="utf-8"))
        device_id = document.get("device_id")
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, AttributeError):
        return "demo-device"
    if isinstance(device_id, str) and device_id:
        return f"device/{device_id}"
    return "demo-device"


def _extensions(usage: str, san: str, *, algorithm: str = ML_DSA_65) -> str:
    if algorithm not in (ML_DSA_65, CLASSICAL_P256):
        _fail("unsupported synthetic certificate algorithm")
    if usage == "client" or algorithm == ML_DSA_65:
        key_usage = "keyUsage=critical,digitalSignature"
    else:
        key_usage = "keyUsage=critical,digitalSignature,keyEncipherment"
    return "\n".join(
        [
            "basicConstraints=critical,CA:FALSE",
            key_usage,
            f"extendedKeyUsage={usage}Auth",
            f"subjectAltName={san}",
            "subjectKeyIdentifier=hash",
            "authorityKeyIdentifier=keyid",
        ]
    ) + "\n"


def _issue_leaf(
    key: Path,
    csr: Path,
    certificate: Path,
    common_name: str,
    ca_certificate: Path,
    ca_key: Path,
    scratch: Path,
    usage: str,
    san: str,
    *,
    algorithm: str = ML_DSA_65,
) -> None:
    _openssl_key_csr(key, csr, common_name, algorithm=algorithm)
    _sign(
        csr,
        ca_certificate,
        ca_key,
        certificate,
        _extensions(usage, san, algorithm=algorithm),
        scratch,
    )


def _sign(
    csr: Path,
    ca_certificate: Path,
    ca_key: Path,
    certificate: Path,
    extensions: str,
    scratch: Path,
) -> None:
    ext = scratch / f"{certificate.stem}.ext"
    serial = scratch / f"{certificate.stem}.srl"
    _write(ext, extensions)
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca_certificate),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-CAserial",
            str(serial),
            "-days",
            str(CERT_DAYS),
            "-sha256",
            "-extfile",
            str(ext),
            "-out",
            str(certificate),
        ]
    )
    os.chmod(certificate, 0o644)


def _spki_from_certificate(certificate: Path) -> str:
    public_key = _run_openssl(["x509", "-in", str(certificate), "-pubkey", "-noout"])
    der = _run_openssl(["pkey", "-pubin", "-outform", "DER"], input_bytes=public_key)
    return hashlib.sha256(der).hexdigest()


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def _jwks(issuer_key: Path, destination: Path) -> None:
    modulus_hex = _run_openssl(
        ["rsa", "-in", str(issuer_key), "-noout", "-modulus"]
    ).decode("ascii").strip().split("=", 1)[1]
    modulus = bytes.fromhex(modulus_hex)
    document = {
        "keys": [
            {
                "kty": "RSA",
                "kid": OIDC_KID,
                "alg": "RS256",
                "use": "sig",
                "n": _b64(modulus),
                "e": _b64((65537).to_bytes(3, "big")),
            }
        ]
    }
    _write(destination, json.dumps(document, separators=(",", ":")) + "\n")


def _validate_host(value: str) -> str:
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if len(value) > 253 or not re.fullmatch(rf"(?:{label}\.)+[a-z]{{2,63}}", value):
        _fail("expected a bare lower-case hostname")
    return value


def _validate_upstream(value: str) -> str:
    if not re.fullmatch(r"https?://[a-z0-9.\[\]:-]+/?", value):
        _fail("expected an HTTP or HTTPS origin without a path or credentials")
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        _fail("expected a host and optional port")
    if not host or port == 0 or parsed.netloc.endswith(":"):
        _fail("expected a host and optional port")
    try:
        ip = ip_address(host)
    except ValueError:
        if host != "localhost":
            _validate_host(host)
    else:
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_reserved and not ip.is_loopback:
            _fail("invalid upstream address")
    if parsed.path not in ("", "/"):
        _fail("upstream must have only a root path")
    if any(ch.isspace() or ord(ch) < 32 for ch in value) or len(value) > 512:
        _fail("upstream is too long or contains whitespace")
    return value


def _make_device_key(device: Path, client_config: Path, bin_dir: Path = DEFAULT_BIN_DIR) -> Path:
    key = device / "credentials/device-key.pem"
    csr = device / "credentials/device.csr"
    client_binary = bin_dir / "tunnel-exit-node"
    algorithm = _config_certificate_algorithm(client_config)
    if client_binary.is_file() and os.access(client_binary, os.X_OK):
        _run_binary(
            client_binary,
            [
                "credentials",
                "create",
                "--config",
                str(client_config),
                "--csr-out",
                "credentials/device.csr",
            ],
        )
        if _csr_algorithm(csr) != algorithm:
            _fail(f"credential creation did not produce {algorithm}")
    else:
        _openssl_key_csr(
            key,
            csr,
            _config_device_name(client_config),
            algorithm=algorithm,
        )
    if not key.is_file() or not csr.is_file():
        _fail("device credential creation did not produce a key and CSR")
    return csr


def _write_relay_config(
    root: Path,
    namespace: str,
    incarnation: str,
    origin_pin: str,
) -> None:
    text = _derive(
        "examples/cloudfront-relay.toml",
        [
            (
                "# Check the document without opening sockets or reading credentials with\n# tunnel-relay check-serve-config --config examples/cloudfront-relay.toml",
                "# Check from the bundle root: tunnel-relay check-serve-config --config relay/relay.toml",
                False,
            ),
            ("examples/credentials/", "relay/credentials/", True),
            ("https://issuer.example.test/", OIDC_ISSUER, False),
            ("rediss://redis.example.internal:6379/0", "rediss://127.0.0.1:6379/0", False),
            ("agent-tunnel-cloudfront", namespace, False),
            ("relay-cloudfront", "relay-http-demo", False),
            ("replace-with-deployment-id", incarnation, False),
            (
                "relay/credentials/origin-server-chain.pem",
                "relay/operator-supplied/device-server-fullchain.pem",
                False,
            ),
            (
                "relay/credentials/origin-server-key.pem",
                "relay/operator-supplied/device-server-key.pem",
                False,
            ),
            (
                "relay/credentials/relay-consumer-cert-chain.pem",
                "relay/operator-supplied/consumer-server-fullchain.pem",
                False,
            ),
            (
                "relay/credentials/relay-consumer-key.pem",
                "relay/operator-supplied/consumer-server-key.pem",
                False,
            ),
            (
                "origin_client_spki_sha256 = [\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"]",
                f'origin_client_spki_sha256 = ["{origin_pin}"]',
                False,
            ),
        ],
    )
    redis_line = 'redis_url = "rediss://127.0.0.1:6379/0"\n'
    if text.count(redis_line) != 1:
        _fail("relay template Redis URL replacement was not unique")
    text = text.replace(
        redis_line,
        redis_line
        + 'redis_tls_root_ca_path = "relay/redis/redis-ca.pem"\n'
        + 'redis_tls_client_cert_path = "relay/redis/redis-client-cert.pem"\n'
        + 'redis_tls_client_key_path = "relay/redis/redis-client-key.pem"\n'
        # An upgrade of the host's packages restarts Redis whenever it likes.
        + "redis_restart_continuity_seconds = 5\n",
    )
    _write(root / "relay/relay.toml", text)


def _write_device_config(
    root: Path,
    device_id: str,
    service_id: str,
    hostname: str,
    upstream: str,
) -> None:
    text = _derive(
        "examples/http-proxy-client.toml",
        [
            (
                "# Match the two IDs to examples/m6-catalog-proxy.toml.",
                "# Match the IDs to relay/records.toml.",
                False,
            ),
            ("33333333-3333-4333-8333-333333333333", device_id, True),
            ("88888888-8888-4888-8888-888888888888", service_id, True),
            (
                "wss://dexample.cloudfront.net/v1/tunnel/control",
                f"wss://{hostname}/v1/tunnel/control",
                False,
            ),
            ("https://api.example.com", upstream, False),
        ],
    )
    _write(root / "device/client.toml", text)


def _write_records(root: Path, tenant: str, user: str, device: str, service: str) -> None:
    text = _derive(
        "examples/m6-catalog-proxy.toml",
        [
            ("examples/http-proxy-client.toml", "device/client.toml", False),
            ("11111111-1111-4111-8111-111111111111", tenant, True),
            ("22222222-2222-4222-8222-222222222222", user, True),
            ("33333333-3333-4333-8333-333333333333", device, True),
            ("88888888-8888-4888-8888-888888888888", service, True),
            ('oidc_subject = "trial-user"', f'oidc_subject = "{OIDC_SUBJECT}"', False),
            (
                'certificate = "device-cert.pem"',
                'certificate = "credentials/device-cert.pem"',
                False,
            ),
        ],
    )
    _write(root / "relay/records.toml", text)


def _write_redis_config(root: Path) -> None:
    _write(
        root / "relay/redis/redis.conf",
        """# Generated for the offline demo. Run from relay/redis.
bind 127.0.0.1 ::1
protected-mode yes
port 0
tls-port 6379
tls-cert-file redis-server-cert.pem
tls-key-file redis-server-key.pem
tls-ca-cert-file redis-ca.pem
tls-auth-clients yes
tls-protocols "TLSv1.3"
tls-replication yes
tls-cluster yes
appendonly yes
appendfsync always
no-appendfsync-on-rewrite no
aof-load-truncated no
maxmemory-policy noeviction
dir .
""",
    )


def _write_jwt_manifest(root: Path, hostname: str, upstream: str, role: str) -> None:
    manifest = {
        "format": 1,
        "synthetic": True,
        "role": role,
        "certificate_days": CERT_DAYS,
        "acm_region": "us-east-1",
        "cloudfront_hostname": hostname,
        "fixed_upstream": upstream,
        "oidc": {
            "issuer": OIDC_ISSUER,
            "subject": OIDC_SUBJECT,
            "audience": OIDC_AUDIENCE,
            "scope": OIDC_SCOPE,
        },
        "operator_supplied": [
            "relay/operator-supplied/device-server-fullchain.pem",
            "relay/operator-supplied/device-server-key.pem",
            "relay/operator-supplied/consumer-server-fullchain.pem",
            "relay/operator-supplied/consumer-server-key.pem",
            "device/credentials/viewer-server-roots.pem",
        ],
    }
    if role == "host":
        del manifest["cloudfront_hostname"], manifest["fixed_upstream"]
        manifest["operator_supplied"] = manifest["operator_supplied"][:-1]
    if role == "client":
        manifest["operator_supplied"] = manifest["operator_supplied"][-1:]
    _write(root / "manifest.json", json.dumps(manifest, indent=2) + "\n")


def _verify_available_binaries(root: Path, bin_dir: Path = DEFAULT_BIN_DIR) -> None:
    relay = bin_dir / "tunnel-relay"
    if (root / "relay/relay.toml").exists() and relay.is_file() and os.access(relay, os.X_OK):
        _run_binary(relay, ["check-serve-config", "--config", "relay/relay.toml"], cwd=root)
        if (root / "relay/records.toml").exists():
            _run_binary(relay, [
                "provision-catalog",
                "--config",
                "relay/relay.toml",
                "--records",
                "relay/records.toml",
                "--dry-run",
            ], cwd=root)
    client = bin_dir / "tunnel-exit-node"
    if (root / "device/client.toml").exists() and client.is_file() and os.access(client, os.X_OK):
        _run_binary(client, ["config", "check", "--config", "device/client.toml"], cwd=root)


def _prepare_client(root: Path, hostname: str, upstream: str, scratch: Path, bin_dir: Path) -> None:
    device, private, relay = root / "device", root / "private-ca", root / "relay"
    _mkdir(device)
    _mkdir(device / "credentials")
    tenant_id, user_id, device_id, service_id = (str(uuid.uuid4()) for _ in range(4))
    device_ca_key = private / "device-ca-key.pem"
    device_ca_cert = private / "device-ca.pem"
    issuer_key = private / "oidc-issuer-key.pem"
    client_config = device / "client.toml"
    _rsa_key(issuer_key)
    # The profile is written before credentials create so the built client can
    # select its direct ML-DSA or explicit CloudFront compatibility key.
    _write_device_config(root, device_id, service_id, hostname, upstream)
    certificate_algorithm = _config_certificate_algorithm(client_config)
    _ca(
        device_ca_key,
        device_ca_cert,
        "Agent Uplink synthetic device CA",
        algorithm=certificate_algorithm,
    )
    device_csr = _make_device_key(device, client_config, bin_dir)
    device_cert = device / "credentials/device-cert.pem"
    _sign(
        device_csr,
        device_ca_cert,
        device_ca_key,
        device_cert,
        _extensions(
            "client",
            f"URI:urn:agent-tunnel:device:{device_id}",
            algorithm=certificate_algorithm,
        ),
        scratch,
    )
    _write(
        device / "credentials/device-cert-chain.pem",
        device_cert.read_bytes() + device_ca_cert.read_bytes(),
    )
    device_csr.unlink(missing_ok=True)
    _copy(device_ca_cert, device / "credentials/device-ca.pem")

    _copy(device_ca_cert, relay / "credentials/device-ca.pem")
    _copy(device / "credentials/device-cert.pem", relay / "credentials/device-cert.pem")
    _jwks(issuer_key, relay / "credentials/oidc-jwks.json")
    _write_records(root, tenant_id, user_id, device_id, service_id)


def _prepare_redis_identity(directory: Path, private: Path, scratch: Path) -> None:
    """Issue only Redis identities, independently of the CloudFront exception."""
    redis_ca_key = private / "redis-ca-key.pem"
    redis_ca_cert = private / "redis-ca.pem"
    _ca(
        redis_ca_key,
        redis_ca_cert,
        "Agent Uplink synthetic Redis CA",
        algorithm=ML_DSA_65,
    )
    # The Redis identities use a third, independent issuer.
    redis_server_key = directory / "redis-server-key.pem"
    redis_server_csr = scratch / "redis-server.csr"
    redis_server_cert = directory / "redis-server-cert.pem"
    _issue_leaf(
        redis_server_key,
        redis_server_csr,
        redis_server_cert,
        "redis-localhost",
        redis_ca_cert,
        redis_ca_key,
        scratch,
        "server",
        "DNS:localhost,IP:127.0.0.1",
        algorithm=ML_DSA_65,
    )
    redis_client_key = directory / "redis-client-key.pem"
    redis_client_csr = scratch / "redis-client.csr"
    redis_client_cert = directory / "redis-client-cert.pem"
    _issue_leaf(
        redis_client_key,
        redis_client_csr,
        redis_client_cert,
        "relay-redis-client",
        redis_ca_cert,
        redis_ca_key,
        scratch,
        "client",
        "URI:urn:agent-tunnel:redis-client",
        algorithm=ML_DSA_65,
    )

    _copy(redis_ca_cert, directory / "redis-ca.pem")


def _prepare_host(root: Path, scratch: Path) -> None:
    acm, private, relay = root / "import-to-acm", root / "private-ca", root / "relay"
    for path in (acm, relay / "redis", relay / "operator-supplied"):
        _mkdir(path)
    namespace = f"agent-tunnel-aws-{uuid.uuid4().hex[:24]}"
    incarnation = f"aws-demo-{uuid.uuid4().hex}"

    origin_ca_key = private / "origin-client-ca-key.pem"
    origin_ca_cert = private / "origin-client-ca.pem"
    # CloudFront origin mTLS is an explicit classical compatibility path.
    _ca(
        origin_ca_key,
        origin_ca_cert,
        "Agent Uplink synthetic CloudFront origin CA",
        algorithm=CLASSICAL_P256,
    )
    origin_key = acm / "cloudfront-origin-client-key.pem"
    origin_csr = scratch / "origin-client.csr"
    origin_cert = acm / "cloudfront-origin-client-cert.pem"
    _issue_leaf(
        origin_key,
        origin_csr,
        origin_cert,
        "cloudfront-origin-client",
        origin_ca_cert,
        origin_ca_key,
        scratch,
        "client",
        "DNS:cloudfront-origin-client.invalid",
        algorithm=CLASSICAL_P256,
    )
    _write(
        acm / "cloudfront-origin-client-chain.pem",
        origin_cert.read_bytes() + origin_ca_cert.read_bytes(),
    )
    _copy(origin_ca_cert, acm / "cloudfront-origin-client-ca.pem")
    origin_pin = _spki_from_certificate(origin_cert)

    _prepare_redis_identity(relay / "redis", private, scratch)
    _copy(origin_ca_cert, relay / "credentials/origin-client-ca.pem")
    _write_relay_config(root, namespace, incarnation, origin_pin)
    _write_redis_config(root)


def prepare_bundle(
    raw_output: str,
    hostname: str = DEFAULT_HOST,
    upstream: str = DEFAULT_UPSTREAM,
    role: str = "full",
    *,
    bin_dir: Path = DEFAULT_BIN_DIR,
) -> Path:
    """Generate only the requested side. The two roles exchange public files."""
    if role not in {"client", "host", "full"}:
        _fail("unknown bundle role")
    hostname = _validate_host(hostname)
    upstream = _validate_upstream(upstream)
    previous_umask = os.umask(0o077)
    try:
        root = _new_output(raw_output)
        try:
            for path in (root / "private-ca", root / "relay", root / "relay/credentials"):
                _mkdir(path)
            with tempfile.TemporaryDirectory(dir=root / "private-ca") as temporary:
                if role in ("client", "full"):
                    _prepare_client(root, hostname, upstream, Path(temporary), bin_dir)
                if role in ("host", "full"):
                    _prepare_host(root, Path(temporary))
            _write_jwt_manifest(root, hostname, upstream, role)
            _verify_available_binaries(root, bin_dir)
            return root
        except BaseException:
            shutil.rmtree(root, ignore_errors=True)
            raise
    finally:
        os.umask(previous_umask)


def _token(bundle: Path, ttl: int) -> None:
    if sys.stdout.isatty():
        _fail("refusing to print a token to a terminal; redirect stdout")
    if ttl < 1 or ttl > 900:
        _fail("token TTL must be between 1 and 900 seconds")
    manifest = bundle / "manifest.json"
    records = bundle / "relay/records.toml"
    key = bundle / "private-ca/oidc-issuer-key.pem"
    jwks_path = bundle / "relay/credentials/oidc-jwks.json"
    if not manifest.is_file() or not records.is_file() or not key.is_file() or not jwks_path.is_file():
        _fail("bundle is missing the synthetic OIDC material")
    try:
        oidc = json.loads(manifest.read_text(encoding="utf-8"))["oidc"]
        record = tomllib.loads(records.read_text(encoding="utf-8"))
        jwks = json.loads(jwks_path.read_text(encoding="utf-8"))
        issuer = oidc["issuer"]
        audience = oidc["audience"]
        subject = record["user"]["oidc_subject"]
        keys = jwks["keys"]
        kid = keys[0]["kid"]
    except (KeyError, OSError, TypeError, ValueError, tomllib.TOMLDecodeError) as error:
        raise PrepareError("bundle has invalid synthetic OIDC metadata") from error
    if issuer != OIDC_ISSUER or audience != OIDC_AUDIENCE or subject != OIDC_SUBJECT or len(keys) != 1:
        _fail("bundle OIDC metadata is not the single HTTP demo identity")
    now = int(time.time())
    header = _b64(
        json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}, separators=(",", ":")).encode()
    )
    claims = _b64(
        json.dumps(
            {
                "iss": issuer,
                "aud": audience,
                "sub": subject,
                "iat": now,
                "exp": now + ttl,
                "scope": OIDC_SCOPE,
            },
            separators=(",", ":"),
        ).encode()
    )
    signing_input = f"{header}.{claims}".encode("ascii")
    signature = _run_openssl(
        ["dgst", "-sha256", "-sign", str(key), "-binary"], input_bytes=signing_input
    )
    sys.stdout.write(f"{header}.{claims}.{_b64(signature)}\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="prepare an offline synthetic AWS HTTP demo")
    parser.add_argument("--output", required=True, help="new directory outside this checkout")
    parser.add_argument("--role", choices=("client", "host", "full"), default="full",
                        help="generate this side only (full is for offline checks)")
    parser.add_argument("--cloudfront-hostname", default=DEFAULT_HOST)
    parser.add_argument("--upstream", default=DEFAULT_UPSTREAM)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        if args and args[0] in {"token", "jwt"}:
            parser = argparse.ArgumentParser(description="mint the synthetic HTTP demo JWT")
            parser.add_argument("bundle", nargs="?", type=Path)
            parser.add_argument("--bundle", dest="bundle_option", type=Path)
            parser.add_argument("--ttl", type=int, default=300)
            parsed = parser.parse_args(args[1:])
            bundle = parsed.bundle_option or parsed.bundle
            if bundle is None:
                parser.error("a bundle path is required")
            _token(bundle.expanduser().resolve(), parsed.ttl)
            return 0
        parsed = _parser().parse_args(args)
        root = prepare_bundle(parsed.output, parsed.cloudfront_hostname, parsed.upstream, parsed.role)
        print(f"Prepared offline HTTP demo bundle: {root}")
        return 0
    except PrepareError as error:
        print(f"prepare.py: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
