#!/usr/bin/env python3
"""Exercise the production Redis/TLS path against a disposable Valkey 8 server.

The test deliberately uses the same ``rediss://`` URL shape as a deployed
relay, including a named ACL user and a percent-encoded password.  It then
uses the shipped ``tunnel-relay`` catalog commands against that URL.  The
container is published only on a loopback address and is always removed.

This is an opt-in local acceptance check.  It needs Docker, OpenSSL and (for
the default, full check) a built ``target/debug/tunnel-relay``.  No Python
Redis client is used: the small RESP client below keeps the test independent
of a virtualenv and makes the TLS and authentication boundaries explicit.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from typing import Any, Iterable
from urllib.parse import quote
import uuid


# This is the multi-platform index digest for the official Valkey image.  A
# digest is intentional: a moving ``8.1`` tag would make this acceptance gate
# change underneath a deployment review.  The image is maintained by the
# Valkey community at https://hub.docker.com/r/valkey/valkey.
VALKEY_IMAGE = (
    "valkey/valkey:8.1.13@sha256:"
    "d7fbb828d41b0d6859be1f33d53f65b5f7c3f07a4052e6b83b3b3664d2f147cd"
)
LOOPBACK = "127.0.0.1"
TLS_SERVER_NAME = "localhost"
RESP_LIMIT = 16 * 1024 * 1024
COMMAND_TIMEOUT = 20.0


class HarnessError(RuntimeError):
    """A bounded, payload-free fixture failure."""


class RespError:
    def __init__(self, message: bytes):
        self.message = message

    def __repr__(self) -> str:
        return f"RespError({self.message!r})"


def run_command(
    argv: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = COMMAND_TIMEOUT,
    input_bytes: bytes | None = None,
) -> subprocess.CompletedProcess[bytes]:
    try:
        return subprocess.run(
            argv,
            cwd=cwd,
            input=input_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise HarnessError(f"required executable is unavailable: {argv[0]}") from error
    except subprocess.TimeoutExpired as error:
        raise HarnessError(f"command timed out: {argv[0]}") from error


def command_detail(result: subprocess.CompletedProcess[bytes], secret: str) -> str:
    """Return a short diagnostic without printing a URL or password."""

    text = result.stderr.decode("utf-8", "replace")
    encoded = quote(secret, safe="")
    for value in (secret, encoded):
        text = text.replace(value, "<redacted>")
    text = re.sub(r"(?i)(rediss?://[^\s]+)", "<redis-url-redacted>", text)
    line = next((line.strip() for line in reversed(text.splitlines()) if line.strip()), "")
    return line[:240]


def ensure_image() -> None:
    docker = shutil.which("docker")
    if docker is None:
        raise HarnessError("Docker is required for the disposable Valkey check")
    inspected = run_command([docker, "image", "inspect", VALKEY_IMAGE], timeout=15)
    if inspected.returncode == 0:
        return
    pulled = run_command([docker, "pull", VALKEY_IMAGE], timeout=180)
    if pulled.returncode != 0:
        raise HarnessError("could not pull the pinned official Valkey image")


def write_mode(path: Path, contents: str, mode: int = 0o644) -> None:
    path.write_text(contents, encoding="utf-8")
    os.chmod(path, mode)


def openssl(argv: list[str], *, timeout: float = COMMAND_TIMEOUT) -> None:
    result = run_command(["openssl", *argv], timeout=timeout)
    if result.returncode != 0:
        raise HarnessError("OpenSSL could not create the synthetic fixture material")


def key_args(for_valkey: bool) -> list[str]:
    # The pinned Valkey image also exercises TLS 1.2. Only that external
    # fixture needs a classical identity. Relay and exit-node keys are ML-DSA.
    if for_valkey:
        return ["ec", "-pkeyopt", "ec_paramgen_curve:P-256"]
    return ["ML-DSA-65"]


def make_ca(work: Path, stem: str, common_name: str, *, for_valkey: bool = False) -> tuple[Path, Path]:
    key = work / f"{stem}-key.pem"
    cert = work / f"{stem}.pem"
    openssl(
        [
            "req",
            "-x509",
            "-newkey",
            *key_args(for_valkey),
            "-nodes",
            "-days",
            "2",
            "-subj",
            f"/CN={common_name}",
            "-addext",
            "basicConstraints=critical,CA:TRUE,pathlen:0",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
            "-keyout",
            str(key),
            "-out",
            str(cert),
        ]
    )
    os.chmod(key, 0o600)
    return cert, key


def make_leaf(
    work: Path,
    stem: str,
    common_name: str,
    ca_cert: Path,
    ca_key: Path,
    extensions: str,
    *,
    for_valkey: bool = False,
) -> tuple[Path, Path]:
    key = work / f"{stem}-key.pem"
    csr = work / f"{stem}.csr"
    cert = work / f"{stem}.pem"
    ext = work / f"{stem}.ext"
    openssl(
        [
            "req",
            "-new",
            "-newkey",
            *key_args(for_valkey),
            "-nodes",
            "-subj",
            f"/CN={common_name}",
            "-keyout",
            str(key),
            "-out",
            str(csr),
        ]
    )
    write_mode(ext, extensions)
    openssl(
        [
            "x509",
            "-req",
            "-in",
            str(csr),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            str(ext),
            "-out",
            str(cert),
        ]
    )
    os.chmod(key, 0o600)
    return cert, key


def random_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((LOOPBACK, 0))
        return int(sock.getsockname()[1])


def encode_resp(parts: Iterable[str | bytes]) -> bytes:
    encoded = [part if isinstance(part, bytes) else part.encode("utf-8") for part in parts]
    result = bytearray(f"*{len(encoded)}\r\n".encode("ascii"))
    for part in encoded:
        result.extend(f"${len(part)}\r\n".encode("ascii"))
        result.extend(part)
        result.extend(b"\r\n")
    return bytes(result)


def read_exact(sock: socket.socket, count: int) -> bytes:
    if count < 0 or count > RESP_LIMIT:
        raise HarnessError("Valkey returned an invalid RESP length")
    chunks = bytearray()
    while len(chunks) < count:
        chunk = sock.recv(count - len(chunks))
        if not chunk:
            raise HarnessError("Valkey closed the TLS connection while replying")
        chunks.extend(chunk)
    return bytes(chunks)


def read_line(sock: socket.socket) -> bytes:
    line = bytearray()
    while len(line) <= 1024:
        byte = sock.recv(1)
        if not byte:
            raise HarnessError("Valkey closed the TLS connection while replying")
        line.extend(byte)
        if line.endswith(b"\r\n"):
            return bytes(line[:-2])
    raise HarnessError("Valkey returned an overlong RESP line")


def read_resp(sock: socket.socket) -> Any:
    marker = read_exact(sock, 1)
    line = read_line(sock)
    if marker == b"+":
        return line
    if marker == b"-":
        return RespError(line)
    if marker == b":":
        try:
            return int(line)
        except ValueError as error:
            raise HarnessError("Valkey returned an invalid RESP integer") from error
    if marker == b"$":
        try:
            length = int(line)
        except ValueError as error:
            raise HarnessError("Valkey returned an invalid RESP bulk length") from error
        if length == -1:
            return None
        value = read_exact(sock, length)
        if read_exact(sock, 2) != b"\r\n":
            raise HarnessError("Valkey returned a malformed RESP bulk value")
        return value
    if marker == b"*":
        try:
            count = int(line)
        except ValueError as error:
            raise HarnessError("Valkey returned an invalid RESP array length") from error
        if count < 0 or count > RESP_LIMIT:
            raise HarnessError("Valkey returned an invalid RESP array")
        return [read_resp(sock) for _ in range(count)]
    raise HarnessError("Valkey returned an unknown RESP type")


def redis_command(sock: socket.socket, *parts: str | bytes) -> Any:
    sock.sendall(encode_resp(parts))
    return read_resp(sock)


def require_simple(reply: Any, expected: Any, what: str) -> None:
    if isinstance(reply, RespError) or reply != expected:
        raise HarnessError(f"Valkey {what} did not return the expected reply")


def require_error(reply: Any, marker: bytes, what: str) -> None:
    if not isinstance(reply, RespError) or not reply.message.startswith(marker):
        raise HarnessError(f"Valkey {what} did not return the expected refusal")


def tls_context(ca_cert: Path) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=str(ca_cert))
    return context


def open_tls(port: int, ca_cert: Path, server_name: str = TLS_SERVER_NAME) -> ssl.SSLSocket:
    raw = socket.create_connection((LOOPBACK, port), timeout=3.0)
    raw.settimeout(3.0)
    try:
        return tls_context(ca_cert).wrap_socket(raw, server_hostname=server_name)
    except Exception:
        raw.close()
        raise


def parse_info_server(reply: Any) -> tuple[str, dict[str, str]]:
    if not isinstance(reply, bytes):
        raise HarnessError("Valkey INFO did not return a bulk response")
    values: dict[str, str] = {}
    for line in reply.decode("utf-8", "replace").splitlines():
        if ":" not in line or line.startswith("#"):
            continue
        key, value = line.split(":", 1)
        values[key] = value
    run_id = values.get("run_id", "")
    if not re.fullmatch(r"[0-9a-f]{40}", run_id):
        raise HarnessError("Valkey INFO server did not expose a valid run_id")
    return run_id, values


def redis_get(sock: socket.socket, key: str) -> bytes | None:
    value = redis_command(sock, "GET", key)
    if value is not None and not isinstance(value, bytes):
        raise HarnessError("Valkey returned a non-bulk GET result")
    return value


def redis_hget(sock: socket.socket, key: str, field: str) -> bytes | None:
    value = redis_command(sock, "HGET", key, field)
    if value is not None and not isinstance(value, bytes):
        raise HarnessError("Valkey returned a non-bulk HGET result")
    return value


def redis_scan(sock: socket.socket, pattern: str) -> list[bytes]:
    cursor = b"0"
    found: list[bytes] = []
    for _ in range(100):
        reply = redis_command(sock, "SCAN", cursor, "MATCH", pattern, "COUNT", "100")
        if not isinstance(reply, list) or len(reply) != 2:
            raise HarnessError("Valkey returned a malformed SCAN response")
        cursor_value, keys = reply
        if not isinstance(cursor_value, bytes) or not isinstance(keys, list):
            raise HarnessError("Valkey returned a malformed SCAN response")
        if not all(isinstance(key, bytes) for key in keys):
            raise HarnessError("Valkey returned a malformed SCAN key")
        found.extend(keys)
        cursor = cursor_value
        if cursor == b"0":
            return found
    raise HarnessError("Valkey SCAN exceeded the bounded iteration count")


def write_fixture(work: Path, tls_protocols: str) -> dict[str, Any]:
    """Create all synthetic PKI, records and Valkey configuration."""

    nonce = uuid.uuid4().hex
    tenant = uuid.uuid4()
    user = uuid.uuid4()
    device = uuid.uuid4()
    echo_service = uuid.uuid4()
    http_service = uuid.uuid4()
    credential = uuid.uuid4()
    namespace = f"valkey-tls-{nonce[:16]}"
    incarnation = f"valkey-tls-inc-{nonce[:16]}"
    acl_user = "catalog_writer"
    # Deliberately contains URL-reserved characters.  It remains synthetic and
    # is written only under the disposable temporary directory.
    secret = "Valkey:TLS@2026/fixture%test"

    valkey_dir = work / "valkey"
    valkey_dir.mkdir()
    valkey_ca, valkey_ca_key = make_ca(work, "valkey-ca", "Agent Uplink Valkey test CA", for_valkey=True)
    device_ca, device_ca_key = make_ca(work, "device-ca", "Agent Uplink device test CA")
    wrong_ca, _ = make_ca(work, "wrong-ca", "Agent Uplink wrong CA")

    valkey_cert, valkey_key = make_leaf(
        work,
        "valkey-server",
        "localhost",
        valkey_ca,
        valkey_ca_key,
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature,keyEncipherment",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=DNS:localhost,IP:127.0.0.1",
                "",
            ]
        ),
        for_valkey=True,
    )
    make_leaf(
        work,
        "relay",
        "relay.localhost",
        device_ca,
        device_ca_key,
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature",
                "extendedKeyUsage=serverAuth",
                "subjectAltName=DNS:relay.localhost,DNS:localhost,IP:127.0.0.1",
                "",
            ]
        ),
    )
    make_leaf(
        work,
        "device-cert",
        "synthetic-device",
        device_ca,
        device_ca_key,
        "\n".join(
            [
                "basicConstraints=CA:FALSE",
                "keyUsage=digitalSignature",
                "extendedKeyUsage=clientAuth",
                f"subjectAltName=URI:urn:agent-tunnel:device:{device}",
                "",
            ]
        ),
    )

    acl = f"user default off\nuser {acl_user} on >{secret} ~* +@all\n"
    write_mode(valkey_dir / "users.acl", acl)
    valkey_config = "\n".join(
        [
            "bind 0.0.0.0",
            # The Docker bridge peer is not loopback inside the container;
            # host publication remains loopback-only and ACL auth is mandatory.
            "protected-mode no",
            "port 0",
            "tls-port 6379",
            "tls-cert-file /tmp/valkey/valkey-server.pem",
            "tls-key-file /tmp/valkey/valkey-server-key.pem",
            "tls-ca-cert-file /tmp/valkey/valkey-ca.pem",
            "tls-auth-clients no",
            f'tls-protocols "{tls_protocols}"',
            "aclfile /tmp/valkey/users.acl",
            "appendonly yes",
            "appendfsync always",
            "save \"\"",
            "dir /data",
            "",
        ]
    )
    write_mode(valkey_dir / "valkey.conf", valkey_config)
    shutil.copyfile(valkey_ca, valkey_dir / "valkey-ca.pem")
    shutil.copyfile(valkey_cert, valkey_dir / "valkey-server.pem")
    shutil.copyfile(valkey_key, valkey_dir / "valkey-server-key.pem")
    # Docker's official image runs the server as a non-root user.  These are
    # synthetic, throwaway files under a private temporary directory; making
    # the copied-in files readable avoids container UID differences on Linux
    # and Docker Desktop while the private source keys remain mode 0600.
    # The enclosing private temporary directory remains 0700. Make the
    # copied directory traversable by the container even under umask 077.
    valkey_dir.chmod(0o755)
    for path in valkey_dir.iterdir():
        os.chmod(path, 0o644)

    # The leaf/CA helpers already place these files at the names the relay
    # config and records document reference.
    write_mode(work / "oidc-jwks.json", '{"keys":[]}\n')

    encoded_secret = quote(secret, safe="")
    endpoint = f"rediss://{acl_user}:{encoded_secret}@localhost:{random_port()}/0"
    write_mode(work / "redis-url", f"{endpoint}\n", 0o600)
    port = int(endpoint.rsplit(":", 1)[1].split("/", 1)[0])
    relay_config = f'''consumer_bind = "127.0.0.1:0"
device_bind = "127.0.0.1:0"
oidc_issuer = "https://issuer.example.test/"
oidc_audience = ["agent-tunnel"]
oidc_jwks_path = "oidc-jwks.json"
redis_url_path = "redis-url"
redis_namespace = "{namespace}"
redis_tls_root_ca_path = "valkey/valkey-ca.pem"
device_tls_cert_chain = "relay.pem"
device_tls_private_key = "relay-key.pem"
device_tls_client_ca = "device-ca.pem"
consumer_tls_cert_chain = "relay.pem"
consumer_tls_private_key = "relay-key.pem"
deployment_incarnation = "{incarnation}"
max_devices_per_user = 4
max_queue_bytes = 1048576

[http_forward]
profiles = ["http-proxy-v1"]
'''
    write_mode(work / "relay.toml", relay_config)

    records = f'''[tenant]
id = "{tenant}"
display_name = "Valkey TLS fixture tenant"

[user]
id = "{user}"
display_name = "Valkey TLS fixture user"
oidc_subject = "valkey-tls-fixture-user"
role = "member"

[device]
id = "{device}"
display_name = "Valkey TLS fixture device"
certificate = "device-cert.pem"
credential_id = "{credential}"

[service]
id = "{echo_service}"
type = "echo"
display_name = "Valkey TLS fixture echo"
operations = ["echo:invoke"]

[grant]
operations = ["echo:invoke"]
'''
    write_mode(work / "records.toml", records)

    service = f'''[service]
tenant = "{tenant}"
device = "{device}"
id = "{http_service}"
type = "http-forward"
display_name = "Valkey TLS fixture HTTP service"
operations = ["http:invoke"]
http_forward_profile = "http-proxy-v1"
'''
    write_mode(work / "service.toml", service)

    grant = f'''[grant]
tenant = "{tenant}"
user = "{user}"
device = "{device}"
service = "{http_service}"
operations = ["http:invoke"]
'''
    write_mode(work / "grant.toml", grant)

    return {
        "work": work,
        "valkey_dir": valkey_dir,
        "valkey_ca": valkey_ca,
        "wrong_ca": wrong_ca,
        "device_ca": device_ca,
        "port": port,
        "acl_user": acl_user,
        "secret": secret,
        "namespace": namespace,
        "incarnation": incarnation,
        "tenant": str(tenant),
        "user": str(user),
        "device": str(device),
        "echo_service": str(echo_service),
        "http_service": str(http_service),
        "relay_bin": None,
    }


class ValkeyContainer:
    def __init__(self, fixture: dict[str, Any], timeout: float):
        self.fixture = fixture
        self.timeout = timeout
        self.name = f"agent-uplink-valkey-{os.getpid()}-{uuid.uuid4().hex[:10]}"
        self.docker = shutil.which("docker") or "docker"
        self.created = False

    def start(self) -> None:
        ensure_image()
        port = str(self.fixture["port"])
        result = run_command(
            [
                self.docker,
                "create",
                "--name",
                self.name,
                "--publish",
                f"{LOOPBACK}:{port}:6379",
                VALKEY_IMAGE,
                "valkey-server",
                "/tmp/valkey/valkey.conf",
            ],
            timeout=30,
        )
        if result.returncode != 0:
            raise HarnessError("Docker could not create the disposable Valkey container")
        self.created = True
        copied = run_command(
            [
                self.docker,
                "cp",
                str(self.fixture["valkey_dir"]),
                f"{self.name}:/tmp/",
            ],
            timeout=30,
        )
        if copied.returncode != 0:
            raise HarnessError("Docker could not copy synthetic Valkey TLS material")
        started = run_command([self.docker, "start", self.name], timeout=30)
        if started.returncode != 0:
            raise HarnessError("Docker could not start the disposable Valkey container")
        self.wait_ready()

    def running(self) -> bool:
        inspected = run_command(
            [self.docker, "inspect", "--format", "{{json .State}}", self.name], timeout=10
        )
        if inspected.returncode != 0:
            return False
        try:
            state = json.loads(inspected.stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return False
        return bool(state.get("Running"))

    def wait_ready(self) -> str:
        deadline = time.monotonic() + self.timeout
        last_error: BaseException | None = None
        while time.monotonic() < deadline:
            if not self.running():
                raise HarnessError("the disposable Valkey container exited before readiness")
            try:
                with open_tls(self.fixture["port"], self.fixture["valkey_ca"]) as sock:
                    require_simple(
                        redis_command(sock, "AUTH", self.fixture["acl_user"], self.fixture["secret"]),
                        b"OK",
                        "named-user AUTH",
                    )
                    require_simple(redis_command(sock, "PING"), b"PONG", "PING",
                    )
                    run_id, _ = parse_info_server(redis_command(sock, "INFO", "server"))
                    return run_id
            except (HarnessError, OSError, ssl.SSLError) as error:
                last_error = error
                time.sleep(0.2)
        raise HarnessError("timed out waiting for disposable Valkey TLS readiness") from last_error

    def restart(self) -> str:
        restarted = run_command([self.docker, "restart", "-t", "10", self.name], timeout=30)
        if restarted.returncode != 0:
            raise HarnessError("Docker could not restart the disposable Valkey container")
        return self.wait_ready()

    def close(self) -> None:
        if not self.created:
            return
        run_command([self.docker, "rm", "--force", self.name], timeout=30)
        self.created = False


def tls_boundary_checks(fixture: dict[str, Any]) -> str:
    port = fixture["port"]
    ca = fixture["valkey_ca"]

    # A plaintext Redis command must not reach the TLS-only listener.
    try:
        with socket.create_connection((LOOPBACK, port), timeout=3.0) as sock:
            sock.settimeout(1.0)
            sock.sendall(encode_resp(["PING"]))
            reply = sock.recv(64)
            if reply.startswith(b"+PONG"):
                raise HarnessError("Valkey accepted plaintext on its TLS-only port")
    except (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, TimeoutError, OSError):
        pass

    # The configured root CA must be necessary, and the certificate must name
    # the hostname the production rediss URL uses.
    try:
        with open_tls(port, fixture["wrong_ca"]):
            raise HarnessError("Valkey TLS accepted an unrelated root CA")
    except (ssl.SSLError, OSError):
        pass
    try:
        with open_tls(port, ca, "not-localhost.example.test"):
            raise HarnessError("Valkey TLS accepted an incorrect server hostname")
    except (ssl.SSLError, OSError):
        pass

    with open_tls(port, ca) as sock:
        require_error(redis_command(sock, "PING"), b"NOAUTH", "unauthenticated PING")

    with open_tls(port, ca) as sock:
        require_error(
            redis_command(sock, "AUTH", fixture["acl_user"], "wrong-password"),
            b"WRONGPASS",
            "wrong named-user password",
        )

    with open_tls(port, ca) as sock:
        require_error(
            redis_command(sock, "AUTH", "default", fixture["secret"]),
            b"WRONGPASS",
            "disabled default user AUTH",
        )

    with open_tls(port, ca) as sock:
        require_simple(
            redis_command(sock, "AUTH", fixture["acl_user"], fixture["secret"]),
            b"OK",
            "named-user AUTH",
        )
        require_simple(redis_command(sock, "ACL", "WHOAMI"), fixture["acl_user"].encode(), "ACL WHOAMI")
        require_simple(redis_command(sock, "PING"), b"PONG", "authenticated PING")
        run_id, _ = parse_info_server(redis_command(sock, "INFO", "server"))
        canary_key = f"{fixture['namespace']}:fixture:canary"
        canary_value = uuid.uuid4().hex.encode("ascii")
        require_simple(redis_command(sock, "SET", canary_key, canary_value, "PX", "30000"), b"OK", "SET")
        if redis_command(sock, "GET", canary_key) != canary_value:
            raise HarnessError("Valkey did not return the authenticated canary")
        require_simple(redis_command(sock, "DEL", canary_key), 1, "DEL")
    return run_id


def relay_command(
    binary: Path, args: list[str], work: Path, secret: str, timeout: float = 60.0
) -> None:
    result = run_command([str(binary), *args], cwd=work, timeout=timeout)
    if result.returncode == 0:
        return
    detail = command_detail(result, secret)
    suffix = f": {detail}" if detail else ""
    raise HarnessError(f"tunnel-relay {args[0]} failed with exit {result.returncode}{suffix}")


def catalog_checks(fixture: dict[str, Any], run_id_before: str) -> None:
    work = fixture["work"]
    binary = fixture["relay_bin"]
    secret = fixture["secret"]
    config = str(work / "relay.toml")
    records = str(work / "records.toml")
    service = str(work / "service.toml")
    grant = str(work / "grant.toml")

    relay_command(binary, ["check-serve-config", "--config", config], work, secret)
    relay_command(binary, ["activate-first-incarnation", "--config", config], work, secret)
    relay_command(binary, ["provision-catalog", "--config", config, "--records", records, "--dry-run"], work, secret)
    relay_command(binary, ["provision-catalog", "--config", config, "--records", records], work, secret)
    relay_command(binary, ["add-service", "--config", config, "--records", service, "--dry-run"], work, secret)
    relay_command(binary, ["add-service", "--config", config, "--records", service], work, secret)
    relay_command(binary, ["set-grant", "--config", config, "--records", grant, "--dry-run"], work, secret)
    relay_command(binary, ["set-grant", "--config", config, "--records", grant], work, secret)

    prefix = f"tunnel-catalog:{fixture['namespace']}:"
    grant_key = f"{prefix}grant:{fixture['tenant']}:{fixture['user']}:{fixture['device']}:{fixture['http_service']}"
    service_key = f"{prefix}service:{fixture['tenant']}:{fixture['device']}:{fixture['http_service']}"
    active_key = f"{prefix}meta:active_incarnation"
    bound_run_key = f"{prefix}meta:redis_run_id"
    generation_key = f"{prefix}meta:catalog_generation"

    with open_tls(fixture["port"], fixture["valkey_ca"]) as sock:
        require_simple(redis_command(sock, "AUTH", fixture["acl_user"], secret), b"OK", "catalog read AUTH")
        if redis_get(sock, active_key) != fixture["incarnation"].encode():
            raise HarnessError("catalog activation did not persist its incarnation")
        if redis_get(sock, bound_run_key) != run_id_before.encode():
            raise HarnessError("catalog did not bind the Valkey run_id")
        if redis_hget(sock, service_key, "active") != b"1":
            raise HarnessError("catalog service write was not active")
        if redis_hget(sock, grant_key, "active") != b"1":
            raise HarnessError("catalog grant write was not active")
        if redis_hget(sock, grant_key, "revision") != b"1":
            raise HarnessError("catalog grant did not start at revision 1")
        before_generation = redis_get(sock, generation_key)
        keys = redis_scan(sock, f"{prefix}*")
        if len(keys) < 10:
            raise HarnessError("catalog bootstrap did not leave the expected durable key set")

    relay_command(
        binary,
        ["revoke-grant", "--config", config, "--tenant", fixture["tenant"], "--user", fixture["user"],
         "--device", fixture["device"], "--service", fixture["http_service"], "--dry-run"],
        work,
        secret,
    )
    relay_command(
        binary,
        ["revoke-grant", "--config", config, "--tenant", fixture["tenant"], "--user", fixture["user"],
         "--device", fixture["device"], "--service", fixture["http_service"]],
        work,
        secret,
    )

    with open_tls(fixture["port"], fixture["valkey_ca"]) as sock:
        require_simple(redis_command(sock, "AUTH", fixture["acl_user"], secret), b"OK", "revocation read AUTH")
        if redis_hget(sock, grant_key, "active") != b"0":
            raise HarnessError("revoked grant remained active in Valkey")
        if redis_hget(sock, grant_key, "revision") != b"2":
            raise HarnessError("revoked grant did not advance its revision")
        if redis_hget(sock, service_key, "active") != b"1":
            raise HarnessError("revoking a grant unexpectedly deactivated its service")
        after_generation = redis_get(sock, generation_key)
        if before_generation is not None and after_generation is not None:
            try:
                if int(after_generation) <= int(before_generation):
                    raise HarnessError("revocation did not advance catalog generation")
            except ValueError as error:
                raise HarnessError("catalog generation was not decimal") from error


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--relay-bin",
        type=Path,
        default=Path("target/debug/tunnel-relay"),
        help="built production tunnel-relay binary (default: target/debug/tunnel-relay)",
    )
    parser.add_argument(
        "--tls-only",
        action="store_true",
        help="run only TLS/authentication checks; omit production catalog commands",
    )
    parser.add_argument(
        "--tls-protocols",
        choices=("TLSv1.2", "TLSv1.2 TLSv1.3"),
        default="TLSv1.2 TLSv1.3",
        help="Valkey TLS protocol set (default: TLSv1.2 TLSv1.3)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=45.0,
        help="bounded Valkey startup/restart wait in seconds (default: 45)",
    )
    parsed = parser.parse_args(argv)
    if parsed.timeout <= 0 or parsed.timeout > 300:
        parser.error("--timeout must be greater than zero and at most 300 seconds")
    return parsed


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv if argv is not None else sys.argv[1:])
    binary = args.relay_bin.expanduser()
    if not args.tls_only:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            print(f"FAILED: production relay binary is not executable: {binary}", file=sys.stderr)
            return 1
        binary = binary.resolve()

    container: ValkeyContainer | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-valkey-") as temporary:
            fixture = write_fixture(Path(temporary), args.tls_protocols)
            fixture["relay_bin"] = binary
            container = ValkeyContainer(fixture, args.timeout)
            container.start()
            run_id = tls_boundary_checks(fixture)
            print("PASS: Valkey TLS hostname, root CA, named ACL AUTH, default-user and plaintext refusals")
            if not args.tls_only:
                catalog_checks(fixture, run_id)
                print("PASS: production tunnel-relay catalog bootstrap, service, grant and revocation")
                # A restart is intentionally done after all catalog checks. It
                # proves AOF durability in the disposable store while also
                # making the run-id rebinding requirement visible to operators.
                new_run_id = container.restart()
                if new_run_id == run_id:
                    raise HarnessError("Valkey restart did not produce a new server run_id")
                relay_command(
                    fixture["relay_bin"],
                    [
                        "rebind-redis-run",
                        "--config",
                        str(fixture["work"] / "relay.toml"),
                        "--redis-restarted-in-place",
                    ],
                    fixture["work"],
                    fixture["secret"],
                )
                prefix = f"tunnel-catalog:{fixture['namespace']}:"
                grant_key = (
                    f"{prefix}grant:{fixture['tenant']}:{fixture['user']}:{fixture['device']}"
                    f":{fixture['http_service']}"
                )
                with open_tls(fixture["port"], fixture["valkey_ca"]) as sock:
                    require_simple(
                        redis_command(sock, "AUTH", fixture["acl_user"], fixture["secret"]),
                        b"OK",
                        "post-restart AUTH",
                    )
                    if redis_get(sock, f"{prefix}meta:redis_run_id") != new_run_id.encode():
                        raise HarnessError("explicit Redis run rebind did not persist the new run_id")
                    if redis_hget(sock, grant_key, "active") != b"0":
                        raise HarnessError("Valkey AOF restart lost the revoked catalog grant")
                print("PASS: Valkey AOF retained revocation and explicit run-id rebind succeeded")
    except HarnessError as error:
        print(f"FAILED: {error}", file=sys.stderr)
        return 1
    except (OSError, ssl.SSLError, subprocess.SubprocessError) as error:
        print(f"FAILED: local fixture error ({type(error).__name__})", file=sys.stderr)
        return 1
    finally:
        if container is not None:
            container.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
