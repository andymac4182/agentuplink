#!/usr/bin/env python3
"""Run the shipped Linux relay and exit-node images through HTTP proxy.

The gate never builds or pulls images. All image references are immutable
@sha256 references and Docker runs use --pull=never. It creates an isolated
internal network, disposable TLS Redis, two synthetic fixed origins, a relay,
two exit nodes and a synthetic caller. No port is published to the host.

This proves the shipped image boundary for the standalone http-proxy-v1
profile. It does not prove CloudFront, AWS, or hosted deployment behavior.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib
import uuid
from typing import Iterable, NoReturn
from urllib.parse import urlunsplit


REPO_ROOT = Path(__file__).resolve().parents[2]
PREPARE = REPO_ROOT / "deploy/aws/prepare.py"
HTTP_PROFILE = "http-proxy-v1"
SERVICE_HEADER = "X-Service-ID"
EXIT_HEADER = "X-Exit-Node-ID"
GROUP_HEADER = "X-Exit-Node-Group-ID"
CONSUMER_PORT = 8443
DEVICE_PORT = 9443
REDIS_PORT = 6379
UID = 65532
GID = 65532
IMAGE_DIGEST = re.compile(r"^.+@sha256:[0-9a-f]{64}$")
SAFE_NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
LABEL_KEY = "agentuplink.http-proxy-gate"
REQUEST_TIMEOUT = 5.0
STARTUP_TIMEOUT = 45.0
CHECK_TIMEOUT = 30.0


class GateError(RuntimeError):
    """A bounded failure whose message contains no credentials or payloads."""


def _fail(message: str) -> NoReturn:
    raise GateError(message)


def validate_image_ref(value: str, *, option: str) -> str:
    if not isinstance(value, str) or not value or any(ch.isspace() for ch in value):
        _fail(f"{option} must be a non-empty image@sha256:digest reference")
    if not IMAGE_DIGEST.fullmatch(value):
        _fail(f"{option} must include a lowercase immutable @sha256 digest")
    if value.startswith("-") or "://" in value:
        _fail(f"{option} is not a Docker image reference")
    return value


def _validate_name(value: str, *, label: str) -> str:
    if not SAFE_NAME.fullmatch(value):
        _fail(f"{label} contains unsupported characters")
    return value


def _docker(
    arguments: list[str],
    *,
    capture: bool = False,
    check: bool = True,
    timeout: float = 120.0,
    payload: str | None = None,
) -> str:
    """Run Docker without echoing stderr, which may contain sensitive paths."""
    try:
        result = subprocess.run(
            ["docker", *arguments],
            stdin=subprocess.DEVNULL if payload is None else None,
            input=payload,
            stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
            timeout=timeout,
        )
    except FileNotFoundError as error:
        raise GateError("docker is required") from error
    except subprocess.TimeoutExpired as error:
        raise GateError(f"docker operation timed out: {arguments[0]}") from error
    except OSError as error:
        raise GateError(f"docker could not run {arguments[0]}") from error
    if check and result.returncode != 0:
        raise GateError(f"docker operation failed: {arguments[0]}")
    return result.stdout if capture and result.stdout else ""


def _volume(volume: str, destination: str, *, read_only: bool = True) -> list[str]:
    mode = ",readonly" if read_only else ""
    # An empty /data would otherwise inherit the Redis image's UID, even
    # after staging the volume for our unprivileged runtime user.
    return ["--mount", f"type=volume,src={volume},dst={destination},volume-nocopy{mode}"]


def _hardened() -> list[str]:
    return [
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges=true",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,nodev,mode=1777",
        "--user",
        f"{UID}:{GID}",
    ]


@dataclass(frozen=True)
class Images:
    relay: str
    exit_node: str
    redis: str
    fixture: str


@dataclass(frozen=True)
class ProxyIds:
    tenant: str
    user: str
    device_a: str
    device_b: str
    service: str
    group: str


@dataclass(frozen=True)
class HttpResponse:
    status: int
    label: str | None


@dataclass
class Resources:
    nonce: str
    network: str = ""
    volumes: dict[str, str] = field(default_factory=dict)
    containers: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        return f"{LABEL_KEY}={self.nonce}"

    def cleanup(self) -> None:
        # Exact generated names only. No ps, prune, broad label delete, or host
        # listener cleanup can affect an unrelated user's Docker resources.
        commands = [["rm", "--force", name] for name in reversed(self.containers)]
        commands.extend(["volume", "rm", volume] for volume in self.volumes.values())
        if self.network:
            commands.append(["network", "rm", self.network])
        failed = False
        for command in commands:
            try:
                _docker(command, timeout=30)
            except GateError:
                failed = True
        if failed:
            _fail(f"cleanup incomplete for synthetic Docker set {self.nonce}")


def _replace_line(text: str, pattern: str, replacement: str, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, flags=re.MULTILINE)
    if count != 1:
        _fail(f"generated bundle did not contain {label}")
    return updated


def _write(path: Path, data: str | bytes, mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    os.chmod(path, mode)


def _load_prepare():
    spec = importlib.util.spec_from_file_location("agent_uplink_http_gate_prepare", PREPARE)
    if spec is None or spec.loader is None:
        _fail("could not load offline AWS preparation helper")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _issue_leaf(
    prepare,
    *,
    key: Path,
    cert: Path,
    common_name: str,
    ca_cert: Path,
    ca_key: Path,
    scratch: Path,
    usage: str,
    san: str,
    algorithm: str,
) -> None:
    csr = scratch / f"{key.stem}-{uuid.uuid4().hex}.csr"
    prepare._issue_leaf(
        key,
        csr,
        cert,
        common_name,
        ca_cert,
        ca_key,
        scratch,
        usage,
        san,
        algorithm=algorithm,
    )
    csr.unlink(missing_ok=True)


def _ids_from_records(records: Path) -> tuple[str, str, str, str]:
    try:
        doc = tomllib.loads(records.read_text(encoding="utf-8"))
        return (
            str(doc["tenant"]["id"]),
            str(doc["user"]["id"]),
            str(doc["device"]["id"]),
            str(doc["service"]["id"]),
        )
    except (KeyError, OSError, TypeError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise GateError("synthetic catalog bundle is incomplete") from error


def _prepare_bundle(work: Path, *, nonce: str) -> ProxyIds:
    """Generate synthetic PKI/catalog material, without AWS or network access."""
    bundle = work / "bundle"
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-P",
                str(PREPARE),
                "--role",
                "client",
                "--output",
                str(bundle),
                "--cloudfront-hostname",
                "relay.test",
                "--upstream",
                "http://upstream-a.test:8080",
            ],
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GateError("offline synthetic bundle preparation failed") from error
    if result.returncode != 0:
        raise GateError("offline synthetic bundle preparation failed")

    tenant, user, device_a, service = _ids_from_records(bundle / "relay/records.toml")
    device_b = str(uuid.uuid4())
    group = str(uuid.uuid4())
    prepare = _load_prepare()
    private = bundle / "private-ca"
    relay_creds = bundle / "relay/credentials"
    device_creds = bundle / "device/credentials"
    scratch = work / "openssl-scratch"
    scratch.mkdir(mode=0o700)

    device_ca_key = private / "device-ca-key.pem"
    device_ca_cert = private / "device-ca.pem"
    if not device_ca_key.is_file() or not device_ca_cert.is_file():
        _fail("synthetic device CA was not generated")

    # Keep device and consumer trust separate on the direct ML-DSA profile.
    device_server_key = relay_creds / "device-server-key.pem"
    device_server_cert = relay_creds / "device-server.pem"
    _issue_leaf(
        prepare,
        key=device_server_key,
        cert=device_server_cert,
        common_name="relay",
        ca_cert=device_ca_cert,
        ca_key=device_ca_key,
        scratch=scratch,
        usage="server",
        san="DNS:relay",
        algorithm=prepare.ML_DSA_65,
    )
    _write(
        relay_creds / "device-server-chain.pem",
        device_server_cert.read_bytes() + device_ca_cert.read_bytes(),
    )
    _write(device_creds / "relay-server-ca.pem", device_ca_cert.read_bytes())

    consumer_ca_key = private / "consumer-ca-key.pem"
    consumer_ca_cert = private / "consumer-ca.pem"
    prepare._ca(
        consumer_ca_key,
        consumer_ca_cert,
        "Agent Uplink synthetic consumer CA",
        algorithm=prepare.ML_DSA_65,
    )
    consumer_server_key = relay_creds / "consumer-server-key.pem"
    consumer_server_cert = relay_creds / "consumer-server.pem"
    _issue_leaf(
        prepare,
        key=consumer_server_key,
        cert=consumer_server_cert,
        common_name="consumer",
        ca_cert=consumer_ca_cert,
        ca_key=consumer_ca_key,
        scratch=scratch,
        usage="server",
        san="DNS:localhost,DNS:relay,IP:127.0.0.1",
        algorithm=prepare.ML_DSA_65,
    )
    _write(
        relay_creds / "consumer-server-chain.pem",
        consumer_server_cert.read_bytes() + consumer_ca_cert.read_bytes(),
    )
    _write(bundle / "consumer-ca.pem", consumer_ca_cert.read_bytes())

    # Prepare the second independently enrolled device and fixed upstream.
    device_b_root = bundle / "device-b"
    device_b_creds = device_b_root / "credentials"
    device_b_creds.mkdir(mode=0o700, parents=True)
    client_a = (bundle / "device/client.toml").read_text(encoding="utf-8")
    client_b = _replace_line(
        client_a,
        r'^device_id = "[^"]+"$',
        f'device_id = "{device_b}"',
        "device B ID",
    )
    client_b = _replace_line(
        client_b,
        r'^upstream = "[^"]+"$',
        'upstream = "http://upstream-b:8080"',
        "device B upstream",
    )
    _write(device_b_root / "client.toml", client_b)

    device_b_key = device_b_creds / "device-key.pem"
    device_b_cert = device_b_creds / "device-cert.pem"
    _issue_leaf(
        prepare,
        key=device_b_key,
        cert=device_b_cert,
        common_name=f"device/{device_b}",
        ca_cert=device_ca_cert,
        ca_key=device_ca_key,
        scratch=scratch,
        usage="client",
        san=f"URI:urn:agent-tunnel:device:{device_b}",
        algorithm=prepare.ML_DSA_65,
    )
    _write(
        device_b_creds / "device-cert-chain.pem",
        device_b_cert.read_bytes() + device_ca_cert.read_bytes(),
    )
    _write(device_b_creds / "device-ca.pem", device_ca_cert.read_bytes())
    shutil.copyfile(device_b_cert, relay_creds / "device-b-cert.pem")
    os.chmod(relay_creds / "device-b-cert.pem", 0o644)

    def rewrite_client(path: Path, root: str, upstream: str, label: str) -> None:
        text = path.read_text(encoding="utf-8")
        text = _replace_line(
            text,
            r'^relay_url = "[^"]+"$',
            'relay_url = "wss://relay:9443/v1/tunnel/control"',
            f"{label} relay URL",
        )
        text = _replace_line(
            text,
            r'^client_certificate = "[^"]+"$',
            f'client_certificate = "/etc/agentuplink/{root}/credentials/device-cert-chain.pem"',
            f"{label} certificate path",
        )
        text = _replace_line(
            text,
            r'^client_key = "[^"]+"$',
            f'client_key = "/etc/agentuplink/{root}/credentials/device-key.pem"',
            f"{label} key path",
        )
        text = _replace_line(
            text,
            r'^server_ca = "[^"]+"$',
            f'server_ca = "/etc/agentuplink/{root}/credentials/relay-server-ca.pem"',
            f"{label} server CA path",
        )
        text = _replace_line(
            text,
            r'^upstream = "[^"]+"$',
            f'upstream = "{upstream}"',
            f"{label} upstream",
        )
        text = text.rstrip() + '\n\n[supervisor]\nipc_path = "/run/agentuplink/supervisor.sock"\n'
        _write(path, text)

    # Client A's generated paths are relative to the source bundle.
    rewrite_client(bundle / "device/client.toml", "device", "http://upstream-a:8080", "device A")
    rewrite_client(device_b_root / "client.toml", "device-b", "http://upstream-b:8080", "device B")
    _write(device_creds / "relay-server-ca.pem", device_ca_cert.read_bytes())
    _write(device_b_creds / "relay-server-ca.pem", device_ca_cert.read_bytes())

    # Issue Redis names for the private Docker network and retain client mTLS.
    redis_dir = bundle / "relay/redis"
    redis_dir.mkdir(mode=0o700)
    prepare._prepare_redis_identity(redis_dir, private, scratch)
    redis_ca_key = private / "redis-ca-key.pem"
    redis_ca_cert = private / "redis-ca.pem"
    # Only the Docker DNS name differs from the loopback server identity.
    _issue_leaf(
        prepare,
        key=redis_dir / "redis-server-key.pem",
        cert=redis_dir / "redis-server-cert.pem",
        common_name="redis",
        ca_cert=redis_ca_cert,
        ca_key=redis_ca_key,
        scratch=scratch,
        usage="server",
        san="DNS:redis",
        algorithm=prepare.ML_DSA_65,
    )
    _write(redis_dir / "redis.cnf", """openssl_conf = app_conf
config_diagnostics = 1
[app_conf]
ssl_conf = tls
[tls]
system_default = private_redis
[private_redis]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
SignatureAlgorithms = mldsa65
""")
    # Redis protected mode also requires a password for a non-loopback
    # client. Only the relay needs the random credential. Redis accepts
    # the SHA-256 verifier directly in the ACL for this disposable server.
    password = secrets.token_hex(32)
    verifier = hashlib.sha256(password.encode("ascii")).hexdigest()
    endpoint = urlunsplit(("rediss", f"default:{password}@redis:{REDIS_PORT}", "/0", "", ""))
    _issue_leaf(prepare, key=redis_dir / "ping-key.pem", cert=redis_dir / "ping-cert.pem",
                common_name="ping", ca_cert=redis_ca_cert, ca_key=redis_ca_key,
                scratch=scratch, usage="client", san="URI:urn:agent-tunnel:redis-ping",
                algorithm=prepare.ML_DSA_65)
    _write(
        redis_dir / "redis.conf",
        f"""bind 0.0.0.0
protected-mode yes
user default reset on #{verifier} ~* &* +@all
port 0
tls-port 6379
tls-cert-file /etc/agentuplink/relay/redis/redis-server-cert.pem
tls-key-file /etc/agentuplink/relay/redis/redis-server-key.pem
tls-ca-cert-file /etc/agentuplink/relay/redis/redis-ca.pem
tls-auth-clients yes
tls-protocols TLSv1.3
appendonly yes
appendfsync always
no-appendfsync-on-rewrite no
aof-load-truncated no
maxmemory-policy noeviction
dir /data
""", mode=0o600,
    )

    _write(
        bundle / "relay/relay.toml",
        f'''consumer_bind = "0.0.0.0:{CONSUMER_PORT}"
device_bind = "0.0.0.0:{DEVICE_PORT}"
oidc_issuer = "{prepare.OIDC_ISSUER}"
oidc_audience = ["{prepare.OIDC_AUDIENCE}"]
oidc_jwks_path = "/etc/agentuplink/relay/credentials/oidc-jwks.json"
redis_url = {json.dumps(endpoint)}
redis_namespace = "agent-uplink-http-gate-{nonce}"
redis_restart_continuity_seconds = 1
node_id = "relay-http-proxy-gate"
deployment_incarnation = "http-gate-{nonce}"
redis_tls_root_ca_path = "/etc/agentuplink/relay/redis/redis-ca.pem"
redis_tls_client_cert_path = "/etc/agentuplink/relay/redis/redis-client-cert.pem"
redis_tls_client_key_path = "/etc/agentuplink/relay/redis/redis-client-key.pem"
device_tls_cert_chain = "/etc/agentuplink/relay/credentials/device-server-chain.pem"
device_tls_private_key = "/etc/agentuplink/relay/credentials/device-server-key.pem"
device_tls_client_ca = "/etc/agentuplink/relay/credentials/device-ca.pem"
consumer_tls_cert_chain = "/etc/agentuplink/relay/credentials/consumer-server-chain.pem"
consumer_tls_private_key = "/etc/agentuplink/relay/credentials/consumer-server-key.pem"

[http_forward]
profiles = ["{HTTP_PROFILE}"]
''', mode=0o600,
    )

    records = bundle / "relay/records.toml"
    text = records.read_text(encoding="utf-8")
    marker = f'http_forward_profile = "{HTTP_PROFILE}"\n'
    if text.count(marker) != 1:
        _fail("generated catalog has no single HTTP proxy service")
    _write(records, text.replace(marker, marker + f'exit_node_group_id = "{group}"\n', 1))
    _write(
        bundle / "relay/add-device-b.toml",
        f'''[device]
tenant = "{tenant}"
owner = "{user}"
id = "{device_b}"
display_name = "Synthetic exit B"
certificate = "credentials/device-b-cert.pem"
''',
    )
    _write(
        bundle / "relay/add-service-b.toml",
        f'''[service]
tenant = "{tenant}"
device = "{device_b}"
id = "{service}"
type = "http-forward"
display_name = "Synthetic HTTP group member B"
operations = ["http:invoke"]
http_forward_profile = "{HTTP_PROFILE}"
exit_node_group_id = "{group}"
''',
    )
    _write(
        bundle / "relay/set-grant-b.toml",
        f'''[grant]
tenant = "{tenant}"
user = "{user}"
device = "{device_b}"
service = "{service}"
operations = ["http:invoke"]
''',
    )
    return ProxyIds(tenant, user, device_a, device_b, service, group)


def _stage_payload(bundle: Path) -> str:
    # Each service receives a separate read-only volume. No issuer keys,
    # bearer tokens or other roles' private keys enter the runtime mounts.
    # Start Redis with an empty, private volume owned by the runtime UID.
    files: dict[str, dict[str, str]] = {"redis-data": {}}
    for role in ("device", "device-b", "relay", "redis"):
        paths = {}
        if role.startswith("device"):
            names = [f"{role}/client.toml", *(f"{role}/credentials/{name}.pem" for name in
                     ("device-key", "device-cert-chain", "relay-server-ca"))]
        elif role == "redis":
            names = [f"relay/redis/{name}" for name in (
                "redis.conf", "redis.cnf", "redis-ca.pem", "redis-server-cert.pem",
                "redis-server-key.pem", "ping-key.pem", "ping-cert.pem",
            )]
        else:
            names = [f"relay/{p.name}" for p in (bundle / "relay").glob("*.toml")]
            names += [f"relay/credentials/{name}" for name in (
                "device-ca.pem", "device-cert.pem", "device-b-cert.pem", "oidc-jwks.json",
                "consumer-server-chain.pem", "consumer-server-key.pem",
                "device-server-chain.pem", "device-server-key.pem",
            )]
            names += [f"relay/redis/{name}.pem" for name in ("redis-ca", "redis-client-key", "redis-client-cert")]
        for name in names:
            paths[name] = (bundle / name).read_text(encoding="utf-8")
        files[role] = paths
    return json.dumps(files)


STAGE_SCRIPT = r'''
import json, os, sys
from pathlib import Path

os.umask(0o077)
for role, documents in json.load(sys.stdin).items():
    root = Path("/dest") / role
    for name, data in documents.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        os.chmod(path, 0o600)
    for path in [*reversed(list(root.rglob("*"))), root]:
        if path.is_dir():
            os.chmod(path, 0o700)
        os.chown(path, 65532, 65532)
'''


UPSTREAM_SCRIPT = r'''
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

label = sys.argv[1]

class Handler(BaseHTTPRequestHandler):
    def _reply(self):
        payload = json.dumps({"label": label, "path": self.path}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()

    def log_message(self, *_args):
        pass

ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
'''


def _create_resources(resources: Resources, *, images: Images, bundle: Path) -> None:
    name = _validate_name(f"agent-uplink-http-{resources.nonce}", label="network")
    _docker(["network", "create", "--internal", "--label", resources.label, name])
    resources.network = name
    mounts = []
    for role in ("device", "device-b", "relay", "redis", "redis-data"):
        volume = _validate_name(f"agent-uplink-http-{role}-{resources.nonce}", label="volume")
        _docker(["volume", "create", "--label", resources.label, volume], capture=True)
        resources.volumes[role] = volume
        mounts.extend(_volume(volume, f"/dest/{role}", read_only=False))

    # The staging helper is the only process with CAP_CHOWN, and it receives
    # only synthetic material. Runtime containers drop all capabilities.
    stage = f"agent-uplink-http-stage-{resources.nonce}"
    args = [
        "run",
        "--rm",
        "--pull=never",
        "--name",
        stage,
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--cap-add=CHOWN",
        "--security-opt=no-new-privileges=true",
        "--user",
        "0:0",
        "--interactive",
        *mounts,
        images.fixture,
        "python3",
        "-c",
        STAGE_SCRIPT,
    ]
    _docker(args, timeout=120, payload=_stage_payload(bundle))


def _run_once(resources: Resources, image: str, command: list[str]) -> None:
    args = ["run", "--rm", *_hardened(), "--network", resources.network]
    args.extend(_volume(resources.volumes["relay"], "/etc/agentuplink"))
    args.extend(["--label", resources.label, image, *command])
    _docker(args)


def _start(
    resources: Resources,
    name: str,
    image: str,
    command: list[str],
    *,
    role: str | None = None,
    aliases: Iterable[str] = (),
    tmpfs_run: bool = False,
) -> None:
    _validate_name(name, label="container")
    args = [
        "run",
        "--detach",
        *_hardened(),
        "--name",
        name,
        "--label",
        resources.label,
        "--network",
        resources.network,
    ]
    for alias in aliases:
        args.extend(["--network-alias", alias])
    if tmpfs_run:
        args.extend(
            [
                "--tmpfs",
                "/run/agentuplink:rw,noexec,nosuid,nodev,mode=700,uid=65532,gid=65532",
            ]
        )
    if role:
        args.extend(_volume(resources.volumes[role], "/etc/agentuplink"))
    if role == "redis":
        args.extend(_volume(resources.volumes["redis-data"], "/data", read_only=False))
        args.extend(["--env", "OPENSSL_CONF=/etc/agentuplink/relay/redis/redis.cnf"])
    args.extend([image, *command])
    output = _docker(args, capture=True)
    if not output.strip():
        _fail(f"docker did not return a container ID for {name}")
    resources.containers.append(name)


def _start_fixture(resources: Resources, images: Images, label: str) -> None:
    _start(
        resources,
        f"agent-uplink-http-upstream-{label}-{resources.nonce}",
        images.fixture,
        ["python3", "-u", "-c", UPSTREAM_SCRIPT, f"upstream-{label}"],
        aliases=(f"upstream-{label}",),
    )


def _wait_for(predicate, *, timeout: float, message: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except GateError:
            pass
        time.sleep(0.2)
    _fail(message)


def _redis_ready(resources: Resources) -> bool:
    name = f"agent-uplink-http-redis-{resources.nonce}"
    output = _docker(
        [
            "exec",
            name,
            "redis-cli",
            "--tls",
            "--cacert",
            "/etc/agentuplink/relay/redis/redis-ca.pem",
            "--cert",
            "/etc/agentuplink/relay/redis/ping-cert.pem",
            "--key",
            "/etc/agentuplink/relay/redis/ping-key.pem",
            "-h",
            "redis",
            "-p",
            str(REDIS_PORT),
            "PING",
        ],
        capture=True,
        check=False,
        timeout=5,
    )
    # This isolated probe has a TLS identity but no password. The relay
    # must then pass both checks during real catalog provisioning.
    return output.strip() == "NOAUTH Authentication required."


# The consumer probe runs in its own container on the internal network.
# Only the TLS root and the synthetic bearer arrive over stdin. Never write
# request or response data to a container log, or expose a host listener.
CALLER_SCRIPT = r'''
import json, os, sys
from pathlib import Path
os.umask(0o077)
Path("/tmp/consumer.cnf").write_text("""openssl_conf = app_conf
config_diagnostics = 1
[app_conf]
ssl_conf = tls
[tls]
system_default = consumer
[consumer]
MinProtocol = TLSv1.3
Groups = X25519MLKEM768
SignatureAlgorithms = mldsa65
""")
os.environ["OPENSSL_CONF"] = "/tmp/consumer.cnf"
import http.client, ssl
request = json.load(sys.stdin)
ctx = ssl.create_default_context(cadata=request["ca"])
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
conn = http.client.HTTPSConnection("relay", request["port"], context=ctx, timeout=5)
try:
    conn.request("GET", "/status?docker_gate=1", headers=request["headers"])
    response = conn.getresponse()
    body = response.read(65537)
    if len(body) > 65536:
        sys.exit(2)
    label = json.loads(body).get("label") if response.status == 200 else None
    print(json.dumps({"status": response.status, "label": label if label in ("upstream-a", "upstream-b") else None}))
finally:
    conn.close()
'''


def _request(
    caller: str,
    ca: Path,
    *,
    token: bytes | None,
    service: str,
    selector_header: str,
    selector: str,
) -> HttpResponse:
    headers = {SERVICE_HEADER: service, selector_header: selector}
    if token is not None:
        headers["Authorization"] = "Bearer " + token.decode("ascii")
    reply = _docker(
        ["exec", "--interactive", caller, "python3", "-IB", "-c", CALLER_SCRIPT],
        capture=True,
        timeout=REQUEST_TIMEOUT + 5,
        payload=json.dumps({"headers": headers, "ca": ca.read_text(), "port": CONSUMER_PORT}),
    )
    try:
        result = json.loads(reply)
        return HttpResponse(int(result["status"]), result["label"])
    except (KeyError, TypeError, ValueError) as error:
        raise GateError("consumer returned no valid status") from error


def _label(response: HttpResponse) -> str | None:
    return response.label if response.status == 200 else None


def _mint_token(bundle: Path) -> bytes:
    try:
        result = subprocess.run(
            [
                sys.executable,
                "-B",
                "-P",
                str(PREPARE),
                "token",
                "--bundle",
                str(bundle),
                "--ttl",
                "300",
            ],
            cwd=REPO_ROOT,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise GateError("could not mint synthetic caller token") from error
    token = result.stdout.strip()
    if result.returncode != 0 or not re.fullmatch(rb"[A-Za-z0-9_.-]{1,16384}", token):
        raise GateError("synthetic caller token was invalid")
    return token


def _inspect_image(ref: str, component: str) -> None:
    expected = {
        "relay": "/usr/local/bin/tunnel-relay",
        "exit-node": "/usr/local/bin/tunnel-exit-node",
    }[component]
    raw = _docker(["image", "inspect", "--format", "{{json .Config}}", ref], capture=True)
    try:
        config = json.loads(raw)
    except (TypeError, json.JSONDecodeError) as error:
        raise GateError(f"{component} image metadata is unreadable") from error
    if config.get("User") not in (f"{UID}:{GID}", str(UID)):
        _fail(f"{component} image is not configured for shipped non-root UID")
    if config.get("Entrypoint") != [expected]:
        _fail(f"{component} image entrypoint is not the shipped binary")


def _start_stack(resources: Resources, *, images: Images, consumer_ca: Path, ids: ProxyIds) -> str:
    _start_fixture(resources, images, "a")
    _start_fixture(resources, images, "b")

    redis_name = f"agent-uplink-http-redis-{resources.nonce}"
    _start(
        resources,
        redis_name,
        images.redis,
        ["redis-server", "/etc/agentuplink/relay/redis/redis.conf"],
        role="redis",
        aliases=("redis",),
    )
    _wait_for(
        lambda: _redis_ready(resources),
        timeout=STARTUP_TIMEOUT,
        message="disposable Redis did not become ready",
    )

    commands = [
        ["check-serve-config", "--config", "/etc/agentuplink/relay/relay.toml"],
        ["activate-first-incarnation", "--config", "/etc/agentuplink/relay/relay.toml"],
        [
            "provision-catalog",
            "--config",
            "/etc/agentuplink/relay/relay.toml",
            "--records",
            "/etc/agentuplink/relay/records.toml",
        ],
        [
            "add-device",
            "--config",
            "/etc/agentuplink/relay/relay.toml",
            "--records",
            "/etc/agentuplink/relay/add-device-b.toml",
        ],
        [
            "add-service",
            "--config",
            "/etc/agentuplink/relay/relay.toml",
            "--records",
            "/etc/agentuplink/relay/add-service-b.toml",
        ],
        [
            "set-grant",
            "--config",
            "/etc/agentuplink/relay/relay.toml",
            "--records",
            "/etc/agentuplink/relay/set-grant-b.toml",
        ],
    ]
    for command in commands:
        _run_once(resources, images.relay, command)

    relay_name = f"agent-uplink-http-relay-{resources.nonce}"
    _start(
        resources,
        relay_name,
        images.relay,
        ["serve", "--config", "/etc/agentuplink/relay/relay.toml"],
        role="relay",
        aliases=("relay",),
    )
    caller = f"agent-uplink-http-caller-{resources.nonce}"
    _start(resources, caller, images.fixture, ["python3", "-IB", "-c", "import time; time.sleep(300)"])
    _wait_for(
        lambda: _request(caller, consumer_ca, token=None, service=ids.service,
                         selector_header=GROUP_HEADER, selector=ids.group).status == 401,
        timeout=STARTUP_TIMEOUT,
        message="relay consumer HTTPS listener did not become ready",
    )
    for suffix, path in (
        ("a", "/etc/agentuplink/device/client.toml"),
        ("b", "/etc/agentuplink/device-b/client.toml"),
    ):
        _start(
            resources,
            f"agent-uplink-http-exit-{suffix}-{resources.nonce}",
            images.exit_node,
            ["connect", "--config", path],
            role="device" if suffix == "a" else "device-b",
            tmpfs_run=True,
        )
    return caller


def _exercise(caller: str, ca: Path, token: bytes, ids: ProxyIds) -> None:
    for device, expected in (
        (ids.device_a, "upstream-a"),
        (ids.device_b, "upstream-b"),
    ):
        if _label(
            _request(
                caller,
                ca,
                token=token,
                service=ids.service,
                selector_header=EXIT_HEADER,
                selector=device,
            )
        ) != expected:
            _fail("direct routing did not reach the selected fixed upstream")

    labels: list[str] = []
    for _ in range(12):
        value = _label(
            _request(
                caller,
                ca,
                token=token,
                service=ids.service,
                selector_header=GROUP_HEADER,
                selector=ids.group,
            )
        )
        if value is None:
            _fail("authenticated group request was not successful")
        labels.append(value)
    if set(labels) != {"upstream-a", "upstream-b"}:
        _fail("active HTTP proxy group did not reach both exit nodes")

    missing = _request(
        caller,
        ca,
        token=None,
        service=ids.service,
        selector_header=GROUP_HEADER,
        selector=ids.group,
    )
    if missing.status != 401 or _label(missing) is not None:
        _fail("HTTP proxy accepted a request without caller authentication")

    wrong = _request(
        caller,
        ca,
        token=token,
        service=ids.service,
        selector_header=GROUP_HEADER,
        selector=str(uuid.uuid4()),
    )
    if wrong.status not in {403, 404} or _label(wrong) is not None:
        _fail("HTTP proxy accepted an unknown exit-node group")


def _exercise_recovery(
    resources: Resources, images: Images, caller: str, ca: Path, token: bytes, ids: ProxyIds,
) -> None:
    """Remove one exit and prove revocation survives separate relay and Redis restarts."""
    first, second, relay, redis = (
        f"agent-uplink-http-{component}-{resources.nonce}" for component in ("exit-a", "exit-b", "relay", "redis")
    )
    if not {first, second, relay, redis}.issubset(resources.containers):
        _fail("unexpected recovery fixture inventory")

    def get(header: str, selector: str) -> HttpResponse:
        return _request(caller, ca, token=token, service=ids.service, selector_header=header, selector=selector)

    def only(expected: str) -> None:
        for _ in range(4):
            if _label(get(GROUP_HEADER, ids.group)) != expected:
                _fail("group selected an unavailable or ungranted member")

    def authorized_first() -> bool:
        return _label(get(EXIT_HEADER, ids.device_a)) == "upstream-a"

    def revoked_second() -> None:
        if get(EXIT_HEADER, ids.device_b).status not in {403, 404}:
            _fail("revoked grant did not produce an authorization refusal")

    _docker(["stop", "--time", "12", first])
    _wait_for(lambda: get(EXIT_HEADER, ids.device_a).status == 503,
              timeout=CHECK_TIMEOUT, message="stopped member did not go offline")
    only("upstream-b")
    _docker(["start", first])
    _wait_for(authorized_first, timeout=CHECK_TIMEOUT, message="first exit did not return")

    _run_once(resources, images.relay, [
        "revoke-grant", "--config", "/etc/agentuplink/relay/relay.toml",
        "--tenant", ids.tenant, "--user", ids.user, "--device", ids.device_b, "--service", ids.service,
    ])
    revoked_second()
    only("upstream-a")
    _docker(["stop", "--time", "12", first, second])
    _docker(["restart", "--time", "12", relay])
    _wait_for(lambda: get(GROUP_HEADER, ids.group).status == 503, timeout=CHECK_TIMEOUT,
              message="relay did not resume with an offline group")
    _docker(["start", first, second])
    _wait_for(authorized_first, timeout=CHECK_TIMEOUT, message="relay did not recover direct traffic")
    revoked_second()
    only("upstream-a")

    # Leave the relay running. A fresh Redis process must have the last
    # continuity witness and durable catalog before authorization can resume.
    _docker(["restart", "--time", "12", redis])
    _wait_for(lambda: _redis_ready(resources), timeout=CHECK_TIMEOUT, message="TLS Redis did not resume")
    _wait_for(authorized_first, timeout=CHECK_TIMEOUT, message="relay did not recover after Redis restart")
    revoked_second()
    only("upstream-a")


def run_gate(images: Images) -> None:
    nonce = uuid.uuid4().hex[:16]
    resources = Resources(nonce)
    work = Path(tempfile.mkdtemp(prefix="agentuplink-http-proxy-", dir="/tmp"))
    os.chmod(work, 0o700)
    try:
        _inspect_image(images.relay, "relay")
        _inspect_image(images.exit_node, "exit-node")
        _docker(["image", "inspect", images.redis])
        _docker(["image", "inspect", images.fixture])
        ids = _prepare_bundle(work, nonce=nonce)
        bundle = work / "bundle"
        _create_resources(resources, images=images, bundle=bundle)
        consumer_ca = bundle / "consumer-ca.pem"
        caller = _start_stack(resources, images=images, consumer_ca=consumer_ca, ids=ids)

        token = _mint_token(bundle)

        def both_direct() -> bool:
            return all(
                _label(
                    _request(
                        caller,
                        consumer_ca,
                        token=token,
                        service=ids.service,
                        selector_header=EXIT_HEADER,
                        selector=device,
                    )
                )
                == expected
                for device, expected in (
                    (ids.device_a, "upstream-a"),
                    (ids.device_b, "upstream-b"),
                )
            )

        _wait_for(
            both_direct,
            timeout=CHECK_TIMEOUT,
            message="both shipped exit images did not become ready",
        )
        _exercise(caller, consumer_ca, token, ids)
        _exercise_recovery(resources, images, caller, consumer_ca, token, ids)
    finally:
        try:
            resources.cleanup()
        finally:
            shutil.rmtree(work)
    print(
        "HTTP proxy image gate passed: "
        "immutable_images=true redis_tls=true direct_a=true direct_b=true "
        "group_both_members=true authenticated=true unauthorized_refused=true "
        "offline_failover=true revocation_after_restart=true redis_restart=true "
        "no_published_ports=true cloudfront=false"
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="verify shipped Linux images through the standalone HTTP proxy"
    )
    parser.add_argument("--relay-image", required=True, help="relay image@sha256:digest")
    parser.add_argument("--exit-image", required=True, help="exit-node image@sha256:digest")
    parser.add_argument("--redis-image", required=True, help="local Redis image@sha256:digest")
    parser.add_argument(
        "--fixture-image",
        required=True,
        help="local Python fixture image@sha256:digest",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    try:
        images = Images(
            validate_image_ref(args.relay_image, option="--relay-image"),
            validate_image_ref(args.exit_image, option="--exit-image"),
            validate_image_ref(args.redis_image, option="--redis-image"),
            validate_image_ref(args.fixture_image, option="--fixture-image"),
        )
        run_gate(images)
        return 0
    except GateError as error:
        print(f"verify-http-proxy.py: {error}", file=sys.stderr)
        return 2
    except (OSError, ValueError):
        print("verify-http-proxy.py: failed to process synthetic fixture files", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("verify-http-proxy.py: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
