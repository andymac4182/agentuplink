#!/usr/bin/env python3
"""Run the disposable local active-active HTTP proxy demo.

The demo is deliberately self-contained.  It generates a full synthetic
bundle with ``prepare.py``, replaces the CloudFront listener with direct
loopback TLS, starts a temporary Redis server and two independent clients,
then exercises the proxy through the real relay and catalog.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import uuid

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))

import prepare  # noqa: E402
from status import Service, Status  # noqa: E402


REPO_ROOT = Path(__file__).resolve().parents[2]
PREPARE = Path(__file__).with_name("prepare.py").resolve()
RELAY_BINARY = REPO_ROOT / "target/debug/tunnel-relay"
CLIENT_BINARY = REPO_ROOT / "target/debug/tunnel-exit-node"
HTTP_METHOD = "http-proxy-v1"
EXIT_NODE_GROUP_HEADER = "X-Exit-Node-Group-ID"
EXIT_NODE_ID_HEADER = "X-Exit-Node-ID"
SERVICE_ID_HEADER = "X-Service-ID"


class DemoError(RuntimeError):
    """A safe, user-facing local demo failure."""


def _fail(message: str) -> None:
    raise DemoError(message)


def _replace_once(text: str, pattern: str, replacement: str, *, label: str) -> str:
    updated, count = re.subn(pattern, replacement, text, count=1, flags=re.MULTILINE)
    if count != 1:
        _fail(f"could not update generated {label}")
    return updated


def _free_port(used: set[int]) -> int:
    for _ in range(20):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        if port not in used:
            used.add(port)
            return port
    _fail("could not allocate isolated loopback ports")


def _reserve_device_port(port: int, used: set[int]) -> None:
    if type(port) is not int or not 1024 <= port <= 65535 or port in used:
        _fail("requested device port is unavailable")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            # The previous trial may have a connection in TIME_WAIT.
            tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp.bind(("127.0.0.1", port))
            tcp.listen(1)
            udp.bind(("127.0.0.1", port))
    except OSError:
        _fail("requested device port is unavailable")
    used.add(port)


def _spawn(name: str, args: list[str], *, cwd: Path, extra_env: dict[str, str] | None = None) -> "Child":
    environment = os.environ.copy()
    if extra_env:
        environment.update(extra_env)
    environment.setdefault("RUST_LOG", "warn")
    try:
        process = subprocess.Popen(
            args,
            cwd=cwd,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, ValueError) as error:
        raise DemoError(f"could not start {name}") from error
    return Child(name, process)


@dataclass
class Child:
    name: str
    process: subprocess.Popen[bytes]

    def stop(self) -> None:
        if self.process.poll() is not None:
            return
        try:
            os.killpg(self.process.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        try:
            self.process.wait(timeout=5)
            return
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(self.process.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        try:
            self.process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


class StatusFixture:
    """A loopback Status service with an isolated label."""

    def __init__(self, port: int, label: str) -> None:
        try:
            self.server = Service(("127.0.0.1", port), Status)
        except OSError as error:
            raise DemoError(f"could not bind status service {label}") from error
        self.server.label = label
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            name=f"status-{label}",
            daemon=True,
        )
        self.thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


@dataclass(frozen=True)
class Layout:
    root: Path
    consumer_port: int
    device_port: int
    redis_port: int
    status_a_port: int
    status_b_port: int
    relay_ca: Path
    service_id: str
    client_a_id: str
    client_b_id: str
    group_id: str
    consumer_ca: Path
    client_a_config: Path
    client_b_config: Path
    records: Path
    add_device: Path
    add_service: Path
    set_grant: Path
    relay_binary: Path = RELAY_BINARY
    client_binary: Path = CLIENT_BINARY


def _write_server_tls(root: Path, scratch: Path, *,
                      consumer_algorithm: str = prepare.CLASSICAL_P256) -> tuple[Path, Path]:
    """Use independent credentials for the direct tunnel and HTTPS caller."""
    private = root / "private-ca"
    relay_credentials = root / "relay/credentials"
    device_ca_key = private / "local-device-ca-key.pem"
    device_ca_certificate = private / "local-device-ca.pem"
    consumer_ca_key = private / "local-consumer-ca-key.pem"
    consumer_ca_certificate = private / "local-consumer-ca.pem"
    # The device listener is a direct endpoint: use the same ML-DSA-65
    # profile as direct exit-node credentials and keep its trust root separate.
    prepare._ca(
        device_ca_key,
        device_ca_certificate,
        "Agent Uplink local device CA",
        algorithm=prepare.ML_DSA_65,
    )
    # The interactive demo uses a browser-compatible leaf. The local load
    # fixture also tests ML-DSA on the consumer listener.
    prepare._ca(
        consumer_ca_key,
        consumer_ca_certificate,
        "Agent Uplink local consumer CA",
        algorithm=consumer_algorithm,
    )
    for name, ca_certificate, ca_key, algorithm in (
        (
            "device-server",
            device_ca_certificate,
            device_ca_key,
            prepare.ML_DSA_65,
        ),
        (
            "consumer-server",
            consumer_ca_certificate,
            consumer_ca_key,
            consumer_algorithm,
        ),
    ):
        key = relay_credentials / f"{name}-key.pem"
        csr = scratch / f"{name}.csr"
        certificate = scratch / f"{name}.pem"
        prepare._issue_leaf(
            key,
            csr,
            certificate,
            "127.0.0.1",
            ca_certificate,
            ca_key,
            scratch,
            "server",
            "IP:127.0.0.1",
            algorithm=algorithm,
        )
        prepare._write(
            relay_credentials / f"{name}-chain.pem",
            certificate.read_bytes() + ca_certificate.read_bytes(),
        )
    return device_ca_certificate, consumer_ca_certificate


def _rewrite_relay_config(
    root: Path,
    *,
    consumer_port: int,
    device_port: int,
    redis_port: int,
) -> None:
    path = root / "relay/relay.toml"
    text = path.read_text(encoding="utf-8")
    text = _replace_once(
        text,
        r'^consumer_bind = "[^"]+"$',
        f'consumer_bind = "127.0.0.1:{consumer_port}"',
        label="consumer bind",
    )
    text = _replace_once(
        text,
        r'^device_bind = "[^"]+"$',
        f'device_bind = "127.0.0.1:{device_port}"',
        label="device bind",
    )
    text = _replace_once(
        text,
        r'^redis_url = "rediss://127\.0\.0\.1:[0-9]+/0"$',
        f'redis_url = "rediss://127.0.0.1:{redis_port}/0"',
        label="Redis URL",
    )
    replacements = {
        'relay/operator-supplied/device-server-fullchain.pem': "relay/credentials/device-server-chain.pem",
        'relay/operator-supplied/device-server-key.pem': "relay/credentials/device-server-key.pem",
        'relay/operator-supplied/consumer-server-fullchain.pem': "relay/credentials/consumer-server-chain.pem",
        'relay/operator-supplied/consumer-server-key.pem': "relay/credentials/consumer-server-key.pem",
    }
    for old, new in replacements.items():
        if text.count(old) != 1:
            _fail("could not update generated relay TLS paths")
        text = text.replace(old, new)
    marker = "\n[cloudfront]\n"
    if marker not in text:
        _fail("generated relay configuration did not contain the CloudFront table")
    text = text.split(marker, 1)[0].rstrip() + "\n"
    prepare._write(path, text)


def _rewrite_client_config(
    path: Path,
    *,
    device_id: str,
    device_port: int,
    upstream_port: int,
    relay_ca_name: str = "relay-server-ca.pem",
) -> None:
    text = path.read_text(encoding="utf-8")
    text = _replace_once(
        text,
        r'^device_id = "[^"]+"$',
        f'device_id = "{device_id}"',
        label="device ID",
    )
    text = _replace_once(
        text,
        r'^relay_url = "[^"]+"$',
        f'relay_url = "wss://127.0.0.1:{device_port}/v1/tunnel/control"',
        label="device relay URL",
    )
    text = _replace_once(
        text,
        r'^server_ca = "[^"]+"$',
        f'server_ca = "credentials/{relay_ca_name}"',
        label="device server CA",
    )
    text = _replace_once(
        text,
        r'^upstream = "[^"]+"$',
        f'upstream = "http://127.0.0.1:{upstream_port}"',
        label="fixed origin",
    )
    prepare._write(path, text)


def _prepare_direct_client(root: Path, config: Path, scratch: Path, bin_dir: Path) -> None:
    """Replace the staged CloudFront viewer credential with a direct one."""
    device = root / "device"
    credentials = device / "credentials"
    for name in (
        "device-key.pem",
        "device.csr",
        "device-cert.pem",
        "device-cert-chain.pem",
        "device-ca.pem",
    ):
        (credentials / name).unlink(missing_ok=True)

    ca_key = root / "private-ca/device-ca-key.pem"
    ca_certificate = root / "private-ca/device-ca.pem"
    prepare._ca(
        ca_key,
        ca_certificate,
        "Agent Uplink synthetic direct device CA",
        algorithm=prepare.ML_DSA_65,
    )
    csr = prepare._make_device_key(device, config, bin_dir)
    certificate = credentials / "device-cert.pem"
    prepare._sign(
        csr,
        ca_certificate,
        ca_key,
        certificate,
        prepare._extensions(
            "client",
            f"URI:urn:agent-tunnel:device:{tomllib.loads(config.read_text(encoding='utf-8'))['device_id']}",
            algorithm=prepare.ML_DSA_65,
        ),
        scratch,
    )
    prepare._write(
        credentials / "device-cert-chain.pem",
        certificate.read_bytes() + ca_certificate.read_bytes(),
    )
    csr.unlink(missing_ok=True)
    prepare._copy(ca_certificate, credentials / "device-ca.pem")
    prepare._copy(ca_certificate, root / "relay/credentials/device-ca.pem")
    prepare._copy(certificate, root / "relay/credentials/device-cert.pem")


def _prepare_second_client(
    root: Path,
    *,
    bin_dir: Path,
    client_a_config: Path,
    device_id: str,
    device_port: int,
    upstream_port: int,
    relay_ca: Path,
    scratch: Path,
) -> Path:
    device = root / "device-b"
    credentials = device / "credentials"
    prepare._mkdir(device)
    prepare._mkdir(credentials)
    config = device / "client.toml"
    prepare._write(config, client_a_config.read_text(encoding="utf-8"))
    _rewrite_client_config(
        config,
        device_id=device_id,
        device_port=device_port,
        upstream_port=upstream_port,
    )
    csr = prepare._make_device_key(device, config, bin_dir)
    device_ca_key = root / "private-ca/device-ca-key.pem"
    device_ca_certificate = root / "private-ca/device-ca.pem"
    certificate = credentials / "device-cert.pem"
    prepare._sign(
        csr,
        device_ca_certificate,
        device_ca_key,
        certificate,
        prepare._extensions(
            "client",
            f"URI:urn:agent-tunnel:device:{device_id}",
            algorithm=prepare.ML_DSA_65,
        ),
        scratch,
    )
    prepare._write(credentials / "device-cert-chain.pem", certificate.read_bytes() + device_ca_certificate.read_bytes())
    prepare._copy(device_ca_certificate, credentials / "device-ca.pem")
    prepare._copy(relay_ca, credentials / "relay-server-ca.pem")
    prepare._copy(certificate, root / "relay/credentials/device-b-cert.pem")
    return config


def _write_catalog_changes(
    root: Path,
    *,
    tenant_id: str,
    user_id: str,
    service_id: str,
    client_b_id: str,
    group_id: str,
) -> tuple[Path, Path, Path]:
    records = root / "relay/records.toml"
    text = records.read_text(encoding="utf-8")
    marker = 'http_forward_profile = "http-proxy-v1"\n'
    if text.count(marker) != 1:
        _fail("generated catalog did not contain one HTTP proxy service")
    text = text.replace(marker, marker + f'exit_node_group_id = "{group_id}"\n')
    prepare._write(records, text)

    add_device = root / "relay/add-device-b.toml"
    prepare._write(
        add_device,
        f'''[device]
tenant = "{tenant_id}"
owner = "{user_id}"
id = "{client_b_id}"
display_name = "Local demo B"
certificate = "credentials/device-b-cert.pem"
''',
    )
    add_service = root / "relay/add-service-b.toml"
    prepare._write(
        add_service,
        f'''[service]
tenant = "{tenant_id}"
device = "{client_b_id}"
id = "{service_id}"
type = "http-forward"
display_name = "Local demo B status"
operations = ["http:invoke"]
http_forward_profile = "{HTTP_METHOD}"
exit_node_group_id = "{group_id}"
''',
    )
    set_grant = root / "relay/set-grant-b.toml"
    prepare._write(
        set_grant,
        f'''[grant]
tenant = "{tenant_id}"
user = "{user_id}"
device = "{client_b_id}"
service = "{service_id}"
operations = ["http:invoke"]
''',
    )
    return add_device, add_service, set_grant


def _build_layout(root: Path, *, bin_dir: Path | None = None,
                  consumer_algorithm: str = prepare.CLASSICAL_P256,
                  device_port: int | None = None,
                  consumer_port: int | None = None) -> Layout:
    if os.name != "posix":
        _fail("the local demo requires a Mac or Unix process environment")
    relay = bin_dir / "tunnel-relay" if bin_dir else RELAY_BINARY
    client = bin_dir / "tunnel-exit-node" if bin_dir else CLIENT_BINARY
    for binary in (relay, client):
        if not binary.is_file() or not os.access(binary, os.X_OK):
            _fail(f"build {binary.name} before running the local demo")
    for executable in ("openssl", "redis-server", "curl"):
        if shutil.which(executable) is None:
            _fail(f"{executable} is required for the local demo")

    bundle = root / "bundle"
    try:
        prepare.prepare_bundle(str(bundle), bin_dir=client.parent)
    except prepare.PrepareError as error:
        raise DemoError("could not prepare the local demo bundle") from error
    records = tomllib.loads((bundle / "relay/records.toml").read_text(encoding="utf-8"))
    tenant_id = records["tenant"]["id"]
    user_id = records["user"]["id"]
    client_a_id = records["device"]["id"]
    service_id = records["service"]["id"]
    client_b_id = str(uuid.uuid4())
    group_id = str(uuid.uuid4())

    used: set[int] = set()
    if device_port is not None:
        _reserve_device_port(device_port, used)
    if consumer_port is None:
        consumer_port = _free_port(used)
    else:
        _reserve_device_port(consumer_port, used)
    if device_port is None:
        device_port = _free_port(used)
    redis_port = _free_port(used)
    status_a_port = _free_port(used)
    status_b_port = _free_port(used)
    with tempfile.TemporaryDirectory(dir=bundle / "private-ca") as temporary:
        scratch = Path(temporary)
        relay_ca, consumer_ca = _write_server_tls(
            bundle, scratch, consumer_algorithm=consumer_algorithm,
        )
        _rewrite_relay_config(
            bundle,
            consumer_port=consumer_port,
            device_port=device_port,
            redis_port=redis_port,
        )
        client_a_config = bundle / "device/client.toml"
        _rewrite_client_config(
            client_a_config,
            device_id=client_a_id,
            device_port=device_port,
            upstream_port=status_a_port,
        )
        _prepare_direct_client(bundle, client_a_config, scratch, client.parent)
        prepare._copy(relay_ca, bundle / "device/credentials/relay-server-ca.pem")
        client_b_config = _prepare_second_client(
            bundle,
            bin_dir=client.parent,
            client_a_config=client_a_config,
            device_id=client_b_id,
            device_port=device_port,
            upstream_port=status_b_port,
            relay_ca=relay_ca,
            scratch=scratch,
        )
        add_device, add_service, set_grant = _write_catalog_changes(
            bundle,
            tenant_id=tenant_id,
            user_id=user_id,
            service_id=service_id,
            client_b_id=client_b_id,
            group_id=group_id,
        )
    return Layout(
        root=bundle,
        relay_binary=relay,
        client_binary=client,
        consumer_port=consumer_port,
        device_port=device_port,
        redis_port=redis_port,
        status_a_port=status_a_port,
        status_b_port=status_b_port,
        relay_ca=relay_ca,
        consumer_ca=consumer_ca,
        service_id=service_id,
        client_a_id=client_a_id,
        client_b_id=client_b_id,
        group_id=group_id,
        client_a_config=client_a_config,
        client_b_config=client_b_config,
        records=bundle / "relay/records.toml",
        add_device=add_device,
        add_service=add_service,
        set_grant=set_grant,
    )


def _redis_ping(port: int, root: Path) -> bool:
    context = ssl.create_default_context(cafile=str(root / "relay/redis/redis-ca.pem"))
    try:
        context.load_cert_chain(
            str(root / "relay/redis/redis-client-cert.pem"),
            str(root / "relay/redis/redis-client-key.pem"),
        )
        with socket.create_connection(("127.0.0.1", port), timeout=0.5) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as tls:
                tls.sendall(b"*1\r\n$4\r\nPING\r\n")
                return tls.recv(32).startswith(b"+PONG")
    except (OSError, ssl.SSLError):
        return False


def _wait_for(predicate, *, timeout: float, message: str) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    _fail(message)


def fresh_token(bundle: Path, ttl: int = 120) -> bytes:
    """Create a short-lived demo token for a single test, only over pipes."""
    try:
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(PREPARE), "token", "--bundle", str(bundle), "--ttl", str(ttl)],
            cwd=REPO_ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise DemoError("could not mint the demo token") from error
    if result.returncode != 0 or not result.stdout.strip():
        _fail("could not mint the demo token")
    return result.stdout.strip()


class LocalDemo:
    def __init__(self, layout: Layout) -> None:
        self.layout = layout
        self.redis: Child | None = None
        self.relay: Child | None = None
        self.clients: dict[str, Child] = {}
        self.status: dict[str, StatusFixture] = {}

    def child_environment(self, role: str) -> dict[str, str]:
        """Per-process instrumentation for the disposable load fixture."""
        return {}

    def _relay_command(self, command: str, records: Path | None = None, *, dry_run: bool = False) -> None:
        args = [str(self.layout.relay_binary), command, "--config", "relay/relay.toml"]
        if records is not None:
            args.extend(["--records", str(records.relative_to(self.layout.root))])
        if dry_run:
            args.append("--dry-run")
        # Only fixed command names may reach logs. Arguments, paths and
        # subprocess output can contain private fixture configuration.
        known = {
            "check-serve-config", "activate-first-incarnation", "provision-catalog",
            "add-user", "add-device", "add-service", "set-grant",
        }
        stage = command if command in known else "an unknown step"
        if dry_run:
            stage += " (dry run)"
        failure = f"Local relay setup failed at {stage}"
        try:
            result = subprocess.run(
                args,
                cwd=self.layout.root,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=60,
            )
        except FileNotFoundError:
            raise DemoError(f"{failure} because the executable is missing.") from None
        except subprocess.TimeoutExpired:
            raise DemoError(f"{failure} after a timeout.") from None
        except OSError:
            raise DemoError(f"{failure} because the executable could not run.") from None
        if result.returncode < 0:
            _fail(f"{failure} on signal {-result.returncode}.")
        if result.returncode:
            _fail(f"{failure} with exit status {result.returncode}.")

    def _provision_catalog(self) -> None:
        self._relay_command("check-serve-config")
        self._relay_command("activate-first-incarnation")
        self._relay_command("provision-catalog", self.layout.records, dry_run=True)
        self._relay_command("provision-catalog", self.layout.records)
        self._relay_command("add-device", self.layout.add_device, dry_run=True)
        self._relay_command("add-device", self.layout.add_device)
        self._relay_command("add-service", self.layout.add_service, dry_run=True)
        self._relay_command("add-service", self.layout.add_service)
        self._relay_command("set-grant", self.layout.set_grant, dry_run=True)
        self._relay_command("set-grant", self.layout.set_grant)

    def _start_status(self) -> None:
        self.status["a"] = StatusFixture(self.layout.status_a_port, "local-demo-a")
        self.status["b"] = StatusFixture(self.layout.status_b_port, "local-demo-b")

    def start(self) -> None:
        self._start_status()
        self.redis = _spawn(
            "Redis",
            ["redis-server", "redis.conf", "--tls-port", str(self.layout.redis_port)],
            cwd=self.layout.root / "relay/redis",
        )
        _wait_for(
            lambda: _redis_ping(self.layout.redis_port, self.layout.root),
            timeout=15,
            message="Redis did not become ready",
        )
        self._provision_catalog()
        self.relay = _spawn(
            "relay",
            [str(self.layout.relay_binary), "serve", "--config", "relay/relay.toml"],
            cwd=self.layout.root,
            extra_env=self.child_environment("relay"),
        )
        _wait_for(self._consumer_tls_ready, timeout=20, message="relay did not become ready")
        self.start_client("a")
        self.start_client("b")
        self._wait_for_direct("a")
        self._wait_for_direct("b")

    def _consumer_tls_ready(self) -> bool:
        context = ssl.create_default_context(cafile=str(self.layout.consumer_ca))
        try:
            with socket.create_connection(("127.0.0.1", self.layout.consumer_port), timeout=0.5) as raw:
                with context.wrap_socket(raw, server_hostname="127.0.0.1"):
                    return True
        except (OSError, ssl.SSLError):
            return False

    def start_client(self, name: str) -> None:
        if name in self.clients and self.clients[name].process.poll() is None:
            return
        config = self.layout.client_a_config if name == "a" else self.layout.client_b_config
        directory = config.parent
        self.clients[name] = _spawn(
            f"client {name}",
            [str(self.layout.client_binary), "connect", "--config", "client.toml"],
            cwd=directory,
            extra_env=self.child_environment(name),
        )

    def stop_client(self, name: str) -> None:
        child = self.clients.pop(name, None)
        if child is not None:
            child.stop()

    def probe(self, selector: str) -> str | None:
        token = fresh_token(self.layout.root)
        if selector == "a":
            selector_header = (EXIT_NODE_ID_HEADER, self.layout.client_a_id)
        elif selector == "b":
            selector_header = (EXIT_NODE_ID_HEADER, self.layout.client_b_id)
        elif selector == "group":
            selector_header = (EXIT_NODE_GROUP_HEADER, self.layout.group_id)
        else:
            raise ValueError(selector)
        headers = (
            f"{selector_header[0]}: {selector_header[1]}",
            f"{SERVICE_ID_HEADER}: {self.layout.service_id}",
        )
        url = f"https://127.0.0.1:{self.layout.consumer_port}/status?detail=1"
        try:
            result = subprocess.run(
                [
                    "curl",
                    "-q",
                    "--noproxy",
                    "*",
                    "--silent",
                    "--show-error",
                    "--http1.1",
                    "--connect-timeout",
                    "2",
                    "--max-time",
                    "6",
                    "--cacert",
                    str(self.layout.consumer_ca),
                    "-H",
                    "@-",
                    "-H",
                    headers[0],
                    "-H",
                    headers[1],
                    "--write-out",
                    "\n%{http_code}",
                    url,
                ],
                input=b"Authorization: Bearer " + token + b"\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=10,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            if isinstance(error, FileNotFoundError):
                raise DemoError("curl is required for the local demo") from error
            return None
        if result.returncode != 0:
            return None
        lines = result.stdout.splitlines()
        if not lines:
            return None
        try:
            status = int(lines[-1])
            payload = json.loads(b"\n".join(lines[:-1]))
        except (ValueError, json.JSONDecodeError):
            return None
        if status != 200 or payload.get("status") != "ok":
            return None
        client = payload.get("client")
        return client if isinstance(client, str) else None

    def _wait_for_direct(self, name: str) -> None:
        expected = "local-demo-a" if name == "a" else "local-demo-b"

        def ready() -> bool:
            child = self.clients.get(name)
            return child is not None and child.process.poll() is None and self.probe(name) == expected

        _wait_for(ready, timeout=25, message=f"client {name} did not connect")

    def _group_labels(self, duration: float = 6) -> set[str]:
        labels: set[str] = set()
        deadline = time.monotonic() + duration
        while time.monotonic() < deadline:
            label = self.probe("group")
            if label is not None:
                labels.add(label)
            if labels == {"local-demo-a", "local-demo-b"}:
                break
            time.sleep(0.15)
        return labels

    def _only_group_label(self, expected: str, duration: float = 5) -> bool:
        deadline = time.monotonic() + duration
        seen = False
        while time.monotonic() < deadline:
            label = self.probe("group")
            if label is not None:
                if label != expected:
                    return False
                seen = True
            if seen:
                time.sleep(0.15)
                if self.probe("group") != expected:
                    return False
            else:
                time.sleep(0.15)
        return seen

    def check(self) -> None:
        if self.probe("a") != "local-demo-a" or self.probe("b") != "local-demo-b":
            _fail("direct device routing did not return both status labels")
        if self._group_labels() != {"local-demo-a", "local-demo-b"}:
            _fail("client-group routing did not alternate across both clients")
        self.stop_client("a")
        if self.probe("b") != "local-demo-b" or not self._only_group_label("local-demo-b"):
            _fail("client-group routing did not fail over to client B")
        self.start_client("a")
        self._wait_for_direct("a")
        if self._group_labels() != {"local-demo-a", "local-demo-b"}:
            _fail("client-group routing did not restore both clients")
        print("local active-active HTTP proxy check passed")

    def interactive(self) -> None:
        print("\nAgent Uplink · Local demo\n")
        print("Both clients are online. Each has its own ID and certificate.")
        print("1. Press Return twice. The same group request can reach A or B.")
        print("2. Type 1 and press Return to stop A. Press Return again to see B answer.")
        print("3. Type 1 again to bring A back, or 2 to toggle B.")
        print("Type a or b to call one client directly. Type q to stop the demo.\n")
        while True:
            try:
                command = input("> ").strip().lower()
            except EOFError:
                return
            if command in {"q", "quit", "exit"}:
                return
            if command in {"", "group"}:
                print(self.probe("group") or "No group member answered. Start a client with 1 or 2.")
            elif command in {"a", "b"}:
                print(self.probe(command) or "unavailable")
            elif command in {"1", "2"}:
                name = "a" if command == "1" else "b"
                if name in self.clients:
                    self.stop_client(name)
                    print(f"stopped client {name}")
                else:
                    self.start_client(name)
                    self._wait_for_direct(name)
                    print(f"started client {name}")
            else:
                print("use Enter, a, b, 1, 2, or q")

    def cleanup(self) -> None:
        for name in tuple(self.clients):
            self.stop_client(name)
        if self.relay is not None:
            self.relay.stop()
            self.relay = None
        if self.redis is not None:
            self.redis.stop()
            self.redis = None
        for fixture in self.status.values():
            fixture.stop()
        self.status.clear()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="run the local active-active HTTP proxy demo")
    parser.add_argument("--check", action="store_true", help="run the noninteractive acceptance check")
    parser.add_argument("--interactive", action="store_true", help="keep the demo open with a small terminal menu")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(sys.argv[1:] if argv is None else argv)
    if args.check and args.interactive:
        _parser().error("choose --check or --interactive")
    mode = "interactive" if args.interactive else "check"
    demo: LocalDemo | None = None
    try:
        with tempfile.TemporaryDirectory(prefix="agent-uplink-local-demo-", dir="/tmp") as temporary:
            try:
                layout = _build_layout(Path(temporary))
                demo = LocalDemo(layout)
                demo.start()
                if mode == "interactive":
                    demo.interactive()
                else:
                    demo.check()
            finally:
                if demo is not None:
                    demo.cleanup()
                    demo = None
        return 0
    except DemoError as error:
        print(f"local_demo.py: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("local_demo.py: interrupted", file=sys.stderr)
        return 130
    finally:
        if demo is not None:
            demo.cleanup()


if __name__ == "__main__":
    raise SystemExit(main())
