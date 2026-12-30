#!/usr/bin/env python3
"""Run the local, native TLS Redis Cluster acceptance gate for issue #409.

The driver owns six loopback-only ``redis-server`` processes, their data and
cluster files, a short-lived synthetic PKI, and the temporary stock-relay
profile files.  It never attaches to or cleans up a Redis process it did not
start.  No Docker service or external endpoint is used.

Prerequisites: Python 3, OpenSSL, Redis 7.2+ ``redis-server`` and ``redis-cli``,
and the repository's pinned Rust toolchain.  Run from any directory with
``python3 scripts/verify-redis-cluster.py``.  The Rust gate builds the exit and
relay binaries, checks stock multi-profile configuration, then runs the
ignored test that moves a catalog slot, fails over its primary, checks ticket
and revocation fences, and runs the real relay/exit echo acceptance path.
"""
from __future__ import annotations

import argparse
import os
import signal
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Sequence


ROOT = Path(__file__).resolve().parents[1]
NODE_COUNT = 6
NODE_START_TIMEOUT = 18.0
CLUSTER_READY_TIMEOUT = 30.0
REDIS_CLI_TIMEOUT = 12.0


class FixtureError(RuntimeError):
    """A bounded fixture setup or assertion failed."""


@dataclass(frozen=True)
class NodePorts:
    client: int
    bus: int


@dataclass
class OwnedRedisProcess:
    process: subprocess.Popen[bytes]
    log: BinaryIO
    port: int


def executable(env_name: str, default: str) -> str:
    requested = os.environ.get(env_name, default)
    resolved = shutil.which(requested)
    if resolved is None:
        raise FixtureError(f"required executable is unavailable: {env_name} ({default})")
    return resolved


def command(
    argv: Sequence[str], *, label: str, timeout_seconds: float, check: bool = True,
    input_bytes: bytes | None = None, env: dict[str, str] | None = None,
    own_process_group: bool = False,
) -> subprocess.CompletedProcess[bytes]:
    try:
        if own_process_group:
            process = subprocess.Popen(
                argv,
                stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                start_new_session=True,
            )
            try:
                stdout, stderr = process.communicate(input=input_bytes, timeout=timeout_seconds)
            except subprocess.TimeoutExpired as error:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    stdout, stderr = process.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    stdout, stderr = process.communicate(timeout=3)
                raise FixtureError(
                    f"{label} exceeded {timeout_seconds:g}s and its owned process group was stopped"
                ) from error
            result = subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
        else:
            result = subprocess.run(
                argv,
                input=input_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                env=env,
            )
    except subprocess.TimeoutExpired as error:
        raise FixtureError(f"{label} exceeded {timeout_seconds:g}s") from error
    if check and result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        if len(detail) > 1200:
            detail = detail[-1200:]
        raise FixtureError(f"{label} exited {result.returncode}: {detail}")
    return result


def allocate_ports(count: int) -> list[int]:
    """Ask the kernel for distinct loopback ephemeral ports, then release them."""
    ports: list[int] = []
    while len(ports) < count:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            port = listener.getsockname()[1]
        if port not in ports:
            ports.append(port)
    return ports


def make_certificate_files(directory: Path, openssl: str) -> dict[str, Path]:
    """Create a fresh CA, localhost server identity and mTLS client identity."""
    paths = {
        "ca": directory / "redis-test-ca.pem",
        "ca_key": directory / "redis-test-ca-key.pem",
        "server_cert": directory / "redis-server-cert.pem",
        "server_key": directory / "redis-server-key.pem",
        "client_cert": directory / "redis-client-cert.pem",
        "client_key": directory / "redis-client-key.pem",
    }
    server_csr = directory / "redis-server.csr.pem"
    client_csr = directory / "redis-client.csr.pem"
    server_ext = directory / "redis-server.ext"
    client_ext = directory / "redis-client.ext"
    server_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n",
        encoding="ascii",
    )
    client_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n",
        encoding="ascii",
    )
    command(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-days", "2", "-subj", "/CN=AgentUplink local Redis Cluster CA",
            "-keyout", str(paths["ca_key"]), "-out", str(paths["ca"]),
        ],
        label="create synthetic Redis CA",
        timeout_seconds=30,
    )
    for role, csr_path, key_path, common_name in (
        ("server", server_csr, paths["server_key"], "localhost"),
        ("client", client_csr, paths["client_key"], "agentuplink-redis-test-client"),
    ):
        command(
            [
                openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
                "-subj", f"/CN={common_name}", "-keyout", str(key_path), "-out", str(csr_path),
            ],
            label=f"create synthetic Redis {role} key",
            timeout_seconds=30,
        )
        command(
            [
                openssl, "x509", "-req", "-in", str(csr_path), "-CA", str(paths["ca"]),
                "-CAkey", str(paths["ca_key"]), "-CAcreateserial", "-out", str(paths[f"{role}_cert"]),
                "-days", "2", "-sha256", "-extfile", str(server_ext if role == "server" else client_ext),
            ],
            label=f"sign synthetic Redis {role} certificate",
            timeout_seconds=30,
        )
    for key_name in ("ca_key", "server_key", "client_key"):
        paths[key_name].chmod(0o600)
    for path in paths.values():
        path.chmod(0o600)
    return paths


def redis_conf_quote(value: str | Path) -> str:
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def redis_cli_args(
    redis_cli: str,
    certs: dict[str, Path],
    username: str,
    password: str,
    port: int,
) -> list[str]:
    return [
        redis_cli,
        "--tls",
        "--cacert", str(certs["ca"]),
        "--cert", str(certs["client_cert"]),
        "--key", str(certs["client_key"]),
        "--user", username,
        "--pass", password,
        "-h", "localhost",
        "-p", str(port),
        "--raw",
        "-c",
    ]


def redis_command(
    redis_cli: str,
    certs: dict[str, Path],
    username: str,
    password: str,
    port: int,
    args: Sequence[str],
    *,
    label: str,
    timeout_seconds: float = REDIS_CLI_TIMEOUT,
) -> str:
    result = command(
        [*redis_cli_args(redis_cli, certs, username, password, port), *args],
        label=label,
        timeout_seconds=timeout_seconds,
    )
    return result.stdout.decode("utf-8", errors="replace").strip()


class LocalRedisCluster:
    """One owned 3-primary/3-replica Redis Cluster, isolated in a temp dir."""

    def __init__(self, root: Path, redis_server: str, redis_cli: str, openssl: str):
        self.root = root
        self.redis_server = redis_server
        self.redis_cli = redis_cli
        self.openssl = openssl
        self.username = "default"
        self.password = f"fixture-{uuid.uuid4().hex}"
        self.processes: list[OwnedRedisProcess] = []
        self.certs: dict[str, Path] = {}
        self.ports: list[NodePorts] = []

    def start(self) -> None:
        self.root.mkdir(mode=0o700)
        self.root.chmod(0o700)
        self.certs = make_certificate_files(self.root, self.openssl)
        raw_ports = allocate_ports(NODE_COUNT * 2)
        self.ports = [NodePorts(raw_ports[index * 2], raw_ports[index * 2 + 1]) for index in range(NODE_COUNT)]
        self._start_nodes()
        self._provision()
        self._verify_tls_names()

    def _start_nodes(self) -> None:
        for index, ports in enumerate(self.ports):
            node_dir = self.root / f"node-{index + 1}"
            node_dir.mkdir(mode=0o700)
            log_path = node_dir / "redis.log"
            log = log_path.open("wb")
            config_path = node_dir / "redis.conf"
            config_path.write_text(
                "\n".join(
                    (
                        "bind 127.0.0.1 ::1",
                        "port 0",
                        f"tls-port {ports.client}",
                        f"tls-cert-file {redis_conf_quote(self.certs['server_cert'])}",
                        f"tls-key-file {redis_conf_quote(self.certs['server_key'])}",
                        f"tls-ca-cert-file {redis_conf_quote(self.certs['ca'])}",
                        "tls-auth-clients yes",
                        "tls-replication yes",
                        "tls-cluster yes",
                        f"requirepass {self.password}",
                        f"masterauth {self.password}",
                        "cluster-enabled yes",
                        "cluster-config-file nodes.conf",
                        "cluster-node-timeout 5000",
                        f"cluster-port {ports.bus}",
                        f"cluster-announce-port {ports.client}",
                        f"cluster-announce-bus-port {ports.bus}",
                        "cluster-announce-ip 127.0.0.1",
                        "cluster-announce-hostname localhost",
                        "cluster-preferred-endpoint-type hostname",
                        "appendonly yes",
                        "appendfsync always",
                        f"dir {redis_conf_quote(node_dir)}",
                        "dbfilename dump.rdb",
                        "daemonize no",
                        "protected-mode no",
                        "",
                    )
                ),
                encoding="utf-8",
            )
            config_path.chmod(0o600)
            argv = [self.redis_server, str(config_path)]
            process = subprocess.Popen(
                argv,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                close_fds=True,
            )
            self.processes.append(OwnedRedisProcess(process, log, ports.client))
            self._wait_for_node(process, ports.client)

    def _wait_for_node(self, process: subprocess.Popen[bytes], port: int) -> None:
        deadline = time.monotonic() + NODE_START_TIMEOUT
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise FixtureError(f"owned redis-server exited during startup on port {port}")
            try:
                response = redis_command(
                    self.redis_cli,
                    self.certs,
                    self.username,
                    self.password,
                    port,
                    ["PING"],
                    label="wait for TLS Redis node",
                    timeout_seconds=2,
                )
                if response == "PONG":
                    return
            except FixtureError:
                pass
            time.sleep(0.1)
        raise FixtureError(f"owned TLS Redis node on loopback port {port} did not become ready")

    def _provision(self) -> None:
        node_endpoints = [f"localhost:{ports.client}" for ports in self.ports]
        command(
            [
                self.redis_cli,
                "--tls", "--cacert", str(self.certs["ca"]),
                "--cert", str(self.certs["client_cert"]),
                "--key", str(self.certs["client_key"]),
                "--user", self.username,
                "--pass", self.password,
                "--cluster", "create", *node_endpoints,
                "--cluster-replicas", "1",
                "--cluster-yes",
            ],
            label="stock redis-cli --cluster create",
            timeout_seconds=60,
        )
        deadline = time.monotonic() + CLUSTER_READY_TIMEOUT
        while time.monotonic() < deadline:
            state = redis_command(
                self.redis_cli,
                self.certs,
                self.username,
                self.password,
                self.ports[0].client,
                ["CLUSTER", "INFO"],
                label="read Redis Cluster state",
            )
            if "cluster_state:ok" in state:
                node_text = redis_command(
                    self.redis_cli,
                    self.certs,
                    self.username,
                    self.password,
                    self.ports[0].client,
                    ["CLUSTER", "NODES"],
                    label="read initial Redis Cluster nodes",
                )
                masters = sum(" master " in f" {line} " for line in node_text.splitlines())
                replicas = sum(" slave " in f" {line} " for line in node_text.splitlines())
                if masters == 3 and replicas == 3:
                    return
            time.sleep(0.2)
        raise FixtureError("the stock Redis CLI did not provision a healthy three-primary TLS cluster")

    def _verify_tls_names(self) -> None:
        port = self.ports[0].client
        auth_and_quit = (
            f"*3\r\n$4\r\nAUTH\r\n${len(self.username)}\r\n{self.username}\r\n"
            f"${len(self.password)}\r\n{self.password}\r\n"
            "*1\r\n$4\r\nQUIT\r\n"
        ).encode("ascii")
        base = [
            self.openssl, "s_client", "-connect", f"localhost:{port}", "-CAfile", str(self.certs["ca"]),
            "-cert", str(self.certs["client_cert"]), "-key", str(self.certs["client_key"]),
            "-verify_return_error", "-brief",
        ]
        valid = command(
            [*base, "-servername", "localhost", "-verify_hostname", "localhost"],
            label="verify the Redis TLS localhost identity",
            timeout_seconds=5,
            input_bytes=auth_and_quit,
        )
        verification = valid.stderr + valid.stdout
        if not any(marker in verification for marker in (b"Verification: OK", b"Verify return code: 0")):
            raise FixtureError("OpenSSL did not report successful localhost hostname verification")
        wrong = command(
            [*base, "-servername", "wrong.invalid", "-verify_hostname", "wrong.invalid"],
            label="check refusal of a wrong Redis TLS hostname",
            timeout_seconds=5,
            check=False,
            input_bytes=b"*1\r\n$4\r\nQUIT\r\n",
        )
        if wrong.returncode == 0:
            raise FixtureError("OpenSSL unexpectedly accepted a wrong Redis TLS hostname")

    def close(self) -> None:
        # Join only the redis-server processes whose Popen handles this driver
        # created. Files remain alive until their owning process has exited.
        for owned in reversed(self.processes):
            if owned.process.poll() is None:
                owned.process.terminate()
        for owned in reversed(self.processes):
            if owned.process.poll() is None:
                try:
                    owned.process.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    owned.process.kill()
                    owned.process.wait(timeout=2)
            owned.log.close()
        self.processes.clear()
        shutil.rmtree(self.root, ignore_errors=False)


def write_serve_profile(
    path: Path,
    *,
    partition: str,
    redis_url: str,
    namespace: str,
    certs: dict[str, Path],
    listen_ports: tuple[int, int],
    jwks_path: Path,
) -> None:
    """Write a listener-bearing stock relay config with exactly one shard."""
    rows = [
        f'consumer_bind = "127.0.0.1:{listen_ports[0]}"',
        f'device_bind = "127.0.0.1:{listen_ports[1]}"',
        'oidc_issuer = "https://redis-cluster.fixture.invalid"',
        'oidc_audience = ["agent-tunnel"]',
        f'oidc_jwks_path = "{jwks_path}"',
        f'redis_url = "{redis_url}"',
        f'redis_namespace = "{namespace}"',
        f'redis_tls_root_ca_path = "{certs["ca"]}"',
        f'redis_tls_client_cert_path = "{certs["client_cert"]}"',
        f'redis_tls_client_key_path = "{certs["client_key"]}"',
        f'device_tls_cert_chain = "{certs["server_cert"]}"',
        f'device_tls_private_key = "{certs["server_key"]}"',
        f'device_tls_client_ca = "{certs["ca"]}"',
        f'consumer_tls_cert_chain = "{certs["server_cert"]}"',
        f'consumer_tls_private_key = "{certs["server_key"]}"',
        f'node_id = "redis-cluster-{partition}"',
        'deployment_incarnation = "redis-cluster-acceptance"',
        "",
        "[redis_cluster]",
        f'partition = "{partition}"',
        'allowed_hosts = ["localhost"]',
        "",
    ]
    path.write_text("\n".join(rows), encoding="utf-8")
    path.chmod(0o600)


def write_cli_catalog_fixture(directory: Path, openssl: str, certs: dict[str, Path]) -> Path:
    """Make a real operator provisioning record with a synthetic device cert."""
    tenant_id = str(uuid.uuid4())
    user_id = str(uuid.uuid4())
    device_id = str(uuid.uuid4())
    service_id = str(uuid.uuid4())
    credential_id = str(uuid.uuid4())
    csr_path = directory / "stock-cli-device.csr.pem"
    key_path = directory / "stock-cli-device-key.pem"
    cert_path = directory / "stock-cli-device-cert.pem"
    extensions = directory / "stock-cli-device.ext"
    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=clientAuth\n"
        f"subjectAltName=URI:urn:agent-tunnel:device:{device_id}\n",
        encoding="ascii",
    )
    command(
        [
            openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-sha256",
            "-subj", "/CN=AgentUplink synthetic provisioned device",
            "-keyout", str(key_path), "-out", str(csr_path),
        ],
        label="create synthetic stock-provisioned device key",
        timeout_seconds=30,
    )
    command(
        [
            openssl, "x509", "-req", "-in", str(csr_path), "-CA", str(certs["ca"]),
            "-CAkey", str(certs["ca_key"]), "-CAcreateserial", "-out", str(cert_path),
            "-days", "2", "-sha256", "-extfile", str(extensions),
        ],
        label="sign synthetic stock-provisioned device certificate",
        timeout_seconds=30,
    )
    key_path.chmod(0o600)
    records_path = directory / "stock-cli-catalog.toml"
    records_path.write_text(
        f'''[tenant]
id = "{tenant_id}"
display_name = "Redis Cluster fixture tenant"

[user]
id = "{user_id}"
display_name = "Redis Cluster fixture user"
oidc_subject = "redis-cluster-fixture-user"
role = "member"

[device]
id = "{device_id}"
display_name = "Redis Cluster fixture device"
certificate = "{cert_path}"
credential_id = "{credential_id}"

[service]
id = "{service_id}"
type = "echo"
display_name = "Redis Cluster fixture echo"
operations = ["echo:invoke"]

[grant]
operations = ["echo:invoke"]
''',
        encoding="utf-8",
    )
    records_path.chmod(0o600)
    return records_path


def stock_composition_check(relay: str, fixture: LocalRedisCluster, redis_url: str) -> None:
    """Exercise the public repeated-config CLI using two live cluster shards."""
    listen_ports = allocate_ports(4)
    jwks_path = fixture.root / "fixture-jwks.json"
    jwks_path.write_text('{"keys":[]}\n', encoding="ascii")
    config_paths = [fixture.root / "serve-east.toml", fixture.root / "serve-west.toml"]
    write_serve_profile(
        config_paths[0], partition="east", redis_url=redis_url, namespace="composition-acme",
        certs=fixture.certs, listen_ports=(listen_ports[0], listen_ports[1]), jwks_path=jwks_path,
    )
    write_serve_profile(
        config_paths[1], partition="west", redis_url=redis_url, namespace="composition-acme",
        certs=fixture.certs, listen_ports=(listen_ports[2], listen_ports[3]), jwks_path=jwks_path,
    )
    command(
        [relay, "check-serve-config", "--config", str(config_paths[0]), "--config", str(config_paths[1])],
        label="stock tunnel-relay repeated-profile check-serve-config",
        timeout_seconds=20,
    )
    records_path = write_cli_catalog_fixture(fixture.root, fixture.openssl, fixture.certs)
    command(
        [relay, "activate-first-incarnation", "--config", str(config_paths[0])],
        label="stock tunnel-relay activate-first-incarnation",
        timeout_seconds=30,
    )
    command(
        [relay, "provision-catalog", "--config", str(config_paths[0]), "--records", str(records_path)],
        label="stock tunnel-relay provision-catalog",
        timeout_seconds=45,
    )
    repeated = command(
        [relay, "provision-catalog", "--config", str(config_paths[0]), "--records", str(records_path)],
        label="check repeated stock tunnel-relay provision-catalog refusal",
        timeout_seconds=30,
        check=False,
    )
    if repeated.returncode == 0:
        raise FixtureError("stock provision-catalog silently accepted a second namespace seed")


def cargo_gate(root: Path, fixture: LocalRedisCluster, args: argparse.Namespace) -> None:
    cargo = executable("CARGO", "cargo")
    target_dir = Path(os.environ.get("CARGO_TARGET_DIR", root / "target"))
    if not target_dir.is_absolute():
        target_dir = root / target_dir
    env = os.environ.copy()
    env.update(
        {
            "TEST_REDIS_URL": (
                f"rediss://{fixture.username}:{fixture.password}@localhost:{fixture.ports[0].client}/0"
            ),
            "TUNNEL_TEST_REDIS_USERNAME": fixture.username,
            "TUNNEL_TEST_REDIS_PASSWORD": fixture.password,
            "TUNNEL_TEST_REDIS_CLUSTER_PARTITION": "east",
            "TUNNEL_TEST_REDIS_CLUSTER_ALLOWED_HOSTS": "localhost",
            "TUNNEL_TEST_REDIS_TLS_ROOT_CA_PATH": str(fixture.certs["ca"]),
            "TUNNEL_TEST_REDIS_TLS_CLIENT_CERT_PATH": str(fixture.certs["client_cert"]),
            "TUNNEL_TEST_REDIS_TLS_CLIENT_KEY_PATH": str(fixture.certs["client_key"]),
            "TUNNEL_TEST_REDIS_CLUSTER_PORTS": ",".join(str(port.client) for port in fixture.ports),
            "TUNNEL_TEST_REDIS_CLI": fixture.redis_cli,
            "TUNNEL_TEST_REDIS_NAMESPACE_PREFIX": "m1-fixture",
        }
    )
    env["CARGO_TARGET_DIR"] = str(target_dir)
    build = [cargo, "build", "--locked", "-p", "tunnel-exit-node", "-p", "tunnel-relay"]
    command(
        build,
        label="build the real exit and relay CLIs",
        timeout_seconds=args.cargo_timeout,
        env=env,
        own_process_group=True,
    )
    relay_path = target_dir / "debug" / ("tunnel-relay.exe" if os.name == "nt" else "tunnel-relay")
    if not relay_path.is_file():
        raise FixtureError(f"built tunnel-relay binary is unavailable at {relay_path}")
    stock_composition_check(str(relay_path), fixture, env["TEST_REDIS_URL"])
    test_command = [
        cargo, "test", "--locked", "-p", "tunnel-test-harness", "--test", "redis_cluster_acceptance",
        "--", "--ignored", "--exact", "real_tls_cluster_shards_transfer_and_failover",
    ]
    command(
        test_command,
        label="run real TLS Redis Cluster acceptance test",
        timeout_seconds=args.cargo_timeout,
        env=env,
        own_process_group=True,
    )


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cargo-timeout", type=float, default=900,
        help="maximum seconds for each cargo build/test command (default: 900)",
    )
    parser.add_argument(
        "--skip-cargo", action="store_true",
        help="start/provision/verify/clean the local TLS cluster without Rust acceptance commands",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if os.name != "posix":
        raise FixtureError("this native redis-server process fixture currently requires a Unix host")
    redis_server = executable("REDIS_SERVER", "redis-server")
    redis_cli = executable("REDIS_CLI", "redis-cli")
    openssl = executable("OPENSSL", "openssl")
    command([redis_server, "--version"], label="inspect redis-server version", timeout_seconds=5)
    command([redis_cli, "--version"], label="inspect redis-cli version", timeout_seconds=5)
    command([openssl, "version"], label="inspect OpenSSL version", timeout_seconds=5)

    temp_root = Path(tempfile.mkdtemp(prefix="agentuplink-redis-cluster-"))
    temp_root.chmod(0o700)
    fixture_root = temp_root / "fixture"
    fixture = LocalRedisCluster(fixture_root, redis_server, redis_cli, openssl)
    try:
        fixture.start()
        if not args.skip_cargo:
            cargo_gate(ROOT, fixture, args)
        print(
            "Redis Cluster acceptance fixture completed: six owned loopback TLS nodes, "
            "hostname verification, stock redis-cli provisioning, and bounded teardown."
        )
        return 0
    finally:
        fixture.close()
        temp_root.rmdir()


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except FixtureError as error:
        print(f"redis-cluster acceptance refused: {error}", file=sys.stderr)
        raise SystemExit(1)
