#!/usr/bin/env python3
"""Run the local, native TLS Redis Cluster acceptance gate for issue #409.

The driver owns six loopback-only Redis or Valkey processes, their data and
cluster files, a short-lived synthetic PKI, and the temporary stock-relay
profile files.  It never attaches to or cleans up a Redis process it did not
start.  No Docker service or external endpoint is used.

Prerequisites: Python 3, OpenSSL, TLS-enabled server and client binaries
and the repository's pinned Rust toolchain. The defaults are ``redis-server``
and ``redis-cli`` (Redis 7.2+). Set REDIS_SERVER and REDIS_CLI to use
``valkey-server`` and ``valkey-cli`` instead. Run from any directory with
``python3 scripts/verify-redis-cluster.py``.  The Rust gate builds the exit and
relay binaries, exercises two live partitions on one stock relay and verifies
a service caller through a TLS proxy. It then moves a slot, fails over the
primary and checks ticket and revocation fences after a real relay/exit echo.
"""
from __future__ import annotations

import argparse
import json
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
    own_process_group: bool = False, cwd: Path | None = None,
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
                cwd=cwd,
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
                cwd=cwd,
            )
    except subprocess.TimeoutExpired as error:
        raise FixtureError(f"{label} exceeded {timeout_seconds:g}s") from error
    if check and result.returncode != 0:
        # Cargo's JSON artifact stream can displace the compiler diagnostic
        # from the bounded excerpt. Rust test executables report panics on stdout.
        output = b"" if "--message-format=json-render-diagnostics" in argv else result.stdout
        detail = failure_detail(output, result.stderr, os.environ if env is None else env)
        raise FixtureError(f"{label} exited {result.returncode}: {detail}")
    return result


def failure_detail(stdout: bytes, stderr: bytes, env: dict[str, str]) -> str:
    # Redact before truncating so a partial URL cannot survive at the start.
    text = (stderr + b"\n" + stdout).decode("utf-8", errors="replace").strip()
    for name in ("TEST_REDIS_URL", "TUNNEL_CATALOG_REDIS_URL", "TUNNEL_TEST_REDIS_PASSWORD", "REDISCLI_AUTH"):
        if env.get(name):
            text = text.replace(env[name], "[redacted]")
    return text[-2600:]


def ready_roles(node_text: str) -> bool:
    rows = [line.split() for line in node_text.splitlines() if line.strip()]
    if len(rows) != NODE_COUNT or any(len(row) < 8 or row[7] != "connected" for row in rows):
        return False
    flags = [set(row[2].split(",")) for row in rows]
    if any(node - {"master", "slave", "myself"} for node in flags):
        return False
    masters = {row[0] for row, node in zip(rows, flags) if "master" in node}
    replicas = [row[3] for row, node in zip(rows, flags) if "slave" in node]
    return len(masters) == len(replicas) == 3 and set(replicas) == masters


def check_test_count(output: bytes, name: str) -> None:
    if output.count(b"test result: ok. 1 passed; 0 failed;") != 1:
        raise FixtureError(f"expected exactly one passing test for {name}")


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
    port: int,
) -> list[str]:
    return [
        redis_cli,
        "--tls",
        "--cacert", str(certs["ca"]),
        "--cert", str(certs["client_cert"]),
        "--key", str(certs["client_key"]),
        "--user", username,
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
        [*redis_cli_args(redis_cli, certs, username, port), *args],
        env={**os.environ, "REDISCLI_AUTH": password},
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
                        "bind 127.0.0.1 -::1",
                        "port 0",
                        f"tls-port {ports.client}",
                        f"tls-cert-file {redis_conf_quote(self.certs['server_cert'])}",
                        f"tls-key-file {redis_conf_quote(self.certs['server_key'])}",
                        f"tls-client-cert-file {redis_conf_quote(self.certs['client_cert'])}",
                        f"tls-client-key-file {redis_conf_quote(self.certs['client_key'])}",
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
                        f"cluster-announce-tls-port {ports.client}",
                        f"cluster-announce-bus-port {ports.bus}",
                        "cluster-announce-ip 127.0.0.1",
                        "cluster-announce-hostname localhost",
                        "cluster-preferred-endpoint-type hostname",
                        "appendonly yes",
                        "appendfsync always",
                        f"dir {redis_conf_quote(node_dir)}",
                        "dbfilename dump.rdb",
                        "daemonize no",
                        "protected-mode yes",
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
                raise FixtureError(f"owned server exited during startup on port {port}")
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
        node_endpoints = [f"127.0.0.1:{ports.client}" for ports in self.ports]
        command(
            [
                self.redis_cli,
                "--tls", "--cacert", str(self.certs["ca"]),
                "--cert", str(self.certs["client_cert"]),
                "--key", str(self.certs["client_key"]),
                "--user", self.username,
                "--cluster", "create", *node_endpoints,
                "--cluster-replicas", "1",
                "--cluster-yes",
            ],
            label="CLI cluster creation",
            env={**os.environ, "REDISCLI_AUTH": self.password},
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
                if ready_roles(node_text):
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


TESTS = [
    ("m6_provisioning_process", "cluster_partitions::two_partitions_one_stock_relay"),
    ("m6_provisioning_process", "cluster_partitions::verified_caller_through_one_origin_on_a_tls_partition"),
    ("redis_cluster_acceptance", "real_tls_cluster_shards_transfer_and_failover"),
]


def cargo_tests() -> list[str]:
    argv = [
        executable("CARGO", "cargo"), "test", "--locked", "-p", "tunnel-relay",
        "-p", "tunnel-test-harness",
    ]
    for suite in dict.fromkeys(suite for suite, _ in TESTS):
        argv.extend(["--test", suite])
    return argv


def artifact(output: bytes, name: str, kind: str) -> str:
    """Select an executable from this Cargo invocation, never a stale target glob."""
    paths = []
    for line in output.splitlines():
        try:
            item = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if not isinstance(item, dict) or item.get("reason") != "compiler-artifact":
            continue
        target = item.get("target")
        profile = item.get("profile")
        if not isinstance(target, dict) or not isinstance(profile, dict):
            continue
        path = item.get("executable")
        if (target.get("name") == name and target.get("kind") == [kind]
                and profile.get("test") is (kind == "test")
                and isinstance(path, str)):
            paths.append(path)
    if (len(paths) != 1 or not os.path.isabs(paths[0]) or not os.path.isfile(paths[0])
            or not os.access(paths[0], os.R_OK | os.X_OK)):
        raise FixtureError(f"expected one executable Cargo {kind} artifact for {name}")
    return paths[0]


def prepare_binaries(root: Path, args: argparse.Namespace) -> dict[str, str]:
    # Keep builds serialized and finish all of them before generating the
    # fixture password. Never invoke Cargo again under the cluster environment.
    def build(label: str, argv: list[str]) -> bytes:
        print(label, flush=True)
        return command(
            [*argv, "--message-format=json-render-diagnostics"], label=label,
            timeout_seconds=args.cargo_timeout, cwd=root, own_process_group=True,
        ).stdout

    cargo = [executable("CARGO", "cargo"), "build", "--locked"]
    exit_node = build("build the real exit CLI", [
        *cargo, "-p", "tunnel-exit-node", "--bin", "tunnel-exit-node",
    ])
    verifier = build("build the local caller verifier", [
        *cargo, "-p", "tunnel-relay", "--example", "caller_verifier",
    ])
    tests = build("build the relay and cluster tests", [*cargo_tests(), "--no-run"])
    return {
        "tunnel-exit-node": artifact(exit_node, "tunnel-exit-node", "bin"),
        "caller_verifier": artifact(verifier, "caller_verifier", "example"),
        **{suite: artifact(tests, suite, "test") for suite in dict.fromkeys(s for s, _ in TESTS)},
    }


def run_tests(root: Path, fixture: LocalRedisCluster, args: argparse.Namespace,
              binaries: dict[str, str]) -> None:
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
    env["TUNNEL_EXIT_NODE_BIN"] = binaries["tunnel-exit-node"]
    env["TUNNEL_CALLER_VERIFIER_BIN"] = binaries["caller_verifier"]
    env.pop("TUNNEL_RELAY_BIN", None)
    env["TUNNEL_CATALOG_REDIS_URL"] = env["TEST_REDIS_URL"]
    env.pop("M6C21_KEEP_WORKDIR", None)
    for suite, name in TESTS:
        result = command(
            [binaries[suite], "--ignored", "--exact", name],
            label=name, timeout_seconds=args.cargo_timeout, env=env,
            cwd=root, own_process_group=True,
        )
        check_test_count(result.stdout, name)
        print(f"passed {name}", flush=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cargo-timeout", type=float, default=900,
        help="maximum seconds for each Cargo command and individual test (default: 900)",
    )
    parser.add_argument(
        "--skip-cargo", action="store_true",
        help="start/provision/verify/clean the local TLS cluster without Rust acceptance commands",
    )
    return parser.parse_args()


def create_private_root(parent: Path | None = None) -> Path:
    # The relay refuses symlinks anywhere in a credential path. macOS may
    # return /var/folders via a symlink even for a private new directory.
    directory = Path(tempfile.mkdtemp(prefix="agentuplink-redis-cluster-", dir=parent))
    directory.chmod(0o700)
    return directory.resolve(strict=True)


def main() -> int:
    args = parse_args()
    os.umask(0o077)
    if os.name != "posix":
        raise FixtureError("this native cluster fixture currently requires a Unix host")
    redis_server = executable("REDIS_SERVER", "redis-server")
    redis_cli = executable("REDIS_CLI", "redis-cli")
    openssl = executable("OPENSSL", "openssl")
    command([redis_server, "--version"], label="inspect server version", timeout_seconds=5)
    command([redis_cli, "--version"], label="inspect CLI version", timeout_seconds=5)
    command([openssl, "version"], label="inspect OpenSSL version", timeout_seconds=5)

    binaries = None if args.skip_cargo else prepare_binaries(ROOT, args)

    temp_root = create_private_root()
    fixture_root = temp_root / "fixture"
    fixture = LocalRedisCluster(fixture_root, redis_server, redis_cli, openssl)
    try:
        fixture.start()
        if binaries is not None:
            run_tests(ROOT, fixture, args, binaries)
    finally:
        fixture.close()
        temp_root.rmdir()
    scope = "setup only" if args.skip_cargo else "application acceptance"
    print(
        f"Cluster {scope} passed with {Path(redis_server).name} and {Path(redis_cli).name} "
        "(six loopback TLS nodes, hostname verification, provisioning and teardown)."
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except FixtureError as error:
        print(f"redis-cluster acceptance refused: {error}", file=sys.stderr)
        raise SystemExit(1)
