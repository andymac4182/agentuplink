"""Start independent Envoy processes for the local acceptance test.

Only a disposable public verification key and two public source files are
mounted. No application port other than each loopback Envoy listener is
published. The test harness can inspect counters inside each sidecar.
"""
from __future__ import annotations

import contextlib
import json
from pathlib import Path
import re
import socket
import subprocess
import time

DIRECTORY = Path(__file__).resolve().parent
ENVOY = (DIRECTORY / "envoy-image.txt").read_text(encoding="ascii").strip()
if not re.fullmatch(r"envoyproxy/envoy@sha256:[0-9a-f]{64}", ENVOY):
    raise ValueError("Expected a pinned Envoy image digest")
NODE = "node@sha256:9d266751ca3d7fdbe651c878ffd5ad0a42fed49a18c283509267c97f025b7496"
# SIGUSR2 turns off only the check service. Both application listeners remain
# live, so a fail-open request would be observable in the application counts.
START = """
require('/demo/services.cjs').start('/demo/workload-public.pem').then(service => {
  process.once('SIGUSR2', () => service.servers.extAuthz.close());
});
"""
COUNTS = """
fetch('http://127.0.0.1:9192/counts').then(r => r.text()).then(s => process.stdout.write(s));
"""


def docker(*args: str) -> str:
    result = subprocess.run(
        ["docker", *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        timeout=90, check=False, text=True,
    )
    if result.returncode:
        raise RuntimeError(f"docker {args[0]} failed, check Docker and the pinned images")
    return result.stdout.strip()


def wait_until(probe, what: str) -> None:
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if probe():
            return
        time.sleep(0.15)
    raise RuntimeError(f"timed out waiting for {what}")


class Gateway:
    def __init__(self, public: Path):
        self.public = public
        self.cleanup = contextlib.ExitStack()
        self.port = 0

    def _launch(self, *args: str) -> str:
        container = docker(
            "run", "--pull=never", "-d", "--read-only", "--cap-drop=ALL",
            "--security-opt=no-new-privileges", "--user", "65534:65534",
            "--mount", f"type=bind,source={self.public},target=/demo,readonly", *args,
        )
        if not re.fullmatch(r"[a-f0-9]{64}", container):
            raise RuntimeError("Docker did not return a container ID")
        self.cleanup.callback(docker, "rm", "--force", container)
        return container

    def __enter__(self):
        try:
            envoy = self._launch(
                "-p", "127.0.0.1::10000", "--entrypoint", "/usr/local/bin/envoy",
                ENVOY, "-c", "/demo/envoy.yaml", "--concurrency", "1", "-l", "error",
            )
            address = docker("port", envoy, "10000/tcp")
            match = re.fullmatch(r"127\.0\.0\.1:([0-9]+)", address)
            if not match:
                raise RuntimeError("expected exactly one loopback listener")
            self.port = int(match[1])
            self.app = self._launch("--network", "container:" + envoy, NODE, "node", "-e", START)
            wait_until(self._ready, "Envoy and authorization service readiness")
            return self
        except BaseException:
            self.cleanup.close()
            raise

    def __exit__(self, *args):
        self.cleanup.close()

    def listening(self) -> bool:
        try:
            with socket.create_connection(("127.0.0.1", self.port), timeout=0.5):
                return True
        except OSError:
            return False

    def _ready(self) -> bool:
        try:
            return self.listening() and self.counts()["checks"] == 0
        except (OSError, ValueError, RuntimeError):
            return False

    def counts(self) -> dict[str, int]:
        return json.loads(docker("exec", self.app, "node", "-e", COUNTS))

    def stop_check_service(self) -> None:
        docker("kill", "--signal=USR2", self.app)
        # Confirm that the listener really stopped before sending a request.
        docker("exec", self.app, "node", "-e", """
          const net = require('node:net');
          function probe(n) {
            const s = net.connect(9191, '127.0.0.1');
            s.once('error', e => process.exit(e.code === 'ECONNREFUSED' ? 0 : 1));
            s.once('connect', () => { s.destroy(); if (!n) process.exit(1);
              setTimeout(() => probe(n-1), 50); });
          }
          probe(100);
        """)

    def stop(self) -> None:
        self.cleanup.close()
        wait_until(lambda: not self.listening(), "withdrawal of the Envoy listener")
