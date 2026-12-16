#!/usr/bin/env python3
"""Offline checks for the gateway renderer.

The test never invokes the installer as root, downloads Envoy, invokes
systemd, or opens a socket.  It exercises only the explicit ``--render-dir``
path and checks both generated profiles and unit hardening.
"""

from __future__ import annotations

from pathlib import Path
import shutil
import stat
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy/aws/install-gateway-runtime.sh"


def run(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args),
        cwd=ROOT,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def check_shell() -> None:
    run("bash", "-n", str(SCRIPT))
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        raise RuntimeError("shellcheck is required for the offline gateway test")
    run(shellcheck, "--shell=bash", "--severity=error", str(SCRIPT))


def check_config(path: Path, listener: int, authz: int, orders: int, reports: int) -> None:
    text = path.read_text(encoding="utf-8")
    assert "address: 127.0.0.1" in text
    assert "address: 0.0.0.0" not in text
    assert f"port_value: {listener}" in text
    assert f"127.0.0.1:{authz}" in text
    assert f"port_value: {authz}" in text
    assert f"port_value: {orders}" in text
    assert f"port_value: {reports}" in text
    assert "orders.demo.internal" in text
    assert "reports.demo.internal" in text
    assert "envoy.filters.http.ext_authz" in text
    for old in (10000, 9191, 8081, 8082):
        if old not in (listener, authz, orders, reports):
            assert str(old) not in text


def check_units(rendered: Path) -> None:
    workloads = (rendered / "agentuplink-workloads@.service").read_text(encoding="utf-8")
    envoy = (rendered / "agentuplink-envoy@.service").read_text(encoding="utf-8")
    for unit in (workloads, envoy):
        assert "DynamicUser=yes" in unit
        assert "IPAddressDeny=any" in unit
        assert "IPAddressAllow=localhost" in unit
        assert "InaccessiblePaths=/etc/agentuplink/phone" in unit
        assert "ProtectSystem=strict" in unit
        assert "NoNewPrivileges=yes" in unit
        assert "StandardOutput=journal" in unit
        assert "LogRateLimitBurst=100" in unit
    assert "MemoryMax=64M" in workloads
    assert "ExecStart=/opt/agentuplink/runtime/node /opt/agentuplink/gateway/services.cjs" in workloads
    assert "/etc/agentuplink/gateway/workload-public.pem %i" in workloads
    assert "MemoryMax=128M" in envoy
    assert "--disable-hot-restart --concurrency 1" in envoy
    assert "/etc/agentuplink/gateway/envoy-%i.yaml" in envoy


def main() -> None:
    assert SCRIPT.is_file()
    before = SCRIPT.read_bytes()
    source = before.decode("utf-8")
    assert "ENVOY_VERSION='1.40.2'" in source
    assert "linux-aarch_64" in source
    assert "b9d6d1e06dd5838a3506de9f4deebad3de9a2ce6cadb87cd76222ca286213baf" in source
    assert "--proto '=https'" in source
    assert "--proto-redir '=https'" in source
    check_shell()
    with tempfile.TemporaryDirectory(prefix="agentuplink-gateway-test-") as temporary:
        rendered = Path(temporary) / "render with spaces"
        run("bash", str(SCRIPT), "--render-dir", str(rendered))
        for name in (
            "envoy-1.yaml",
            "envoy-2.yaml",
            "agentuplink-workloads@.service",
            "agentuplink-envoy@.service",
        ):
            item = rendered / name
            assert item.is_file(), name
            assert stat.S_IMODE(item.stat().st_mode) == 0o644, name
        check_config(rendered / "envoy-1.yaml", 10000, 9191, 8081, 8082)
        check_config(rendered / "envoy-2.yaml", 10001, 9291, 8181, 8182)
        check_units(rendered)
    assert SCRIPT.read_bytes() == before
    print("gateway runtime: offline renderer, shell syntax and hardening checks passed")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, OSError, subprocess.CalledProcessError, RuntimeError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            detail = error.stderr.strip() or error.stdout.strip() or type(error).__name__
        else:
            detail = str(error) or type(error).__name__
        raise SystemExit(f"gateway runtime test failed: {detail}") from None
