#!/usr/bin/env python3
"""Publish a bounded, redacted local status snapshot for one demo client.

The exporter talks only to the client's existing local supervisor IPC through
``tunnel-exit-node status``.  It does not open a listener, make a network
connection, read credentials, or print the supervisor's diagnostics.  A
malformed, denied, timed-out or unsuccessful status command becomes an
``offline`` snapshot; the caller can apply its own stale-file policy.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Callable, Mapping, Sequence


ROLES = frozenset({"device", "replica"})
STATUS_BINARY = "/opt/agentuplink/tunnel-exit-node"
CONFIG_PATHS = {
    "device": "/etc/agentuplink/device/client.toml",
    "replica": "/etc/agentuplink/replica/device/client.toml",
}
RUNTIME_ROOT = Path("/run")
POLL_SECONDS = 4.0
STATUS_TIMEOUT_SECONDS = 2.0
MAX_STATUS_BYTES = 64 * 1024
STATUS_KEYS = (
    "observed",
    "ready",
    "expires",
    "generation",
    "rotations",
    "candidate",
    "phase",
)
ROTATING_PHASES = frozenset(
    {
        "preparing",
        "quiescing",
        "draining",
        "committing",
        "retiring",
        "aborting",
        "recovering",
    }
)


def _role(role: str) -> str:
    if role not in ROLES:
        raise ValueError("role must be device or replica")
    return role


def _observed(clock: Callable[[], float]) -> int:
    try:
        value = int(clock())
    except (OverflowError, TypeError, ValueError):
        return 0
    return max(value, 0)


def offline_snapshot(observed: int) -> dict[str, object]:
    """Return the only snapshot shape emitted for an unavailable client."""
    return {
        "observed": observed,
        "ready": False,
        "expires": 0,
        "generation": 0,
        "rotations": 0,
        "candidate": False,
        "phase": "offline",
    }


def _uint(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _expiry(value: object) -> int | None:
    if value is None:
        return 0
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _session_snapshot(document: object, observed: int) -> dict[str, object] | None:
    if not isinstance(document, dict):
        return None
    if document.get("schema_version") != 1 or document.get("command") != "status":
        return None
    if document.get("ok") is not True:
        return None
    result = document.get("result")
    if not isinstance(result, dict):
        return None
    state = result.get("state")
    session = result.get("session")
    expires = _expiry(result.get("certificate_expires_at_unix"))
    if expires is None or not isinstance(state, str):
        return None
    if state != "ready" or not isinstance(session, dict):
        return offline_snapshot(observed)
    phase = session.get("phase")
    generation = _uint(session.get("active_generation"))
    rotations = _uint(session.get("rotations_completed"))
    active_connection = session.get("active_connection_id")
    candidate_connection = session.get("candidate_connection_id")
    if (
        not isinstance(phase, str)
        or generation is None
        or rotations is None
        or (active_connection is not None and not isinstance(active_connection, str))
        or (candidate_connection is not None and not isinstance(candidate_connection, str))
        or (isinstance(active_connection, str) and not active_connection)
        or (isinstance(candidate_connection, str) and not candidate_connection)
    ):
        return None
    if phase == "active":
        public_phase = "active"
    elif phase in ROTATING_PHASES:
        public_phase = "rotating"
    else:
        return offline_snapshot(observed)
    return {
        "observed": observed,
        "ready": True,
        "expires": expires,
        "generation": generation,
        "rotations": rotations,
        "candidate": candidate_connection is not None,
        "phase": public_phase,
    }


def collect_snapshot(
    role: str,
    *,
    runner: Callable[..., object] | None = None,
    clock: Callable[[], float] = time.time,
) -> dict[str, object]:
    """Run the local status command once and return a redacted snapshot."""
    role = _role(role)
    observed = _observed(clock)
    command = [STATUS_BINARY, "status", "--config", CONFIG_PATHS[role], "--json"]
    run = runner or subprocess.run
    try:
        completed = run(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=STATUS_TIMEOUT_SECONDS,
            check=False,
        )
        return_code = getattr(completed, "returncode", None)
        output = getattr(completed, "stdout", None)
        if return_code != 0 or not isinstance(output, str):
            return offline_snapshot(observed)
        if len(output.encode("utf-8", errors="replace")) > MAX_STATUS_BYTES:
            return offline_snapshot(observed)
        document = json.loads(output)
    except (OSError, ValueError, TypeError, UnicodeError, subprocess.SubprocessError):
        return offline_snapshot(observed)
    snapshot = _session_snapshot(document, observed)
    return snapshot if snapshot is not None else offline_snapshot(observed)


def _runtime_directory(role: str, runtime_root: Path) -> Path:
    role = _role(role)
    return runtime_root / f"agentuplink-live-{role}"


def write_snapshot(role: str, snapshot: Mapping[str, object], *, runtime_root: Path = RUNTIME_ROOT) -> None:
    """Atomically replace the public status file in the systemd runtime dir."""
    directory = _runtime_directory(role, runtime_root)
    path = directory / "status.json"
    if not directory.is_dir() or directory.is_symlink():
        return
    if set(snapshot) != set(STATUS_KEYS):
        return
    try:
        payload = json.dumps(dict(snapshot), separators=(",", ":"), ensure_ascii=True) + "\n"
    except (TypeError, ValueError):
        return
    temporary: str | None = None
    fd: int | None = None
    try:
        fd, temporary = tempfile.mkstemp(prefix=".status.", dir=directory)
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as output:
            fd = None
            output.write(payload)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        temporary = None
    except OSError:
        return
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def serve(
    role: str,
    *,
    runner: Callable[..., object] | None = None,
    clock: Callable[[], float] = time.time,
    sleeper: Callable[[float], object] = time.sleep,
    runtime_root: Path = RUNTIME_ROOT,
    iterations: int | None = None,
) -> None:
    """Poll until stopped; ``iterations`` exists only for offline tests."""
    _role(role)
    if iterations is not None and (isinstance(iterations, bool) or iterations < 0):
        raise ValueError("iterations must be non-negative")
    completed = 0
    while iterations is None or completed < iterations:
        snapshot = collect_snapshot(role, runner=runner, clock=clock)
        write_snapshot(role, snapshot, runtime_root=runtime_root)
        completed += 1
        if iterations is None or completed < iterations:
            sleeper(POLL_SECONDS)


def main(argv: Sequence[str] | None = None) -> int:
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 1 or arguments[0] not in ROLES:
        return 2
    try:
        serve(arguments[0])
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
