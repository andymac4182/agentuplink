#!/usr/bin/env python3
"""Opt the two synthetic status services into fixed-size HTTP payload checks."""

import argparse
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path("/opt/agentuplink")
SYSTEM = Path("/etc/systemd/system")
SERVICES = {"b": "agentuplink-status-replica.service", "a": "agentuplink-status.service"}
FILES = ("http-load-demo.cjs", "http-load-origin.cjs")
MARKER = "# Agent Uplink synthetic HTTP load fixture v1\n"


class InstallError(Exception):
    pass


def require(ok, message):
    if not ok:
        raise InstallError(message)


def systemctl(*args):
    subprocess.run(["systemctl", *args], check=True, timeout=20, stdout=subprocess.DEVNULL)


def dropin(name):
    return SYSTEM / (SERVICES[name] + ".d/30-synthetic-load.conf")


def previous(name):
    base = SYSTEM / SERVICES[name]
    role = "--hosted" if name == "a" else "--replica"
    required = {
        f"ExecStart=/usr/bin/python3 -I -B {ROOT}/status.py {role}", "DynamicUser=yes",
        "NoNewPrivileges=yes", "IPAddressDeny=any", "IPAddressAllow=localhost",
    }
    require(not base.is_symlink() and required.issubset(base.read_text().splitlines()),
            "Expected the original loopback-only demo status units.")
    path = dropin(name)
    require(not path.is_symlink() and not path.parent.is_symlink(), "Unexpected systemd link.")
    if not path.exists():
        return None
    body = path.read_text()
    require(body.startswith(MARKER), "Refusing to replace an unrelated systemd drop-in.")
    return body


def install_source(source):
    files = {name: (source / name).read_bytes() for name in FILES}
    digest = hashlib.sha256(b"\0".join(files.values())).hexdigest()[:24]
    dest = ROOT / ("http-load-" + digest)
    if not dest.exists():
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            incoming = Path(tmp) / "load"
            incoming.mkdir()
            for name, body in files.items():
                path = incoming / name
                path.write_bytes(body)
                path.chmod(0o644)
            incoming.chmod(0o755)
            incoming.rename(dest)
    require(not dest.is_symlink() and all(not (dest / f).is_symlink() and (dest / f).read_bytes() == files[f]
                                        for f in files), "Unexpected installed fixture content.")
    return dest


def config(directory, name):
    if directory is None:
        return None
    return (MARKER + "[Service]\nExecStart=\n"
            f"ExecStart={ROOT}/runtime/node {directory}/http-load-demo.cjs {name}\n"
            "MemoryMax=96M\n")


def apply(name, text):
    path = dropin(name)
    if text is None:
        path.unlink(missing_ok=True)
    else:
        if not path.parent.exists():
            path.parent.mkdir(mode=0o755)
        with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
            new = Path(tmp) / "new.conf"
            new.write_text(text)
            new.chmod(0o644)
            new.replace(path)
    systemctl("daemon-reload")
    systemctl("restart", SERVICES[name])


def read(name, route, *, chunks=None, limit=1024):
    connection = http.client.HTTPConnection("127.0.0.1", 19485 if name == "a" else 19486, timeout=1)
    try:
        if chunks is None:
            connection.request("GET", route)
        else:
            connection.request("POST", route, body=chunks, encode_chunked=True)
        response = connection.getresponse()
        return response.status, response.read(limit + 1)
    finally:
        connection.close()


def large_probes(name):
    # Verify the framing used by the streaming proxy before rolling the next
    # service. Only the fixed synthetic fixtures on loopback are addressed.
    chunks = (b"x" * 65536 for _ in range(16))
    status, body = read(name, "/load/0/1?upload=1048576&download=256", chunks=chunks)
    if status != 200 or body != f"{name}:0:1\n".encode() + b"z" * 256:
        return False
    prefix = f"{name}:0:2\n".encode()
    size = 4194304
    status, body = read(name, "/load/0/2?upload=0&download=4194304", limit=len(prefix) + size)
    return (status == 200 and len(body) == len(prefix) + size and body.startswith(prefix)
            and body.count(b"z", len(prefix)) == size)


def verify(name, enabled):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            status, body = read(name, "/status?detail=1")
            label = "aws-demo" if name == "a" else "aws-demo-replica"
            if status == 200 and json.loads(body) == dict(client=label, detail=1, path="/status", status="ok"):
                code, data = read(name, "/load/0/0?upload=0&download=256")
                valid = code == 200 and data == f"{name}:0:0\n".encode() + b"z" * 256
                if (enabled and valid and large_probes(name)) or (not enabled and code == 404):
                    return
        except (OSError, http.client.HTTPException, ValueError):
            pass
        time.sleep(0.15)
    raise InstallError("The synthetic origin failed its status or payload check.")


def roll(source):
    # Read both units before mutating either. Always verify the replica first.
    saved = {name: previous(name) for name in SERVICES}
    # A failed optional runtime must not prevent restoring the base unit.
    if source is not None:
        for unit in SERVICES.values():
            systemctl("is-active", "--quiet", unit)
    directory = install_source(source) if source is not None else None
    changed = []
    try:
        for name in SERVICES:
            want = config(directory, name)
            if saved[name] != want:
                changed.append(name)
                apply(name, want)
            verify(name, want is not None)
    except BaseException:
        failed = False
        for name in reversed(changed):
            try:
                apply(name, saved[name])
                verify(name, saved[name] is not None)
            except Exception:
                failed = True
        if failed:
            raise InstallError("Rollback incomplete. Check both status service units.") from None
        raise InstallError("Fixture verification failed. Previous units restored.") from None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--enable", type=Path, metavar="SCRIPTS", help="directory with the two reviewed .cjs files")
    mode.add_argument("--disable", action="store_true", help="restore the original status handlers")
    args = parser.parse_args()
    require(os.geteuid() == 0 and ROOT.is_dir() and not ROOT.is_symlink(), "Run on the provisioned demo host.")
    import fcntl
    with (ROOT / ".http-load.lock").open("a") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        roll(args.enable)
    print("Both synthetic status origins verified. Payload checks", "enabled." if args.enable else "disabled.")


if __name__ == "__main__":
    try:
        main()
    except InstallError as error:
        sys.exit(str(error))
    except (OSError, subprocess.SubprocessError):
        sys.exit("Check the synthetic demo units, runtime and reviewed source directory.")
