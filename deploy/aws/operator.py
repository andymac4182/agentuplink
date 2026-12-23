#!/usr/bin/env python3
"""Install demo shortcuts and an enrollment password in a private Mac bundle."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from prepare import REPO_ROOT, _validate_host

HEADER = """#!/bin/zsh -f
set -euo pipefail
umask 077
cd -- "${0:A:h}"
export PATH="$PWD/app/target/debug:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
export PYTHONDONTWRITEBYTECODE=1
scripts="$PWD/app/deploy/aws"
"""

TERMINAL_NAMES = {
    "Approve phone": "agentuplink-approve",
    "Call hosted group": "agentuplink-call",
    "Check hosted demo": "agentuplink-check",
    "Copy enrollment password": "agentuplink-password",
    "Enroll a new client": "agentuplink-enroll",
    "Start local client": "agentuplink-start",
    "Test two clients locally": "agentuplink-local-test",
    "Test HTTP load": "agentuplink-load",
}

LOAD_DOMAIN = "demo.agentuplink.dev"
LOAD_LAUNCHER = """#!/bin/zsh -f
set -euo pipefail
umask 077
base="${0:A:h}"
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin"
load="$base/app/http-load/scripts/http-load.py"
case "${1:-}" in
  local|capacity|profile|recovery|fleet)
    binaries="$base/app/target/debug"
    exec python3 -I -B "$load" "$@" --bin-dir "$binaries" ;;
  aws|laptop) exec python3 -I -B "$load" "$@" --bundle "$base" ;;
  ""|-h|--help) exec python3 -I -B "$load" --help ;;
  *) echo 'Choose capacity, profile, recovery, fleet, local, aws or laptop. Run agentuplink-load --help for options.' >&2; exit 2 ;;
esac
"""


def install_terminal_shortcuts(base, labels):
    """Link to the same Finder launchers without changing shell profiles or PATH."""
    directory = Path.home() / ".local" / "bin"
    for folder in (directory.parent, directory):
        folder.mkdir(mode=0o700, exist_ok=True)
        info = folder.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise ValueError("Use a private, user-owned terminal shortcut directory")
    pending = {}
    for label in labels:
        dest = directory / TERMINAL_NAMES[label]
        target = base / (label + ".command")
        if dest.is_symlink() and dest.readlink() == target:
            continue
        if os.path.lexists(dest):
            raise FileExistsError(dest.name)
        pending[dest] = target
    for dest, target in pending.items():
        dest.symlink_to(target)


def _put(path, data, mode):
    tmp = path.with_name("." + path.name + "." + secrets.token_hex(8))
    with open(tmp, "x", encoding="utf-8") as output:
        os.fchmod(output.fileno(), mode)
        output.write(data)
    os.replace(tmp, path)


def _load_binaries(app, source, *, with_fleet):
    """Switch local test executables together. The live laptop exit has its own directory."""
    names = ["tunnel-relay", "tunnel-exit-node"]
    if with_fleet:
        names.append("examples/http_fleet")
    if not all((source / name).is_file() and os.access(source / name, os.X_OK) for name in names):
        raise ValueError("Build all requested test executables first.")
    with tempfile.TemporaryDirectory(dir=app) as tmp:
        digest = hashlib.sha256()
        for name in names:
            binary = Path(tmp) / name
            binary.parent.mkdir(mode=0o700, exist_ok=True)
            shutil.copyfile(source / name, binary)
            binary.chmod(0o700)
            with binary.open("rb") as incoming:
                digest.update(hashlib.file_digest(incoming, "sha256").digest())
        destination = app / ("bin-" + digest.hexdigest())
        if not os.path.lexists(destination):
            os.rename(tmp, destination)
        else:
            folders = [destination]
            if with_fleet:
                folders.append(destination / "examples")
            for folder in folders:
                info = folder.lstat()
                if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
                    raise ValueError("Unexpected local load binary directory.")
            for name in names:
                existing = destination / name
                if (existing.is_symlink() or not existing.is_file() or existing.stat().st_mode & 0o077
                        or not os.access(existing, os.X_OK)):
                    raise ValueError("Unexpected local load binary.")
                with existing.open("rb") as old, (Path(tmp) / name).open("rb") as new:
                    if hashlib.file_digest(old, "sha256").digest() != hashlib.file_digest(new, "sha256").digest():
                        raise ValueError("Mismatched local load binary.")
        return destination.name


def install_load(base, domain, group, service, *, terminal_shortcuts=False, binary_dir=None,
                 with_fleet=False):
    """Upgrade just the synthetic fixture. Leave existing operator scripts and keys in place."""
    base = base.expanduser().resolve(strict=True)
    if (base.is_relative_to(REPO_ROOT) or base.stat().st_uid != os.getuid()
            or base.stat().st_mode & 0o077 or domain != LOAD_DOMAIN):
        raise ValueError("Use the private synthetic demo bundle.")
    _group_command(domain, group, service)  # Validate the two UUIDs before writing anything.
    if json.loads((base / "manifest.json").read_text()).get("synthetic") is not True:
        raise ValueError("Use the synthetic demo.")
    if with_fleet and binary_dir is None:
        raise ValueError("Supply the binary directory containing examples/http_fleet.")
    app = base / "app/http-load"
    for directory in (base / "app", app, app / "scripts", app / "examples", app / "deploy", app / "deploy/aws"):
        directory.mkdir(exist_ok=True, mode=0o700)
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Use a private, user-owned directory for the load fixture.")
    launcher = LOAD_LAUNCHER
    if binary_dir is not None:
        binaries = _load_binaries(app, binary_dir, with_fleet=with_fleet)
        launcher = launcher.replace("app/target/debug", f"app/http-load/{binaries}")
    for relative in (
        "scripts/http-load.py", "scripts/http-load.cjs", "scripts/http-load-origin.cjs",
        "scripts/http-load-report.cjs", "scripts/http-load-metrics.cjs", "scripts/http-load-demo.cjs",
        "scripts/http_load_profile.py", "scripts/http_load_fleet.py", "scripts/http_load_udp.py",
        "scripts/http_load_redis_probe.py",
        "deploy/aws/local_demo.py", "deploy/aws/prepare.py", "deploy/aws/status.py",
        "examples/cloudfront-relay.toml", "examples/m6-catalog-proxy.toml", "examples/http-proxy-client.toml",
    ):
        _put(app / relative, (REPO_ROOT / relative).read_text(), 0o600)
    _put(base / "load-targets.json", json.dumps(dict(domain=domain, group=group, service=service)) + "\n", 0o600)
    _put(base / "Test HTTP load.command", launcher, 0o700)
    if terminal_shortcuts:
        install_terminal_shortcuts(base, ["Test HTTP load"])


def _group_command(domain, group, service):
    """Run a fixed status call without exposing the token in argv or history."""
    domain = _validate_host(domain)
    for value in (group, service):
        if not value or str(uuid.UUID(value)) != value:
            raise ValueError("Use the assigned group and HTTP service UUIDs")
    # Homebrew curl is keg-only. The macOS system build can use LibreSSL.
    return f"""export PATH="/opt/homebrew/opt/curl/bin:/usr/local/opt/curl/bin:$PATH"
unset SSLKEYLOGFILE
if ! curl -q --version | grep -Eq '^curl .* OpenSSL/(3[.]([5-9]|[1-9][0-9]+)|[4-9][.][0-9]+)[.]'; then
  echo 'This shortcut needs curl with OpenSSL 3.5 or newer for hybrid TLS. Check the Homebrew curl installation.' >&2
  exit 1
fi
echo 'Making two requests to the same hosted group. Compare the exit node names.'
for attempt in 1 2; do
  python3 -I -B "$scripts/prepare.py" token --bundle "$PWD" --ttl 60 |
    sed 's/^/Authorization: Bearer /' |
    curl -q --fail --show-error --silent --proto '=https' --max-time 20 \\
      --tlsv1.3 --tls-max 1.3 --curves X25519MLKEM768 \\
      -H @- -H 'X-Exit-Node-Group-ID: {group}' -H 'X-Service-ID: {service}' \\
      'https://{domain}:8443/status?detail=1'
done
"""


def setup(root, domain, binary_dir, group=None, service=None, *, terminal_shortcuts=False):
    group_command = _group_command(domain, group, service) if group or service else None
    base = root.expanduser().resolve(strict=True)
    if base.is_relative_to(REPO_ROOT) or base.stat().st_uid != os.getuid() or base.stat().st_mode & 0o077:
        raise ValueError("Use your private operator bundle outside the repository")
    domain = _validate_host(domain)
    for item in ("device/client.toml", "relay/records.toml", "private-ca/oidc-issuer-key.pem"):
        if not (base / item).is_file():
            raise ValueError("Prepare a device and offline signing bundle first")
    app = base / "app"
    scripts, examples, binaries = app / "deploy/aws", app / "examples", app / "target/debug"
    for directory in (app, scripts, examples, binaries):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    for script in ("prepare.py", "status.py", "approve.py", "check-guest.py", "local_demo.py", "viewer_roots.py"):
        _put(scripts / script, Path(__file__).with_name(script).read_text(), 0o600)
    for example in ("cloudfront-relay.toml", "m6-catalog-proxy.toml", "http-proxy-client.toml"):
        _put(examples / example, (REPO_ROOT / "examples" / example).read_text(), 0o600)
    for name in ("tunnel-exit-node", "tunnel-deadman", "tunnel-relay"):
        src = binary_dir / name
        if not os.access(src, os.X_OK):
            raise ValueError("Expected executable " + name)
        incoming = binaries / ("." + name + "." + secrets.token_hex(8))
        shutil.copyfile(src, incoming)
        incoming.chmod(0o700)
        os.replace(incoming, binaries / name)
    account = base / "enrollment-password.txt"
    verifier = base / "enrollment-verifier.json"
    if not account.exists() and not verifier.exists():
        password = secrets.token_urlsafe(24)
        salt = secrets.token_bytes(16)
        key = hashlib.scrypt(password.encode("ascii"), salt=salt, n=16384, r=8, p=1, dklen=32)
        _put(account, password, 0o600)
        _put(verifier, json.dumps(dict(salt=salt.hex(), verifier=key.hex())), 0o600)
    for p in (account, verifier):
        if (p.is_symlink() or not p.is_file() or p.stat().st_uid != os.getuid()
                or stat.S_IMODE(p.stat().st_mode) != 0o600):
            raise ValueError("Check the private enrollment password and verifier files")
    shortcuts = {
        "Approve phone": f'exec python3 -I -B "$scripts/approve.py" --domain {domain} --bundle "$PWD"\n',
        "Copy enrollment password": f"""echo 'This copies the admin password for https://{domain}/enroll.'
echo 'Paste it only on that page, then clear the clipboard.'
/usr/bin/pbcopy < enrollment-password.txt
echo 'Password copied.'
""",
        "Enroll a new client": f"""guest=$(mktemp -d "$PWD/guest.XXXXXXXX")
exec tunnel-exit-node demo enroll --server https://{domain} --key-policy prefer-hardware --out "$guest/profile"
""",
        "Test two clients locally": 'exec python3 -B "$scripts/local_demo.py" --interactive\n',
        "Start local client": """python3 -I -B "$scripts/status.py" &
backend=$!
trap 'kill "$backend" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$backend" || { echo 'Could not start the local test service.'; exit 1; }
echo 'Keep this window open. Press Control-C to take the local exit node offline.'
tunnel-exit-node connect --config "$PWD/device/client.toml"
""",
    }
    if group_command:
        shortcuts["Call hosted group"] = group_command
        shortcuts["Check hosted demo"] = (
            f'exec python3 -I -B "$scripts/check-guest.py" --domain {domain} '
            f'--bundle "$PWD" --group {group} --service {service}\n'
        )
    for label, body in shortcuts.items():
        dest = base / (label + ".command")
        _put(dest, HEADER + body, 0o700)
        subprocess.run(["/bin/zsh", "-n", str(dest)], check=True)
    if terminal_shortcuts:
        install_terminal_shortcuts(base, shortcuts)
    if group_command and domain == LOAD_DOMAIN:
        install_load(base, domain, group, service, terminal_shortcuts=terminal_shortcuts)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--bin", type=Path, help="binary directory, with --load-only affects only local tests")
    parser.add_argument("--group", help="hosted group UUID for the optional curl shortcut")
    parser.add_argument("--service", help="hosted group service UUID for the optional curl shortcut")
    parser.add_argument("--terminal-shortcuts", action="store_true",
                        help="also link space-free commands under ~/.local/bin on the operator Mac")
    parser.add_argument("--load-only", action="store_true", help="only install the synthetic HTTP load tester")
    parser.add_argument("--with-fleet", action="store_true",
                        help="also install examples/http_fleet from --bin for loopback fleet tests")
    args = parser.parse_args()
    if args.with_fleet and (not args.load_only or args.bin is None):
        parser.error("--with-fleet requires --load-only and --bin")
    try:
        if args.load_only:
            install_load(args.bundle, args.domain, args.group, args.service,
                         terminal_shortcuts=args.terminal_shortcuts, binary_dir=args.bin,
                         with_fleet=args.with_fleet)
        else:
            setup(args.bundle, args.domain, args.bin or REPO_ROOT / "target/debug", args.group, args.service,
                  terminal_shortcuts=args.terminal_shortcuts)
    except FileExistsError:
        sys.exit("Another shortcut exists. Check ~/.local/bin or use the Finder launchers in the bundle.")
    except (ValueError, OSError, subprocess.SubprocessError):
        sys.exit("Check the private bundle, server hostname and required binaries.")
    if args.load_only:
        print("Installed the private HTTP load tester. Run agentuplink-load --help with terminal shortcuts.")
    elif args.terminal_shortcuts:
        print("Run ~/.local/bin/agentuplink-approve for your browser or an invited guest.")
    if not args.load_only:
        print("Installed private demo shortcuts. Only enrollment-verifier.json goes to the demo host.")
