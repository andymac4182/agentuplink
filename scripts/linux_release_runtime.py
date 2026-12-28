"""Standard-library-only controller for the trial's last container.

The host passes this file from the committed snapshot as Python source.
Only the installed tree is mounted. The controller enters it permanently
and drops privileges before executing libc or any installed program.
"""
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path


def hashes(root):
    """Inventory regular files only, without following links out of the tree."""
    result = {}
    for path in root.rglob("*"):
        if path.is_symlink() or (not path.is_dir() and not path.is_file()):
            raise ValueError("unexpected link or special file in runtime")
        if path.is_file():
            with path.open("rb") as stream:
                result["/" + path.relative_to(root).as_posix()] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def enter_runtime(root):
    if not os.statvfs(root).f_flag & os.ST_RDONLY:
        raise ValueError("runtime mount must be read-only")
    os.chroot(root)
    os.chdir("/")
    os.setgroups([])
    os.setgid(65534)
    os.setuid(65534)
    if os.geteuid() != 65534 or os.getegid() != 65534 or os.getgroups():
        raise ValueError("runtime identity drop failed")


def probe(argv, status=0):
    # An empty pipe supplies EOF without needing a device node in the root.
    completed = subprocess.run(argv, input=b"", capture_output=True, timeout=10,
                               env={"PATH": "/bin", "HOME": "/", "LANG": "C", "LD_BIND_NOW": "1"})
    if completed.returncode != status:
        raise ValueError(f"clean runtime {argv} exited {completed.returncode}, expected {status}")
    return completed.stdout.decode("utf-8").strip()


def check_programs(libc, names, version, sha):
    if not re.search(r"\brelease version 2\.28\.?(?:\s|$)", probe([libc])):
        raise ValueError("installed libc did not report glibc 2.28")
    print("clean runtime glibc 2.28, unprivileged, LD_BIND_NOW=1", flush=True)
    for name in names:
        path = "/bin/" + name
        if name == "tunnel-deadman":
            probe([path], 2)
            probe([path, "not-a-pid"], 2)
            probe([path, "--pin"])
            detail = "usage 2/2, --pin at EOF 0"
        elif name == "tunnel-authority":
            help_text = probe([path, "--help"])
            if not all(f"{name} {sub}" in help_text for sub in ("generate-key", "serve")):
                raise ValueError("clean runtime authority help mismatch")
            detail = "--help 0"
        else:
            detail = f"{name} {version}" + (f" commit={sha}" if name == "tunnel-relay" else "")
            if probe([path, "--version"]) != detail:
                raise ValueError(f"clean runtime {name} identity mismatch")
        print(f"clean runtime {name} matched {detail}", flush=True)


def clean_install(version, sha, manifest):
    expected = json.loads(manifest)
    enter_runtime("/runtime")
    if hashes(Path("/")) != expected:
        raise ValueError("clean runtime bytes differ from the verified install")
    libc, = (p for p in expected if p.endswith("/libc.so.6"))
    names = sorted(p.removeprefix("/bin/") for p in expected if p.startswith("/bin/"))
    check_programs(libc, names, version, sha)
