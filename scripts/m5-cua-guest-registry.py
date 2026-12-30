"""Stream the public crates locked for one disposable Linux guest build."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import sys
import tarfile
import tomllib


CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index"
# Cargo's crates.io sparse registry directory on the pinned toolchain.
SPARSE = "index.crates.io-1949cf8c6b5b557f"


def index_path(name):
    name = name.lower()
    if len(name) < 3:
        prefix = str(len(name))
    elif len(name) == 3:
        prefix = f"3/{name[0]}"
    else:
        prefix = f"{name[:2]}/{name[2:4]}"
    return f"index/{SPARSE}/.cache/{prefix}/{name}"


def inputs(lock):
    selected = {}
    for package in lock["package"]:
        if "source" not in package:
            continue
        if package["source"] != CRATES_IO:
            raise ValueError("guest builds support only crates.io and workspace paths")
        name = package["name"]
        version = package["version"]
        if not re.fullmatch(r"[A-Za-z0-9_-]+", name) or not re.fullmatch(r"[0-9][A-Za-z0-9.+-]*", version):
            raise ValueError("invalid locked package name or version")
        checksum = package["checksum"]
        if not re.fullmatch(r"[0-9a-f]{64}", checksum):
            raise ValueError("expected a locked crates.io checksum")
        selected[index_path(name)] = None
        selected[f"cache/{SPARSE}/{name}-{version}.crate"] = checksum
    return selected


def add_file(archive, name, contents):
    # Keep host ownership and timestamps out of the guest.
    entry = tarfile.TarInfo(name)
    entry.size = len(contents)
    archive.addfile(entry, BytesIO(contents))


def write_archive(lock, registry, output):
    files = inputs(lock)
    with tarfile.open(fileobj=output, mode="w|") as archive:
        if files:
            # A fresh Cargo home needs the sparse registry descriptor even
            # offline. Synthesize it without reading any host configuration.
            add_file(archive, f"index/{SPARSE}/config.json",
                     b'{"dl":"https://static.crates.io/crates","api":"https://crates.io"}')
        for name, checksum in sorted(files.items()):
            path = registry / name
            if not path.is_file() or path.resolve() != path:
                raise ValueError(f"need regular registry file {name}, run cargo fetch --locked")
            contents = path.read_bytes()
            if checksum is not None and sha256(contents).hexdigest() != checksum:
                raise ValueError(f"archive does not match Cargo.lock: {name}")
            add_file(archive, name, contents)


if __name__ == "__main__":
    try:
        write_archive(tomllib.load(sys.stdin.buffer), Path(sys.argv[1]).resolve(), sys.stdout.buffer)
    except (KeyError, ValueError, OSError) as error:
        sys.exit(f"guest registry: {error}")
