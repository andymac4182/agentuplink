#!/usr/bin/env python3
"""Run the full HTTP replay digest comparison on disposable loopback fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
SOURCES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo", "crates", "vendor")
BINARIES = ("tunnel-relay", "tunnel-exit-node")


def build_pairs(work):
    """Build from the same path and locked inputs. Never modify the checkout."""
    source = work / "source"
    source.mkdir()
    archive = work / "source.tar"
    subprocess.run(["git", "archive", "-o", archive, "HEAD", "--", *SOURCES], cwd=ROOT, check=True)
    subprocess.run(["tar", "-xf", archive, "-C", source], check=True)
    target = work / "target"
    env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0")
    builds = {}
    for name in ("sha256", "blake3"):
        if name == "blake3":
            subprocess.run(["git", "apply", "--no-index", HERE / "http-load-replay.patch"],
                           cwd=source, check=True)
        subprocess.run(["cargo", "test", "--locked", "-p", "tunnel-protocol"],
                       cwd=source, env=env, check=True)
        subprocess.run(["cargo", "build", "--locked", "--release", "--bins",
                        "-p", "tunnel-relay", "-p", "tunnel-exit-node"],
                       cwd=source, env=env, check=True)
        dest = work / name
        dest.mkdir()
        builds[name] = {}
        for binary in BINARIES:
            shutil.copy2(target / "release" / binary, dest)
            with (dest / binary).open("rb") as handle:
                builds[name][binary] = hashlib.file_digest(handle, "sha256").hexdigest()
    if any(builds["sha256"][b] == builds["blake3"][b] for b in BINARIES):
        raise RuntimeError("comparison did not change both executables")
    return builds


def trials():
    # Balance build and profile order independently over each group of four pairs.
    for i in range(8):
        profiles = "upload,download" if i % 4 < 2 else "download,upload"
        for name in (("sha256", "blake3") if i % 2 == 0 else ("blake3", "sha256")):
            yield f"pair-{i + 1:02d}-{name}", name, profiles


def measure(work, builds, out):
    (out / "builds.json").write_text(json.dumps(builds, indent=2) + "\n", encoding="utf-8")
    for label, name, profiles in trials():
        print(label, profiles, flush=True)
        subprocess.run([
            sys.executable, "-IB", HERE / "http-load.py", "local",
            "--bin-dir", work / name, "--out", out / label,
            "--connection", "h2", "--selector", "group", "--profiles", profiles,
            "--steps", "12", "--generator-workers", "3", "--seconds", "18", "--warmup", "64",
        ], cwd=ROOT, check=True)
    comparison = subprocess.check_output(
        [sys.executable, "-IB", HERE / "http-load-compare.py", out], text=True,
    )
    (out / "comparison.md").write_text(comparison, encoding="utf-8")
    print(comparison, end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path, help="new directory for sanitized reports")
    out = parser.parse_args().out.resolve()
    subprocess.run(["git", "diff", "--quiet", "HEAD", "--", *SOURCES], cwd=ROOT, check=True)
    out.mkdir(mode=0o700, parents=True)
    with tempfile.TemporaryDirectory(prefix="uplink-replay-") as tmp:
        work = Path(tmp)
        measure(work, build_pairs(work), out)


if __name__ == "__main__":
    main()
