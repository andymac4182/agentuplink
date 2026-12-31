#!/usr/bin/env python3
"""Stage the registry core and HTTP/2 profile from a clean Git checkout."""

import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "crates" / "mesh-transport"


def stage(destination: Path) -> None:
    inputs = ["Cargo.lock", "LICENSE", "crates/mesh-transport"]
    status = subprocess.check_output(
        ["git", "status", "--porcelain", "--untracked-files=normal", "--", *inputs],
        cwd=ROOT,
        text=True,
    )
    if status:
        raise ValueError("transport release inputs must match the checked-out commit")
    commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True
    ).strip()

    destination.mkdir(parents=True)
    shutil.copytree(
        SOURCE / "src", destination / "src",
        ignore=shutil.ignore_patterns("h3_body.rs", "http3.rs", "http3"),
    )
    shutil.copyfile(SOURCE / "registry" / "Cargo.toml.in", destination / "Cargo.toml")
    shutil.copyfile(SOURCE / "registry" / "README.md", destination / "README.md")
    for path in ("Cargo.lock", "LICENSE"):
        shutil.copyfile(ROOT / path, destination / path)
    for path in (Path("examples/authenticated_http2.rs"), Path("tests/http2_peer.rs")):
        target = destination / path
        target.parent.mkdir(exist_ok=True)
        source = (SOURCE / path).read_text(encoding="utf-8")
        target.write_text(source.replace("mesh_transport::", "meshmallow_transport::"), encoding="utf-8")
    (destination / "SOURCE.md").write_text(
        f"# Registry source\n\n"
        f"Agent Uplink commit [`{commit}`](https://github.com/andymac4182/agentuplink/commit/{commit}).\n\n"
        "This archive contains the core and HTTP/2 profile of `crates/mesh-transport`.\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        stage(args.destination)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
