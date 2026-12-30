"""Discover workspace members and independent first-party Cargo packages."""

import os
from pathlib import Path
import subprocess
import tomllib


def package_manifests(root):
    """Inspect first-party sources without resolving Cargo or visiting build trees."""
    if (root / ".git").exists():
        # Include new local manifests before staging. Vendored upstream packages
        # are dependencies, including those with a root [patch] entry.
        output = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
             "--", "Cargo.toml", "*/Cargo.toml", ":(exclude)vendor/**"],
            cwd=root,
        )
        return {root / os.fsdecode(name) for name in output.split(b"\0") if name}
    # An exported source archive has no index. Ignore generated dependencies
    # here too, and never descend into a managed target link.
    paths = set()
    for directory, children, files in os.walk(root):
        children[:] = [n for n in children
                       if n not in {"target", "node_modules", ".git"}
                       and not (Path(directory) == root and n in {"vendor", "work"})]
        if "Cargo.toml" in files:
            paths.add(Path(directory) / "Cargo.toml")
    return paths


def package_paths(root):
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    workspace = manifest["workspace"]
    members = {root / "Cargo.toml"} if "package" in manifest else set()
    for pattern in workspace.get("members", []):
        paths = set(root.glob(f"{pattern}/Cargo.toml"))
        if not paths:
            raise SystemExit(f"No package manifest for workspace member {pattern}")
        members.update(paths)
    for pattern in workspace.get("exclude", []):
        members.difference_update(root.glob(f"{pattern}/Cargo.toml"))
    groups = {"workspace": {}, "standalone": {}}
    seen = set()
    for path in sorted(package_manifests(root) | members):
        package = tomllib.loads(path.read_text()).get("package")
        if package is None:
            if path in members:
                raise SystemExit(f"Missing package in {path}")
            continue
        name = package["name"]
        if name in seen:
            raise SystemExit(f"Duplicate first-party package {name}")
        seen.add(name)
        group = "workspace" if path in members else "standalone"
        groups[group][name] = path
    return groups
