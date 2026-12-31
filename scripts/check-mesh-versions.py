#!/usr/bin/env python3
"""Validate independently versioned mesh libraries and their local dependencies."""

import argparse
from pathlib import Path
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parent.parent
GROUPS = ("libraries", "compatibility", "fixtures")
DEPENDENCY_SECTIONS = ("dependencies", "build-dependencies", "dev-dependencies")


def read_manifest(path):
    return tomllib.loads(path.read_text(encoding="utf-8"))


def dependencies(manifest):
    configurations = (manifest, *manifest.get("target", {}).values())
    for config in configurations:
        for section in DEPENDENCY_SECTIONS:
            for name, dependency in config.get(section, {}).items():
                yield section, name, dependency


def check(root=ROOT, cargo="cargo"):
    manifest = read_manifest(root / "Cargo.toml")
    workspace = manifest["workspace"]
    inventory = workspace["metadata"]["mesh-libraries"]
    entries = [(name, group) for group in GROUPS for name in inventory[group]]
    names = {name for name, _ in entries}
    if len(entries) != len(names):
        raise ValueError("Mesh library inventory contains duplicate packages")
    members = set(workspace["members"])
    expected = {Path(member).name for member in members if Path(member).name.startswith("mesh-")}
    expected.update(("ninep-wire", "redis-transport"))
    if names != expected:
        raise ValueError(f"Mesh library inventory differs from the workspace: {sorted(names ^ expected)}")

    package_names = inventory.get("package-names", {})
    if package_names.keys() - names:
        raise ValueError("Package name overrides must identify mesh inventory entries")
    package_dirs = {package_names.get(name, name): name for name in names}
    if len(package_dirs) != len(names):
        raise ValueError("Mesh library package names must be unique")

    for name, group in sorted(entries):
        member = f"crates/{name}"
        if member not in members:
            raise ValueError(f"{name} is missing from the workspace")
        package = read_manifest(root / member / "Cargo.toml")
        if package["package"]["name"] != package_names.get(name, name):
            raise ValueError(f"{member} has an unexpected package name")
        version = package["package"].get("version")
        if not isinstance(version, str):
            raise ValueError(f"{name} needs an explicit, independent package version")
        for section, key, dependency in dependencies(package):
            target = dependency.get("package", key) if isinstance(dependency, dict) else key
            if target not in package_dirs:
                continue
            registry_libraries = inventory.get("registry-libraries", ())
            local_fixture = (
                section == "dev-dependencies"
                and package_dirs[target] not in registry_libraries
                and name in registry_libraries
            )
            if (
                not isinstance(dependency, dict)
                or not dependency.get("path")
                or (not dependency.get("version") and not local_fixture)
            ):
                raise ValueError(f"{name} must declare the path and version requirement of {target}")
            if (root / member / dependency["path"]).resolve() != root / "crates" / package_dirs[target]:
                raise ValueError(f"{name} depends on the wrong local copy of {target}")
        print(f"{name} {version} ({group})", flush=True)

    for name in inventory["protocol-patches"]:
        dependency = manifest["patch"]["crates-io"][name]
        path = root / dependency["path"] / "Cargo.toml"
        if read_manifest(path)["package"]["name"] != name:
            raise ValueError(f"Unexpected protocol patch manifest at {path}")

    # Cargo owns SemVer resolution, including version checks on optional path edges.
    metadata = subprocess.run([cargo, "metadata", "--format-version", "1", "--locked", "--offline"],
                              cwd=root, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, text=True)
    if metadata.returncode:
        raise ValueError(metadata.stderr.strip())
    print("Mesh versions and locked dependency requirements passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT,
                        help="candidate Git checkout to inspect")
    parser.add_argument("--cargo", default="cargo", help="Cargo executable used to check the lockfile")
    args = parser.parse_args()
    try:
        check(args.repository.resolve(), args.cargo)
    except (OSError, ValueError, KeyError) as error:
        raise SystemExit(f"Mesh version check failed: {error}") from error


if __name__ == "__main__":
    main()
