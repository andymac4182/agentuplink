#!/usr/bin/env python3
"""Stage the Agent Uplink relay and exit libraries for a registry-only release."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import tomllib

ROOT = Path(__file__).resolve().parents[1]
CRATES = ROOT / "crates"
REGISTRY = {
    "mesh-cache": ("meshmallow-cache", "0.1.1"),
    "mesh-http": ("meshmallow-http", "0.2.0"),
    "mesh-transport": ("meshmallow-transport", "0.2.0"),
    "ninep-wire": ("ninep-wire", "0.1.0"),
    "redis-transport": ("redis-transport", "0.2.0"),
}
QUIC_FEATURES = {"http3", "compact-quic-events", "peer-compat-fixture"}
EXIT_LIBRARIES = {"tunnel-exit-core", "tunnel-exit-node"}
VENDORED_QUIC = {"h3", "h3-quinn", "quinn", "quinn-proto"}
REMOVED_CFG = {
    "level": "warn",
    "check-cfg": ['cfg(feature, values("http3", "compact-quic-events", "peer-compat-fixture", "masque"))'],
}


def read_manifest(path: Path) -> dict:
    with path.open("rb") as source:
        return tomllib.load(source)


def toml_value(value: object) -> str:
    if isinstance(value, dict):
        items = (f"{json.dumps(key)} = {toml_value(item)}" for key, item in value.items())
        return "{ " + ", ".join(items) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(map(toml_value, value)) + "]"
    if isinstance(value, (str, bool, int, float)):
        return json.dumps(value, ensure_ascii=False)
    raise ValueError(f"unsupported TOML value: {value!r}")


def write_manifest(path: Path, manifest: dict) -> None:
    path.write_text(
        "".join(f"{key} = {toml_value(value)}\n" for key, value in manifest.items()),
        encoding="utf-8",
    )


def package_name(directory: str) -> str:
    return "agentuplink-" + directory.removeprefix("tunnel-")


def stage(destination: Path, allow_dirty: bool, relay_only: bool = False) -> None:
    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()

    dirty = bool(git("status", "--porcelain"))
    if dirty and not allow_dirty:
        raise ValueError("stage registry packages from a clean source commit")
    commit = git("rev-parse", "HEAD")
    revision = f"[Agent Uplink commit {commit}](https://github.com/andymac4182/agentuplink/commit/{commit})."
    if dirty:
        revision += " Includes local modifications for validation."
    workspace = read_manifest(ROOT / "Cargo.toml")["workspace"]
    workspace_package = workspace["package"]
    workspace_dependencies = workspace["dependencies"]

    version = workspace["metadata"]["release"]["registry-library-version"]
    pending = {"tunnel-relay"} if relay_only else {"tunnel-relay", "tunnel-exit-node"}
    packages = {}
    while pending:
        directory = min(pending)
        pending.remove(directory)
        if directory in packages:
            continue
        source = CRATES / directory
        manifest = read_manifest(source / "Cargo.toml")
        packages[directory] = manifest
        package = manifest["package"]
        for key, value in tuple(package.items()):
            if value == {"workspace": True}:
                package[key] = workspace_package[key]
        package.update(
            name=package_name(directory),
            version=version,
            publish=["crates-io"],
            repository="https://github.com/andymac4182/agentuplink",
            autobins=False,
            autoexamples=False,
            autotests=False,
            autobenches=False,
        )
        # Publish the libraries. The source checkout owns the CLI binaries and
        # tests that use workspace fixtures.
        package.pop("default-run", None)
        for kind in ("bin", "example", "test", "bench"):
            if kind != "bin" or directory != "tunnel-deadman":
                manifest.pop(kind, None)
        library = manifest.setdefault("lib", {})
        library.update(test=False, doctest=False, bench=False)
        if directory == "tunnel-deadman":
            # Its installed sentinel keeps the same library import and binary name.
            library["name"] = "tunnel_deadman"
        if directory == "tunnel-relay":
            # The binary initializes its own logging subscriber. Hosts supply theirs.
            manifest["dependencies"].pop("tracing-subscriber", None)
        if manifest.get("lints", {}).get("workspace") is not True:
            manifest.setdefault("lints", {}).setdefault("rust", {})["unexpected_cfgs"] = REMOVED_CFG
        features = manifest.get("features", {})
        omitted_features = QUIC_FEATURES | {"masque"} if directory in EXIT_LIBRARIES else QUIC_FEATURES
        removed_dependencies = {
            member.removeprefix("dep:")
            for feature in omitted_features
            for member in features.pop(feature, [])
            if member.startswith("dep:")
        }
        for feature, members in features.items():
            features[feature] = [member for member in members if member not in omitted_features]
            removed_dependencies.difference_update(
                member.removeprefix("dep:").split("/", 1)[0].removesuffix("?")
                for member in members
            )
        for group in (manifest, *manifest.get("target", {}).values()):
            group.pop("dev-dependencies", None)
            for kind in ("dependencies", "build-dependencies"):
                dependencies = group.get(kind, {})
                for name, spec in tuple(dependencies.items()):
                    # The source HTTP/3 profile requires workspace patches.
                    # The registry profile resolves the HTTP/2 implementation.
                    if name in VENDORED_QUIC or name in removed_dependencies:
                        del dependencies[name]
                        continue
                    if not isinstance(spec, dict):
                        continue
                    dependency_root = source
                    if spec.get("workspace"):
                        overrides = {key: val for key, val in spec.items() if key != "workspace"}
                        inherited = workspace_dependencies[name]
                        if isinstance(inherited, str):
                            inherited = {"version": inherited}
                        spec = {**inherited, **overrides}
                        if "features" in overrides:
                            merged_features = [*inherited.get("features", []), *overrides["features"]]
                            spec["features"] = list(dict.fromkeys(merged_features))
                        dependencies[name] = spec
                        dependency_root = ROOT
                    if "git" in spec:
                        raise ValueError(f"{directory} depends on Git package {name}")
                    if "path" not in spec:
                        continue
                    target = (dependency_root / spec["path"]).resolve()
                    if target.parent != CRATES:
                        raise ValueError(f"unsupported local dependency: {directory} -> {target}")
                    member = target.name
                    if member in REGISTRY:
                        spec["package"], spec["version"] = REGISTRY[member]
                        del spec["path"]
                        spec["features"] = [f for f in spec.get("features", []) if f not in QUIC_FEATURES]
                        continue
                    spec.update(package=package_name(member), version=version, path=f"../{member}")
                    pending.add(member)

    file_options = ["--cached"]
    if allow_dirty:
        file_options.extend(("--others", "--exclude-standard"))
    tracked_files = git("ls-files", "-z", *file_options, "--", "crates")
    files = [Path(name) for name in tracked_files.split("\0") if name]
    destination.mkdir(parents=True)
    for file in files:
        _, directory, *relative = file.parts
        if directory not in packages or not relative:
            continue
        if relative[0] in {"src", "build.rs", "README.md"} or (
            directory == "tunnel-device-key" and relative == ["macos.swift"]
        ):
            original = ROOT / file
            target = destination / file
            if original.is_symlink() or not original.is_file():
                raise ValueError(f"release input must be a regular file: {file}")
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(original, target)
    for directory, manifest in packages.items():
        target = destination / "crates" / directory
        shutil.copyfile(ROOT / "LICENSE", target / "LICENSE")
        (target / "SOURCE.md").write_text(
            f"# Registry source\n\n{revision}\n",
            encoding="utf-8",
        )
        write_manifest(target / "Cargo.toml", manifest)
    workspace["lints"]["rust"]["unexpected_cfgs"] = REMOVED_CFG
    staged_workspace = {
        "resolver": workspace["resolver"],
        "members": [f"crates/{directory}" for directory in sorted(packages)],
        "lints": workspace["lints"],
    }
    write_manifest(destination / "Cargo.toml", {"workspace": staged_workspace})
    shutil.copyfile(ROOT / "Cargo.lock", destination / "Cargo.lock")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--allow-dirty", action="store_true", help="stage an uncommitted local test")
    parser.add_argument("--relay-only", action="store_true", help="stage the existing relay package family")
    args = parser.parse_args()
    try:
        stage(args.destination, args.allow_dirty, args.relay_only)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{error}\n")
