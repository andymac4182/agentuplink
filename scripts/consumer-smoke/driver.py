#!/usr/bin/env python3
"""Build and run external Rust consumers against one Agent Uplink revision."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib


TOOLCHAIN = "1.100.1"
FIRST_PARTY = {
    "tunnel-catalog": "crates/tunnel-catalog/Cargo.toml",
    "tunnel-relay": "crates/tunnel-relay/Cargo.toml",
    "tunnel-transport": "crates/tunnel-transport/Cargo.toml",
    "tunnel-exit-node": "crates/tunnel-exit-node/Cargo.toml",
}
FORBIDDEN_FEATURES = {
    "test-hooks",
    "test-support",
    "fleet-fixture",
    "fleet-loopback",
}


def load_toml(path: Path) -> dict:
    with path.open("rb") as handle:
        return tomllib.load(handle)


def registry_version(checkout: Path) -> str:
    return load_toml(checkout / "Cargo.toml")["workspace"]["metadata"]["release"]["registry-library-version"]


def registry_package(name: str) -> str:
    # The release stages library crates separately from the non-publishable
    # workspace. Keep dependency keys unchanged so both modes compile the
    # exact same consumer code.
    return "agentuplink-" + name.removeprefix("tunnel-")


def quote_toml(value: str) -> str:
    # A JSON double-quoted string is also a valid TOML basic string.
    return json.dumps(value)


def dependency_value(checkout: Path, package_name: str, mode: str) -> str:
    if mode == "published":
        version = registry_version(checkout)
        return (
            f"package = {quote_toml(registry_package(package_name))}, "
            f"version = {quote_toml('=' + version)}"
        )
    return f"path = {quote_toml(str(checkout / FIRST_PARTY[package_name]).removesuffix('/Cargo.toml'))}"


def render_template(source: Path, checkout: Path, mode: str) -> str:
    result = source.read_text(encoding="utf-8")
    for package_name in FIRST_PARTY:
        placeholder = f"@{package_name.upper().replace('-', '_')}_DEP@"
        if placeholder in result:
            result = result.replace(placeholder, dependency_value(checkout, package_name, mode))
    # Even unused features referencing a missing dependency feature prevent
    # resolution. Registry 0.2.0 does not yet expose exit HTTP measurements.
    result = result.replace(
        "@HTTP_OBSERVATION_DEP@",
        '"tunnel-exit-node/http-observation"' if mode == "checkout" else "",
    )
    if "@" in result:
        raise RuntimeError(f"unexpanded template placeholder in {source}")
    return result


def write_external_workspace(source_dir: Path, destination: Path, checkout: Path, mode: str) -> None:
    destination.mkdir(parents=True)
    for package in ("thin-relay", "exit-cli"):
        source = source_dir / package
        target = destination / package
        (target / "src").mkdir(parents=True)
        manifest = source / "Cargo.toml.in"
        (target / "Cargo.toml").write_text(
            render_template(manifest, checkout, mode), encoding="utf-8"
        )
        for rust_source in (source / "src").glob("*.rs"):
            shutil.copyfile(rust_source, target / "src" / rust_source.name)

    workspace = [
        "[workspace]",
        'members = ["thin-relay", "exit-cli"]',
        'resolver = "3"',
    ]
    if mode == "checkout":
        workspace.extend(
            [
                "",
                "[patch.crates-io]",
                f"h3 = {{ path = {quote_toml(str(checkout / 'vendor/h3'))} }}",
                f"h3-quinn = {{ path = {quote_toml(str(checkout / 'vendor/h3-quinn'))} }}",
                f"quinn-proto = {{ path = {quote_toml(str(checkout / 'vendor/quinn-proto'))} }}",
                f"tungstenite = {{ path = {quote_toml(str(checkout / 'vendor/tungstenite'))} }}",
            ]
        )
    (destination / "Cargo.toml").write_text("\n".join(workspace) + "\n", encoding="utf-8")


def run(command: list[str], *, cwd: Path, capture: bool = False) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(command), flush=True)
    return subprocess.run(
        command,
        cwd=cwd,
        check=True,
        text=True,
        stdout=subprocess.PIPE if capture else None,
    )


def verify_manifest_inputs(workspace: Path, mode: str) -> None:
    root = load_toml(workspace / "Cargo.toml")
    if mode == "published" and "patch" in root:
        raise RuntimeError("published mode must not contain Cargo patches")
    for package in ("thin-relay", "exit-cli"):
        manifest = load_toml(workspace / package / "Cargo.toml")
        deps = manifest.get("dependencies", {})
        if any(name == "tunnel-test-harness" for name in deps):
            raise RuntimeError("external consumers must not depend on tunnel-test-harness")
        if mode == "published":
            for name, specification in deps.items():
                if isinstance(specification, dict) and "path" in specification:
                    raise RuntimeError(f"published dependency {name} has a path")


def verify_metadata(metadata: dict, checkout: Path, mode: str) -> None:
    packages = metadata["packages"]
    names = {package["name"] for package in packages}
    test_only_packages = {
        name
        for name in names
        if name in {"tunnel-test-harness", "mesh-test-support"}
        or name.endswith("-fixture")
    }
    if test_only_packages:
        raise RuntimeError(
            "external dependency graph included test-only packages: "
            f"{sorted(test_only_packages)}"
        )

    if mode == "published":
        members = set(metadata["workspace_members"])
        for package in packages:
            if package["id"] not in members and not (package.get("source") or "").startswith("registry+"):
                raise RuntimeError(f"non-registry dependency in published graph: {package['name']}")
    else:
        retired_redis_clients = names & {"redis", "redis-twin", "mesh-redis"}
        if retired_redis_clients:
            raise RuntimeError(f"checkout consumer resolved retired Redis clients: {sorted(retired_redis_clients)}")
        transport = (checkout / "crates/redis-transport/Cargo.toml").resolve()
        transport_manifests = {
            Path(package["manifest_path"]).resolve()
            for package in packages if package["name"] == "redis-transport"
        }
        if transport_manifests != {transport}:
            raise RuntimeError("checkout consumer did not resolve redis-transport from this checkout")

    for package_name in FIRST_PARTY:
        expected_name = registry_package(package_name) if mode == "published" else package_name
        matches = [package for package in packages if package["name"] == expected_name]
        if len(matches) != 1:
            raise RuntimeError(f"expected one {expected_name} package in Cargo metadata")
        package = matches[0]
        if mode == "checkout":
            expected = (checkout / FIRST_PARTY[package_name]).resolve()
            if Path(package["manifest_path"]).resolve() != expected:
                raise RuntimeError(f"{package_name} did not resolve from this checkout")
        elif package["version"] != registry_version(checkout):
            raise RuntimeError(f"unexpected registry version for {expected_name}")

    resolve = metadata.get("resolve") or {}
    by_id = {package["id"]: package for package in packages}
    for node in resolve.get("nodes", []):
        package = by_id.get(node["id"])
        if package:
            enabled = FORBIDDEN_FEATURES.intersection(node.get("features", []))
            if enabled:
                raise RuntimeError(
                    f"{package['name']} unexpectedly enabled private features: {sorted(enabled)}"
                )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--checkout", type=Path, required=True)
    parser.add_argument("--mode", choices=("checkout", "published"), default="published")
    parser.add_argument("--target-dir", type=Path)
    args = parser.parse_args()

    checkout = args.checkout.resolve()
    if not (checkout / "Cargo.toml").is_file():
        parser.error(f"not an upstream Cargo checkout: {checkout}")

    source_dir = Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix="au-consumer-smoke-") as temporary:
        outer = Path(temporary) / "consumer-workspace"
        write_external_workspace(source_dir, outer, checkout, args.mode)
        verify_manifest_inputs(outer, args.mode)

        if args.mode == "checkout":
            # Keep the upstream revision's locked third-party graph and only
            # extend it with the two external consumer package records.
            shutil.copyfile(checkout / "Cargo.lock", outer / "Cargo.lock")
            run(
                [
                    "cargo",
                    f"+{TOOLCHAIN}",
                    "metadata",
                    "--format-version",
                    "1",
                    "--manifest-path",
                    str(outer / "Cargo.toml"),
                ],
                cwd=outer,
                capture=True,
            )
        else:
            run(
                [
                    "cargo",
                    f"+{TOOLCHAIN}",
                    "generate-lockfile",
                    "--manifest-path",
                    str(outer / "Cargo.toml"),
                ],
                cwd=outer,
            )
        metadata_result = run(
            [
                "cargo",
                f"+{TOOLCHAIN}",
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--manifest-path",
                str(outer / "Cargo.toml"),
            ],
            cwd=outer,
            capture=True,
        )
        verify_metadata(json.loads(metadata_result.stdout), checkout, args.mode)

        target = args.target_dir.resolve() if args.target_dir else Path(temporary) / "target"
        run(
            [
                "cargo",
                f"+{TOOLCHAIN}",
                "build",
                "--locked",
                "--workspace",
                *(
                    [
                        "--features",
                        "consumer-smoke-thin-relay/early-handoff,consumer-smoke-thin-relay/peer-tunnel-smoke,"
                        "consumer-smoke-exit-cli/http-observation",
                    ]
                    if args.mode == "checkout"
                    else []
                ),
                "--manifest-path",
                str(outer / "Cargo.toml"),
                "--target-dir",
                str(target),
            ],
            cwd=outer,
        )
        executable_suffix = ".exe" if os.name == "nt" else ""
        thin_relay = target / "debug" / f"consumer-smoke-thin-relay{executable_suffix}"
        exit_cli = target / "debug" / f"consumer-smoke-exit-cli{executable_suffix}"
        # Registry 0.2.0 predates the split-directory selection contract.
        overlap = ["--overlap"] if args.mode == "checkout" else []
        run([str(thin_relay), str(exit_cli), *overlap], cwd=outer)

    print(f"external consumer smoke passed in {args.mode} mode", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as error:
        raise SystemExit(error.returncode)
