#!/usr/bin/env python3
"""M0-20: check reusable crates from independent, locked Cargo roots.

Each fixture copies the virtual workspace lock into a temporary root. Cargo
normalizes that copy offline so the temporary package can be added, then the
gate repeats metadata and tree resolution with ``--locked --offline``. Registry
tuples must already occur in the repository lock. The default is graph-only;
``--compile`` also checks every fixture. Nothing is written to the checkout.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass, field
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LOCK = ROOT / "Cargo.lock"
VENDOR = ROOT / "vendor"
PATCHES = ("h3", "h3-quinn", "quinn-proto")
TREE_LINE = re.compile(r"^(\d+)([A-Za-z0-9_-]+) v\S+")


class GateError(RuntimeError):
    pass


@dataclass(frozen=True)
class Fixture:
    name: str
    dependencies: tuple[str, ...]
    source: str
    direct: dict[str, frozenset[str]]
    present: dict[str, frozenset[str]]
    forbidden: dict[str, frozenset[str]]
    patches: bool = False
    features: dict[str, tuple[str, ...]] = field(default_factory=dict)


DEVICE_SOURCE = """\
fn main() {
    let _: Option<tunnel_client::ConnectOptions> = None;
    let _: Option<tunnel_client::ConnectCancellation> = None;
    let _: Option<tunnel_identity::TlsIdentity> = None;
    let _: Option<tunnel_device_key::HardwareKey> = None;
    let _ = tunnel_client::DeviceKeyPolicy::RequireHardware;
    let _ = tunnel_client::credentials::generate_device_csr_with_policy;
    let _ = tunnel_client::credentials::PinnedCredentials::from_device_key;
    let _: Option<tunnel_identity::SpkiSha256> = None;
    let _: Option<tunnel_fs_core::VirtualPath> = None;
    let _: Option<tunnel_fs_ninep::record::Record> = None;
    let _: Option<tunnel_fs_ninep::record::RecordDecoder> = None;
    let _ = tunnel_identity::spki_sha256_from_der(&[]);
    let _: Option<tunnel_fs_provider::record::RecordDecoder> =
        None::<tunnel_fs_ninep::record::RecordDecoder>;
    let _ = tunnel_fs_core::default_limits();
    let _ = tunnel_fs_provider::default_limits();
}
"""

CUA_DEVICE_SOURCE = """\
fn main() {
    let _: Option<tunnel_client::ConnectOptions> = None;
    let _: Option<tunnel_cua_device::DeviceState> = None;
    let _: Option<tunnel_cua_device::Dispatcher> = None;
}
"""

SERVICES_SOURCE = """\
fn profiles() -> (
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
    Result<tunnel_http_forward::Profile, tunnel_http_forward::PolicyError>,
) {
    (
        tunnel_mcp::McpProfile::V2026_07_28.policies(tunnel_mcp::McpLimits::default()),
        tunnel_acp::AcpProfile::HttpV1.policies(tunnel_acp::AcpLimits::default()),
        tunnel_cua::CuaProfile::ComputerV1.policies(tunnel_cua::CuaLimits::default()),
    )
}

fn main() {
    let _: Option<tunnel_http_forward::Profile> = None;
    let _ = profiles();
}
"""

CLUSTER_SOURCE = """\
fn main() {
    let _: Option<tunnel_authority_core::AuthenticatedConsumer> = None;
    let _: Option<tunnel_authority_core::OwnerToken> = None;
    let _: Option<tunnel_authority_core::ValidatedAccessToken> = None;
    let _: Option<tunnel_cluster::membership::MembershipRecord> = None;
    let _: String = tunnel_cluster::membership::spki_sha256_hex(&[]);
}
"""

RELAY_SOURCE = """\
fn main() {
    let _: Option<tunnel_relay::RelayOptions> = None;
    let _: Option<tunnel_relay::EmbeddedIngress> = None;
    let _: Option<tunnel_relay::RelayReadiness> = None;
    // These must remain the same Rust types across the compatibility imports.
    let _: Option<tunnel_transport::TlsIdentity> = None::<tunnel_identity::TlsIdentity>;
    let _: Option<tunnel_transport::StagedPeerIdentity> =
        None::<tunnel_identity::peer::StagedPeerIdentity>;
    let _: Option<tunnel_catalog::OwnerToken> = None::<tunnel_authority_core::OwnerToken>;
    let _: Option<tunnel_catalog::ValidatedAccessToken> =
        None::<tunnel_authority_core::ValidatedAccessToken>;
    let _: Option<tunnel_catalog::SignedRecoveryApproval> =
        None::<tunnel_authority_core::recovery::SignedRecoveryApproval>;
    let _: Option<tunnel_http_bridge::Profile> = None::<tunnel_http_forward::Profile>;
    let _: Option<tunnel_fs_ninep::record::Record> = None;
}
"""


def names(*names: str) -> frozenset[str]:
    return frozenset(names)


RELAY_STACK = names("axum", "tunnel-relay", "tunnel-transport", *PATCHES, "quinn")

FIXTURES = (
    Fixture(
        "m0-20-device-consumer",
        ("tunnel-client", "tunnel-device-key", "tunnel-identity", "tunnel-fs-core", "tunnel-fs-ninep", "tunnel-fs-provider"),
        DEVICE_SOURCE,
        {"tunnel-client": names("tunnel-device-key", "tunnel-identity", "tunnel-fs-ninep")},
        {},
        {
            "tunnel-client": RELAY_STACK | names("tunnel-cua-device", "tunnel-cua-fixture", "tunnel-masque"),
            "tunnel-identity": RELAY_STACK | names("tokio", "tunnel-device-key"),
            "tunnel-device-key": RELAY_STACK | names("tokio", "tunnel-client", "tunnel-identity", "tunnel-catalog"),
        },
    ),
    Fixture(
        "m0-20-cua-device-consumer",
        ("tunnel-client", "tunnel-cua-device"),
        CUA_DEVICE_SOURCE,
        {"tunnel-client": names("tunnel-cua-device")},
        {},
        {"tunnel-client": RELAY_STACK | names("tunnel-cua-fixture")},
        features={"tunnel-client": ("cua",)},
    ),
    Fixture(
        "m0-23-masque-consumer",
        ("tunnel-client", "tunnel-masque"),
        """fn main() {
    let _ = tunnel_client::ConnectionTransport::Masque;
    let _ = tunnel_client::ConnectionTransport::MasqueH2;
    let _ = tunnel_client::ConnectionTransport::Auto;
    let _ = tunnel_masque::connect;
    let _ = tunnel_masque::connect_h2;
    let _ = tunnel_masque::Role::Data;
    let _: Option<tunnel_masque::Socket> = None;
}
""",
        {"tunnel-client": names("tunnel-masque"), "tunnel-masque": names("tunnel-identity")},
        {"tunnel-masque": names(*PATCHES)},
        {
            package: names("axum", "tunnel-relay", "tunnel-transport", "tunnel-cua-fixture")
            for package in ("tunnel-client", "tunnel-masque")
        },
        patches=True,
        features={"tunnel-client": ("masque",)},
    ),
    Fixture(
        "m0-20-services-consumer",
        ("tunnel-mcp", "tunnel-acp", "tunnel-cua", "tunnel-http-forward"),
        SERVICES_SOURCE,
        {
            package: names("tunnel-http-forward")
            for package in ("tunnel-mcp", "tunnel-acp", "tunnel-cua")
        },
        {},
        {
            package: names("tokio", "tunnel-http-bridge", "tunnel-transport", "tunnel-protocol")
            for package in ("tunnel-mcp", "tunnel-acp", "tunnel-cua")
        },
    ),
    Fixture(
        "m0-20-cluster-consumer",
        ("tunnel-cluster", "tunnel-authority-core"),
        CLUSTER_SOURCE,
        {"tunnel-cluster": names("tunnel-authority-core")},
        {},
        {
            package: names("redis", "jsonwebtoken", "tokio", "tunnel-catalog", "rustls") | RELAY_STACK
            for package in ("tunnel-cluster", "tunnel-authority-core")
        },
    ),
    Fixture(
        "m0-20-relay-consumer",
        (
            "tunnel-relay", "tunnel-fs-ninep", "tunnel-transport", "tunnel-identity",
            "tunnel-catalog", "tunnel-authority-core", "tunnel-http-bridge", "tunnel-http-forward",
        ),
        RELAY_SOURCE,
        {"tunnel-relay": names("tunnel-transport", "tunnel-fs-ninep", "tunnel-masque")},
        {"tunnel-relay": names(*PATCHES)},
        {"tunnel-relay": names("tunnel-fs-provider", "tunnel-fs-host", "tunnel-device-key")},
        patches=True,
    ),
)


def run(cargo: str, args: list[str], cwd: Path, env: dict[str, str]) -> str:
    command = [cargo, *args]
    result = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True)
    if result.returncode:
        output = (result.stdout + result.stderr).strip().splitlines()
        raise GateError(f"Cargo failed ({result.returncode}): {' '.join(command)}\n" + "\n".join(output[-30:]))
    return result.stdout


def lock_records(path: Path) -> set[tuple[str, str, str | None, str | None]]:
    try:
        packages = tomllib.loads(path.read_text(encoding="utf-8")).get("package", [])
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot parse Cargo.lock: {path}: {error}") from error
    return {
        (package["name"], package["version"], package.get("source"), package.get("checksum"))
        for package in packages
    }


def metadata(cargo: str, root: Path, env: dict[str, str]) -> dict:
    run(cargo, ["metadata", "--offline", "--format-version", "1"], root, env)
    try:
        return json.loads(run(cargo, ["metadata", "--locked", "--offline", "--format-version", "1"], root, env))
    except json.JSONDecodeError as error:
        raise GateError(f"Cargo metadata was not JSON: {error}") from error


def tree(cargo: str, root: Path, package: str, target: str | None, env: dict[str, str]) -> tuple[set[str], set[str]]:
    args = ["tree", "--locked", "--offline"]
    if target:
        args += ["--target", target]
    args += ["--edges", "normal", "--prefix", "depth", "--no-dedupe", "--format", "{p}", "-p", package]
    names: set[str] = set()
    direct: set[str] = set()
    for line in run(cargo, args, root, env).splitlines():
        match = TREE_LINE.match(line)
        if match:
            depth, name = int(match[1]), match[2]
            names.add(name)
            if depth == 1:
                direct.add(name)
    if package not in names:
        raise GateError(f"cargo tree omitted {package}")
    return names, direct


def manifest(fixture: Fixture) -> str:
    lines = [
        "[package]",
        f"name = {json.dumps(fixture.name)}",
        'version = "0.0.0"',
        'edition = "2024"',
        "publish = false",
        "",
        "[dependencies]",
    ]
    for name in fixture.dependencies:
        path = json.dumps(str(ROOT / "crates" / name))
        features = json.dumps(fixture.features.get(name, ()))
        lines.append(f"{name} = {{ path = {path}, features = {features} }}")
    if fixture.patches:
        lines += ["", "[patch.crates-io]"] + [
            f'{name} = {{ path = {json.dumps(str(VENDOR / name))} }}' for name in PATCHES
        ]
    return "\n".join(lines) + "\n"


def check_fixture(
    fixture: Fixture,
    seed: set[tuple[str, str, str | None, str | None]],
    cargo: str,
    target: str | None,
    compile_fixture: bool,
    target_dir: Path,
) -> None:
    with tempfile.TemporaryDirectory(prefix=fixture.name + "-") as directory:
        root = Path(directory)
        (root / "src").mkdir()
        (root / "Cargo.toml").write_text(manifest(fixture), encoding="utf-8")
        (root / "src" / "main.rs").write_text(fixture.source, encoding="utf-8")
        shutil.copy2(LOCK, root / "Cargo.lock")
        env = os.environ.copy()
        # Cargo runs outside ROOT for the consumer. Rustup would otherwise
        # ignore the workspace pin and silently pick the host default.
        toolchain = tomllib.loads((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
        env.setdefault("RUSTUP_TOOLCHAIN", toolchain["toolchain"]["channel"])
        env["CARGO_TARGET_DIR"] = str(target_dir)

        document = metadata(cargo, root, env)
        resolved = lock_records(root / "Cargo.lock")
        allowed = {record for record in seed if record[2] and record[2].startswith("registry+")}
        drift = sorted(record for record in resolved if record[2] and record[2].startswith("registry+") and record not in allowed)
        if drift:
            raise GateError("offline lock selected unrecorded packages: " + ", ".join(f"{n} {v}" for n, v, _, _ in drift))
        packages = {package["name"] for package in document.get("packages", [])}
        missing = set(fixture.dependencies) - packages
        if missing:
            raise GateError(f"{fixture.name}: metadata omitted {', '.join(sorted(missing))}")

        graph = {
            package: tree(cargo, root, package, target, env)
            for package in set(fixture.dependencies) | set(fixture.direct) | set(fixture.present) | set(fixture.forbidden)
        }
        for package, required in fixture.direct.items():
            names, direct = graph[package]
            if required - names or required - direct:
                raise GateError(f"{fixture.name}: {package} lost direct edges {sorted(required - direct)}")
        for package, required in fixture.present.items():
            missing = required - graph[package][0]
            if missing:
                raise GateError(f"{fixture.name}: {package} lost transitive edges {sorted(missing)}")
        for package, forbidden in fixture.forbidden.items():
            present = forbidden & graph[package][0]
            if present:
                raise GateError(f"{fixture.name}: {package} reached forbidden dependencies {sorted(present)}")

        if fixture.patches:
            for name in PATCHES:
                resolved_paths = {
                    Path(package["manifest_path"]).resolve()
                    for package in document["packages"]
                    if package["name"] == name
                }
                expected = (VENDOR / name / "Cargo.toml").resolve()
                if resolved_paths != {expected}:
                    raise GateError(f"{fixture.name}: {name} resolved from {sorted(resolved_paths)}, expected {expected}")

        if compile_fixture:
            args = ["check", "--locked", "--offline", "--manifest-path", str(root / "Cargo.toml")]
            if target:
                args += ["--target", target]
            run(cargo, args, root, env)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--target", help="target triple for cargo tree and cargo check")
    parser.add_argument("--compile", action="store_true", help="also run locked offline cargo check")
    args = parser.parse_args(argv)
    if not LOCK.is_file():
        raise GateError(f"missing repository lockfile: {LOCK}")
    seed = lock_records(LOCK)
    with tempfile.TemporaryDirectory(prefix="m0-20-cargo-target-") as target_dir:
        # The authority is a binary and cannot be an external dependency.
        packages, direct = tree(args.cargo, ROOT, "tunnel-authority", args.target, os.environ.copy())
        if "tunnel-identity" not in direct or packages & RELAY_STACK:
            raise GateError(f"authority must use identity without relay transport: {sorted(packages & RELAY_STACK)}")
        for fixture in FIXTURES:
            check_fixture(fixture, seed, args.cargo, args.target, args.compile, Path(target_dir))
            mode = "metadata/tree/check" if args.compile else "metadata/tree"
            print(f"PASS {fixture.name} ({mode}, locked offline)")
    print(f"PASS M0-20 crate boundaries ({len(FIXTURES)} independent consumers)")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (GateError, OSError) as error:
        print(f"FAIL M0-20 crate boundaries: {error}", file=sys.stderr)
        raise SystemExit(1)
