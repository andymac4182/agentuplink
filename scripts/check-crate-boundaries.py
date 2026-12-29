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
WORKSPACE_MANIFEST = ROOT / "Cargo.toml"
TOOLCHAIN_FILE = ROOT / "rust-toolchain.toml"
VENDOR = ROOT / "vendor"
# Our patched copies in `vendor/`, each with its exact version.
PATCHES = {"h3": "0.0.9", "h3-quinn": "0.0.12", "quinn-proto": "0.11.19"}
# A relay's WebSocket. `tokio-tungstenite` 0.30 brings its own beside it.
WEBSOCKET_PATCH = {"tungstenite": "0.29.0"}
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
    forbidden_direct: dict[str, frozenset[str]] = field(default_factory=dict)
    patches: dict[str, str] = field(default_factory=dict)
    features: dict[str, tuple[str, ...]] = field(default_factory=dict)
    no_default_features: frozenset[str] = frozenset()
    # Direct dependencies from the registry, at the version of our lock.
    registry: tuple[str, ...] = ()


def workspace_edition() -> str:
    """Use the root package edition for every independent consumer."""
    try:
        document = tomllib.loads(WORKSPACE_MANIFEST.read_text(encoding="utf-8"))
        edition = document["workspace"]["package"]["edition"]
    except (KeyError, OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read workspace edition from {WORKSPACE_MANIFEST}: {error}") from error
    if not isinstance(edition, str) or not edition:
        raise GateError(f"workspace edition is invalid in {WORKSPACE_MANIFEST}")
    return edition


def root_toolchain() -> str:
    """Pin Cargo invocations to the repository's Rust toolchain."""
    try:
        document = tomllib.loads(TOOLCHAIN_FILE.read_text(encoding="utf-8"))
        channel = document["toolchain"]["channel"]
    except (KeyError, OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read root toolchain from {TOOLCHAIN_FILE}: {error}") from error
    if not isinstance(channel, str) or not channel:
        raise GateError(f"root toolchain channel is invalid in {TOOLCHAIN_FILE}")
    return channel


def root_environment() -> dict[str, str]:
    env = os.environ.copy()
    # Independent roots do not inherit Cargo's workspace toolchain discovery.
    # Always use the checked-in pin (currently Rust 1.100.1), including CI.
    env["RUSTUP_TOOLCHAIN"] = root_toolchain()
    return env


DEVICE_SOURCE = """\
fn main() {
    let _: Option<tunnel_exit_node::ConnectOptions> = None;
    let _: Option<tunnel_exit_node::ConnectCancellation> = None;
    let _: Option<tunnel_identity::TlsIdentity> = None;
    let _: Option<tunnel_device_key::HardwareKey> = None;
    let _ = tunnel_exit_node::DeviceKeyPolicy::RequireHardware;
    let _ = tunnel_exit_node::credentials::generate_device_csr_with_policy;
    let _ = tunnel_exit_node::credentials::PinnedCredentials::from_device_key;
    let _: Option<tunnel_identity::SpkiSha256> = None;
    let _: Option<tunnel_fs_core::VirtualPath> = None;
    let _: Option<tunnel_fs_ninep::record::Record> = None;
    let _: Option<tunnel_fs_ninep::record::RecordDecoder> = None;
    let _ = tunnel_identity::spki_sha256_from_der(&[]);
    let _ = tunnel_identity::load_direct_device_client_config_from_pem_with_alpn;
    let _ = tunnel_identity::load_direct_device_server_config_from_pem_with_alpn;
    let _ = tunnel_identity::KeyProofSigner::new_ml_dsa_65;
    let _ = tunnel_identity::KeyProofVerifier::from_ml_dsa_65_client_ca_pem;
    let _ = tunnel_identity::require_ml_dsa_65_root_certificates;
    let _ = tunnel_identity::verify_ml_dsa_65_device_certificate_chain_pem;
    let _ = tunnel_identity::process_provider_is_aws_lc_rs;
    let _: Option<tunnel_fs_provider::record::RecordDecoder> =
        None::<tunnel_fs_ninep::record::RecordDecoder>;
    let _ = tunnel_fs_core::default_limits();
    let _ = tunnel_fs_provider::default_limits();
}
"""

CALLER_SOURCE = """\
fn main() {
    let _: Option<tunnel_caller::Caller> = None;
    let _: Option<tunnel_caller::CallerConfig> = None;
    let _: Option<tunnel_caller::Origin> = None;
    let _: Option<tunnel_caller::Trust> = None;
    let _: Option<tunnel_caller::Target> = None;
    let _: Option<tunnel_caller::ServiceRoute> = None;
    let _: Option<tunnel_caller::CallRequest> = None;
    let _: Option<tunnel_caller::CallResponse> = None;
    fn shared<T: Clone + Send + Sync>() {}
    shared::<tunnel_caller::Http2Caller>();
    let _ = tunnel_caller::Caller::connect_http2;
    let _ = tunnel_caller::Caller::connect_http2_pool;
    let _ = tunnel_caller::Http2Caller::call;
    let _ = tunnel_caller::Http2Caller::active_connections;
    let _ = tunnel_caller::Http2CallError::Busy;
    let _: usize = tunnel_caller::HTTP2_MAX_IN_FLIGHT;
    let _: Option<tunnel_http_forward::Profile> = None;
    let _ = tunnel_identity::process_provider_is_aws_lc_rs;
    let _ = tunnel_identity::require_ml_dsa_65_root_certificates;
}
"""

CUA_DEVICE_SOURCE = """\
fn main() {
    let _: Option<tunnel_exit_node::ConnectOptions> = None;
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

RELAY_ENGINE_SOURCE = """\
use std::sync::Arc;

struct Host;

impl tunnel_relay_engine::RelayExtension for Host {
    fn is_shared_user(&self, _: &tunnel_catalog::AuthenticatedConsumer) -> bool {
        false
    }
    fn write_metrics(&self, _: &mut tunnel_relay_engine::MetricsText) {}
}

fn main() {
    // A program adds itself through the options, never through a dependency.
    let _: Arc<dyn tunnel_relay_engine::RelayExtension> = Arc::new(Host);
    let _: Arc<dyn tunnel_relay_engine::RelayExtension> =
        Arc::new(tunnel_relay_engine::NoExtension);
    let _: Option<tunnel_relay_engine::RelayOptions> = None;
    let _: Option<tunnel_relay_engine::RelayLimits> = None;
    let _: Option<tunnel_relay_engine::Relay> = None;
    let _: Option<tunnel_relay_engine::RunningRelay> = None;
    let _: Option<tunnel_relay_engine::RelayHandle> = None;
    let _: Option<tunnel_relay_engine::EmbeddedIngress> = None;
    let _: Option<tunnel_relay_engine::RelayReadiness> = None;
    let _: Option<tunnel_relay_engine::composition::PublicListeners> = None;
    let _: Option<tunnel_relay_engine::peer_runtime::PeerRuntime> =
        None::<tunnel_cluster_runtime::peer_runtime::PeerRuntime>;
    let _: Option<tunnel_transport::TlsIdentity> = None;
}
"""

CHILD_PROCESS_SOURCE = """\
fn main() {
    let phase = tunnel_child_process::ChildPhase::Running;
    let next = phase.on_event(tunnel_child_process::ChildTransition::KillRequested);
    assert_eq!(next, Ok(tunnel_child_process::ChildPhase::KillRequested));
    let _ = tunnel_child_process::PhaseCell::default();
    let _ = tunnel_child_process::ChildCounters::default();
    let _: Option<tunnel_child_process::ProcessSpec<'_>> = None;
    let _: Option<tunnel_child_process::SupervisedChild> = None;
    let _: Option<tunnel_child_process::StdioChild> = None;
    let _ = tunnel_child_process::ChildEnd::<()>::OversizedLine;
    let _ = tunnel_child_process::DrainStream::Stderr;
    let _: usize = tunnel_child_process::STDIN_QUEUE + tunnel_child_process::STDOUT_QUEUE;
    let _ = tunnel_child_process::spawn_process_group;
    let _ = tunnel_child_process::supervise;
}
"""

CLUSTER_RUNTIME_SOURCE = """\
fn main() {
    let _: Option<tunnel_cluster_runtime::ClusterConfig> = None;
    let _: Option<tunnel_cluster_runtime::MembershipRuntime> = None;
    let _: Option<tunnel_cluster_runtime::MembershipRuntimeHandle> = None;
    let _: Option<tunnel_cluster_runtime::MembershipReadiness> = None;
    let _: Option<tunnel_cluster_runtime::PeerRuntime> = None;
    let _: Option<tunnel_cluster_runtime::PeerReadiness> = None;
    let _: Option<tunnel_cluster_runtime::PeerReadinessSnapshot> = None;
    let _: Option<tunnel_cluster_runtime::RecoveryWorkflowConfig> = None;
    let _: Option<tunnel_cluster_runtime::RelayLiveness> = None;
    let _: Option<tunnel_cluster_runtime::routing::OwnerScope> = None;
    let _: Option<tunnel_cluster_runtime::routing::OwnerRouter> = None;
    let _ = tunnel_cluster_runtime::monotonic_millis;
    let _: Option<tunnel_cluster::membership::MembershipRecord> = None;
    let _: Option<tunnel_catalog::OwnerToken> = None;
    let _: Option<tunnel_transport::PeerClient> = None;
}
"""

EXIT_CORE_SOURCE = """\
fn main() {
    let _: Option<tunnel_exit_core::SessionConnectOptions> = None;
    let _: Option<tunnel_exit_core::SessionConfig> = None;
    let _: Option<tunnel_exit_core::ConnectionHandle> = None;
    let _: Option<tunnel_exit_core::ConnectionStatus> = None;
    let _: Option<tunnel_exit_core::ConnectCancellation> = None;
    let _: Option<tunnel_exit_core::DeviceTransport> = None;
    let _: Option<tunnel_exit_core::ServiceHandlers> = None;
    let _: Option<tunnel_exit_core::DefaultStatusProjection> = None;
    let _ = tunnel_exit_core::ConnectionTransport::WebSocket;
    let _ = tunnel_exit_core::Readiness::Connecting;
    let _ = tunnel_exit_core::connect_session;
    let _ = tunnel_exit_core::max_candidate_dials(std::time::Duration::from_secs(5));
    let _: Option<tunnel_protocol::Frame> = None;
    let _: Option<tunnel_identity::TlsIdentity> = None;
    let _: Option<tunnel_http_bridge::Profile> = None;
}
"""


# A pool of links over no transport at all, from outside the workspace.
MESH_CORE_SOURCE = """\
use mesh_transport::pool::{self, LinkUsage, Pool, PoolAdapter, PoolError, PoolLink};

struct Link {
    usage: LinkUsage,
    cancel: tokio_util::sync::CancellationToken,
}

impl PoolLink for Link {
    type Error = PoolError;
    fn usage(&self) -> &LinkUsage {
        &self.usage
    }
    fn cancelled(&self) -> &tokio_util::sync::CancellationToken {
        &self.cancel
    }
    fn is_closed(&self) -> bool {
        self.cancel.is_cancelled()
    }
    fn close(&self) {
        self.cancel.cancel();
    }
    async fn shutdown(&self, _: tokio::time::Instant) -> Result<(), PoolError> {
        self.close();
        Ok(())
    }
}

struct Trust;

impl pool::Admission<Link> for Trust {
    fn admits(&self, _: &Link) -> bool {
        true
    }
}

struct Adapter;

impl PoolAdapter for Adapter {
    type Destination = &'static str;
    type Policy = &'static str;
    type Link = Link;
    type Admission = Trust;
}

fn main() {
    let _: Option<Pool<Adapter>> = None;
    let _: Option<mesh_transport::pins::PinUpdates<u8>> = None;
    let _: Option<mesh_transport::flow::StreamLease> = None;
    let _ = mesh_transport::ListenerTimeouts::default();
}
"""

MESH_HTTP3_SOURCE = """\
fn main() {
    let _: Option<mesh_transport::flow::PeerWindows> = None;
    let _: Option<mesh_transport::h3_body::Error> = None;
    let _: Option<mesh_transport::pool::PoolLimits> = None;
}
"""

MESH_HTTP2_SOURCE = """\
fn main() {
    let _: Option<mesh_transport::http2::ClientTls> = None;
    let _: Option<mesh_transport::http2::ServerTls> = None;
    let _: Option<mesh_transport::http2::Error> = None;
    let _ = mesh_transport::http2::Limits::default();
}
"""


def names(*names: str) -> frozenset[str]:
    return frozenset(names)


RELAY_STACK = names("axum", "tunnel-relay", "tunnel-relay-engine", "tunnel-transport", *PATCHES, "quinn")
# Products build on the mesh crates, never the other way round.
MESH_FORBIDDEN = names("axum", "hyper", "redis", "rustls", "tunnel-identity", "tunnel-protocol", "tunnel-transport")
MESH_HTTP2_FORBIDDEN = (MESH_FORBIDDEN - names("rustls")) | names(
    "h3", "h3-quinn", "quinn", "quinn-proto"
)

FIXTURES = (
    Fixture(
        "m0-20-device-consumer",
        ("tunnel-exit-node", "tunnel-device-key", "tunnel-identity", "tunnel-fs-core", "tunnel-fs-ninep", "tunnel-fs-provider"),
        DEVICE_SOURCE,
        {"tunnel-exit-node": names("tunnel-device-key", "tunnel-identity", "tunnel-fs-ninep")},
        {},
        {
            "tunnel-exit-node": RELAY_STACK | names("tunnel-cua-device", "tunnel-cua-fixture", "tunnel-masque"),
            "tunnel-identity": RELAY_STACK | names("tokio", "tunnel-device-key"),
            "tunnel-device-key": RELAY_STACK | names("tokio", "tunnel-exit-node", "tunnel-identity", "tunnel-catalog"),
        },
    ),
    Fixture(
        "m0-20-cua-device-consumer",
        ("tunnel-exit-node", "tunnel-cua-device"),
        CUA_DEVICE_SOURCE,
        {"tunnel-exit-node": names("tunnel-cua-device")},
        {},
        {"tunnel-exit-node": RELAY_STACK | names("tunnel-cua-fixture")},
        features={"tunnel-exit-node": ("cua",)},
    ),
    Fixture(
        "m0-23-masque-consumer",
        ("tunnel-exit-node", "tunnel-masque"),
        """fn main() {
    let _ = tunnel_exit_node::ConnectionTransport::Masque;
    let _ = tunnel_exit_node::ConnectionTransport::MasqueH2;
    let _ = tunnel_exit_node::ConnectionTransport::Auto;
    let _ = tunnel_masque::connect;
    let _ = tunnel_masque::connect_h2;
    let _ = tunnel_masque::Role::Data;
    let _: Option<tunnel_masque::Socket> = None;
}
""",
        {"tunnel-exit-node": names("tunnel-masque"), "tunnel-masque": names("tunnel-identity")},
        {"tunnel-masque": names(*PATCHES)},
        {
            package: names("axum", "tunnel-relay", "tunnel-relay-engine", "tunnel-transport", "tunnel-cua-fixture")
            for package in ("tunnel-exit-node", "tunnel-masque")
        },
        patches=PATCHES,
        features={"tunnel-exit-node": ("masque",)},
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
        {"tunnel-relay": names("tunnel-relay-engine", "tunnel-transport")},
        {"tunnel-relay": names("tunnel-fs-ninep", "tunnel-masque", *PATCHES)},
        {"tunnel-relay": names("tunnel-fs-provider", "tunnel-fs-host", "tunnel-device-key")},
        patches=PATCHES | WEBSOCKET_PATCH,
    ),
    Fixture(
        "m0-24-caller-consumer",
        ("tunnel-caller", "tunnel-http-forward", "tunnel-identity"),
        CALLER_SOURCE,
        {"tunnel-caller": names("tunnel-http-forward", "tunnel-identity")},
        {},
        {
            "tunnel-caller": RELAY_STACK | names(
                "tunnel-exit-node",
                "tunnel-masque",
                "tunnel-catalog",
                "tunnel-cluster",
                "tunnel-cua-device",
                "tunnel-cua-fixture",
                "tunnel-fs-host",
                "tunnel-fs-provider",
            ),
        },
    ),
    Fixture(
        "m0-25-child-process-consumer",
        ("tunnel-child-process",),
        CHILD_PROCESS_SOURCE,
        {"tunnel-child-process": names("tunnel-deadman")},
        {},
        {
            "tunnel-child-process": names(
                "axum",
                "hyper",
                "rustls",
                "quinn",
                "h3",
                "tunnel-protocol",
                "tunnel-relay",
                "tunnel-relay-engine",
                "tunnel-exit-node",
            ),
        },
    ),
    Fixture(
        "m0-25-cluster-runtime-consumer",
        ("tunnel-cluster-runtime", "tunnel-cluster", "tunnel-catalog", "tunnel-transport"),
        CLUSTER_RUNTIME_SOURCE,
        {"tunnel-cluster-runtime": names("tunnel-cluster", "tunnel-catalog", "tunnel-transport")},
        {"tunnel-cluster-runtime": names(*PATCHES)},
        {
            "tunnel-cluster-runtime": names(
                "tunnel-http-bridge",
                "tunnel-fs-core",
                "tunnel-fs-ninep",
                "tunnel-fs-provider",
                "tunnel-fs-host",
                "tunnel-public",
                "t3-connect",
                "tunnel-relay",
                "tunnel-relay-engine",
                "tunnel-exit-node",
            ),
        },
        # `tunnel-cluster-runtime` itself must not depend on `axum`; `axum` and
        # `WEBSOCKET_PATCH` enter transitively only because `tunnel-transport`
        # still bundles its public listener alongside the HTTP/3 peer driver.
        forbidden_direct={"tunnel-cluster-runtime": names("axum")},
        patches=PATCHES | WEBSOCKET_PATCH,
    ),
    Fixture(
        "m0-25-relay-engine-consumer",
        ("tunnel-relay-engine", "tunnel-cluster-runtime", "tunnel-catalog", "tunnel-transport"),
        RELAY_ENGINE_SOURCE,
        {
            "tunnel-relay-engine": names(
                "axum",
                "tunnel-cluster-runtime",
                "tunnel-fs-ninep",
                "tunnel-http-forward",
                "tunnel-masque",
                "tunnel-transport",
            ),
        },
        {"tunnel-relay-engine": names(*PATCHES)},
        {
            "tunnel-relay-engine": names(
                # The product built on the engine, and what only it may add.
                "tunnel-relay",
                "tunnel-public",
                "t3-connect",
                "tunnel-acp",
                "tunnel-cua",
                # The binary's own work: files, logs and made certificates.
                "toml",
                "tracing-subscriber",
                "rcgen",
                # The device side.
                "tunnel-exit-node",
                "tunnel-exit-core",
                "tunnel-device-key",
                "tunnel-deadman",
                "tunnel-fs-provider",
                "tunnel-fs-host",
            ),
        },
        patches=PATCHES | WEBSOCKET_PATCH,
    ),
    Fixture(
        "mesh-transport-core-consumer",
        ("mesh-transport",),
        MESH_CORE_SOURCE,
        {"mesh-transport": names("mesh-http", "tokio", "tokio-util")},
        {},
        {"mesh-transport": MESH_FORBIDDEN | names(*PATCHES, "quinn")},
        no_default_features=names("mesh-transport"),
        registry=("tokio", "tokio-util"),
    ),
    Fixture(
        "mesh-transport-http3-consumer",
        ("mesh-transport",),
        MESH_HTTP3_SOURCE,
        {"mesh-transport": names("h3", "quinn")},
        {},
        {"mesh-transport": MESH_FORBIDDEN},
        patches={name: PATCHES[name] for name in ("h3", "quinn-proto")},
    ),
    Fixture(
        "mesh-transport-http2-consumer",
        ("mesh-transport",),
        MESH_HTTP2_SOURCE,
        {
            "mesh-transport": names(
                "bytes", "h2", "http", "rustls", "tokio", "tokio-rustls", "tokio-util"
            ),
        },
        {},
        {"mesh-transport": MESH_HTTP2_FORBIDDEN},
        no_default_features=names("mesh-transport"),
        features={"mesh-transport": ("http2",)},
    ),
    Fixture(
        "m0-25-exit-core-consumer",
        ("tunnel-exit-core", "tunnel-protocol", "tunnel-identity", "tunnel-http-bridge"),
        EXIT_CORE_SOURCE,
        {"tunnel-exit-core": names("tunnel-protocol", "tunnel-identity", "tunnel-http-bridge")},
        {},
        {
            "tunnel-exit-core": names(
                "axum",
                "quinn",
                "h3",
                "tunnel-relay",
                "tunnel-relay-engine",
                "tunnel-transport",
                "tunnel-mcp-export",
                "tunnel-acp-export",
                "tunnel-fs-core",
                "tunnel-fs-ninep",
                "tunnel-fs-provider",
                "tunnel-fs-host",
                "tunnel-cua",
                "tunnel-cua-device",
                "tunnel-cua-export",
                "tunnel-cua-fixture",
                "tunnel-sealed",
                "tunnel-deadman",
                "tunnel-device-key",
                "tunnel-masque",
            ),
        },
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
        f"edition = {json.dumps(workspace_edition())}",
        "publish = false",
        "",
        "[dependencies]",
    ]
    for name in fixture.dependencies:
        path = json.dumps(str(ROOT / "crates" / name))
        features = json.dumps(fixture.features.get(name, ()))
        default = json.dumps(name not in fixture.no_default_features)
        lines.append(f"{name} = {{ path = {path}, default-features = {default}, features = {features} }}")
    lines += [f'{name} = "*"' for name in fixture.registry]
    if fixture.patches:
        lines += ["", "[patch.crates-io]"] + [
            f'{name} = {{ path = {json.dumps(str(VENDOR / name))} }}' for name in fixture.patches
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
        # Cargo runs outside ROOT for the consumer. Rustup would otherwise
        # ignore the workspace pin and silently pick the host default.
        env = root_environment()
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
            for package in (
                set(fixture.dependencies)
                | set(fixture.direct)
                | set(fixture.present)
                | set(fixture.forbidden)
                | set(fixture.forbidden_direct)
            )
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
        for package, forbidden in fixture.forbidden_direct.items():
            present = forbidden & graph[package][1]
            if present:
                raise GateError(
                    f"{fixture.name}: {package} reached forbidden direct dependencies {sorted(present)}"
                )

        # Exactly these, so any other patched copy fails too.  A registry
        # copy that the repository's lock does not record failed as drift.
        vendored = {
            (package["name"], package["version"], str(Path(package["manifest_path"]).resolve()))
            for package in document["packages"]
            if package["source"] is None and Path(package["manifest_path"]).resolve().is_relative_to(VENDOR)
        }
        expected = {
            (name, version, str((VENDOR / name / "Cargo.toml").resolve()))
            for name, version in fixture.patches.items()
        }
        if vendored != expected:
            raise GateError(f"{fixture.name}: patched crates {sorted(vendored)}, expected {sorted(expected)}")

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
        packages, direct = tree(args.cargo, ROOT, "tunnel-authority", args.target, root_environment())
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
