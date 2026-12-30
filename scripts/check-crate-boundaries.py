#!/usr/bin/env python3
"""M0-20: check reusable crates from independent, locked Cargo roots.

Each fixture copies the virtual workspace lock into a temporary root. Cargo
normalizes that copy offline so the temporary package can be added, then the
gate repeats metadata and tree resolution with ``--locked --offline``. Registry
tuples must already occur in the repository lock. The default is graph-only;
``--compile`` also checks every fixture. ``--mesh-msrv`` selects the standalone
cache and transport matrix on Rust 1.95.0. ``--evidence-json`` emits the exact
normal trees, requested features, candidate digests, toolchain, and deny rules.
Nothing is written to the checkout unless a caller explicitly chooses a path
inside it for evidence or ``--target-dir``. A persistent target is serialized
between invocations and records the most recent compiler context. Use
``--report-build-states`` on matched cold and warm runs to record elapsed time
and Cargo's Fresh, Checking, and Compiling units.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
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
TARGET_CONTEXT = ".check-crate-boundaries-context.json"
TARGET_LOCK = ".check-crate-boundaries.lock"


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
    registry_features: dict[str, tuple[str, ...]] = field(default_factory=dict)
    registry_no_default_features: frozenset[str] = frozenset()
    # Features required to remain declared for these isolated consumer rows.
    pending_features: tuple[tuple[str, str], ...] = ()
    enabled_features: dict[str, frozenset[str]] = field(default_factory=dict)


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


def root_environment(channel: str | None = None) -> dict[str, str]:
    env = os.environ.copy()
    # Independent roots do not inherit Cargo's workspace toolchain discovery.
    # Use the checked-in pin by default; mesh qualification selects Rust 1.95.
    env["RUSTUP_TOOLCHAIN"] = channel or root_toolchain()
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
    let _: Option<mesh_transport::http3::PeerClient> = None;
    let _: Option<mesh_transport::http3::ClientTls> = None;
    let _: Option<mesh_transport::http3::ServerTls> = None;
    let _: Option<mesh_transport::pool::PoolLimits> = None;
}
"""

MESH_CACHE_SOURCE = """\
fn main() {
    let _: Option<mesh_cache_distributed::MemoryStore> = None;
}
"""


def names(*names: str) -> frozenset[str]:
    return frozenset(names)


RELAY_STACK = names("axum", "tunnel-relay", "tunnel-relay-engine", "tunnel-transport", *PATCHES, "quinn")
# Products build on the mesh crates, never the other way round.
MESH_FORBIDDEN = names("axum", "hyper", "redis", "rustls", "tunnel-identity", "tunnel-protocol", "tunnel-transport")
MESH_TLS_FORBIDDEN = MESH_FORBIDDEN - names("rustls")
CACHE_TRANSPORT_FORBIDDEN = names(
    "axum", "h2", "h3", "h3-quinn", "hyper", "mesh-transport", "quinn", "quinn-proto",
    "tunnel-identity", "tunnel-protocol", "tunnel-transport",
)
CACHE_MINIMAL_FORBIDDEN = CACHE_TRANSPORT_FORBIDDEN | names(
    "crossbeam-queue", "mesh-coordination", "redis", "redis-transport", "rustix", "sha2", "uuid",
)
CACHE_DISK_FORBIDDEN = CACHE_TRANSPORT_FORBIDDEN | names(
    "crossbeam-queue", "mesh-coordination", "redis", "redis-transport", "uuid",
)
CACHE_REDIS_FORBIDDEN = CACHE_TRANSPORT_FORBIDDEN | names("mesh-coordination", "rustix", "sha2", "uuid")
CACHE_COORDINATION_FORBIDDEN = CACHE_TRANSPORT_FORBIDDEN | names(
    "crossbeam-queue", "redis", "redis-transport", "rustix",
)


def example_source(relative_path: str) -> str:
    path = ROOT / relative_path
    try:
        return path.read_text(encoding="utf-8")
    except OSError as error:
        raise GateError(f"cannot read source-only consumer example {path}: {error}") from error


def cache_fixture(
    name: str,
    *,
    features: tuple[str, ...] = (),
    no_default_features: bool = False,
    present: frozenset[str] = frozenset(),
    forbidden: frozenset[str] = CACHE_MINIMAL_FORBIDDEN,
    extra_dependencies: tuple[str, ...] = (),
    extra_features: dict[str, tuple[str, ...]] | None = None,
    source: str = MESH_CACHE_SOURCE,
    registry: tuple[str, ...] = (),
    registry_features: dict[str, tuple[str, ...]] | None = None,
    registry_no_default_features: frozenset[str] = frozenset(),
) -> Fixture:
    enabled_features = {}
    if features:
        enabled_features["mesh-cache-distributed"] = names(*features)
    if "disk" in features:
        enabled_features["mesh-cache"] = names("disk")
    if "coordination" in features and "redis" in features:
        enabled_features["mesh-coordination"] = names("redis")
    dependencies = ("mesh-cache-distributed", *extra_dependencies)
    dependency_features = {"mesh-cache-distributed": features, **(extra_features or {})}
    return Fixture(
        name,
        dependencies,
        source,
        {"mesh-cache-distributed": names("bytes", "mesh-cache", "tokio")},
        {"mesh-cache-distributed": present},
        {"mesh-cache-distributed": forbidden},
        features=dependency_features,
        no_default_features=(names("mesh-cache-distributed") if no_default_features else frozenset()),
        enabled_features=enabled_features,
        registry=registry,
        registry_features=registry_features or {},
        registry_no_default_features=registry_no_default_features,
    )


def transport_fixture(
    name: str,
    *,
    features: tuple[str, ...] = (),
    no_default_features: bool = False,
    present: frozenset[str] = frozenset(),
    forbidden: frozenset[str] = MESH_FORBIDDEN | names(*PATCHES, "h2", "quinn"),
    direct: frozenset[str] = names("mesh-http", "thiserror", "tokio", "tokio-util"),
    patches: dict[str, str] | None = None,
    pending_features: tuple[tuple[str, str], ...] = (),
    enabled_features: dict[str, frozenset[str]] | None = None,
    source: str = MESH_CORE_SOURCE,
    registry: tuple[str, ...] = ("tokio", "tokio-util"),
    registry_features: dict[str, tuple[str, ...]] | None = None,
    registry_no_default_features: frozenset[str] = frozenset(),
) -> Fixture:
    return Fixture(
        name,
        ("mesh-transport",),
        source,
        {"mesh-transport": direct},
        {"mesh-transport": present},
        {"mesh-transport": forbidden},
        patches=patches or {},
        features={"mesh-transport": features},
        no_default_features=(names("mesh-transport") if no_default_features else frozenset()),
        registry=registry,
        registry_features=registry_features or {},
        registry_no_default_features=registry_no_default_features,
        pending_features=pending_features,
        enabled_features=enabled_features or {},
    )


MESH_FIXTURES = (
    cache_fixture(
        "mesh-cache-default-consumer",
        source=example_source("crates/mesh-cache-distributed/examples/minimal.rs"),
        registry=("tokio",),
        registry_features={"tokio": ("macros", "rt", "time")},
    ),
    cache_fixture("mesh-cache-minimal-consumer", no_default_features=True),
    cache_fixture(
        "mesh-cache-disk-consumer",
        features=("disk",),
        present=names("sha2"),
        forbidden=CACHE_DISK_FORBIDDEN,
        extra_dependencies=("mesh-cache",),
        source=example_source("crates/mesh-cache-distributed/examples/disk_tier.rs"),
        registry=("tokio",),
        registry_features={"tokio": ("macros", "rt", "sync", "time")},
    ),
    cache_fixture(
        "mesh-cache-redis-consumer",
        features=("redis",),
        present=names("redis-transport"),
        forbidden=CACHE_REDIS_FORBIDDEN,
        extra_dependencies=("redis-transport",),
        source=example_source("crates/mesh-cache-distributed/examples/redis.rs"),
        registry=("tokio",),
        registry_features={"tokio": ("macros", "net", "rt", "sync", "time")},
    ),
    cache_fixture(
        "mesh-cache-coordination-consumer",
        features=("coordination",),
        present=names("mesh-coordination", "sha2", "uuid"),
        forbidden=CACHE_COORDINATION_FORBIDDEN,
    ),
    cache_fixture(
        "mesh-cache-redis-coordination-consumer",
        features=("coordination", "redis"),
        present=names("mesh-coordination", "redis-transport", "sha2", "uuid"),
        forbidden=CACHE_TRANSPORT_FORBIDDEN,
        extra_dependencies=("mesh-coordination", "redis-transport"),
        extra_features={"mesh-coordination": ("redis",)},
        source=example_source("crates/mesh-cache-distributed/examples/redis_singleflight.rs"),
        registry=("bytes", "tokio"),
        registry_features={"tokio": ("macros", "net", "rt", "sync", "time")},
    ),
    cache_fixture(
        "mesh-cache-all-backends-consumer",
        features=("coordination", "disk", "redis"),
        present=names("mesh-coordination", "redis-transport", "sha2", "uuid"),
        forbidden=CACHE_TRANSPORT_FORBIDDEN,
    ),
    transport_fixture(
        "mesh-transport-core-consumer",
        no_default_features=True,
    ),
    transport_fixture(
        "mesh-transport-default-consumer",
        present=names("h3", "h3-quinn", "quinn", "rustls"),
        forbidden=MESH_TLS_FORBIDDEN,
        patches=PATCHES,
        enabled_features={"mesh-transport": names("http3", "quic")},
    ),
    transport_fixture(
        "mesh-transport-quic-consumer",
        features=("quic",),
        no_default_features=True,
        present=names("quinn"),
        forbidden=MESH_FORBIDDEN | names("h3", "h3-quinn"),
        patches={"quinn-proto": PATCHES["quinn-proto"]},
        enabled_features={"mesh-transport": names("quic")},
    ),
    transport_fixture(
        "mesh-transport-http2-consumer",
        features=("http2",),
        no_default_features=True,
        present=names("h2"),
        forbidden=MESH_TLS_FORBIDDEN | names(*PATCHES, "quinn"),
        direct=names("bytes", "h2", "http", "mesh-http", "rustls", "thiserror", "tokio", "tokio-rustls", "tokio-util"),
        pending_features=(("mesh-transport", "http2"),),
        enabled_features={"mesh-transport": names("http2")},
        source=example_source("crates/mesh-transport/examples/authenticated_http2.rs"),
        registry=("bytes", "http", "rcgen", "rustls", "tokio", "tokio-util"),
        registry_features={
            "rcgen": ("aws_lc_rs",),
            "rustls": ("std", "aws_lc_rs"),
            "tokio": ("macros", "net", "rt", "sync", "time"),
        },
        registry_no_default_features=names("rcgen", "rustls"),
    ),
    transport_fixture(
        "mesh-transport-http3-consumer",
        features=("http3",),
        no_default_features=True,
        present=names("h3", "h3-quinn", "quinn", "rustls"),
        forbidden=MESH_TLS_FORBIDDEN,
        direct=names("bytes", "h3", "h3-quinn", "http", "mesh-http", "quinn", "rustls", "thiserror", "tokio", "tokio-util"),
        patches=PATCHES,
        enabled_features={"mesh-transport": names("http3", "quic")},
        source=MESH_HTTP3_SOURCE,
    ),
    transport_fixture(
        "mesh-transport-http2-http3-consumer",
        features=("http2", "http3"),
        no_default_features=True,
        present=names("h2", "h3", "h3-quinn", "quinn", "rustls"),
        forbidden=MESH_TLS_FORBIDDEN,
        direct=names("bytes", "h2", "h3", "h3-quinn", "http", "mesh-http", "quinn", "rustls", "thiserror", "tokio", "tokio-rustls", "tokio-util"),
        patches=PATCHES,
        pending_features=(("mesh-transport", "http2"),),
        enabled_features={"mesh-transport": names("http2", "http3", "quic")},
        source=MESH_HTTP3_SOURCE,
    ),
    transport_fixture(
        "mesh-transport-pinned-origin-consumer",
        features=("pinned-origin",),
        no_default_features=True,
        enabled_features={"mesh-transport": names("pinned-origin")},
    ),
)
MESH_TRANSPORT_BASELINE_FIXTURES = tuple(
    fixture
    for fixture in MESH_FIXTURES
    if fixture.name in {"mesh-transport-core-consumer", "mesh-transport-http2-consumer", "mesh-transport-http3-consumer"}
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
    *MESH_TRANSPORT_BASELINE_FIXTURES,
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


def run(
    cargo: str,
    args: list[str],
    cwd: Path,
    env: dict[str, str],
    *,
    timing: dict[str, object] | None = None,
) -> str:
    command = [cargo, *args]
    started = time.perf_counter()
    result = subprocess.run(command, cwd=cwd, env=env, text=True, capture_output=True)
    elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
    if result.returncode:
        output = (result.stdout + result.stderr).strip().splitlines()
        raise GateError(f"Cargo failed ({result.returncode}): {' '.join(command)}\n" + "\n".join(output[-30:]))
    if timing is not None:
        states = {"Fresh": [], "Checking": [], "Compiling": []}
        # Cargo writes verbose artifact states to stderr. Ignore stdout so a
        # smoke executable cannot be mistaken for a Cargo build event.
        for line in result.stderr.splitlines():
            parts = line.strip().split(maxsplit=1)
            if len(parts) == 2 and parts[0] in states:
                states[parts[0]].append(parts[1])
        if not any(states.values()):
            raise GateError(f"Cargo --verbose reported no artifact states for {timing['fixture']}")
        timing.update(
            {
                "elapsed_ms": elapsed_ms,
                "fresh": states["Fresh"],
                "checking": states["Checking"],
                "compiling": states["Compiling"],
            }
        )
        print(
            "CARGO_BUILD_TIMING "
            + json.dumps(timing, sort_keys=True, separators=(",", ":")),
            flush=True,
        )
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


def activated_features(document: dict) -> dict[str, set[str]]:
    names_by_id = {package["id"]: package["name"] for package in document.get("packages", [])}
    result: dict[str, set[str]] = {}
    for node in document.get("resolve", {}).get("nodes", []):
        package_name = names_by_id.get(node["id"])
        if package_name is not None:
            result.setdefault(package_name, set()).update(node.get("features", []))
    return result


def tree(
    cargo: str, root: Path, package: str, target: str | None, env: dict[str, str]
) -> tuple[set[str], set[str], list[str]]:
    args = ["tree", "--locked", "--offline"]
    if target:
        args += ["--target", target]
    args += ["--edges", "normal", "--prefix", "depth", "--no-dedupe", "--format", "{p}", "-p", package]
    names: set[str] = set()
    direct: set[str] = set()
    rendered: list[str] = []
    for line in run(cargo, args, root, env).splitlines():
        match = TREE_LINE.match(line)
        if match:
            depth, name = int(match[1]), match[2]
            names.add(name)
            if depth == 1:
                direct.add(name)
            rendered.append(line.replace(str(ROOT), "$CHECKOUT").replace(str(root), "$CONSUMER"))
    if package not in names:
        raise GateError(f"cargo tree omitted {package}")
    return names, direct, rendered


def missing_profile_features(fixture: Fixture) -> list[str]:
    missing = []
    for package, feature in fixture.pending_features:
        path = ROOT / "crates" / package / "Cargo.toml"
        try:
            document = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            raise GateError(f"cannot read feature manifest {path}: {error}") from error
        if feature not in document.get("features", {}):
            missing.append(f"{package}/{feature}")
    return missing


def source_tree_sha256(path: Path) -> str:
    if not path.is_dir():
        raise GateError(f"candidate source directory is missing: {path}")
    digest = hashlib.sha256()
    for file in sorted(candidate for candidate in path.rglob("*") if candidate.is_file()):
        if any(part in {"target", "__pycache__"} for part in file.parts):
            continue
        digest.update(file.relative_to(ROOT).as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(file.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def candidate_identity() -> dict[str, object]:
    try:
        commit = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, text=True, capture_output=True, check=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError) as error:
        raise GateError(f"cannot identify candidate commit: {error}") from error
    candidate_roots = (
        "crates/mesh-cache-distributed",
        "crates/mesh-cache",
        "crates/mesh-coordination",
        "crates/mesh-http",
        "crates/mesh-transport",
        "crates/redis-transport",
        "vendor/h3",
        "vendor/h3-quinn",
        "vendor/quinn-proto",
    )
    return {
        "commit": commit,
        "source_sha256": {
            name: source_tree_sha256(ROOT / name)
            for name in candidate_roots
        },
    }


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
        version = json.dumps(crate_version(name))
        features = json.dumps(fixture.features.get(name, ()))
        default = json.dumps(name not in fixture.no_default_features)
        lines.append(
            f"{name} = {{ path = {path}, version = {version}, "
            f"default-features = {default}, features = {features} }}"
        )
    for name in fixture.registry:
        features = fixture.registry_features.get(name)
        if features is None:
            lines.append(f'{name} = "*"')
            continue
        default_features = name not in fixture.registry_no_default_features
        lines.append(
            f'{name} = {{ version = "*", default-features = {str(default_features).lower()}, '
            f'features = {json.dumps(features)} }}'
        )
    if fixture.patches:
        lines += ["", "[patch.crates-io]"] + [
            f'{name} = {{ path = {json.dumps(str(VENDOR / name))} }}' for name in fixture.patches
        ]
    return "\n".join(lines) + "\n"


def crate_version(name: str) -> str:
    path = ROOT / "crates" / name / "Cargo.toml"
    try:
        package = tomllib.loads(path.read_text(encoding="utf-8"))["package"]
        version = package.get("version")
        if isinstance(version, dict) and version.get("workspace") is True:
            workspace = tomllib.loads(WORKSPACE_MANIFEST.read_text(encoding="utf-8"))
            version = workspace["workspace"]["package"]["version"]
    except (KeyError, OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read independent version for {name} from {path}: {error}") from error
    if not isinstance(version, str) or not version:
        raise GateError(f"{name} must have an explicit package version before it can be a consumer dependency")
    return version


def consumer_source(target_dir: Path, fixture: Fixture) -> Path:
    """Keep one source file per profile under the gate's single-writer lock."""
    directory = target_dir / ".boundary-consumers"
    directory.mkdir(exist_ok=True)
    path = directory / f"{fixture.name}.rs"
    if directory.is_symlink() or path.is_symlink():
        raise GateError(f"expected a regular consumer source in {target_dir}")
    source = fixture.source.encode("utf-8")
    if not path.exists() or path.read_bytes() != source:
        # Never truncate an existing file in a restored target. Even after
        # interruption the next run compares the bytes, never just a stamp.
        with tempfile.NamedTemporaryFile(dir=directory, delete=False) as pending:
            pending.write(source)
        os.replace(pending.name, path)
    return path


def check_fixture(
    fixture: Fixture,
    seed: set[tuple[str, str, str | None, str | None]],
    cargo: str,
    target: str | None,
    compile_fixture: bool,
    target_dir: Path,
    toolchain: str,
    report_build_states: bool,
) -> dict[str, object]:
    with tempfile.TemporaryDirectory(prefix=fixture.name + "-") as directory:
        root = Path(directory)
        package = manifest(fixture)
        if compile_fixture:
            # A new copy of src/main.rs forces Cargo to rebuild even when
            # the source is identical. Keep only that input stable. Each
            # independent manifest and normalized lock is still disposable.
            source_path = consumer_source(target_dir, fixture)
            package += (
                f'\n[[bin]]\nname = {json.dumps(fixture.name)}\n'
                f'path = {json.dumps(str(source_path))}\n'
            )
        else:
            (root / "src").mkdir()
            (root / "src" / "main.rs").write_text(fixture.source, encoding="utf-8")
        (root / "Cargo.toml").write_text(package, encoding="utf-8")
        shutil.copy2(LOCK, root / "Cargo.lock")
        # Cargo runs outside ROOT for the consumer. Rustup would otherwise
        # ignore the workspace pin and silently pick the host default.
        env = root_environment(toolchain)
        env["CARGO_TARGET_DIR"] = str(target_dir)
        if report_build_states:
            env["CARGO_TERM_COLOR"] = "never"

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
        active = activated_features(document)
        for package, required in fixture.enabled_features.items():
            missing = required - active.get(package, set())
            if missing:
                raise GateError(
                    f"{fixture.name}: {package} did not resolve requested features {sorted(missing)}"
                )

        graph = {
            package: tree(cargo, root, package, target, env)
            for package in (
                {fixture.name}
                | set(fixture.dependencies)
                | set(fixture.direct)
                | set(fixture.present)
                | set(fixture.forbidden)
                | set(fixture.forbidden_direct)
            )
        }
        for package, required in fixture.direct.items():
            names, direct, _ = graph[package]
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

        run_smoke = compile_fixture and fixture.name == "mesh-transport-http2-consumer" and target is None
        if compile_fixture:
            args = ["check", "--locked", "--offline", "--manifest-path", str(root / "Cargo.toml")]
            timing: dict[str, object] | None = None
            if report_build_states:
                args.append("--verbose")
                timing = {
                    "fixture": fixture.name,
                    "command": "check",
                    "target_dir": str(target_dir),
                    "target": target or "host",
                    "toolchain": toolchain,
                    "profile": "dev",
                }
            if target:
                args += ["--target", target]
            run(cargo, args, root, env, timing=timing)
            if run_smoke:
                smoke_args = ["run", "--locked", "--offline"]
                smoke_timing: dict[str, object] | None = None
                if report_build_states:
                    smoke_args.append("--verbose")
                    smoke_timing = {
                        "fixture": fixture.name,
                        "command": "run",
                        "target_dir": str(target_dir),
                        "target": "host",
                        "toolchain": toolchain,
                        "profile": "dev",
                    }
                else:
                    smoke_args.append("--quiet")
                run(cargo, smoke_args, root, env, timing=smoke_timing)

        tree_lines = {
            package: graph[package][2]
            for package in sorted(graph)
        }
        normal_packages = sorted(
            {
                line[TREE_LINE.match(line).end(1) :]
                for lines in tree_lines.values()
                for line in lines
                if TREE_LINE.match(line)
            }
        )
        return {
            "name": fixture.name,
            "status": "passed",
            "dependencies": list(fixture.dependencies),
            "registry_dependencies": sorted(fixture.registry),
            "default_features": {
                package: package not in fixture.no_default_features
                for package in fixture.dependencies
            },
            "features": {
                package: sorted(features)
                for package, features in sorted(fixture.features.items())
            },
            "activated_features": {
                package: sorted(active.get(package, set()))
                for package in sorted(fixture.enabled_features)
            },
            "target": target,
            "compile": compile_fixture,
            "smoke_executed": run_smoke,
            "lock_policy": "seeded from workspace Cargo.lock; normalized offline; tree and check use --locked --offline",
            "path_requirements": {
                package: crate_version(package) for package in fixture.dependencies
            },
            "normal_packages": normal_packages,
            "normal_trees": tree_lines,
            "assertions": {
                "direct": {package: sorted(required) for package, required in sorted(fixture.direct.items())},
                "present": {package: sorted(required) for package, required in sorted(fixture.present.items())},
                "features_present": {
                    package: sorted(required)
                    for package, required in sorted(fixture.enabled_features.items())
                },
                "forbidden_absent": {
                    package: sorted(forbidden)
                    for package, forbidden in sorted(fixture.forbidden.items())
                },
                "forbidden_direct_absent": {
                    package: sorted(forbidden)
                    for package, forbidden in sorted(fixture.forbidden_direct.items())
                },
                "vendored_patches": {
                    package: version for package, version in sorted(fixture.patches.items())
                },
                "registry_versions_in_workspace_lock": True,
            },
        }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def persistent_target_context(target: str | None, cargo: str, toolchain: str) -> dict[str, object]:
    """Return compiler inputs that cannot safely share one Cargo target."""
    env = root_environment(toolchain)
    compile_environment = {
        name: value
        for name, value in sorted(env.items())
        if name.startswith(("CARGO_PROFILE_DEV_", "CARGO_PROFILE_DEV_BUILD_OVERRIDE_"))
        or (name.startswith("CARGO_TARGET_") and name != "CARGO_TARGET_DIR")
        or name.startswith("PKG_CONFIG")
        or name in {
            "CARGO_BUILD_TARGET",
            "CARGO_INCREMENTAL",
            "CARGO_ENCODED_RUSTFLAGS",
            "RUSTFLAGS",
            "RUSTC",
            "RUSTC_BOOTSTRAP",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "CC",
            "CFLAGS",
            "CXX",
            "CXXFLAGS",
            "AR",
            "RANLIB",
            "PKG_CONFIG_PATH",
        }
    }
    # Hash values so build flags or paths that may contain private data are not
    # copied into the target directory's marker.
    compile_environment_sha256 = {
        name: hashlib.sha256(value.encode("utf-8")).hexdigest()
        for name, value in compile_environment.items()
    }
    cargo_path = shutil.which(cargo)
    return {
        "schema": 1,
        "toolchain": toolchain,
        "cargo": str(Path(cargo_path or cargo).expanduser().resolve()),
        "cargo_version": run(cargo, ["--version"], ROOT, env).strip(),
        "rustc_version": run(env.get("RUSTC", "rustc"), ["-vV"], ROOT, env).strip(),
        "target": target or env.get("CARGO_BUILD_TARGET") or "host",
        "host": {"system": platform.system(), "machine": platform.machine()},
        "profile": "dev",
        "commands": ["check", "run"],
        "compile_environment_sha256": compile_environment_sha256,
    }


@contextmanager
def persistent_target(path: Path, context: dict[str, object]):
    """Lock a caller-selected target and record its build context."""
    path = path.expanduser()
    if path.is_symlink() and not path.is_dir():
        raise GateError("Cargo target must be a directory")
    path = path.resolve()
    try:
        path.mkdir(parents=True)
    except FileExistsError:
        if not path.is_dir():
            raise GateError(f"Cargo target is not a directory: {path}") from None
    else:
        # Cargo normally tags directories it creates. Only mark targets
        # created here, never a caller's pre-existing directory or cache.
        with (path / "CACHEDIR.TAG").open("x", encoding="ascii") as tag:
            tag.write("Signature: 8a477f597d28d172789f06886806bc55\n")
    lock_path = path / TARGET_LOCK

    with lock_path.open("a+b") as lock_file:
        locked = False
        try:
            if os.name == "nt":
                import msvcrt

                lock_file.seek(0, os.SEEK_END)
                if lock_file.tell() == 0:
                    lock_file.write(b"\0")
                    lock_file.flush()
                lock_file.seek(0)
                msvcrt.locking(lock_file.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except (ImportError, OSError) as error:
            raise GateError(f"Cargo target has another active writer: {path}") from error

        try:
            marker_path = path / TARGET_CONTEXT
            recorded: object | None = None
            try:
                recorded = json.loads(marker_path.read_text(encoding="utf-8"))
            except FileNotFoundError:
                pass
            except (OSError, json.JSONDecodeError):
                # A missing or damaged marker does not make an existing Cargo
                # target unusable. Cargo still validates every artifact.
                pass
            if recorded != context:
                # Cargo fingerprints the compiler and flags for each unit.
                # A changed context can still reuse compatible artifacts.
                temporary_marker = marker_path.with_name(f"{marker_path.name}.tmp-{os.getpid()}")
                temporary_marker.write_text(
                    json.dumps(context, sort_keys=True) + "\n", encoding="utf-8"
                )
                os.replace(temporary_marker, marker_path)
            yield path
        finally:
            if locked:
                if os.name == "nt":
                    lock_file.seek(0)
                    msvcrt.locking(lock_file.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    fcntl.flock(lock_file.fileno(), fcntl.LOCK_UN)


def workspace_mesh_inventory() -> dict[str, list[str]]:
    try:
        workspace = tomllib.loads(WORKSPACE_MANIFEST.read_text(encoding="utf-8"))["workspace"]
        inventory = workspace["metadata"]["mesh-libraries"]
    except (KeyError, OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read workspace mesh-library inventory: {error}") from error
    return {name: list(values) for name, values in sorted(inventory.items())}


def print_profile(report: dict[str, object], toolchain: str) -> None:
    if report["status"] == "pending":
        missing = ", ".join(report["missing_features"])
        print(f"PENDING {report['name']} (waiting for {missing})")
        return
    graph = {"normal_packages": report["normal_packages"], "normal_trees": report["normal_trees"]}
    digest = hashlib.sha256(
        json.dumps(graph, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    features = []
    for package, default in sorted(report["default_features"].items()):
        selected = report["features"].get(package, [])
        features.append(f"{package}:default={'on' if default else 'off'},features={','.join(selected) or '-'}")
    print(
        f"PASS {report['name']} (Rust {toolchain}; {'; '.join(features)}; "
        f"{len(report['normal_packages'])} normal package IDs; graph sha256 {digest}; "
        f"{'compiled' if report['compile'] else 'graph-only'})"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cargo", default="cargo")
    parser.add_argument("--target", help="target triple for cargo tree and cargo check")
    parser.add_argument("--compile", action="store_true", help="also run locked offline cargo check")
    parser.add_argument(
        "--mesh-msrv",
        action="store_true",
        help="check only isolated mesh consumer profiles, defaulting to Rust 1.95.0",
    )
    parser.add_argument("--toolchain", help="override the Rust toolchain selected for all Cargo commands")
    parser.add_argument(
        "--target-dir",
        type=Path,
        help="reuse a dedicated Cargo target directory with one gate writer at a time",
    )
    parser.add_argument(
        "--report-build-states",
        action="store_true",
        help="with --compile, emit per-command elapsed time and Cargo Fresh/Checking/Compiling units",
    )
    parser.add_argument("--evidence-json", type=Path, help="write deterministic profile and graph evidence here")
    parser.add_argument(
        "--require-profile",
        action="append",
        default=[],
        metavar="NAME",
        help="fail unless this profile ran; use for features supplied by a parallel adapter change",
    )
    args = parser.parse_args(argv)
    if args.report_build_states and not args.compile:
        raise GateError("--report-build-states requires --compile")
    if not LOCK.is_file():
        raise GateError(f"missing repository lockfile: {LOCK}")
    seed = lock_records(LOCK)
    fixtures = MESH_FIXTURES if args.mesh_msrv else FIXTURES
    toolchain = args.toolchain or ("1.95.0" if args.mesh_msrv else root_toolchain())
    unknown_required = set(args.require_profile) - {fixture.name for fixture in fixtures}
    if unknown_required:
        raise GateError(f"required profiles are not selected: {', '.join(sorted(unknown_required))}")

    profiles: list[dict[str, object]] = []
    pending: list[str] = []

    def run_selected(target_dir: Path) -> None:
        if not args.mesh_msrv:
            # The authority is a binary and cannot be an external dependency.
            packages, direct, _ = tree(
                args.cargo, ROOT, "tunnel-authority", args.target, root_environment(toolchain)
            )
            if "tunnel-identity" not in direct or packages & RELAY_STACK:
                raise GateError(f"authority must use identity without relay transport: {sorted(packages & RELAY_STACK)}")
        for fixture in fixtures:
            missing_features = missing_profile_features(fixture)
            if missing_features:
                pending.append(fixture.name)
                profile: dict[str, object] = {
                    "name": fixture.name,
                    "status": "pending",
                    "missing_features": missing_features,
                    "dependencies": list(fixture.dependencies),
                    "default_features": {
                        package: package not in fixture.no_default_features
                        for package in fixture.dependencies
                    },
                    "features": {
                        package: sorted(features)
                        for package, features in sorted(fixture.features.items())
                    },
                }
                profiles.append(profile)
                print_profile(profile, toolchain)
                continue
            profile = check_fixture(
                fixture,
                seed,
                args.cargo,
                args.target,
                args.compile,
                target_dir,
                toolchain,
                args.report_build_states,
            )
            profiles.append(profile)
            print_profile(profile, toolchain)

    # Preserve the original throwaway target for the general gate. The mesh
    # MSRV lane accepts an owned target so it can reuse a warm local build.
    if args.target_dir:
        target_dir = args.target_dir.expanduser().absolute()
        if args.compile:
            context = persistent_target_context(args.target, args.cargo, toolchain)
            with persistent_target(target_dir, context) as target_dir:
                run_selected(target_dir)
        else:
            run_selected(target_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="m0-20-cargo-target-") as temporary_target:
            run_selected(Path(temporary_target))

    required_missing = sorted(set(args.require_profile) & set(pending))
    if args.evidence_json:
        env = root_environment(toolchain)
        report = {
            "schema": 1,
            "status": "incomplete" if required_missing else ("pending" if pending else "passed"),
            "toolchain": toolchain,
            "rustc": run("rustc", ["--version"], ROOT, env).strip(),
            "cargo": run(args.cargo, ["--version"], ROOT, env).strip(),
            "target": args.target,
            "compile": args.compile,
            "workspace_manifest_sha256": sha256_file(WORKSPACE_MANIFEST),
            "workspace_lock_sha256": sha256_file(LOCK),
            "workspace_mesh_libraries": workspace_mesh_inventory(),
            "candidate": candidate_identity(),
            "profiles": profiles,
            "pending_profiles": sorted(pending),
            "required_profiles_missing": required_missing,
        }
        evidence_path = args.evidence_json.expanduser().resolve()
        evidence_path.parent.mkdir(parents=True, exist_ok=True)
        evidence_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"EVIDENCE {evidence_path}")

    if required_missing:
        raise GateError(f"required mesh profiles did not run: {', '.join(required_missing)}")
    if not args.mesh_msrv:
        mode = "metadata/tree/check" if args.compile else "metadata/tree"
        print(
            f"PASS M0-20 crate boundaries ({len(profiles) - len(pending)} checked, "
            f"{len(pending)} pending, {mode}, locked offline)"
        )
    elif pending:
        mode = "locked checks" if args.compile else "graph-only"
        print(
            f"PASS standalone mesh profiles ({len(profiles) - len(pending)} checked, "
            f"{len(pending)} pending, {mode})"
        )
    else:
        mode = "locked checks" if args.compile else "graph-only"
        print(f"PASS standalone mesh profiles ({len(profiles)} checked, Rust {toolchain}, {mode})")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (GateError, OSError) as error:
        print(f"FAIL M0-20 crate boundaries: {error}", file=sys.stderr)
        raise SystemExit(1)
