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
and Cargo's Fresh, Checking, and Compiling units. Dirty diagnostics are
reported separately using package names and reason categories only.
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from functools import cache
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
TLS_PATCH = {"rustls": "0.23.49"}
# A relay's WebSocket. `tokio-tungstenite` 0.30 brings its own beside it.
WEBSOCKET_PATCH = {"tungstenite": "0.29.0"}
RELAY_PATCHES = PATCHES | TLS_PATCH | WEBSOCKET_PATCH
TREE_LINE = re.compile(r"^(\d+)([A-Za-z0-9_-]+) v\S+")
TARGET_CONTEXT = ".check-crate-boundaries-context.json"
TARGET_LOCK = ".check-crate-boundaries.lock"


class GateError(RuntimeError):
    pass


@dataclass(frozen=True)
class Fixture:
    name: str
    dependencies: tuple[str, ...]
    source: Path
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


CONSUMERS = ROOT / "scripts" / "crate-consumers"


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


def cache_fixture(
    name: str,
    *,
    features: tuple[str, ...] = (),
    no_default_features: bool = False,
    present: frozenset[str] = frozenset(),
    forbidden: frozenset[str] = CACHE_MINIMAL_FORBIDDEN,
    extra_dependencies: tuple[str, ...] = (),
    extra_features: dict[str, tuple[str, ...]] | None = None,
    source: Path = CONSUMERS / "mesh_cache.rs",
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
        patches=TLS_PATCH if "redis" in features else {},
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
    source: Path = CONSUMERS / "mesh_core.rs",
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
        source=ROOT / "crates/mesh-cache-distributed/examples/minimal.rs",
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
        source=ROOT / "crates/mesh-cache-distributed/examples/disk_tier.rs",
        registry=("tokio",),
        registry_features={"tokio": ("macros", "rt", "sync", "time")},
    ),
    cache_fixture(
        "mesh-cache-redis-consumer",
        features=("redis",),
        present=names("redis-transport"),
        forbidden=CACHE_REDIS_FORBIDDEN,
        extra_dependencies=("redis-transport",),
        source=ROOT / "crates/mesh-cache-distributed/examples/redis.rs",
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
        source=ROOT / "crates/mesh-cache-distributed/examples/redis_singleflight.rs",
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
        patches=PATCHES | TLS_PATCH,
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
        patches=TLS_PATCH,
        forbidden=MESH_TLS_FORBIDDEN | names(*PATCHES, "quinn"),
        direct=names("bytes", "h2", "http", "mesh-http", "rustls", "thiserror", "tokio", "tokio-rustls", "tokio-util"),
        pending_features=(("mesh-transport", "http2"),),
        enabled_features={"mesh-transport": names("http2")},
        source=ROOT / "crates/mesh-transport/examples/authenticated_http2.rs",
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
        patches=PATCHES | TLS_PATCH,
        enabled_features={"mesh-transport": names("http3", "quic")},
        source=CONSUMERS / "mesh_http3.rs",
    ),
    transport_fixture(
        "mesh-transport-http2-http3-consumer",
        features=("http2", "http3"),
        no_default_features=True,
        present=names("h2", "h3", "h3-quinn", "quinn", "rustls"),
        forbidden=MESH_TLS_FORBIDDEN,
        direct=names("bytes", "h2", "h3", "h3-quinn", "http", "mesh-http", "quinn", "rustls", "thiserror", "tokio", "tokio-rustls", "tokio-util"),
        patches=PATCHES | TLS_PATCH,
        pending_features=(("mesh-transport", "http2"),),
        enabled_features={"mesh-transport": names("http2", "http3", "quic")},
        source=CONSUMERS / "mesh_http3.rs",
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
        CONSUMERS / "device.rs",
        {"tunnel-exit-node": names("tunnel-device-key", "tunnel-identity", "tunnel-fs-ninep")},
        {},
        {
            "tunnel-exit-node": RELAY_STACK | names("tunnel-cua-device", "tunnel-cua-fixture", "tunnel-masque"),
            "tunnel-identity": RELAY_STACK | names("tokio", "tunnel-device-key"),
            "tunnel-device-key": RELAY_STACK | names("tokio", "tunnel-exit-node", "tunnel-identity", "tunnel-catalog"),
        },
        patches=TLS_PATCH,
    ),
    Fixture(
        "m0-20-cua-device-consumer",
        ("tunnel-exit-node", "tunnel-cua-device"),
        CONSUMERS / "cua_device.rs",
        {"tunnel-exit-node": names("tunnel-cua-device")},
        {},
        {"tunnel-exit-node": RELAY_STACK | names("tunnel-cua-fixture")},
        features={"tunnel-exit-node": ("cua",)},
        patches=TLS_PATCH,
    ),
    Fixture(
        "m0-23-masque-consumer",
        ("tunnel-exit-node", "tunnel-masque"),
        CONSUMERS / "masque.rs",
        {"tunnel-exit-node": names("tunnel-masque"), "tunnel-masque": names("tunnel-identity")},
        {"tunnel-masque": names(*PATCHES)},
        {
            package: names("axum", "tunnel-relay", "tunnel-relay-engine", "tunnel-transport", "tunnel-cua-fixture")
            for package in ("tunnel-exit-node", "tunnel-masque")
        },
        patches=PATCHES | TLS_PATCH,
        features={"tunnel-exit-node": ("masque",)},
    ),
    Fixture(
        "m0-20-services-consumer",
        ("tunnel-mcp", "tunnel-acp", "tunnel-cua", "tunnel-http-forward"),
        CONSUMERS / "services.rs",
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
        CONSUMERS / "cluster.rs",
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
        CONSUMERS / "relay.rs",
        {"tunnel-relay": names("tunnel-relay-engine", "tunnel-transport")},
        {"tunnel-relay": names("tunnel-fs-ninep", "tunnel-masque", *PATCHES)},
        {"tunnel-relay": names("tunnel-fs-provider", "tunnel-fs-host", "tunnel-device-key")},
        patches=RELAY_PATCHES,
        features={"tunnel-relay": ("http3",)},
    ),
    Fixture(
        "m0-24-caller-consumer",
        ("tunnel-caller", "tunnel-http-forward", "tunnel-identity"),
        CONSUMERS / "caller.rs",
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
        patches=TLS_PATCH,
    ),
    Fixture(
        "m0-25-child-process-consumer",
        ("tunnel-child-process",),
        CONSUMERS / "child_process.rs",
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
        CONSUMERS / "cluster_runtime.rs",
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
        patches=RELAY_PATCHES,
        features={"tunnel-cluster-runtime": ("http3",)},
    ),
    Fixture(
        "m0-25-relay-engine-consumer",
        ("tunnel-relay-engine", "tunnel-cluster-runtime", "tunnel-catalog", "tunnel-transport"),
        CONSUMERS / "relay_engine.rs",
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
        patches=RELAY_PATCHES,
        features={"tunnel-relay-engine": ("http3",)},
    ),
    *MESH_TRANSPORT_BASELINE_FIXTURES,
    Fixture(
        "m0-25-exit-core-consumer",
        ("tunnel-exit-core", "tunnel-protocol", "tunnel-identity", "tunnel-http-bridge"),
        CONSUMERS / "exit_core.rs",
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
        patches=TLS_PATCH,
    ),
)


def dirty_reason(message: str) -> str:
    """Classify a Cargo diagnostic without copying its paths or environment values."""
    if message.startswith("the dependency "):
        return "dependency"
    if message.startswith(("the file ", "the local file ")):
        return "file"
    if message.startswith(("the environment variable ", "the env variable ")):
        return "environment"
    if message.startswith(("the features ", "features changed", "the declared features ")):
        return "features"
    if message.startswith(("the compiler ", "rustc changed")):
        return "compiler"
    if message.startswith(("the profile ", "the rustflags ", "the compile kind ")):
        return "settings"
    if message.startswith(("couldn't read ", "missing ")):
        return "unavailable-input"
    return "other"


def build_states(stderr: str) -> dict[str, list]:
    """Keep diagnostics separate from actual units, including repeated packages."""
    units = {"Fresh": [], "Checking": [], "Compiling": []}
    dirty = []
    for line in stderr.splitlines():
        parts = line.strip().split(maxsplit=1)
        if len(parts) != 2:
            continue
        status, detail = parts
        if status in units:
            units[status].append(detail)
        elif status == "Dirty":
            # The optional source location may contain a colon (drive or URL).
            match = re.match(r"([A-Za-z0-9_-]+) v[^ :]+(?: \(.*?\))?: (.*)$", detail)
            if match:
                dirty.append({"package": match[1], "reason": dirty_reason(match[2])})
    return {**{key.lower(): value for key, value in units.items()}, "dirty": dirty}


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
        # Smoke executables can write to stdout. Inspect only Cargo's stderr.
        states = build_states(result.stderr)
        if not any(states[key] for key in ("fresh", "checking", "compiling")):
            raise GateError(f"Cargo --verbose reported no artifact states for {timing['fixture']}")
        timing.update(elapsed_ms=elapsed_ms, **states)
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
    names_by_id = {package["id"]: source_package_name(package["name"]) for package in document.get("packages", [])}
    result: dict[str, set[str]] = {}
    for node in document.get("resolve", {}).get("nodes", []):
        package_name = names_by_id.get(node["id"])
        if package_name is not None:
            result.setdefault(package_name, set()).update(node.get("features", []))
    return result


@dataclass
class NormalTree:
    names: set[str] = field(default_factory=set)
    direct: set[str] = field(default_factory=set)
    lines: list[str] = field(default_factory=list)


def normal_trees(
    cargo: str, root: Path, packages: set[str], target: str | None, env: dict[str, str]
) -> tuple[dict[str, NormalTree], list[str]]:
    # Only batch roots within one resolved consumer. Separate consumers
    # must resolve independently so one cannot enable another's features.
    args = ["tree", "--locked", "--offline", "--edges", "normal",
            "--prefix", "depth", "--no-dedupe", "--format", "{p}"]
    if target:
        args += ["--target", target]
    for name in sorted(packages):
        args += ["-p", registered_package_name(name)]
    output = run(cargo, args, root, env)
    return parse_normal_trees(output, packages, root)


def parse_normal_trees(
    output: str, packages: set[str], root: Path
) -> tuple[dict[str, NormalTree], list[str]]:
    # Cargo prints a complete tree per -p, even for a root also reached
    # transitively. A missing/duplicate root must never borrow its edges
    # from an earlier tree. Keep the full line order for graph hashes.
    trees: dict[str, NormalTree] = {}
    identities: set[str] = set()
    current = None
    checkout, consumer = str(ROOT), str(root)
    for line in output.splitlines():
        if not line.strip():
            continue
        match = TREE_LINE.match(line)
        if not match:
            raise GateError(f"unrecognized cargo tree line: {line[:120]}")
        depth, name = int(match[1]), source_package_name(match[2])
        if depth == 0:
            if name not in packages or name in trees:
                raise GateError(f"unexpected or duplicate cargo tree root: {name}")
            current = trees[name] = NormalTree()
        elif current is None:
            raise GateError(f"cargo tree entry without a root: {name}")
        current.names.add(name)
        if depth == 1:
            current.direct.add(name)
        rendered = line.replace(checkout, "$CHECKOUT").replace(consumer, "$CONSUMER")
        current.lines.append(rendered)
        identities.add(rendered[match.end(1) :])
    if missing := packages - trees.keys():
        raise GateError(f"cargo tree omitted {sorted(missing)}")
    return trees, sorted(identities)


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
    # Targets can be evicted between metadata, tree and check. Only the
    # independent manifest and lockfile are temporary. The Rust input is
    # the same checked-in file in every profile that exercises it.
    if not fixture.source.is_file():
        raise GateError(f"missing consumer source for {fixture.name}: {fixture.source}")
    lines = [
        "[package]",
        f"name = {json.dumps(fixture.name)}",
        'version = "0.0.0"',
        f"edition = {json.dumps(workspace_edition())}",
        "publish = false",
        "",
        "[[bin]]",
        f"name = {json.dumps(fixture.name)}",
        f"path = {json.dumps(str(fixture.source))}",
        "",
        "[dependencies]",
    ]
    for name in fixture.dependencies:
        path = json.dumps(str(ROOT / "crates" / name))
        version = json.dumps(crate_version(name))
        features = json.dumps(fixture.features.get(name, ()))
        default = json.dumps(name not in fixture.no_default_features)
        package_name = registered_package_name(name)
        # A crate's examples import its own public name. Other fixtures keep
        # the dependency alias used by their checked-in source.
        alias = package_name if fixture.source.is_relative_to(ROOT / "crates" / name / "examples") else name
        lines.append(
            f"{alias} = {{ package = {json.dumps(package_name)}, path = {path}, version = {version}, "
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
        packages = {source_package_name(package["name"]) for package in document.get("packages", [])}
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

        roots = (
            {fixture.name}
            | set(fixture.dependencies)
            | set(fixture.direct)
            | set(fixture.present)
            | set(fixture.forbidden)
            | set(fixture.forbidden_direct)
        )
        graph, normal_packages = normal_trees(cargo, root, roots, target, env)
        for package, required in fixture.direct.items():
            direct = graph[package].direct
            if required - direct:
                raise GateError(f"{fixture.name}: {package} lost direct edges {sorted(required - direct)}")
        for package, required in fixture.present.items():
            missing = required - graph[package].names
            if missing:
                raise GateError(f"{fixture.name}: {package} lost transitive edges {sorted(missing)}")
        for package, forbidden in fixture.forbidden.items():
            present = forbidden & graph[package].names
            if present:
                raise GateError(f"{fixture.name}: {package} reached forbidden dependencies {sorted(present)}")
        for package, forbidden in fixture.forbidden_direct.items():
            present = forbidden & graph[package].direct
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

        tree_lines = {package: graph[package].lines for package in sorted(graph)}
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


@cache
def workspace_mesh_inventory() -> dict[str, list[str] | dict[str, str]]:
    try:
        workspace = tomllib.loads(WORKSPACE_MANIFEST.read_text(encoding="utf-8"))["workspace"]
        inventory = workspace["metadata"]["mesh-libraries"]
    except (KeyError, OSError, tomllib.TOMLDecodeError) as error:
        raise GateError(f"cannot read workspace mesh-library inventory: {error}") from error
    return dict(sorted(inventory.items()))


def registered_package_name(source_name: str) -> str:
    return workspace_mesh_inventory().get("package-names", {}).get(source_name, source_name)


@cache
def source_package_name(package_name: str) -> str:
    registered = workspace_mesh_inventory().get("package-names", {})
    return next((source for source, name in registered.items() if name == package_name), package_name)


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
            graph, _ = normal_trees(
                args.cargo, ROOT, {"tunnel-authority"}, args.target, root_environment(toolchain)
            )
            authority = graph["tunnel-authority"]
            packages, direct = authority.names, authority.direct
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

    # Both suites can reuse a serialized target. A caller without an owned
    # target gets a disposable directory for this invocation.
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
