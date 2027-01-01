#!/usr/bin/env python3
"""Build independent synthetic gateways from an immutable local Git revision."""

import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
BOUNDARY = runpy.run_path(str(SCRIPTS / "check-crate-boundaries.py"))
RELEASE = runpy.run_path(str(SCRIPTS / "mesh-release-manifest.py"))
TOOLCHAIN = "1.95.0"
QUIC = {"quinn", "quinn-proto", "quinn-udp", "h3", "h3-quinn"}
GIT_PACKAGES = {
    "cache": {"mesh-cache", "mesh-cache-distributed", "mesh-coordination"},
    "http2": {"mesh-cache", "mesh-http", "mesh-transport"},
}


def parse_record(text):
    def unique(pairs):
        record = dict(pairs)
        if len(record) != len(pairs):
            raise ValueError("duplicate result key")
        return record

    return json.loads(text, object_pairs_hook=unique)


def identity(args):
    if args.bundle:
        recovery = runpy.run_path(str(SCRIPTS / "mesh-release-recovery-plan.py"))
        verified = recovery["verified_candidate_bundle"](args.repository, args.bundle)
        key = "previous_commit" if args.previous else "source_commit"
        return verified[key], verified["manifest_sha256"]
    if args.previous:
        raise ValueError("--previous needs an independently verified release bundle")
    return RELEASE["validate_commit"](args.repository, args.candidate), None


def run(argv, cwd, env, timeout=900):
    completed = subprocess.run(
        argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout
    )
    if completed.returncode:
        # Keep build diagnostics local. Public reports contain only the fields
        # produced by a successful run, never compiler or application logs.
        raise ValueError(
            f"{Path(argv[0]).name} exited with status {completed.returncode}\n"
            + "\n".join(completed.stderr.splitlines()[-30:])
        )
    return completed.stdout


@contextmanager
def pinned_repository(repository, target, revision, env):
    """Expose exactly one local object as a fetchable branch, even at detached HEAD."""
    # Cargo fetches heads and tags. A remote-tracking-only commit can otherwise
    # be visible to rev-parse but absent from the consumer's dependency graph.
    # The target writer lock keeps this URL stable across invocations for Cargo.
    env = {k: v for k, v in env.items() if not k.startswith("GIT_")}
    objects = run(
        ["git", "rev-parse", "--path-format=absolute", "--git-path", "objects"],
        repository, env,
    ).removesuffix("\n")
    if not Path(objects).is_absolute() or "\n" in objects or "\r" in objects:
        raise ValueError("expected one absolute Git object directory")
    mirror = target / "gateway-source.git"
    mirror.mkdir(mode=0o700)
    try:
        run(["git", "init", "--quiet", "--bare", "--initial-branch=qualified"], mirror, env)
        (mirror / "objects/info/alternates").write_text(objects + "\n", encoding="utf-8")
        run(["git", "update-ref", "refs/heads/qualified", revision], mirror, env)
        # A detached CI checkout can lack the parent objects. Bound the
        # temporary source at this commit, even for a full local checkout.
        (mirror / "shallow").write_text(revision + "\n", encoding="ascii")
        yield mirror.as_uri()
    finally:
        shutil.rmtree(mirror)


def package_names(snapshot):
    """Map stable source directories to the Cargo names in this pinned release."""
    return {name: item.get("package_name", name) for name, item in snapshot["packages"].items()}


def prime_git_cache(root, env, source, revision, fixture, snapshot):
    """Ask Cargo for one local Git object before resolving registry crates offline."""
    name = "mesh-transport" if fixture == "http2" else "mesh-cache-distributed"
    name = package_names(snapshot)[name]
    seed = root / "seed"
    seed.mkdir()
    (seed / "seeder.rs").write_text("", encoding="utf-8")
    # This root has no registry dependencies. The unused patch only makes
    # Cargo resolve the exact Git source, including on a new machine.
    (seed / "Cargo.toml").write_text(
        '[workspace]\n[package]\nname = "local-git-source"\nversion = "0.0.0"\n'
        'edition = "2024"\n[lib]\npath = "seeder.rs"\n[patch.crates-io]\n'
        f'{name} = {{ git = "{source}", rev = "{revision}" }}\n',
        encoding="utf-8",
    )
    # The regular Cargo offline path also works with an already cached pin.
    cmd = ["cargo", "generate-lockfile"]
    result = subprocess.run([*cmd, "--offline"], cwd=seed, env=env,
                            capture_output=True, timeout=90)
    if result.returncode:
        run(cmd, seed, dict(env, CARGO_NET_OFFLINE="false",
                            CARGO_NET_GIT_FETCH_WITH_CLI="true", GIT_ALLOW_PROTOCOL="file"))


def gateway_snapshot(snapshot, fixture):
    # Cargo ignores a dependency workspace's patches. Older releases used
    # registry TLS, so decide from the pinned candidate, never the checkout.
    patch = snapshot["root"].get("patch", {}).get("crates-io", {}).get("rustls")
    if fixture != "http2" or patch is None:
        return snapshot
    if patch != {"path": "vendor/rustls"}:
        raise ValueError("unexpected rustls patch source")
    versions = [p["version"] for p in tomllib.loads(snapshot["lock"].decode())["package"]
                if p["name"] == "rustls" and "source" not in p]
    if len(versions) != 1:
        raise ValueError("expected one locked vendored rustls version")
    return {**snapshot, "patches": {**snapshot["patches"], "rustls": {"version": versions[0]}}}


def materialize(template, root, source, revision, snapshot, fixture):
    text = (template / "Cargo.toml.in").read_text(encoding="utf-8")
    if "__AGENTUPLINK_GIT__" not in text or "__AGENTUPLINK_REV__" not in text:
        raise ValueError("consumer template must use both pin placeholders")
    text = text.replace("__AGENTUPLINK_GIT__", source).replace("__AGENTUPLINK_REV__", revision)
    # Keep the Rust imports stable even when the registry package was renamed.
    names = package_names(snapshot)
    for alias, package in names.items():
        if alias != package:
            text = text.replace(f'{alias} = {{ git = ', f'{alias} = {{ package = {json.dumps(package)}, git = ')
    if "rustls" in snapshot.get("patches", {}):
        text += f'\n[patch.crates-io]\nrustls = {{ git = "{source}", rev = "{revision}" }}\n'
    manifest = tomllib.loads(text)
    if "workspace" not in manifest:
        text += "\n[workspace]\n"
    deps = manifest["dependencies"]
    required = "mesh-transport" if fixture == "http2" else "mesh-cache-distributed"
    if required not in deps:
        raise ValueError(f"missing required direct dependency {required}")
    for name, spec in deps.items():
        if name in snapshot["packages"]:
            if not isinstance(spec, dict) or spec.get("git") != source or spec.get("rev") != revision:
                raise ValueError(f"{name} is not pinned to the selected Git commit")
            if spec.get("package", name) != names[name]:
                raise ValueError(f"wrong package for {name}")
        elif isinstance(spec, dict) and any(k in spec for k in ("git", "path", "workspace")):
            raise ValueError(f"unexpected source for {name}")
    spec = deps[required]
    feature = "http2" if fixture == "http2" else "coordination"
    if spec.get("default-features") is not False or spec.get("features") != [feature]:
        raise ValueError(f"{required} must enable only {feature} with defaults disabled")
    root.mkdir()
    (root / "Cargo.toml").write_text(text, encoding="utf-8")
    (root / "Cargo.lock").write_bytes(snapshot["lock"])
    shutil.copytree(template / "src", root / "src")
    return manifest["package"]["name"]


def locked_sources(lock, root_name, source, revision, snapshot):
    expected = f"git+{source}?rev={revision}#{revision}"
    seed = {
        (p["name"], p["version"], p.get("source"), p.get("checksum"))
        for p in tomllib.loads(snapshot["lock"].decode())["package"]
        if p.get("source", "").startswith("registry+")
    }
    aliases = {package: alias for alias, package in package_names(snapshot).items()}
    inventory = {**snapshot["packages"], **snapshot["patches"]}
    resolved = {}
    for name, version, origin, checksum in BOUNDARY["lock_records"](lock):
        if origin is None and name == root_name:
            continue
        alias = aliases.get(name, name)
        if alias in inventory:
            if (name != inventory[alias].get("package_name", alias)
                    or origin != expected or version != inventory[alias]["version"]):
                raise ValueError(f"wrong source or version for {name}")
            resolved[alias] = version
        elif (name, version, origin, checksum) not in seed:
            raise ValueError(f"unrecorded package or checksum for {name} {version}")
    return dict(sorted(resolved.items()))


def verify_graph(fixture, tree, metadata, packages, *, aliases=None, patched_tls=False):
    aliases = aliases or {}
    raw = {line.split()[0] for line in tree.splitlines() if line.strip()}
    names = {aliases.get(name, name) for name in raw}
    expected = GIT_PACKAGES[fixture] | ({"rustls"} if patched_tls else set())
    if set(packages) != expected or not expected <= names:
        raise ValueError("normal graph and pinned workspace packages must match the fixture")
    forbidden = names & (QUIC | {"redis-transport", "redis"})
    consumer = "mesh-gateway-http2" if fixture == "http2" else "mesh-gateway-cache-fixture"
    forbidden.update(
        name for name in names if name.startswith(("tunnel-", "mesh-", "meshmallow-"))
        and name not in expected and name != consumer
    )
    if fixture == "http2":
        if "h2" not in names:
            raise ValueError("the HTTP/2 dependency is missing")
        root, features = "mesh-transport", {"http2"}
    else:
        forbidden.update(names & {"h2", "tokio-rustls"})
        root, features = "mesh-cache-distributed", {"coordination"}
    ids = [p["id"] for p in metadata["packages"] if aliases.get(p["name"], p["name"]) == root]
    enabled = [n["features"] for n in metadata["resolve"]["nodes"] if n["id"] in ids]
    if len(ids) != 1 or enabled != [sorted(features)]:
        raise ValueError(f"unexpected features or duplicate resolution for {root}")
    if forbidden:
        raise ValueError(f"unexpected normal dependencies {sorted(forbidden)}")
    return sorted(names)


def graph(root, env, fixture, source, revision, snapshot, root_name):
    metadata = ["cargo", "metadata", "--offline", "--format-version", "1"]
    run(metadata, root, env)
    document = json.loads(run([*metadata, "--locked"], root, env))
    packages = locked_sources(root / "Cargo.lock", root_name, source, revision, snapshot)
    tree = run(["cargo", "tree", "--offline", "--locked", "--edges", "normal",
                "--prefix", "none", "--format", "{p}"], root, env)
    aliases = {package: alias for alias, package in package_names(snapshot).items()}
    names = verify_graph(fixture, tree, document, packages, aliases=aliases,
                         patched_tls="rustls" in snapshot["patches"])
    if root_name not in names:
        raise ValueError("the resolved graph lacks the fixture crate")
    # The lock includes a local file URL. Normalise only the already-verified
    # source prefix before computing the portable digest.
    raw = (root / "Cargo.lock").read_bytes()
    portable = raw.replace(source.encode(), b"file:///agentuplink")
    return {"normal_packages": names, "git_packages": packages,
            "normalized_lock_sha256": hashlib.sha256(portable).hexdigest()}


CACHE_CASES = {
    "direct-baseline": (32, {"origin_reads": 32}),
    "local-cache": (32, {"origin_reads": 1}),
    "peer-read": (32, {"peer_hits": 32, "peer_reads": 32}),
    "coordinated-cold-fill": (32, {"origin_reads": 1, "coordination_capacity": 128}),
    "stale-owner": (1, {"peer_errors": 1, "peer_reads": 1, "origin_reads": 1}),
    "corrupt-peer-reply": (1, {"corrupt_peer_replies": 1, "peer_reads": 1, "peer_hits": 1, "origin_reads": 1}),
    "cancelled-follower": (3, {"cancelled": 1, "origin_reads": 1, "coordination_capacity": 32}),
    "origin-outage": (2, {"origin_failures": 1, "origin_reads": 1, "expected_rejections": 1}),
    "cache-pressure": (3, {"origin_reads": 3}),
    "tenant-isolation": (3, {"authorization_denials": 1, "origin_reads": 2,
                              "expected_rejections": 1}),
    "authoritative-write": (2, {"origin_writes": 1, "origin_reads": 1}),
    "rollback-to-direct": (2, {"origin_reads": 2}),
}

CACHE_COUNTERS = """
    operations successes expected_rejections cancelled coordination_followers
    coordination_capacity origin_reads origin_writes origin_failures peer_reads peer_hits
    peer_errors peer_writes corrupt_peer_replies authorization_checks authorization_denials
    app_verifications mesh_verifications elapsed_ns latency_p50_ns latency_p95_ns latency_p99_ns
""".split()


def cache_result(stdout):
    rows = {}
    for line in stdout.splitlines():
        item = parse_record(line)
        name = item["case"]
        if name not in CACHE_CASES or name in rows:
            raise ValueError("unexpected or repeated cache case")
        count, checks = CACHE_CASES[name]
        if (item["schema"] != "mesh-gateway-cache/v1" or item["seed"] != 388
                or item["status"] != "passed" or item["correct"] is not True):
            raise ValueError(f"{name} did not pass")
        counters = {key: item[key] for key in CACHE_COUNTERS}
        if any(type(value) is not int or value < 0 for value in counters.values()):
            raise ValueError(f"invalid {name} counters")
        rejected = checks.get("expected_rejections", 0)
        cancelled = checks.get("cancelled", 0)
        successes = count - rejected - cancelled
        # Only successful reads run application verification. The authoritative
        # write is followed by a separately verified direct read.
        reads = successes - checks.get("origin_writes", 0)
        direct = name in {"direct-baseline", "local-cache", "authoritative-write", "rollback-to-direct"}
        expected = {
            "operations": count, "successes": successes, "authorization_checks": count,
            "app_verifications": reads, "mesh_verifications": 0 if direct else reads,
            **checks,
        }
        for key in CACHE_COUNTERS:
            if key.startswith("latency_") or key in {"elapsed_ns", "coordination_followers"}:
                continue
            if counters[key] != expected.get(key, 0):
                raise ValueError(f"incorrect {name} observation for {key}")
        if bool(counters["coordination_followers"]) != bool(counters["coordination_capacity"]):
            raise ValueError(f"incorrect {name} follower participation")
        if not (0 < counters["latency_p50_ns"] <= counters["latency_p95_ns"]
                <= counters["latency_p99_ns"] <= counters["elapsed_ns"]):
            raise ValueError(f"invalid {name} latency")
        rate = count * 1_000_000_000 / counters["elapsed_ns"]
        actual = item["throughput_ops_per_sec"]
        if type(actual) not in (int, float) or not math.isclose(actual, rate, rel_tol=0, abs_tol=0.00051):
            raise ValueError(f"invalid {name} operation rate")
        rows[name] = dict(counters, attempted_ops_per_second=round(rate, 3))
    if rows.keys() != CACHE_CASES.keys():
        raise ValueError("missing cache case")
    return rows


HTTP_CASES = {
    "direct_h2_baseline": {"transport": "direct_h2", "mutual_tls": True, "status": 200,
                           "connections": 1, "dispatches": 1, "setup_and_echo_micros": int},
    "pooled_http2_adapter": {"transport": "mesh_transport_http2", "shared_pool": True,
                             "connections": 1, "requests": 2, "mutual_tls": True,
                             "setup_and_echo_micros": int, "reused_health_micros": int},
    "blackhole_isolation": {"outcome": "timeout", "healthy_sibling": True, "external_services": 0},
    "pin_rotation_overlap": {"pin_revision": int, "predecessor_admitted": True,
                             "successor_admitted": True, "live_links": 2},
    "pin_withdrawal": {"pin_revision": int, "predecessor_admitted": False,
                       "retained_handle_rejected": True, "old_peer_dispatches": 1,
                       "successor_health": True},
    "cancelled_bulk_backpressure": {"admitted": 1, "sender_blocked": True,
                                    "cancel_observed": True, "client_send_accepted_bytes": 8192,
                                    "stream_permit_returned": True},
    "healthy_sibling_latency": {"elapsed_micros": int, "limit_micros": 1_000_000,
                                "same_http2_connection": True},
    "possible_dispatch_no_replay": {"client_outcome": "unknown", "request_attempts": 1,
                                    "server_effects": 1, "automatic_replays": 0, "later_health": True,
                                    "headers_before_body": True, "connections": 2},
}
HTTP_CASES["rollback_to_direct"] = HTTP_CASES["direct_h2_baseline"]


def http2_result(stdout, revision):
    data = parse_record(stdout)
    if (data["schema"] != "mesh-gateway-http2.v1" or data["status"] != "passed"
            or data["revision"] != revision or data["missing_cases"] != []
            or data["error_code"] is not None or data["payloads_emitted"] is not False
            or data["required_cases"] != list(HTTP_CASES)):
        raise ValueError("HTTP/2 gateway result is incomplete or for a different revision")
    rows = {}
    for check in data["checks"]:
        name = check["case"]
        if name not in HTTP_CASES or name in rows or check["passed"] is not True:
            raise ValueError("unexpected, repeated or failed HTTP/2 case")
        observation = check["observation"]
        fields = {}
        for key, expected in HTTP_CASES[name].items():
            value = observation[key]
            if expected is int:
                valid = type(value) is int and value > 0
            else:
                valid = type(value) is type(expected) and value == expected
            if not valid:
                raise ValueError(f"invalid {name} observation for {key}")
            fields[key] = value
        rows[name] = fields
    if rows.keys() != HTTP_CASES.keys():
        raise ValueError("missing HTTP/2 case")
    if rows["pin_withdrawal"]["pin_revision"] <= rows["pin_rotation_overlap"]["pin_revision"]:
        raise ValueError("pin withdrawal did not advance the trust revision")
    sibling = rows["healthy_sibling_latency"]
    if sibling["elapsed_micros"] > sibling["limit_micros"]:
        raise ValueError("sibling exceeded its deadline")
    return rows


def built_binary(messages, name, target):
    binaries = []
    for line in messages.splitlines():
        item = json.loads(line)
        if (item["reason"] == "compiler-artifact" and item["target"]["name"] == name
                and item["target"]["kind"] == ["bin"] and item.get("executable")):
            binaries.append(Path(item["executable"]))
    if len(binaries) != 1:
        raise ValueError("expected exactly one consumer executable from this build")
    binary = binaries[0].resolve(strict=True)
    if not binary.is_relative_to(target.resolve()) or not binary.is_file():
        raise ValueError("consumer executable outside selected target")
    return binary


def run_fixture(root, env, fixture, revision, name):
    messages = run(
        ["cargo", "build", "--offline", "--locked", "--message-format=json-render-diagnostics"],
        root, env,
    )
    binary = built_binary(messages, name, Path(env["CARGO_TARGET_DIR"]))
    if fixture == "cache":
        stdout = run([binary, "--seed", "388", "--operations", "32"], root, env, timeout=45)
        return cache_result(stdout)
    stdout = run([binary, "--revision", revision], root, env, timeout=45)
    return http2_result(stdout, revision)


def fixture_digest(template):
    files = [template / "Cargo.toml.in", *sorted((template / "src").rglob("*.rs"))]
    digest = hashlib.sha256()
    for path in files:
        digest.update(path.relative_to(template).as_posix().encode("utf-8") + b"\0")
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def qualify(args):
    revision, bundle_digest = identity(args)
    snapshot = gateway_snapshot(RELEASE["source_snapshot"](args.repository, revision), args.fixture)
    env = {key: val for key, val in os.environ.items() if not key.startswith("GIT_")}
    env.update(CARGO_NET_OFFLINE="true", RUSTUP_TOOLCHAIN=TOOLCHAIN, GIT_ALLOW_PROTOCOL="file")
    for command in ("rustc", "cargo"):
        version = run([command, "--version"], ROOT, env)
        if not version.startswith(f"{command} {TOOLCHAIN} "):
            raise ValueError(f"expected {command} {TOOLCHAIN}")
    template = ROOT / "tests" / ("mesh-gateway-" + args.fixture)
    template_hash = fixture_digest(template)
    context = BOUNDARY["persistent_target_context"](None, "cargo", TOOLCHAIN)
    with BOUNDARY["persistent_target"](args.target_dir, context) as target:
        env["CARGO_TARGET_DIR"] = str(target)
        with (
            pinned_repository(args.repository, target, revision, env) as source,
            tempfile.TemporaryDirectory(prefix="mesh-gateway-") as temporary,
        ):
            work = Path(temporary)
            root = work / "consumer"
            name = materialize(template, root, source, revision, snapshot, args.fixture)
            prime_git_cache(work, env, source, revision, args.fixture, snapshot)
            evidence = graph(root, env, args.fixture, source, revision, snapshot, name)
            before = (root / "Cargo.lock").read_bytes()
            result = run_fixture(root, env, args.fixture, revision, name)
            if before != (root / "Cargo.lock").read_bytes():
                raise ValueError("the consumer lock changed while testing")
    if fixture_digest(template) != template_hash:
        raise ValueError("the fixture changed during qualification")
    return {
        "schema": 1, "fixture": args.fixture, "scope": "synthetic-gateway",
        "fixture_sha256": template_hash,
        "source_commit": revision, "manifest_sha256": bundle_digest,
        "pin": "previous" if args.previous else ("bundle" if args.bundle else "candidate"),
        "toolchain": TOOLCHAIN, **evidence, "result": result,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", choices=("http2", "cache"))
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--target-dir", type=Path, required=True)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--candidate", help="full local Git commit for pre-release checks")
    source.add_argument("--bundle", type=Path, help="checked candidate bundle")
    parser.add_argument("--previous", action="store_true",
                        help="check the rollback revision from the verified bundle")
    args = parser.parse_args()
    try:
        report = qualify(args)
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    except (ValueError, RuntimeError, OSError, KeyError, TypeError, OverflowError, subprocess.SubprocessError) as exc:
        sys.exit(f"gateway qualification failed: {exc}")


if __name__ == "__main__":
    main()
