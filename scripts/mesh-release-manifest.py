#!/usr/bin/env python3
"""Generate or verify a mesh release manifest against committed source and evidence."""

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
PACKAGE_GROUPS = ("libraries", "compatibility")
PROTOCOL_PATCHES = {"h3", "h3-quinn", "quinn-proto"}


def git(repository, *args):
    result = subprocess.run(
        ["git", "-C", repository, *args], capture_output=True, check=True
    )
    return result.stdout


def validate_commit(repository, value):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise ValueError("expected a full immutable Git commit")
    if git(repository, "rev-parse", "--verify", f"{value}^{{commit}}").decode().strip() != value:
        raise ValueError(f"{value} is not the ID of a commit")
    return value


def commit_path(repository, commit, path):
    return git(repository, "show", f"{commit}:{path}")


def toml(data):
    return tomllib.loads(data.decode("utf-8"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def tree(repository, commit, path):
    kind = git(repository, "cat-file", "-t", f"{commit}:{path}").decode().strip()
    if kind != "tree":
        raise ValueError(f"{path} is not a source tree in {commit}")
    return git(repository, "rev-parse", f"{commit}:{path}").decode().strip()


def source_inventory(repository, commit):
    manifest = commit_path(repository, commit, "Cargo.toml")
    root = toml(manifest)
    workspace = root["workspace"]
    inventory = workspace["metadata"]["mesh-libraries"]
    members = set(workspace["members"])
    packages = {}
    for group in PACKAGE_GROUPS:
        for name in inventory[group]:
            path = f"crates/{name}"
            if path not in members or name in packages:
                raise ValueError(f"invalid mesh package inventory entry {name}")
            package = toml(commit_path(repository, commit, f"{path}/Cargo.toml"))["package"]
            if package["name"] != name:
                raise ValueError(f"package identity does not match {path}")
            version = package["version"]
            rust_version = package["rust-version"]
            if not isinstance(version, str) or not isinstance(rust_version, str):
                raise ValueError(f"{name} needs an explicit version and minimum Rust version")
            packages[name] = {
                "group": group,
                "version": version,
                "rust_version": rust_version,
                "tree": tree(repository, commit, path),
            }
    expected = {Path(member).name for member in members if Path(member).name.startswith("mesh-")}
    expected.update(("ninep-wire", "redis-transport"))
    if (
        set(packages) != expected - set(inventory["fixtures"])
        or set(inventory["protocol-patches"]) != PROTOCOL_PATCHES
    ):
        raise ValueError("the shared libraries and all coupled protocol patches are required")
    patches = {}
    for name in sorted(PROTOCOL_PATCHES):
        path = root["patch"]["crates-io"][name]["path"]
        package = toml(commit_path(repository, commit, f"{path}/Cargo.toml"))["package"]
        if package["name"] != name:
            raise ValueError(f"protocol patch {name} does not match {path}")
        patches[name] = {"path": path, "version": package["version"], "tree": tree(repository, commit, path)}
    return (
        packages,
        patches,
        sha256(manifest),
        sha256(commit_path(repository, commit, "Cargo.lock")),
    )


def source_digest(repository, commit, path):
    archive = git(repository, "archive", "--format=tar", commit, path)
    digest = hashlib.sha256()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as files:
        for entry in sorted(files.getmembers(), key=lambda item: item.name):
            if not entry.isfile() or {"target", "__pycache__"}.intersection(Path(entry.name).parts):
                continue
            with files.extractfile(entry) as content:
                digest.update(entry.name.encode("utf-8"))
                digest.update(b"\0")
                digest.update(content.read())
                digest.update(b"\0")
    return digest.hexdigest()


def checked_compatibility(data, repository, commit, manifest_digest, lock_digest, packages, patches):
    report = json.loads(data)
    if (
        report["schema"] != 1
        or report["candidate"]["commit"] != commit
        or report["workspace_manifest_sha256"] != manifest_digest
        or report["workspace_lock_sha256"] != lock_digest
        or report["toolchain"] != "1.95.0"
        or report["compile"] is not True
        or report["status"] != "passed"
        or report["pending_profiles"]
        or report["required_profiles_missing"]
    ):
        raise ValueError("compatibility needs successful locked compilation of the candidate")
    hashes = report["candidate"]["source_sha256"]
    paths = {f"crates/{name}" for name in packages}
    patch_paths = {patch["path"] for patch in patches.values()}
    required = {
        f"crates/{name}" for name, package in packages.items()
        if package["group"] == "libraries" and name != "ninep-wire"
    } | patch_paths
    if not required.issubset(hashes) or hashes.keys() - paths - patch_paths:
        raise ValueError("compatibility evidence does not identify the shared source and patches")
    for path, tested_digest in hashes.items():
        if source_digest(repository, commit, path) != tested_digest:
            raise ValueError(f"compatibility evidence tested different source at {path}")
    profiles = {}
    for profile in report["profiles"]:
        name = profile["name"]
        if name in profiles or profile["compile"] is not True or profile["status"] != "passed":
            raise ValueError(f"invalid or incomplete compatibility profile {name}")
        profiles[name] = {
            key: profile[key] for key in ("features", "default_features", "dependencies", "target")
        }
    if not {
        "mesh-cache-default-consumer",
        "mesh-cache-minimal-consumer",
        "mesh-transport-http2-consumer",
        "mesh-transport-http3-consumer",
        "mesh-transport-http2-http3-consumer",
    }.issubset(profiles):
        raise ValueError("compatibility evidence is missing required consumer profiles")
    return {"toolchain": report["rustc"], "profiles": profiles}


def checked_benchmark(data, commit):
    samples = [json.loads(line) for line in data.splitlines() if line.strip()]
    if not samples or any(
        sample.get("source_commit") != commit or sample.get("source_clean") is not True
        or "failed" in sample or not sample.get("variant")
        for sample in samples
    ):
        raise ValueError("benchmark evidence must contain successful samples of the candidate")
    return len(samples)


def release_id(value):
    if not RELEASE_ID.fullmatch(value):
        raise ValueError(f"invalid release identifier {value!r}")
    return value


def local_notes(repository, commit, path):
    if not re.fullmatch(r"docs/[A-Za-z0-9_/-][A-Za-z0-9_./-]*\.md", path) or ".." in path.split("/"):
        raise ValueError("release notes must be a committed Markdown path under docs/")
    notes = commit_path(repository, commit, path)
    if not notes.strip():
        raise ValueError("release notes are empty")
    return {"path": path, "sha256": sha256(notes)}


def manifest_for(args):
    candidate = validate_commit(args.repository, args.candidate)
    previous = validate_commit(args.repository, args.previous_commit)
    if previous == candidate or args.previous_release == args.release:
        raise ValueError("the previous release must be distinct from the candidate")
    git(args.repository, "merge-base", "--is-ancestor", previous, candidate)
    previous_packages, previous_patches, _, _ = source_inventory(args.repository, previous)
    packages, patches, root_digest, lock_digest = source_inventory(args.repository, candidate)
    compatibility_data = args.compatibility.read_bytes()
    benchmark_data = args.benchmark.read_bytes()
    compatibility = checked_compatibility(
        compatibility_data, args.repository, candidate, root_digest, lock_digest, packages, patches
    )
    samples = checked_benchmark(benchmark_data, candidate)
    return {
        "schema": 1,
        "release": release_id(args.release),
        "source_commit": candidate,
        "packages": packages,
        "protocol_patches": patches,
        "workspace_lock_sha256": lock_digest,
        "previous": {
            "release": release_id(args.previous_release),
            "source_commit": previous,
            "packages": previous_packages,
            "protocol_patches": previous_patches,
        },
        "notes": local_notes(args.repository, candidate, args.notes),
        "compatibility": {
            "artifact": args.compatibility.name,
            "sha256": sha256(compatibility_data),
            **compatibility,
        },
        "benchmark": {
            "artifact": args.benchmark.name,
            "sha256": sha256(benchmark_data),
            "samples": samples,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--release", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--previous-release", required=True)
    parser.add_argument("--previous-commit", required=True)
    parser.add_argument("--notes", required=True)
    parser.add_argument("--compatibility", type=Path, required=True)
    parser.add_argument("--benchmark", type=Path, required=True)
    parser.add_argument("--check", type=Path, help="verify an existing manifest instead of emitting it")
    args = parser.parse_args()
    try:
        document = manifest_for(args)
        if args.check is None:
            print(json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True))
        elif json.loads(args.check.read_bytes()) != document:
            raise ValueError("the manifest differs from the verified source or evidence")
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            error = error.stderr.decode(errors="replace").strip() or error
        raise SystemExit(f"Mesh release manifest: {error}") from error


if __name__ == "__main__":
    main()
