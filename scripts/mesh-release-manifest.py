#!/usr/bin/env python3
"""Generate or verify a mesh release manifest against committed source and evidence."""

import argparse
from datetime import datetime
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
REQUIRED_COMPATIBILITY_PROFILES = {
    "mesh-cache-default-consumer",
    "mesh-cache-minimal-consumer",
    "mesh-transport-http2-consumer",
    "mesh-transport-http3-consumer",
    "mesh-transport-http2-http3-consumer",
}
REQUIRED_PROFILE_MODES = {
    "mesh-cache-default-consumer": ("mesh-cache", "default", ()),
    "mesh-cache-minimal-consumer": ("mesh-cache", "minimal", ()),
    "mesh-transport-http2-consumer": ("mesh-transport", "features", ("http2",)),
    "mesh-transport-http3-consumer": ("mesh-transport", "features", ("http3",)),
    "mesh-transport-http2-http3-consumer": ("mesh-transport", "features", ("http2", "http3")),
}
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")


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


def breaking_version_increment(previous, current):
    old_match = SEMVER.fullmatch(previous) if isinstance(previous, str) else None
    new_match = SEMVER.fullmatch(current) if isinstance(current, str) else None
    if not old_match or not new_match:
        raise ValueError("compatibility evidence contains an unsupported package version")
    old = tuple(int(part) for part in old_match.groups())
    new = tuple(int(part) for part in new_match.groups())
    if new < old:
        raise ValueError("a shared crate version moved backwards")
    return new[0] > old[0] or (old[0] == 0 and new[1] > old[1])


def compatibility_profile_mode(name, package):
    required = REQUIRED_PROFILE_MODES.get(name)
    if required is not None:
        if required[0] != package:
            return None
        return required
    for suffix, mode in (("-default", "default"), ("-minimal", "minimal"), ("-all-features", "all")):
        if name == f"{package}{suffix}":
            return package, mode, ()
    return None


def checked_compatibility(
    data, repository, commit, previous_commit, manifest_digest, lock_digest,
    previous_packages, packages, patches,
):
    report = json.loads(data)
    tool = report.get("tool") if isinstance(report, dict) else None
    if (
        not isinstance(tool, dict)
        or tool.get("name") != "cargo-semver-checks"
        or tool.get("version") != "0.52.0"
        or not isinstance(tool.get("reported_version"), str)
        or not re.search(r"\bcargo-semver-checks\s+0\.52\.0(?:\b|$)", tool["reported_version"])
    ):
        raise ValueError("compatibility evidence must identify cargo-semver-checks 0.52.0")
    if (
        report["schema"] != 2
        or report["candidate"]["commit"] != commit
        or report["baseline"]["commit"] != previous_commit
        or report["baseline"]["commit"] == commit
        or report["workspace_manifest_sha256"] != manifest_digest
        or report["workspace_lock_sha256"] != lock_digest
        or report["toolchain"] != "1.95.0"
        or report["compile"] is not True
        or report["status"] != "passed"
        or report["pending_profiles"]
        or report["required_profiles_missing"]
    ):
        raise ValueError("compatibility needs a successful Rust 1.95 source comparison against the reviewed baseline")

    review = report["baseline"]["review"]
    if not isinstance(review, dict):
        raise ValueError("compatibility evidence needs a structured JSON baseline review")
    review_path = review.get("path")
    if (
        not isinstance(review_path, str)
        or not re.fullmatch(r"docs/[A-Za-z0-9_./-]+\.json", review_path)
        or ".." in review_path.split("/")
    ):
        raise ValueError("compatibility evidence needs a committed baseline review under docs/")
    review_data = commit_path(repository, commit, review_path)
    review_document = json.loads(review_data)
    if not isinstance(review_document, dict):
        raise ValueError("compatibility evidence needs a structured JSON baseline review")
    reviewers = review_document.get("reviewed_by")
    timestamp = review_document.get("reviewed_at")
    scope = review_document.get("scope")
    rationale = review_document.get("rationale")
    try:
        reviewed_at = datetime.fromisoformat(timestamp)
    except (TypeError, ValueError) as error:
        raise ValueError("committed baseline review needs an explicit timestamp with seconds") from error
    if (
        review.get("sha256") != sha256(review_data)
        or review_document.get("schema") != 1
        or review_document.get("decision") != "approved"
        or review_document.get("baseline_commit") != previous_commit
        or not isinstance(reviewers, list)
        or not reviewers
        or any(not isinstance(name, str) or not name.strip() for name in reviewers)
        or not isinstance(timestamp, str)
        or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})", timestamp)
        or reviewed_at.tzinfo is None
        or reviewed_at.utcoffset() is None
        or not isinstance(scope, str)
        or not scope.strip()
        or not isinstance(rationale, str)
        or not rationale.strip()
        or review.get("reviewed_by") != reviewers
        or review.get("reviewed_at") != reviewed_at.isoformat()
    ):
        raise ValueError("compatibility evidence is not bound to a committed review of the previous release")

    hashes = report["candidate"]["source_sha256"]
    paths = {f"crates/{name}" for name in packages}
    patch_paths = {patch["path"] for patch in patches.values()}
    if set(hashes) != paths | patch_paths:
        raise ValueError("compatibility evidence does not identify the shared source and patches")
    for path, tested_digest in hashes.items():
        if source_digest(repository, commit, path) != tested_digest:
            raise ValueError(f"compatibility evidence tested different source at {path}")
    profiles = {}
    checked_packages = set()
    for profile in report["profiles"]:
        name = profile["name"]
        package = profile.get("package")
        command = profile.get("command")
        profile_mode = compatibility_profile_mode(name, package)
        mode = profile_mode[1] if profile_mode is not None else None
        requested_features = list(profile_mode[2]) if profile_mode is not None else []
        profile_flags = {
            "default": ["--default-features"],
            "minimal": ["--only-explicit-features"],
            "all": ["--all-features"],
            "features": ["--only-explicit-features", "--features", ",".join(requested_features)],
        }.get(mode)
        expected_command = [
            "+1.95.0", "semver-checks", "check-release",
            "--manifest-path", f"crates/{package}/Cargo.toml",
            "--package", package,
            "--baseline-rev", previous_commit,
            "--verbose",
            *(profile_flags or []),
        ]
        valid_command = (
            isinstance(command, list)
            and all(isinstance(part, str) for part in command)
            and mode is not None
            and command == expected_command
        )
        if (
            name in profiles
            or package not in packages
            or not valid_command
            or profile.get("features") != requested_features
            or profile.get("default_features") is not (mode == "default")
            or profile.get("target") != "host"
            or profile["compile"] is not True
            or profile["status"] != "passed"
            or profile.get("baseline_commit") != previous_commit
            or profile.get("exit_code") != 0
        ):
            raise ValueError(f"invalid or incomplete compatibility profile {name}")
        checked_packages.add(package)
        profiles[name] = {
            key: profile[key] for key in ("features", "default_features", "dependencies", "target")
        }
    if not REQUIRED_COMPATIBILITY_PROFILES.issubset(profiles):
        raise ValueError("compatibility evidence is missing required consumer profiles")
    if checked_packages != set(packages):
        raise ValueError("compatibility evidence is missing a supported shared crate")

    expected_breaks = {
        name for name, package in packages.items()
        if breaking_version_increment(previous_packages[name]["version"], package["version"])
    }
    version_breaks = report.get("version_breaks")
    if not isinstance(version_breaks, dict) or set(version_breaks) != expected_breaks:
        raise ValueError("compatibility evidence does not match the prescribed breaking version changes")
    notes = report.get("migration_notes")
    if expected_breaks:
        if not isinstance(notes, dict):
            raise ValueError("a breaking compatibility change needs migration notes")
        checked_notes = local_notes(repository, commit, notes.get("path", ""))
        if checked_notes["sha256"] != notes.get("sha256"):
            raise ValueError("compatibility evidence references different migration notes")
    elif notes is not None:
        checked_notes = local_notes(repository, commit, notes.get("path", ""))
        if checked_notes["sha256"] != notes.get("sha256"):
            raise ValueError("compatibility evidence references different migration notes")
    else:
        checked_notes = None

    return {
        "toolchain": report["rustc"],
        "baseline": {"source_commit": previous_commit, "review": review},
        "tool": report["tool"],
        "profiles": profiles,
        "version_breaks": version_breaks,
        "migration_notes": checked_notes,
    }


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
        compatibility_data, args.repository, candidate, previous, root_digest, lock_digest,
        previous_packages, packages, patches,
    )
    samples = checked_benchmark(benchmark_data, candidate)
    return {
        "schema": 1,
        "release": release_id(args.release),
        "source_commit": candidate,
        "packages": packages,
        "protocol_patches": patches,
        "workspace_manifest_sha256": root_digest,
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
