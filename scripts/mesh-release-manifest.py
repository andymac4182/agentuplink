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
from types import MappingProxyType

ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
API_TOOLCHAIN = "1.95.0"
PACKAGE_GROUPS = ("libraries", "compatibility")
PROTOCOL_PATCHES = frozenset(("h3", "h3-quinn", "quinn-proto"))
REQUIRED_PROFILE_SPECS = MappingProxyType({
    "mesh-cache-default-consumer": ("mesh-cache", (), True),
    "mesh-cache-minimal-consumer": ("mesh-cache", (), False),
    "mesh-transport-http2-consumer": ("mesh-transport", ("http2",), False),
    "mesh-transport-http3-consumer": ("mesh-transport", ("http3",), False),
    "mesh-transport-http2-http3-consumer": ("mesh-transport", ("http2", "http3"), False),
})
REQUIRED_PROFILE_NAMES = frozenset(REQUIRED_PROFILE_SPECS)
SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?\Z")


def git(repository, *args):
    result = subprocess.run(
        ["git", "-C", repository, *args], capture_output=True, check=True
    )
    return result.stdout


class RepositoryReader:
    """Read immutable commit objects in batches for one command invocation."""

    def __init__(self, repository):
        self.repository = Path(repository)
        self._files = {}
        self._trees = {}
        self._snapshots = {}
        self._validated_commits = set()

    def run(self, *args, input=None):
        if input is None:
            result = subprocess.run(
                ["git", "-C", str(self.repository), *args], capture_output=True, check=True
            )
        else:
            result = subprocess.run(
                ["git", "-C", str(self.repository), *args],
                input=input,
                capture_output=True,
                check=True,
            )
        return result.stdout

    def validate_commit(self, value):
        if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
            raise ValueError("expected a full immutable Git commit")
        if value not in self._validated_commits:
            resolved = self.run("rev-parse", "--verify", f"{value}^{{commit}}").decode().strip()
            if resolved != value:
                raise ValueError(f"{value} is not the ID of a commit")
            self._validated_commits.add(value)
        return value

    def committed_files(self, commit, paths):
        paths = tuple(dict.fromkeys(paths))
        if any(
            not isinstance(path, str)
            or not path
            or path.startswith("/")
            or ".." in Path(path).parts
            or "\n" in path
            or "\r" in path
            for path in paths
        ):
            raise ValueError("committed source paths must be safe repository-relative paths")
        missing = [path for path in paths if (commit, path) not in self._files]
        if missing:
            requests = "".join(f"{commit}:{path}\n" for path in missing).encode()
            raw = self.run("cat-file", "--batch", input=requests)
            offset = 0
            for path in missing:
                line_end = raw.find(b"\n", offset)
                if line_end < 0:
                    raise ValueError(f"Git returned an incomplete object header for {path}")
                header = raw[offset:line_end].split()
                offset = line_end + 1
                if len(header) == 2 and header[1] == b"missing":
                    raise ValueError(f"committed source path does not exist: {path}")
                if len(header) != 3 or header[1] != b"blob":
                    raise ValueError(f"committed source path is not a file: {path}")
                size = int(header[2])
                content = raw[offset:offset + size]
                if len(content) != size or raw[offset + size:offset + size + 1] != b"\n":
                    raise ValueError(f"Git returned incomplete content for {path}")
                offset += size + 1
                self._files[(commit, path)] = content
            if offset != len(raw):
                raise ValueError("Git returned unexpected trailing object data")
        return {path: self._files[(commit, path)] for path in paths}

    def tree_ids(self, commit, paths):
        paths = tuple(dict.fromkeys(paths))
        missing = [path for path in paths if (commit, path) not in self._trees]
        if missing:
            raw = self.run("ls-tree", "-d", "--full-tree", commit, "--", *missing)
            found = {}
            for line in raw.splitlines():
                metadata, path = line.split(b"\t", 1)
                fields = metadata.split()
                if len(fields) != 3 or fields[1] != b"tree":
                    raise ValueError("committed source directory is not a Git tree")
                found[path.decode("utf-8")] = fields[2].decode("ascii")
            for path in missing:
                if path not in found:
                    raise ValueError(f"{path} is not a source tree in {commit}")
                self._trees[(commit, path)] = found[path]
        return {path: self._trees[(commit, path)] for path in paths}

    def source_snapshot(self, commit):
        if commit in self._snapshots:
            return self._snapshots[commit]

        manifest_bytes = self.committed_files(commit, ("Cargo.toml",))["Cargo.toml"]
        root = toml(manifest_bytes)
        workspace = root["workspace"]
        inventory = workspace["metadata"]["mesh-libraries"]
        members = set(workspace["members"])
        package_names = []
        package_groups = {}
        for group in PACKAGE_GROUPS:
            names = inventory[group]
            if not isinstance(names, list):
                raise ValueError(f"invalid {group} mesh package inventory")
            for name in names:
                path = f"crates/{name}"
                if path not in members or name in package_groups:
                    raise ValueError(f"invalid mesh package inventory entry {name}")
                package_names.append(name)
                package_groups[name] = group

        patch_names = inventory["protocol-patches"]
        if (
            not isinstance(patch_names, list)
            or len(patch_names) != len(set(patch_names))
            or set(patch_names) != PROTOCOL_PATCHES
        ):
            raise ValueError("the shared libraries and all coupled protocol patches are required")
        names_by_directory = inventory.get("package-names", {})
        registry_libraries = set(inventory.get("registry-libraries", ()))
        if (
            names_by_directory.keys() - package_groups.keys()
            or registry_libraries - set(inventory["libraries"])
            or len({names_by_directory.get(name, name) for name in package_groups}) != len(package_groups)
        ):
            raise ValueError("invalid registry mesh library inventory")
        package_paths = {name: f"crates/{name}" for name in package_names}
        patch_paths = {}
        for name in sorted(PROTOCOL_PATCHES):
            path = root["patch"]["crates-io"][name]["path"]
            if (
                not isinstance(path, str)
                or not path
                or path.startswith("/")
                or ".." in Path(path).parts
                or "\n" in path
                or "\r" in path
            ):
                raise ValueError(f"invalid committed protocol patch path for {name}")
            patch_paths[name] = path

        cargo_paths = ["Cargo.lock"]
        cargo_paths.extend(f"{path}/Cargo.toml" for path in package_paths.values())
        cargo_paths.extend(f"{path}/Cargo.toml" for path in patch_paths.values())
        committed = self.committed_files(commit, cargo_paths)
        tree_paths = tuple(package_paths.values()) + tuple(patch_paths.values())
        trees = self.tree_ids(commit, tree_paths)

        packages = {}
        package_manifests = {}
        for name, path in package_paths.items():
            package_manifests[name] = toml(committed[f"{path}/Cargo.toml"])
            package = package_manifests[name]["package"]
            package_name = names_by_directory.get(name, name)
            if package.get("name") != package_name:
                raise ValueError(f"package identity does not match {path}")
            publish = package.get("publish")
            if isinstance(publish, dict) and publish.get("workspace") is True:
                publish = workspace.get("package", {}).get("publish")
            if name in registry_libraries:
                if publish != ["crates-io"]:
                    raise ValueError(f"registry mesh package {name} must publish only to crates.io")
            elif publish is not False:
                raise ValueError(f"shared source package {name} must remain registry-free (publish = false)")
            version = package["version"]
            rust_version = package["rust-version"]
            if not isinstance(version, str) or not isinstance(rust_version, str):
                raise ValueError(f"{name} needs an explicit version and minimum Rust version")
            packages[name] = {
                "group": package_groups[name],
                "version": version,
                "rust_version": rust_version,
                "tree": trees[path],
            }
            if name != package_name:
                packages[name]["package_name"] = package_name

        expected = {Path(member).name for member in members if Path(member).name.startswith("mesh-")}
        expected.update(("ninep-wire", "redis-transport"))
        fixtures = inventory["fixtures"]
        if not isinstance(fixtures, list) or set(packages) != expected - set(fixtures):
            raise ValueError("the shared mesh package inventory is incomplete")

        patches = {}
        for name, path in patch_paths.items():
            package = toml(committed[f"{path}/Cargo.toml"])["package"]
            if package.get("name") != name:
                raise ValueError(f"protocol patch {name} does not match {path}")
            patches[name] = {"path": path, "version": package["version"], "tree": trees[path]}

        snapshot = {
            "packages": packages,
            "patches": patches,
            "manifest": manifest_bytes,
            "lock": committed["Cargo.lock"],
            "root": root,
            "package_manifests": package_manifests,
            "manifest_sha256": sha256(manifest_bytes),
            "lock_sha256": sha256(committed["Cargo.lock"]),
        }
        self._snapshots[commit] = snapshot
        return snapshot

    def is_ancestor(self, predecessor, candidate):
        return self.run("merge-base", "--is-ancestor", predecessor, candidate)


def validate_commit(repository, value):
    return RepositoryReader(repository).validate_commit(value)


def commit_path(repository, commit, path):
    return RepositoryReader(repository).committed_files(commit, (path,))[path]


def toml(data):
    return tomllib.loads(data.decode("utf-8"))


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def source_snapshot(repository, commit, reader=None):
    reader = reader or RepositoryReader(repository)
    return reader.source_snapshot(commit)


def source_inventory(repository, commit, reader=None):
    snapshot = source_snapshot(repository, commit, reader)
    return (
        snapshot["packages"],
        snapshot["patches"],
        snapshot["manifest_sha256"],
        snapshot["lock_sha256"],
    )


def tree(repository, commit, path):
    return RepositoryReader(repository).tree_ids(commit, (path,))[path]


def source_digest(repository, commit, path):
    return source_digests(repository, commit, (path,))[path]


def source_digests(repository, commit, paths, reader=None):
    paths = tuple(dict.fromkeys(paths))
    if not paths:
        return {}
    reader = reader or RepositoryReader(repository)
    archive = reader.run("archive", "--format=tar", commit, *paths)
    digests = {path: hashlib.sha256() for path in paths}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as files:
        for entry in sorted(files.getmembers(), key=lambda item: item.name):
            if not entry.isfile() or {"target", "__pycache__"}.intersection(Path(entry.name).parts):
                continue
            path = next((path for path in paths if entry.name.startswith(f"{path}/")), None)
            if path is None:
                continue
            with files.extractfile(entry) as content:
                digest = digests[path]
                digest.update(entry.name.encode("utf-8"))
                digest.update(b"\0")
                digest.update(content.read())
                digest.update(b"\0")
    return {path: digest.hexdigest() for path, digest in digests.items()}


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


def checked_profile_defaults(profiles, package_manifests):
    """Bind the supported consumer profiles to the committed feature tables."""
    if (
        not isinstance(profiles, dict)
        or not REQUIRED_PROFILE_NAMES.issubset(profiles)
        or not all(isinstance(profile, dict) for profile in profiles.values())
    ):
        raise ValueError("release manifest lacks the required Rust 1.95 consumer profiles")

    default_features = {}
    for package_name in {spec[0] for spec in REQUIRED_PROFILE_SPECS.values()}:
        package_manifest = package_manifests[package_name]
        feature_table = package_manifest.get("features", {})
        if not isinstance(feature_table, dict):
            raise ValueError(f"{package_name} has an invalid committed feature table")
        defaults = feature_table.get("default", [])
        if not isinstance(defaults, list) or any(not isinstance(item, str) for item in defaults):
            raise ValueError(f"{package_name} has an invalid committed default feature list")
        if any(item not in feature_table for item in defaults):
            raise ValueError(f"{package_name} default features do not name declared features")
        default_features[package_name] = defaults

    for name, (package_name, explicit_features, uses_defaults) in REQUIRED_PROFILE_SPECS.items():
        profile = profiles[name]
        package_manifest = package_manifests[package_name]
        feature_table = package_manifest.get("features", {})
        if any(feature not in feature_table for feature in explicit_features):
            raise ValueError(f"required profile {name} names a feature absent from the candidate manifest")
        if (
            profile.get("features") != list(explicit_features)
            or type(profile.get("default_features")) is not bool
            or profile["default_features"] is not uses_defaults
            or profile.get("dependencies") != []
            or profile.get("target") != "host"
        ):
            raise ValueError(f"required profile {name} differs from its Git-source consumer configuration")
    return default_features


def check_package_continuity(previous_packages, packages):
    if previous_packages.keys() != packages.keys():
        raise ValueError(
            "the supported package inventory changed. "
            "Package additions or removals need an explicit distribution decision"
        )


def feature_sets(package_manifests):
    return {name: set(manifest.get("features", {})) for name, manifest in package_manifests.items()}


def compatibility_matrix(features, baseline, packages=None):
    """Describe every semver invocation from the committed package manifests."""
    matrix = {}
    packages = packages or {}

    def add(name, package, *, defaults=False, explicit=(), all_features=False):
        if package not in features:
            raise ValueError(f"required consumer-profile package is missing: {package}")
        if defaults:
            flags = ["--default-features"]
        elif all_features:
            flags = ["--all-features"]
        else:
            flags = ["--only-explicit-features"]
            if explicit:
                flags.extend(["--features", ",".join(explicit)])
        matrix[name] = {
            "name": name,
            "package": package,
            "features": list(explicit),
            "default_features": defaults,
            "dependencies": [],
            "target": "host",
            "baseline_commit": baseline,
            "command": [
                f"+{API_TOOLCHAIN}", "semver-checks", "check-release",
                "--manifest-path", f"crates/{package}/Cargo.toml",
                "--package", packages.get(package, {}).get("package_name", package),
                "--baseline-rev", baseline, "--verbose", *flags,
            ],
        }

    for name, (package, explicit, defaults) in REQUIRED_PROFILE_SPECS.items():
        add(name, package, defaults=defaults, explicit=explicit)
    for package in sorted(features):
        # The cache's default and minimal consumers already exercise both modes.
        if package != "mesh-cache":
            add(f"{package}-default", package, defaults=True)
            if features[package] or package == "mesh-transport":
                add(f"{package}-minimal", package)
        if features[package] or package in {"mesh-cache", "mesh-transport"}:
            add(f"{package}-all-features", package, all_features=True)
    return matrix


def checked_compatibility(
    data, repository, commit, previous_commit, manifest_digest, lock_digest,
    previous_packages, packages, patches, package_manifests, reader=None,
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
        type(report["schema"]) is not int
        or report["schema"] != 2
        or report["candidate"]["commit"] != commit
        or report["baseline"]["commit"] != previous_commit
        or report["baseline"]["commit"] == commit
        or report["workspace_manifest_sha256"] != manifest_digest
        or report["workspace_lock_sha256"] != lock_digest
        or report["toolchain"] != API_TOOLCHAIN
        or report["rustc"] != f"rustc {API_TOOLCHAIN}"
        or report["compile"] is not True
        or report["status"] != "passed"
        or report["pending_profiles"] != []
        or report["required_profiles_missing"] != []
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
    reader = reader or RepositoryReader(repository)
    review_data = reader.committed_files(commit, (review_path,))[review_path]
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
        or type(review_document.get("schema")) is not int
        or review_document["schema"] != 1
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
    actual_digests = source_digests(repository, commit, hashes, reader)
    for path, tested_digest in hashes.items():
        if actual_digests[path] != tested_digest:
            raise ValueError(f"compatibility evidence tested different source at {path}")
    matrix = compatibility_matrix(feature_sets(package_manifests), previous_commit, packages)
    profiles = {}
    for profile in report["profiles"]:
        if not isinstance(profile, dict) or not isinstance(profile.get("name"), str):
            raise ValueError("compatibility evidence has an unnamed profile")
        name = profile["name"]
        expected = matrix.get(name)
        if (
            expected is None
            or name in profiles
            or any(profile.get(key) != value for key, value in expected.items())
            or profile.get("default_features") is not expected["default_features"]
            or profile.get("compile") is not True
            or profile.get("status") != "passed"
            or type(profile.get("exit_code")) is not int
            or profile["exit_code"] != 0
        ):
            raise ValueError(f"invalid or incomplete compatibility profile {name}")
        profiles[name] = {
            key: expected[key] for key in ("features", "default_features", "dependencies", "target")
        }
    missing = matrix.keys() - profiles.keys()
    if missing:
        raise ValueError(f"compatibility evidence is missing source profiles: {sorted(missing)}")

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
        checked_notes = local_notes(repository, commit, notes.get("path", ""), reader)
        if checked_notes["sha256"] != notes.get("sha256"):
            raise ValueError("compatibility evidence references different migration notes")
    elif notes is not None:
        checked_notes = local_notes(repository, commit, notes.get("path", ""), reader)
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


def local_notes(repository, commit, path, reader=None):
    if not re.fullmatch(r"docs/[A-Za-z0-9_/-][A-Za-z0-9_./-]*\.md", path) or ".." in path.split("/"):
        raise ValueError("release notes must be a committed Markdown path under docs/")
    notes = (reader or RepositoryReader(repository)).committed_files(commit, (path,))[path]
    if not notes.strip():
        raise ValueError("release notes are empty")
    return {"path": path, "sha256": sha256(notes)}


def manifest_for(args):
    reader = RepositoryReader(args.repository)
    candidate = reader.validate_commit(args.candidate)
    previous = reader.validate_commit(args.previous_commit)
    if previous == candidate or args.previous_release == args.release:
        raise ValueError("the previous release must be distinct from the candidate")
    reader.is_ancestor(previous, candidate)
    previous_source = source_snapshot(args.repository, previous, reader)
    candidate_source = source_snapshot(args.repository, candidate, reader)
    previous_packages = previous_source["packages"]
    previous_patches = previous_source["patches"]
    packages = candidate_source["packages"]
    check_package_continuity(previous_packages, packages)
    patches = candidate_source["patches"]
    root_digest = candidate_source["manifest_sha256"]
    lock_digest = candidate_source["lock_sha256"]
    compatibility_data = args.compatibility.read_bytes()
    benchmark_data = args.benchmark.read_bytes()
    compatibility = checked_compatibility(
        compatibility_data, args.repository, candidate, previous, root_digest, lock_digest,
        previous_packages, packages, patches, candidate_source["package_manifests"], reader,
    )
    checked_profile_defaults(compatibility["profiles"], candidate_source["package_manifests"])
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
        "notes": local_notes(args.repository, candidate, args.notes, reader),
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
        # Comparing decoded dicts would treat true, 1 and 1.0 as the same value.
        rendered = json.dumps(document, sort_keys=True, indent=2, allow_nan=False)
        if args.check is None:
            print(rendered)
        elif json.dumps(json.loads(args.check.read_bytes()), sort_keys=True, indent=2, allow_nan=False) != rendered:
            raise ValueError("the manifest differs from the verified source or evidence")
    except (KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        if isinstance(error, subprocess.CalledProcessError):
            error = error.stderr.decode(errors="replace").strip() or error
        raise SystemExit(f"Mesh release manifest: {error}") from error


if __name__ == "__main__":
    main()
