#!/usr/bin/env python3
"""Compare supported shared mesh crate APIs with an explicitly reviewed Git baseline."""

import argparse
from contextlib import redirect_stdout
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parent.parent
TOOL_VERSION = "0.52.0"
TOOLCHAIN = "1.95.0"
REPORT_SCHEMA = 2
REQUIRED_CONSUMER_PROFILES = (
    "mesh-cache-default-consumer",
    "mesh-cache-minimal-consumer",
    "mesh-transport-http2-consumer",
    "mesh-transport-http3-consumer",
    "mesh-transport-http2-http3-consumer",
)
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
VERSION_CHECK = runpy.run_path(str(ROOT / "scripts" / "check-mesh-versions.py"))["check"]
RELEASE = runpy.run_path(str(ROOT / "scripts" / "mesh-release-manifest.py"))


class CompatibilityError(ValueError):
    pass


def git(repository, *args):
    result = subprocess.run(
        ["git", "-C", str(repository), *args], capture_output=True, check=True
    )
    return result.stdout


def checked_commit(repository, value, label):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise CompatibilityError(f"{label} must be a full immutable Git commit")
    resolved = git(repository, "rev-parse", "--verify", f"{value}^{{commit}}").decode().strip()
    if resolved != value:
        raise CompatibilityError(f"{label} is not the exact ID of a Git commit")
    return value


def manifest_at(repository, commit, path):
    return tomllib.loads(git(repository, "show", f"{commit}:{path}").decode("utf-8"))


def source_inventory(repository, commit):
    return RELEASE["source_inventory"](repository, commit)


def path_in_docs(value, suffix):
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"docs/[A-Za-z0-9_./-]+\.[A-Za-z0-9]+", value)
        or ".." in value.split("/")
        or not value.endswith(suffix)
    ):
        raise CompatibilityError(f"expected a committed {suffix} file under docs/")
    return value


def baseline_review(repository, candidate, baseline, review_path):
    review_path = path_in_docs(review_path, ".json")
    try:
        data = git(repository, "show", f"{candidate}:{review_path}")
        review = json.loads(data)
    except (json.JSONDecodeError, subprocess.CalledProcessError) as error:
        raise CompatibilityError(f"cannot read committed baseline review {review_path}: {error}") from error
    if (
        not isinstance(review, dict)
        or review.get("schema") != 1
        or review.get("decision") != "approved"
        or review.get("baseline_commit") != baseline
        or not isinstance(review.get("scope"), str)
        or not review["scope"].strip()
        or not isinstance(review.get("rationale"), str)
        or not review["rationale"].strip()
    ):
        raise CompatibilityError("baseline review must approve this exact commit and state its scope and rationale")
    reviewers = review.get("reviewed_by")
    if not isinstance(reviewers, list) or not reviewers or any(not isinstance(name, str) or not name.strip() for name in reviewers):
        raise CompatibilityError("baseline review needs at least one named reviewer")
    if not isinstance(review.get("reviewed_at"), str) or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:Z|[+-]\d{2}:\d{2})",
        review["reviewed_at"],
    ):
        raise CompatibilityError("baseline review needs a timestamp with seconds and an explicit offset")
    try:
        reviewed_at = datetime.fromisoformat(review["reviewed_at"])
    except (KeyError, TypeError, ValueError) as error:
        raise CompatibilityError("baseline review needs a timestamp with seconds and an explicit offset") from error
    if reviewed_at.tzinfo is None or reviewed_at.utcoffset() is None or reviewed_at.microsecond:
        raise CompatibilityError("baseline review timestamp needs seconds and an explicit timezone offset")
    return {
        "path": review_path,
        "sha256": hashlib.sha256(data).hexdigest(),
        "reviewed_by": reviewers,
        "reviewed_at": reviewed_at.isoformat(),
    }, review


def feature_sets(repository, commit, packages):
    result = {}
    for package in packages:
        document = manifest_at(repository, commit, f"crates/{package}/Cargo.toml")
        result[package] = set(document.get("features", {}))
    return result


def profile(name, package, mode, features=()):
    return {
        "name": name,
        "package": package,
        "mode": mode,
        "features": list(features),
        "default_features": mode == "default",
    }


def compatibility_profiles(packages, candidate_features):
    profiles = [
        profile("mesh-cache-default-consumer", "mesh-cache", "default"),
        profile("mesh-cache-minimal-consumer", "mesh-cache", "minimal"),
        profile("mesh-transport-http2-consumer", "mesh-transport", "features", ("http2",)),
        profile("mesh-transport-http3-consumer", "mesh-transport", "features", ("http3",)),
        profile("mesh-transport-http2-http3-consumer", "mesh-transport", "features", ("http2", "http3")),
    ]

    for package in packages:
        names = candidate_features[package]
        if package == "mesh-cache":
            profiles.append(profile("mesh-cache-all-features", package, "all"))
        elif package == "mesh-transport":
            profiles.extend((
                profile("mesh-transport-default", package, "default"),
                profile("mesh-transport-minimal", package, "minimal"),
                profile("mesh-transport-all-features", package, "all"),
            ))
        else:
            profiles.append(profile(f"{package}-default", package, "default"))
            if names:
                profiles.extend((
                    profile(f"{package}-minimal", package, "minimal"),
                    profile(f"{package}-all-features", package, "all"),
                ))

    available = set(packages)
    required_packages = {entry["package"] for entry in profiles if entry["name"] in REQUIRED_CONSUMER_PROFILES}
    absent = {"mesh-cache", "mesh-transport"} - available
    if absent:
        raise CompatibilityError(f"required consumer-profile packages are missing: {sorted(absent)}")
    if not set(REQUIRED_CONSUMER_PROFILES).issubset({entry["name"] for entry in profiles}):
        raise CompatibilityError("compatibility profile matrix is missing a required consumer profile")
    if not required_packages.issubset(available):
        raise CompatibilityError(f"consumer profiles reference missing packages: {sorted(required_packages - available)}")
    return profiles


def rust_version_key(value, package):
    if not isinstance(value, str) or not re.fullmatch(r"\d+\.\d+(?:\.\d+)?", value):
        raise CompatibilityError(f"{package} has unsupported rust-version syntax {value!r}")
    return tuple(int(part) for part in value.split("."))


def profile_arguments(item):
    mode = item["mode"]
    if mode == "default":
        return ["--default-features"]
    if mode == "minimal":
        return ["--only-explicit-features"]
    if mode == "all":
        return ["--all-features"]
    if mode == "features":
        return ["--only-explicit-features", "--features", ",".join(item["features"])]
    raise CompatibilityError(f"unknown compatibility profile mode {mode!r}")


def read_tool_version(cargo, root, environment):
    command = [cargo, f"+{TOOLCHAIN}", "semver-checks", "--version"]
    result = subprocess.run(command, cwd=root, env=environment, text=True, capture_output=True)
    output = (result.stdout + result.stderr).strip()
    expected = re.compile(rf"\bcargo-semver-checks\s+{re.escape(TOOL_VERSION)}(?:\b|$)")
    if result.returncode or not expected.search(output):
        raise CompatibilityError(
            f"expected cargo-semver-checks {TOOL_VERSION} through Rust {TOOLCHAIN}; got {output!r}"
        )
    return output.splitlines()[0]


def check_breaking_metadata(previous_features, current_features, previous_packages, packages):
    reasons = {}
    for package in packages:
        old = previous_packages[package]
        current = packages[package]
        reasons[package] = []
        removed_features = sorted(previous_features[package] - current_features[package])
        if removed_features:
            reasons[package].append({"kind": "supported-features-removed", "features": removed_features})
        if rust_version_key(current["rust_version"], package) > rust_version_key(old["rust_version"], package):
            reasons[package].append({
                "kind": "minimum-rust-version-raised",
                "from": old["rust_version"],
                "to": current["rust_version"],
            })
        increment = RELEASE["breaking_version_increment"](old["version"], current["version"])
        if reasons[package] and not increment:
            kinds = ", ".join(item["kind"] for item in reasons[package])
            raise CompatibilityError(
                f"{package} needs the prescribed breaking version increment for {kinds}: "
                f"{old['version']} -> {current['version']}"
            )
        if increment:
            reasons[package].append({
                "kind": "breaking-version-increment",
                "from": old["version"],
                "to": current["version"],
            })
    return {name: entries for name, entries in reasons.items() if entries}


def migration_notes(repository, candidate, path, breaking_packages):
    if not breaking_packages:
        if path:
            note = RELEASE["local_notes"](repository, candidate, path)
            return note
        return None
    if not path:
        raise CompatibilityError(
            "a breaking version increment needs committed migration notes via --migration-notes"
        )
    return RELEASE["local_notes"](repository, candidate, path)


def source_hashes(repository, commit, packages, patches):
    paths = [f"crates/{name}" for name in packages]
    paths.extend(item["path"] for item in patches.values())
    return {path: RELEASE["source_digest"](repository, commit, path) for path in sorted(paths)}


def write_report(path, report):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def run_check(args):
    repository = args.repository.resolve()
    report = {
        "schema": REPORT_SCHEMA,
        "status": "failed",
        "compile": False,
        "pending_profiles": [],
        "required_profiles_missing": list(REQUIRED_CONSUMER_PROFILES),
        "toolchain": TOOLCHAIN,
        "rustc": f"rustc {TOOLCHAIN}",
        "profiles": [],
        "errors": [],
    }

    try:
        candidate = checked_commit(repository, args.candidate_commit, "candidate")
        baseline = checked_commit(repository, args.baseline_commit, "baseline")
        if baseline == candidate:
            raise CompatibilityError("baseline and candidate must be distinct commits")
        if git(repository, "rev-parse", "HEAD").decode().strip() != candidate:
            raise CompatibilityError("candidate commit must be the checked-out HEAD")
        if git(repository, "status", "--porcelain").strip():
            raise CompatibilityError("candidate checkout must be clean so the report binds to committed source")
        ancestor = subprocess.run(
            ["git", "-C", str(repository), "merge-base", "--is-ancestor", baseline, candidate],
            capture_output=True,
        )
        if ancestor.returncode:
            raise CompatibilityError("baseline must be an ancestor of the candidate")

        review, review_document = baseline_review(repository, candidate, baseline, args.baseline_review)
        with redirect_stdout(io.StringIO()):
            VERSION_CHECK(repository, args.cargo)

        previous_packages, _, _, _ = source_inventory(repository, baseline)
        packages, patches, manifest_digest, lock_digest = source_inventory(repository, candidate)
        if set(previous_packages) != set(packages):
            raise CompatibilityError(
                "the supported package inventory changed; package additions or removals need an explicit distribution decision"
            )
        previous_features = feature_sets(repository, baseline, previous_packages)
        current_features = feature_sets(repository, candidate, packages)
        break_reasons = check_breaking_metadata(previous_features, current_features, previous_packages, packages)
        notes = migration_notes(repository, candidate, args.migration_notes, break_reasons)

        environment = os.environ.copy()
        environment["RUSTUP_TOOLCHAIN"] = TOOLCHAIN
        target_dir = args.target_dir if args.target_dir.is_absolute() else repository / args.target_dir
        environment["CARGO_TARGET_DIR"] = str(target_dir.resolve())
        tool = read_tool_version(args.cargo, repository, environment)

        report.update({
            "status": "running",
            "baseline": {
                "commit": baseline,
                "release": review_document.get("release"),
                "review": review,
            },
            "candidate": {
                "commit": candidate,
                "source_sha256": source_hashes(repository, candidate, packages, patches),
            },
            "workspace_manifest_sha256": hashlib.sha256(git(repository, "show", f"{candidate}:Cargo.toml")).hexdigest(),
            "workspace_lock_sha256": hashlib.sha256(git(repository, "show", f"{candidate}:Cargo.lock")).hexdigest(),
            "tool": {"name": "cargo-semver-checks", "version": TOOL_VERSION, "reported_version": tool},
            "version_breaks": break_reasons,
            "migration_notes": notes,
        })

        profiles = compatibility_profiles(sorted(packages), current_features)
        all_passed = True
        for item in profiles:
            command = [
                args.cargo,
                f"+{TOOLCHAIN}",
                "semver-checks",
                "check-release",
                "--manifest-path",
                f"crates/{item['package']}/Cargo.toml",
                "--package",
                item["package"],
                "--baseline-rev",
                baseline,
                "--verbose",
                *profile_arguments(item),
            ]
            result = subprocess.run(
                command,
                cwd=repository,
                env=environment,
                text=True,
                capture_output=True,
            )
            status = "passed" if result.returncode == 0 else "failed"
            all_passed &= result.returncode == 0
            report["profiles"].append({
                "name": item["name"],
                "package": item["package"],
                "features": item["features"],
                "default_features": item["default_features"],
                "dependencies": [],
                "target": "host",
                "compile": result.returncode == 0,
                "status": status,
                "baseline_commit": baseline,
                "exit_code": result.returncode,
                "command": command[1:],
                "stdout_tail": result.stdout[-8000:],
                "stderr_tail": result.stderr[-8000:],
            })

        completed_names = {item["name"] for item in report["profiles"]}
        report["required_profiles_missing"] = sorted(set(REQUIRED_CONSUMER_PROFILES) - completed_names)
        report["compile"] = all_passed and not report["required_profiles_missing"]
        report["status"] = "passed" if report["compile"] else "failed"
        if not all_passed:
            report["errors"].append("one or more cargo-semver-checks profiles failed")
    except (CompatibilityError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        report["errors"].append(str(error))

    write_report(args.output, report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--candidate-commit", required=True, help="full commit ID of the clean checked-out candidate")
    parser.add_argument("--baseline-commit", required=True, help="full, distinct commit ID approved by the review file")
    parser.add_argument("--baseline-review", required=True, help="committed docs/*.json review record for this baseline")
    parser.add_argument("--migration-notes", help="committed docs/*.md required for a breaking version increment")
    parser.add_argument("--output", type=Path, required=True, help="comparison JSON report path")
    parser.add_argument("--target-dir", type=Path, default=ROOT / "target" / "mesh-api-compatibility-1.95")
    parser.add_argument("--cargo", default="cargo", help="Cargo executable with cargo-semver-checks installed")
    args = parser.parse_args(argv)
    report = run_check(args)
    if report["status"] != "passed":
        for error in report["errors"]:
            print(f"Mesh API compatibility failed: {error}", file=sys.stderr)
        print(f"Comparison report written to {args.output}", file=sys.stderr)
        return 1
    print(
        f"Mesh API compatibility passed: baseline {report['baseline']['commit']} -> "
        f"candidate {report['candidate']['commit']}; {len(report['profiles'])} profiles; report {args.output}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
