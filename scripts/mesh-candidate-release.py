#!/usr/bin/env python3
"""Assemble and verify an immutable shared-mesh release dry run.

This command has no tag, push, registry, or publication operation. It consumes
the four prerequisite evidence reports, regenerates the existing #380 release
manifest, stages the #379 documentation locally, and atomically installs a
checked candidate bundle outside the source checkout.
"""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}")
RELEASE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
REQUIRED_INTEGRATION_COVERAGE = {
    "coordination",
    "fault_cases",
    "mixed_version_matrix",
    "candidate_to_prior",
    "prior_to_candidate",
    "rolling_rollback",
    "identity_isolation",
    "ownership_fencing",
    "payload_integrity",
    "dispatch_certainty",
}
REQUIRED_INTEGRATION_CONTROLS = {
    "incompatible_peer": "rejected",
    "missing_result": "rejected",
}
REQUIRED_PERFORMANCE_METRICS = {
    "tail_latency": "lower",
    "verified_throughput": "higher",
    "allocations": "lower",
    "cpu": "lower",
    "mixed_workload": "higher",
}
REQUIRED_PERFORMANCE_CONTROLS = {
    "passing": "passed",
    "deliberately_regressed": "rejected",
    "incomparable": "rejected",
    "missing_sample": "rejected",
}
REQUIRED_PERFORMANCE_COUNTS = {"timeouts", "refusals", "errors"}
REQUIRED_MSRV_PROFILES = {
    "mesh-cache-default-consumer",
    "mesh-cache-minimal-consumer",
    "mesh-cache-disk-consumer",
    "mesh-cache-redis-consumer",
    "mesh-cache-coordination-consumer",
    "mesh-cache-redis-coordination-consumer",
    "mesh-cache-all-backends-consumer",
    "mesh-transport-core-consumer",
    "mesh-transport-default-consumer",
    "mesh-transport-quic-consumer",
    "mesh-transport-http2-consumer",
    "mesh-transport-http3-consumer",
    "mesh-transport-http2-http3-consumer",
    "mesh-transport-pinned-origin-consumer",
}
MSRV_SOURCE_PATHS = {
    "crates/mesh-cache-distributed",
    "crates/mesh-cache",
    "crates/mesh-coordination",
    "crates/mesh-http",
    "crates/mesh-transport",
    "crates/redis-transport",
    "vendor/h3",
    "vendor/h3-quinn",
    "vendor/quinn-proto",
}
EVIDENCE_FILES = {
    "integration": "integration.json",
    "integration_raw": "integration.jsonl",
    "performance": "performance.json",
    "benchmark": "benchmark.jsonl",
    "msrv": "mesh-msrv.json",
    "compatibility": "mesh-compatibility.json",
}


class CandidateError(ValueError):
    """A candidate, report, or dry-run bundle failed closed validation."""


def git(repository, *args, check=True):
    result = subprocess.run(
        ["git", "-C", str(repository), *args],
        capture_output=True,
        check=False,
    )
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise CandidateError(detail or f"git {' '.join(args)} failed")
    return result


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_bytes(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def read_regular(path, label):
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise CandidateError(f"{label} is missing or is not a regular file: {path}")
    return path.read_bytes()


def read_json(path, label):
    try:
        return json.loads(read_regular(path, label))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise CandidateError(f"{label} is not valid JSON: {error}") from error


def validate_commit(repository, value, label):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise CandidateError(f"{label} must be a full immutable Git commit")
    resolved = git(repository, "rev-parse", "--verify", f"{value}^{{commit}}").stdout.decode().strip()
    if resolved != value:
        raise CandidateError(f"{label} does not resolve to its exact commit")
    return value


def source_tree_sha256(repository, relative):
    root = repository / relative
    if not root.is_dir():
        raise CandidateError(f"Rust 1.95 evidence source tree is missing: {relative}")
    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        if {"target", "__pycache__"}.intersection(path.parts):
            continue
        digest.update(path.relative_to(repository).as_posix().encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def require_full_digest(value, label):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise CandidateError(f"{label} must be a full SHA-256 digest")
    return value


def check_integration(report_path, raw_path, candidate, previous):
    report = read_json(report_path, "#373 integration evidence")
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or report.get("gate") != "mesh-integration"
        or report.get("status") != "passed"
        or report.get("candidate_commit") != candidate
        or report.get("previous_commit") != previous
    ):
        raise CandidateError("#373 integration evidence is missing, failed, or belongs to another revision")

    features = report.get("feature_set")
    if (
        not isinstance(features, list)
        or not features
        or any(not isinstance(item, str) or not item for item in features)
        or len(features) != len(set(features))
    ):
        raise CandidateError("#373 evidence must identify a non-empty, unique feature set")
    peers = report.get("tested_peer_commits")
    if (
        not isinstance(peers, list)
        or any(not isinstance(peer, str) or not FULL_COMMIT.fullmatch(peer) for peer in peers)
        or len(peers) != len(set(peers))
        or not {candidate, previous}.issubset(peers)
    ):
        raise CandidateError("#373 evidence must test the candidate and previous release in both directions")

    coverage = report.get("coverage")
    if (
        not isinstance(coverage, dict)
        or set(coverage) != REQUIRED_INTEGRATION_COVERAGE
        or any(coverage.get(name) != "passed" for name in REQUIRED_INTEGRATION_COVERAGE)
    ):
        raise CandidateError("#373 integration evidence is missing required passing coverage")
    controls = report.get("negative_controls")
    if not isinstance(controls, dict) or any(
        controls.get(name) != result for name, result in REQUIRED_INTEGRATION_CONTROLS.items()
    ):
        raise CandidateError("#373 evidence does not prove the incompatible-peer and missing-result controls")

    raw = read_regular(raw_path, "#373 raw integration results")
    if require_full_digest(report.get("raw_results_sha256"), "#373 raw-results digest") != sha256(raw):
        raise CandidateError("#373 raw integration results differ from the report")
    rows = []
    try:
        for line in raw.splitlines():
            if line.strip():
                rows.append(json.loads(line))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise CandidateError(f"#373 raw integration results are not valid JSONL: {error}") from error
    if not rows:
        raise CandidateError("#373 integration evidence contains no raw result rows")
    result_ids = set()
    covered_areas = set()
    for row in rows:
        if (
            not isinstance(row, dict)
            or row.get("candidate_commit") != candidate
            or row.get("status") != "passed"
            or not isinstance(row.get("case_id"), str)
            or not row["case_id"]
            or row.get("coverage") not in REQUIRED_INTEGRATION_COVERAGE
        ):
            raise CandidateError("#373 raw results contain a failed or revision-drifted case")
        if row["case_id"] in result_ids:
            raise CandidateError("#373 raw results contain a duplicate case identity")
        result_ids.add(row["case_id"])
        covered_areas.add(row["coverage"])
    if covered_areas != REQUIRED_INTEGRATION_COVERAGE:
        raise CandidateError("#373 raw results do not independently cover every required integration area")
    required_cases = report.get("required_cases")
    if (
        not isinstance(required_cases, list)
        or not required_cases
        or any(not isinstance(case, str) or not case for case in required_cases)
        or len(required_cases) != len(set(required_cases))
        or not set(required_cases).issubset(result_ids)
    ):
        raise CandidateError("#373 raw results are missing a required integration case")
    return report, raw


def finite_number(value, label):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise CandidateError(f"{label} must be a finite number")
    return value


def check_performance(report_path, benchmark_path, repository, candidate):
    report = read_json(report_path, "#374 performance evidence")
    raw = read_regular(benchmark_path, "#374 raw benchmark evidence")
    baseline = report.get("baseline_commit") if isinstance(report, dict) else None
    if not isinstance(baseline, str) or not FULL_COMMIT.fullmatch(baseline) or baseline == candidate:
        raise CandidateError("#374 performance evidence must name a full, distinct pinned baseline commit")
    validate_commit(repository, baseline, "#374 pinned baseline")
    try:
        git(repository, "merge-base", "--is-ancestor", baseline, candidate)
    except CandidateError as error:
        raise CandidateError("#374 pinned performance baseline must be an ancestor of the candidate") from error
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or report.get("gate") != "mesh-performance"
        or report.get("status") != "passed"
        or report.get("candidate_commit") != candidate
        or require_full_digest(report.get("raw_results_sha256"), "#374 raw-results digest") != sha256(raw)
    ):
        raise CandidateError("#374 performance evidence is missing, failed, stale, or incomparable")

    metrics = report.get("metrics")
    if not isinstance(metrics, dict) or not set(REQUIRED_PERFORMANCE_METRICS).issubset(metrics):
        raise CandidateError("#374 performance evidence is missing a required metric")
    for name, direction in REQUIRED_PERFORMANCE_METRICS.items():
        metric = metrics[name]
        if not isinstance(metric, dict) or metric.get("status") != "passed" or metric.get("direction") != direction:
            raise CandidateError(f"#374 performance metric {name} is not a passing comparable result")
        measured = finite_number(metric.get("candidate"), f"#374 {name} candidate")
        budget = finite_number(metric.get("budget"), f"#374 {name} budget")
        finite_number(metric.get("baseline"), f"#374 {name} baseline")
        if (direction == "lower" and measured > budget) or (direction == "higher" and measured < budget):
            raise CandidateError(f"#374 performance metric {name} exceeds its reviewed budget")

    counts = report.get("candidate_counts")
    if not isinstance(counts, dict) or any(
        isinstance(counts.get(name), bool)
        or not isinstance(counts.get(name), int)
        or counts[name] != 0
        for name in REQUIRED_PERFORMANCE_COUNTS
    ):
        raise CandidateError("#374 candidate timeout, refusal, and error counts must all be zero")
    controls = report.get("negative_controls")
    if not isinstance(controls, dict) or any(
        controls.get(name) != result for name, result in REQUIRED_PERFORMANCE_CONTROLS.items()
    ):
        raise CandidateError("#374 evidence is missing a passing, regressed, incomparable, or missing-sample control")
    return report, raw


def committed_inventory(repository):
    try:
        manifest = tomllib.loads((repository / "Cargo.toml").read_text(encoding="utf-8"))
        inventory = manifest["workspace"]["metadata"]["mesh-libraries"]
        return {name: list(values) for name, values in sorted(inventory.items())}
    except (KeyError, OSError, tomllib.TOMLDecodeError, TypeError) as error:
        raise CandidateError(f"candidate workspace mesh inventory is invalid: {error}") from error


def check_msrv(path, repository, candidate):
    report = read_json(path, "#376 Rust 1.95 evidence")
    manifest_data = read_regular(repository / "Cargo.toml", "candidate workspace manifest")
    lock_data = read_regular(repository / "Cargo.lock", "candidate Cargo.lock")
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or report.get("status") != "passed"
        or report.get("toolchain") != "1.95.0"
        or report.get("compile") is not True
        or report.get("workspace_manifest_sha256") != sha256(manifest_data)
        or report.get("workspace_lock_sha256") != sha256(lock_data)
        or report.get("workspace_mesh_libraries") != committed_inventory(repository)
        or report.get("pending_profiles") != []
        or report.get("required_profiles_missing") != []
    ):
        raise CandidateError("#376 Rust 1.95 evidence is incomplete or belongs to different workspace inputs")
    rustc = report.get("rustc")
    if not isinstance(rustc, str) or not rustc.startswith("rustc 1.95.0 "):
        raise CandidateError("#376 evidence does not identify the exact Rust 1.95.0 compiler")
    identity = report.get("candidate")
    if not isinstance(identity, dict) or identity.get("commit") != candidate:
        raise CandidateError("#376 Rust 1.95 evidence belongs to another candidate commit")
    hashes = identity.get("source_sha256")
    if not isinstance(hashes, dict) or set(hashes) != MSRV_SOURCE_PATHS:
        raise CandidateError("#376 Rust 1.95 evidence does not identify the complete supported source set")
    for relative in MSRV_SOURCE_PATHS:
        if hashes[relative] != source_tree_sha256(repository, relative):
            raise CandidateError(f"#376 Rust 1.95 evidence tested different source at {relative}")

    profiles = report.get("profiles")
    if not isinstance(profiles, list):
        raise CandidateError("#376 Rust 1.95 evidence has no consumer profile results")
    by_name = {}
    for profile in profiles:
        if not isinstance(profile, dict) or profile.get("name") in by_name:
            raise CandidateError("#376 Rust 1.95 evidence has an invalid or duplicate profile")
        if profile.get("status") != "passed" or profile.get("compile") is not True:
            raise CandidateError(f"#376 consumer profile did not compile: {profile.get('name')}")
        by_name[profile["name"]] = profile
    if not REQUIRED_MSRV_PROFILES.issubset(by_name):
        raise CandidateError("#376 Rust 1.95 evidence is missing a supported consumer profile")
    return report


def checked_script(script, arguments, repository, label):
    result = subprocess.run(
        [sys.executable, "-I", "-B", str(script), *map(str, arguments)],
        cwd=repository,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise CandidateError(f"{label}: {detail}")
    return result.stdout


def file_digest(path):
    return sha256(Path(path).read_bytes())


def directory_digest(path):
    path = Path(path)
    digest = hashlib.sha256()
    for item in sorted(path.rglob("*")):
        if item.is_symlink():
            raise CandidateError(f"candidate bundle must not contain symlinks: {item}")
        if item.is_file():
            digest.update(item.relative_to(path).as_posix().encode())
            digest.update(b"\0")
            digest.update(file_digest(item).encode())
            digest.update(b"\0")
    return digest.hexdigest()


def tag_message(release, commit, receipt_digest):
    return (
        "Agent Uplink shared mesh release\n"
        f"release: {release}\n"
        f"source-commit: {commit}\n"
        f"candidate-receipt-sha256: {receipt_digest}\n"
    )


def check_existing_tag(repository, tag_name, release, candidate, receipt_digest):
    ref = f"refs/tags/{tag_name}"
    exists = git(repository, "show-ref", "--verify", "--quiet", ref, check=False)
    if exists.returncode == 1:
        return "absent"
    if exists.returncode:
        raise CandidateError(f"could not inspect existing release tag {tag_name}")
    resolved = git(repository, "rev-parse", "--verify", f"{ref}^{{commit}}").stdout.decode().strip()
    if resolved != candidate:
        raise CandidateError(f"existing release tag {tag_name} points to a conflicting commit")
    kind = git(repository, "cat-file", "-t", ref).stdout.decode().strip()
    if kind != "tag":
        raise CandidateError(f"existing release tag {tag_name} is not an annotated content-bound tag")
    tag = git(repository, "cat-file", "-p", ref).stdout.decode(errors="replace")
    header, _, message = tag.partition("\n\n")
    expected = tag_message(release, candidate, receipt_digest)
    if f"tag {tag_name}" not in header.splitlines() or message != expected:
        raise CandidateError(f"existing release tag {tag_name} has conflicting candidate contents")
    return "identical"


def bundle_record(path):
    return json.loads(read_regular(path / "candidate.json", "candidate bundle receipt"))


def verify_bundle(path, repository, candidate, release):
    if path.is_symlink() or not path.is_dir():
        raise CandidateError("candidate bundle is not a local directory")
    record = bundle_record(path)
    manifest_data = read_regular(path / "mesh-release.json", "#380 release manifest")
    if (
        not isinstance(record, dict)
        or record.get("schema") != 1
        or record.get("release") != release
        or record.get("source_commit") != candidate
        or record.get("manifest_sha256") != sha256(manifest_data)
    ):
        raise CandidateError("candidate bundle receipt or #380 manifest identity is invalid")
    manifest = json.loads(manifest_data)
    if manifest.get("source_commit") != candidate or manifest.get("release") != release:
        raise CandidateError("#380 manifest differs from the selected candidate or release")
    evidence = record.get("prerequisites")
    if not isinstance(evidence, dict) or set(evidence) != {"373", "374", "376", "377"}:
        raise CandidateError("candidate bundle does not bind all four prerequisite gates")
    for gate, entry in evidence.items():
        if not isinstance(entry, dict) or entry.get("status") != "passed":
            raise CandidateError(f"candidate bundle has missing or failed #{gate} evidence")
        artifact = entry.get("artifact")
        if not isinstance(artifact, str) or Path(artifact).is_absolute() or ".." in Path(artifact).parts:
            raise CandidateError(f"candidate bundle has an unsafe #{gate} artifact path")
        data = read_regular(path / artifact, f"#{gate} evidence artifact")
        if entry.get("sha256") != sha256(data):
            raise CandidateError(f"candidate bundle #{gate} evidence digest does not match")
        raw_artifact = entry.get("raw_artifact")
        if raw_artifact is not None:
            if (
                not isinstance(raw_artifact, str)
                or Path(raw_artifact).is_absolute()
                or ".." in Path(raw_artifact).parts
            ):
                raise CandidateError(f"candidate bundle #{gate} raw-evidence path is unsafe")
            raw_data = read_regular(path / raw_artifact, f"#{gate} raw evidence artifact")
            if entry.get("raw_sha256") != sha256(raw_data):
                raise CandidateError(f"candidate bundle #{gate} raw-evidence digest does not match")
    docs_path = path / "docs"
    if record.get("staged_docs_sha256") != directory_digest(docs_path):
        raise CandidateError("staged docs differ from the candidate receipt")
    checked_script(
        ROOT / "scripts" / "stage-mesh-docs.py",
        ["--repository", repository, "--check", "--output", docs_path],
        repository,
        "#379 staged documentation check",
    )
    return record


def assemble(args):
    repository = args.repository.resolve()
    candidate = validate_commit(repository, args.candidate, "candidate")
    previous = validate_commit(repository, args.previous_commit, "previous release")
    if candidate == previous or args.release == args.previous_release:
        raise CandidateError("candidate and previous release identities must be distinct")
    if not RELEASE_ID.fullmatch(args.release) or not RELEASE_ID.fullmatch(args.previous_release):
        raise CandidateError("release identifiers must use the documented stable character set")
    head = git(repository, "rev-parse", "HEAD").stdout.decode().strip()
    if head != candidate:
        raise CandidateError("candidate commit must equal the clean checkout HEAD")
    if git(repository, "status", "--porcelain=v1", "--untracked-files=all").stdout.strip():
        raise CandidateError("candidate source checkout must be clean")
    try:
        git(repository, "merge-base", "--is-ancestor", previous, candidate)
    except CandidateError as error:
        raise CandidateError("previous supported commit must be an ancestor of the candidate") from error

    if args.evidence_dir.is_symlink():
        raise CandidateError("evidence directory must not be a symbolic link")
    evidence_root = args.evidence_dir.resolve()
    if not evidence_root.is_dir():
        raise CandidateError("evidence directory is missing")
    if evidence_root == repository or repository in evidence_root.parents:
        raise CandidateError("keep prerequisite evidence outside the candidate source checkout")
    paths = {name: evidence_root / filename for name, filename in EVIDENCE_FILES.items()}
    rustdoc = evidence_root / "rustdoc"
    for name, path in paths.items():
        read_regular(path, f"#{name} evidence")
    if rustdoc.is_symlink() or not rustdoc.is_dir():
        raise CandidateError("#379 rustdoc artifact is missing or not a directory")

    integration, integration_raw = check_integration(
        paths["integration"], paths["integration_raw"], candidate, previous
    )
    performance, benchmark_raw = check_performance(
        paths["performance"], paths["benchmark"], repository, candidate
    )
    msrv = check_msrv(paths["msrv"], repository, candidate)

    checked_script(
        ROOT / "scripts" / "check-mesh-versions.py",
        ["--repository", repository, "--cargo", args.cargo],
        repository,
        "shared mesh version check",
    )
    manifest_text = checked_script(
        ROOT / "scripts" / "mesh-release-manifest.py",
        [
            "--repository", repository,
            "--release", args.release,
            "--candidate", candidate,
            "--previous-release", args.previous_release,
            "--previous-commit", previous,
            "--notes", args.notes,
            "--compatibility", paths["compatibility"],
            "--benchmark", paths["benchmark"],
        ],
        repository,
        "#380 manifest generation and #374/#377 evidence checks",
    )
    try:
        manifest = json.loads(manifest_text)
    except json.JSONDecodeError as error:
        raise CandidateError(f"#380 manifest generator returned invalid JSON: {error}") from error
    manifest_data = (json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()
    if manifest.get("schema") != 1 or manifest.get("source_commit") != candidate:
        raise CandidateError("#380 release manifest schema or candidate identity is invalid")

    if args.output.is_symlink():
        raise CandidateError("candidate bundle output must not be a symbolic link")
    output = args.output.resolve()
    if output == repository or repository in output.parents:
        raise CandidateError("keep candidate bundle output outside the source checkout")
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{args.release}.candidate-", dir=output.parent))
    installed = False
    try:
        evidence_dir = temporary / "evidence"
        evidence_dir.mkdir()
        stored = {}
        for name, source in paths.items():
            filename = EVIDENCE_FILES[name]
            destination = evidence_dir / filename
            destination.write_bytes(read_regular(source, f"#{name} evidence"))
            stored[name] = f"evidence/{filename}"
        for filename, data in (("integration.json", json_bytes(integration)),
                               ("integration.jsonl", integration_raw),
                               ("performance.json", json_bytes(performance)),
                               ("benchmark.jsonl", benchmark_raw),
                               ("mesh-msrv.json", json_bytes(msrv)),
                               ("mesh-compatibility.json", read_regular(paths["compatibility"], "#377 evidence"))):
            (evidence_dir / filename).write_bytes(data)

        manifest_path = temporary / "mesh-release.json"
        manifest_path.write_bytes(manifest_data)
        docs_path = temporary / "docs"
        checked_script(
            ROOT / "scripts" / "stage-mesh-docs.py",
            [
                "--repository", repository,
                "--manifest", manifest_path,
                "--rustdoc", rustdoc,
                "--output", docs_path,
            ],
            repository,
            "#379 versioned documentation staging",
        )
        checked_script(
            ROOT / "scripts" / "stage-mesh-docs.py",
            ["--repository", repository, "--check", "--output", docs_path],
            repository,
            "#379 staged documentation check",
        )

        prerequisites = {
            "373": {
                "artifact": stored["integration"],
                "raw_artifact": stored["integration_raw"],
                "sha256": sha256((evidence_dir / EVIDENCE_FILES["integration"]).read_bytes()),
                "raw_sha256": sha256(integration_raw),
                "status": integration["status"],
            },
            "374": {
                "artifact": stored["performance"],
                "raw_artifact": stored["benchmark"],
                "baseline_commit": performance["baseline_commit"],
                "sha256": sha256((evidence_dir / EVIDENCE_FILES["performance"]).read_bytes()),
                "raw_sha256": sha256(benchmark_raw),
                "status": performance["status"],
            },
            "376": {
                "artifact": stored["msrv"],
                "sha256": sha256((evidence_dir / EVIDENCE_FILES["msrv"]).read_bytes()),
                "status": msrv["status"],
            },
            "377": {
                "artifact": stored["compatibility"],
                "sha256": sha256((evidence_dir / EVIDENCE_FILES["compatibility"]).read_bytes()),
                "status": "passed",
            },
        }
        record = {
            "schema": 1,
            "release": args.release,
            "source_commit": candidate,
            "previous_release": {"release": args.previous_release, "source_commit": previous},
            "manifest_sha256": sha256(manifest_data),
            "prerequisites": prerequisites,
            "staged_docs_sha256": directory_digest(docs_path),
            "proposed_tag": f"agentuplink-mesh-{args.release}",
            "publication": "not-performed",
        }
        receipt_path = temporary / "candidate.json"
        receipt_path.write_bytes(json_bytes(record))
        verify_bundle(temporary, repository, candidate, args.release)
        receipt_digest = sha256(receipt_path.read_bytes())
        tag_state = check_existing_tag(
            repository, record["proposed_tag"], args.release, candidate, receipt_digest
        )

        if output.exists():
            if output.is_symlink() or not output.is_dir():
                raise CandidateError("existing dry-run output is not a regular directory")
            if directory_digest(output) != directory_digest(temporary):
                raise CandidateError("existing release version has different candidate contents")
            verify_bundle(output, repository, candidate, args.release)
            return output, tag_state, receipt_digest

        os.replace(temporary, output)
        installed = True
        verify_bundle(output, repository, candidate, args.release)
        return output, tag_state, receipt_digest
    finally:
        if not installed and temporary.exists():
            shutil.rmtree(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT, help="clean checkout of the exact candidate")
    parser.add_argument("--evidence-dir", type=Path, required=True,
                        help="#373/#374/#376/#377 files plus a #379 rustdoc/ directory")
    parser.add_argument("--release", required=True, help="immutable shared-mesh release identifier")
    parser.add_argument("--candidate", required=True, help="full 40-character source commit")
    parser.add_argument("--previous-release", required=True)
    parser.add_argument("--previous-commit", required=True, help="full previous supported commit")
    parser.add_argument("--notes", required=True, help="candidate-committed docs/*.md release notes")
    parser.add_argument("--output", type=Path, required=True, help="new or identical bundle directory outside the checkout")
    parser.add_argument("--cargo", default="cargo", help="Cargo executable for the existing locked metadata check")
    args = parser.parse_args(argv)
    try:
        output, tag_state, receipt_digest = assemble(args)
    except (CandidateError, KeyError, OSError, TypeError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"Mesh candidate dry run: {error}") from error
    print(
        f"DRY RUN PASS: {output} (commit {args.candidate}; "
        f"tag {tag_state}; receipt sha256 {receipt_digest}; publication not performed)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
