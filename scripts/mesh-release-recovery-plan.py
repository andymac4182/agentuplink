#!/usr/bin/env python3
"""Resolve a shared-mesh rollback plan without changing a release or consumer.

The planner verifies the existing candidate bundle and #380 manifest, pins the
exact predecessor recorded there, and writes a local withdrawal sidecar plus
an advisory per-consumer pin plan. It does not publish, tag, or apply a pin.
"""

import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
FULL_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
CONSUMER_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
STATE_CHECKS = {
    "cache_format": {"compatible", "absent", "incompatible", "unknown"},
    "redis_state": {"compatible", "incompatible", "unknown"},
    "identity": {"unchanged", "changed", "unknown"},
    "protocol": {"compatible", "incompatible", "unknown"},
}
SAFE_STATE = {
    "cache_format": {"compatible", "absent"},
    "redis_state": {"compatible"},
    "identity": {"unchanged"},
    "protocol": {"compatible"},
}


class RecoveryPlanError(ValueError):
    """A release bundle, pin snapshot, or state assessment is invalid."""


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load release helper {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CANDIDATE = load_script("mesh_candidate_release", ROOT / "scripts" / "mesh-candidate-release.py")
MANIFEST = load_script("mesh_release_manifest", ROOT / "scripts" / "mesh-release-manifest.py")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def read_json(path, label):
    try:
        return json.loads(CANDIDATE.read_regular(path, label))
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RecoveryPlanError(f"{label} is not valid JSON: {error}") from error


def commit_blob(repository, commit, relative):
    if not isinstance(relative, str) or relative.startswith("/") or ".." in Path(relative).parts:
        raise RecoveryPlanError("release manifest contains an unsafe committed path")
    try:
        return CANDIDATE.git(repository, "show", f"{commit}:{relative}").stdout
    except Exception as error:
        raise RecoveryPlanError(f"cannot read {relative} from pinned commit {commit}: {error}") from error


def commit_source_tree_sha256(repository, commit, relative):
    """Match the #376 worktree digest using only files from the pinned Git tree."""
    archive = MANIFEST.git(repository, "archive", "--format=tar", commit, relative)
    import io
    import tarfile

    digest = hashlib.sha256()
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as files:
        entries = {}
        for entry in files.getmembers():
            if entry.isfile() and not {"target", "__pycache__"}.intersection(Path(entry.name).parts):
                with files.extractfile(entry) as source:
                    entries[Path(entry.name)] = source.read()
    for path in sorted(entries):
        digest.update(path.as_posix().encode())
        digest.update(b"\0")
        digest.update(entries[path])
        digest.update(b"\0")
    return digest.hexdigest()


def checked_msrv_evidence(path, repository, candidate):
    report = read_json(path, "#376 Rust 1.95 evidence")
    try:
        manifest_data = commit_blob(repository, candidate, "Cargo.toml")
        lock_data = commit_blob(repository, candidate, "Cargo.lock")
        workspace = tomllib.loads(manifest_data.decode("utf-8"))
        inventory = workspace["workspace"]["metadata"]["mesh-libraries"]
    except (KeyError, UnicodeDecodeError, tomllib.TOMLDecodeError, TypeError) as error:
        raise RecoveryPlanError(f"pinned source has an invalid Cargo workspace: {error}") from error

    expected_inventory = {name: list(values) for name, values in sorted(inventory.items())}
    if (
        not isinstance(report, dict)
        or report.get("schema") != 1
        or report.get("status") != "passed"
        or report.get("toolchain") != "1.95.0"
        or report.get("compile") is not True
        or report.get("workspace_manifest_sha256") != sha256(manifest_data)
        or report.get("workspace_lock_sha256") != sha256(lock_data)
        or report.get("workspace_mesh_libraries") != expected_inventory
        or report.get("pending_profiles") != []
        or report.get("required_profiles_missing") != []
    ):
        raise RecoveryPlanError("#376 evidence differs from the exact pinned workspace manifest or lock")
    compiler = report.get("rustc")
    identity = report.get("candidate")
    if (
        not isinstance(compiler, str)
        or not compiler.startswith("rustc 1.95.0 ")
        or not isinstance(identity, dict)
        or identity.get("commit") != candidate
        or not isinstance(identity.get("source_sha256"), dict)
        or set(identity["source_sha256"]) != CANDIDATE.MSRV_SOURCE_PATHS
    ):
        raise RecoveryPlanError("#376 evidence does not identify the exact Rust 1.95 source")
    for relative in CANDIDATE.MSRV_SOURCE_PATHS:
        if identity["source_sha256"].get(relative) != commit_source_tree_sha256(
            repository, candidate, relative
        ):
            raise RecoveryPlanError(f"#376 evidence tested different pinned source at {relative}")

    profiles = report.get("profiles")
    if not isinstance(profiles, list):
        raise RecoveryPlanError("#376 evidence has no standalone consumer profiles")
    names = set()
    for profile in profiles:
        if not isinstance(profile, dict) or not isinstance(profile.get("name"), str):
            raise RecoveryPlanError("#376 evidence has an invalid consumer profile")
        if profile["name"] in names or profile.get("status") != "passed" or profile.get("compile") is not True:
            raise RecoveryPlanError(f"#376 consumer profile is duplicate or unverified: {profile['name']}")
        names.add(profile["name"])
    if not CANDIDATE.REQUIRED_MSRV_PROFILES.issubset(names):
        raise RecoveryPlanError("#376 evidence is missing a required standalone consumer profile")
    return report


def evidence_path(bundle, receipt, gate, field="artifact"):
    entry = receipt.get("prerequisites", {}).get(gate)
    relative = entry.get(field) if isinstance(entry, dict) else None
    if not isinstance(relative, str) or Path(relative).is_absolute() or ".." in Path(relative).parts:
        raise RecoveryPlanError(f"candidate bundle has an unsafe #{gate} evidence path")
    return bundle / relative


def verified_candidate_bundle(repository, bundle):
    if bundle.is_symlink() or not bundle.is_dir():
        raise RecoveryPlanError(f"candidate bundle is not a local directory: {bundle}")
    receipt = CANDIDATE.bundle_record(bundle)
    if not isinstance(receipt, dict):
        raise RecoveryPlanError("candidate bundle receipt is invalid")
    release = receipt.get("release")
    candidate = receipt.get("source_commit")
    if not isinstance(release, str) or not isinstance(candidate, str):
        raise RecoveryPlanError("candidate bundle is missing its immutable release identity")
    CANDIDATE.validate_commit(repository, candidate, "candidate release")
    CANDIDATE.verify_bundle(bundle, repository, candidate, release)

    manifest_data = CANDIDATE.read_regular(bundle / "mesh-release.json", "#380 release manifest")
    try:
        manifest = json.loads(manifest_data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RecoveryPlanError(f"#380 release manifest is invalid: {error}") from error
    if not isinstance(manifest, dict) or manifest.get("schema") != 1:
        raise RecoveryPlanError("candidate bundle does not use the published #380 release manifest")

    previous = manifest.get("previous")
    receipt_previous = receipt.get("previous_release")
    if (
        not isinstance(previous, dict)
        or not isinstance(receipt_previous, dict)
        or not isinstance(previous.get("release"), str)
        or not isinstance(previous.get("source_commit"), str)
        or receipt_previous.get("release") != previous["release"]
        or receipt_previous.get("source_commit") != previous["source_commit"]
    ):
        raise RecoveryPlanError("candidate bundle is missing the exact previously supported release pin")
    previous_release = previous["release"]
    previous_commit = previous["source_commit"]
    if previous_release == release or previous_commit == candidate or not FULL_COMMIT.fullmatch(previous_commit):
        raise RecoveryPlanError("previously supported release pin is invalid or aliases the candidate")
    MANIFEST.validate_commit(repository, previous_commit)

    integration = evidence_path(bundle, receipt, "373")
    integration_raw = evidence_path(bundle, receipt, "373", "raw_artifact")
    performance = evidence_path(bundle, receipt, "374")
    benchmark = evidence_path(bundle, receipt, "374", "raw_artifact")
    msrv = evidence_path(bundle, receipt, "376")
    compatibility = evidence_path(bundle, receipt, "377")
    CANDIDATE.check_integration(integration, integration_raw, candidate, previous_commit)
    performance_report, benchmark_data = CANDIDATE.check_performance(
        performance, benchmark, repository, candidate
    )
    msrv_report = checked_msrv_evidence(msrv, repository, candidate)

    try:
        regenerated = MANIFEST.manifest_for(SimpleNamespace(
            repository=repository,
            release=release,
            candidate=candidate,
            previous_release=previous_release,
            previous_commit=previous_commit,
            notes=manifest["notes"]["path"],
            compatibility=compatibility,
            benchmark=benchmark,
        ))
    except (KeyError, TypeError, ValueError, OSError, subprocess.CalledProcessError) as error:
        raise RecoveryPlanError(f"#380 release manifest evidence cannot be regenerated: {error}") from error
    if manifest != regenerated:
        raise RecoveryPlanError("#380 release manifest differs from its exact committed source or evidence")

    previous_lock = commit_blob(repository, previous_commit, "Cargo.lock")
    previous_workspace = commit_blob(repository, previous_commit, "Cargo.toml")
    profile_evidence = manifest.get("compatibility", {}).get("profiles")
    if not isinstance(profile_evidence, dict) or not profile_evidence:
        raise RecoveryPlanError("#380 manifest has no checked predecessor feature profiles")
    if manifest.get("compatibility", {}).get("baseline", {}).get("source_commit") != previous_commit:
        raise RecoveryPlanError("#380 profile evidence is not bound to the exact predecessor")

    return {
        "receipt": receipt,
        "manifest": manifest,
        "manifest_data": manifest_data,
        "manifest_sha256": sha256(manifest_data),
        "release": release,
        "source_commit": candidate,
        "previous_release": previous_release,
        "previous_commit": previous_commit,
        "previous_workspace_manifest_sha256": sha256(previous_workspace),
        "previous_workspace_lock_sha256": sha256(previous_lock),
        "previous_profile_evidence": profile_evidence,
        "msrv_profile_names": sorted(profile["name"] for profile in msrv_report["profiles"]),
        "performance_report": performance_report,
        "benchmark_sha256": sha256(benchmark_data),
        "integration_report": read_json(integration, "#373 integration evidence"),
    }


def validated_pins(path):
    if path.is_symlink():
        raise RecoveryPlanError("consumer pin snapshot must not be a symbolic link")
    document = read_json(path, "consumer pin snapshot")
    if not isinstance(document, dict) or document.get("schema") != 1 or not isinstance(document.get("consumers"), list):
        raise RecoveryPlanError("consumer pin snapshot must use schema 1 with a consumers list")
    result = {}
    for pin in document["consumers"]:
        if not isinstance(pin, dict):
            raise RecoveryPlanError("consumer pin snapshot contains a malformed pin")
        consumer = pin.get("consumer")
        release = pin.get("release")
        commit = pin.get("source_commit")
        manifest_digest = pin.get("manifest_sha256")
        if (
            not isinstance(consumer, str)
            or not CONSUMER_ID.fullmatch(consumer)
            or consumer in result
            or not isinstance(release, str)
            or not CANDIDATE.RELEASE_ID.fullmatch(release)
            or not isinstance(commit, str)
            or not FULL_COMMIT.fullmatch(commit)
            or not isinstance(manifest_digest, str)
            or not FULL_DIGEST.fullmatch(manifest_digest)
        ):
            raise RecoveryPlanError("consumer pin snapshot has a duplicate or invalid exact pin")
        result[consumer] = {
            "release": release,
            "source_commit": commit,
            "manifest_sha256": manifest_digest,
        }
    if not result:
        raise RecoveryPlanError("consumer pin snapshot is empty")
    return result


def state_assessment(path, consumer, bundle):
    unknown = {name: "unknown" for name in STATE_CHECKS}
    if path is None:
        return {"status": "missing", "provenance": "not-supplied", "checks": unknown, "sha256": None}
    if path.is_symlink():
        raise RecoveryPlanError("state assessment must not be a symbolic link")
    data = CANDIDATE.read_regular(path, "state assessment")
    try:
        assessment = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise RecoveryPlanError(f"state assessment is not valid JSON: {error}") from error
    expected = {
        "consumer": consumer,
        "candidate_release": bundle["release"],
        "candidate_commit": bundle["source_commit"],
        "previous_release": bundle["previous_release"],
        "previous_commit": bundle["previous_commit"],
    }
    if not isinstance(assessment, dict) or assessment.get("schema") != 1:
        raise RecoveryPlanError("state assessment must use schema 1")
    if any(assessment.get(key) != value for key, value in expected.items()):
        raise RecoveryPlanError("state assessment is not bound to the selected consumer and exact release pair")
    checks = assessment.get("checks")
    if not isinstance(checks, dict) or set(checks) != set(STATE_CHECKS):
        raise RecoveryPlanError("state assessment must identify cache, Redis, identity, and protocol state")
    for name, values in STATE_CHECKS.items():
        if checks[name] not in values:
            raise RecoveryPlanError(f"state assessment has an invalid {name} result")
    status = assessment.get("status")
    provenance = assessment.get("provenance")
    if status not in {"passed", "failed"} or provenance not in {"synthetic", "mixed-version-fixture"}:
        raise RecoveryPlanError("state assessment has an invalid status or provenance")
    return {
        "status": status,
        "provenance": provenance,
        "checks": checks,
        "sha256": sha256(data),
    }


def controlled_rollback(assessment):
    if assessment["status"] != "passed":
        return False
    return all(assessment["checks"][name] in safe for name, safe in SAFE_STATE.items())


def build_documents(repository, bundle, pins_path, consumer, state_path, reason):
    verified = verified_candidate_bundle(repository, bundle)
    pins = validated_pins(pins_path)
    if consumer not in pins:
        raise RecoveryPlanError(f"consumer pin snapshot has no exact pin for {consumer}")
    before = pins[consumer]
    expected_current = {
        "release": verified["release"],
        "source_commit": verified["source_commit"],
        "manifest_sha256": verified["manifest_sha256"],
    }
    if before != expected_current:
        raise RecoveryPlanError("affected consumer pin does not match the exact checked candidate release")
    assessment = state_assessment(state_path, consumer, verified)
    safe = controlled_rollback(assessment)

    if safe:
        action = "controlled-rollback-plan"
        after = {
            "release": verified["previous_release"],
            "source_commit": verified["previous_commit"],
            "manifest_reference_sha256": verified["manifest_sha256"],
            "workspace_manifest_sha256": verified["previous_workspace_manifest_sha256"],
            "workspace_lock_sha256": verified["previous_workspace_lock_sha256"],
        }
        forward_reasons = []
    else:
        action = "forward-recovery-required"
        after = None
        forward_reasons = [
            name for name, accepted in SAFE_STATE.items()
            if assessment["status"] != "passed" or assessment["checks"][name] not in accepted
        ]
        if not forward_reasons:
            forward_reasons = ["state assessment did not pass"]

    if not isinstance(reason, str) or not reason.strip() or len(reason) > 512 or any(ord(ch) < 32 for ch in reason):
        raise RecoveryPlanError("withdrawal reason must be 1 to 512 printable characters")
    marker = {
        "schema": 1,
        "kind": "agentuplink-mesh-release-withdrawal",
        "status": "withdrawn",
        "release": verified["release"],
        "source_commit": verified["source_commit"],
        "manifest_sha256": verified["manifest_sha256"],
        "reason": reason.strip(),
        "updater_policy": "exclude-this-exact-identity-from-future-upgrade-proposals",
    }
    other_pins = [
        {"consumer": name, **pin, "planned_action": "unchanged"}
        for name, pin in sorted(pins.items()) if name != consumer
    ]
    plan = {
        "schema": 1,
        "kind": "agentuplink-mesh-release-recovery-plan",
        "planning_only": True,
        "external_rehearsal_required": True,
        "release": {
            "release": verified["release"],
            "source_commit": verified["source_commit"],
            "manifest_sha256": verified["manifest_sha256"],
        },
        "withdrawal_marker": {
            "kind": marker["kind"],
            "release": marker["release"],
            "source_commit": marker["source_commit"],
            "manifest_sha256": marker["manifest_sha256"],
            "updater_policy": marker["updater_policy"],
        },
        "consumer": {
            "id": consumer,
            "pin_before": {"release": before["release"], "source_commit": before["source_commit"]},
            "planned_action": action,
            "pin_after": after,
        },
        "other_consumers": other_pins,
        "predecessor_evidence": {
            "release": verified["previous_release"],
            "source_commit": verified["previous_commit"],
            "resolved_from_manifest_sha256": verified["manifest_sha256"],
            "workspace_manifest_sha256": verified["previous_workspace_manifest_sha256"],
            "workspace_lock_sha256": verified["previous_workspace_lock_sha256"],
            "compatibility_profiles": verified["previous_profile_evidence"],
            "candidate_msrv_profiles": verified["msrv_profile_names"],
            "mixed_version_coverage": {
                name: verified["integration_report"]["coverage"][name]
                for name in ("mixed_version_matrix", "candidate_to_prior", "prior_to_candidate", "rolling_rollback")
            },
        },
        "state_assessment": assessment,
        "forward_recovery_reasons": forward_reasons,
        "recovery_rule": (
            "Keep Redis catalog, authority, deployment incarnation, and fencing state intact. "
            "Use forward recovery when any rollback state is unknown or incompatible."
        ),
    }
    return plan, marker


def install_once(path, data, repository, protected_dirs):
    path = Path(path)
    if path.is_symlink():
        raise RecoveryPlanError(f"output must not be a symbolic link: {path}")
    destination = path.resolve()
    if destination == repository or repository in destination.parents:
        raise RecoveryPlanError("keep recovery plans and withdrawal markers outside the source checkout")
    if any(destination == protected or protected in destination.parents for protected in protected_dirs):
        raise RecoveryPlanError("keep recovery output outside immutable release bundles")
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        if not destination.is_file() or destination.read_bytes() != data:
            raise RecoveryPlanError(f"existing output has different contents: {destination}")
        return destination
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, destination)
    finally:
        if temporary.exists():
            temporary.unlink()
    return destination


def preflight_output(path, data, repository, protected_dirs):
    path = Path(path)
    if path.is_symlink():
        raise RecoveryPlanError(f"output must not be a symbolic link: {path}")
    destination = path.resolve()
    if destination == repository or repository in destination.parents:
        raise RecoveryPlanError("keep recovery plans and withdrawal markers outside the source checkout")
    if any(destination == protected or protected in destination.parents for protected in protected_dirs):
        raise RecoveryPlanError("keep recovery outputs outside their read-only inputs and immutable bundles")
    if destination.exists() and (not destination.is_file() or destination.read_bytes() != data):
        raise RecoveryPlanError(f"existing output has different contents: {destination}")
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT, help="Git repository containing the exact release commits")
    parser.add_argument("--release-bundle", type=Path, required=True, help="checked #381 candidate dry-run bundle")
    parser.add_argument("--consumer-pins", type=Path, required=True, help="read-only JSON snapshot of consumer release pins")
    parser.add_argument("--consumer", required=True, help="consumer whose pin is being planned for recovery")
    parser.add_argument("--state-assessment", type=Path, help="cache, Redis, identity, and protocol compatibility assessment")
    parser.add_argument("--reason", required=True, help="reason recorded in the local withdrawal marker")
    parser.add_argument("--output", type=Path, required=True, help="new or identical plan file outside the repository")
    parser.add_argument("--withdrawal-marker", type=Path, required=True, help="new or identical updater-readable marker outside the repository")
    args = parser.parse_args(argv)
    if args.release_bundle.is_symlink():
        raise SystemExit("Mesh recovery plan: candidate bundle must not be a symbolic link")
    repository = args.repository.resolve()
    bundle = args.release_bundle.resolve()
    if args.consumer_pins.is_symlink():
        raise SystemExit("Mesh recovery plan: consumer pin snapshot must not be a symbolic link")
    if not CONSUMER_ID.fullmatch(args.consumer):
        raise SystemExit("Mesh recovery plan: consumer ID has an invalid format")
    try:
        plan, marker = build_documents(
            repository, bundle, args.consumer_pins, args.consumer, args.state_assessment, args.reason
        )
        if args.output.resolve() == args.withdrawal_marker.resolve():
            raise RecoveryPlanError("plan and withdrawal marker need separate output paths")
        protected = [bundle, args.consumer_pins.resolve()]
        if args.state_assessment is not None:
            protected.append(args.state_assessment.resolve())
        plan_data = canonical_json(plan)
        marker_data = canonical_json(marker)
        plan_path = preflight_output(args.output, plan_data, repository, protected)
        marker_path = preflight_output(args.withdrawal_marker, marker_data, repository, protected)
        install_once(plan_path, plan_data, repository, protected)
        install_once(marker_path, marker_data, repository, protected)
    except (
        RecoveryPlanError,
        CANDIDATE.CandidateError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as error:
        raise SystemExit(f"Mesh recovery plan: {error}") from error
    print(
        f"READ-ONLY PLAN: {plan_path} ({plan['consumer']['planned_action']}; "
        f"withdrawal marker {marker_path}; no release or consumer changed)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
