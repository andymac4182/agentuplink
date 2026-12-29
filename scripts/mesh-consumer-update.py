#!/usr/bin/env python3
"""Stage one opt-in consumer update from a verified shared-mesh release bundle.

The command is local-only. Without --stage it prints an eligibility preview.
With --stage it runs the consumer's declared verification command in a detached
temporary worktree and creates one deterministic local proposal branch. It does
not push, create a hosted pull request, merge, or deploy.
"""

import argparse
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import tempfile
import tomllib


ROOT = Path(__file__).resolve().parent.parent
FULL_COMMIT = re.compile(r"[0-9a-f]{40}\Z")
FULL_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
TOKEN = re.compile(r"\{([A-Za-z0-9:_-]+)\}")
WITHDRAWAL_KIND = "agentuplink-mesh-release-withdrawal"
WITHDRAWAL_POLICY = "exclude-this-exact-identity-from-future-upgrade-proposals"
GIT_CONTEXT_KEYS = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_COMMON_DIR",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_CONFIG",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_PARAMETERS",
)


class ConsumerUpdateError(ValueError):
    """A release, consumer declaration, or local stage is invalid."""


@contextmanager
def clean_git_context():
    saved = {key: os.environ.pop(key) for key in GIT_CONTEXT_KEYS if key in os.environ}
    try:
        yield
    finally:
        os.environ.update(saved)


def load_script(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load mesh release helper {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


RECOVERY = load_script("mesh_release_recovery_plan", ROOT / "scripts" / "mesh-release-recovery-plan.py")


def canonical_json(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode()


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(repository, *arguments, check=True):
    result = subprocess.run(
        ["git", "-C", str(repository), *map(str, arguments)],
        capture_output=True,
        check=False,
    )
    if check and result.returncode:
        detail = result.stderr.decode(errors="replace").strip()
        raise ConsumerUpdateError(f"git {arguments[0]} failed: {detail or result.returncode}")
    return result


def git_text(repository, *arguments, check=True):
    return git(repository, *arguments, check=check).stdout.decode("utf-8", errors="replace").strip()


def git_common_dir(repository):
    path = Path(git_text(repository, "rev-parse", "--git-common-dir"))
    return (path if path.is_absolute() else repository / path).resolve()


def safe_relative(value, label):
    if (
        not isinstance(value, str)
        or not value
        or "\x00" in value
        or "\\" in value
        or value.startswith("/")
        or ":" in value.split("/", 1)[0]
    ):
        raise ConsumerUpdateError(f"{label} must be a safe repository-relative path")
    path = PurePosixPath(value)
    if any(part in ("", ".", "..") for part in path.parts) or path.as_posix() != value:
        raise ConsumerUpdateError(f"{label} must be a normalized repository-relative path")
    return value


def commit_file(repository, commit, relative, label):
    relative = safe_relative(relative, label)
    listing = git(repository, "ls-tree", "-z", commit, "--", relative).stdout
    entries = [entry for entry in listing.split(b"\0") if entry]
    if len(entries) != 1:
        raise ConsumerUpdateError(f"{label} is missing or ambiguous at {commit}")
    metadata, actual = entries[0].split(b"\t", 1)
    mode, kind, _ = metadata.decode("ascii").split(" ", 2)
    if actual.decode("utf-8") != relative or mode not in ("100644", "100755") or kind != "blob":
        raise ConsumerUpdateError(f"{label} must be a committed regular file")
    return git(repository, "show", f"{commit}:{relative}").stdout


def validate_digest(value, label, nullable=False):
    if nullable and value is None:
        return
    if not isinstance(value, str) or not FULL_DIGEST.fullmatch(value):
        raise ConsumerUpdateError(f"{label} must be a full SHA-256 digest")


def valid_commit(value, label):
    if not isinstance(value, str) or not FULL_COMMIT.fullmatch(value):
        raise ConsumerUpdateError(f"{label} must be a full Git commit ID")


def validate_marker(document, path):
    if (
        not isinstance(document, dict)
        or document.get("schema") != 1
        or document.get("kind") != WITHDRAWAL_KIND
        or document.get("status") != "withdrawn"
        or document.get("updater_policy") != WITHDRAWAL_POLICY
    ):
        raise ConsumerUpdateError(f"withdrawal marker has an unsupported schema or policy: {path}")
    release = document.get("release")
    commit = document.get("source_commit")
    digest = document.get("manifest_sha256")
    reason = document.get("reason")
    if (
        not isinstance(release, str)
        or not IDENTIFIER.fullmatch(release)
        or not isinstance(commit, str)
        or not FULL_COMMIT.fullmatch(commit)
        or not isinstance(digest, str)
        or not FULL_DIGEST.fullmatch(digest)
        or not isinstance(reason, str)
        or not reason.strip()
        or len(reason) > 512
        or any(ord(character) < 32 for character in reason)
    ):
        raise ConsumerUpdateError(f"withdrawal marker identity or reason is invalid: {path}")
    return release, commit, digest


def marker_paths(inputs):
    paths = []
    seen = set()
    for raw in inputs:
        path = Path(raw).expanduser()
        if path.is_symlink():
            raise ConsumerUpdateError(f"withdrawal marker input must not be a symbolic link: {path}")
        if path.is_dir():
            candidates = sorted(path.glob("*.json"))
        elif path.exists():
            candidates = [path]
        else:
            candidates = []
        for candidate in candidates:
            if candidate.is_symlink() or not candidate.is_file():
                raise ConsumerUpdateError(f"withdrawal marker must be a regular file: {candidate}")
            resolved = candidate.resolve()
            if resolved not in seen:
                seen.add(resolved)
                paths.append(resolved)
    return paths


def refuse_withdrawn(inputs, release, source_commit, manifest_digest):
    identity = (release, source_commit, manifest_digest)
    for path in marker_paths(inputs):
        try:
            document = json.loads(path.read_bytes())
        except (json.JSONDecodeError, UnicodeDecodeError, OSError) as error:
            raise ConsumerUpdateError(f"cannot read withdrawal marker {path}: {error}") from error
        marked = validate_marker(document, path)
        if marked == identity:
            raise ConsumerUpdateError(
                f"release {release} is withdrawn by exact release, source commit, and manifest digest"
            )
        if marked[0] == release:
            raise ConsumerUpdateError(
                f"withdrawal marker reuses release identifier {release} with a different exact identity"
            )


def validate_state(state, settings, label):
    if not isinstance(state, dict) or state.get("schema") != 1:
        raise ConsumerUpdateError(f"{label} must use state schema 1")
    release = state.get("release")
    source_commit = state.get("source_commit")
    manifest_digest = state.get("manifest_sha256")
    if not isinstance(release, str) or not IDENTIFIER.fullmatch(release):
        raise ConsumerUpdateError(f"{label} release identifier is invalid")
    valid_commit(source_commit, f"{label} source commit")
    validate_digest(manifest_digest, f"{label} manifest digest", nullable=True)
    packages = state.get("packages")
    patches = state.get("protocol_patches")
    lockfiles = state.get("lockfiles")
    if not isinstance(packages, dict) or set(packages) != set(settings["packages"]):
        raise ConsumerUpdateError(f"{label} package set differs from the repository declaration")
    if not isinstance(patches, dict) or set(patches) != set(settings["protocol_patches"]):
        raise ConsumerUpdateError(f"{label} protocol patch set differs from the repository declaration")
    for name, entry in packages.items():
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("version"), str)
            or not isinstance(entry.get("tree"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", entry["tree"])
        ):
            raise ConsumerUpdateError(f"{label} package identity is invalid for {name}")
    for name, entry in patches.items():
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("path"), str)
            or not isinstance(entry.get("version"), str)
            or not isinstance(entry.get("tree"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", entry["tree"])
        ):
            raise ConsumerUpdateError(f"{label} protocol patch identity is invalid for {name}")
        safe_relative(entry["path"], f"{label} protocol patch path")
    if not isinstance(lockfiles, dict) or set(lockfiles) != set(settings["lockfiles"]):
        raise ConsumerUpdateError(f"{label} lockfile set differs from the repository declaration")
    for path, digest in lockfiles.items():
        safe_relative(path, f"{label} lockfile path")
        validate_digest(digest, f"{label} lockfile digest for {path}")
    return {
        "schema": 1,
        "release": release,
        "source_commit": source_commit,
        "manifest_sha256": manifest_digest,
        "packages": packages,
        "protocol_patches": patches,
        "lockfiles": lockfiles,
    }


def string_array(value, label, allow_empty=False):
    if not isinstance(value, list) or (not value and not allow_empty):
        raise ConsumerUpdateError(f"{label} must be a {'possibly empty ' if allow_empty else 'non-empty '}array")
    if any(not isinstance(item, str) or not item for item in value) or len(set(value)) != len(value):
        raise ConsumerUpdateError(f"{label} contains an empty or duplicate entry")
    return value


def parse_config(data, manifest):
    try:
        document = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
        raise ConsumerUpdateError(f"consumer update config is invalid TOML: {error}") from error
    settings = document.get("mesh_update")
    if not isinstance(settings, dict) or settings.get("schema") != 1:
        raise ConsumerUpdateError("consumer config must declare [mesh_update] schema = 1")
    if settings.get("opt_in") is not True:
        raise ConsumerUpdateError("consumer has not opted in with mesh_update.opt_in = true")
    consumer = settings.get("consumer")
    if not isinstance(consumer, str) or not IDENTIFIER.fullmatch(consumer):
        raise ConsumerUpdateError("consumer config needs a stable non-secret consumer identifier")

    packages = string_array(settings.get("packages"), "mesh_update.packages")
    patches = string_array(settings.get("protocol_patches", []), "mesh_update.protocol_patches", allow_empty=True)
    dependency_files = string_array(settings.get("dependency_files"), "mesh_update.dependency_files")
    patch_files = string_array(settings.get("patch_files", []), "mesh_update.patch_files", allow_empty=True)
    lockfiles = string_array(settings.get("lockfiles"), "mesh_update.lockfiles")
    for field, values in (("dependency file", dependency_files), ("patch file", patch_files), ("lockfile", lockfiles)):
        for value in values:
            safe_relative(value, field)

    source_packages = manifest.get("packages")
    source_patches = manifest.get("protocol_patches")
    previous = manifest.get("previous")
    if not isinstance(source_packages, dict) or not isinstance(source_patches, dict) or not isinstance(previous, dict):
        raise ConsumerUpdateError("verified release manifest is missing package, patch, or predecessor inventory")
    if not isinstance(previous.get("packages"), dict) or not isinstance(previous.get("protocol_patches"), dict):
        raise ConsumerUpdateError("verified release manifest has no predecessor package and patch inventory")
    if not set(packages).issubset(source_packages) or not set(packages).issubset(previous["packages"]):
        raise ConsumerUpdateError("consumer package declaration is not present in both release inventories")
    if patches and (set(patches) != set(source_patches) or set(patches) != set(previous["protocol_patches"])):
        raise ConsumerUpdateError("protocol patches are coupled; declare the complete manifest patch set")

    state_path = safe_relative(settings.get("state_file"), "mesh_update.state_file")
    migration_template = safe_relative(settings.get("migration_notes"), "mesh_update.migration_notes")
    rollback_template = safe_relative(settings.get("rollback_notes"), "mesh_update.rollback_notes")
    verification = settings.get("verify")
    if (
        not isinstance(verification, list)
        or not verification
        or any(not isinstance(argument, str) or not argument or "\x00" in argument for argument in verification)
    ):
        raise ConsumerUpdateError("mesh_update.verify must be a non-empty argument array")
    migration_addendum = settings.get("migration_guidance")
    rollback_addendum = settings.get("rollback_guidance")
    if not isinstance(migration_addendum, str) or not migration_addendum.strip():
        raise ConsumerUpdateError("mesh_update.migration_guidance must describe consumer-specific migration")
    if not isinstance(rollback_addendum, str) or not rollback_addendum.strip():
        raise ConsumerUpdateError("mesh_update.rollback_guidance must describe consumer-specific rollback")
    timeout = settings.get("verification_timeout_seconds", 1800)
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 24 * 60 * 60:
        raise ConsumerUpdateError("verification_timeout_seconds must be between 1 and 86400")

    managed = set(dependency_files) | set(patch_files) | set(lockfiles) | {state_path}
    if state_path in set(dependency_files) | set(patch_files) | set(lockfiles):
        raise ConsumerUpdateError("release state path must be separate from dependency, patch, and lock files")
    references = settings.get("references")
    if not isinstance(references, list) or not references:
        raise ConsumerUpdateError("mesh_update.references must declare package and patch replacements")
    seen_reference_keys = set()
    covered_packages = set()
    covered_patches = set()
    for reference in references:
        if not isinstance(reference, dict):
            raise ConsumerUpdateError("mesh_update.references contains a malformed entry")
        kind = reference.get("kind")
        name = reference.get("name")
        path = safe_relative(reference.get("path"), "reference path")
        expected = reference.get("expected")
        replacement = reference.get("replacement")
        if (
            kind not in ("package", "protocol_patch")
            or not isinstance(name, str)
            or not IDENTIFIER.fullmatch(name)
            or not isinstance(expected, str)
            or not expected
            or not isinstance(replacement, str)
            or not replacement
        ):
            raise ConsumerUpdateError("mesh_update.references contains an invalid replacement")
        permitted = dependency_files if kind == "package" else patch_files
        if path not in permitted:
            raise ConsumerUpdateError(f"{kind} reference {name} is not in its declared file set")
        if kind == "package" and name not in packages:
            raise ConsumerUpdateError(f"reference names undeclared package {name}")
        if kind == "protocol_patch" and name not in patches:
            raise ConsumerUpdateError(f"reference names undeclared protocol patch {name}")
        key = (path, kind, name, expected)
        if key in seen_reference_keys:
            raise ConsumerUpdateError(f"duplicate reference declaration for {kind} {name}")
        seen_reference_keys.add(key)
        (covered_packages if kind == "package" else covered_patches).add(name)
    if covered_packages != set(packages) or covered_patches != set(patches):
        raise ConsumerUpdateError("every declared package and coupled protocol patch must have a reference")
    if set(patch_files) and not patches:
        raise ConsumerUpdateError("patch_files is non-empty but no coupled protocol patch is declared")

    return {
        "consumer": consumer,
        "state_path": state_path,
        "migration_template": migration_template,
        "rollback_template": rollback_template,
        "verification": verification,
        "timeout": timeout,
        "migration_guidance": migration_addendum.strip(),
        "rollback_guidance": rollback_addendum.strip(),
        "packages": packages,
        "protocol_patches": patches,
        "dependency_files": dependency_files,
        "patch_files": patch_files,
        "lockfiles": lockfiles,
        "references": references,
        "managed_paths": managed,
    }


def expand_note_path(template, manifest, label):
    values = {"release": manifest["release"], "source_commit": manifest["source_commit"][:12]}
    path = expand_template(template, values, label)
    return safe_relative(path, label)


def state_from_manifest(manifest, settings):
    return {
        name: {"version": manifest["packages"][name]["version"], "tree": manifest["packages"][name]["tree"]}
        for name in settings["packages"]
    }, {
        name: {
            "path": manifest["protocol_patches"][name]["path"],
            "version": manifest["protocol_patches"][name]["version"],
            "tree": manifest["protocol_patches"][name]["tree"],
        }
        for name in settings["protocol_patches"]
    }


def template_values(manifest, current, settings, manifest_digest):
    values = {
        "release": manifest["release"],
        "source_commit": manifest["source_commit"],
        "manifest_sha256": manifest_digest,
        "previous_release": manifest["previous"]["release"],
        "previous_commit": manifest["previous"]["source_commit"],
        "current_release": current["release"],
        "current_source_commit": current["source_commit"],
    }
    for name in settings["packages"]:
        values[f"package:{name}:version"] = manifest["packages"][name]["version"]
        values[f"package:{name}:tree"] = manifest["packages"][name]["tree"]
        values[f"current_package:{name}:version"] = current["packages"][name]["version"]
        values[f"current_package:{name}:tree"] = current["packages"][name]["tree"]
    for name in settings["protocol_patches"]:
        candidate = manifest["protocol_patches"][name]
        previous = current["protocol_patches"][name]
        for field in ("path", "version", "tree"):
            values[f"protocol_patch:{name}:{field}"] = candidate[field]
        values[f"current_patch:{name}:path"] = previous["path"]
        values[f"current_patch:{name}:version"] = previous["version"]
        values[f"current_patch:{name}:tree"] = previous["tree"]
    return values


def expand_template(template, values, label):
    unknown = []

    def replace(match):
        key = match.group(1)
        value = values.get(key)
        if value is None:
            unknown.append(key)
            return match.group(0)
        return str(value)

    expanded = TOKEN.sub(replace, template)
    if unknown:
        raise ConsumerUpdateError(f"{label} uses undeclared or unavailable template values: {', '.join(sorted(set(unknown)))}")
    return expanded


def check_candidate_references(repository, base, manifest, current, settings, digest, apply):
    values = template_values(manifest, current, settings, digest)
    replacement_by_path = {}
    for item in settings["references"]:
        expected = expand_template(item["expected"], values, "reference expected value")
        replacement = expand_template(item["replacement"], values, "reference candidate value")
        if item["kind"] == "package":
            required = ("{current_source_commit}", f"{{current_package:{item['name']}:version}}")
            candidate_required = ("{source_commit}", f"{{package:{item['name']}:version}}")
        else:
            required = ("{current_source_commit}", f"{{current_patch:{item['name']}:version}}")
            candidate_required = ("{source_commit}", f"{{protocol_patch:{item['name']}:version}}")
        if not all(token in item["expected"] for token in required) or not all(
            token in item["replacement"] for token in candidate_required
        ):
            raise ConsumerUpdateError(f"{item['kind']} {item['name']} must pin the exact source commit and version")
        replacement_by_path.setdefault(item["path"], []).append((expected, replacement, item["name"]))

    changed = {}
    for path, entries in replacement_by_path.items():
        raw = commit_file(repository, base, path, "consumer reference file")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise ConsumerUpdateError(f"consumer reference file is not UTF-8: {path}") from error
        updated = text
        for expected, replacement, name in entries:
            count = updated.count(expected)
            if count != 1:
                raise ConsumerUpdateError(
                    f"reference for {name} in {path} must match exactly once (found {count})"
                )
            updated = updated.replace(expected, replacement, 1)
        changed[path] = updated.encode("utf-8") if apply else None
    return changed, replacement_by_path


def assert_state_matches(state, manifest, digest, settings, repository, base):
    candidate_packages, candidate_patches = state_from_manifest(manifest, settings)
    if (
        state["release"] != manifest["release"]
        or state["source_commit"] != manifest["source_commit"]
        or state["manifest_sha256"] != digest
        or state["packages"] != candidate_packages
        or state["protocol_patches"] != candidate_patches
    ):
        raise ConsumerUpdateError("consumer current state claims this release but its exact pins differ")
    expected_lockfiles = state.get("lockfiles")
    if not isinstance(expected_lockfiles, dict) or set(expected_lockfiles) != set(settings["lockfiles"]):
        raise ConsumerUpdateError("consumer current state does not record every declared lockfile")
    for path, digest_value in expected_lockfiles.items():
        actual = sha256(commit_file(repository, base, path, "consumer lockfile"))
        if actual != digest_value:
            raise ConsumerUpdateError(f"consumer lockfile differs from its current release state: {path}")


def ensure_predecessor(state, manifest, settings, repository, base):
    previous = manifest["previous"]
    if state["release"] == manifest["release"] or state["source_commit"] == manifest["source_commit"]:
        raise ConsumerUpdateError("release identity is reused with different source or manifest contents")
    if state["release"] != previous["release"] or state["source_commit"] != previous["source_commit"]:
        raise ConsumerUpdateError("consumer must be on the manifest's exact previous supported release")
    for name in settings["packages"]:
        if state["packages"][name] != {
            "version": previous["packages"][name]["version"],
            "tree": previous["packages"][name]["tree"],
        }:
            raise ConsumerUpdateError(f"consumer predecessor package pin differs for {name}")
    for name in settings["protocol_patches"]:
        before = previous["protocol_patches"][name]
        if state["protocol_patches"][name] != {
            "path": before["path"], "version": before["version"], "tree": before["tree"]
        }:
            raise ConsumerUpdateError(f"consumer predecessor protocol patch pin differs for {name}")
    for path, expected_digest in state["lockfiles"].items():
        actual = sha256(commit_file(repository, base, path, "consumer lockfile"))
        if actual != expected_digest:
            raise ConsumerUpdateError(f"consumer predecessor lockfile differs from its recorded state: {path}")


def ensure_worktree_path(root, relative, create_parent=False):
    relative = safe_relative(relative, "managed output path")
    path = root / relative
    current = root
    for component in PurePosixPath(relative).parts[:-1]:
        current = current / component
        if current.is_symlink():
            raise ConsumerUpdateError(f"managed output parent must not be a symbolic link: {relative}")
        if current.exists() and not current.is_dir():
            raise ConsumerUpdateError(f"managed output parent is not a directory: {relative}")
        if create_parent and not current.exists():
            current.mkdir()
    if path.is_symlink():
        raise ConsumerUpdateError(f"managed output must not be a symbolic link: {relative}")
    return path


def write_worktree_file(root, relative, data):
    path = ensure_worktree_path(root, relative, create_parent=True)
    if path.exists() and not path.is_file():
        raise ConsumerUpdateError(f"managed output is not a regular file: {relative}")
    path.write_bytes(data)


def compatibility_summary(manifest, receipt):
    compatibility = manifest.get("compatibility", {})
    profiles = compatibility.get("profiles", {})
    lines = [
        f"- Qualified Rust toolchain: `{compatibility.get('toolchain', 'not recorded')}`.",
        "- The release bundle verifier accepted the #373 integration, #374 performance, #376 Rust 1.95, and #377 API compatibility artifacts.",
    ]
    if profiles:
        lines.append("- #377/#376 profiles recorded in the manifest:")
        for name, profile in sorted(profiles.items()):
            target = profile.get("target", "unspecified target")
            feature_names = ", ".join(sorted(profile.get("features", {}))) or "no explicit features"
            lines.append(f"  - `{name}` ({target}; {feature_names}).")
    for gate, entry in sorted(receipt.get("prerequisites", {}).items()):
        lines.append(f"- #{gate} artifact SHA-256: `{entry.get('sha256', 'missing')}`.")
    return "\n".join(lines)


def migration_document(manifest, receipt, current, settings, digest):
    lines = [
        f"# Shared mesh migration: {manifest['release']}",
        "",
        f"- Agent Uplink source commit: `{manifest['source_commit']}`.",
        f"- Qualified manifest SHA-256: `{digest}`.",
        f"- Consumer baseline: `{current['release']}` at `{current['source_commit']}`.",
        f"- Upstream release notes: `{manifest['notes']['path']}` (SHA-256 `{manifest['notes']['sha256']}`).",
        "",
        "## Version changes",
        "",
        "| Shared package | Consumer baseline | Candidate |",
        "| --- | --- | --- |",
    ]
    for name in settings["packages"]:
        before = current["packages"][name]["version"]
        after = manifest["packages"][name]["version"]
        lines.append(f"| `{name}` | `{before}` | `{after}` |")
    if settings["protocol_patches"]:
        lines.extend(("", "## Coupled protocol patches", "", "| Patch | Consumer baseline | Candidate |", "| --- | --- | --- |"))
        for name in settings["protocol_patches"]:
            before = current["protocol_patches"][name]["version"]
            after = manifest["protocol_patches"][name]["version"]
            tree = manifest["protocol_patches"][name]["tree"]
            lines.append(f"| `{name}` | `{before}` | `{after}` (`{tree}`) |")
    lines.extend(("", "## Qualified compatibility", "", compatibility_summary(manifest, receipt)))
    lines.extend(("", "## Consumer migration", "", settings["migration_guidance"]))
    lines.extend(("", "## Consumer verification", "", "The repository-declared verification command exited successfully in the isolated staging worktree. Lockfiles remain consumer-owned and are recorded by digest in the generated release state."))
    lines.append("")
    return "\n".join(lines).encode()


def rollback_document(manifest, current, settings, digest):
    lines = [
        f"# Shared mesh rollback: {manifest['release']}",
        "",
        f"- Proposal candidate: `{manifest['release']}` at `{manifest['source_commit']}`.",
        f"- Qualified manifest SHA-256: `{digest}`.",
        f"- Exact consumer rollback revision: `{current['release']}` at `{current['source_commit']}`.",
        f"- Manifest predecessor: `{manifest['previous']['release']}` at `{manifest['previous']['source_commit']}`.",
        "",
        "## Consumer rollback procedure",
        "",
        settings["rollback_guidance"],
        "",
        "Revert this consumer proposal and restore its prior dependency and patch pins at the exact consumer rollback revision above. Re-run the consumer's own verification to regenerate its lockfiles. Do not copy the upstream workspace lockfile into the consumer and do not reset authority, Redis, identity, or fencing state.",
        "",
        "This note is a manual recovery reference. The staging tool does not roll back, merge, push, or deploy.",
        "",
    ]
    return "\n".join(lines).encode()


def proposal_key(consumer, release, source_commit, manifest_digest):
    payload = "\0".join((consumer, release, source_commit, manifest_digest)).encode()
    return sha256(payload)


def branch_for(release, source_commit):
    slug = re.sub(r"[^a-z0-9-]+", "-", release.lower()).strip("-")[:48] or "release"
    return f"mesh-update/agentuplink-{slug}-{source_commit[:12]}"


def changed_paths(repository, base, target):
    raw = git(repository, "diff", "--name-only", "-z", base, target).stdout
    return {item.decode("utf-8") for item in raw.split(b"\0") if item}


def branch_commit(repository, branch):
    ref = f"refs/heads/{branch}"
    result = git(repository, "show-ref", "--verify", "--quiet", ref, check=False)
    if result.returncode == 1:
        return None
    if result.returncode:
        raise ConsumerUpdateError("could not inspect the local proposal branch")
    return git_text(repository, "rev-parse", ref)


def validate_existing_branch(repository, branch, base, manifest, receipt, digest, settings, current):
    commit = branch_commit(repository, branch)
    if commit is None:
        return None
    parent_line = git_text(repository, "rev-list", "--parents", "-n", "1", commit).split()
    if len(parent_line) != 2 or parent_line[1] != base:
        raise ConsumerUpdateError(f"existing proposal branch {branch} is not based on this consumer revision")
    message = git_text(repository, "show", "-s", "--format=%B", commit)
    key = proposal_key(settings["consumer"], manifest["release"], manifest["source_commit"], digest)
    required = {
        "Agent-Uplink-Consumer": settings["consumer"],
        "Agent-Uplink-Release": manifest["release"],
        "Agent-Uplink-Source": manifest["source_commit"],
        "Agent-Uplink-Manifest-SHA256": digest,
        "Agent-Uplink-Base": base,
        "Agent-Uplink-Verification": "passed",
        "Agent-Uplink-Proposal-Key": key,
    }
    trailers = {}
    for line in message.splitlines():
        key, separator, value = line.partition(":")
        if separator:
            trailers[key.strip()] = value.strip()
    if any(trailers.get(key) != value for key, value in required.items()):
        raise ConsumerUpdateError(f"existing proposal branch {branch} has a different release identity")
    unexpected = changed_paths(repository, base, commit) - settings["managed_paths"]
    if unexpected:
        raise ConsumerUpdateError(
            f"existing proposal branch {branch} contains undeclared files: {', '.join(sorted(unexpected))}"
        )
    try:
        state_data = commit_file(repository, commit, settings["state_path"], "staged release state")
        state = validate_state(json.loads(state_data), settings, "existing proposal release state")
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ConsumerUpdateError("existing proposal branch has invalid staged release state") from error
    assert_state_matches(state, manifest, digest, settings, repository, commit)
    check_candidate_references(repository, commit, manifest, state, settings, digest, apply=False)
    for path, expected in (
        (settings["migration_path"], migration_document(manifest, receipt, current, settings, digest)),
        (settings["rollback_path"], rollback_document(manifest, current, settings, digest)),
    ):
        if commit_file(repository, commit, path, "existing proposal note") != expected:
            raise ConsumerUpdateError(f"existing proposal branch {branch} has changed release notes")
    return commit


def write_proposal(
    repository, base, manifest, receipt, digest, settings, current, branch, withdrawal_markers,
):
    with tempfile.TemporaryDirectory(prefix="mesh-consumer-update-") as temporary:
        worktree = Path(temporary) / "worktree"
        git(repository, "-c", f"core.hooksPath={os.devnull}", "worktree", "add", "--detach", str(worktree), base)
        try:
            for path in settings["dependency_files"] + settings["patch_files"] + settings["lockfiles"]:
                managed_file = ensure_worktree_path(worktree, path)
                if not managed_file.is_file():
                    raise ConsumerUpdateError(f"declared consumer input is not a regular file: {path}")
            by_path, _ = check_candidate_references(repository, base, manifest, current, settings, digest, apply=True)
            for path, data in by_path.items():
                write_worktree_file(worktree, path, data)
            pinned_reference_bytes = {
                path: ensure_worktree_path(worktree, path).read_bytes() for path in by_path
            }

            migration_data = migration_document(manifest, receipt, current, settings, digest)
            rollback_data = rollback_document(manifest, current, settings, digest)
            for path, data in ((settings["migration_path"], migration_data), (settings["rollback_path"], rollback_data)):
                output = ensure_worktree_path(worktree, path, create_parent=True)
                if output.exists() and output.read_bytes() != data:
                    raise ConsumerUpdateError(f"release notes already exist with different contents: {path}")
                output.write_bytes(data)

            env = os.environ.copy()
            env.update({
                "AGENTUPLINK_MESH_RELEASE": manifest["release"],
                "AGENTUPLINK_MESH_SOURCE_COMMIT": manifest["source_commit"],
                "AGENTUPLINK_MESH_MANIFEST_SHA256": digest,
                "AGENTUPLINK_MESH_PREVIOUS_RELEASE": current["release"],
                "AGENTUPLINK_MESH_PREVIOUS_COMMIT": current["source_commit"],
            })
            try:
                verification = subprocess.run(
                    settings["verification"],
                    cwd=worktree,
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=settings["timeout"],
                    check=False,
                )
            except subprocess.TimeoutExpired as error:
                raise ConsumerUpdateError("consumer verification timed out; no proposal branch was created") from error
            if verification.returncode:
                raise ConsumerUpdateError(
                    f"consumer verification failed with exit code {verification.returncode}; no proposal branch was created"
                )
            rewritten_references = [
                path for path, expected in pinned_reference_bytes.items()
                if ensure_worktree_path(worktree, path).read_bytes() != expected
            ]
            if rewritten_references:
                raise ConsumerUpdateError(
                    "consumer verification changed the exact dependency or patch references: "
                    + ", ".join(sorted(rewritten_references))
                )

            lock_digests = {}
            for lockfile in settings["lockfiles"]:
                path = ensure_worktree_path(worktree, lockfile)
                if path.is_symlink() or not path.is_file():
                    raise ConsumerUpdateError(f"consumer verification did not leave a regular lockfile: {lockfile}")
                lock_digests[lockfile] = sha256(path.read_bytes())
            candidate_packages, candidate_patches = state_from_manifest(manifest, settings)
            state = {
                "schema": 1,
                "release": manifest["release"],
                "source_commit": manifest["source_commit"],
                "manifest_sha256": digest,
                "packages": candidate_packages,
                "protocol_patches": candidate_patches,
                "lockfiles": lock_digests,
                "previous": {"release": current["release"], "source_commit": current["source_commit"]},
            }
            write_worktree_file(worktree, settings["state_path"], canonical_json(state))

            diff = git(worktree, "diff", "--name-only", "-z", base).stdout
            changed = {item.decode("utf-8") for item in diff.split(b"\0") if item}
            untracked = git(worktree, "ls-files", "--others", "--exclude-standard", "-z").stdout
            changed.update(item.decode("utf-8") for item in untracked.split(b"\0") if item)
            unexpected = changed - settings["managed_paths"]
            if unexpected:
                raise ConsumerUpdateError(
                    f"consumer verification changed undeclared files: {', '.join(sorted(unexpected))}"
                )
            for required in (settings["state_path"], settings["migration_path"], settings["rollback_path"]):
                if required not in changed:
                    raise ConsumerUpdateError(f"staged proposal is missing its required output: {required}")

            staged = git(worktree, "add", "--all", "--", *sorted(settings["managed_paths"]), check=False)
            if staged.returncode:
                detail = staged.stderr.decode(errors="replace").strip()
                raise ConsumerUpdateError(f"could not stage declared consumer paths: {detail}")
            diff_cached = git(worktree, "diff", "--cached", "--quiet", check=False)
            if diff_cached.returncode == 0:
                raise ConsumerUpdateError("consumer verifier produced no release update")
            if diff_cached.returncode != 1:
                raise ConsumerUpdateError("could not inspect staged consumer changes")

            proposal = proposal_key(settings["consumer"], manifest["release"], manifest["source_commit"], digest)
            commit_message = "\n".join((
                f"chore(deps): stage Agent Uplink mesh {manifest['release']}",
                "",
                f"Agent-Uplink-Consumer: {settings['consumer']}",
                f"Agent-Uplink-Release: {manifest['release']}",
                f"Agent-Uplink-Source: {manifest['source_commit']}",
                f"Agent-Uplink-Manifest-SHA256: {digest}",
                f"Agent-Uplink-Base: {base}",
                "Agent-Uplink-Verification: passed",
                f"Agent-Uplink-Proposal-Key: {proposal}",
                f"Migration-Notes: {settings['migration_path']}",
                f"Rollback-Notes: {settings['rollback_path']}",
                f"Rollback-Revision: {current['source_commit']}",
            ))
            name = git_text(repository, "config", "user.name", check=False)
            email = git_text(repository, "config", "user.email", check=False)
            if not name or not email:
                raise ConsumerUpdateError("consumer repository needs a configured local Git author to stage a proposal")
            committed = git(
                worktree,
                "-c", f"user.name={name}",
                "-c", f"user.email={email}",
                "-c", f"core.hooksPath={os.devnull}",
                "-c", "commit.gpgSign=false",
                "commit", "-m", commit_message,
                check=False,
            )
            if committed.returncode:
                detail = committed.stderr.decode(errors="replace").strip()
                raise ConsumerUpdateError(f"could not create local proposal commit: {detail}")
            commit = git_text(worktree, "rev-parse", "HEAD")
            refuse_withdrawn(withdrawal_markers, manifest["release"], manifest["source_commit"], digest)
            ref = f"refs/heads/{branch}"
            created = git(repository, "update-ref", ref, commit, "0" * 40, check=False)
            if created.returncode:
                existing = validate_existing_branch(
                    repository, branch, base, manifest, receipt, digest, settings, current
                )
                if existing is None:
                    detail = created.stderr.decode(errors="replace").strip()
                    raise ConsumerUpdateError(f"could not create the local proposal branch: {detail}")
                commit = existing
                return commit, False
            try:
                validated = validate_existing_branch(
                    repository, branch, base, manifest, receipt, digest, settings, current
                )
                if validated != commit:
                    raise ConsumerUpdateError("local proposal branch changed during validation")
            except ConsumerUpdateError:
                git(repository, "update-ref", "-d", ref, commit, check=False)
                raise
        finally:
            git(repository, "worktree", "remove", "--force", str(worktree), check=False)

    return commit, True


def stage(args):
    source_repository = args.source_repository.resolve()
    consumer_repository = args.consumer_repository.resolve()
    if args.release_bundle.is_symlink():
        raise ConsumerUpdateError("release bundle must not be a symbolic link")
    bundle = args.release_bundle.resolve()
    if git_common_dir(source_repository) == git_common_dir(consumer_repository):
        raise ConsumerUpdateError("release source and consumer must be separate repositories")
    try:
        verified = RECOVERY.verified_candidate_bundle(source_repository, bundle)
    except Exception as error:
        raise ConsumerUpdateError(f"release bundle is not qualified: {error}") from error
    manifest = verified["manifest"]
    receipt = verified["receipt"]
    digest = verified["manifest_sha256"]
    refuse_withdrawn(args.withdrawal_marker, verified["release"], verified["source_commit"], digest)

    base_result = git(consumer_repository, "rev-parse", "--verify", "--end-of-options", f"{args.base}^{{commit}}")
    base = base_result.stdout.decode().strip()
    valid_commit(base, "consumer base revision")
    try:
        config_data = commit_file(consumer_repository, base, args.config, "consumer update config")
    except ConsumerUpdateError as error:
        raise ConsumerUpdateError(f"consumer config is unavailable at the requested base: {error}") from error
    settings = parse_config(config_data, manifest)
    for path in settings["dependency_files"] + settings["patch_files"] + settings["lockfiles"]:
        commit_file(consumer_repository, base, path, "declared consumer input")
    settings["migration_path"] = expand_note_path(
        settings.pop("migration_template"), manifest, "migration note path"
    )
    settings["rollback_path"] = expand_note_path(
        settings.pop("rollback_template"), manifest, "rollback note path"
    )
    if settings["migration_path"] == settings["rollback_path"] or any(
        path in settings["managed_paths"] for path in (settings["migration_path"], settings["rollback_path"])
    ):
        raise ConsumerUpdateError("migration and rollback note paths must be distinct from other managed files")
    settings["managed_paths"].update((settings["migration_path"], settings["rollback_path"]))
    try:
        state_data = commit_file(consumer_repository, base, settings["state_path"], "consumer release state")
        current_document = json.loads(state_data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise ConsumerUpdateError(f"consumer release state is invalid JSON: {error}") from error
    current = validate_state(current_document, settings, "consumer release state")

    candidate_identity = (verified["release"], verified["source_commit"], digest)
    current_identity = (current["release"], current["source_commit"], current["manifest_sha256"])
    if current_identity == candidate_identity:
        assert_state_matches(current, manifest, digest, settings, consumer_repository, base)
        check_candidate_references(
            consumer_repository, base, manifest, current, settings, digest, apply=False
        )
        return {
            "status": "current",
            "consumer": settings["consumer"],
            "release": verified["release"],
            "source_commit": verified["source_commit"],
            "manifest_sha256": digest,
            "branch": None,
            "commit": base,
            "proposal_key": None,
        }
    ensure_predecessor(current, manifest, settings, consumer_repository, base)
    check_candidate_references(
        consumer_repository, base, manifest, current, settings, digest, apply=False
    )
    branch = branch_for(verified["release"], verified["source_commit"])
    key = proposal_key(settings["consumer"], verified["release"], verified["source_commit"], digest)
    existing = validate_existing_branch(
        consumer_repository, branch, base, manifest, receipt, digest, settings, current
    )
    if existing:
        return {
            "status": "retry",
            "consumer": settings["consumer"],
            "release": verified["release"],
            "source_commit": verified["source_commit"],
            "manifest_sha256": digest,
            "branch": branch,
            "commit": existing,
            "proposal_key": key,
        }
    if not args.stage:
        return {
            "status": "eligible",
            "consumer": settings["consumer"],
            "release": verified["release"],
            "source_commit": verified["source_commit"],
            "manifest_sha256": digest,
            "branch": branch,
            "commit": None,
            "proposal_key": key,
            "message": "preview only; pass --stage to run consumer verification and create a local branch",
        }
    commit, created = write_proposal(
        consumer_repository, base, manifest, receipt, digest, settings, current, branch, args.withdrawal_marker
    )
    return {
        "status": "staged" if created else "retry",
        "consumer": settings["consumer"],
        "release": verified["release"],
        "source_commit": verified["source_commit"],
        "manifest_sha256": digest,
        "branch": branch,
        "commit": commit,
        "proposal_key": key,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-repository", type=Path, required=True,
                        help="local Agent Uplink Git checkout used to re-verify the release")
    parser.add_argument("--release-bundle", type=Path, required=True,
                        help="checked #381 candidate bundle containing #380 manifest and evidence")
    parser.add_argument("--consumer-repository", type=Path, required=True,
                        help="opted-in consumer checkout")
    parser.add_argument("--config", default=".agentuplink-mesh.toml",
                        help="committed consumer declaration path (default: .agentuplink-mesh.toml)")
    parser.add_argument("--base", default="HEAD", help="consumer base revision (default: HEAD)")
    parser.add_argument("--withdrawal-marker", type=Path, action="append", required=True,
                        help="local #382 marker file or directory; may be supplied more than once")
    parser.add_argument("--stage", action="store_true",
                        help="run consumer verification and create a deterministic local branch")
    args = parser.parse_args(argv)
    try:
        with clean_git_context():
            result = stage(args)
    except (
        ConsumerUpdateError,
        RECOVERY.RecoveryPlanError,
        OSError,
        TypeError,
        ValueError,
        subprocess.CalledProcessError,
    ) as error:
        raise SystemExit(f"Mesh consumer update: {error}") from error
    print(json.dumps(result, sort_keys=True, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
