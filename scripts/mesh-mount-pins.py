#!/usr/bin/env python3
"""Read committed mount-rs Cargo inputs, plan a coherent Git update and check its result."""

# /// script
# requires-python = ">=3.11"
# dependencies = ["tomli==2.5.0"]
# ///

import argparse
import difflib
import io
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tarfile
import tempfile

try:
    import tomli as tomllib
except ImportError:
    import tomllib


ROOT = Path(__file__).resolve().parents[1]
RELEASE = runpy.run_path(str(ROOT / "scripts/mesh-release-manifest.py"))
SOURCE = "https://github.com/andymac4182/agentuplink"
URLS = {SOURCE, SOURCE + ".git"}
PIN = re.compile("[a-f0-9]{40}")
FORK = "vendor/tunnel-transport/UPSTREAM.md"
PROTO = "vendor/quinn-proto"
PROTOCOL = {"h3", "h3-quinn"}
SECTIONS = {"dependencies", "build-dependencies", "dev-dependencies"}
LOCKED = re.compile(r"git\+(" + re.escape(SOURCE) + r"(?:\.git)?)\?rev=([0-9a-f]{40})#\2")


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True
    ).stdout


def blob(repo, revision, path):
    return git(repo, "show", f"{revision}:{path}").decode("utf-8")


def tree(repo, revision):
    if not PIN.fullmatch(revision):
        raise ValueError("a full committed Git revision is required")
    RELEASE["validate_commit"](repo, revision)
    files = {}
    for entry in git(repo, "ls-tree", "-r", "-t", "-z", revision).split(b"\0"):
        if entry:
            header, path = entry.decode("utf-8").split("\t", 1)
            mode, kind, oid = header.split()
            name = Path(path).name
            if name in ("Cargo.toml", "Cargo.lock") or path == FORK:
                if kind != "blob" or mode not in {"100644", "100755"}:
                    raise ValueError(f"expected regular committed file {path}")
                files[path] = oid
            if path == PROTO and kind == "tree":
                files[path] = oid
    return files


def tables(document):
    """Visit real Cargo dependency tables, including target-specific and aliased dependencies."""
    for prefix, parent in [((), document), (("workspace",), document.get("workspace", {}))]:
        for section in SECTIONS:
            if section in parent:
                yield (*prefix, section), parent[section]
    for target, parent in document.get("target", {}).items():
        for section in SECTIONS:
            if section in parent:
                yield ("target", target, section), parent[section]
    for source, specs in document.get("patch", {}).items():
        yield ("patch", source), specs
    if "replace" in document:
        yield ("replace",), document["replace"]


def shared(name):
    return name.startswith("mesh-") or name in {"ninep-wire", "redis-transport"}


def dependency_spec(spec):
    return spec if isinstance(spec, dict) else {"version": spec}


def references(path, document):
    for section, entries in tables(document):
        for alias, spec in entries.items():
            spec = dependency_spec(spec)
            name = spec.get("package", alias)
            if spec.get("workspace") is True:
                # The actual Git reference is in workspace.dependencies.
                continue
            url = spec.get("git")
            if url not in URLS:
                if shared(name) or (url and "agentuplink" in url.lower()):
                    raise ValueError(f"{path}: wrong source for {name}")
                continue
            if not shared(name) and name not in PROTOCOL:
                raise ValueError(f"{path}: unsupported Agent Uplink dependency {name}")
            if not PIN.fullmatch(spec.get("rev", "")) or {"path", "branch", "tag", "registry"} & spec.keys():
                raise ValueError(f"{path}: {name} must have one full Git revision")
            if name in PROTOCOL and (path != "Cargo.toml" or section != ("patch", "crates-io")):
                raise ValueError(f"{name} must be a root crates.io patch")
            if name == "mesh-test-support" and section[-1] != "dev-dependencies":
                raise ValueError("mesh-test-support must remain a test dependency")
            yield {
                "path": path, "table": list(section), "alias": alias, "name": name,
                "rev": spec["rev"], "source": url, "features": sorted(spec.get("features", [])),
                "defaults": spec.get("default-features", True), "optional": spec.get("optional", False),
                "version": spec.get("version"),
            }


def locked_packages(path, lock, pin, patch_version):
    for unused in lock.get("patch", {}).get("unused", []):
        if ("agentuplink" in unused.get("source", "").lower()
                or (path == "Cargo.lock" and unused["name"] in PROTOCOL | {"quinn-proto"})):
            raise ValueError(f"{path}: unused coupled patch {unused['name']}")
    result = {}
    local_patch = False
    for package in lock.get("package", []):
        name, version, source = package["name"], package["version"], package.get("source", "")
        if name == "quinn-proto" and path == "Cargo.lock":
            if source or local_patch or version != patch_version:
                raise ValueError("the root lock must resolve exactly the vendored quinn-proto patch")
            local_patch = True
        if "agentuplink" in source.lower():
            match = LOCKED.fullmatch(source)
            if not match or match[2] != pin:
                raise ValueError(f"{path}: mixed or incomplete Git source for {name}")
            if not shared(name) and name not in PROTOCOL:
                raise ValueError(f"{path}: unsupported Agent Uplink package {name}")
            if name in result:
                raise ValueError(f"{path}: duplicate resolution of {name}")
            result[name] = version
        elif shared(name) or (name in PROTOCOL and path == "Cargo.lock"):
            raise ValueError(f"{path}: unpinned {name} in consumer lock")
    if path == "Cargo.lock" and not local_patch:
        raise ValueError("no patched quinn-proto in root lock")
    return dict(sorted(result.items()))


def inventory(repo, revision):
    files = tree(repo, revision)
    required = {"Cargo.toml", "Cargo.lock", FORK, PROTO, f"{PROTO}/Cargo.toml",
                "vendor/tunnel-transport/Cargo.toml"}
    if not required.issubset(files):
        raise ValueError(f"missing committed inputs {sorted(required - files.keys())}")
    reader = RELEASE["RepositoryReader"](repo)
    inputs = reader.committed_files(revision, (path for path in files if path != PROTO))
    fork_ids = re.findall(re.escape(SOURCE) + r"/tree/([0-9a-f]{40})/crates/tunnel-transport",
                          inputs[FORK].decode())
    if len(fork_ids) != 1:
        raise ValueError("expected one immutable historical transport fork base")
    manifests = {p: tomllib.loads(inputs[p].decode()) for p in files if Path(p).name == "Cargo.toml"}
    root_patch = manifests["Cargo.toml"]["patch"]["crates-io"]
    patch = manifests[f"{PROTO}/Cargo.toml"]["package"]
    if root_patch.get("quinn-proto") != {"path": PROTO} or patch["name"] != "quinn-proto":
        raise ValueError("missing local quinn-proto patch")
    for path, manifest in manifests.items():
        for section, specs in tables(manifest):
            for alias, spec in specs.items():
                spec = dependency_spec(spec)
                if spec.get("package", alias) == "quinn-proto":
                    version = spec.get("version", "")
                    if version.strip().startswith("=") and version.strip()[1:].strip() != patch["version"]:
                        raise ValueError(f"{path}: incompatible exact quinn-proto requirement")
    refs = sorted((r for p, d in manifests.items() for r in references(p, d)),
                  key=lambda r: (r["path"], r["table"], r["alias"]))
    inherited = []
    for path, doc in manifests.items():
        # The nearest workspace owns an inherited dependency. Feature additions
        # here must not escape the checks on the underlying Git reference.
        for parent in Path(path).parents:
            root = str(parent / "Cargo.toml")
            workspace = manifests.get(root, {}).get("workspace")
            if workspace is not None:
                break
        else:
            continue
        workspace_deps = workspace.get("dependencies", {})
        for section, specs in tables(doc):
            for alias, dep in specs.items():
                dep = dependency_spec(dep)
                if dep.get("workspace") is not True:
                    continue
                spec = dependency_spec(workspace_deps.get(alias, {}))
                if spec.get("git") in URLS:
                    inherited.append({
                        "path": path, "table": list(section), "alias": alias,
                        "name": spec.get("package", alias), "features": sorted(dep.get("features", [])),
                    })
                elif shared(alias):
                    raise ValueError(f"{path}: unresolved inherited dependency {alias}")
    pins = {r["rev"] for r in refs}
    if len(pins) != 1:
        raise ValueError("expected one active Git revision across all manifests")
    pin = pins.pop()
    names = {r["name"] for r in refs}
    if not (PROTOCOL | {"mesh-cache", "ninep-wire", "mesh-transport"}).issubset(names):
        raise ValueError("missing a required shared crate, wire dependency or HTTP/3 patch")
    if not any(r["path"] == "vendor/tunnel-transport/Cargo.toml"
               and r["name"] == "mesh-transport" for r in refs):
        raise ValueError("vendored transport lost its pinned mesh dependency")
    locks = {}
    for path in sorted(files):
        if Path(path).name != "Cargo.lock":
            continue
        packages = locked_packages(path, tomllib.loads(inputs[path].decode()), pin, patch["version"])
        if packages:
            locks[path] = packages
    if not names.issubset({name for packages in locks.values() for name in packages}):
        raise ValueError("declared references are absent from the resolved locks")
    return {
        "schema": 1, "consumer_commit": revision, "active_pin": pin, "fork_base": fork_ids[0],
        "references": refs, "locks": locks,
        "inherited": sorted(inherited, key=lambda r: (r["path"], r["table"], r["alias"])),
        "local_patch": {"path": PROTO, "version": patch["version"], "tree": files[PROTO]},
    }


def release_inputs(repository, revision):
    """Read only versioned packages, protocol patches and the dev fixture at a single commit."""
    RELEASE["validate_commit"](repository, revision)
    snapshot = RELEASE["source_snapshot"](repository, revision)
    manifests = dict(snapshot["package_manifests"])
    for name in PROTOCOL:
        directory = snapshot["patches"][name]["path"]
        manifests[name] = tomllib.loads(blob(repository, revision, f"{directory}/Cargo.toml"))
    fixture = "mesh-test-support"
    if fixture not in snapshot["root"]["workspace"]["metadata"]["mesh-libraries"]["fixtures"]:
        raise ValueError("missing test-only support fixture")
    manifests[fixture] = tomllib.loads(blob(repository, revision, f"crates/{fixture}/Cargo.toml"))
    if any(document["package"]["name"] != name for name, document in manifests.items()):
        raise ValueError("release contains a misnamed dependency")
    return {
        "revision": revision,
        "versions": {k: v["package"]["version"] for k, v in manifests.items()},
        "features": {k: set(v.get("features", {})) for k, v in manifests.items()},
        "patch": snapshot["patches"]["quinn-proto"],
    }


def check_compatibility(before, release):
    if before["local_patch"] != release["patch"]:
        local = before["local_patch"]
        expected = release["patch"]
        raise ValueError(
            f"quinn-proto patch mismatch: consumer {local['version']} ({local['tree']}), "
            f"release {expected['version']} ({expected['tree']}). "
            "Qualify a compatible consumer patch separately before changing pins."
        )
    for ref in before["references"] + before["inherited"]:
        name = ref["name"]
        if name not in release["versions"]:
            raise ValueError(f"{ref['path']}: {name} is not in the release")
        unsupported = set(ref["features"]) - release["features"][name]
        if unsupported:
            raise ValueError(f"{ref['path']}: {name} unsupported features {sorted(unsupported)}")
        version = release["versions"][name]
        if ref.get("version") not in (None, version, "=" + version):
            raise ValueError(f"{ref['path']}: review {name} version constraint for {version}")


def check_result(before, after, release):
    """Require every input from the old cohort, including all standalone locks."""
    check_compatibility(before, release)
    target = release["revision"]
    if after["active_pin"] != target:
        raise ValueError("consumer is not pinned to the requested release")
    if after["fork_base"] != before["fork_base"] or after["local_patch"] != before["local_patch"]:
        raise ValueError("transport fork base or local patch changed during the update")
    if (after["references"] != [dict(ref, rev=target) for ref in before["references"]]
            or after["inherited"] != before["inherited"]):
        raise ValueError("dependency references changed beyond the active pin")
    check_locks(before, after["locks"], release)


def check_locks(before, checked, release):
    if checked.keys() != before["locks"].keys():
        raise ValueError("the set of affected Cargo locks changed")
    for path, packages in checked.items():
        missing = before["locks"][path].keys() - packages.keys()
        if missing:
            raise ValueError(f"{path}: missing prior resolutions {sorted(missing)}")
        for name, version in packages.items():
            if release["versions"].get(name) != version:
                raise ValueError(f"{path}: {name} version {version} differs from the release")


def changed_manifests(repo, before, release):
    """Emit only pin edits. Cargo owns lock resolution and may have to fetch new dependencies."""
    check_compatibility(before, release)
    old, new = before["active_pin"], release["revision"]
    if old == new:
        check_result(before, before, release)
        return
    pattern = re.compile(r"""(\brev\s*=\s*["'])""" + re.escape(old) + r"""(?=["'])""")
    for path in sorted({ref["path"] for ref in before["references"]}):
        original = blob(repo, before["consumer_commit"], path)
        expected = tomllib.loads(original)
        rows = [ref for ref in before["references"] if ref["path"] == path]
        for ref in rows:
            parent = expected
            for key in ref["table"]:
                parent = parent[key]
            parent[ref["alias"]]["rev"] = new
        updated, edits = pattern.subn(lambda match: match[1] + new, original)
        if edits != len(rows) or tomllib.loads(updated) != expected:
            raise ValueError(f"{path}: cannot unambiguously change only Git revision fields")
        yield path, original, updated


def resolve_locks(directory, locks):
    """Let Cargo refresh the selected locks, then verify every root without allowing writes."""
    for frozen in (False, True):
        for path in sorted(locks):
            manifest = directory / Path(path).with_name("Cargo.toml")
            command = ["cargo", "metadata", "--offline", "--format-version", "1",
                       "--manifest-path", str(manifest)]
            if frozen:
                command.append("--locked")
            result = subprocess.run(
                command, cwd=manifest.parent, capture_output=True, timeout=180,
            )
            if result.returncode:
                mode = "verify" if frozen else "resolve"
                raise ValueError(f"Cargo could not {mode} {path} offline. Check the cache and dependency graph.")
            expected = (directory / path).parent.resolve()
            if Path(json.loads(result.stdout)["workspace_root"]).resolve() != expected:
                raise ValueError(f"{path}: Cargo resolved a different workspace")


def resolved_patch(repo, before, release, edits):
    """Generate a complete patch in an isolated export. Never run Cargo inside the consumer."""
    revision = before["consumer_commit"]
    with tempfile.TemporaryDirectory(prefix="mesh-mount-resolve-") as temp:
        root = Path(temp).resolve()
        archive = git(repo, "archive", "--format=tar", revision)
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:") as contents:
            if not hasattr(tarfile, "data_filter"):
                raise ValueError("resolving lockfiles requires Python with safe tar extraction")
            contents.extractall(root, filter="data")
        diff = []
        for path, original, updated in edits:
            diff.append(file_diff(path, original, updated))
            dst = root / path
            if dst.resolve() != dst or dst.read_bytes().decode() != original:
                raise ValueError(f"{path}: export differs from committed manifest")
            dst.write_bytes(updated.encode())
        resolve_locks(root, before["locks"])
        checked = {}
        for path in before["locks"]:
            dst = root / path
            if not dst.is_file() or dst.is_symlink() or dst.resolve() != dst:
                raise ValueError(f"{path}: expected a regular generated lock")
            original = blob(repo, revision, path)
            final = dst.read_bytes().decode()
            checked[path] = locked_packages(
                path, tomllib.loads(final), release["revision"], before["local_patch"]["version"],
            )
            if not edits and original != final:
                raise ValueError(f"{path}: unexpected lock drift on a no-op")
            diff.append(file_diff(path, original, final))
        check_locks(before, checked, release)
        return "".join(diff)


def file_diff(path, original, updated):
    if not re.fullmatch(r"[a-zA-Z0-9_./-]+", path) or ".." in Path(path).parts or Path(path).is_absolute():
        raise ValueError(f"unsupported Cargo input path {path!r}")
    if not original.endswith("\n") or not updated.endswith("\n"):
        raise ValueError(f"{path}: Cargo input must end in a newline to generate a patch")
    return "".join(difflib.unified_diff(
        original.splitlines(keepends=True), updated.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}",
    ))


def plan(args):
    repo = args.consumer_repository.resolve()
    before = inventory(repo, args.consumer_commit)
    if not args.bundle and not args.candidate:
        if args.rollback or args.check_commit or args.diff or args.resolved_diff:
            raise ValueError("a bundle or candidate is required for the requested operation")
        return before
    if args.rollback and not args.bundle:
        raise ValueError("rollback requires a verified candidate bundle")
    source = args.source_repository.resolve()
    target = args.candidate
    binding = {"mode": "candidate"}
    if args.bundle:
        recovery = runpy.run_path(str(ROOT / "scripts/mesh-release-recovery-plan.py"))
        bundle = recovery["verified_candidate_bundle"](source, args.bundle.resolve())
        candidate, predecessor = bundle["source_commit"], bundle["previous_commit"]
        if before["active_pin"] not in (candidate, predecessor):
            raise ValueError("the consumer pin is outside this bundle's release pair")
        target = predecessor if args.rollback else candidate
        binding = {
            "mode": "rollback" if args.rollback else "upgrade",
            "manifest_sha256": bundle["manifest_sha256"],
            "release": bundle["previous_release" if args.rollback else "release"],
        }
    if not PIN.fullmatch(target):
        raise ValueError("a full release revision is required")
    release = release_inputs(source, target)
    patches = list(changed_manifests(repo, before, release))
    if args.resolved_diff:
        return resolved_patch(repo, before, release, patches)
    if args.diff:
        return "".join(file_diff(*edit) for edit in patches)
    result = {
        **before, **binding,
        "target_pin": target, "manifests_to_change": len(patches),
        "lock_manifests": [str(Path(path).with_name("Cargo.toml")) for path in before["locks"]],
        "status": "update-required" if patches else "unchanged",
    }
    if args.check_commit:
        after = inventory(repo, args.check_commit)
        check_result(before, after, release)
        result.update(status="checked", checked_commit=args.check_commit, checked_locks=after["locks"])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--consumer-repository", type=Path, required=True)
    parser.add_argument("--consumer-commit", required=True, help="full pre-update mount-rs commit")
    parser.add_argument("--source-repository", type=Path, default=ROOT)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--candidate", help="full Agent Uplink commit for pre-release checks")
    mode.add_argument("--bundle", type=Path, help="verified release input and predecessor")
    parser.add_argument("--rollback", action="store_true")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--diff", action="store_true", help="print only a Git patch for the manifests")
    action.add_argument("--resolved-diff", action="store_true",
                        help="include Cargo-resolved locks from an isolated offline export")
    action.add_argument("--check-commit", help="full consumer commit after Cargo resolved the locks")
    args = parser.parse_args()
    try:
        result = plan(args)
    except (ValueError, KeyError, OSError, TypeError, tarfile.TarError, subprocess.SubprocessError) as exc:
        sys.exit(f"mount-rs pin check failed: {exc}")
    if args.diff or args.resolved_diff:
        sys.stdout.write(result)
    else:
        print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
