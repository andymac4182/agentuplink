"""Run Lean and Kani proof suites and inventory first-party packages."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REPORTS = runpy.run_path(str(HERE.parent / "kani_reports.py"))
KANI = REPORTS["KANI"]
require = REPORTS["require"]
LEAN = "4.22.0"
LEAN_BASE_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}

# Kani 0.69 emits a pointer-distance assertion for these slice operations
# even when that intrinsic path is dead. Restrict exceptions by crate,
# harness and exact compiler-generated property ID.
BYTE_OFFSET = "kani::rustc_intrinsics::ptr_offset_from::<u8>.assertion.1"
VECTOR_OFFSET = "kani::rustc_intrinsics::ptr_offset_from::<std::vec::Vec<u8>>.assertion.1"
REDIS_ASSERTIONS = {
    "scanner_accepts_bulk": (BYTE_OFFSET,),
    "scanner_accepts_empty_array": (BYTE_OFFSET,),
    "scanner_accepts_integer": (BYTE_OFFSET,),
    "scanner_accepts_null_array": (BYTE_OFFSET,),
    "scanner_accepts_null_bulk": (BYTE_OFFSET,),
    "bounded_scanner_refuses_resp3_top_level_markers": (BYTE_OFFSET,),
    "pubsub_empty_family_consumes_exactly_one_null_acknowledgement": (VECTOR_OFFSET,),
    "pubsub_transition_serializes_acknowledgements_and_rejects_wrong_order": (VECTOR_OFFSET,),
}


def package_manifests(root):
    """Inspect first-party sources without resolving Cargo or visiting build trees."""
    if (root / ".git").exists():
        # Include new local manifests before staging. Vendored upstream packages
        # are dependencies, including those with a root [patch] entry.
        output = subprocess.check_output(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
             "--", "Cargo.toml", "*/Cargo.toml", ":(exclude)vendor/**"],
            cwd=root,
        )
        return {root / os.fsdecode(name) for name in output.split(b"\0") if name}
    # An exported source archive has no index. Ignore generated dependencies
    # here too, and never descend into a managed target link.
    paths = set()
    for directory, children, files in os.walk(root):
        children[:] = [n for n in children
                       if n not in {"target", "node_modules", ".git"}
                       and not (Path(directory) == root and n in {"vendor", "work"})]
        if "Cargo.toml" in files:
            paths.add(Path(directory) / "Cargo.toml")
    return paths


def validate_theorems(suite, theorems):
    require(isinstance(theorems, list) and theorems
            and all(isinstance(name, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", name)
                    for name in theorems)
            and len(theorems) == len(set(theorems)), f"{suite}: invalid theorem list")


def suite_manifest(path):
    for filename in ("Proof.lean", "Proof.rs", "README.md", "suite.toml"):
        require((path / filename).is_file(), f"Missing {path / filename}")
    spec = tomllib.loads((path / "suite.toml").read_text())
    theorems = spec.get("theorems")
    harnesses = spec.get("harnesses")
    validate_theorems(path, theorems)
    require(isinstance(harnesses, dict) and harnesses
            and all(name and type(count) is int and count > 0 for name, count in harnesses.items()),
            f"{path}: declare the expected reachable covers for every harness")
    require(type(spec.get("source_check", False)) is bool, f"{path}: invalid source_check")
    timeout = spec.get("harness_timeout_seconds", 60)
    require(type(timeout) is int and timeout > 0, f"{path}: invalid harness timeout")
    if spec.get("source_check", False):
        require((path / "source.py").is_file(), f"Missing {path / 'source.py'}")
    return spec


def inventory(root=ROOT):
    manifest = tomllib.loads((root / "Cargo.toml").read_text())
    workspace = manifest["workspace"]
    members = {root / "Cargo.toml"} if "package" in manifest else set()
    for pattern in workspace.get("members", []):
        paths = set(root.glob(f"{pattern}/Cargo.toml"))
        require(paths, f"No package manifest for workspace member {pattern}")
        members.update(paths)
    for pattern in workspace.get("exclude", []):
        members.difference_update(root.glob(f"{pattern}/Cargo.toml"))
    groups = {"workspace": {}, "standalone": {}}
    seen = set()
    for path in sorted(package_manifests(root) | members):
        package = tomllib.loads(path.read_text()).get("package")
        if package is None:
            require(path not in members, f"Missing package in {path}")
            continue
        name = package["name"]
        require(name not in seen, f"Duplicate first-party package {name}")
        seen.add(name)
        group = "workspace" if path in members else "standalone"
        groups[group][name] = "pending"

    for group, packages in groups.items():
        directory = root / "formal" / group
        if not directory.is_dir():
            continue
        for suite in sorted(directory.iterdir()):
            if not suite.is_dir() or suite.name == "__pycache__":
                continue
            require(suite.name in packages, f"Unknown {group} crate {suite.name}")
            suite_manifest(suite)
            packages[suite.name] = f"{group} suite"
    catalog = groups["workspace"].get("tunnel-catalog")
    require(catalog in (None, "pending"), "Catalog requires its dedicated suite")
    if (root / "formal/redis/catalog/verify.py").is_file():
        require(catalog == "pending", "Catalog runner has no corresponding workspace member")
        groups["workspace"]["tunnel-catalog"] = "catalog suite"
    return groups


def select_suites(groups, requested, *, show_inventory=False, require_all=False):
    suites = {}
    missing = []
    for group, packages in groups.items():
        for name, status in sorted(packages.items()):
            if show_inventory:
                print(f"{name}: {status}")
            if status == "pending":
                missing.append(name)
            elif status != "catalog suite":
                suites[name] = HERE.parent / group / name
        if show_inventory:
            covered = sum(status != "pending" for status in packages.values())
            print(f"{covered}/{len(packages)} {group} crates have proof suites")
    if require_all:
        require(not missing, "Incomplete proof coverage for " + ", ".join(missing))
    names = requested or list(suites)
    require(names and len(set(names)) == len(names) and all(name in suites for name in names),
            "Select a workspace or standalone suite. The catalog suite has its own runner.")
    return [suites[name] for name in names]


def verify_lean(tool, suite, theorems, *, timeout_multiplier=1):
    validate_theorems(suite, theorems)
    source = (suite / "Proof.lean").read_text()
    audits = "".join(f"\n#print axioms {name}" for name in theorems)
    output = subprocess.run(
        [tool, "-j1", "-DwarningAsError=true", "--stdin"],
        input=source + audits + "\n", capture_output=True, text=True, cwd=suite,
        timeout=60 * timeout_multiplier,
    )
    lines = output.stdout.splitlines()
    require(output.returncode == 0 and len(lines) == len(theorems) and not output.stderr,
            f"{suite.name}: Lean failed\n{output.stdout}{output.stderr}")
    for name, line in zip(theorems, lines, strict=True):
        if line == f"'{name}' does not depend on any axioms":
            continue
        match = re.fullmatch(rf"'{re.escape(name)}' depends on axioms: \[(.+)\]", line)
        require(match and set(match[1].split(", ")) <= LEAN_BASE_AXIOMS,
                f"{suite.name}: invalid axiom report: {line}")
    print(f"{suite.name}: Lean checked {len(theorems)} named theorems", flush=True)


def verify_report(report, expected, *, crate):
    exceptions = REDIS_ASSERTIONS if crate == "redis-transport" else {}
    REPORTS["validate"](report, expected, allowed_assertions=exceptions)


def verify_kani(tools, suite, target, expected, harness_timeout, *, timeout_multiplier=1):
    require(type(harness_timeout) is int and harness_timeout > 0,
            f"{suite.name}: harness timeout must be a positive integer")
    harness_timeout *= timeout_multiplier
    driver = tools / f"kani-{KANI}" / "bin" / "kani-driver"
    env = dict(os.environ, RUSTUP_HOME=str(tools / "rustup"), CARGO_HOME=str(tools / "cargo"),
               RUSTFLAGS="--edition=2024",
               PATH=f"{driver.parent}{os.pathsep}{os.environ['PATH']}")
    report = target / f"{suite.name}.json"
    subprocess.run(
        [driver, "-j", "1", "--target-dir", target, "--output-format", "terse",
         "-Z", "export-json", "--export-json", report, "-Z", "unstable-options",
         "--harness-timeout", f"{harness_timeout}s", suite / "Proof.rs"],
        env=env, check=True, timeout=120 * timeout_multiplier + harness_timeout * len(expected),
    )
    verify_report(json.loads(report.read_text()), expected, crate=suite.name)
    print(f"{suite.name}: Kani verified {len(expected)} harnesses, "
          f"reached {sum(expected.values())} covers", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, help="Directory from the pinned solver installer")
    parser.add_argument("--crate", action="append", help="Run only a named workspace or standalone suite")
    parser.add_argument("--inventory", action="store_true", help="Print suite inventory without running")
    parser.add_argument("--require-all", action="store_true",
                        help="Fail if any first-party crate is missing proof artifacts")
    parser.add_argument("--timeout-multiplier", type=int, default=1, metavar="N",
                        help="Multiply Lean and Kani wall-clock limits on slower hosts")
    args = parser.parse_args()
    if args.timeout_multiplier < 1:
        parser.error("--timeout-multiplier must be a positive integer")

    suites = select_suites(inventory(), args.crate,
                           show_inventory=args.inventory or args.require_all,
                           require_all=args.require_all)
    if args.inventory:
        return
    if not args.tools:
        parser.error("--tools is required to execute the suites")

    tools = args.tools.resolve(strict=True)
    lean = tools / "lean" / "bin" / "lean"
    version = subprocess.check_output([lean, "--version"], text=True, timeout=10)
    require(version.startswith(f"Lean (version {LEAN},"), f"Unexpected Lean version: {version}")
    with tempfile.TemporaryDirectory(prefix="au-proof-") as directory:
        target = Path(directory)
        for suite in suites:
            name = suite.name
            manifest = suite_manifest(suite)
            if manifest.get("source_check", False):
                subprocess.run([sys.executable, "-I", "-B", suite / "source.py"],
                               cwd=suite, check=True, timeout=60)
            print(f"{name}: checking Lean and Kani (wall-clock limits ×{args.timeout_multiplier})",
                  flush=True)
            verify_lean(lean, suite, manifest["theorems"],
                        timeout_multiplier=args.timeout_multiplier)
            verify_kani(tools, suite, target, manifest["harnesses"],
                        manifest.get("harness_timeout_seconds", 60),
                        timeout_multiplier=args.timeout_multiplier)


if __name__ == "__main__":
    main()
