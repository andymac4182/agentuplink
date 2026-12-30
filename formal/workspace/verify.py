"""Run Lean and Kani proof suites and inventory workspace coverage."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KANI = "0.69.0"
LEAN = "4.22.0"
LEAN_BASE_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}
REQUIRED_CHECKS = (
    "memory_safety",
    "overflow",
    "unwinding",
    "undefined_function",
    "assertion_reach_checks",
)


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def inventory():
    manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
    crates = {}
    for member in manifest["workspace"]["members"]:
        paths = sorted(ROOT.glob(f"{member}/Cargo.toml"))
        require(paths, f"No package manifest for workspace member {member}")
        for path in paths:
            name = tomllib.loads(path.read_text())["package"]["name"]
            require(name not in crates, f"Duplicate workspace crate {name}")
            crates[name] = "pending"
    suites = sorted(path for path in HERE.iterdir() if path.is_dir())
    for path in suites:
        require(path.name in crates, f"Unknown workspace crate {path.name}")
        for file in ("Proof.lean", "Proof.rs", "README.md", "suite.toml"):
            require((path / file).is_file(), f"Missing {path / file}")
        crates[path.name] = "workspace suite"
    catalog = HERE.parent / "redis" / "catalog" / "verify.py"
    if catalog.is_file():
        require(crates["tunnel-catalog"] == "pending", "Duplicate catalog suites")
        crates["tunnel-catalog"] = "catalog suite"
    return crates


def verify_lean(tool, suite, theorems, *, timeout_multiplier=1):
    require(theorems and len(set(theorems)) == len(theorems), f"{suite}: invalid theorem list")
    require(all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.]*", name) for name in theorems),
            f"{suite}: invalid theorem name")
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


def verify_report(report, expected):
    require(report["schema_version"] == "0.1.0", "Unexpected Kani report format")
    require(report["run_state"] == "COMPLETE" and report["outcome"]["kind"] == "COMPLETED",
            "Incomplete Kani run")
    require(report["tools"]["kani"] == KANI
            and report["tools"]["cbmc"].startswith("6.11.0 ")
            and report["tools"]["rustc"] == "1.102.0-beta.1 (0330530c0 2026-12-21)",
            "Unexpected Kani tool versions")
    config = report["configuration"]
    require(all(config["checks"][name] for name in REQUIRED_CHECKS)
            and not config["checks"]["prove_safety_only"] and not config["cbmc_args"],
            "Unexpected Kani checks")
    harnesses = report["harnesses"]
    require(expected and len(harnesses) == len(expected)
            and {h["name"] for h in harnesses} == set(expected), "Unexpected Kani harness inventory")
    for harness in harnesses:
        name = harness["name"]
        require(harness["outcome"] == {"kind": "COMPLETED", "verdict": "SUCCESS"}
                and harness["n_failed"] == 0 and not harness["has_refcount_caveat"],
                f"{name}: Kani did not verify all checks")
        require(all(entry["status"] in ("SUCCESS", "UNREACHABLE")
                    for entry in harness["unsupported_constructs"]),
                f"{name}: reachable or undetermined unsupported construct")
        checks, covers = harness["checks"], harness["covers"]
        require(checks["total"] == checks["success"] + len(checks["unreachable"])
                and checks["success"] > 0
                and not any(check.startswith(f"{name}.") for check in checks["unreachable"]),
                f"{name}: unreachable harness assertion or incomplete check")
        require(covers["total"] == len(set(covers["satisfied"])) == expected[name] > 0,
                f"{name}: missing or unreachable cover")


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
    verify_report(json.loads(report.read_text()), expected)
    print(f"{suite.name}: Kani verified {len(expected)} harnesses, "
          f"reached {sum(expected.values())} covers", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tools", type=Path, help="Directory from the pinned solver installer")
    parser.add_argument("--crate", action="append", help="Run only a named workspace suite")
    parser.add_argument("--inventory", action="store_true", help="Print suite inventory without running")
    parser.add_argument("--require-all", action="store_true",
                        help="Fail if any workspace crate is missing proof artifacts")
    parser.add_argument("--timeout-multiplier", type=int, default=1, metavar="N",
                        help="Multiply Lean and Kani wall-clock limits on slower hosts")
    args = parser.parse_args()
    if args.timeout_multiplier < 1:
        parser.error("--timeout-multiplier must be a positive integer")

    crates = inventory()
    if args.inventory or args.require_all:
        for name, status in sorted(crates.items()):
            print(f"{name}: {status}")
        covered = sum(status != "pending" for status in crates.values())
        print(f"{covered}/{len(crates)} workspace crates have proof suites")
    if args.require_all:
        require("pending" not in crates.values(), "Workspace proof coverage is incomplete")
    if args.inventory:
        return
    if not args.tools:
        parser.error("--tools is required to execute the suites")

    names = args.crate or [name for name, status in sorted(crates.items())
                           if status == "workspace suite"]
    require(names and len(set(names)) == len(names)
            and all(crates.get(name) == "workspace suite" for name in names),
            "Select a crate with a workspace suite. The catalog suite has its own runner.")
    tools = args.tools.resolve(strict=True)
    lean = tools / "lean" / "bin" / "lean"
    version = subprocess.check_output([lean, "--version"], text=True, timeout=10)
    require(version.startswith(f"Lean (version {LEAN},"), f"Unexpected Lean version: {version}")
    with tempfile.TemporaryDirectory(prefix="au-proof-") as directory:
        target = Path(directory)
        for name in names:
            suite = HERE / name
            manifest = tomllib.loads((suite / "suite.toml").read_text())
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
