"""Run Kani on private Redis client methods with the workspace lockfile."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# module -> proof name -> required number of satisfiable coverage properties
PROOFS = {
    "redis-transport": {
        "words": {"transport_reservation": 4, "transport_withdrawals": 2},
        "error": {"transport_lost_reply": 2, "transport_script_code": 2},
        "reply": {
            "transport_reply_budget": 4,
            "transport_reply_cursor": 2,
            "transport_nested_reply": 3,
        },
    },
    "redis-twin": {
        "capacity": {"twin_claim": 7, "twin_batch_refund": 1},
        "cancel": {"twin_hint_bounds": 2, "twin_hint_drain": 2},
        "handoff": {
            "twin_commit": 4,
            "twin_lost_reply": 2,
            "twin_owned_delivery": 1,
            "twin_hint_owner": 2,
        },
        "lane": {"twin_expiry": 4},
        "script": {"twin_script_fallback": 2},
        "wire": {"twin_bulk_prefix": 4},
    },
}
TIMERS = {"twin_timer_retirement": 4}
# Mutate a private copy of the production code, never the oracle.
CONTROLS = {
    ("redis-transport", "words"): (
        "transport_reservation",
        "after & BYTES > self.bytes", "after & BYTES > self.bytes + 1",
        "transport admission differs from component limits",
    ),
    ("redis-twin", "handoff"): (
        "twin_lost_reply",
        "*cell.state.get_mut() & SENT == 0", "*cell.state.get_mut() & SENT != 0",
        "dispatch ambiguity lost",
    ),
    ("redis-twin", "lane"): (
        "twin_expiry", "*reply = None;", "let _ = reply;",
        "expiry did not release exactly one producer",
    ),
}


def stage_target(crate):
    """Reuse the exact lane types and operations with observable resource drops."""
    source = (crate / "src/lane.rs").read_text()
    blocks = []
    for header in ("pub(crate) enum Group {", "pub(crate) enum Target {", "impl Target {"):
        check(source.count(header) == 1, f"Missing or ambiguous Target item: {header}")
        start = source.index(header)
        # The first closing brace at column zero ends this top-level item.
        end = source.index("\n}", start) + 2
        blocks.append(source[start:end])
    (crate / "proof-target.rs").write_text("\n\n".join(blocks))


def stage(work):
    """Copy only the two clients. Preserve workspace membership for --locked."""
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(ROOT / name, work / name)
    for name in ("vendor", ".cargo"):
        (work / name).symlink_to(ROOT / name, target_is_directory=True)
    crates = work / "crates"
    crates.mkdir()
    for src in (ROOT / "crates").iterdir():
        dst = crates / src.name
        if src.name not in PROOFS:
            dst.symlink_to(src, target_is_directory=True)
            continue
        dst.mkdir()
        for name in ("Cargo.toml", "README.md", "tests"):
            (dst / name).symlink_to(src / name)
        shutil.copytree(src / "src", dst / "src")
        if src.name == "redis-twin":
            stage_target(dst)
        proofs = HERE / "kani" / src.name
        if {p.stem for p in proofs.glob("*.rs")} != set(PROOFS[src.name]):
            raise SystemExit(f"Proof inventory mismatch for {src.name}")
        for module in PROOFS[src.name]:
            proof = proofs / f"{module}.rs"
            with (dst / "src" / proof.name).open("a") as source:
                # Ordinary child modules can inspect private state. No
                # conditional compilation or source edits in the checkout.
                path = json.dumps(str(proof), ensure_ascii=False)
                source.write(f'\n#[path = {path}]\nmod proofs;\n')


def check(condition, message):
    if not condition:
        raise SystemExit(message)


def validate(report, expected, negative):
    check(report["schema_version"] == "0.1.0", "Unexpected Kani report format")
    check(report["run_state"] == "COMPLETE" and report["outcome"]["kind"] == "COMPLETED",
          "Incomplete Kani run")
    check(report["tools"]["kani"] == "0.69.0", "Unexpected Kani version")
    check(report["tools"]["cbmc"].startswith("6.11.0 "), "Unexpected CBMC version")
    check(report["tools"]["rustc"] == "1.102.0-beta.1 (0330530c0 2026-12-21)",
          "Unexpected Kani Rust compiler")
    config = report["configuration"]["checks"]
    for name in ("memory_safety", "overflow", "unwinding", "undefined_function", "assertion_reach_checks"):
        check(config[name], f"Missing check: {name}")
    check(not config["prove_safety_only"], "Assertions must be enabled")
    check(not report["configuration"]["cbmc_args"], "Unexpected CBMC overrides")
    harnesses = report["harnesses"]
    check(len(harnesses) == len(expected) and {h["name"] for h in harnesses} == set(expected),
          "Missing, duplicate or unexpected Kani harness")
    for h in harnesses:
        name = h["name"]
        kind = h["outcome"]["kind"]
        check(kind == "COMPLETED", f"{name} did not complete ({kind})")
        if negative:
            check(h["outcome"]["verdict"] == "FAILURE" and any(
                negative in f["description"] and f["status"] == "FAILURE"
                for f in h["failed_properties"]
            ), f"Expected specific counterexample: {negative}")
            print(f"Expected counterexample confirmed in {name}", flush=True)
            continue
        check(h["outcome"]["verdict"] == "SUCCESS" and h["n_failed"] == 0
              and not h["has_refcount_caveat"], f"{name} failed or has incomplete checks")
        check(all(c["status"] in ("SUCCESS", "UNREACHABLE") for c in h["unsupported_constructs"]),
              f"Reachable or undetermined unsupported construct in {name}")
        checks, covers = h["checks"], h["covers"]
        check(checks["total"] == checks["success"] + len(checks["unreachable"])
              and checks["success"] > 0, f"Undetermined checks in {name}")
        check(not any(p.startswith(name + ".") for p in checks["unreachable"]),
              f"Unreachable harness property in {name}")
        check(covers["total"] == len(set(covers["satisfied"])) == expected[name] > 0,
              f"Missing or unreachable coverage in {name}")
        print(f"{name} passed, {covers['total']} covers reached", flush=True)


def run_kani(target, report, args, expected, negative=None, *, env=None):
    check(shutil.disk_usage(target).free > 7 * 2**30, "Need 7 GiB available before checking")
    args.extend([
        "--target-dir", target, "--output-format", "terse", "-Z", "export-json",
        "--export-json", report, "-Z", "unstable-options", "--harness-timeout", "300s",
    ])
    if negative:
        print(f"Checking a deliberate mutation. Expecting: {negative}", flush=True)
    result = subprocess.run(args, cwd=ROOT, check=False, env=env)
    check(report.is_file(), f"Missing Kani report for {report.stem}")
    validate(json.loads(report.read_text()), expected, negative)
    check(result.returncode == int(negative is not None),
          f"Unexpected verifier status for {report.stem}: {result.returncode}")


def verify(driver, target, work, crate, *, mutate=None):
    expected = {
        f"{module}::proofs::{name}": count
        for module, harnesses in PROOFS[crate].items()
        for name, count in harnesses.items()
    }
    report = work / f"{crate}-{mutate or 'positive'}.json"
    args = [driver, "kani", "--manifest-path", work / "Cargo.toml", "-p", crate, "--lib"]
    if mutate is None:
        run_kani(target, report, args, expected)
        return
    name, old, new, negative = CONTROLS[crate, mutate]
    package = work / "crates" / crate
    file = package / "src" / f"{mutate}.rs"
    text = file.read_text()
    check(text.count(old) == 1, "Missing or ambiguous mutation site")
    full = f"{mutate}::proofs::{name}"
    args.extend(["--exact", "--harness", full])
    try:
        file.write_text(text.replace(old, new))
        if mutate == "lane":
            stage_target(package)
        run_kani(target, report, args, {full: expected[full]}, negative)
    finally:
        file.write_text(text)
        if mutate == "lane":
            stage_target(package)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="Directory populated by install.sh")
    parser.add_argument("--negative", action="store_true", help="Also check the client mutations")
    parser.add_argument("--crate", choices=PROOFS, help="Check just this client")
    options = parser.parse_args()
    tools = options.tools.resolve()
    kani = tools / "kani-0.69.0/bin"
    driver = kani / "kani-driver"
    check("CARGO_TARGET_DIR" in os.environ, "Set CARGO_TARGET_DIR to a dedicated build directory")
    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    check(not target.is_relative_to(ROOT), "Use a target outside the checkout")
    target.mkdir(parents=True, exist_ok=True)
    os.environ.update(
        RUSTUP_HOME=str(tools / "rustup"),
        RUSTUP_TOOLCHAIN="beta-2026-12-22",
        KANI_HOME=str(tools),
        PATH=str(kani) + os.pathsep + os.environ["PATH"],
        CARGO_TARGET_DIR=str(target),
        CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", CARGO_INCREMENTAL="0",
    )
    crates = [options.crate] if options.crate else list(PROOFS)
    controls = [(c, m) for c, m in CONTROLS if options.negative and c in crates]
    with tempfile.TemporaryDirectory(prefix="redis-kani-", dir=target) as tmp:
        work = Path(tmp)
        stage(work)
        for crate in crates:
            verify(driver, target, work, crate)
        if "redis-twin" in crates:
            # Compile the actual deadline index against an ordered tick type.
            run_kani(target, work / "timers.json", [driver, HERE / "timers.rs"], TIMERS,
                     env=dict(os.environ, RUSTFLAGS="--edition=2024 --check-cfg=cfg(test)"))
        for crate, module in controls:
            verify(driver, target, work, crate, mutate=module)
    counts = [
        count for crate in crates for module in PROOFS[crate].values()
        for count in module.values()
    ]
    if "redis-twin" in crates:
        counts.extend(TIMERS.values())
    print(f"Kani verified {len(counts)} harnesses, reached {sum(counts)} covers "
          f"and detected {len(controls)} deliberate mutations")


if __name__ == "__main__":
    main()
