"""Check Transport's two Loom claim models and their optional negative controls."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
CLIENT = ROOT / "crates/redis-transport"
CONTROLS = {
    "one_claim_before_loss_and_reuse": (
        """self.0
            .compare_exchange(
                Dispatch::Waiting as usize,
                decision as usize,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()""",
        """let waiting = self.0.load(Ordering::Acquire) == Dispatch::Waiting as usize;
        if waiting {
            self.0.store(decision as usize, Ordering::Release);
        }
        waiting""",
        "assert_ne!(claimed, withdrawn);",
        "assertion `left != right` failed\n  left: true\n right: true",
    ),
    "cancellation_can_cross_the_mailbox_cut": (
        "!self.0.swap(true, Ordering::AcqRel)",
        "!self.0.swap(true, Ordering::Acquire)",
        'assert!(!waiting, "missed cancelled C");',
        "missed cancelled C",
    ),
}


def run(client, name=None):
    args = ["cargo", "test", "--locked", "--color", "never", "--manifest-path",
            client / "loom/Cargo.toml", "--test", "claims", "--", "--test-threads=1"]
    if name:
        args.extend(["--exact", name])
    return subprocess.run(args, cwd=ROOT, timeout=45, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, check=False)


def positive():
    result = run(CLIENT)
    if result.returncode or any(f"test {name} ... ok\n" not in result.stdout for name in CONTROLS):
        raise SystemExit(f"Missing or failing Loom claim model\n{result.stdout}")
    print("Both Loom claim models passed", flush=True)


def mutation(target, name, before, after, assertion, message):
    with tempfile.TemporaryDirectory(prefix="redis-loom-", dir=target) as temp:
        client = Path(temp)
        for path in ("loom/Cargo.lock", "loom/Cargo.toml", "loom/src/lib.rs",
                     "loom/tests/claims.rs", "src/words.rs"):
            (client / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(CLIENT / path, client / path)
        words = client / "src/words.rs"
        source = words.read_text()
        claims = (client / "loom/tests/claims.rs").read_text()
        if source.count(before) != 1 or claims.count(assertion) != 1:
            raise SystemExit(f"Missing or ambiguous mutation site or assertion for {name}")
        line = claims[:claims.index(assertion)].count("\n") + 1
        words.write_text(source.replace(before, after))
        result = run(client, name)
        expected = [f"test {name} ... FAILED", f"panicked at tests/claims.rs:{line}:",
                    message, "test result: FAILED. 0 passed; 1 failed;"]
        if result.returncode != 101 or not all(s in result.stdout for s in expected):
            raise SystemExit(f"Missing expected counterexample for {name}\n{result.stdout}")
        print(f"Expected Loom counterexample in {name} at claims.rs:{line}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--negative", action="store_true", help="Also require each mutation to fail")
    args = parser.parse_args()
    target = Path(os.environ.get("CARGO_TARGET_DIR", ".")).resolve()
    if "CARGO_TARGET_DIR" not in os.environ or target.is_relative_to(ROOT):
        raise SystemExit("Set CARGO_TARGET_DIR to a dedicated build directory outside the checkout")
    target.mkdir(parents=True, exist_ok=True)
    if shutil.disk_usage(target).free <= 7 * 2**30:
        raise SystemExit("Need 7 GiB available before checking")
    os.environ.update(CARGO_TARGET_DIR=str(target), CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
                      CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_DEV_DEBUG="0")
    positive()
    if args.negative:
        for name, control in CONTROLS.items():
            mutation(target, name, *control)
        # The temporary packages share the dedicated target. Recheck the original.
        positive()


if __name__ == "__main__":
    main()
