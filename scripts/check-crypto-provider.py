"""Reject active Ring dependencies, including optional and target-specific builds."""

from pathlib import Path
import subprocess
import sys


def main() -> int:
    # WebPKI's ring?/alloc can leave Ring in the lockfile without enabling it.
    # Check the resolved graph of each independently locked workspace instead.
    locks = subprocess.check_output(["git", "ls-files", "*Cargo.lock"], text=True)
    failed = False
    for lock in locks.splitlines():
        manifest = Path(lock).with_name("Cargo.toml")
        tree = subprocess.check_output(
            [
                "cargo", "tree", "--locked", "--manifest-path", str(manifest),
                "--workspace", "--all-features", "--target", "all",
                "--prefix", "none", "--format", "{p}",
            ],
            text=True,
        )
        if any(line.startswith("ring v") for line in tree.splitlines()):
            print(f"{manifest} selects Ring. Check AWS-LC features.", file=sys.stderr)
            failed = True
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
