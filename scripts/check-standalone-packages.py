"""Run rustfmt and strict Clippy on the independently locked first-party packages."""

import argparse
from pathlib import Path
import runpy
import subprocess


ROOT = Path(__file__).resolve().parents[1]
package_paths = runpy.run_path(str(ROOT / "scripts" / "rust_packages.py"))["package_paths"]

# Each profile is a separate invocation. In particular, enabling transport
# replaces the Redis Twin adapter in the shared contract test.
PROFILES = {
    "redis-contract-probe": ("upstream", "upstream,transport"),
    "mesh-coordination-model-tests": ("", "redis"),
    "redis-budgets": ("", "peak-allocation"),
    "mesh-cache-budgets": ("", "peak-allocation"),
}


def commands(packages, *, format_only=False):
    if not packages:
        raise SystemExit("Missing standalone Cargo packages")
    unknown = PROFILES.keys() - packages.keys()
    if unknown:
        raise SystemExit(f"Profiles reference missing standalone packages: {sorted(unknown)}")
    for name, manifest in sorted(packages.items()):
        if not manifest.with_name("Cargo.lock").is_file():
            raise SystemExit(f"Missing independent Cargo.lock for {name}")
        yield ["cargo", "fmt", "--manifest-path", str(manifest), "--", "--check"]
    if format_only:
        return
    for name, manifest in sorted(packages.items()):
        for features in PROFILES.get(name, ("",)):
            args = ["cargo", "clippy", "--manifest-path", str(manifest),
                    "--locked", "--all-targets", "--no-deps"]
            if features:
                args.extend(["--features", features])
            yield [*args, "--", "-D", "warnings"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format-only", action="store_true", help="Skip compilation")
    args = parser.parse_args()
    packages = package_paths(ROOT)["standalone"]
    plan = list(commands(packages, format_only=args.format_only))
    for command in plan:
        print(" ".join(command), flush=True)
        subprocess.run(command, cwd=ROOT, check=True)
    print(f"Checked {len(packages)} standalone packages with {len(plan)} commands")


if __name__ == "__main__":
    main()
