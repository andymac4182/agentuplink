"""Build locked acceptance binaries and print the selected Cargo artifact path."""

import argparse
import json
import os
from pathlib import Path
import shutil
import sys
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--workspace", action="store_true", help="also build the binaries used by the harness")
    mode.add_argument("--shutdown-client", action="store_true", help="build the M6 rotation test client")
    parser.add_argument("--stage-dir", type=Path, help="snapshot only acceptance executables outside Cargo's target")
    args = parser.parse_args()
    if args.stage_dir is not None and not args.workspace:
        parser.error("--stage-dir requires --workspace")
    if args.shutdown_client:
        binary = "m606-shutdown-client"
        scope = ["-p", "tunnel-exit-node", "--bin", binary, "--features", "test-hooks"]
    else:
        binary = "tunnel-test-harness"
        scope = ["--workspace", "--bins"] if args.workspace else ["-p", binary]
    result = subprocess.run(
        ["cargo", "build", "--locked", *scope, "--message-format=json-render-diagnostics"],
        check=False,
        stdout=subprocess.PIPE,
        text=True,
    )
    if result.returncode:
        return result.returncode

    required = {binary}
    if args.stage_dir is not None:
        required.update(("tunnel-exit-node", "tunnel-deadman", "tunnel-mcp-fixture", "tunnel-acp-fixture"))
    paths = {name: [] for name in required}
    for line in result.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = message.get("target", {})
        if (
            message.get("reason") == "compiler-artifact"
            and target.get("name") in paths
            and "bin" in target.get("kind", [])
            and message.get("profile", {}).get("test") is False
            and isinstance(message.get("executable"), str)
        ):
            paths[target["name"]].append(message["executable"])
    executables = {}
    for name, matches in sorted(paths.items()):
        if len(matches) != 1:
            raise SystemExit(f"expected one {name} executable, found {len(matches)}")
        path, = matches
        if not os.path.isfile(path) or not os.access(path, os.X_OK):
            raise SystemExit(f"{name} is not executable: {path}")
        executables[name] = path
    if args.stage_dir is not None:
        if not args.stage_dir.is_dir() or any(args.stage_dir.iterdir()):
            parser.error("--stage-dir must be an existing empty directory")
        for name, path in executables.items():
            destination = args.stage_dir / Path(path).name
            # Clone just the selected output on APFS. Other filesystems get
            # regular copies, independent of future Cargo writes and cleanup.
            copied = sys.platform == "darwin" and subprocess.run(
                ["/bin/cp", "-c", str(path), str(destination)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode == 0
            if not copied:
                shutil.copy2(path, destination)
            executables[name] = destination
    print(executables[binary])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
