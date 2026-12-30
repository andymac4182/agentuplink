"""Build locked acceptance binaries and print the selected Cargo artifact path."""

import argparse
import json
import os
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--workspace", action="store_true", help="also build the binaries used by the harness")
    mode.add_argument("--shutdown-client", action="store_true", help="build the M6 rotation test client")
    args = parser.parse_args()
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

    paths = []
    for line in result.stdout.splitlines():
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            continue
        target = message.get("target", {})
        if (
            message.get("reason") == "compiler-artifact"
            and target.get("name") == binary
            and "bin" in target.get("kind", [])
            and message.get("profile", {}).get("test") is False
            and isinstance(message.get("executable"), str)
        ):
            paths.append(message["executable"])
    if len(paths) != 1:
        raise SystemExit(f"expected one {binary} executable, found {len(paths)}")
    if not os.path.isfile(paths[0]) or not os.access(paths[0], os.X_OK):
        raise SystemExit(f"{binary} is not executable: {paths[0]}")
    print(paths[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
