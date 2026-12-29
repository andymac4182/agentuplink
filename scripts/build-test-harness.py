"""Build locked acceptance binaries and print the harness's Cargo artifact path."""

import argparse
import json
import os
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workspace", action="store_true", help="also build the binaries used by the harness")
    args = parser.parse_args()
    scope = ["--workspace", "--bins"] if args.workspace else ["-p", "tunnel-test-harness"]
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
            and target.get("name") == "tunnel-test-harness"
            and "bin" in target.get("kind", [])
            and message.get("profile", {}).get("test") is False
            and isinstance(message.get("executable"), str)
        ):
            paths.append(message["executable"])
    if len(paths) != 1:
        raise SystemExit(f"expected one tunnel-test-harness executable, found {len(paths)}")
    if not os.path.isfile(paths[0]) or not os.access(paths[0], os.X_OK):
        raise SystemExit(f"harness is not executable: {paths[0]}")
    print(paths[0])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
