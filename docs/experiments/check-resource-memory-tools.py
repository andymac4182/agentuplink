"""Check the standard Mac memory tools on one disposable child."""

import argparse
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--without-corpse", action="store_true",
                        help="diagnose live inspection separately from the standard probe")
    args = parser.parse_args()
    if sys.platform != "darwin":
        parser.error("requires macOS")
    commands = (
        ("/usr/bin/vmmap", "-wide", "-pages", "-forkCorpse"),
        ("/usr/bin/heap", "-s", "--noContent", "--forkCorpse"),
    )
    healthy = True
    with subprocess.Popen(["/bin/sleep", "25"], stdout=subprocess.DEVNULL) as target:
        try:
            for command in commands:
                if args.without_corpse:
                    command = command[:-1]
                try:
                    result = subprocess.run(
                        [*command, str(target.pid)], capture_output=True, timeout=6, check=False,
                    )
                except subprocess.TimeoutExpired:
                    healthy = False
                    print(f"{command[0]} timed out after six seconds")
                else:
                    healthy &= result.returncode == 0 and bool(result.stdout.strip())
                    print(f"{command[0]} exit {result.returncode}, {len(result.stdout)} output bytes")
        finally:
            target.terminate()
    return 0 if healthy else 1


if __name__ == "__main__":
    sys.exit(main())
