"""Test the standard memory tools against the pinned native allocation fixture."""

from pathlib import Path
import select
import subprocess
import sys

binary = Path(sys.argv[1]).resolve()
commands = (
    ("/usr/bin/vmmap", "-wide", "-pages", "-forkCorpse"),
    ("/usr/bin/heap", "-s", "--noContent", "--forkCorpse"),
)


def ready(process):
    if not select.select([process.stdout], [], [], 3)[0] or process.stdout.read(1) != b"R":
        raise RuntimeError("allocation fixture did not reach its expected phase")


with subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0) as target:
    try:
        ready(target)
        target.stdin.write(b"a")
        ready(target)
        for command in commands:
            try:
                result = subprocess.run(
                    [*command, str(target.pid)], capture_output=True, timeout=6, check=False
                )
            except subprocess.TimeoutExpired:
                print(f"{command[0]} timed out on the native 2 MiB allocation fixture")
            else:
                print(
                    f"{command[0]} exit {result.returncode} on the native 2 MiB allocation fixture, "
                    f"{len(result.stdout)} output bytes"
                )
        target.stdin.write(b"f")
        ready(target)
        target.stdin.close()
        if target.wait(timeout=3):
            raise RuntimeError("allocation fixture did not exit successfully")
    finally:
        if target.poll() is None:
            target.terminate()
