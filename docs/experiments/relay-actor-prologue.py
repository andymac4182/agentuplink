"""Read the relay actor constructor's ARM64 prologue from a pinned release."""
from pathlib import Path
import re
import subprocess
import sys

for path in sys.argv[1:]:
    binary = Path(path).resolve()
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    matches = [
        line for line in listing.splitlines()
        if "(__TEXT,__text)" in line and line.endswith("21spawn_with_node_fence")
    ]
    print(binary.name)
    for line in matches:
        address = int(line.split()[0], 16)
        prologue = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={address + 100:#x}", binary,
        ], text=True)
        for instruction in prologue.splitlines():
            if re.match(r"^[0-9a-f]+:", instruction):
                print(instruction.rstrip())
    if len(matches) != 1:
        raise SystemExit(f"expected one constructor, found {len(matches)}")
