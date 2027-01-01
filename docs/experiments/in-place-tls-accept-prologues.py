"""Record the relay connection poll prologue for paired arm64 release builds."""
from pathlib import Path
import re
import subprocess
import sys

match = re.compile(r"__RNCNvNt\S+_16tunnel_transport6server16serve_connection0C\S+$")
for label, directory in zip(("control", "candidate"), sys.argv[1:], strict=True):
    binary = Path(directory).resolve() / "tunnel-relay"
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    symbols = [line for line in listing.splitlines()
               if "(__TEXT,__text)" in line and match.search(line)]
    if not symbols:
        raise SystemExit(f"no relay connection poll symbols found for {label}")
    for match_line in symbols:
        address = int(match_line.split()[0], 16)
        print(label, f"{address:#x}")
        prologue = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={address + 96:#x}", binary,
        ], text=True)
        print("\n".join(line.rstrip() for line in prologue.splitlines()
                        if re.match(r"^[0-9a-f]+:", line)))
