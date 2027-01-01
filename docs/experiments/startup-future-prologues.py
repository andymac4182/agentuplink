"""Record the two startup constructors from checksum-pinned arm64 releases."""
from pathlib import Path
import re
import subprocess
import sys

targets = {
    "tunnel-relay": re.compile(r"12tunnel_relay9main_task$"),
    "tunnel-exit-node": re.compile(r"16tunnel_exit_node11box_command.*10supervisor3run"),
}

for label, directory in zip(("control", "candidate"), sys.argv[1:], strict=True):
    for name, symbol in targets.items():
        binary = Path(directory).resolve() / name
        listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
        lines = [line for line in listing.splitlines()
                 if "(__TEXT,__text)" in line and symbol.search(line)]
        if len(lines) != 1:
            raise SystemExit(f"expected one constructor for {label} {name}, observed {len(lines)}")
        address = int(lines[0].split()[0], 16)
        prologue = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={address + 144:#x}", binary,
        ], text=True)
        print(f"{label} {name}")
        in_symbol = False
        for line in prologue.splitlines():
            if re.match(r"^[0-9a-f]+ <.*>:$", line):
                if in_symbol:
                    break
                in_symbol = True
            elif in_symbol and re.match(r"^[0-9a-f]+:", line):
                print(line.rstrip())
