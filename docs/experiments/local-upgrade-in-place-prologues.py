"""Extract the relay's local and remote Axum echo upgrade task prologues."""
from bisect import bisect_right
from pathlib import Path
import re
import subprocess
import sys

for label, directory in zip(("control", "in_place"), sys.argv[1:], strict=True):
    binary = Path(directory).resolve() / "tunnel-relay"
    symbols = [
        (int(line.split()[0], 16), line.split()[-1])
        for line in subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True).splitlines()
        if "(__TEXT,__text)" in line
    ]
    addresses = sorted({address for address, _ in symbols})
    upgrades = [
        (address, symbol)
        for address, symbol in symbols
        if symbol.startswith("__RNCINvMs_")
        and "16WebSocketUpgrade10on_upgrade" in symbol
        and "22echo_stream_with_place" in symbol
    ]
    if len(upgrades) != 2:
        raise SystemExit(f"{label}: expected two Axum upgrade task poll symbols, got {len(upgrades)}")
    for address, symbol in upgrades:
        index = bisect_right(addresses, address)
        stop = min(address + 96, addresses[index]) if index < len(addresses) else address + 96
        print(label, f"{address:#x}", symbol)
        code = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={stop:#x}", binary,
        ], text=True)
        print("\n".join(line.rstrip() for line in code.splitlines()
                        if re.match(r"^[0-9a-f]+:", line)))
