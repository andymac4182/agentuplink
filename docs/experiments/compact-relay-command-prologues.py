"""Print arm64 prologue instructions for the relay's serving command."""
from bisect import bisect_right
from pathlib import Path
import re
import subprocess
import sys

names = {
    "main_task": r"__RNvCs\w+_12tunnel_relay9main_task$",
    "startup_task": r"__RNvCs\w+_12tunnel_relay12startup_task$",
    "run poll": r"__RNCNvCs\w+_12tunnel_relay3run0B\w+_$",
    "administrative poll": r"__RNCNvCs\w+_12tunnel_relay18run_administrative0B\w+_$",
    "serve poll": r"__RNCNvCs\w+_12tunnel_relay5serve0B\w+_$",
    "start_serving poll": r"__RNCNvCs\w+_12tunnel_relay13start_serving0B\w+_$",
}
for label, directory in zip(("control", "candidate"), sys.argv[1:], strict=True):
    binary = Path(directory).resolve() / "tunnel-relay"
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    addresses = sorted({
        int(line.split()[0], 16)
        for line in listing.splitlines()
        if "(__TEXT,__text)" in line
    })
    for function, pattern in names.items():
        symbols = [line for line in listing.splitlines()
                   if "(__TEXT,__text)" in line and re.search(pattern, line)]
        if not symbols and (label, function) in (
            ("control", "administrative poll"), ("candidate", "run poll"),
        ):
            print(label, function, "(no standalone symbol)")
            continue
        if len(symbols) != 1:
            raise SystemExit(f"{label}: {function}: expected one symbol, got {len(symbols)}")
        address = int(symbols[0].split()[0], 16)
        index = bisect_right(addresses, address)
        stop = min(address + 96, addresses[index]) if index < len(addresses) else address + 96
        print(label, function, f"{address:#x}")
        prologue = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={stop:#x}", binary,
        ], text=True)
        print("\n".join(line.rstrip() for line in prologue.splitlines()
                        if re.match(r"^[0-9a-f]+:", line)))
