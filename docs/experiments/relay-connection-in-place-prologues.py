"""Print release prologues above a relay connection's first HTTP poll."""
from bisect import bisect_right
from pathlib import Path
import re
import subprocess
import sys

patterns = {
    "listener": r"^__RNCNvNt\w+_16tunnel_transport6server36serve_with_listener_options_and_mode0\w+$",
    "with_standing": r"^__RNCNvNt\w+_16tunnel_transport6server19serve_with_standing0\w+$",
    "connection": r"^__RNCNvNt\w+_16tunnel_transport6server16serve_connection0\w+$",
}
for label, directory in zip(("control", "in_place"), sys.argv[1:], strict=True):
    binary = Path(directory).resolve() / "tunnel-relay"
    symbols = [
        (int(line.split()[0], 16), line.split()[-1])
        for line in subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True).splitlines()
        if "(__TEXT,__text)" in line
    ]
    addresses = sorted({address for address, _ in symbols})
    for name, pattern in patterns.items():
        matches = [(address, symbol) for address, symbol in symbols if re.search(pattern, symbol)]
        if not matches:
            print(label, name, "(no standalone symbol)")
            continue
        for address, symbol in matches:
            index = bisect_right(addresses, address)
            stop = min(address + 96, addresses[index]) if index < len(addresses) else address + 96
            print(label, name, f"{address:#x}", symbol)
            code = subprocess.check_output([
                "xcrun", "llvm-objdump", "-d",
                f"--start-address={address:#x}", f"--stop-address={stop:#x}", binary,
            ], text=True)
            print("\n".join(line.rstrip() for line in code.splitlines()
                            if re.match(r"^[0-9a-f]+:", line)))
