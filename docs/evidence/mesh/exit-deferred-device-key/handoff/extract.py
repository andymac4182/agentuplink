"""Extract named application stack prologues from the pinned arm64 exits."""
from pathlib import Path
import re
import subprocess
import sys

targets = {
    "connect command": re.compile(r' __RNvCs\w+_16tunnel_exit_node19run_connect_command$'),
    "connect profile coroutine": re.compile(r' __RNCNvCs\w+_16tunnel_exit_node15connect_profile0\w+$'),
    "supervisor poll": re.compile(r' __RNvXs_\w*.*10supervisor3run.*13ConnectOutput.*6Future4poll'),
    "supervisor future constructor": re.compile(r' __RINvCs\w+_16tunnel_exit_node11box_command.*10supervisor3run.*13ConnectOutput'),
}

for arm, argument in zip(("base", "candidate"), sys.argv[1:], strict=True):
    binary = Path(argument).resolve()
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    for label, symbol in targets.items():
        matches = [line for line in listing.splitlines() if "(__TEXT,__text)" in line and symbol.search(line)]
        if len(matches) != 1:
            raise ValueError(f"expected one {label} for {arm}, found {len(matches)}")
        start = int(matches[0].split()[0], 16)
        assembly = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d", f"--start-address={start:#x}", f"--stop-address={start + 128:#x}", binary
        ], text=True)
        print(f"{arm} {label}")
        for line in assembly.splitlines():
            if re.match(r"^[0-9a-f]+:", line):
                print(line.rstrip())
