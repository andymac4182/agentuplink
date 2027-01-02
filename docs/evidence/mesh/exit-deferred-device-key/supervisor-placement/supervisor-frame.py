"""Extract the linked arm64 exit single-session supervisor poll prologues."""
from pathlib import Path
import re
import subprocess
import sys


symbol = re.compile(r" __RNCINvNt\w+_16tunnel_exit_node10supervisor15run_one_session\w+13ConnectOutput\w+$")
for label, binary_arg in zip(("control", "boxed-connect"), sys.argv[1:], strict=True):
    binary = Path(binary_arg).resolve()
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    matches = [line for line in listing.splitlines()
               if "(__TEXT,__text)" in line and symbol.search(line)]
    if len(matches) != 1:
        raise ValueError(f"expected one supervisor poll for {label}, found {len(matches)}")
    address = int(matches[0].split()[0], 16)
    print(label)
    assembly = subprocess.check_output([
        "xcrun", "llvm-objdump", "-d", f"--start-address={address:#x}",
        f"--stop-address={address + 112:#x}", binary
    ], text=True)
    for row in assembly.splitlines():
        if re.match(r"^[0-9a-f]+:", row):
            print(row.rstrip())
