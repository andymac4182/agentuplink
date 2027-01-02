"""Extract selected Rust function prologues from pinned arm64 Mach-O releases."""

import argparse
from pathlib import Path
import re
import subprocess


def prologue(binary, pattern):
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    addresses = [
        int(line.split()[0], 16)
        for line in listing.splitlines()
        if "(__TEXT,__text)" in line and pattern.search(line.split()[-1])
    ]
    if len(addresses) != 1:
        raise ValueError(f"{binary.name} has {len(addresses)} matching symbols")
    address = addresses[0]
    disassembly = subprocess.check_output(
        ["xcrun", "llvm-objdump", "-d", f"--start-address={address:#x}",
         f"--stop-address={address + 64:#x}", binary],
        text=True,
    )
    return [line for line in disassembly.splitlines() if re.match(r"^[0-9a-f]+:", line)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("symbol_expression")
    args = parser.parse_args()
    pattern = re.compile(args.symbol_expression)
    for label, binary in (("control", args.control), ("candidate", args.candidate)):
        print(label)
        print(*prologue(binary, pattern), sep="\n")


if __name__ == "__main__":
    main()
