"""Identify the boxed M2 session allocation in a pinned arm64 release."""

import argparse
import json
from pathlib import Path
import re
import subprocess

SYMBOL = "16tunnel_exit_core10m2_runtime9handshake20launch_ready_session"
SIZE = re.compile(r"\bmov\s+[wx]0, #(0x[0-9a-f]+|[0-9]+)\b")


def record(binary):
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    symbols = sorted(
        (int(line.split()[0], 16), line.split()[-1])
        for line in listing.splitlines()
        if "(__TEXT,__text)" in line
    )
    [index] = [i for i, (_, name) in enumerate(symbols) if SYMBOL in name]
    start, name = symbols[index]
    end = min(symbols[index + 1][0], start + 4096)
    disassembly = subprocess.check_output(
        ["xcrun", "llvm-objdump", "-d", f"--start-address={start:#x}",
         f"--stop-address={end:#x}", binary],
        text=True,
    )
    lines = disassembly.splitlines()
    matches = []
    for i, line in enumerate(lines):
        if "__rustc12___rust_alloc>" not in line:
            continue
        sizes = [SIZE.search(prior) for prior in lines[max(0, i - 3):i]]
        matches.extend(
            (int(match[1], 0), lines[max(0, i - 3):i + 1])
            for match in sizes if match is not None and int(match[1], 0) >= 4096
        )
    [(size, instructions)] = matches
    return {"symbol": name, "allocation_request_bytes": size, "instructions": instructions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    print(json.dumps(record(args.binary), sort_keys=True))


if __name__ == "__main__":
    main()
