"""Print requested allocation sizes in the linked local Axum upgrade path."""
from bisect import bisect_right
from pathlib import Path
import subprocess
import sys

for label, directory in zip(("control", "in_place"), sys.argv[1:], strict=True):
    binary = Path(directory).resolve() / "tunnel-relay"
    listing = subprocess.check_output(["/usr/bin/nm", "-nm", binary], text=True)
    symbols = [(int(line.split()[0], 16), line.split()[-1])
               for line in listing.splitlines() if "(__TEXT,__text)" in line]
    addresses = sorted({address for address, _ in symbols})
    local = [(address, symbol) for address, symbol in symbols
             if "10on_upgrade" in symbol and "22echo_stream_with_place0s1_0" in symbol]
    cell = [address for address, symbol in local
            if "3BoxINtNtNtNt" in symbol and "4core4CellNCINvMs_" in symbol
            and "scheduler14current_thread6HandleEEEE" in symbol
            and "drop_glue" in symbol]
    poll = [address for address, symbol in local if symbol.startswith("__RNCINvMs_")]
    if len(cell) != 1 or len(poll) != 1:
        raise SystemExit(f"{label}: expected one boxed cell deallocator and one local poll")
    for component, address, callee in (
        ("task cell", cell[0], "___rust_dealloc>"),
        ("callback", poll[0], "___rust_alloc>"),
    ):
        end = addresses[bisect_right(addresses, address)]
        code = subprocess.check_output([
            "xcrun", "llvm-objdump", "-d",
            f"--start-address={address:#x}", f"--stop-address={end:#x}", binary,
        ], text=True).splitlines()
        calls = [index for index, line in enumerate(code) if callee in line]
        if component == "callback" and label == "control":
            continue
        print(label, component, f"{address:#x}")
        for index in calls:
            print("\n".join(line.rstrip() for line in code[max(0, index - 5):index + 1]))
