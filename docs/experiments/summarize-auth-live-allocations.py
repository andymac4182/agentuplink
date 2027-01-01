"""Attribute existing malloc_history rows to exclusive allocation sites."""
import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess

ROW = re.compile(r"^(\d+) calls? for (\d+) bytes: (.+)$")
FRAME = re.compile(r"^0x[0-9a-f]+ \([^)]+\) (\S+)")
GENERIC = ("std::", "core::", "alloc::", "hashbrown::")
ENDPOINTS = ("relay", "exit")
PHASES = ("ready", "open")


def scan(filename):
    for line in filename.read_text(errors="replace").splitlines():
        row = ROW.fullmatch(line)
        if row is None:
            continue
        frames = tuple(
            match[1] for part in row[3].split(" | ")
            if (match := FRAME.match(part.strip())) is not None
        )
        if not frames or not frames[-1].startswith(("_malloc_zone_", "malloc_zone_")):
            continue
        yield int(row[1]), int(row[2]), frames


def demangle(records):
    unique = sorted({
        symbol for rows in records.values() for _, _, frames in rows
        for symbol in frames if symbol.startswith("_R")
    })
    output = subprocess.run(["c++filt"], text=True, input="\n".join(unique) + "\n",
                            capture_output=True, check=True).stdout.splitlines()
    return dict(zip(unique, output, strict=True))


def owner(frames):
    for frame in reversed(frames[:-1]):
        simple = frame.lstrip("<")
        if simple.startswith(GENERIC):
            continue
        if simple.startswith(("_malloc", "_realloc", "_calloc", "__rustc::", "__rust_alloc")):
            continue
        if "::" in simple:
            if simple.startswith("rustls::msgs::deframer::"):
                disposition = "client" if any("rustls::client" in f for f in frames) else "server"
                return f"rustls::DeframerVecBuffer ({disposition})"
            # Retain the path without generic arguments or return types.
            return re.sub(r"<[^<>]*>", "", simple.split(" at ")[0])[:160]
        if simple.startswith(("jent_", "aws_lc_")):
            return simple
    return "unattributed"


def summarize(directory, limit, *, ready_only):
    snapshots = {(endpoint, phase): list(scan(directory / f"{endpoint}-{phase}.txt"))
                 for endpoint in ENDPOINTS for phase in PHASES}
    symbols = demangle(snapshots)
    for endpoint in ENDPOINTS:
        bytes_by_phase = {}
        calls_by_phase = {}
        for phase in PHASES:
            bytes_by_phase[phase] = Counter()
            calls_by_phase[phase] = Counter()
            for count, allocated, frames in snapshots[endpoint, phase]:
                site = owner([symbols.get(f, f) for f in frames])
                bytes_by_phase[phase][site] += allocated
                calls_by_phase[phase][site] += count
        ready, opened = (bytes_by_phase[phase] for phase in PHASES)
        print(f"{endpoint} allocated bytes {ready.total()} ready, {opened.total()} open")
        if ready_only:
            print("  ready bytes   calls   site")
            for site, amount in ready.most_common(limit):
                print(f"  {amount:11} {calls_by_phase['ready'][site]:7}   {site}")
            continue
        print("  ready bytes  open bytes   change    ready / open calls  site")
        for site, growth in (opened - ready).most_common(limit):
            print(f"  {ready[site]:11} {opened[site]:11} {growth:8} "
                  f"{calls_by_phase['ready'][site]:8} / {calls_by_phase['open'][site]:4}     {site}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--limit", type=int, default=14)
    parser.add_argument("--ready", action="store_true", help="rank allocations before consumers open")
    args = parser.parse_args()
    summarize(args.directory, args.limit, ready_only=args.ready)


if __name__ == "__main__":
    main()
