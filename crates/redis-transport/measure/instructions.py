"""Processor instructions for each command, beside today's client.

Valgrind counts them, so the figures repeat on one build.  Each is the
difference between a long and a short run, which leaves the start out.
"""

import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CASES = {0: "GET 256 B", 1: "script, 3 x 256 B", 2: "32 pairs of integers", 5: "MGET 128 x 256 B", 9: "SET 4 KiB", 10: "64 x GET 256 B in one request"}
CLIENTS = ["ours", "twin", "today", "plain"]
CALLERS = [1, 8, 64, 256, 512]


def instructions(program: Path, *arguments: object) -> int:
    run = subprocess.run(
        ["valgrind", "--tool=cachegrind", "--cache-sim=no", "--cachegrind-out-file=/dev/null", str(program), *map(str, arguments)],
        capture_output=True,
        text=True,
        check=True,
    )
    return int(re.search(r"I\s+refs:\s+([\d,]+)", run.stderr).group(1).replace(",", ""))


def each(program: Path, client: str, case: int, callers: int) -> float:
    short, long = max(1024 // callers, 8), max(3072 // callers, 24)
    counts = [instructions(program, client, case, callers, rounds) for rounds in (short, long)]
    return (counts[1] - counts[0]) / ((long - short) * callers)


def main() -> None:
    program = Path(sys.argv[1]).resolve()
    # `instructions.py <program> [clients] [cases]`, each a list with commas.
    clients = sys.argv[2].split(",") if len(sys.argv) > 2 else CLIENTS
    cases = [int(case) for case in sys.argv[3].split(",")] if len(sys.argv) > 3 else list(CASES)
    work = [(client, case, callers) for case in cases for callers in CALLERS for client in clients]
    with ThreadPoolExecutor(4) as pool:
        found = dict(zip(work, pool.map(lambda one: each(program, *one), work)))
    print("| Case | Callers | " + " | ".join(clients) + " |\n|---|---:|" + "---:|" * len(clients))
    for case in cases:
        for callers in CALLERS:
            row = " | ".join(f"{found[client, case, callers]:,.0f}" for client in clients)
            print(f"| {CASES[case]} | {callers} | {row} |")


if __name__ == "__main__":
    main()
