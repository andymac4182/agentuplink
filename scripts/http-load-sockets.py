"""Compare TLS WebSocket throughput at fixed aggregate credit on loopback."""
import argparse
from collections import defaultdict
from contextlib import ExitStack
import hashlib
import itertools
from pathlib import Path
import random
import re
from statistics import median
import subprocess


SOCKETS = (1, 2, 4, 8)
SINGLE_SOCKET_MODES = ("inline", "shared", "ordered-1", "ordered-2", "ordered-4")
DIRECTIONS = ("upload", "download")
PROGRAM = Path(__file__).resolve().parents[1] / "target/release/examples/ws_capacity"


def cases(*, ordered=False):
    if ordered:
        # Hold the wire and total credit fixed. Only the verifier changes.
        for mode, frames, digest in itertools.product(SINGLE_SOCKET_MODES, (4, 16), (True, False)):
            yield "ordered", (mode, frames, 1, digest)
        return
    # Keep the original comparison separate so existing reports stay comparable.
    for mode, frames in (("inline", 4), ("inline", 16), ("shared", 16), ("per-socket", 16)):
        for digest, n in itertools.product((True, False), SOCKETS):
            name = "transport" if frames == 4 and n <= 4 else "depth"
            yield name if mode == "inline" else "workers", (mode, frames, n, digest)


def require(valid):
    if not valid:
        raise ValueError("incomplete or inconsistent WebSocket measurements")


def parse_case(lines, case):
    """Require one header and both byte-checked transfers at the requested settings."""
    mode, frames, sockets, digest = case
    flag = str(digest).lower()
    header = (f"loopback_only=true mtls=ml-dsa-65+hybrid13 frame_bytes=65536 "
              f"in_flight_bytes={frames * 65536} fingerprint={flag} read_buffer_bytes=65600 "
              f"verification={mode}")
    require(len(lines) == 3 and lines[0] == header)
    results = {}
    for direction, line in zip(DIRECTIONS, lines[1:]):
        match = re.fullmatch(
            f"direction={direction} sockets={sockets} payload_bytes=536870912 frames=8192 "
            rf"elapsed_ms=([0-9]{{1,5}}) payload_mib_per_s=([0-9]{{1,6}}\.[0-9]{{2}}) fingerprint={flag}",
            line,
        )
        require(match)
        elapsed, rate = int(match[1]), float(match[2])
        # The binary truncates milliseconds and rounds MiB/s to two decimals.
        require(0 <= elapsed < 60_000 and 0 < rate < 1_000_000)
        require(elapsed * (rate - 0.005) <= 512_000 <= (elapsed + 1) * (rate + 0.005))
        results[direction] = rate
    return results


def comparison(trials, run, *, ordered=False):
    rng = random.Random(31322 if ordered else 45261)
    observations = defaultdict(list)
    for trial in range(1, trials + 1):
        order = list(cases(ordered=ordered))
        rng.shuffle(order)
        for name, case in order:
            for direction, rate in run(trial, name, case).items():
                observations[(direction,) + case].append(rate)

    counts = (1,) if ordered else SOCKETS
    columns = ["1 socket" if n == 1 else f"{n} sockets" for n in counts]
    lines = [
        "## Ordered verification on one WebSocket" if ordered else "## WebSocket transport on loopback",
        "",
        f"Median MiB/s (range) across {trials} trials of 512 MiB per direction. "
        "The allowance is shared across all sockets. All trials use mTLS and check every byte. "
        "SHA adds the receiver's payload hash. These measurements exclude HTTP and routing.",
        "",
        "| Direction | Verification | Allowance | SHA-256 | " + " | ".join(columns) + " |",
        "| --- | --- | ---: | --- |" + " ---: |" * len(columns),
    ]
    groups = dict.fromkeys((m, f, d) for _, (m, f, _, d) in cases(ordered=ordered))
    for direction in DIRECTIONS:
        for mode, frames, digest in groups:
            row = [direction, mode, f"{frames * 64} KiB", "yes" if digest else "no"]
            for n in counts:
                values = observations[direction, mode, frames, n, digest]
                require(len(values) == trials)
                row.append(f"{median(values):,.0f} ({min(values):,.0f}–{max(values):,.0f})")
            lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines) + "\n"


def measure(directory, trials, *, ordered=False):
    pin = hashlib.sha256(PROGRAM.read_bytes()).hexdigest()
    directory.mkdir(mode=0o700, parents=True, exist_ok=False)
    (directory / "ws.sha256").write_text(pin + "\n")
    with ExitStack() as stack:
        names = dict.fromkeys(name for name, _ in cases(ordered=ordered))
        files = {name: stack.enter_context((directory / f"{name}.txt").open("x")) for name in names}
        current = {}

        def run(trial, name, case):
            if current.get(name) != trial:
                current[name] = trial
                print(f"trial={trial}", file=files[name])
            mode, frames, sockets, digest = case
            command = [str(PROGRAM), "--verification", mode, "--in-flight-frames", str(frames),
                       "--sockets", str(sockets)]
            if digest:
                command.append("--fingerprint")
            output = subprocess.check_output(command, text=True, timeout=135)
            rates = parse_case(output.splitlines(), case)
            print(output, file=files[name], end="", flush=True)
            return rates

        summary = comparison(trials, run, ordered=ordered)
    require(hashlib.sha256(PROGRAM.read_bytes()).hexdigest() == pin)
    (directory / "summary.md").write_text(summary, encoding="utf-8")
    return summary


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True, help="new output directory")
    parser.add_argument("--trials", type=int, choices=(3, 5, 7, 9), default=3)
    parser.add_argument("--ordered", action="store_true",
                        help="compare inline, shared and ordered verification on one data WebSocket")
    args = parser.parse_args()
    print(measure(args.out, args.trials, ordered=args.ordered), end="")
