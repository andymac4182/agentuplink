#!/usr/bin/env python3
"""Compare direct WebSocket and MASQUE transports on isolated local HTTP stacks."""

import argparse
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("transport_reports", HERE / "http-load-transports.py")
reports = module_from_spec(spec)
spec.loader.exec_module(reports)

BINARIES = ("tunnel-relay", "tunnel-exit-node")

BUSY = ("--http-open-profile", "small-256", "--warmup", "64")
DISTANT = (*BUSY, "--generator-workers", "4", "--seconds", "30", "--tunnel-rtt-ms", "200",
           "--min-exit-rps", "1000", "--min-early-percent", "99")
CASES = {
    "loopback": (*BUSY, "--generator-workers", "3", "--profiles", "small", "--steps", "32",
                 "--seconds", "20", "--rate", "10000"),
    "distant": (*DISTANT, "--profiles", "small", "--steps", "232", "--rate", "1120"),
    "post": (*DISTANT, "--profiles", "medium", "--steps", "240", "--rate", "1100"),
    "bulk": ("--http-window-kib", "1024", "--http-window-large-pool", "--http-open-reservations",
             "--profiles", "medium,upload,download", "--steps", "16", "--tunnel-rtt-ms", "200",
             "--warmup", "8", "--seconds", "12", "--rate", "1200"),
}


def trials(directory, name, rounds):
    """Place each transport in each position once across three rounds."""
    modes = reports.TRANSPORTS
    for trial in range(rounds):
        offset = (trial + list(CASES).index(name)) % len(modes)
        for mode in modes[offset:] + modes[:offset]:
            yield directory / f"{name}-{trial + 1}-{mode}", mode


def fixture_manifest(binaries):
    """Fingerprint only the fixed build and test inputs, never generated configuration."""
    drivers = reports.REQUIRED_SCRIPTS | {reports.UDP_HELPER, "http-load-matrix.py", "http-load-transports.py"}
    sources = {f"scripts/{name}": HERE / name for name in drivers}
    for name in ("local_demo.py", "prepare.py", "status.py"):
        sources[f"deploy/aws/{name}"] = HERE.parent / "deploy/aws" / name
    for name in BINARIES:
        sources[f"bin/{name}"] = binaries / name
    lines = []
    for name, source in sorted(sources.items()):
        with source.open("rb") as handle:
            lines.append(f"{hashlib.file_digest(handle, 'sha256').hexdigest()}  {name}\n")
    return "".join(lines)


def measure(directory, binaries, rounds):
    directory.mkdir(parents=True, mode=0o700, exist_ok=False)
    inputs = fixture_manifest(binaries)
    (directory / "fixture.sha256").write_text(inputs, encoding="ascii")
    status = 0
    for name, settings in CASES.items():
        paths = []
        for path, mode in trials(directory, name, rounds):
            # Never accept an endpoint, bundle, fallback or workload override.
            command = [sys.executable, "-I", "-B", str(HERE / "http-load.py"), "local",
                       "--bin-dir", str(binaries), "--out", str(path),
                       "--connection", "h2", "--path-timing", "--selector", "a",
                       "--tunnel-transport", mode, *settings]
            result = subprocess.run(command, check=False)
            if result.returncode not in (0, 1):
                # Setup, interruption or a missing artifact. Do not burn
                # through the remaining trials on a broken fixture.
                return 2
            status = max(status, result.returncode)
            if fixture_manifest(binaries) != inputs:
                print("Build or fixture changed during the comparison. Start a new matrix.", file=sys.stderr)
                return 2
            paths.append(path / "report.json")
        try:
            table = reports.compare(paths)
        except (OSError, ValueError, TypeError, KeyError, IndexError, OverflowError, RecursionError):
            status = 2
            table = f"**{name}** failed the comparison checks. Inspect the individual reports."
        # Preserve completed comparisons even if the next workload fails.
        with (directory / "comparison.md").open("a", encoding="utf-8") as output:
            output.write(table + "\n\n")
    return status


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="new directory for reports and comparison.md")
    parser.add_argument("--bin-dir", type=Path, default=HERE.parent / "target/release")
    parser.add_argument("--rounds", type=int, choices=(1, 3), default=1)
    args = parser.parse_args(argv)
    if not all((args.bin_dir / name).is_file() for name in BINARIES):
        parser.error("Build the release relay and exit node with tunnel-exit-node/masque first.")
    try:
        return measure(args.directory, args.bin_dir.resolve(), args.rounds)
    except FileExistsError:
        parser.error("Choose a new output directory.")
    except (OSError, KeyboardInterrupt):
        print("Transport matrix stopped before completion.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
