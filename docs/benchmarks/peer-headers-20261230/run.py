"""Reproduce the HTTP/3 probe with a locked Cargo artifact stream, or check its CSV files."""

import argparse
import csv
import io
import json
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REVISIONS = {
    "previous": "795c86c7c608c7324b384bf28cf7801d9e22f964",
    "candidate": "a42780c258e46b39c43e1e382b65daf9b4b5cc20",
}
CASES = ("post", "get", "status", "response", "eight", "large")


def measure(folder, candidate):
    if not re.fullmatch("[0-9a-f]{40}", candidate):
        raise ValueError("expected the complete candidate commit ID")
    libs, flags = {}, set()
    for item in map(json.loads, sys.stdin):
        if item["reason"] == "compiler-artifact":
            for path in map(Path, item["filenames"]):
                if path.suffix in (".rlib", ".dylib", ".so") and path.is_file():
                    flags.add(f"-Ldependency={path.parent}")
                    if path.suffix == ".rlib":
                        libs[item["target"]["name"]] = path
        flags.update(f"-L{link}" for link in item.get("linked_paths", []))
    compiler = ["rustc", "-C", "opt-level=3", *sorted(flags)]
    deps = ("bytes", "fastrand", "futures_util", "http", "pin_project_lite", "tokio", "tracing")
    externs = [f"--extern={dep}={libs[dep]}" for dep in deps]
    # A reused directory could mix new counts with a previous timing repeat.
    folder.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as tmp:
        variants = []
        for name, revision in {**REVISIONS, "candidate": candidate}.items():
            data = subprocess.check_output(
                ["git", "archive", revision, "vendor/h3/src"], cwd=ROOT
            )
            source = Path(tmp) / name
            with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                archive.extractall(source, filter="data")
            lib = Path(tmp) / f"lib{name}.rlib"
            subprocess.run([
                *compiler, "--edition=2021", f"--crate-name={name}", "--crate-type=rlib",
                "--cfg", 'feature="i-implement-a-third-party-backend-and-opt-into-breaking-changes"',
                *externs, source / "vendor/h3/src/lib.rs", "-o", lib,
            ], check=True)
            variants.append(f"--extern={name}={lib}")
        for mode, extra in (("counted", ["--cfg", "count_allocations"]), ("plain", [])):
            exe = Path(tmp) / mode
            subprocess.run([
                *compiler, "--edition=2024", *extra, *variants, HERE / "measure.rs", "-o", exe,
            ], check=True)
            (folder / f"{mode}.csv").write_bytes(subprocess.check_output([exe]))


def report(folder, timing="plain.csv"):
    with (folder / "counted.csv").open() as f:
        counts = list(csv.DictReader(f))
    with (folder / timing).open() as f:
        times = list(csv.DictReader(f))
    print(timing)
    if len(times) != 64 * len(CASES) or [r["case"] for r in counts] != list(CASES):
        raise ValueError("missing, duplicate or unexpected cases")
    for index, row in enumerate(counts):
        case = row["case"]
        values = [int(row[f"{v}_{metric}"]) for v in REVISIONS for metric in ("allocations", "bytes")]
        if min(values) <= 0:
            raise ValueError("invalid allocation sample")
        deltas = []
        for pair, sample in enumerate(times[index * 64:(index + 1) * 64]):
            first = ("previous", "candidate")[pair % 2]
            if (sample["case"], int(sample["pair"]), sample["first"], int(sample["iterations"])) != (
                case, pair, first, 4000
            ):
                raise ValueError("unexpected measurement order or workload")
            a, b = (int(sample[f"{v}_ns_total"]) for v in REVISIONS)
            if min(a, b) <= 0:
                raise ValueError("invalid elapsed time")
            deltas.append(100 * (b / a - 1))
        calls, size, new_calls, new_size = values
        print(f"{case:8} {calls:2}/{size:4} -> {new_calls:2}/{new_size:4}   "
              f"{statistics.median(deltas):+.2f}%   {sum(d < 0 for d in deltas)}/64 faster")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--measure", type=Path, metavar="DIR",
                        help="write a new directory using Cargo JSON on stdin")
    parser.add_argument("--candidate", help="compare a different 40-digit commit against the same control")
    parser.add_argument("folder", nargs="?", type=Path, default=HERE, help="check existing results")
    args = parser.parse_args()
    if args.candidate is not None and not args.measure:
        parser.error("--candidate needs --measure")
    if args.measure:
        measure(args.measure, REVISIONS["candidate"] if args.candidate is None else args.candidate)
    report(args.measure or args.folder)
    if not args.measure and (args.folder / "repeat.csv").exists():
        report(args.folder, "repeat.csv")
