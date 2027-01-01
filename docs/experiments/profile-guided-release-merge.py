"""Merge profiles from the exact relay and exit processes used for training."""

import argparse
import json
from pathlib import Path
import subprocess


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("llvm_profdata", type=Path)
parser.add_argument("raw", type=Path)
parser.add_argument("receipt", type=Path)
parser.add_argument("output", type=Path)
options = parser.parse_args()
receipts = [json.loads(line) for line in options.receipt.read_text().splitlines()]
expected = [(8, 32768, 384), (16, 4096, 768), (24, 2048, 512), (48, 8192, 256)]
actual = [(row["streams"], row["size"], row["rounds"]) for row in receipts]
if actual != expected or any(row["verified"] != row["streams"] * row["rounds"] for row in receipts):
    raise SystemExit("incomplete training receipt")
if any(set(row["profiles"]) != {"relay", "exit"} for row in receipts):
    raise SystemExit("missing endpoint profile")
files = [options.raw / name for row in receipts for name in row["profiles"].values()]
if len(set(files)) != 2 * len(expected) or any(path.stat().st_size == 0 for path in files):
    raise SystemExit("incomplete execution profiles")
subprocess.run([options.llvm_profdata, "merge", "-o", options.output, *files], check=True)
subprocess.run([options.llvm_profdata, "show", options.output], check=True)
