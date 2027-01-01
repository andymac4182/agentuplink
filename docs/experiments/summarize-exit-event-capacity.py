"""Compare the three paired readiness limits over the two fixed workloads."""
import argparse
import csv
from collections import Counter
from itertools import permutations, product
from pathlib import Path
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("samples", type=Path)
parser.add_argument("--composition", action="store_true")
parser.add_argument("--factorial", action="store_true")
parser.add_argument("--fixed-profile", action="store_true")
args = parser.parse_args()
if (args.factorial or args.fixed_profile) and not args.composition:
    parser.error("--factorial and --fixed-profile require --composition")
with args.samples.open() as source:
    rows = list(csv.DictReader(source))
arms = ("default", "split", "flat")
settings = {
    "default": ("default", "same"),
    "split": ("64", "8"),
    "flat": ("64", "same"),
}
if args.fixed_profile:
    settings["default"] = settings["split"]
sizes = {"32": 16384, "64": 1024}
orders = tuple(permutations(arms))
if args.composition:
    arms = arms[:2]
    orders = (arms, arms[::-1], arms, arms[::-1])
    if args.factorial:
        orders = (arms, arms[::-1], arms[::-1], arms, arms, arms[::-1], arms[::-1], arms)
blocks = tuple(map(str, range(1, len(orders) + 1)))
expected = Counter(product(arms, sizes, blocks))
actual = Counter((r["build"], r["streams"], r["block"]) for r in rows)
if expected != actual:
    raise RuntimeError("incomplete comparison")
for block, ordering in zip(blocks, orders, strict=True):
    for n in sizes:
        observed = tuple(r["build"] for r in rows if r["block"] == block and r["streams"] == n)
        if observed != ordering:
            raise RuntimeError(f"wrong arm order in block {block}")

if args.factorial:
    forward = tuple(reversed(tuple(sizes)))
    case_orders = (forward, forward[::-1], forward, forward[::-1])
    for block, expected_cases in zip(blocks, case_orders + case_orders[::-1], strict=True):
        actual_cases = tuple(dict.fromkeys(r["streams"] for r in rows if r["block"] == block))
        if actual_cases != expected_cases:
            raise RuntimeError(f"wrong workload order in block {block}")

lookup = {(r["build"], r["streams"], r["block"]): r for r in rows}
metrics = ("retired_instructions", "switches", "verified_per_second", "p99_ms")
columns = "default,both_split,split_lower_than_default_pairs" if args.composition else (
    "default,split_64_8,flat_64,split_lower_than_flat_pairs"
)
print(f"streams,payload_bytes,metric,{columns}")
for n, size in sizes.items():
    values = {}
    for arm, block in product(arms, blocks):
        r = lookup[arm, n, block]
        if (r["idle_events"], r["busy_events"]) != settings[arm]:
            raise RuntimeError("wrong exit event limits")
        if args.composition:
            enabled = arm == "split" or args.fixed_profile
            relay = ("512", "32") if enabled else ("default", "same")
            if args.fixed_profile and r["tls_helper"] != "True":
                raise RuntimeError("expected the helper setting in both arms")
            if (r["relay_idle_events"], r["relay_busy_events"]) != relay:
                raise RuntimeError("wrong relay event limits")
        count = int(r["count"])
        if r["workers"] != "1" or int(r["size"]) != size or count != int(n) * 512:
            raise RuntimeError("wrong fixture topology")
        values[arm, block] = (
            sum(int(r[f"{side}_instructions"]) for side in ("relay", "exit")) / count,
            sum(int(r[f"{side}_switches"]) for side in ("relay", "exit")) / count,
            count * 1e9 / int(r["elapsed_ns"]),
            int(r["p99_ns"]) / 1e6,
        )
    for dimension, name in enumerate(metrics):
        values_by_arm = [[values[arm, block][dimension] for block in blocks] for arm in arms]
        medians = [f"{median(series):.6f}" for series in values_by_arm]
        default_values, split_values = values_by_arm[:2]
        reference = default_values if args.composition else values_by_arm[2]
        lower = sum(split < control for split, control in zip(split_values, reference, strict=True))
        print(",".join((n, str(size), name, *medians, str(lower))))
