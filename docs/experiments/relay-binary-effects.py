"""Separate binary and runtime changes in the authenticated bulk fixture."""

import argparse
import csv
import itertools
import os
from pathlib import Path
import runpy
from statistics import median


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repo", type=Path)
    parser.add_argument("ordinary", type=Path)
    parser.add_argument("experimental", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    profile = runpy.run_path(str(args.repo / "docs/experiments/relay-runtime-profiles.py"))
    combined = profile["PROFILES"]["combined"]
    if any(name in os.environ for name in combined):
        parser.error("unset experimental runtime flags")

    profiler = args.repo / "scripts/auth_resource_profile.py"
    configurations = {
        "ordinary": (args.ordinary, {}),
        "experimental": (args.experimental, {}),
        "experimental_combined": (args.experimental, combined),
    }
    samples = {name: [] for name in configurations}
    with (args.output / "samples.csv").open("x", newline="") as data, (
        args.output / "fixture.stderr"
    ).open("x") as errors:
        writer = csv.DictWriter(data, profile["FIELDS"], lineterminator="\n")
        writer.writeheader()
        for block, order in enumerate(itertools.permutations(configurations), 1):
            for position, name in enumerate(order, 1):
                binaries, flags = configurations[name]
                print(f"block {block}, position {position}, {name}", file=errors, flush=True)
                row = profile["sample"](profiler, binaries, flags, errors)
                samples[name].append(row)
                writer.writerow(row | {"block": block, "position": position, "profile": name})
                data.flush()

    print(f"Verified {sum(row['verified'] for group in samples.values() for row in group):,} exchanges.")
    print(f"{'metric':>22s} " + " ".join(f"{name:>21s}" for name in configurations))
    for metric in profile["METRICS"]:
        print(f"{metric:>22s} " + " ".join(
            f"{median(row[metric] for row in group):21.3f}" for group in samples.values()
        ))
    print("\nMedian within-block differences and count of lower arms.")
    print(f"{'metric':>22s} {'binary effect':>21s} {'settings effect':>21s}")
    for metric in profile["METRICS"]:
        comparisons = []
        for control, candidate in itertools.pairwise(samples.values()):
            differences = [
                b[metric] - a[metric] for a, b in zip(control, candidate, strict=True)
            ]
            comparisons.append(
                f"{median(differences):13.3f} {sum(d < 0 for d in differences):>3d}/6"
            )
        print(f"{metric:>22s} " + "   ".join(comparisons))


if __name__ == "__main__":
    main()
