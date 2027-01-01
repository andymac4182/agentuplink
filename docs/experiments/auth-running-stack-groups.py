#!/usr/bin/env python3
"""Count selected inclusive running-stack groups in an authenticated capture."""

import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path

GROUPS = {
    "tls": ("rustls",),
    "relay_actor": ("RelayActor",),
    "exit_actor": ("M2Actor",),
    "exit_frame_handling": ("M2Actor12handle_frame",),
    "status_projection": ("publish_status", "status_update"),
}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("captures", nargs="+", type=Path)
    args = parser.parse_args()
    sibling = Path(__file__).with_name("summarize-auth-scheduler.py")
    spec = importlib.util.spec_from_file_location("scheduler", sibling)
    scheduler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scheduler)

    for directory in args.captures:
        profile = json.loads((directory / "profile.json").read_text())
        weights = Counter()
        running = 0
        for row, resolve in scheduler.rows(directory / "time-profile.xml", profile["pid"]):
            if row["thread-state"].get("fmt") != "Running":
                continue
            weight = int(row["weight"].text)
            if weight <= 0:
                raise ValueError("running sample has nonpositive time weight")
            running += weight
            names = [resolve(frame).get("name", "") for frame in row["stack"].findall("frame")]
            for group, tokens in GROUPS.items():
                if any(token in name for token in tokens for name in names):
                    weights[group] += weight
        if not running:
            raise ValueError("capture has no running samples")
        print(json.dumps({
            "capture": directory.name,
            "running_weight_ns": running,
            "group_weight_ns": {group: weights[group] for group in GROUPS},
        }, sort_keys=True))


if __name__ == "__main__":
    main()
