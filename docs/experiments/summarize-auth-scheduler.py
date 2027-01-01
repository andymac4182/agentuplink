"""Summarize scheduler events or running stacks for one Xcode fixture PID."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
from xml.etree import ElementTree as ET


def rows(table, pid):
    root = ET.parse(table).getroot()
    ids = {e.attrib["id"]: e for e in root.iter() if "id" in e.attrib}

    def resolve(e):
        return ids[e.attrib["ref"]] if "ref" in e.attrib else e

    for node in root.findall("./node"):
        columns = [item.findtext("mnemonic") for item in node.find("schema").findall("col")]
        for row in node.findall("row"):
            values = dict(zip(columns, map(resolve, row), strict=True))
            if values["process"].findtext("pid") == str(pid):
                yield values, resolve


def running_profile(table, pid):
    states = Counter()
    leaf_weight = Counter()
    inclusive_weight = Counter()
    running_weight = 0
    named_samples = 0
    for values, resolve in rows(table, pid):
        state = values["thread-state"].get("fmt", "unclassified")
        states[state] += 1
        if state != "Running":
            continue
        weight = int(values["weight"].text)
        if weight <= 0:
            raise ValueError("running sample has nonpositive time weight")
        running_weight += weight
        frames = [
            resolve(frame).get("name")
            for frame in values["stack"].findall("frame")
        ]
        if not frames or not frames[0]:
            continue
        named_samples += 1
        leaf_weight[frames[0]] += weight
        for name in set(frames) - {None, ""}:
            inclusive_weight[name] += weight
    if not named_samples:
        raise RuntimeError("missing named running stacks for the selected process")
    return {
        "sample_states": dict(states),
        "named_running_samples": named_samples,
        "running_sample_weight_ns": running_weight,
        "named_leaf_weight_ns": leaf_weight.total(),
        "leaf_sample_weight_ns": dict(leaf_weight.most_common(12)),
        "inclusive_sample_weight_ns": dict(sorted(
            inclusive_weight.items(), key=lambda item: (-item[1], item[0])
        )[:12]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("pid", type=int)
    parser.add_argument("--time-profile", action="store_true",
                        help="summarize the exported time-profile.xml running stacks")
    args = parser.parse_args()

    if args.time_profile:
        print(json.dumps(running_profile(args.directory / "time-profile.xml", args.pid),
                         indent=2, sort_keys=True))
        return

    switches = Counter()
    for values, _ in rows(args.directory / "context-switch.xml", args.pid):
        switches[values["event"].get("fmt", "unclassified")] += 1

    cpu_wait_ns = Counter()
    for values, _ in rows(args.directory / "thread-state.xml", args.pid):
        state = values["state"].get("fmt", "unclassified")
        duration = int(values["duration"].text)
        cpu_wait_ns[state] += duration

    samples = defaultdict(Counter)
    sample_stacks = {}
    for values, resolve in rows(args.directory / "context-switch-sample.xml", args.pid):
        stack = values["backtrace"]
        if stack.tag != "tagged-backtrace":
            continue
        state = values["thread-state"].get("fmt", "unclassified")
        frames = [resolve(frame).get("name", "?") for frame in stack.findall("frame")]
        if frames:
            samples[state][frames[0]] += 1
            sample_stacks.setdefault((state, frames[0]), frames[:8])

    if not switches or not cpu_wait_ns or not samples:
        raise RuntimeError("missing scheduler evidence for the selected process")
    print("Scheduler events", switches)
    print("Thread-state duration in ms",
          {key: round(value / 1e6, 3) for key, value in cpu_wait_ns.most_common()})
    for state, sites in sorted(samples.items()):
        print(f"{state} stacks: {sites.total():,}")
        for leaf, count in sites.most_common(12):
            print(f"{count:5,} {leaf}")
            print("      " + " ← ".join(sample_stacks[state, leaf][:6]))


if __name__ == "__main__":
    main()
