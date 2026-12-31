#!/usr/bin/env python3
"""Report verified completions from synchronized relay_fleet call and sampler output."""
import argparse
import json
import math
from pathlib import Path
from statistics import mean


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def counters(row):
    for key in ("verified", "failed"):
        require(type(row[key]) is int and row[key] >= 0, "invalid completion counter")
    return row["verified"] + row["failed"]


def measure(calls, samples, exits, start, rate, duration=60, population=20_000):
    require(duration >= 60 and rate > 0 and population > 0, "invalid trial bounds")
    require((calls["start_unix"], calls["end_unix"], calls["rate"], calls["targets"],
             calls["up"], calls["down"]) == (start, start + duration, rate, population, 256, 256),
            "unexpected load profile")
    warm = calls["warmup_seconds"]
    require(type(warm) is int and warm >= 5, "missing warmup")
    seconds = calls["wall_seconds"]
    require([s["unix_second"] for s in seconds] == list(range(start, start + duration)),
            "missing, duplicate or shifted second")
    all_rows = [calls["before_window"], *seconds, calls["after_window"]]
    require(calls["asked"] == rate * (duration + warm) == sum(map(counters, all_rows)),
            "offered requests do not reconcile")
    verified = [s["verified"] for s in seconds]
    require([s["scheduled_unix_ms"] for s in samples] ==
            list(range(start * 1000, (start + duration) * 1000, 250)), "missing relay samples")
    require(all(not s.get("sample_error") and 0 <= s["observed_unix_ms"] -
                s["scheduled_unix_ms"] < 250 for s in samples), "invalid relay observation")
    end = (start + duration) * 1000
    before = [row for row in exits if row["unix_ms"] < start * 1000]
    after = [row for row in exits if row["unix_ms"] >= end]
    require(before and after, "exit timeline does not bracket window")
    window = before[-1:] + [row for row in exits if start * 1000 <= row["unix_ms"] < end] + after[:1]
    require(all(0 < b["unix_ms"] - a["unix_ms"] <= 1250 for a, b in zip(window, window[1:])),
            "invalid exit sampling interval")
    clean = (not calls["failures"] and calls["unverified"] == 0 and
             calls["answered"] == calls["asked"] and all(s["failed"] == 0 for s in all_rows))
    stable = (len({s["pid"] for s in samples}) == 1 and
              all(s["tunnel_relay_ready"] == 1 and s["tunnel_relay_device_sessions"] == population
                  for s in samples) and all(row["ready"] == population and
                  all(row[k] == 0 for k in ("losses", "ready_losses", "errors", "ended"))
                  for row in window))
    latency = [calls[k]["p99"] for k in ("milliseconds", "queue_ms", "service_ms")]
    require(all(math.isfinite(x) and x >= 0 for x in latency), "invalid latency")
    floor_ok = clean and stable and min(verified) >= 1000
    # Screening criterion for the rate sweep, separate from the launch floor.
    tracks_offer = mean(verified) >= rate * 0.99 and min(verified) >= rate * 0.90
    return dict(min_rps=min(verified), mean_rps=mean(verified), peak_second_rps=max(verified),
                p99_ms=latency[0], scheduling_p99_ms=latency[1], service_p99_ms=latency[2],
                after_window=calls["after_window"]["verified"], clean=clean, stable=stable,
                launch_floor=floor_ok, sweep_pass=floor_ok and tracks_offer)


def assess(directory, rate, duration=60):
    start = int((directory / "measure-start.txt").read_text())
    cluster = json.loads((directory / "capacity-hosts.json").read_text())["cluster"]
    instances = {i["Instance"]: i for i in json.loads(
        (directory / "aws-instance-evidence.json").read_text())}
    hosts = [instances[cluster[f"Relay{letter}InstanceId"]] for letter in "ABC"]
    require(len({h["AZ"] for h in hosts}) == 3 and len({h["Type"] for h in hosts}) == 1,
            "expected three zones and one relay size")
    results = {}
    for letter in "abc":
        def read(name):
            return (directory / f"relay-{letter}-{name}").read_text()
        results[letter] = measure(json.loads(read("calls.json")),
                                  list(map(json.loads, read("metrics.jsonl").splitlines())),
                                  list(map(json.loads, read("exits.jsonl").splitlines())), start, rate, duration=duration)
    return dict(instance_type=hosts[0]["Type"], start=start, duration=duration, offered_per_relay=rate,
                relays=results, sweep_pass=all(r["sweep_pass"] for r in results.values()))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--duration", type=int, default=60, help="measured seconds, excluding warmup (minimum 60)")
    args = parser.parse_args()
    result = assess(args.directory, args.rate, args.duration)
    print(json.dumps(result, indent=2, allow_nan=False))
    raise SystemExit(0 if result["sweep_pass"] else 1)
