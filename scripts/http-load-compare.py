#!/usr/bin/env python3
"""Reconcile sixteen HTTP reports and compare the two builds within each pair."""
import argparse
from datetime import datetime
from importlib.util import module_from_spec, spec_from_file_location
import math
from pathlib import Path
from statistics import median
import sys


def sibling(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


evidence = sibling("http-load-summary")
experiment = sibling("http-load-replay")
check = evidence.check
SCRIPT_NAMES = {
    "http-load.py", "http-load.cjs", "http-load-origin.cjs",
    "http-load-metrics.cjs", "http-load-report.cjs", "http-load-demo.cjs",
}


def measure(report, profiles):
    check(report["status"] == "pass" and report["generatorWorkers"] == 3)
    check(report["minRps"] is None and SCRIPT_NAMES == report["scriptSha256"].keys())
    result = {}
    for index, profile in enumerate(profiles.split(",")):
        step = report["steps"][index]
        calls, _, duration, p95, _ = evidence.verify_measurement(
            "ab", profile, report["plan"][index], step, 3,
            phase=index, seconds=18, concurrency=12, rate=0, rotation=False,
        )
        check(step["failures"] == [] and step["rotations"] == {"a": 0, "b": 0})
        check(step["originAborted"] == step["originRejected"] == {"a": 0, "b": 0})
        rps = calls * 1000 / duration
        check(math.isclose(step["rps"], rps, abs_tol=0.001))
        receivers = ("relay",) if profile == "download" else ("exitA", "exitB")
        cpu = [step["processes"][p]["cpuPercent"] for p in receivers]
        check(all(type(value) in (int, float) and math.isfinite(value) and value > 0 for value in cpu))
        cpu_ms = sum(cpu) * duration / (100 * calls)
        result[profile] = (cpu_ms, rps, p95, calls)
    return result


def compare(root):
    builds = evidence.read_json(root / "builds.json")
    check(set(builds) == {"sha256", "blake3"})
    check(all(set(pair) == set(experiment.BINARIES) for pair in builds.values()))
    check(all(builds["sha256"][key] != builds["blake3"][key] for key in experiment.BINARIES))
    reference = previous = None
    pairs = {}
    for label, build, profiles in experiment.trials():
        report = evidence.read_measurements(root / label / "report.json", "group",
                                            floor=None, rotation=False, steps=2)
        check(report["binarySha256"] == builds[build])
        identity = tuple(report[k] for k in ("host", "runtime", "scriptSha256"))
        check(reference is None or reference == identity)
        reference = identity
        started = datetime.fromisoformat(report["startedAt"])
        check(started.tzinfo is not None)
        # Start times have one-second precision. The two timed stages take
        # at least 36 seconds even before warm-up, drain and postflight.
        check(previous is None or (started - previous).total_seconds() >= 36)
        previous = started
        pairs.setdefault(label.rsplit("-", 1)[0], {})[build] = measure(report, profiles)
    check(len(pairs) == 8)

    lines = [
        "## Paired HTTP replay fingerprint comparison", "",
        "Changes show BLAKE3 relative to SHA-256, measured within each pair. "
        "Receiver CPU covers the relay for replies and both exits for uploads.", "",
        "| Payload | CPU ms/call change | CPU change | Group RPS change | Faster pairs | p95 change | Verified calls |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for profile in ("upload", "download"):
        rows = [(pair["sha256"][profile], pair["blake3"][profile]) for pair in pairs.values()]
        cpu_delta = median(b[0] - a[0] for a, b in rows)
        cpu, rps, p95 = [median((b[i] / a[i] - 1) * 100 for a, b in rows) for i in range(3)]
        faster = sum(b[1] > a[1] for a, b in rows)
        calls = sum(a[3] + b[3] for a, b in rows)
        lines.append(f"| {evidence.PAYLOADS[profile][0]} | {cpu_delta:+.3f} | {cpu:+.1f}% | "
                     f"{rps:+.1f}% | {faster}/8 | {p95:+.1f}% | {calls:,} |")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    args = parser.parse_args(argv)
    try:
        print(compare(args.path))
    except (OSError, KeyError, ValueError, TypeError, OverflowError, RecursionError):
        print("Invalid or incomplete comparison evidence.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
