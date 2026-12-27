#!/usr/bin/env python3
"""Compare two local relay builds on matched 1 MiB HTTP/3 forwards (MPATH-09)."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
from statistics import median
import subprocess
import sys


def check(condition, why):
    if not condition:
        raise ValueError(why)


FEATURE = "joined-relay-reads"


def digest(path):
    with path.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True).strip()


def cargo_build(*args):
    cmd = ["cargo", "build", "--locked", "--release", "-j", "1",
           "--message-format=json-render-diagnostics", *args]
    lines = output(*cmd).splitlines()
    return [data for data in map(json.loads, lines) if data["reason"] == "compiler-artifact"]


def artifact(events, name):
    matches = [item for item in events if item["target"]["name"] == name]
    check(len(matches) == 1, f"need exactly one Cargo artifact for {name}")
    return matches[0]


def build(arguments):
    """Record the outputs of one clean checkout, never a supplied revision label."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--base", type=Path, help="enable joining and reuse this baseline authority")
    args = parser.parse_args(arguments)
    check(not os.getenv("AGENTUPLINK_BUILD_COMMIT"), "use the relay's local Git identity")
    head = output("git", "rev-parse", "HEAD")
    check(not output("git", "status", "--porcelain"), "build from a clean tree")
    args.out.mkdir()
    flags = ["--features", "tunnel-transport/" + FEATURE] if args.base else []
    events = cargo_build("--bins", "-p", "tunnel-relay", "-p", "tunnel-authority", *flags)
    transport = artifact(events, "tunnel_transport")
    check((FEATURE in transport["features"]) == bool(args.base), "unexpected transport features")
    binaries = {"tunnel-relay": Path(artifact(events, "tunnel-relay")["executable"])}
    if args.base:
        binaries["tunnel-authority"] = args.base / "tunnel-authority"
    else:
        binaries["tunnel-authority"] = Path(artifact(events, "tunnel-authority")["executable"])
    for name, path in binaries.items():
        os.link(path, args.out / name)
    if args.base:
        harness = cargo_build("-p", "tunnel-test-harness", "--features", "masque",
                              "--example", "relay_groups")
        check(FEATURE not in artifact(harness, "tunnel_transport")["features"],
              "keep the same default transport in the load generator")
        os.link(artifact(harness, "relay_groups")["executable"], args.out / "relay_groups")
    check(head == output("git", "rev-parse", "HEAD") and not output("git", "status", "--porcelain"),
          "checkout changed during compilation")
    record = {
        "head": head, "rustc": output("rustc", "-Vv"), "lock_sha256": digest(Path("Cargo.lock")),
        "sha256": {path.name: digest(path) for path in args.out.iterdir()},
        "transport_artifact": transport,
    }
    (args.out / "build.json").write_text(json.dumps(record, indent=2) + "\n")
    print(json.dumps(verify_build(args.out, head, bool(args.base)), indent=2))


def verify_build(directory, head, joined):
    record = json.loads((directory / "build.json").read_text())
    transport = record["transport_artifact"]
    check(transport["target"]["name"] == "tunnel_transport"
          and transport["profile"]["opt_level"] == "3"
          and (FEATURE in transport["features"]) == joined,
          "Cargo built the wrong transport features")
    names = ["tunnel-relay", "tunnel-authority"] + (["relay_groups"] if joined else [])
    actual = {name: digest(directory / name) for name in names}
    check(actual == record["sha256"], "binary changed after build")
    version = output(directory / "tunnel-relay", "--version")
    check(record["head"] == head and version.endswith(" commit=" + head + "-local"),
          "relay source does not match its expected revision")
    return {"head": head, "sha256": actual, "transport_features": transport["features"],
            "rustc": record["rustc"], "lock_sha256": record["lock_sha256"]}


def verify_inputs(args):
    base = verify_build(args.base, args.base_head, False)
    joined = verify_build(args.joined, args.joined_head, True)
    subprocess.run(["git", "merge-base", "--is-ancestor", args.base_head, args.joined_head], check=True)
    check(base["rustc"] == joined["rustc"] and base["lock_sha256"] == joined["lock_sha256"],
          "toolchain or lockfile changed")
    check(set(joined["transport_features"]) == set(base["transport_features"]) | {FEATURE},
          "other transport features changed")
    check(base["sha256"]["tunnel-authority"] == joined["sha256"]["tunnel-authority"],
          "use the same authority for both arms")
    check(base["sha256"]["tunnel-relay"] != joined["sha256"]["tunnel-relay"],
          "relay binaries are identical")
    return {"base": base, "joined": joined}


def percentile(values, percent):
    return sorted(values)[(len(values) * percent + 99) // 100 - 1] / 1000


def verify(events, samples, rate, seconds):
    """Fail closed on incomplete, local, or incorrectly timed measurements."""
    result = events["result"]
    measured = result["before_by_relay"]
    expected = rate * (seconds // 2)
    elapsed = result["before"]["seconds"]
    check(expected > 0 and math.isclose(elapsed, seconds / 2, rel_tol=0.01),
          "wrong measurement duration")
    check(events["exits"]["up"] == events["steady"]["up"] == result["exits_up_at_the_end"] == [8]
          and events["exits"]["spread"]["sessions"] == result["spread"]["sessions"] == [0, 8]
          and result["exits_with_a_second_session"] == 0, "exit changed owner or reconnected")
    check(len(samples) == measured["offered_all"] == len({s[6] for s in samples}),
          "missing or duplicate sample")
    check(all(s[2] == 0 and s[3] in range(8) and s[4] == 200 and s[6] and 0 <= s[9] <= s[8]
              for s in samples), "wrong relay, failed call, or invalid timing")
    window = [s for s in samples if s[7]]
    check(measured["asked"] == [expected, 0] and measured["failed"] == 0
          and len(window) == measured["answered"] == expected, "offered load or outcomes differ")

    snapshots = result["peer_hops_before_mid_after_drained"]
    check(len(snapshots) == 4 and all([r["sessions"] for r in snap] == [0, 8]
                                     and snap[0]["owner"] == snap[1]["ingress"] == 0
                                     for snap in snapshots), "incorrect relay roles")
    for index, role in enumerate(("ingress", "owner")):
        counts = [snap[index][role] for snap in snapshots]
        check(counts[-1] == len(samples) and all(a < b for a, b in zip(counts, counts[1:])),
              f"unverified forwarding at {role}: {counts} for {len(samples)} offers")

    cpu = measured["cpu_seconds"]
    for key in ("cpu_seconds", "rss_kib_start", "rss_kib_end"):
        values = measured[key]
        check(len(values) == 2 and all(math.isfinite(x) and x > 0 for x in values),
              f"invalid {key}")
    for rank in (50, 95, 99):
        check(percentile([s[8] for s in window], rank) == measured[f"p{rank}_ms"],
              f"inconsistent p{rank}")
    return {
        **measured, "seconds": elapsed, "actual_rps": expected / elapsed,
        "scheduling_p99_ms": percentile([s[9] for s in window], 99),
        "cpu_seconds_per_gib": sum(cpu) * 1024 / expected,
        "cpu_ms_per_call": sum(cpu) * 1000 / expected,
        "hops": snapshots,
    }, {s[6] for s in window}


def trial(args, arm, seed):
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    nonce = f"{arm}-{seed}-{stamp}-{os.getpid()}"
    head = args.base_head if arm == "base" else args.joined_head
    marker = f"nonce={nonce} head={head} harness_head={args.joined_head}"
    log = args.out / (nonce + ".log")
    samples = args.out / (nonce + ".samples")
    command = [
        str(args.joined / "relay_groups"), "--binaries", str(getattr(args, arm)), "--relays", "2",
        "--exits", "8", "--placement", "same", "--shares", "0,1", "--caller-relay", "0",
        "--cluster-settings", 'peer_transport = "http3"', "--relay-settings", "http_body_zstd = false",
        "--stop", "none", "--seconds", str(args.seconds), "--rps", str(args.rps),
        "--answer-bytes", "1048576", "--load-seed", str(seed), "--samples", str(samples),
    ]
    load = os.getloadavg()
    with log.open("x") as handle:
        print(marker, file=handle)
        print("command", json.dumps(command), file=handle, flush=True)
        completed = subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT)
        print(f"\nexit={completed.returncode}\n{marker}", file=handle)
    completed.check_returncode()
    lines = log.read_text().splitlines()
    check(lines[0] == lines[-1] == marker, "mismatched run attribution")
    events = {}
    for line in lines:
        if line.startswith("{"):
            event = json.loads(line)
            check(event["event"] not in events, "duplicate event")
            events[event["event"]] = event["facts"]
    rows = [json.loads(line) for line in samples.read_text().splitlines()]
    row, paths = verify(events, rows, args.rps, args.seconds)
    row.update(arm=arm, seed=seed, run=marker, load_start=load, load_end=os.getloadavg())
    return row, paths


def pair(args, index):
    seed = args.seed + index
    order = ("base", "joined") if index % 2 == 0 else ("joined", "base")
    first, a = trial(args, order[0], seed)
    second, b = trial(args, order[1], seed)
    check(a and a == b, f"mismatched measured request paths at seed {seed}")
    return first, second


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("base", "joined", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--base-head", required=True)
    parser.add_argument("--joined-head", required=True)
    parser.add_argument("--rps", type=int, default=100)
    parser.add_argument("--seconds", type=int, default=10)
    parser.add_argument("--seed", type=int, default=5317)
    parser.add_argument("--pairs", type=int, default=4)
    args = parser.parse_args()
    check(args.pairs > 0 and args.rps > 0 and args.seconds >= 2 and args.seconds % 2 == 0,
          "use a positive pair count, rate and even duration")
    builds = verify_inputs(args)
    args.out.mkdir()
    (args.out / "builds.json").write_text(json.dumps(builds, indent=2) + "\n")
    rows = []
    for index in range(args.pairs):
        rows.extend(pair(args, index))
        print(f"matched pair {index + 1}/{args.pairs}", flush=True)
    check(verify_inputs(args) == builds, "comparison binaries changed during trials")
    keys = ("p50_ms", "p95_ms", "p99_ms", "scheduling_p99_ms", "cpu_seconds_per_gib", "actual_rps")
    medians = {arm: {key: median(row[key] for row in rows if row["arm"] == arm) for key in keys}
               for arm in ("base", "joined")}
    (args.out / "results.json").write_text(json.dumps({"medians": medians, "runs": rows}, indent=2) + "\n")
    print(json.dumps(medians, indent=2))


if __name__ == "__main__":
    if sys.argv[1:2] == ["build"]:
        build(sys.argv[2:])
    else:
        main()
