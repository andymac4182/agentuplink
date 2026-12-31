"""Compare QUIC queue layouts or three revisions in fresh HTTP/3 peer processes on the same host."""

import argparse
import hashlib
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tomllib

FEATURE = "compact-quic-events"
SAMPLER = Path(__file__).with_name("peer-connection-cost.py")
LINKS, SECONDS, RATE, FLOOR = 20_000, 60, 12_000, 10_000


def build_info(messages, compact, forwarding_targets=("tunnel_masque",)):
    # Both invocations select the same packages. Check what Cargo actually
    # compiled for the peer, including dependencies reused from its cache.
    forwarding_targets = frozenset(forwarding_targets)
    if forwarding_targets not in ({"tunnel_masque"}, {"tunnel_transport", "peer_stalls"}):
        raise ValueError("unexpected compact event forwarding targets")
    graph, quinn, binaries = set(), [], []
    for item in messages:
        if item.get("reason") != "compiler-artifact":
            continue
        target = item["target"]["name"]
        features = set(item["features"])
        if target == "quinn_proto":
            quinn.append(FEATURE in features)
        if target in forwarding_targets and (FEATURE in features) != compact:
            raise ValueError(f"unexpected {FEATURE} setting for {target}")
        if target == "quinn_proto" or target in forwarding_targets:
            features.discard(FEATURE)
        graph.add((item["package_id"], target, tuple(sorted(features))))
        if target == "peer_stalls" and item["executable"]:
            binaries.append(Path(item["executable"]))
    if quinn != [compact] or len(binaries) != 1:
        raise ValueError(f"expected one peer test and Quinn compact={compact}, found {binaries}, {quinn}")
    return binaries[0], graph


def build_command(compact, root):
    manifest = root / "crates/tunnel-transport/Cargo.toml"
    with manifest.open("rb") as stream:
        tests = tomllib.load(stream).get("test", [])
    peer = next((test for test in tests if test["name"] == "peer_stalls"), {})
    features = [f"tunnel-transport/{feature}" for feature in peer.get("required-features", [])]
    if compact:
        features.append(f"tunnel-masque/{FEATURE}")
    command = ["cargo", "test", "--locked", "--release", "--no-run",
               "-p", "tunnel-transport", "-p", "tunnel-masque", "--test", "peer_stalls",
               "--message-format=json-render-diagnostics"]
    if features:
        command += ["--features", ",".join(features)]
    return command


def build(compact, root=None):
    command = build_command(compact, root or Path.cwd())
    env = os.environ.copy()
    if root is not None and root != Path.cwd():
        # Keep the caller's target override exclusive to its own checkout.
        env["CARGO_TARGET_DIR"] = str(root / "target")
    lines = subprocess.check_output(command, text=True, cwd=root, env=env).splitlines()
    return build_info(map(json.loads, lines), compact)


def check_capacity_window(row, counts, minimum):
    if (row["links"] != LINKS or row["seconds"] != SECONDS or len(counts) != SECONDS
            or any(type(n) is not int or n < 0 for n in counts)
            or sum(counts) != row["operations"] or min(counts) != minimum):
        raise ValueError("inconsistent capacity window")
    if row["passed"] and minimum < FLOOR:
        raise ValueError("successful capacity window fell below the throughput floor")


def append_counts(row, log):
    summary, = [line for line in log.splitlines() if line.startswith("peer issued=")]
    counts, = [json.loads(line.split("=", 1)[1]) for line in log.splitlines()
               if line.startswith("peer completed_per_second=")]
    fields = {name: int(value) for name, value in re.findall(r"(\w+)=(\d+)(?= |$)", summary)}
    check_capacity_window(row, counts, fields["slowest_second"])
    if (fields["issued"] + fields["unsent"] != RATE * SECONDS
            or sum(counts) + fields["answered_after_window"] + fields["errors"] != fields["issued"]):
        raise ValueError("inconsistent peer window")
    if row["passed"] and (fields["errors"] or fields["unique_links"] != LINKS):
        raise ValueError("inconsistent peer verdict")
    row.update(completed_per_second=counts, offered_rps=RATE, minimum_rps=min(counts),
               latency_us={name: fields[name] for name in ("p50", "p95", "p99", "max")})
    for name in ("issued", "unsent", "answered_after_window", "errors", "unique_links"):
        row[name] = fields[name]


def append_9p_counts(row, log):
    line, = [line for line in log.splitlines() if line.startswith("capacity seconds=")]
    summary, counts_json = line.split(" per_second=", 1)
    fields = {name: int(value) for name, value in re.findall(r"(\w+)=(\d+)(?= |$)", summary)}
    counts = json.loads(counts_json)
    check_capacity_window(row, counts, fields["min_rps"])
    if (fields["seconds"] != SECONDS or fields["verified"] != row["operations"]
            or fields["verified"] > fields["offered_rps"] * SECONDS
            or fields["p50_us"] > fields["p99_us"]):
        raise ValueError("inconsistent 9P capacity report")
    row.update(completed_per_second=counts, offered_rps=fields["offered_rps"],
               minimum_rps=fields["min_rps"],
               latency_us={"p50": fields["p50_us"], "p99": fields["p99_us"]})


WORKLOAD = ("rust-toolchain.toml", "crates/mesh-test-support/src/capacity.rs",
            "crates/tunnel-transport/tests/peer_stalls.rs")


def checked_revisions(roots):
    """Only compare clean, distinct checkouts with the same traffic generator."""
    revisions = {}
    for root in roots:
        subprocess.run(["git", "diff", "--quiet", "HEAD", "--"], cwd=root, check=True)
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
        if revision in revisions:
            raise ValueError(f"duplicate revision: {revision}")
        for name in WORKLOAD:
            if (root / name).read_bytes() != (roots[0] / name).read_bytes():
                raise ValueError(f"different peer workload or compiler: {name}")
        revisions[revision] = root
    return revisions


def revision_schedule(binaries):
    """Each revision runs twice in each position, after all three builds."""
    if len(binaries) != 3:
        raise ValueError("expected three distinct peer binaries")
    for order, permutation in enumerate(itertools.permutations(binaries), 1):
        for position, binary in enumerate(permutation, 1):
            yield binary, dict(order=order, position=position, layout="default",
                               revision=binaries[binary])


def event_schedule(control, compact):
    for pair in range(1, 5):
        for binary in ((control, compact) if pair % 2 else (compact, control)):
            yield binary, dict(pair=pair, layout="compact" if binary == compact else "default")


def saturation_rows(binaries, hashes):
    """Run the same images without the offered-rate cap, in all six orders."""
    links, rounds = 256, 500
    output = subprocess.check_output(
        [sys.executable, "-IB", SAMPLER, "--three-way", "--links", str(links),
         "--rounds", str(rounds), "--idle", "6", *binaries], text=True,
    )
    for line, (binary, tags) in zip(output.splitlines(), revision_schedule(binaries), strict=True):
        row = json.loads(line)
        if (row["binary"] != str(binary) or row["links"] != links
                or row["operations"] != links * rounds):
            raise ValueError("inconsistent saturation workload or binary order")
        row.update(binary=binary.name, sha256=hashes[binary], test="connection_cost", **tags)
        yield row


def event_throughput_rows(binaries, hashes):
    """Repeat the two layouts uncapped with one-link controls on two Linux CPUs."""
    cpus = sorted(os.sched_getaffinity(0))[:2]
    if len(cpus) != 2:
        raise ValueError("event throughput requires two CPUs")
    links, rounds, minimum = 256, 500, 50_000
    output = subprocess.check_output(
        ["taskset", "-c", ",".join(map(str, cpus)), sys.executable, "-IB", SAMPLER,
         "--repeats", "4", "--links", str(links), "--rounds", str(rounds),
         "--minimum-operations", str(minimum), "--idle", "6", *binaries],
        text=True, env=dict(os.environ, TOKIO_WORKER_THREADS="2"),
    )
    expected = ((binary, tags, count, operations)
                for binary, tags in event_schedule(*binaries)
                for count, operations in [(1, minimum), (links, links * rounds)])
    for line, (binary, tags, count, operations) in zip(output.splitlines(), expected, strict=True):
        row = json.loads(line)
        if (row["binary"] != str(binary) or row["links"] != count or row["operations"] != operations
                or row["passed"] is not True or row["tokio_worker_threads_env"] != "2"
                or row["idle_seconds"] != 6 or row["memory_metric"] != "rss"):
            raise ValueError("inconsistent event throughput workload or binary order")
        row.update(binary=binary.name, sha256=hashes[binary], cpus=cpus, **tags)
        yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revisions", type=Path, nargs=2, metavar=("BEFORE", "ADMISSION"),
                        help="compare two clean checkouts and the current one in all six orders")
    parser.add_argument("--saturation", type=Path, metavar="JSONL",
                        help="also measure uncapped throughput on the same three revision builds")
    parser.add_argument("--event-throughput", type=Path, metavar="JSONL",
                        help="also compare uncapped event throughput on two Linux CPUs")
    parser.add_argument("--record-capacity", type=Path, nargs=2, metavar=("SAMPLE", "LOG"),
                        help="validate and combine one hosted capacity sample and its test log")
    args = parser.parse_args()
    if args.record_capacity:
        if args.revisions or args.saturation or args.event_throughput:
            parser.error("--record-capacity does not run a comparison")
        sample, log = args.record_capacity
        row = json.loads(sample.read_text())
        recorders = {"sustained_peer_capacity": append_counts, "capacity::tcp_capacity": append_9p_counts}
        recorder = recorders.get(row.get("test"))
        if recorder is None or row.get("passed") is not True:
            raise ValueError("expected a successful HTTP/3 or 9P capacity sample")
        recorder(row, log.read_text())
        print(json.dumps(row), flush=True)
        return
    if args.event_throughput and args.revisions:
        parser.error("--event-throughput only applies to the two event layouts")
    if args.saturation and not args.revisions:
        parser.error("--saturation requires --revisions")
    if args.revisions:
        roots = [root.resolve() for root in args.revisions] + [Path.cwd()]
        versions = checked_revisions(roots)
        binaries = {build(False, root)[0]: revision for revision, root in versions.items()}
        schedule = revision_schedule(binaries)
    else:
        control, base = build(False)
        compact, experiment = build(True)
        if base != experiment:
            raise SystemExit(f"dependency or feature mismatch: {base ^ experiment}")
        binaries = [control, compact]
        schedule = event_schedule(control, compact)
    hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in binaries}
    if len(set(hashes.values())) != (3 if args.revisions else 2):
        raise SystemExit("expected different executable images")
    run_schedule(schedule, hashes)
    if args.event_throughput:
        rows = event_throughput_rows(binaries, hashes)
        args.event_throughput.write_text("".join(json.dumps(row) + "\n" for row in rows))
    if args.saturation:
        rows = list(saturation_rows(binaries, hashes))
        args.saturation.write_text("".join(json.dumps(row) + "\n" for row in rows))


def run_schedule(schedule, hashes):
    env = dict(os.environ, TOKIO_WORKER_THREADS="4", PEER_DIALS="8", PEER_RPS=str(RATE),
               PEER_MIN_RPS=str(FLOOR), PEER_WARMUP_SECONDS="5", PEER_IN_FLIGHT="256")
    passed = True
    for binary, tags in schedule:
        sample = subprocess.run(
            [sys.executable, "-IB", SAMPLER, "--capacity", "peer", "--links", str(LINKS),
             "--seconds", str(SECONDS), "--idle", "12", binary],
            env=env, capture_output=True, text=True,
        )
        print(sample.stderr, end="", file=sys.stderr, flush=True)
        if sample.returncode and not sample.stdout.strip():
            # A dial failure leaves no window to summarize. Keep its position
            # and the remaining independent samples, but fail the comparison.
            row = dict(passed=False, incomplete=True, sampler_exit=sample.returncode)
            progress = re.findall(r"^peer setup ready=(\d+) target=20000 ", sample.stderr, re.M)
            if progress:
                row["last_reported_ready"] = int(progress[-1])
        else:
            row = json.loads(sample.stdout)
            if row.get("binary") != str(binary):
                raise ValueError("unexpected peer capacity binary")
            append_counts(row, sample.stderr)
            setup, = re.findall(r"^cost idle links=20000 setup_s=(\d+(?:\.\d+)?)$", sample.stderr, re.M)
            row["setup_seconds"] = float(setup)
        row.update(binary=binary.name, sha256=hashes[binary], **tags)
        print(json.dumps(row), flush=True)
        passed &= sample.returncode == 0 and row["passed"]
    if not passed:
        raise SystemExit("at least one peer capacity window failed")


if __name__ == "__main__":
    main()
