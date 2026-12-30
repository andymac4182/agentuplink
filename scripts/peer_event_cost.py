"""Compare two QUIC queue layouts in fresh HTTP/3 peer processes on the same host."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

FEATURE = "compact-quic-events"
SAMPLER = Path(__file__).with_name("peer-connection-cost.py")
LINKS, SECONDS, RATE, FLOOR = 20_000, 60, 12_000, 10_000


def build_info(messages, compact):
    # Both invocations select the same packages. Check what Cargo actually
    # compiled for the peer, including dependencies reused from its cache.
    graph, quinn, binaries = set(), [], []
    for item in messages:
        if item.get("reason") != "compiler-artifact":
            continue
        target = item["target"]["name"]
        features = set(item["features"])
        if target == "quinn_proto":
            quinn.append(FEATURE in features)
        if target in ("quinn_proto", "tunnel_masque"):
            features.discard(FEATURE)
        graph.add((item["package_id"], target, tuple(sorted(features))))
        if target == "peer_stalls" and item["executable"]:
            binaries.append(Path(item["executable"]))
    if quinn != [compact] or len(binaries) != 1:
        raise ValueError(f"expected one peer test and Quinn compact={compact}, found {binaries}, {quinn}")
    return binaries[0], graph


def build(compact):
    command = ["cargo", "test", "--locked", "--release", "--no-run",
               "-p", "tunnel-transport", "-p", "tunnel-masque", "--test", "peer_stalls",
               "--message-format=json-render-diagnostics"]
    if compact:
        command += ["--features", f"tunnel-masque/{FEATURE}"]
    lines = subprocess.check_output(command, text=True).splitlines()
    return build_info(map(json.loads, lines), compact)


def append_counts(row, log):
    summary, = [line for line in log.splitlines() if line.startswith("peer issued=")]
    counts, = [json.loads(line.split("=", 1)[1]) for line in log.splitlines()
               if line.startswith("peer completed_per_second=")]
    fields = {name: int(value) for name, value in re.findall(r"(\w+)=(\d+)(?= |$)", summary)}
    if (row["links"] != LINKS or row["seconds"] != SECONDS or len(counts) != SECONDS
            or any(type(n) is not int or n < 0 for n in counts)
            or sum(counts) != row["operations"] or min(counts) != fields["slowest_second"]
            or fields["issued"] + fields["unsent"] != RATE * SECONDS
            or sum(counts) + fields["answered_after_window"] + fields["errors"] != fields["issued"]):
        raise ValueError("inconsistent peer window")
    if row["passed"] and (min(counts) < FLOOR or fields["errors"] or fields["unique_links"] != LINKS):
        raise ValueError("inconsistent peer verdict")
    row.update(completed_per_second=counts, offered_rps=RATE, minimum_rps=min(counts),
               latency_us={name: fields[name] for name in ("p50", "p95", "p99", "max")})
    for name in ("issued", "unsent", "answered_after_window", "errors", "unique_links"):
        row[name] = fields[name]


def main():
    control, base = build(False)
    compact, experiment = build(True)
    if base != experiment:
        raise SystemExit(f"dependency or feature mismatch: {base ^ experiment}")
    hashes = {path: hashlib.sha256(path.read_bytes()).hexdigest() for path in [control, compact]}
    if len(set(hashes.values())) != 2:
        raise SystemExit("expected different executable images")
    env = dict(os.environ, TOKIO_WORKER_THREADS="4", PEER_DIALS="8", PEER_RPS=str(RATE),
               PEER_MIN_RPS=str(FLOOR), PEER_WARMUP_SECONDS="5", PEER_IN_FLIGHT="256")
    passed = True
    for pair in range(1, 5):
        for binary in ((control, compact) if pair % 2 else (compact, control)):
            sample = subprocess.run(
                [sys.executable, "-IB", SAMPLER, "--capacity", "peer", "--links", str(LINKS),
                 "--seconds", str(SECONDS), "--idle", "12", binary],
                env=env, capture_output=True, text=True,
            )
            print(sample.stderr, end="", file=sys.stderr, flush=True)
            row = json.loads(sample.stdout)
            append_counts(row, sample.stderr)
            row.update(binary=binary.name, sha256=hashes[binary], pair=pair,
                       layout="compact" if binary == compact else "default")
            print(json.dumps(row), flush=True)
            passed &= sample.returncode == 0 and row["passed"]
    if not passed:
        raise SystemExit("at least one peer capacity window failed")


if __name__ == "__main__":
    main()
