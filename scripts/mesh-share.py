#!/usr/bin/env python3
"""Run several relay links beside each other through one bottleneck.

Each link is a client and a server of the `mesh_bench` example, with a
connection of its own. All cross the same simulated link of mesh-bench.py, so
the run shows what one congestion controller takes from another. Linux and root.

    sudo python3 scripts/mesh-share.py --link 20:5 --case "h2 h3-bbr" --case "h2 h2"

A link is ROUND_TRIP_MS:QUEUE_MS. A case names its links: h3 or h2, with -bbr
for BBR, and with /small for a link that carries small calls and no downloads.
"""

import argparse
import importlib.util
import json
import os
import pathlib
import random
import subprocess
import sys
import tempfile

SCRIPTS = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("mesh_bench", SCRIPTS / "mesh-bench.py")
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)

KINDS = {
    "h3": ["--mode", "http3", "--udp-buffer", "4194304"],
    "h2": ["--mode", "http2"],
}
FIRST_PORT = 9443
SYSCTLS = {
    "net.ipv4.tcp_congestion_control": "cubic",
    "net.ipv4.tcp_rmem": "4096 131072 6291456",
    "net.ipv4.tcp_wmem": "4096 16384 4194304",
}


def parse(member):
    """The arguments of `mesh_bench` for one link of a case, and its load."""
    name, _, load = member.partition("/")
    kind, _, congestion = name.partition("-")
    if kind not in KINDS or congestion not in ("", "bbr") or load not in ("", "small"):
        raise ValueError(f"unknown link {member!r}")
    return KINDS[kind] + (["--cc", "bbr"] if congestion else []), load == "small"


def phase(options, small):
    span = f"dur={options.seconds},warm={options.warm * 1000}"
    calls = f"call,rate={options.rate},{span}"
    return calls if small else f"{calls}+bulk,dir=down,k=4,{span}"


def measure(options, link, case, seed, work, certs):
    round_trip, queue = link.split(":")
    net = bench.Network("share", 2, f"{round_trip}:0", options.capacity, float(queue), seed, work)
    processes = []
    rows = []
    try:
        net.settings(SYSCTLS)
        inside = lambda node: ["ip", "netns", "exec", bench.netns("share", node), options.bench]
        members = [parse(member) for member in case]
        for index, (arguments, _) in enumerate(members):
            server = subprocess.Popen(
                [*inside(1), "server", "--listen", f"10.77.0.2:{FIRST_PORT + index}", "--node", "1",
                 "--certs", str(certs), *arguments],
                stdout=subprocess.PIPE, text=True,
            )
            processes.append(server)
            if server.stdout.readline().strip() != "ready":
                raise RuntimeError("a server did not start")
        clients = []
        for index, (arguments, small) in enumerate(members):
            clients.append(subprocess.Popen(
                [*inside(0), "client", "--node", "0", "--certs", str(certs), *arguments,
                 "--peer", f"10.77.0.2:{FIRST_PORT + index}", "--phase", phase(options, small)],
                stdout=subprocess.PIPE, text=True,
            ))
        processes += clients
        for member, client in zip(case, clients):
            output, _ = client.communicate(timeout=4 * (options.seconds + options.warm) + 30)
            result = json.loads(output.splitlines()[0])
            loads = {load["load"]: load for load in result["loads"]}
            rows.append({
                "link": member,
                "p50_ms": loads["call"]["p50_ms"],
                "p99_ms": loads["call"]["p99_ms"],
                "mb_per_second": loads.get("bulk", {}).get("mb_per_second"),
                "error": result.get("error"),
            })
    finally:
        for process in processes:
            process.kill()
            process.wait()
        counts = net.close()
    sent = counts[1]
    return rows, round(100 * sent["buffer_drops"] / max(1, sent["packets"]), 2)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--link", action="append", required=True, metavar="ROUND_TRIP_MS:QUEUE_MS")
    parser.add_argument("--case", action="append", required=True, metavar="LINKS")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--capacity", type=float, default=200, help="Mbit/s of the bottleneck")
    parser.add_argument("--seconds", type=int, default=20)
    parser.add_argument("--warm", type=int, default=5)
    parser.add_argument("--rate", type=int, default=50, help="small calls a second on each link")
    parser.add_argument("--bench", default=str(SCRIPTS.parent / "target/release/examples/mesh_bench"))
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("needs root for network namespaces")
    cases = [case.split() for case in options.case]
    for case in cases:
        for member in case:
            try:
                parse(member)
            except ValueError as error:
                sys.exit(f"mesh-share: {error}")
    order = random.Random(5)
    with tempfile.TemporaryDirectory(prefix="mesh-share-") as directory:
        work = pathlib.Path(directory)
        certs = work / "certs"
        bench.run(options.bench, "gen", str(certs), "4")
        bench.run("cc", "-O2", "-o", str(work / "mesh-link"), str(bench.LINK_SOURCE), "-lpthread")
        for seed in range(options.rounds):
            todo = [(link, case) for link in options.link for case in cases]
            order.shuffle(todo)
            for link, case in todo:
                rows, dropped = measure(options, link, case, seed, work, certs)
                print(json.dumps({"link": link, "round": seed, "queue_drop_percent": dropped, "rows": rows}), flush=True)


if __name__ == "__main__":
    main()
