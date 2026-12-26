#!/usr/bin/env python3
"""Compare the HTTP versions relays can use between each other.

Linux only, as root: it makes two (or more) network namespaces and joins them
with a virtual cable (`--link veth`) or with a packet simulator that adds
delay, loss and a speed limit (`--link RTT_MS:LOSS_PERCENT`). Nothing leaves
the machine. See docs/relay-mesh-http.md.

Each `--variant` is `name:mode key=value ...`; keys starting with `net.` are
kernel settings inside the namespaces, `tcp-buffer=` sets the TCP ceilings and
the rest go to the benchmark. Variants take turns in every round, in a new
order each time.
"""

import argparse
import json
import os
import pathlib
import random
import signal
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BENCH = pathlib.Path(os.environ.get("MESH_BENCH", ROOT / "target/release/examples/mesh_bench"))
LINK_SOURCE = ROOT / "scripts/mesh-link.c"


def run(*command, check=True):
    return subprocess.run(command, check=check, capture_output=True, text=True).stdout


def netns(tag, node):
    return f"mb{tag}-{node}"


class Network:
    def __init__(self, tag, nodes, link, rate, buffer_ms, seed, work):
        self.tag, self.nodes, self.process, self.log = tag, nodes, None, None
        for node in range(nodes):
            run("ip", "netns", "add", netns(tag, node))
            run("ip", "-n", netns(tag, node), "link", "set", "lo", "up")
        if link == "veth":
            names = [f"mv{tag}{node}" for node in range(2)]
            run("ip", "link", "add", names[0], "netns", netns(tag, 0), "type", "veth",
                "peer", "name", names[1], "netns", netns(tag, 1))
        else:
            rtt, loss = (float(part) for part in link.split(":"))
            self.log = work / f"link-{tag}.log"
            self.process = subprocess.Popen(
                [work / "mesh-link", str(nodes), str(int(rtt * 500)), str(int(loss * 10_000)),
                 str(rate), str(int(buffer_ms * 1_000)), str(seed), f"ml{tag}"],
                stdout=self.log.open("w"))
            while "ready" not in self.log.read_text():
                time.sleep(0.01)
            names = [f"ml{tag}{node}" for node in range(nodes)]
            for node, name in enumerate(names):
                run("ip", "link", "set", name, "netns", netns(tag, node))
        for node, name in enumerate(names):
            space = netns(tag, node)
            run("ip", "-n", space, "addr", "add", f"10.77.0.{node + 1}/24", "dev", name)
            run("ip", "-n", space, "link", "set", name, "up", "mtu", os.environ.get("MESH_MTU", "1500"))
            if link != "veth":
                run("ip", "-n", space, "link", "set", name, "txqueuelen", "20000")

    def settings(self, values):
        for node in range(self.nodes):
            run("ip", "netns", "exec", netns(self.tag, node), "sysctl", "-qw",
                *[f"{key}={value}" for key, value in values.items()])

    def blackout(self):
        self.process.send_signal(signal.SIGUSR1)

    def close(self):
        counters = []
        if self.process:
            self.process.terminate()
            self.process.wait()
            counters = [json.loads(line) for line in self.log.read_text().splitlines()[1:]]
        for node in range(self.nodes):
            run("ip", "netns", "del", netns(self.tag, node), check=False)
        return counters


def parse_variant(text):
    name, _, rest = text.partition(":")
    mode, *pairs = rest.split()
    kernel = {"net.ipv4.tcp_congestion_control": "cubic"}
    buffers, options = None, {}
    for pair in pairs:
        key, _, value = pair.partition("=")
        if key.startswith("net."):
            kernel[key] = value
        elif key == "tcp-buffer":
            buffers = value
        else:
            options[key] = value
    # Linux's own defaults, or one ceiling for both directions.
    kernel["net.ipv4.tcp_rmem"] = f"4096 131072 {buffers or 6_291_456}"
    kernel["net.ipv4.tcp_wmem"] = f"4096 16384 {buffers or 4_194_304}"
    return {"name": name, "mode": mode, "kernel": kernel, "options": options, "text": rest}


def measure(network, variant, phases, certs, pin, blackout):
    network.settings(variant["kernel"])
    options = [part for key, value in variant["options"].items() for part in (f"--{key}", value)]
    common = ["--mode", variant["mode"], "--certs", str(certs), *options]
    servers = []
    try:
        for node in range(network.nodes) if network.nodes > 2 else [1]:
            command = ["ip", "netns", "exec", netns(network.tag, node)]
            command += ["taskset", "-c", "2,3"] if pin else []
            server = subprocess.Popen(
                [*command, str(BENCH), "server", "--listen", f"10.77.0.{node + 1}:9443",
                 "--node", str(node), *common], stdout=subprocess.PIPE, text=True)
            servers.append(server)
            if server.stdout.readline().strip() != "ready":
                raise RuntimeError(f"{variant['name']}: the server did not start")
        clients = []
        for node in range(network.nodes) if network.nodes > 2 else [0]:
            peers = [other for other in range(network.nodes) if other != node]
            command = ["ip", "netns", "exec", netns(network.tag, node)]
            command += ["taskset", "-c", "0,1"] if pin else []
            command += [str(BENCH), "client", "--node", str(node), *common,
                        "--peer", ",".join(f"10.77.0.{other + 1}:9443" for other in peers),
                        "--server-pid", str(servers[node if network.nodes > 2 else 0].pid)]
            for phase in phases:
                command += ["--phase", phase]
            clients.append(subprocess.Popen(
                command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True))
        if blackout:
            begin, length = blackout
            time.sleep(begin)
            network.blackout()
            time.sleep(length)
            network.blackout()
        results = []
        for client in clients:
            output, errors = client.communicate(timeout=300)
            if client.returncode:
                raise RuntimeError(f"{variant['name']}: {errors.strip()}")
            results += [json.loads(line) for line in output.splitlines()]
        return results
    finally:
        for server in servers:
            server.kill()
            server.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--link", action="append", required=True)
    parser.add_argument("--variant", action="append", required=True)
    parser.add_argument("--phase", action="append", required=True)
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--nodes", type=int, default=2)
    parser.add_argument("--rate", type=float, default=1000, help="Mbit/s each way per relay")
    parser.add_argument("--buffer-ms", type=float, default=50)
    parser.add_argument("--blackout", help="BEGIN:LENGTH seconds with nothing delivered")
    parser.add_argument("--pin", action="store_true", help="two processors for each relay")
    parser.add_argument("--tag", default="a", help="lets several runs share a machine")
    parser.add_argument("--work", default="/tmp/mesh-bench")
    parser.add_argument("--out", required=True, help="results, one JSON object a line")
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("needs root for network namespaces")
    work = pathlib.Path(options.work)
    work.mkdir(parents=True, exist_ok=True)
    certs = work / "certs"
    if not certs.exists():
        run(str(BENCH), "gen", str(certs), "16")
    if not (work / "mesh-link").exists():
        run("cc", "-O2", "-o", str(work / "mesh-link"), str(LINK_SOURCE), "-lpthread")
    commit = run("git", "-C", str(ROOT), "rev-parse", "--short=8", "HEAD").strip()
    variants = [parse_variant(text) for text in options.variant]
    order = random.Random(1)
    blackout = tuple(float(part) for part in options.blackout.split(":")) if options.blackout else None
    with open(options.out, "a", encoding="utf-8") as out:
        for turn in range(options.rounds):
            links = options.link[:]
            order.shuffle(links)
            for link in links:
                turns = variants[:]
                order.shuffle(turns)
                for variant in turns:
                    network = Network(options.tag, options.nodes, link, options.rate,
                                      options.buffer_ms, turn, work)
                    try:
                        results = measure(network, variant, options.phase, certs,
                                          options.pin, blackout)
                    except (RuntimeError, subprocess.TimeoutExpired) as error:
                        results = [{"failed": str(error)}]
                    finally:
                        counters = network.close()
                    for result in results:
                        result.update(variant=variant["name"], settings=variant["text"], link=link,
                                      round=turn, commit=commit, network=counters,
                                      rate_mbit=options.rate)
                        out.write(json.dumps(result) + "\n")
                    out.flush()


if __name__ == "__main__":
    main()
