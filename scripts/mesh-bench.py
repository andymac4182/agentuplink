#!/usr/bin/env python3
"""Compare the HTTP versions relays can use between each other.

Linux only, as root: it makes two (or more) network namespaces and joins them
with a virtual cable (`--link veth`) or with a packet simulator that adds
delay, loss and a speed limit (`--link RTT_MS:LOSS_PERCENT`). Nothing leaves
the machine. See docs/relay-mesh-http.md.

Each `--variant` is `name:mode key=value ...`; keys starting with `net.` are
kernel settings inside the namespaces, `tcp-buffer=` sets the TCP ceilings and
the rest go to the benchmark. For a matched HTTP/3 adapter comparison, use
`mode=h3` with `adapter=relay` and `adapter=standalone`. Variants take turns in
every round, in a new order each time.
"""

import argparse
import json
from itertools import zip_longest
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
        self.mtu = int(os.environ.get("MESH_MTU", "1500"))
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
                if self.process.poll() is not None:
                    self.close()
                    raise RuntimeError("mesh-link exited before it was ready")
                time.sleep(0.01)
            names = [f"ml{tag}{node}" for node in range(nodes)]
            for node, name in enumerate(names):
                run("ip", "link", "set", name, "netns", netns(tag, node))
        for node, name in enumerate(names):
            space = netns(tag, node)
            run("ip", "-n", space, "addr", "add", f"10.77.0.{node + 1}/24", "dev", name)
            run("ip", "-n", space, "link", "set", name, "up", "mtu", str(self.mtu))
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
        try:
            if self.process:
                self.process.terminate()
                try:
                    if self.process.wait(timeout=5) == 0:
                        counters = [json.loads(line) for line in self.log.read_text().splitlines()[1:]]
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
        finally:
            for node in range(self.nodes):
                run("ip", "netns", "del", netns(self.tag, node), check=False)
        return counters


def link_error(link, nodes, mtu, counters):
    if link == "veth":
        return None  # No userspace packet simulator on a direct cable.
    if len(counters) != nodes:
        return "missing packet simulator counters"
    for node, row in enumerate(counters):
        if row.get("node") != node or not 0 < row.get("max_packet_bytes", 0) <= mtu:
            return "missing or oversized IP packets in simulator"
        # Configured loss and tail drops are expected. A broken simulator
        # must not pass as an impaired network.
        for field in ("invalid_packets", "queue_drops", "write_errors"):
            if row.get(field) != 0:
                return f"packet simulator error on node {node}: {field}"
    return None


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
    options.setdefault("adapter", "relay")
    # Linux's own defaults, or one ceiling for both directions.
    kernel["net.ipv4.tcp_rmem"] = f"4096 131072 {buffers or 6_291_456}"
    kernel["net.ipv4.tcp_wmem"] = f"4096 16384 {buffers or 4_194_304}"
    return {"name": name, "mode": mode, "kernel": kernel, "options": options, "text": rest}


def validate_variants(parser, variants):
    if not any(variant["options"].get("adapter") == "standalone" for variant in variants):
        return
    if (len(variants) != 2
            or sorted(variant["options"].get("adapter", "relay") for variant in variants)
            != ["relay", "standalone"]
            or any(variant["mode"] != "h3" for variant in variants)):
        parser.error("standalone comparison needs exactly one relay:h3 and one standalone:h3")
    baseline, candidate = variants
    baseline_options = dict(baseline["options"])
    candidate_options = dict(candidate["options"])
    baseline_options.pop("adapter", None)
    candidate_options.pop("adapter", None)
    if (baseline["kernel"] != candidate["kernel"]
            or baseline_options != candidate_options):
        parser.error("HTTP/3 adapter variants must use identical options and link settings")


def trial_error(row, mode, adapter, phase, peers):
    """Return a diagnostic while keeping the measurements on an invalid row."""
    parts = phase.split("+")
    if (row["mode"] != mode or row.get("adapter", "relay") != adapter
            or row["phase"] != phase or len(row["loads"]) != len(parts)):
        return "unexpected mode, adapter, phase or load count"
    options = [dict(field.split("=", 1) for field in part.split(",")[1:] if "=" in field)
               for part in parts]
    duration = max(int(params.get("dur", 5)) for params in options)
    for spec, params, load in zip(parts, options, row["loads"]):
        name = spec.split(",", 1)[0]
        if load["load"] != name or load["errors"] != 0:
            return f"{name}: unexpected load or failed operations"
        if name == "drop":
            continue
        if load["elapsed_ns"] <= 0:
            return f"{name}: empty measurement window"
        if name in ("call", "bulk", "echo") and load["elapsed_ns"] != duration * 1_000_000_000:
            return f"{name}: unexpected measurement window"
        if name == "bulk":
            if load["bytes"] <= 0:
                return "bulk: no progress"
            continue
        # A successful warmup request can complete inside the window while
        # all timed calls are still pending. Require both samples and progress.
        done = load["done"]
        if done <= 0 or load["latency_samples"] <= 0:
            return f"{name}: no completions or no latency samples"
        if name == "transfer":
            if done != peers * int(params.get("n", 3)):
                return "transfer: missing or extra completions"
            transfer_bytes = int(params.get("bytes", 10_000_000))
            if params.get("dir", "down") == "down":
                input_bytes, output_bytes = 0, transfer_bytes
            else:
                input_bytes, output_bytes = transfer_bytes, 0
            size = input_bytes + output_bytes
        elif name == "call":
            input_bytes = int(params.get("in", 256))
            output_bytes = int(params.get("out", 1024))
            size = input_bytes + output_bytes
        elif name == "echo":
            size = 2 * int(params.get("size", 512))
        elif name == "setup":
            if done != peers * int(params.get("n", 20)):
                return "setup: missing or extra completions"
            size = 1280
        else:
            return f"unknown load {name}"
        if load["bytes"] != done * size:
            return f"{name}: inconsistent payload count"
        if name in ("call", "transfer"):
            if load.get("verified_replies") != done:
                return f"{name}: missing independently verified replies"
            if load.get("verified_reply_bytes") != done * output_bytes:
                return f"{name}: inconsistent verified reply bytes"
            if load.get("verified_requests") != done:
                return f"{name}: missing independently verified requests"
            if load.get("verified_request_bytes") != done * input_bytes:
                return f"{name}: inconsistent verified request bytes"
    return None


def client_rows(output, mode, adapter, phases, peers):
    for phase, line in zip_longest(phases, output.splitlines()):
        try:
            row = json.loads(line) if line is not None else {}
            if not isinstance(row, dict):
                raise ValueError("expected an object")
            error = (trial_error(row, mode, adapter, phase, peers)
                     if phase and line else "extra or missing row")
            if error:
                row["failed"] = error
        except (KeyError, TypeError, ValueError) as exc:
            row = {"failed": f"invalid benchmark output: {exc}", "raw": line}
        if phase is not None:
            row.setdefault("phase", phase)
        yield row


def measure(network, variant, phases, certs, pin, blackout):
    network.settings(variant["kernel"])
    options = [part for key, value in variant["options"].items() for part in (f"--{key}", value)]
    adapter = variant["options"].get("adapter", "relay")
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
        for node, client in enumerate(clients):
            timed_out = False
            try:
                output, errors = client.communicate(timeout=300)
            except subprocess.TimeoutExpired:
                timed_out = True
                client.kill()
                output, errors = client.communicate()
                errors = f"timeout after 300 seconds. {errors}"
            for row in client_rows(output, variant["mode"], adapter, phases,
                                   network.nodes - 1):
                if timed_out or client.returncode:
                    row["failed"] = f"client exited {client.returncode}: {errors.strip()}"
                row["client_node"] = node
                results.append(row)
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
    if options.rounds < 1:
        parser.error("--rounds must be positive")
    if not 2 <= options.nodes <= 16:
        parser.error("--nodes must be between 2 and 16")
    if "veth" in options.link and (options.nodes != 2 or options.blackout):
        parser.error("veth connects two nodes and cannot simulate a blackout")
    variants = [parse_variant(text) for text in options.variant]
    validate_variants(parser, variants)
    if os.geteuid() != 0:
        sys.exit("needs root for network namespaces")
    work = pathlib.Path(options.work)
    work.mkdir(parents=True, exist_ok=True)
    certs = work / "certs"
    if not certs.exists():
        run(str(BENCH), "gen", str(certs), "16")
    # Rebuild once per invocation so a reused work directory cannot silently
    # retain a simulator that discards jumbo packets.
    if any(link != "veth" for link in options.link):
        run("cc", "-O2", "-o", str(work / "mesh-link"), str(LINK_SOURCE), "-lpthread")
    source_commit = run("git", "-C", str(ROOT), "rev-parse", "HEAD").strip()
    commit = run("git", "-C", str(ROOT), "rev-parse", "--short=8", source_commit).strip()
    source_clean = not run("git", "-C", str(ROOT), "status", "--porcelain", "--untracked-files=no").strip()
    failures = 0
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
                    issue = link_error(link, options.nodes, network.mtu, counters)
                    for result in results:
                        if issue:
                            result.setdefault("failed", issue)
                        failures += int("failed" in result)
                        result.update(variant=variant["name"], settings=variant["text"], link=link,
                                      round=turn, commit=commit, source_commit=source_commit,
                                      source_clean=source_clean, network=counters,
                                      rate_mbit=options.rate, mtu=network.mtu)
                        out.write(json.dumps(result) + "\n")
                    out.flush()
    if failures:
        sys.exit(f"{failures} invalid benchmark rows. See {options.out}")


if __name__ == "__main__":
    main()
