#!/usr/bin/env python3
"""Three real relays with exits and calls, and one bad link between them.

    cc -O2 -o target/relay-link scripts/relay-link.c -lpthread -lm
    cargo build --release -p tunnel-relay --bin tunnel-relay \\
        -p tunnel-test-harness --example relay_groups
    sudo scripts/relay-faults.py cut --transport http2 --tolerate 1 \\
        --fault '0:1 2 cut=1; 0:2 1 cut=1; 12:* * cut=0'

A fault is SECONDS:COMMAND after five good seconds. The command is a line for
relay-link.c, or `stop N`, `cont N` or `kill N` for the process of relay N,
from 1. Prints how the calls went before, between and after the faults, apart
for each relay's own exits, for the bad link and for the other links, and when
each relay was ready. Needs Linux and root, for a network namespace of its own.
"""

import argparse
import collections
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
SIGNALS = {"stop": signal.SIGSTOP, "cont": signal.SIGCONT, "kill": signal.SIGKILL}
IN_NAMESPACE = "RELAY_FAULTS_IN_NAMESPACE"


def arguments():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("name")
    parser.add_argument("--binaries", type=pathlib.Path, default=ROOT / "target/release")
    parser.add_argument("--link", type=pathlib.Path, default=ROOT / "target/relay-link")
    parser.add_argument(
        "--output",
        type=pathlib.Path,
        default=pathlib.Path(tempfile.gettempdir()) / "relay-faults",
    )
    parser.add_argument("--transport", default="http3", help="one, or several with commas")
    parser.add_argument("--congestion", default="cubic", choices=["cubic", "bbr"])
    parser.add_argument("--tolerate", type=int, default=0, help="unreachable peers")
    parser.add_argument("--links", type=int, default=0, help="cluster.peer_links")
    parser.add_argument("--fault", default="")
    parser.add_argument("--always", default="", help="link settings from the start")
    parser.add_argument("--bad", default="1-2", help="pairs counted as the bad link")
    parser.add_argument("--rps", type=int, default=150)
    parser.add_argument("--exits", type=int, default=30)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--patience", type=int, default=15)
    return parser.parse_args()


def percentile(values, part):
    if not values:
        return None
    return round(sorted(values)[min(len(values) - 1, int(len(values) * part))] * 1000, 1)


class Run:
    def __init__(self, options):
        self.options = options
        self.directory = options.output / options.name
        shutil.rmtree(self.directory, ignore_errors=True)
        options.output.mkdir(parents=True, exist_ok=True)
        with open(f"{self.directory}.link", "w") as log:
            self.link = subprocess.Popen(
                [options.link, "3"], stdin=subprocess.PIPE, stdout=log, text=True, bufsize=1
            )
        time.sleep(0.2)
        self.events = []
        self.ready = []
        self.over = threading.Event()

    def tell(self, line):
        self.link.stdin.write(line.strip() + "\n")

    def group(self):
        options = self.options
        names = [f'"{name}"' for name in options.transport.split(",")]
        listed = names[0] if len(names) == 1 else f"[{', '.join(names)}]"
        cluster = [
            f"peer_transport = {listed}",
            f"peer_accept = {listed}",
            f'peer_congestion = "{options.congestion}"',
        ]
        if options.tolerate:
            cluster.append(f"tolerated_unreachable_peers = {options.tolerate}")
        if options.links:
            cluster.append(f"peer_links = {options.links}")
        given = {
            "binaries": options.binaries,
            "directory": self.directory,
            "relays": 3,
            "exits": options.exits,
            "rps": options.rps,
            "connect-rate": 60,
            "seconds": options.seconds,
            "ready-seconds": 60,
            "placement": "fixed",
            "patience": options.patience,
            "samples": f"{self.directory}.samples",
            "peer-network": "linked",
            "cluster-settings": "\n".join(cluster) + "\n",
        }
        command = [options.binaries / "examples/relay_groups"]
        for name, value in given.items():
            command += [f"--{name}", str(value)]
        return command

    def process(self, relay):
        config = f"{self.directory}/g0/g0r{relay - 1}.toml"
        found = subprocess.run(
            ["pgrep", "-f", f"tunnel-relay serve --config {config}"],
            capture_output=True,
            text=True,
            check=True,
        )
        return int(found.stdout.split()[0])

    def play(self):
        time.sleep(5)
        began = time.time()
        for fault in filter(None, map(str.strip, self.options.fault.split(";"))):
            at, command = fault.split(":", 1)
            time.sleep(max(0, began + float(at) - time.time()))
            words = command.split()
            if words[0] in SIGNALS:
                os.kill(self.process(int(words[1])), SIGNALS[words[0]])
            else:
                self.tell(command)
            self.events.append((time.time(), command))

    def is_ready(self, relay):
        address = f"http://127.0.0.1:{10009 + 4 * relay}/metrics"
        answer = subprocess.run(
            ["curl", "-qs", "--max-time", "0.5", address], capture_output=True, text=True
        )
        value = re.search(r"^tunnel_relay_ready(?:\{.*?\})? (\S+)", answer.stdout, re.M)
        return int(float(value[1])) if value else None

    def watch(self):
        while not self.over.wait(0.25):
            now = [self.is_ready(relay) for relay in (1, 2, 3)]
            if not self.ready or self.ready[-1][1] != now:
                self.ready.append((time.time(), now))

    def run(self):
        for line in filter(None, self.options.always.split(";")):
            self.tell(line)
        with open(f"{self.directory}.err", "w") as errors:
            group = subprocess.Popen(
                self.group(), stdout=subprocess.PIPE, stderr=errors, text=True
            )
        try:
            for line in group.stdout:
                event = json.loads(line)
                if event["event"] == "exits":
                    print("exits up", event["facts"]["up"])
                    for work in (self.watch, self.play):
                        threading.Thread(target=work, daemon=True).start()
            group.wait()
        finally:
            self.over.set()
            self.link.kill()
            group.kill()

    def report(self):
        with open(f"{self.directory}.samples") as samples:
            calls = [json.loads(line) for line in samples]
        # The exits stop with the calls, so the last ones say nothing.
        end = max(call[0] for call in calls) - 0.6
        calls = [call for call in calls if call[0] < end]
        first = self.events[0][0] if self.events else end
        last = self.events[-1][0] if self.events else end
        print("faults", [(round(at - first, 2), what) for at, what in self.events])
        bad = {tuple(map(int, pair.split("-"))) for pair in self.options.bad.split(",")}
        bad |= {(there, here) for here, there in bad}

        def kind(call):
            entry, owner = call[2] + 1, call[3] % 3 + 1
            if entry == owner:
                return "own"
            return "bad link" if (entry, owner) in bad else "other links"

        spans = [("before", 0, first), ("between", first, last), ("after", last, end)]
        for name in ("own", "bad link", "other links"):
            for label, begin, until in spans:
                if begin == until:
                    continue
                asked = [c for c in calls if kind(c) == name and begin <= c[0] < until]
                took = [c[1] - c[0] for c in asked if c[4] == 200]
                failed = [c for c in asked if c[4] != 200]
                line = (
                    f"{name:11} {label:7} asked {len(asked):5} answered {len(took):5}"
                    f" ms p50 {percentile(took, 0.5)} p99 {percentile(took, 0.99)}"
                    f" max {percentile(took, 1)}"
                )
                if failed:
                    why = collections.Counter(f"{c[4]} {c[5]}" for c in failed)
                    waits = [c[1] - c[0] for c in failed]
                    line += (
                        f" | failed {dict(why.most_common(4))} after ms"
                        f" {percentile(waits, 0.5)}/{percentile(waits, 1)}, asked"
                        f" {min(c[0] for c in failed) - first:.1f} to"
                        f" {max(c[0] for c in failed) - first:.1f} s"
                    )
                print(line)
        print("ready", [(round(at - first, 1), now) for at, now in self.ready[:14]])


def main():
    options = arguments()
    if IN_NAMESPACE not in os.environ:
        os.environ[IN_NAMESPACE] = "1"
        alone = ["unshare", "-n", "-m", "--propagation", "private"]
        os.execvp(alone[0], [*alone, sys.executable, "-u", *sys.argv])
    # Both ends of a link are on this machine, and its packets come in through
    # a device that no route to their sender leads to.
    for name in ("all", "default"):
        pathlib.Path(f"/proc/sys/net/ipv4/conf/{name}/rp_filter").write_text("0")
    run = Run(options)
    run.run()
    run.report()


if __name__ == "__main__":
    main()
