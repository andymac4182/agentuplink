#!/usr/bin/env python3
"""Three real relays with exits and calls, and one bad link between them.

    cc -O2 -o target/relay-link scripts/relay-link.c -lpthread -lm
    cargo build --release -p tunnel-relay --bin tunnel-relay \\
        -p tunnel-test-harness --example relay_groups
    sudo scripts/relay-faults.py cut --transport http2 --tolerate 1 \\
        --fault '0:1 2 cut=1; 0:2 1 cut=1; 12:* * cut=0'

A fault is SECONDS:COMMAND after five good seconds. The command is a line for
relay-link.c, or `stop N`, `cont N` or `kill N` for the process of relay N,
from 1. With --clocks and the library of scripts/clock-stop.c, `suspend N` and
`resume N` do so as for a machine whose monotonic clock stands still meanwhile,
`resume N late` leaves its wall clock behind too, and `settime N` sets that.
With --owners, exits connect again through a load balancer, and a
command can also be `redis N cut` or `redis N ok` for relay N's way to Redis
(what waits in between arrives late), `stopcopy K` or `contcopy K`, or
`step TEXT` for a step of relay_groups/script.rs, which counts from 0. It then
says of every call that an exit served whether the relay that brought it owned
that exit in Redis, whether any call was served twice, and whether one that was
served was reported as not sent.

With --split, two relays that both live lose the link between them for 15 s
while Redis stays up. Fails unless each serves its own exits throughout, refuses
the other's at once from 2 s on, and serves all again 2 s after the link is back.
With --owners or --split it also fails when an exit had two relays, or a call was
served twice or wrongly reported as not sent.

Prints how the calls went before, between and after the faults, apart
for each relay's own exits, for the bad link and for the other links, and when
each relay was ready. Needs Linux and root, for a network namespace of its own.
"""

import argparse
import asyncio
import bisect
import collections
import json
import os
import pathlib
import re
import shutil
import signal
import struct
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
    parser.add_argument("--tolerate", type=int, help="unreachable peers, not the default")
    parser.add_argument("--links", type=int, default=0, help="cluster.peer_links")
    parser.add_argument("--fault", default="")
    parser.add_argument("--always", default="", help="link settings from the start")
    parser.add_argument("--bad", default="1-2", help="pairs counted as the bad link")
    parser.add_argument("--relays", type=int, default=3)
    parser.add_argument("--rps", type=int, default=150)
    parser.add_argument("--exits", type=int, default=30)
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--patience", type=int, default=15)
    parser.add_argument("--clocks", type=pathlib.Path)
    parser.add_argument("--owners", action="store_true")
    parser.add_argument("--split", action="store_true")
    parser.add_argument("--held", type=int, default=0, help="exits only copies hold")
    options = parser.parse_args()
    if options.split:
        options.owners, options.relays, options.seconds = True, 2, 25
        options.fault = "0:1 2 cut=1; 0:2 1 cut=1; 15:* * cut=0"
    return options


def percentile(values, part):
    if not values:
        return None
    return round(sorted(values)[min(len(values) - 1, int(len(values) * part))] * 1000, 1)


class RedisWays:
    """A way to Redis for each relay, which can stop and go on."""

    def __init__(self, ports):
        self.ports = ports
        self.open = {}
        self.loop = asyncio.new_event_loop()
        threading.Thread(target=self.loop.run_forever, daemon=True).start()
        asyncio.run_coroutine_threadsafe(self.listen(), self.loop).result()

    async def listen(self):
        for relay, port in enumerate(self.ports, 1):
            self.open[relay] = asyncio.Event()
            self.open[relay].set()

            async def joined(reader, writer, way=self.open[relay]):
                await way.wait()
                there = await asyncio.open_connection("127.0.0.1", 10000)
                await asyncio.gather(
                    self.copy(reader, there[1], way), self.copy(there[0], writer, way)
                )

            await asyncio.start_server(joined, "127.0.0.1", port)

    @staticmethod
    async def copy(reader, writer, way):
        try:
            while data := await reader.read(65536):
                await way.wait()
                writer.write(data)
                await writer.drain()
        except OSError:
            pass
        writer.close()

    def set(self, relay, word):
        way = self.open[relay]
        self.loop.call_soon_threadsafe(way.clear if word == "cut" else way.set)


class Run:
    def __init__(self, options):
        self.options = options
        self.directory = options.output / options.name
        shutil.rmtree(self.directory, ignore_errors=True)
        options.output.mkdir(parents=True, exist_ok=True)
        with open(f"{self.directory}.link", "w") as log:
            self.link = subprocess.Popen(
                [options.link, str(options.relays + 1)], stdin=subprocess.PIPE, stdout=log, text=True, bufsize=1
            )
        time.sleep(0.2)
        self.events = []
        self.ready = []
        self.over = threading.Event()
        self.copies = {}
        self.wrong = []
        self.suspended = {}
        self.clocks = pathlib.Path(f"{self.directory}.clocks")
        self.group_process = None
        self.redis = RedisWays(range(10101, 10101 + options.relays)) if options.owners else None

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
        if options.tolerate is not None:
            cluster.append(f"tolerated_unreachable_peers = {options.tolerate}")
        if options.links:
            cluster.append(f"peer_links = {options.links}")
        given = {
            "binaries": options.binaries,
            "directory": self.directory,
            "relays": options.relays,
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
        if options.owners:
            given |= {
                "placement": "same",
                "seconds": 2,
                "stop": "script",
                "held": options.held,
                "witness": f"{self.directory}.witness",
                "redis-ports": ",".join(map(str, self.redis.ports)),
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
            elif words[0] in ("suspend", "resume", "settime"):
                self.suspend(self.process(int(words[1])), words)
            elif words[0] in ("stopcopy", "contcopy"):
                os.kill(self.copies[int(words[1])], SIGNALS[words[0][:4]])
            elif words[0] == "redis":
                self.redis.set(int(words[1]), words[2])
            elif words[0] == "step":
                self.step(command.split(maxsplit=1)[1])
            else:
                self.tell(command)
            self.events.append((time.time(), command))

        if self.options.owners:
            time.sleep(max(0, began + self.options.seconds - time.time()))
            self.step("end")

    def suspend(self, process, words):
        if words[0] == "suspend":
            os.kill(process, signal.SIGSTOP)
            self.suspended[process] = time.monotonic_ns()
            return
        behind = 0
        if words[0] == "resume":
            behind = time.monotonic_ns() - self.suspended[process]
            self.suspended[process] = behind
        wall = behind if words[-1] == "late" else 0
        with open(self.clocks / str(process), "r+b") as numbers:
            numbers.write(struct.pack("qq", behind or self.suspended[process], wall))
        os.kill(process, signal.SIGCONT)

    def step(self, line):
        self.group_process.stdin.write(line + "\n")
        self.group_process.stdin.flush()

    def is_ready(self, relay):
        address = f"http://127.0.0.1:{10009 + 4 * relay}/metrics"
        answer = subprocess.run(
            ["curl", "-qs", "--max-time", "0.5", address], capture_output=True, text=True
        )
        value = re.search(r"^tunnel_relay_ready(?:\{.*?\})? (\S+)", answer.stdout, re.M)
        return int(float(value[1])) if value else None

    def watch(self):
        options = self.options
        while not self.over.wait(0.25):
            now = [self.is_ready(relay) for relay in range(1, options.relays + 1)]
            if not self.ready or self.ready[-1][1] != now:
                self.ready.append((time.time(), now))

    def run(self):
        for line in filter(None, self.options.always.split(";")):
            self.tell(line)
        environment = dict(os.environ)
        if self.options.clocks:
            shutil.rmtree(self.clocks, ignore_errors=True)
            self.clocks.mkdir()
            environment |= {
                "LD_PRELOAD": str(self.options.clocks.resolve()),
                "CLOCK_STOP_DIR": str(self.clocks),
            }
        with open(f"{self.directory}.err", "w") as errors:
            group = subprocess.Popen(
                self.group(),
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                env=environment,
                text=True,
            )
        self.group_process = group
        try:
            for line in group.stdout:
                event = json.loads(line)
                if event["event"] == "exits":
                    print("exits up", event["facts"]["up"])
                    for work in (self.watch, self.play):
                        threading.Thread(target=work, daemon=True).start()
                if event["event"] == "copy":
                    self.copies[event["facts"]["name"]] = event["facts"]["process"]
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
            entry, owner = call[2] + 1, call[3] % self.options.relays + 1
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


    def split(self, calls, owner):
        cut, healed = self.events[0][0], self.events[-1][0]
        spans = [("cut", cut, healed), ("after", healed, float("inf"))]
        for label, begin, until in spans:
            for own in (True, False):
                asked = [
                    c for c in calls if begin <= c[0] < until and (owner.get(c[3]) == c[2]) == own
                ]
                failed = [c for c in asked if c[4] != 200]
                late = [c for c in failed if c[0] > begin + 2]
                waits = [c[1] - c[0] for c in late]
                print(
                    f"{label}: {'its own' if own else "the other relay's"} exits, asked"
                    f" {len(asked)}, failed {len(failed)}, from 2 s on {len(late)}"
                    f" within ms {percentile(waits, 1)}"
                )
                if not asked:
                    self.wrong.append(f"{label}: nothing was asked")
                if own and failed:
                    self.wrong.append(f"{label}: a relay failed its own exits")
                if label == "after" and late:
                    self.wrong.append("calls failed 2 s after the link was back")
                if label == "cut" and not own:
                    unclear = [c for c in late if c[5] != "PEER_UNAVAILABLE not_dispatched"]
                    if unclear or max(waits, default=9) > 0.25:
                        self.wrong.append(f"a refusal was slow or unclear: {unclear[:3]}")

    def owners(self):
        """Compare what the exits served with who owned them in Redis."""
        with open(f"{self.directory}.witness") as lines:
            said = [json.loads(line) for line in lines]
        with open(f"{self.directory}.samples") as samples:
            calls = [json.loads(line) for line in samples]
        # The exits stop with the calls, so the last ones say nothing.
        end = max(call[0] for call in calls) - 0.6
        calls = [call for call in calls if call[0] < end]
        first = self.events[0][0] if self.events else 0
        owned, sessions, copies = (collections.defaultdict(list) for _ in range(3))
        revoked = {}
        for at, kind, *facts in said:
            if kind == "owner":
                owned[facts[0]].append((at, facts[1]))
            elif kind == "session":
                sessions[facts[0]].append((at, facts[1]))
            elif kind == "copy":
                copies[facts[2]] = facts[1]
            elif kind == "revoked":
                revoked[facts[0]] = at

        def then(line, at):
            place = bisect.bisect_right(line, (at, [chr(0x10FFFF)])) - 1
            return line[place][1] if place >= 0 else None

        served = [(at, *facts) for at, kind, *facts in said if kind == "served"]
        for exit_, at in revoked.items():
            late = [when - at for when, path, _ in served if path.endswith(f"/{exit_}")]
            print(f"exit {exit_}, revoked {at - first:.2f} s, served last {max(late):.3f} s later")
        times = collections.Counter(path for _, path, _ in served)
        wrong = collections.defaultdict(list)
        for at, path, copy in served:
            exit_ = int(path.rsplit("/", 1)[1])
            if not owned[exit_] or at < owned[exit_][0][0]:
                continue
            relay = copies[copy] if copy else then(sessions[exit_], at)
            # The owner is read every 40 ms, and a call takes a moment.
            near = [then(owned[exit_], at + shift) for shift in (-0.3, -0.1, 0, 0.1)]
            if not any(owner and owner[0].endswith(f"r{relay}") for owner in near):
                wrong[exit_, relay, copy].append((round(at - first, 2), near[2]))
        print("served", len(served), "twice", sum(1 for n in times.values() if n > 1))
        print("served by a relay that was not the owner", sum(map(len, wrong.values())))
        for (exit_, relay, copy), cases in list(wrong.items())[:12]:
            print(f"  exit {exit_} relay {relay} copy {copy}: {len(cases)} from {cases[0]} to {cases[-1]}")
        lies = [c for c in calls if c[4] != 200 and times[c[6]] and "not_dispatched" in c[5]]
        print("served but reported as not sent", len(lies), lies[:3])
        unsure = sum(1 for c in calls if c[4] != 200 and times[c[6]] and c not in lies)
        print("served, and the caller got no answer", unsure)
        if wrong or lies or any(n > 1 for n in times.values()):
            self.wrong.append("an exit had two relays, or a call ran twice or was denied")
        if self.options.split:
            self.split(calls, {e: int(line[0][1][0][-1]) for e, line in owned.items() if line[0][1]})
        for copy, relay in copies.items():
            of_copy = [round(at - first, 2) for at, _, name in served if name == copy]
            span = f"{of_copy[0]} to {of_copy[-1]}" if of_copy else "never"
            print(f"copy {copy} at relay {relay}: served {len(of_copy)}, {span}")
        for exit_ in list(range(self.options.held)) + sorted(owned)[-3:]:
            changes = [(round(at - first, 1), owner) for at, owner in owned[exit_]]
            print(f"owner of exit {exit_}", changes[:10])
        spans = [("before", 0, first), ("from then", first, float("inf"))]
        for label, begin, until in spans:
            for relay in range(self.options.relays):
                asked = [c for c in calls if c[2] == relay and begin <= c[0] < until]
                failed = collections.Counter(f"{c[4]} {c[5]}" for c in asked if c[4] != 200)
                print(f"{label} asked relay {relay}: {len(asked)}, failed", dict(failed.most_common(5)))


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
    if options.owners:
        run.owners()
        print("faults", [(round(at - run.events[0][0], 1), what) for at, what in run.events])
        first = run.events[0][0] if run.events else 0
        print("ready", [(round(at - first, 1), now) for at, now in run.ready[:20]])
    else:
        run.report()
    if run.wrong:
        sys.exit("WRONG: " + "; ".join(run.wrong))


if __name__ == "__main__":
    main()
