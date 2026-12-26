#!/usr/bin/env python3
"""Hold a whole relay's worth of exits on this computer and measure the relay.

Runs the real `tunnel-relay serve` against a disposable Redis with TLS, and
exits over WebSocket, MASQUE over HTTP/2, MASQUE over HTTP/3 and T3 Connect.
Build first:

  cargo build --release --locked -p tunnel-relay
  cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet

T3's connectors look up the fleet's names, so the computer has to know them:

  echo '127.0.0.1 home.fleet.test relay.fleet.test' >> /etc/hosts

Each step prints one line of JSON. docs/relay-capacity.md says what they mean.

With --relay-ssh the relay and its Redis run on another computer, which has the
same checkout and builds at the same paths; the exits, the callers and the
service stay here. docs/capacity-ec2-run.md does that on two rented servers.
"""

import argparse
import contextlib
import json
import os
from pathlib import Path
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
KINDS = ("ws", "h2", "h3", "t3")
TICK = os.sysconf("SC_CLK_TCK")
# glibc's own threshold grows, and then the large and mostly unused receive
# buffer of each HTTP/3 exit would be filled with zeros. One exit alone would
# not notice, and the relay has one such buffer for all.
EXITS_ENVIRONMENT = {**os.environ, "MALLOC_MMAP_THRESHOLD_": "131072", "MALLOC_ARENA_MAX": "2"}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for kind in KINDS:
        parser.add_argument(f"--{kind}", type=int, default=0, help=f"exits over {kind}")
    parser.add_argument("--steps", default="1", help="fractions of the fleet to measure at, like 0.25,0.5,1")
    parser.add_argument("--rate", type=int, default=100, help="exits started per second, all kinds together")
    parser.add_argument("--per-process", type=int, default=2500, help="exits in one process")
    parser.add_argument("--idle", type=int, default=20, help="seconds to measure without calls")
    parser.add_argument("--calls", default="", help="calls like 1000x256/256 as rate x up/down, comma separated")
    parser.add_argument("--call-seconds", type=int, default=20)
    parser.add_argument("--few", type=int, default=2, help="busy exits of each kind in the second round of calls")
    parser.add_argument("--callers", type=int, default=256)
    parser.add_argument("--restart", choices=["none", "kill", "stop"], default="none")
    parser.add_argument("--drop", action="store_true",
                        help="end one process with all its exits at once, as when a network goes")
    parser.add_argument("--restart-seconds", type=int, default=600)
    parser.add_argument("--settings", default="", help="lines for the top of the relay's configuration")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    parser.add_argument("--out", type=Path, help="also write the lines here")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
    parser.add_argument("--relay-ssh", default="", help="run the relay there, like ubuntu@10.0.0.5")
    parser.add_argument("--host", default="127.0.0.1", help="the relay's address, private to the two computers")
    parser.add_argument("--sources", default="", help="addresses of this computer that callers use, comma separated")
    parser.add_argument("--relay-side", action="store_true", help=argparse.SUPPRESS)
    return parser.parse_args()


def usage(pid):
    """What one process holds: seconds of CPU, MiB and open files."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    return {
        "cpu": (int(fields[11]) + int(fields[12])) / TICK,
        "mib": int(status["VmRSS"].split()[0]) / 1024,
        "peak_mib": int(status["VmHWM"].split()[0]) / 1024,
        "files": len(os.listdir(f"/proc/{pid}/fd")),
    }


def machine():
    """Seconds that this computer's processors worked, the system's own included."""
    fields = [int(it) for it in Path("/proc/stat").read_text().split("\n", 1)[0].split()[1:9]]
    return {"cpu": (sum(fields) - fields[3] - fields[4]) / TICK}


class Side:
    """The programs that this script started on one computer."""

    def __init__(self, options, directory):
        self.options = options
        self.directory = directory
        self.logs = options.log or directory / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.children = []

    def spawn(self, name, command, **more):
        log = open(self.logs / f"{name}.log", "ab")
        child = subprocess.Popen([str(it) for it in command], stderr=log, stdout=more.pop("stdout", log),
                                 stdin=subprocess.DEVNULL, **more)
        self.children.append(child)
        return child

    def program(self, *words):
        return [self.options.program, words[0], "--dir", self.directory, *words[1:]]

    def run(self, *words):
        done = subprocess.run([str(it) for it in self.program(*words)], capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"{words[0]}: {done.stderr[-2000:]}")
        return done.stdout

    def until(self, ready, seconds, what):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if ready():
                return
            for child in self.children:
                if child.poll() is not None and child.returncode:
                    raise SystemExit(f"a program ended while waiting for {what}: {child.args[:2]}; see {self.logs}")
            time.sleep(0.1)
        raise SystemExit(f"no {what} after {seconds} s; see {self.logs}")

    def stop(self):
        for child in reversed(self.children):
            if child.poll() is None:
                child.kill()
        for child in self.children:
            child.wait()


class RelaySide(Side):
    """The relay and its Redis."""

    def prepare(self):
        self.run("prepare", "--step", "files", "--host", self.options.host,
                 "--settings", self.options.settings + "\n")
        self.plan = json.loads((self.directory / "plan.json").read_text())
        self.redis = self.spawn("redis", ["redis-server", self.directory / "redis/redis.conf"])
        self.until(lambda: self.redis_command("PING") == "PONG", 10, "Redis")
        started = time.monotonic()
        counts = [word for kind in KINDS for word in (f"--{kind}", str(getattr(self.options, kind)))]
        self.run("prepare", "--step", "catalog", *counts)
        return round(time.monotonic() - started, 1)

    def redis_command(self, *words):
        """One command on a connection of its own, without a client library."""
        context = ssl.create_default_context(cafile=str(self.directory / "public-ca.pem"))
        # The fleet's CA is as small as rustls takes one.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        try:
            plain = socket.create_connection(("127.0.0.1", self.plan["redis_port"]), 5)
            with context.wrap_socket(plain, server_hostname="localhost") as sock:
                sock.settimeout(10)
                sock.sendall(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w.encode()) for w in words))
                stream = sock.makefile("rb")
                head = stream.readline().strip()
                if head[:1] == b"$":
                    return stream.read(int(head[1:])).decode()
                return head[1:].decode()
        except OSError:
            return ""

    def start_relay(self):
        environment = {**os.environ, "RUST_LOG": os.environ.get("RELAY_LOG", "warn")}
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", self.directory / "relay.toml"],
                                env=environment)
        port = json.loads((self.directory / "fleet.json").read_text())["public_port"]

        def listening():
            with contextlib.suppress(OSError):
                socket.create_connection((self.options.host, port), 1).close()
                return True
            return False

        self.until(listening, 60, "relay")

    def running(self):
        return self.relay.poll() is None

    def end_relay(self, how):
        self.relay.send_signal(signal.SIGKILL if how == "kill" else signal.SIGTERM)
        self.relay.wait()
        self.children.remove(self.relay)

    def sample(self):
        info = self.redis_command("INFO")
        values = dict(line.split(":", 1) for line in info.splitlines() if ":" in line and line[0] != "#")
        return {
            "at": time.monotonic(),
            "relay": usage(self.relay.pid),
            "redis": usage(self.redis.pid),
            "relay_machine": machine(),
            "counters": {"commands": int(values["total_commands_processed"]),
                         "mib": int(values["used_memory"]) / 2**20},
        }


def serve_relay_side():
    """Do what the other computer asks, one line of JSON for each call."""
    asked = json.loads(sys.stdin.readline())
    options = argparse.Namespace(**asked["options"])
    options.relay, options.program = Path(options.relay), Path(options.program)
    directory = Path(asked["directory"])
    directory.mkdir(mode=0o700)
    options.log = Path.home() / "relay-fleet-logs"
    side = RelaySide(options, directory)
    try:
        print(json.dumps({"result": None}), flush=True)
        for line in sys.stdin:
            name, words = json.loads(line)
            try:
                answer = {"result": getattr(side, name)(*words)}
            except SystemExit as error:
                answer = {"error": str(error)}
            print(json.dumps(answer), flush=True)
    finally:
        side.stop()
        shutil.rmtree(directory)


class FarRelaySide:
    """[`RelaySide`] on another computer, through one ssh session."""

    def __init__(self, options, directory):
        self.ssh = ["ssh", "-o", "BatchMode=yes", options.relay_ssh]
        self.directory = directory
        self.process = subprocess.Popen([*self.ssh, "python3", str(Path(__file__).resolve()), "--relay-side"],
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        plain = {name: str(value) if isinstance(value, Path) else value for name, value in vars(options).items()}
        self.ask({"directory": str(directory), "options": plain})

    def ask(self, what):
        self.process.stdin.write(json.dumps(what) + "\n")
        self.process.stdin.flush()
        line = self.process.stdout.readline()
        if not line:
            raise SystemExit("the relay's computer went away")
        answer = json.loads(line)
        if "error" in answer:
            raise SystemExit(answer["error"])
        return answer["result"]

    def __getattr__(self, name):
        return lambda *words: self.ask([name, words])

    def prepare(self):
        seconds = self.ask(["prepare", []])
        pack = subprocess.Popen([*self.ssh, "tar", "-C", str(self.directory), "--exclude=./redis", "--exclude=./state",
                                 "--exclude=./logs", "-cf", "-", "."], stdout=subprocess.PIPE)
        subprocess.run(["tar", "-C", str(self.directory), "-xf", "-"], stdin=pack.stdout, check=True)
        if pack.wait():
            raise SystemExit("could not copy the fleet's files")
        return seconds

    def stop(self):
        self.process.stdin.close()
        self.process.wait()


class Fleet(Side):
    def __init__(self, options, directory):
        super().__init__(options, directory)
        self.exits = []
        self.relay = (FarRelaySide if options.relay_ssh else RelaySide)(options, directory)

    def report(self, step, **values):
        line = json.dumps({"step": step, **values})
        print(line, flush=True)
        if self.options.out:
            with open(self.options.out, "a") as out:
                out.write(line + "\n")

    def prepare(self):
        self.report("prepared", seconds=self.relay.prepare())
        self.origin = self.spawn("origin", self.program("origin"))
        self.relay.start_relay()

    def counts(self):
        """The newest line of every process that holds exits."""
        total = {}
        for _, kind, path in self.exits:
            with open(path, "rb") as text:
                text.seek(0, 2)
                text.seek(max(0, text.tell() - 1024))
                lines = text.read().split(b"\n")
            if len(lines) < 2 or not lines[-2].startswith(b"{"):
                continue
            newest = json.loads(lines[-2])
            for name in ("ready", "connects", "losses", "ended"):
                total[name] = total.get(name, 0) + newest[name]
            total[kind] = total.get(kind, 0) + newest["ready"]
        return total

    def grow(self, wanted, held):
        """Start exits until there are `wanted` of each kind."""
        missing = {kind: wanted[kind] - held[kind] for kind in KINDS}
        everything = sum(missing.values())
        started = time.monotonic()
        before = self.snapshot()
        for kind in KINDS:
            start = held[kind]
            groups = -(-missing[kind] // self.options.per_process)
            while start < wanted[kind]:
                count = min(self.options.per_process, wanted[kind] - start)
                rate = max(1, self.options.rate * missing[kind] // everything // groups)
                path = self.logs / f"exits-{kind}-{start}.jsonl"
                child = self.spawn(f"exits-{kind}-{start}", self.program(
                    "exits", "--kind", kind, "--from", start, "--count", count, "--rate", rate),
                    stdout=open(path, "wb"), env=EXITS_ENVIRONMENT)
                self.exits.append((child, kind, path))
                start += count
        target = sum(wanted.values())
        ready, at = 0, time.monotonic()
        while (counts := self.counts()).get("ready", 0) < target:
            if counts.get("ready", 0) > ready:
                ready, at = counts["ready"], time.monotonic()
            if time.monotonic() - at > 45 or not self.relay.running():
                break
            time.sleep(0.25)
        self.report("connected", wanted=target, took=round(time.monotonic() - started, 1), exits=self.counts(),
                    **self.compare(before, self.snapshot()))
        return self.counts().get("ready", 0) >= target

    def snapshot(self):
        exits = [usage(child.pid) for child, _, _ in self.exits if child.poll() is None]
        return {
            **self.relay.sample(),
            "here": time.monotonic(),
            "load_machine": machine(),
            "exits": {name: sum(one[name] for one in exits) for name in ("cpu", "mib", "files")},
        }

    @staticmethod
    def compare(before, after):
        def rate(name, clock="at"):
            return round((after[name]["cpu"] - before[name]["cpu"]) / (after[clock] - before[clock]), 3)

        return {
            "relay_mib": round(after["relay"]["mib"]),
            "relay_peak_mib": round(after["relay"]["peak_mib"]),
            "relay_cores": rate("relay"),
            "relay_files": after["relay"]["files"],
            "relay_machine_cores": rate("relay_machine"),
            "redis_cores": rate("redis"),
            "redis_mib": round(after["counters"]["mib"]),
            "redis_commands_per_second": round(
                (after["counters"]["commands"] - before["counters"]["commands"]) / (after["at"] - before["at"])),
            "exits_cores": rate("exits", "here"),
            "exits_mib": round(after["exits"]["mib"]),
            "load_machine_cores": rate("load_machine", "here"),
        }

    def idle(self):
        before, counted = self.snapshot(), self.counts()
        time.sleep(self.options.idle)
        after = self.counts()
        self.report("idle", seconds=self.options.idle, exits=after, lost=after["losses"] - counted["losses"],
                    **self.compare(before, self.snapshot()))

    def call(self, held):
        for asked in filter(None, self.options.calls.split(",")):
            rate, sizes = asked.split("x")
            up, down = sizes.split("/")
            for spread in ("many", "few"):
                counts = {kind: held[kind] if spread == "many" else min(held[kind], self.options.few)
                          for kind in KINDS}
                before, counted = self.snapshot(), self.counts()
                words = [word for kind, count in counts.items() for word in (f"--{kind}", count)]
                result = json.loads(self.run("call", *words, "--rate", rate, "--up", up, "--down", down,
                                             "--seconds", self.options.call_seconds,
                                             "--callers", self.options.callers,
                                             "--sources", self.options.sources))
                after = self.counts()
                self.report("calls", spread=spread, **result, lost=after["losses"] - counted["losses"],
                            **self.compare(before, self.snapshot()))

    def drop(self):
        """End one process's exits together. The others must not notice."""
        child, kind, path = self.exits.pop(0)
        gone = json.loads(open(path, "rb").read().split(b"\n")[-2])["ready"]
        before, counted = self.snapshot(), self.counts()
        self.children.remove(child)
        child.kill()
        child.wait()
        time.sleep(10)
        after = self.counts()
        self.report("dropped", gone=gone, kind=kind, exits=after, lost=after["losses"] - counted["losses"],
                    **self.compare(before, self.snapshot()))

    def restart(self, held):
        """End the relay, start it at once and wait for every exit."""
        target = sum(held.values())
        connects = self.counts()["connects"]
        started = time.monotonic()
        self.relay.end_relay(self.options.restart)
        ended = time.monotonic() - started
        self.relay.start_relay()
        serving = time.monotonic() - started
        before, back = self.snapshot(), {}
        while time.monotonic() - started < self.options.restart_seconds:
            counts = self.counts()
            fresh = counts["connects"] - connects
            for share in (50, 90, 99, 100):
                if share not in back and fresh >= target * share / 100 and (share < 100 or counts["ready"] >= target):
                    back[share] = round(time.monotonic() - started, 1)
            if 100 in back:
                break
            time.sleep(0.25)
        self.report("restarted", how=self.options.restart, ended=round(ended, 1), serving=round(serving, 1),
                    back_seconds=back, exits=self.counts(), **self.compare(before, self.snapshot()))

    def stop(self):
        super().stop()
        self.relay.stop()


def main():
    options = arguments()
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    if options.relay_side:
        return serve_relay_side()
    directory = Path(tempfile.mkdtemp(prefix="relay-fleet-"))
    fleet = Fleet(options, directory)
    try:
        fleet.report("start", files_each=hard, cores=os.cpu_count(),
                     **{kind: getattr(options, kind) for kind in KINDS})
        fleet.prepare()
        held = dict.fromkeys(KINDS, 0)
        for step in options.steps.split(","):
            wanted = {kind: round(getattr(options, kind) * float(step)) for kind in KINDS}
            whole = fleet.grow(wanted, held)
            held = wanted
            if not fleet.relay.running():
                raise SystemExit("the relay ended")
            fleet.idle()
            fleet.call(held)
            if not whole:
                break
        if options.drop:
            fleet.drop()
        elif options.restart != "none":
            fleet.restart(held)
            fleet.idle()
    finally:
        fleet.stop()
        shutil.rmtree(directory)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    main()
