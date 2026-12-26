#!/usr/bin/env python3
"""Hold a whole relay's worth of exits on this computer and measure the relay.

Runs the real `tunnel-relay serve` against a disposable Redis with TLS, and
exits over WebSocket, MASQUE over HTTP/2, MASQUE over HTTP/3 and T3 Connect.
Build first:

  cargo build --release --locked -p tunnel-relay
  cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet

T3's connectors look up the fleet's names, so the computer has to know them:

  echo '127.0.0.1 home.fleet.test relay.fleet.test' >> /etc/hosts

To count what Redis saves, and to give the disk a speed:

  cc -shared -fPIC -O2 -o /tmp/count-saves.so scripts/count-saves.c
  scripts/relay-fleet.py --saves /tmp/count-saves.so --save-ms 3 ...

Each step prints one line of JSON. docs/relay-capacity.md says what they mean.
"""

import argparse
import contextlib
import datetime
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
    parser.add_argument("--beside", type=int, default=0,
                        help="calls a second of another customer meanwhile, to private exits")
    parser.add_argument("--restart", choices=["none", "kill", "stop"], default="none")
    parser.add_argument("--drop", action="store_true",
                        help="end one process with all its exits at once, as when a network goes")
    parser.add_argument("--within", type=float, default=0,
                        help="fail unless every exit has answered a call so many seconds after the relay ended")
    parser.add_argument("--crashes", type=int, default=1, help="end the relay this often, before it has all exits back")
    parser.add_argument("--crash-seconds", type=float, default=3, help="how long it serves between two of them")
    parser.add_argument("--hostile", default="", help="ways to attack the relay, one after the other, like "
                        "still,holds,drips,wakes,deaf,churns,keys")
    parser.add_argument("--hostiles", type=int, default=500, help="hostile exits in each attack")
    parser.add_argument("--hostile-every", type=int, default=10, help="milliseconds between two acts of one of them")
    parser.add_argument("--restart-seconds", type=int, default=600)
    parser.add_argument("--faults", default="", help="after the calls, one after another, like "
                        "redis-pause:2,redis-restart,redis-full:3,redis-cut,relay-pause:5,revoke:20,revoke-many:500")
    parser.add_argument("--revoke-with", type=Path, help="another release's tunnel-relay to revoke with")
    parser.add_argument("--settings", default="", help="lines for the top of the relay's configuration")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    parser.add_argument("--saves", type=Path, help="scripts/count-saves.c, built: counts Redis's disk saves")
    parser.add_argument("--save-ms", type=float, default=0, help="with --saves: what a save takes at least")
    parser.add_argument("--out", type=Path, help="also write the lines here")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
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
        "threads": int(status["Threads"]),
    }


class Fleet:
    def __init__(self, options, directory):
        self.options = options
        self.directory = directory
        self.logs = options.log or directory / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.children = []
        self.exits = []
        self.relay = None

    def spawn(self, name, command, **more):
        log = open(self.logs / f"{name}.log", "ab")
        child = subprocess.Popen([str(it) for it in command], stderr=log, stdout=more.pop("stdout", log), **more)
        self.children.append(child)
        return child

    def program(self, *words, **more):
        return [self.options.program, words[0], "--dir", self.directory, *words[1:]]

    def run(self, *words):
        done = subprocess.run([str(it) for it in self.program(*words)], capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"{words[0]}: {done.stderr[-2000:]}")
        return done.stdout

    def report(self, step, **values):
        line = json.dumps({"step": step, **values})
        print(line, flush=True)
        if self.options.out:
            with open(self.options.out, "a") as out:
                out.write(line + "\n")

    def prepare(self):
        self.run("prepare", "--step", "files", "--settings", self.options.settings + "\n")
        self.plan = json.loads((self.directory / "plan.json").read_text())
        environment = {**os.environ}
        if self.options.saves:
            environment |= {"LD_PRELOAD": str(self.options.saves), "SAVES_FILE": str(self.directory / "saves"),
                            "SAVE_MS": str(self.options.save_ms)}
        self.redis_env = environment
        self.redis = self.spawn("redis", ["redis-server", self.directory / "redis/redis.conf"], env=environment)
        self.until(lambda: self.redis_command("PING") == "PONG", 10, "Redis")
        started = time.monotonic()
        wanted = {kind: getattr(self.options, kind) for kind in KINDS}
        if self.options.hostile:
            wanted["ws"] += self.options.hostiles
        counts = [word for kind in KINDS for word in (f"--{kind}", str(wanted[kind]))]
        self.run("prepare", "--step", "catalog", *counts)
        self.report("prepared", seconds=round(time.monotonic() - started, 1))
        self.origin = self.spawn("origin", self.program("origin"))
        self.start_relay()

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

    def redis_counters(self):
        info = self.redis_command("INFO", "everything")
        values = dict(line.split(":", 1) for line in info.splitlines() if ":" in line and line[0] != "#")
        # Redis counts what a script runs beside the script itself.
        ran = {name[8:]: int(value.split("calls=")[1].split(",")[0])
               for name, value in values.items() if name.startswith("cmdstat_")}
        return {
            "commands": int(values["total_commands_processed"]),
            "scripts": sum(ran.get(name, 0) for name in ("eval", "evalsha")),
            "kib_in": int(values["total_net_input_bytes"]) / 1024,
            "kib_out": int(values["total_net_output_bytes"]) / 1024,
            # Everything since the start: Redis does not rewrite the file here.
            "aof_kib": int(values.get("aof_current_size", 0)) / 1024,
            "saves": self.saves(),
            "mib": int(values["used_memory"]) / 2**20,
            "ran": ran,
        }

    def saves(self):
        """How often Redis waited for the disk, if a library counts it (--saves)."""
        if not self.options.saves:
            return 0
        return int.from_bytes((self.directory / "saves").read_bytes()[:8], sys.byteorder)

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

    def start_relay(self):
        environment = {**os.environ, "RUST_LOG": os.environ.get("RELAY_LOG", "warn")}
        started = time.monotonic()
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", self.directory / "relay.toml"],
                                env=environment)
        port = json.loads((self.directory / "fleet.json").read_text())["public_port"]

        def listening():
            with contextlib.suppress(OSError):
                socket.create_connection(("127.0.0.1", port), 1).close()
                return True
            return False

        self.until(listening, 60, "relay")
        return time.monotonic() - started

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
            for name in ("ready", "connects", "losses", "ended", "answered"):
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
                last = self.logs / f"last-{kind}-{start}.jsonl"
                child = self.spawn(f"exits-{kind}-{start}", self.program(
                    "exits", "--kind", kind, "--from", start, "--count", count, "--rate", rate, "--last", last),
                    stdout=open(path, "wb"), env=EXITS_ENVIRONMENT)
                self.exits.append((child, kind, path))
                start += count
        target = sum(wanted.values())
        ready, at = 0, time.monotonic()
        while (counts := self.counts()).get("ready", 0) < target:
            if counts.get("ready", 0) > ready:
                ready, at = counts["ready"], time.monotonic()
            if time.monotonic() - at > 45 or self.relay.poll() is not None:
                break
            time.sleep(0.25)
        self.report("connected", wanted=target, took=round(time.monotonic() - started, 1), exits=self.counts(),
                    **self.compare(before, self.snapshot()))
        return self.counts().get("ready", 0) >= target

    def snapshot(self):
        exits = [usage(child.pid) for child, _, _ in self.exits if child.poll() is None]
        return {
            "at": time.monotonic(),
            "relay": usage(self.relay.pid),
            "redis": usage(self.redis.pid),
            "counters": self.redis_counters(),
            "exits": {name: sum(one[name] for one in exits) for name in ("cpu", "mib", "files")},
        }

    @staticmethod
    def compare(before, after):
        seconds = after["at"] - before["at"]

        def rate(name):
            return round((after[name]["cpu"] - before[name]["cpu"]) / seconds, 3)

        return {
            "relay_mib": round(after["relay"]["mib"]),
            "relay_peak_mib": round(after["relay"]["peak_mib"]),
            "relay_cores": rate("relay"),
            "relay_files": after["relay"]["files"],
            "redis_cores": rate("redis"),
            "redis_mib": round(after["counters"]["mib"]),
            **{f"redis_{name}_per_second": round(
                (after["counters"][name] - before["counters"][name]) / seconds)
               for name in ("commands", "scripts", "kib_in", "kib_out", "aof_kib", "saves")},
            "redis_ran_per_second": {
                name: each for name, count in sorted(after["counters"]["ran"].items())
                if (each := round((count - before["counters"]["ran"].get(name, 0)) / seconds))},
            "exits_cores": rate("exits"),
            "exits_mib": round(after["exits"]["mib"]),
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
                beside = None
                if self.options.beside:
                    private = [word for kind in KINDS if kind != "t3" for word in (f"--{kind}", held[kind])]
                    beside = self.spawn("beside", self.program("call", *private, "--other", "true", "--rate", self.options.beside,
                                          "--seconds", self.options.call_seconds, "--callers", 32),
                                        stdout=subprocess.PIPE)
                result = json.loads(self.run("call", *words, "--rate", rate, "--up", up, "--down", down,
                                             "--seconds", self.options.call_seconds,
                                             "--callers", self.options.callers))
                if beside:
                    result["beside"] = json.loads(beside.communicate()[0])
                    self.children.remove(beside)
                after = self.counts()
                self.report("calls", spread=spread, **result, lost=after["losses"] - counted["losses"],
                            **self.compare(before, self.snapshot()))

    def attack(self, held):
        """Let hostile exits do each of their worst for a while, beside calls to the others."""
        for mode in self.options.hostile.split(","):
            path = self.logs / f"hostile-{mode}.jsonl"
            before = self.snapshot()
            child = self.spawn(f"hostile-{mode}", self.program(
                "hostile", "--mode", mode, "--from", self.options.ws, "--count", self.options.hostiles,
                "--every", self.options.hostile_every, "--rate", self.options.rate),
                stdout=open(path, "wb"), env=EXITS_ENVIRONMENT)
            time.sleep(self.options.hostiles / self.options.rate + 3)
            joined, at, counted = self.snapshot(), time.monotonic(), self.counts()
            time.sleep(self.options.idle)
            hostile = json.loads(open(path, "rb").read().split(b"\n")[-2])
            self.report("attacked", mode=mode, hostile=hostile, start_mib=round(before["relay"]["mib"]),
                        **self.compare(joined, self.snapshot()))
            if sum(held.values()):
                self.call(held)
            self.children.remove(child)
            child.kill()
            child.wait()
            time.sleep(5)
            after = self.counts()
            self.report("attack over", mode=mode, seconds=round(time.monotonic() - at, 1),
                        lost=after.get("losses", 0) - counted.get("losses", 0), **self.compare(joined, self.snapshot()))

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

    def fault(self, what):
        """Something goes wrong. How many exits notice, and when are all back?"""
        name, _, amount = what.partition(":")
        amount = float(amount or 1)
        before, counted, started = self.snapshot(), self.counts(), time.monotonic()
        more = {}
        if name in ("redis-pause", "relay-pause"):
            child = self.redis if name == "redis-pause" else self.relay
            child.send_signal(signal.SIGSTOP)
            time.sleep(amount)
            child.send_signal(signal.SIGCONT)
        elif name == "redis-restart":
            self.children.remove(self.redis)
            self.redis.kill()
            self.redis.wait()
            time.sleep(amount if ":" in what else 0)
            self.redis = self.spawn("redis", ["redis-server", self.directory / "redis/redis.conf"], env=self.redis_env)
            self.until(lambda: self.redis_command("PING") == "PONG", 60, "Redis")
            before = self.snapshot()
        elif name == "redis-full":
            self.redis_command("CONFIG", "SET", "maxmemory", "1")
            time.sleep(amount)
            self.redis_command("CONFIG", "SET", "maxmemory", "0")
        elif name == "redis-cut":
            for _ in range(int(amount)):
                self.redis_command("CLIENT", "KILL", "TYPE", "normal")
                time.sleep(0.2)
        elif name == "revoke":
            more = self.revoke(int(amount))
        elif name == "revoke-many":
            more = self.revoke_many(int(amount))
        else:
            raise SystemExit(f"no fault {name}")
        target = counted["ready"] - more.get("revoked", 0)
        time.sleep(1.5)
        lowest = target
        while time.monotonic() - started < 90:
            ready = self.counts()["ready"]
            lowest = min(lowest, ready)
            # Exits notice a lost relay after some seconds only.
            if ready >= target and time.monotonic() - started > amount * (":" in what) + 12:
                break
            time.sleep(0.25)
        after = self.counts()
        self.report("fault", what=what, lost=after["losses"] - counted["losses"], lowest=lowest, target=target,
                    ready=after["ready"], seconds=round(time.monotonic() - started, 1), **more,
                    **self.compare(before, self.snapshot()))

    def devices(self, count):
        """Connected devices that were not revoked yet."""
        keys = self.redis_command("EVAL", """
local names = {}
for _, key in ipairs(redis.call('KEYS', ARGV[1])) do
  if #names < tonumber(ARGV[2]) and redis.call('HGET', key, 'active') == '1'
     and redis.call('HGET', key, 'last_seen_at_us') then names[#names + 1] = key end
end
return table.concat(names, ' ')
""", "0", "tunnel-catalog:*:device:*", str(count))
        return [key.rsplit(":", 2) for key in keys.split()]

    def ended(self, since, wanted):
        """When the relay logged the end of each revoked session."""
        path, ends, deadline = self.logs / "relay.log", {}, time.monotonic() + 15
        while len(ends) < len(wanted) and time.monotonic() < deadline:
            with open(path, "rb") as text:
                text.seek(since)
                for line in text.read().decode(errors="replace").splitlines():
                    if "AUTHORIZATION_REVOKED" not in line:
                        continue
                    entry = json.loads(line)
                    device = entry["fields"]["device_id"]
                    if device in wanted:
                        at = datetime.datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
                        ends.setdefault(device, at.timestamp())
            time.sleep(0.05)
        return ends

    def revoke(self, count):
        """One after another with the operator's command: from its end to the end of the session."""
        took, missing = [], 0
        binary = self.options.revoke_with or self.options.relay
        for _, tenant, device in self.devices(count):
            since = (self.logs / "relay.log").stat().st_size
            done = subprocess.run([str(binary), "revoke-device", "--config", str(self.directory / "relay.toml"),
                                   "--tenant", tenant, "--device", device], capture_output=True, text=True)
            at = time.time()
            if done.returncode:
                raise SystemExit(f"revoke-device: {done.stderr[-500:]}")
            ends = self.ended(since, [device])
            if device in ends:
                took.append(round((ends[device] - at) * 1000))
            else:
                missing += 1
        return {"revoked": count, "with": str(binary), "milliseconds": sorted(took), "not_ended": missing}

    def revoke_many(self, count):
        """All in one instant, written as the catalog's own script writes them."""
        devices = self.devices(count)
        prefix = devices[0][0].rsplit("device", 1)[0]
        since = (self.logs / "relay.log").stat().st_size
        self.redis_command("EVAL", """
for i = 2, #ARGV do
  redis.call('HSET', ARGV[1] .. 'device:' .. ARGV[i], 'active', '0')
  local generation = redis.call('INCR', ARGV[1] .. 'meta:catalog_generation')
  local number = generation - tonumber(redis.call('GET', ARGV[1] .. 'coord:device_changes:kept') or '0')
  redis.call('ZADD', ARGV[1] .. 'coord:device_changes', number, number .. ':' .. ARGV[i])
end
redis.call('ZREMRANGEBYRANK', ARGV[1] .. 'coord:device_changes', 0, -4097)
return 'done'
""", "0", prefix, *(f"{tenant}:{device}" for _, tenant, device in devices))
        at = time.time()
        ends = self.ended(since, {device for _, _, device in devices})
        times = sorted(round((end - at) * 1000) for end in ends.values())
        return {"revoked": count, "not_ended": count - len(times),
                "milliseconds": [times[int(share * (len(times) - 1))] for share in (0, 0.5, 0.99, 1)] if times else []}

    def end_relay(self):
        self.relay.send_signal(signal.SIGKILL if self.options.restart == "kill" else signal.SIGTERM)
        self.relay.wait()
        self.children.remove(self.relay)

    def restart(self, held):
        """End the relay, start it at once and wait for every exit to answer a call."""
        target = sum(held.values())
        # The earlier crashes find most exits in the middle of coming back.
        for _ in range(self.options.crashes - 1):
            self.end_relay()
            self.start_relay()
            time.sleep(self.options.crash_seconds)
        first = self.counts()
        started = time.monotonic()
        self.end_relay()
        ended = time.monotonic() - started
        self.start_relay()
        serving = time.monotonic() - started
        before, back, answered = self.snapshot(), {}, {}
        while time.monotonic() - started < self.options.restart_seconds:
            counts = self.counts()
            now = round(time.monotonic() - started, 1)
            for name, times in (("connects", back), ("answered", answered)):
                fresh = counts[name] - first[name]
                for share in (50, 90, 99, 100):
                    if share not in times and fresh >= target * share / 100 and (share < 100 or counts["ready"] >= target):
                        times[share] = now
            if 100 in answered:
                break
            time.sleep(0.25)
        self.report("restarted", how=self.options.restart, ended=round(ended, 1), serving=round(serving, 1),
                    back_seconds=back, answered_seconds=answered, exits=self.counts(),
                    **self.compare(before, self.snapshot()))
        if self.options.within and answered.get(100, self.options.within) >= self.options.within:
            raise SystemExit(f"not every exit answered within {self.options.within} s of the relay's end")

    def stop(self):
        for child in reversed(self.children):
            if child.poll() is None:
                child.kill()
        for child in self.children:
            child.wait()


def main():
    options = arguments()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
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
            if fleet.relay.poll() is not None:
                raise SystemExit("the relay ended")
            fleet.idle()
            fleet.call(held)
            if not whole:
                break
        for what in filter(None, options.faults.split(",")):
            fleet.fault(what)
        if options.hostile:
            fleet.attack(held)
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
