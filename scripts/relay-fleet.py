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
import asyncio
import contextlib
import datetime
from decimal import Decimal, InvalidOperation
import json
import math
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
SECOND_NS = 1_000_000_000
POLL_NS = SECOND_NS // 4
TICK = os.sysconf("SC_CLK_TCK")
# glibc's own threshold grows, and then the large and mostly unused receive
# buffer of each HTTP/3 exit would be filled with zeros. One exit alone would
# not notice, and the relay has one such buffer for all.
EXITS_ENVIRONMENT = {**os.environ, "MALLOC_MMAP_THRESHOLD_": "131072", "MALLOC_ARENA_MAX": "2"}


def answer_limit(value):
    try:
        seconds = Decimal(value)
    except InvalidOperation:
        raise argparse.ArgumentTypeError("expected seconds") from None
    if not seconds.is_finite() or seconds <= 0:
        raise argparse.ArgumentTypeError("expected positive finite seconds")
    return seconds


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
                        help="calls per second to private exits from another sign-in of the same user during --calls")
    parser.add_argument("--restart", choices=["none", "kill", "stop"], default="none")
    parser.add_argument("--drop", action="store_true",
                        help="end one process with all its exits at once, as when a network goes")
    parser.add_argument("--within", type=answer_limit, metavar="SECONDS",
                        help="require an answer from each exit within this time from the final stop signal")
    parser.add_argument("--crashes", type=int, default=1, help="end the relay this often, before it has all exits back")
    parser.add_argument("--crash-seconds", type=float, default=3, help="how long it serves between two of them")
    parser.add_argument("--hostile", default="", help="ways to attack the relay, one after the other, like "
                        "still,holds,drips,wakes,deaf,churns,keys")
    parser.add_argument("--hostiles", type=int, default=500, help="hostile exits in each attack")
    parser.add_argument("--hostile-every", type=int, default=10, help="milliseconds between two acts of one of them")
    parser.add_argument("--restart-seconds", type=int, default=600)
    parser.add_argument("--faults", default="", help="after the calls, one after another, like "
                        "redis-pause:2,redis-flap:60,redis-restart,redis-full:3,redis-cut,relay-pause:5,revoke:20,revoke-many:500,"
                        "redis-transport:maintenance, or with --redis-ms, revoke-cut-off:3")
    parser.add_argument("--fault-calls", type=int, default=0,
                        help="calls per second to --few exits of each kind while a fault lasts")
    parser.add_argument("--redis-ms", type=float, default=0,
                        help="put Redis this many milliseconds away, there and back, for the relay alone")
    parser.add_argument("--relay-cores", type=int, default=0, help="let the relay have this many cores only")
    parser.add_argument("--revoke-with", type=Path, help="another release's tunnel-relay to revoke with")
    parser.add_argument("--settings", default="", help="lines for the top of the relay's configuration")
    parser.add_argument("--device-host", default="", help="another name of this computer at which exits reach the relay")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    parser.add_argument("--saves", type=Path, help="scripts/count-saves.c, built: counts Redis's disk saves")
    parser.add_argument("--save-ms", type=float, default=0, help="with --saves: what a save takes at least")
    parser.add_argument("--out", type=Path, help="also write the lines here")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
    options = parser.parse_args()
    if options.crashes < 1 or not math.isfinite(options.crash_seconds) or options.crash_seconds < 0:
        parser.error("--crashes must be positive and --crash-seconds finite and nonnegative")
    if options.within is not None or options.crashes > 1:
        if options.restart == "none" or options.drop:
            parser.error("--within and repeated crashes need --restart kill or stop without --drop")
    if options.within is not None:
        if not 0 < options.within <= options.restart_seconds:
            parser.error("--within must be positive and no larger than --restart-seconds")
        sizes = [getattr(options, kind) for kind in KINDS]
        if min(sizes) < 0 or not sum(sizes) or options.per_process <= 0:
            parser.error("--within needs a nonempty fleet and positive --per-process")
        try:
            steps = [float(step) for step in options.steps.split(",")]
        except ValueError:
            parser.error("invalid --steps")
        if steps[-1] != 1 or any(not 0 < step <= 1 for step in steps) or steps != sorted(steps):
            parser.error("--within needs increasing --steps ending at the full fleet")
    if options.beside < 0 or (options.beside and not options.calls):
        parser.error("--beside needs a positive rate and --calls")
    if options.beside and options.ws + options.h2 + options.h3 < 1:
        parser.error("--beside needs private exits (--ws, --h2 or --h3), a T3-only fleet has none")
    return options


def clock_ns():
    """The same clock as the exit processes, independent of wall time."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class RestartMark:
    """One checked response per named exit, after the last relay's death."""

    def __init__(self, held, files, started, ended):
        self.held = held
        self.target = sum(held.values())
        self.files = files
        self.started = started
        self.ended = ended
        self.ready = {}
        self.answers = {}
        self.offsets = dict.fromkeys(files, 0)

    def read(self):
        for path, (kind, start, count) in self.files.items():
            try:
                source = path.open("rb")
            except FileNotFoundError:
                raise SystemExit("missing fleet answer log, check the relay_fleet example version") from None
            with source:
                if os.fstat(source.fileno()).st_size < self.offsets[path]:
                    raise SystemExit("truncated fleet answer log")
                source.seek(self.offsets[path])
                while line := source.readline(256):
                    if not line.endswith(b"\n"):
                        if len(line) == 256:
                            raise SystemExit("oversized fleet answer")
                        break  # An incomplete last line will be read again.
                    try:
                        record = json.loads(line)
                        index, ready, answered = (record[key] for key in ("exit", "ready_ns", "answered_ns"))
                    except (ValueError, TypeError, KeyError):
                        raise SystemExit("invalid fleet answer") from None
                    now = clock_ns()
                    if (type(index) is not int or type(ready) is not int
                            or not start <= index < start + count or not 0 <= index < self.held[kind]
                            or not self.ended < ready <= now):
                        raise SystemExit("wrong exit or stale fleet observation")
                    key = kind, index
                    if answered is None:
                        if key in self.ready:
                            raise SystemExit("duplicate fleet readiness")
                        self.ready[key] = ready - self.started
                    else:
                        if (type(answered) is not int or not ready <= answered <= now
                                or key not in self.ready or ready - self.started < self.ready[key]):
                            raise SystemExit("invalid fleet answer time or missing readiness")
                        if key in self.answers:
                            raise SystemExit("duplicate fleet answer")
                        self.answers[key] = answered - self.started
                    self.offsets[path] = source.tell()

    def times(self, observations):
        values = sorted(observations.values())
        return {share: values[n - 1] / SECOND_NS for share in (50, 90, 99, 100)
                if 0 < (n := (self.target * share + 99) // 100) <= len(values)}

    def passed(self, within):
        # Compare raw elapsed nanoseconds. Never round a late answer down
        # or round a fractional limit up to the next representable tick.
        return (0 < self.target == len(self.answers)
                and Decimal(f"{max(self.answers.values())}e-9") <= Decimal(str(within)))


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


def waited(pid):
    """Seconds that a process's threads were ready to run and got no core."""
    total = 0
    for thread in Path(f"/proc/{pid}/task").iterdir():
        with contextlib.suppress(OSError):
            total += int((thread / "schedstat").read_text().split()[1])
    return total / 1e9


def busy():
    """Seconds of CPU that the whole computer has used, and those that its host took."""
    user, nice, system, _, _, irq, softirq, steal = map(int, Path("/proc/stat").read_text().split()[1:9])
    return (user + nice + system + irq + softirq) / TICK, steal / TICK


def listens(port):
    with contextlib.suppress(OSError):
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    return False


async def far_away(port, target, seconds):
    """Pass bytes on between the relay and Redis, each after half of `seconds`."""
    loop = asyncio.get_running_loop()

    async def one_way(reader, writer):
        # Written in order: loop.call_later keeps the order of equal delays.
        with contextlib.suppress(OSError):
            while data := await reader.read(1 << 16):
                loop.call_later(seconds / 2, writer.write, data)
        loop.call_later(seconds / 2, writer.close)

    async def accept(reader, writer):
        try:
            far_reader, far_writer = await asyncio.open_connection("127.0.0.1", target)
        except OSError:
            writer.transport.abort()
            return
        for one in (writer, far_writer):
            one.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        await asyncio.gather(one_way(reader, far_writer), one_way(far_reader, writer))

    async with await asyncio.start_server(accept, "127.0.0.1", port) as server:
        await server.serve_forever()


def check_transport_changes(log, requested):
    if "lane changes so far back to redis-rs" in log:
        raise SystemExit("Redis transport fell back during measurement")
    if "is not in use on every lane" in log or "Redis transport unchanged" in log:
        raise SystemExit("Redis transport change failed during measurement")
    prefix = "Redis transport in use: "
    confirmed = [line.partition(prefix)[2].strip() for line in log.splitlines() if prefix in line]
    if confirmed != requested:
        raise SystemExit(f"Redis transport switches incomplete or out of order: {confirmed!r} vs {requested!r}")
    return len(confirmed)


class Fleet:
    def __init__(self, options, directory):
        self.options = options
        self.directory = directory
        self.logs = options.log or directory / "logs"
        self.mark_files = {}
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
        extra = []
        if self.options.beside:
            extra.extend(["--beside", "true"])
        if self.options.within:
            extra.extend(["--mark", "true"])
        self.run("prepare", "--step", "files", "--settings", self.options.settings + "\n",
                 "--device-host", self.options.device_host, *extra)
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
        self.run("prepare", "--step", "catalog", "--device-host", self.options.device_host, *counts)
        self.report("prepared", seconds=round(time.monotonic() - started, 1))
        self.origin = self.spawn("origin", self.program("origin"))
        if self.options.redis_ms:
            with socket.create_server(("127.0.0.1", 0)) as free:
                port = free.getsockname()[1]
            near = self.plan["redis_port"]
            config = self.directory / "relay.toml"
            text = config.read_text()
            assert text.count(f"localhost:{near}/") == 1
            config.write_text(text.replace(f"localhost:{near}/", f"localhost:{port}/"))
            self.far_command = [sys.executable, __file__, "--far-away", port, near, self.options.redis_ms / 1000]
            self.reach_redis()
        self.start_relay()

    def reach_redis(self):
        """Start what stands between the relay and Redis, and wait until it listens."""
        self.far = self.spawn("far-redis", self.far_command)
        self.until(lambda: listens(self.far_command[3]), 10, "way to Redis")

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
        cores = sorted(os.sched_getaffinity(0))[:self.options.relay_cores or None]
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", self.directory / "relay.toml"],
                                env=environment, preexec_fn=lambda: os.sched_setaffinity(0, cores))
        port = json.loads((self.directory / "fleet.json").read_text())["public_port"]
        self.until(lambda: listens(port), 60, "relay")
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
            # Keep the original counters mandatory. Earlier examples do not
            # report probe totals or attempt timing.
            names = ["ready", "connects", "losses", "ended"]
            if getattr(self.options, "within", None):
                optional = ("answered", "waited", "failed", "joined", "attempts")
                names.extend(key for key in optional if key in newest)
            for name in names:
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
                extra = []
                if self.options.within:
                    answers = self.directory / f"answers-{kind}-{start}.jsonl"
                    self.mark_files[answers] = (kind, start, count)
                    extra = ["--mark", answers, "--last", self.logs / f"last-{kind}-{start}.jsonl"]
                child = self.spawn(f"exits-{kind}-{start}", self.program(
                    "exits", "--kind", kind, "--from", start, "--count", count, "--rate", rate, *extra),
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
            "relay": {**usage(self.relay.pid), "waited": waited(self.relay.pid)},
            "computer": busy(),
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
            # Seconds in each second, all threads together. Much more than the
            # relay's cores means that the computer is full, not the relay.
            "relay_waited": round((after["relay"]["waited"] - before["relay"]["waited"]) / seconds, 2),
            "computer_cores": round((after["computer"][0] - before["computer"][0]) / seconds, 2),
            "stolen_cores": round((after["computer"][1] - before["computer"][1]) / seconds, 2),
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
                if self.options.beside and any(held[kind] for kind in KINDS if kind != "t3"):
                    private = [word for kind in KINDS if kind != "t3" for word in (f"--{kind}", held[kind])]
                    command = self.program("call", *private, "--other", "true", "--rate", self.options.beside,
                                           "--seconds", self.options.call_seconds, "--callers", 32)
                    beside = self.spawn("beside", command, stdout=subprocess.PIPE)
                result = json.loads(self.run("call", *words, "--rate", rate, "--up", up, "--down", down,
                                             "--seconds", self.options.call_seconds,
                                             "--callers", self.options.callers))
                if beside:
                    output = beside.communicate()[0]
                    self.children.remove(beside)
                    if beside.returncode:
                        raise SystemExit("second fleet caller failed")
                    result["beside"] = json.loads(output)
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
        if name == "redis-transport":
            return self.change_transport(amount)
        amount = float(amount or 1)
        before, counted, started = self.snapshot(), self.counts(), time.monotonic()
        more = {}
        calls = None
        if self.options.fault_calls:
            counts = [word for kind in KINDS for word in
                      (f"--{kind}", min(getattr(self.options, kind), self.options.few))]
            calls = subprocess.Popen([str(it) for it in self.program(
                "call", *counts, "--rate", self.options.fault_calls, "--up", 64, "--down", 64,
                "--seconds", round(amount) + 8, "--callers", self.options.callers)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            time.sleep(2)
        if name in ("redis-pause", "relay-pause"):
            child = self.redis if name == "redis-pause" else self.relay
            child.send_signal(signal.SIGSTOP)
            time.sleep(amount)
            child.send_signal(signal.SIGCONT)
        elif name in ("redis-flap", "redis-flap-slow"):
            # Silent, back for less than a third of a second, and silent again.
            # Only the slow one outlasts the relay's patience with a reply.
            while time.monotonic() - started < amount:
                self.redis.send_signal(signal.SIGSTOP)
                time.sleep(1 if name == "redis-flap" else 3)
                self.redis.send_signal(signal.SIGCONT)
                time.sleep(0.3)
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
        elif name == "revoke-cut-off":
            more = self.revoke_cut_off(amount)
        else:
            raise SystemExit(f"no fault {name}")
        target = counted["ready"] - more.get("revoked", 0)
        time.sleep(1.5)
        lowest = target
        while time.monotonic() - started < amount + 90:
            ready = self.counts()["ready"]
            lowest = min(lowest, ready)
            # Exits notice a lost relay after some seconds only.
            if ready >= target and time.monotonic() - started > amount * (":" in what) + 12:
                break
            time.sleep(0.25)
        after = self.counts()
        if calls:
            result = json.loads(calls.communicate()[0])
            more["calls"] = {name: result[name] for name in ("asked", "answered", "failures")}
        self.report("fault", what=what, lost=after["losses"] - counted["losses"], lowest=lowest, target=target,
                    ready=after["ready"], seconds=round(time.monotonic() - started, 1), **more,
                    **self.compare(before, self.snapshot()))

    def change_transport(self, which):
        """Change the setting in the running relay, there and back ten times, under calls."""
        path = self.directory / "relay.toml"
        original = path.read_text()
        lines = [line for line in original.splitlines(True) if not line.startswith("redis_transport")]
        if which not in ("maintenance", "authorization"):
            raise SystemExit("expected redis-transport:maintenance or redis-transport:authorization")
        settings = [line.strip() for line in original.splitlines() if line.startswith("redis_transport")]
        if settings != ['redis_transport = "off"']:
            raise SystemExit("redis-transport needs --settings 'redis_transport = \"off\"'")
        before, counted = self.snapshot(), self.counts()
        words = [word for kind in KINDS for word in (f"--{kind}", counted.get(kind, 0))]
        calls = subprocess.Popen([str(it) for it in self.program(
            "call", *words, "--rate", 500, "--up", 256, "--down", 256, "--seconds", self.options.call_seconds,
            "--callers", self.options.callers)], stdout=subprocess.PIPE, text=True)
        log = self.logs / "relay.log"
        since = log.stat().st_size
        requested = [which, "off"] * 10 + [which]
        for each in requested:
            time.sleep(self.options.call_seconds / 25)
            path.write_text(f'redis_transport = "{each}"\n' + "".join(lines))
            self.relay.send_signal(signal.SIGHUP)
        result = json.loads(calls.communicate()[0])
        changed = check_transport_changes(log.read_bytes()[since:].decode(errors="replace"), requested)
        after = self.counts()
        self.report("transport", which=which, signals=len(requested), changed=changed, **result,
                    lost=after["losses"] - counted["losses"], ready=after["ready"],
                    **self.compare(before, self.snapshot()))

    def devices(self, count, which=""):
        """Connected devices that were not revoked yet: any, or the last to be renewed."""
        keys = self.redis_command("EVAL", """
local found, names = {}, {}
for _, key in ipairs(redis.call('KEYS', ARGV[1])) do
  local seen = redis.call('HGET', key, 'last_seen_at_us')
  if seen and redis.call('HGET', key, 'active') == '1' then found[#found + 1] = {tonumber(seen), key} end
end
if ARGV[3] == 'newest' then table.sort(found, function(a, b) return a[1] > b[1] end) end
for i = 1, math.min(#found, tonumber(ARGV[2])) do names[i] = found[i][2] end
return table.concat(names, ' ')
""", "0", "tunnel-catalog:*:device:*", str(count), which)
        return [key.rsplit(":", 2) for key in keys.split()]

    def ended(self, since, wanted):
        """When the relay logged the end of each revoked session."""
        path, ends, deadline = self.logs / "relay.log", {}, time.monotonic() + 15
        while len(ends) < len(wanted) and time.monotonic() < deadline:
            with open(path, "rb") as text:
                text.seek(since)
                for line in text.read().decode(errors="replace").splitlines():
                    # A renewal under way finds out first that the owner is fenced.
                    if "AUTHORIZATION_REVOKED" not in line and "OWNER_FENCED" not in line:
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

    def revoke_many(self, count, which="", then=lambda: None):
        """All in one instant, written as the catalog's own script writes them."""
        devices = self.devices(count, which)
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
        then()
        at = time.time()
        ends = self.ended(since, {device for _, _, device in devices})
        times = sorted(round((end - at) * 1000) for end in ends.values())
        return {"revoked": count, "not_ended": count - len(times),
                "milliseconds": [times[int(share * (len(times) - 1))] for share in (0, 0.5, 0.99, 1)] if times else []}

    def revoke_cut_off(self, seconds):
        """The relay alone loses Redis, and 200 devices are revoked there meanwhile.

        They are those whose leases are the newest, so the relay confirms them
        last. The times count from when it can reach Redis again.
        """
        self.children.remove(self.far)
        self.far.kill()
        self.far.wait()
        cut = time.monotonic()
        time.sleep(0.5)
        more = self.revoke_many(200, "newest", lambda: (
            time.sleep(max(0, cut + seconds - time.monotonic())),
            self.reach_redis()))
        return more

    def measure_answers(self, held, started, ended, before, serving):
        mark = RestartMark(held, self.mark_files, started, ended)
        # Allow one final poll for an on-time reply still being flushed.
        # This never extends the workers' observation window or the pass mark.
        deadline = started + self.options.restart_seconds * SECOND_NS + POLL_NS
        while True:
            if self.relay.poll() is not None or any(child.poll() is not None for child, _, _ in self.exits):
                raise SystemExit("a fleet process ended during the restart check")
            mark.read()
            left = deadline - clock_ns()
            if len(mark.answers) == mark.target or left <= 0:
                break
            time.sleep(min(POLL_NS, left) / SECOND_NS)
        passed = mark.passed(self.options.within)
        within = float(self.options.within)
        exact = {} if Decimal(str(within)) == self.options.within else {"within_exact": str(self.options.within)}
        self.report("restarted", how=self.options.restart, ended=round((ended - started) / 1e9, 1),
                    serving=round(serving, 1), back_seconds=mark.times(mark.ready), answered_seconds=mark.times(mark.answers),
                    answered=len(mark.answers), target=mark.target, within=within, passed=passed, **exact,
                    crashes=self.options.crashes, exits=self.counts(), **self.compare(before, self.snapshot()))
        if not passed:
            raise SystemExit(f"not every exit answered within {self.options.within} s of the final stop signal")

    def restart(self, held, *, again=False):
        """End the relay, start it at once and wait for every exit."""
        target = sum(held.values())
        connects = self.counts()["connects"]
        marked = not again and getattr(self.options, "within", None)
        if (again or marked) and self.relay.poll() is not None:
            raise SystemExit("the relay ended before the restart signal")
        started = time.monotonic()
        if marked:
            started_ns = clock_ns()
        self.relay.send_signal(signal.SIGKILL if self.options.restart == "kill" else signal.SIGTERM)
        self.relay.wait()
        if again or marked:
            expected = (-signal.SIGKILL,) if self.options.restart == "kill" else (0, -signal.SIGTERM)
            if self.relay.returncode not in expected:
                raise SystemExit(f"the relay did not exit on the requested {self.options.restart} signal")
        if marked:
            ended_ns = clock_ns()
            # Publish the limit before the atomic go-ahead. A worker that
            # starts late has only the remainder of this same window.
            until = started_ns + self.options.restart_seconds * SECOND_NS
            (self.directory / "mark-until").write_text(str(until))
            tmp = self.directory / "mark-after.tmp"
            tmp.write_text(str(ended_ns))
            tmp.replace(self.directory / "mark-after")
        self.children.remove(self.relay)
        ended = time.monotonic() - started
        self.start_relay()
        serving = time.monotonic() - started
        if again:
            time.sleep(self.options.crash_seconds)
            return
        if marked:
            return self.measure_answers(held, started_ns, ended_ns, self.snapshot(), serving)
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
            if options.within and not whole:
                raise SystemExit("the full fleet must connect before measuring a restart")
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
            for _ in range(options.crashes - 1):
                fleet.restart(held, again=True)
            fleet.restart(held)
            fleet.idle()
    finally:
        fleet.stop()
        shutil.rmtree(directory)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    if sys.argv[1:2] == ["--far-away"]:
        asyncio.run(far_away(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])))
    main()
