#!/usr/bin/env python3
"""Opt-in macOS relay RSS trial. See docs/idle-relay-rss.md before running."""

import argparse
import datetime
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import resource
import runpy
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import tomllib


ROOT = Path(__file__).resolve().parents[1]
fleet = runpy.run_path(str(ROOT / "scripts/relay-fleet.py"))
SECOND = 1_000_000_000
RATE = 100
SETTLE = SAMPLES = 30
LOOPBACK = "127.0.0.1"
METRICS = "127.0.0.1:0"
QUIET = {None: None, "true": True, "false": False}
ACTIVITY = ("attempts", "failed", "waited", "answered")


class InvalidTrial(Exception):
    """Only fixed diagnostics and checked numbers may reach the report."""


def require(ok, reason):
    if not ok:
        raise InvalidTrial(reason)


def executable(name):
    path = Path(name)
    if not (path.is_absolute() and path.is_file() and os.access(path, os.X_OK)):
        raise argparse.ArgumentTypeError("expected an absolute path to an executable file")
    return path.resolve(strict=True)


def arguments(argv):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--run", action="store_true", required=True, help="launch one disposable local trial")
    parser.add_argument("--relay", type=executable, required=True, help="tunnel-relay")
    parser.add_argument("--program", type=executable, required=True, help="relay_fleet for preparation and both exit groups")
    parser.add_argument("--redis-server", type=executable, required=True, help="local TLS-capable Redis server")
    parser.add_argument("--authority", type=executable, help="tunnel-authority for build identification only")
    parser.add_argument("--transport", choices=("ws", "h2", "h3"), required=True)
    parser.add_argument("--levels", choices=("64,256", "128,512"), default="64,256",
                        metavar="64,256|128,512", help="two increasing counts (default 64,256)")
    parser.add_argument("--device-quiet-tls", choices=("true", "false"), help="omit for a stock relay")
    # Only the loopback prepare path. No calls, faults, restart probes or host override.
    parser.set_defaults(log=None, out=None, saves=None, hostile="", redis_ms=0, device_host="",
                        within=None, beside=0, strict_idle=False, settings=f'metrics_bind = "{METRICS}"')
    options = parser.parse_args(argv)
    options.levels = tuple(map(int, options.levels.split(",")))
    for kind in fleet["KINDS"]:
        setattr(options, kind, options.levels[-1] if kind == options.transport else 0)
    return options


def binaries(options):
    result = {}
    for role in ("relay", "program", "redis_server", "authority"):
        if path := getattr(options, role):
            with path.open("rb") as stream:
                result[role] = hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def preflight():
    require(sys.platform == "darwin", "macOS required")
    require(not os.environ.get("SSLKEYLOGFILE"), "disable TLS key logging for this fixture")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    # 2,729 for the default private MASQUE relay, with headroom for Redis and other files.
    require(soft == resource.RLIM_INFINITY or soft >= 4096, f"need 4096 open files per process, soft limit {soft}")
    require(shutil.disk_usage("/private/tmp").free >= 256 * 2**20, "need 256 MiB of free fixture space")
    addresses = {info[4][0] for info in socket.getaddrinfo("localhost", None)}
    require(LOOPBACK in addresses and addresses <= {LOOPBACK, "::1"}, "Redis needs loopback localhost")
    return dict(nofile_soft=soft, nofile_hard=hard, page_bytes=os.sysconf("SC_PAGESIZE"),
                darwin=os.uname().release, arch=os.uname().machine)


def rss_kib(pid):
    ps = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "pid=,rss="], timeout=2,
                        capture_output=True, env={"LC_ALL": "C"})
    match = re.fullmatch(rb"\s*([0-9]+)[ \t]+([0-9]+)\s*", ps.stdout)
    require(ps.returncode == 0 and match and int(match[1]) == pid and int(match[2]) > 0,
            "missing or invalid relay PID RSS")
    return int(match[2])


def metrics(port, target):
    expected = dict(ready=1, authority_ready=1, device_sessions=target,
                    device_sockets=2 * target, device_socket_slots=2 * target,
                    sessions_rotating=0, streams=0, sessions_owner_write_unknown=0,
                    application_dispatches_total=0)
    # A rotation can begin and finish between two instantaneous gauges.
    for part in ("fence", "commit"):
        expected[f'rotation_freeze_parts_total{{part="{part}"}}'] = 0
    connection = http.client.HTTPConnection(LOOPBACK, port, timeout=2)
    try:
        connection.request("GET", "/metrics", headers={"Connection": "close"})
        response = connection.getresponse()
        require(response.status == 200, "metrics scrape failed")
        body = response.read(1_048_577)
        require(len(body) <= 1_048_576 and body.endswith(b"\n")
                and response.getheader("Content-Length") == str(len(body)), "incomplete or oversize metrics")
    finally:
        connection.close()
    observed = {}
    for line in body.decode().splitlines():
        parts = line.split()
        if not parts or not parts[0].startswith("tunnel_relay_"):
            continue
        key = parts[0].removeprefix("tunnel_relay_")
        if key in expected:
            require(key not in observed and len(parts) == 2 and re.fullmatch("[0-9]{1,20}", parts[1]),
                    f"invalid metric {key}")
            observed[key] = int(parts[1])
        elif key.partition("{")[0] in expected:
            raise InvalidTrial("unexpected labels on relay gauge")
    for key, wanted in expected.items():
        require(key in observed, f"missing metric {key}")
        require(observed[key] == wanted, f"{key} expected {wanted}, saw {observed[key]}")
    return observed


def clock_ns():
    # This is the clock used by the fleet's strict reader, including on Darwin.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def unique_fields(pairs):
    values = dict(pairs)
    require(len(values) == len(pairs), "duplicate generator field")
    return values


class LocalProgress:
    """Small reader for revisions before the fleet acquired IdleGenerator."""

    def __init__(self, entry, count, launched, identity):
        self.entry, self.count, self.launched, self.identity = entry, count, launched, identity
        self.offset = self.ready = self.connects = 0
        self.earliest = None

    def read(self):
        with self.entry[2].open("rb") as stream:
            stat = os.fstat(stream.fileno())
            require((stat.st_dev, stat.st_ino) == self.identity, "replaced generator log")
            stream.seek(self.offset)
            data = stream.read(8193)
        require(len(data) <= 8192, "oversize generator report")
        now = clock_ns()
        *lines, self.partial = data.split(b"\n")
        for line in lines:
            row = json.loads(line, object_pairs_hook=unique_fields)
            seconds = row["seconds"]
            require(type(seconds) in (int, float) and 0 <= seconds <= (now - self.launched) / SECOND,
                    "invalid generator time")
            earliest = self.launched + max(0, int(seconds * SECOND) - 1)
            require((self.earliest is None or earliest > self.earliest) and now - earliest <= 2 * SECOND,
                    "stale generator report")
            for key in ("ready", "connects", "losses", "ended"):
                require(type(row[key]) is int, "invalid generator counter")
            for key in ("losses", "ended", *ACTIVITY):
                value = row.get(key, 0)
                require(type(value) is int and value == 0, f"unexpected generator counter {key}")
            require(self.ready <= row["ready"] <= self.count and self.connects <= row["connects"] <= self.count,
                    "generator counts decreased or exceeded the assigned group")
            self.ready, self.connects, self.earliest = row["ready"], row["connects"], earliest
            self.last = line
            self.offset += len(line) + 1


Progress = fleet.get("IdleGenerator", LocalProgress)


class Trial(fleet["Fleet"]):
    """Reuse the fleet's Rust preparation, Redis TLS client and command layout."""

    interrupted = False

    def alive(self):
        require(not self.interrupted, "trial interrupted")
        for child in self.children:
            require(child.poll() is None, f"child PID {child.pid} exited")

    def until(self, ready, seconds, what):
        try:
            super().until(ready, seconds, what)
        except SystemExit:
            raise InvalidTrial(f"startup failed waiting for {what}") from None

    def spawn(self, name, command, *, stdout=subprocess.DEVNULL, env=None):
        self.alive()
        if name == "redis":
            command = [self.options.redis_server, *command[1:]]
        # Never propagate inherited proxies, logging destinations or credentials.
        environment = {"HOME": str(self.directory), "TMPDIR": str(self.directory), "LC_ALL": "C"}
        with (self.logs / f"{name}.log").open("xb") as log:
            child = subprocess.Popen(list(map(str, command)), cwd=self.directory, env=environment,
                                     stdin=subprocess.DEVNULL, stdout=stdout, stderr=log)
            self.children.append(child)
        return child

    def run(self, *words):
        step = words[2]
        if step == "catalog":
            info = self.redis_command("INFO", "server")
            require(f"process_id:{self.redis.pid}" in info.splitlines(), "wrong disposable Redis PID")
        worker = self.spawn(step, self.program(*words))
        status = worker.wait(timeout=60)
        self.children.remove(worker)
        if step == "files":
            require(status == 0, "fleet files failed")
            self.check_fixture()
        else:
            # The stock example unconditionally starts public setup *after* seeding
            # all three private manifests. Require this precise stopping point.
            counts = {k: getattr(self.options, k) for k in ("ws", "h2", "h3")}
            prepared = [f"prepared {n} {k}" for k, n in counts.items()]
            lines = (self.logs / "catalog.log").read_text().splitlines()
            require(status == 1 and lines == [*prepared, 'Error: "no [public] table"'],
                    "private catalog boundary not confirmed")
            for kind, count in counts.items():
                with (self.directory / f"exits-{kind}.jsonl").open("rb") as manifest:
                    require(sum(1 for _ in manifest) == count, "wrong private exit manifest count")
            self.report("private_catalog", status=status, public_table_absent=True, manifests=counts)

    def check_fixture(self):
        redis = json.loads((self.directory / "plan.json").read_bytes())["redis_port"]
        ports = json.loads((self.directory / "fleet.json").read_bytes())
        # Even with zero T3 exits Operator::add probes people.fleet.test. Exclude
        # the generated public table before catalog preparation or relay startup.
        path = self.directory / "relay.toml"
        private, _, _ = path.read_text().partition("\n[public]\n")
        config = tomllib.loads(private)
        require("public" not in config and config["device_masque"] is True, "expected private device fixture")
        require(ports.get("host", LOOPBACK) == LOOPBACK
                and config["device_bind"] == f"{LOOPBACK}:{ports['device_port']}"
                and config["consumer_bind"] == f"{LOOPBACK}:{ports['consumer_port']}"
                and config["metrics_bind"] == METRICS
                and config["redis_url"] == f"rediss://localhost:{redis}/0", "unexpected fleet endpoint")
        self.listeners = f"tunnel-relay listening: consumer={config['consumer_bind']} device={config['device_bind']}\n"
        path.write_text(private + "\n")
        lines = (self.directory / "redis/redis.conf").read_text().splitlines()
        for key, value in (("bind", LOOPBACK), ("port", 0), ("tls-port", redis), ("dir", self.directory / "redis")):
            require([line for line in lines if line.startswith(key + " ")] == [f"{key} {value}"],
                    "unexpected Redis configuration")

    def start_relay(self):
        # prepare catalog parses ServeConfig. Only the relay CLI's ServeFile accepts the opt-in.
        config = self.directory / "relay.toml"
        if self.options.device_quiet_tls is not None:
            config.write_text(f"device_quiet_tls = {self.options.device_quiet_tls}\n" + config.read_text())
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", config])

        def listening():
            self.alive()
            with (self.logs / "relay.log").open("rb") as log:
                startup = log.read(65536)
            require(b"open-file soft limit" not in startup, "relay descriptor warning")
            match = re.search(rb"(?m)^tunnel-relay metrics listening: metrics=127\.0\.0\.1:([0-9]+)\n", startup)
            if match and self.listeners.encode() in startup:
                self.port = int(match[1])
                return True
            return False

        self.until(listening, 30, "relay listeners")
        self.generators = []

    def stop(self):
        failed = False
        for child in reversed(self.children):
            try:
                if child.poll() is None:
                    child.kill()
            except OSError:
                failed = True
        for child in self.children:
            try:
                child.wait(timeout=3)
            except (OSError, subprocess.TimeoutExpired):
                failed = True
        require(not failed, "could not stop all owned children")

    def check(self, target, joining=False, cutoff=None):
        self.alive()
        counts = []
        require(sum(g.count for g in self.generators) == target, "missing generator group")
        require(len({child.pid for child in self.children}) == len(self.children), "duplicate child PID")
        for group in self.generators:
            previous = group.earliest
            try:
                group.read()
            except SystemExit:
                raise InvalidTrial("fleet rejected generator progress") from None
            require(group.earliest != previous, "generator stopped reporting")
            require(cutoff is None or group.earliest > cutoff, "no heartbeat produced after RSS")
            full = group.ready == group.connects == group.count
            if joining and group is self.generators[-1] and not full:
                return None
            require(full, "incomplete generator group")
            row = json.loads(group.last)
            fields = {key: row[key] for key in ("ready", "connects", "losses", "ended", *ACTIVITY) if key in row}
            counts.append(dict(pid=group.entry[0].pid, earliest_ns=group.earliest, **fields))
        started = clock_ns()
        observed = metrics(self.port, target)
        now = clock_ns()
        require(now - started <= 2 * SECOND and all(now - g.earliest <= 2 * SECOND for g in self.generators),
                "late relay metrics")
        self.alive()
        return dict(generators=counts, relay=observed)

    def grow_to(self, target):
        kind = self.options.transport
        held = sum(group.count for group in self.generators)
        count = target - held
        path = self.logs / f"exits-{held}.jsonl"
        command = self.program("exits", "--kind", kind, "--from", held, "--count", count, "--rate", RATE)
        with path.open("xb") as output:
            stat = os.fstat(output.fileno())
            started = clock_ns()
            child = self.spawn(f"exits-{held}", command, stdout=output)
        self.generators.append(Progress((child, kind, path), count, started, (stat.st_dev, stat.st_ino)))
        for _ in range(45):
            time.sleep(1)
            if self.check(target, joining=True):
                return
        raise InvalidTrial("join timeout")

    def plateau(self, target):
        start = time.monotonic()
        samples, cutoff = [], None
        for tick in range(1, SETTLE + SAMPLES + 1):
            time.sleep(max(0, start + tick - time.monotonic()))
            status = self.check(target, cutoff=cutoff)
            # One last fresh report after the final sample, before adding or stopping exits.
            if SETTLE <= tick < SETTLE + SAMPLES:
                rss = rss_kib(self.relay.pid)
                cutoff = clock_ns()
                self.alive()
                elapsed = time.monotonic() - start
                require(elapsed < tick + 1, "missed RSS sample interval")
                samples.append(rss)
                self.report("sample", ready=target, elapsed_s=elapsed, after_ps_ns=cutoff, rss_kib=rss, **status)
        require(not any(g.partial for g in self.generators), "incomplete final generator report")
        median = statistics.median(samples)
        self.report("plateau", ready=target, median_rss_kib=median, rss_kib=samples, final_check=status)
        return median


def measure(trial):
    trial.prepare()
    trial.report("listening", relay_pid=trial.relay.pid, redis_pid=trial.redis.pid, metrics_port=trial.port)
    empty = trial.plateau(0)
    low, high = trial.options.levels
    medians = {}
    for level in (low, high):
        trial.grow_to(level)
        medians[level] = trial.plateau(level)
    return dict(empty_kib=empty, median_kib=medians,
                total_bytes_per_exit={n: rss * 1024 / n for n, rss in medians.items()},
                above_empty_bytes_per_exit={n: (rss - empty) * 1024 / n for n, rss in medians.items()},
                slope_bytes_per_exit=(medians[high] - medians[low]) * 1024 / (high - low))


def main(argv):
    options = arguments(argv)
    now = datetime.datetime.now(datetime.UTC).strftime("%Y%m%dT%H%M%SZ")
    stamp = dict(nonce=f"idle-rss-{now}-{os.getpid()}", head="unknown")
    try:
        stamp["head"] = subprocess.check_output(["git", "-C", ROOT, "rev-parse", "HEAD"],
                                                timeout=5, text=True, stderr=subprocess.DEVNULL).strip()
        host = preflight()
        hashes = binaries(options)
        with tempfile.TemporaryDirectory(dir="/private/tmp", prefix="idle-relay-") as directory:
            trial = Trial(options, Path(directory))

            def interrupt(*_):
                trial.interrupted = True

            def expired(*_):
                raise InvalidTrial("360 second trial deadline")

            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, interrupt)
            signal.signal(signal.SIGALRM, expired)
            trial.report("start", **stamp, **host, sha256=hashes, transport=options.transport,
                         levels=options.levels, device_quiet_tls=QUIET[options.device_quiet_tls],
                         reader=Progress.__name__, rate=RATE, settle_s=SETTLE, samples=SAMPLES)
            try:
                signal.alarm(360)
                result = measure(trial)
            finally:
                signal.alarm(0)
                trial.stop()
        require(not trial.interrupted and hashes == binaries(options), "interrupted or binaries changed")
        trial.report("summary", **stamp, **result)
        return 0
    except (Exception, SystemExit, KeyboardInterrupt) as error:
        reason = str(error) if isinstance(error, InvalidTrial) else type(error).__name__
        print(json.dumps(dict(step="failed", **stamp, reason=reason)), flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
