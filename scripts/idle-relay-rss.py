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
POLL_NS = SECOND // 20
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
    parser.add_argument("--program", type=executable, required=True, help="relay_fleet with prepare --step private-catalog")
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


def rss_kib(pid, group):
    ps = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "pid=,ppid=,pgid=,rss="], timeout=2,
                        capture_output=True, env={"LC_ALL": "C"}, process_group=group)
    match = re.fullmatch(rb"\s*([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)[ \t]+([0-9]+)\s*", ps.stdout)
    require(ps.returncode == 0 and match and tuple(map(int, match.groups()[:3])) == (pid, os.getpid(), group)
            and int(match[4]) > 0,
            "missing or invalid relay PID RSS")
    return int(match[4])


def metrics(port, target):
    # Rotation timings can lag a completed switch. The lifetime peak also
    # catches a transient third socket between two ordinary snapshots.
    # The queue can briefly include a normal control pong. Record the gauge.
    expected = dict(ready=1, authority_ready=1, authority_checks_total=None, device_sessions=target,
                    device_sockets=2 * target, device_socket_slots=2 * target,
                    device_ingress_permits_in_use=2 * target, device_ingress_permits_high_water=2 * target,
                    sessions_rotating=0, streams=0, sessions_owner_write_unknown=0,
                    application_dispatches_total=0, control_registration_conflicts_total=0,
                    queue_bytes=None, replay_bytes=0)
    for phase in ("active", "preparing", "quiescing", "draining", "committing", "retiring",
                  "aborting", "recovering", "closed"):
        expected[f'sessions_by_rotation_phase{{phase="{phase}"}}'] = target if phase == "active" else 0
    for part in ("fence", "drain", "commit", "first_reply"):
        expected[f'rotation_freeze_parts_total{{part="{part}"}}'] = 0
    for outcome in ("aborted", "recovery", "session_ended"):
        expected[f'rotation_freeze_unfinished_total{{outcome="{outcome}"}}'] = 0
    for listener in ("consumer", "device"):
        expected[f'listener_capacity_refusals_total{{listener="{listener}"}}'] = 0
    # An idle session can keep both sockets through an identity hold. A
    # recovered renewal can also leave the current unknown-write gauge at 0.
    # Check the lifetime counters without adding fields to the sample JSON.
    reported = set(expected)
    expected.update(
        actor_maintenance_identity_lookup_errors_total=0,
        actor_maintenance_identity_timeouts_total=0,
        actor_maintenance_renew_errors_total=0,
        actor_maintenance_unknown_owner_writes_total=0,
        actor_maintenance_unknown_owner_readbacks_total=0,
        actor_maintenance_authority_session_closures_total=0,
    )
    admission = "shard_admission_ready_sessions"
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
    families = {key.partition("{")[0] for key in expected} | {admission}
    for line in body.decode().splitlines():
        parts = line.split()
        if not parts or not parts[0].startswith("tunnel_relay_"):
            continue
        key = parts[0].removeprefix("tunnel_relay_")
        if key in expected or key == admission:
            require(key not in observed and len(parts) == 2 and re.fullmatch("[0-9]{1,20}", parts[1])
                    and int(parts[1]) < 1 << 64,
                    f"invalid metric {key}")
            observed[key] = int(parts[1])
        elif key.partition("{")[0] in families:
            raise InvalidTrial("unexpected labels on relay metric")
        elif key.partition("{")[0] == "tls_handshakes_refused_total":
            # Optional diagnostics emit a series only for a nonzero counter.
            raise InvalidTrial("TLS refusal during idle trial")
        elif key.partition("{")[0] == "authority_check_failures_total":
            raise InvalidTrial("Redis authority failure during idle trial")
    # Shard sampling is optional. A declared gauge still needs its sample.
    if admission in observed or b"# TYPE tunnel_relay_shard_admission_ready_sessions " in body:
        expected[admission] = target
    for key, wanted in expected.items():
        require(key in observed, f"missing metric {key}")
        require(wanted is None or observed[key] == wanted, f"{key} expected {wanted}, saw {observed[key]}")
    require(observed["authority_checks_total"] > 0, "no Redis authority checks")
    result = {key: value for key, value in observed.items() if key in reported}
    result["tls_refusal_diagnostics"] = b"# TYPE tunnel_relay_tls_handshakes_refused_total counter\n" in body
    return result


def clock_ns():
    # On Darwin, Python uptime pauses during sleep. CLOCK_MONOTONIC keeps
    # advancing and is also the clock used by the strict fleet reader.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class FleetTime:
    """Use the same clock in the inherited startup waits and preparation report."""

    @staticmethod
    def monotonic():
        return clock_ns() / SECOND

    def __getattr__(self, name):
        return getattr(time, name)


# Only this private runpy instance sees the adapter. Leave Python's time
# module and the standalone driver untouched.
fleet["Fleet"].prepare.__globals__["time"] = FleetTime()


def remaining(deadline):
    return max(0, deadline - clock_ns()) / SECOND


def wait_tick(start, tick):
    due = start + tick * SECOND
    delay = remaining(due)
    if delay:
        time.sleep(delay)
    require(due <= clock_ns() < due + SECOND, "missed idle check interval")
    return due + SECOND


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
        self.received = launched
        self.partial = b""

    def read(self):
        with self.entry[2].open("rb") as stream:
            stat = os.fstat(stream.fileno())
            require((stat.st_dev, stat.st_ino) == self.identity, "replaced generator log")
            stream.seek(self.offset)
            data = stream.read(8193)
        require(len(data) <= 8192, "oversize generator report")
        require(data.startswith(self.partial), "truncated partial generator report")
        now = clock_ns()
        require(0 <= now - self.received <= 2 * SECOND, "delayed generator observation")
        *lines, self.partial = data.split(b"\n")
        for line in lines:
            row = json.loads(line, object_pairs_hook=unique_fields)
            seconds = row["seconds"]
            require(type(seconds) in (int, float) and 0 <= seconds <= (now - self.launched) / SECOND,
                    "invalid generator time")
            earliest = self.launched + max(0, int(seconds * SECOND) - 1)
            require((self.earliest is None or 0 < earliest - self.earliest <= 2 * SECOND)
                    and now - earliest <= 2 * SECOND,
                    "stale generator report")
            for key in ("ready", "connects", "losses", "ended"):
                require(type(row[key]) is int, "invalid generator counter")
            for key in ("losses", "ended", *ACTIVITY):
                value = row.get(key, 0)
                require(type(value) is int and value == 0, f"unexpected generator counter {key}")
            require(self.ready <= row["ready"] <= self.count and self.connects <= row["connects"] <= self.count,
                    "generator counts decreased or exceeded the assigned group")
            self.ready, self.connects, self.earliest = row["ready"], row["connects"], earliest
            self.received = now
            self.last = line
            self.offset += len(line) + 1


Progress = fleet.get("IdleGenerator", LocalProgress)


class Trial(fleet["Fleet"]):
    """Reuse the fleet's Rust preparation, Redis TLS client and command layout."""

    def __init__(self, options, directory):
        super().__init__(options, directory)
        # Fleet.until iterates child handles. Pin each handle to its launch PID.
        self.children = {}
        self.group = 0
        self.interrupted = None
        self.protected = False
        self.authority_checks = 0
        self.deadline = clock_ns() + 360 * SECOND

    def interrupt(self, reason):
        self.interrupted = reason
        if not self.protected:
            raise InvalidTrial(reason)

    def check_deadline(self):
        now = clock_ns()
        require(now < self.deadline, "360 second trial deadline")
        return now

    def alive(self):
        require(not self.interrupted, self.interrupted)
        self.check_deadline()
        for child, pid in self.children.items():
            require(child.pid == pid and child.poll() is None, f"child PID {pid} exited or changed")
            require(os.getpgid(pid) == self.group, "child left the trial process group")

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
            # Defer signals through registration. Files runs alone, then Redis
            # leads a fresh group containing all remaining fixture processes.
            self.protected = True
            try:
                child = subprocess.Popen(list(map(str, command)), cwd=self.directory, env=environment,
                                         stdin=subprocess.DEVNULL, stdout=stdout, stderr=log, process_group=self.group)
                self.children[child] = child.pid
                if not self.group:
                    self.group = child.pid
            finally:
                self.protected = False
        require(not self.interrupted, self.interrupted)
        return child

    def run(self, *words):
        require(words[:2] == ("prepare", "--step") and words[2] in ("files", "catalog"),
                "unexpected fleet preparation command")
        if words[2] == "catalog":
            info = self.redis_command("INFO", "server")
            require(f"process_id:{self.redis.pid}" in info.splitlines(), "wrong disposable Redis PID")
            words = (*words[:2], "private-catalog", *words[3:])
        step = words[2]
        deadline = min(self.deadline, clock_ns() + 60 * SECOND)
        worker = self.spawn(step, self.program(*words))
        status = worker.wait(timeout=remaining(deadline))
        del self.children[worker]
        if not self.children:
            self.group = 0
        # A successful wait can still be late after macOS sleep.
        require(self.check_deadline() < deadline, f"fleet {step} missed 60 second deadline")
        require(status == 0, f"fleet {step} failed")
        if step == "files":
            self.check_fixture()
            return
        counts = {k: getattr(self.options, k) for k in ("ws", "h2", "h3", "t3")}
        prepared = "".join(f"prepared {n} {k}\n" for k, n in counts.items())
        require((self.logs / "private-catalog.log").read_bytes() == prepared.encode(),
                "wrong private preparation lines")
        for kind, count in counts.items():
            path = self.directory / f"exits-{kind}.jsonl"
            require(path.is_file(), "missing private exit manifest")
            with path.open("rb") as manifest:
                for _ in range(count):
                    line = manifest.readline(65536)
                    require(line.startswith(b"{") and line.endswith(b"}\n"), "wrong private exit manifest count")
                require(not manifest.read(1), "wrong private exit manifest count")
        self.report("private_catalog", status=status, public_table_absent=True, manifests=counts)

    def check_fixture(self):
        plan = json.loads((self.directory / "plan.json").read_bytes())
        redis = plan["redis_port"]
        ports = json.loads((self.directory / "fleet.json").read_bytes())
        # The private-catalog step refuses a public listener, even with zero T3 exits.
        path = self.directory / "relay.toml"
        private, _, _ = path.read_text().partition("\n[public]\n")
        config = tomllib.loads(private)
        require("public" not in config and config["device_masque"] is True, "expected private device fixture")
        require(ports.get("host", LOOPBACK) == LOOPBACK
                and config["device_bind"] == f"{LOOPBACK}:{ports['device_port']}"
                and config["consumer_bind"] == f"{LOOPBACK}:{ports['consumer_port']}"
                and config["metrics_bind"] == METRICS
                and config["redis_namespace"] == plan["namespace"]
                and config["deployment_incarnation"] == plan["incarnation"]
                and config["redis_url"] == f"rediss://localhost:{redis}/0", "unexpected fleet endpoint")
        self.listeners = f"tunnel-relay listening: consumer={config['consumer_bind']} device={config['device_bind']}\n"
        path.write_text(private + "\n")
        lines = (self.directory / "redis/redis.conf").read_text().splitlines()
        for key, value in (("bind", LOOPBACK), ("port", 0), ("tls-port", redis), ("dir", self.directory / "redis")):
            require([line for line in lines if line.startswith(key + " ")] == [f"{key} {value}"],
                    "unexpected Redis configuration")

    def start_relay(self):
        # Keep the generator inputs identical across relay comparisons.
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
        # A still-owned, live member must vouch for the group before we signal
        # it. Never use an old PGID after the last member has been reaped.
        deadline = clock_ns() + 3 * SECOND
        members = set()
        for child, pid in self.children.items():
            try:
                if (self.group > 1 and self.group != os.getpgrp() and child.pid == pid
                        and child.poll() is None and os.getpgid(pid) == self.group):
                    members.add(child)
            except (OSError, KeyboardInterrupt):
                pass
        if members:
            try:
                os.killpg(self.group, signal.SIGKILL)
            except (OSError, KeyboardInterrupt):
                members.clear()
        # Still try every known handle if group signalling failed or a child
        # left the group. Either case invalidates the trial.
        clean = len(members) == len(self.children)
        for child, pid in self.children.items():
            if child not in members and child.pid == pid:
                try:
                    if child.poll() is None:
                        child.kill()
                except (OSError, KeyboardInterrupt):
                    clean = False
        unreaped = []
        for child in self.children:
            try:
                try:
                    status = child.wait(timeout=remaining(deadline))
                except (InterruptedError, KeyboardInterrupt):
                    clean = False
                    status = child.wait(timeout=remaining(deadline))
                if status != -signal.SIGKILL:
                    clean = False
            except (OSError, subprocess.TimeoutExpired, KeyboardInterrupt):
                unreaped.append(self.children[child])
        require(not unreaped, f"could not stop all owned children {unreaped}")
        return clean

    def progress(self, deadline, cutoff):
        # Keep the cursor at tick entry as the reference. One generator can
        # confirm a read while another still has a pre-ps heartbeat buffered.
        previous = [g.earliest for g in self.generators]
        while True:
            self.alive()
            try:
                for group in self.generators:
                    group.read()
            except SystemExit:
                raise InvalidTrial("fleet rejected generator progress") from None
            advanced = all(g.earliest != before for g, before in zip(self.generators, previous, strict=True))
            complete = not any(g.partial for g in self.generators)
            if advanced and complete and (cutoff is None or all(g.earliest > cutoff for g in self.generators)):
                require(clock_ns() < deadline, "missed generator check interval")
                return
            left = deadline - clock_ns()
            if left <= 0:
                require(complete, "incomplete final generator report")
                require(advanced, "generator stopped reporting")
                raise InvalidTrial("no heartbeat produced after RSS")
            time.sleep(min(POLL_NS, left) / SECOND)

    def check(self, target, *, deadline, joining=False, cutoff=None):
        counts = []
        require(sum(g.count for g in self.generators) == target, "missing generator group")
        expected = [self.redis, self.origin, self.relay, *(g.entry[0] for g in self.generators)]
        require(set(self.children) == set(expected) and len(set(self.children.values())) == len(expected),
                "missing, replaced or duplicate child PID")
        if cutoff is not None:
            deadline = min(deadline, cutoff + 2 * SECOND)
        self.progress(deadline, cutoff)
        for group in self.generators:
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
        checks = observed["authority_checks_total"]
        if checks > self.authority_checks:
            self.authority_checks, self.last_probe = checks, now
        else:
            # The single relay probes every second. Its maximum READY_FOR
            # window is seven seconds including the five-second check bound.
            require(checks == self.authority_checks and now - self.last_probe <= 7 * SECOND,
                    "stale Redis authority counter")
        require(now - started <= 2 * SECOND and all(now - g.earliest <= 2 * SECOND for g in self.generators),
                "late relay metrics")
        self.alive()
        require(clock_ns() < deadline, "missed relay check interval")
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
        for tick in range(1, 46):
            if self.check(target, joining=True, deadline=wait_tick(started, tick)):
                return
        raise InvalidTrial("join timeout")

    def plateau(self, target):
        start = clock_ns()
        samples, cutoff = [], None
        for tick in range(1, SETTLE + SAMPLES + 1):
            deadline = wait_tick(start, tick)
            status = self.check(target, deadline=deadline, cutoff=cutoff)
            # One last fresh report after the final sample, before adding or stopping exits.
            if SETTLE <= tick < SETTLE + SAMPLES:
                rss = rss_kib(self.relay.pid, self.group)
                cutoff = clock_ns()
                self.alive()
                require(clock_ns() < deadline, "missed RSS sample interval")
                elapsed = (cutoff - start) / SECOND
                samples.append(rss)
                self.report("sample", ready=target, elapsed_s=elapsed, after_ps_ns=cutoff, rss_kib=rss, **status)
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
        directory = Path(tempfile.mkdtemp(dir="/private/tmp", prefix="idle-relay-"))
        trial = None
        try:
            trial = Trial(options, directory)
            for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                signal.signal(sig, lambda *_: trial.interrupt("trial interrupted"))
            signal.signal(signal.SIGALRM, lambda *_: trial.interrupt("360 second trial deadline"))
            trial.report("start", **stamp, **host, fixture_id=directory.name, sha256=hashes, transport=options.transport,
                         levels=options.levels, device_quiet_tls=QUIET[options.device_quiet_tls],
                         reader=Progress.__name__, rate=RATE, settle_s=SETTLE, samples=SAMPLES)
            signal.alarm(360)
            result = measure(trial)
            trial.check_deadline()
        finally:
            if trial is not None:
                try:
                    trial.protected = True
                    signal.alarm(0)
                finally:
                    clean = trial.stop()
            # Do not unlink a fixture underneath a child we could not reap.
            shutil.rmtree(directory)
        trial.protected = False
        require(not trial.interrupted, trial.interrupted)
        require(clean, "unexpected child exit or incomplete group cleanup")
        require(hashes == binaries(options), "binaries changed")
        trial.report("summary", **stamp, **result)
        return 0
    except (Exception, SystemExit, KeyboardInterrupt) as error:
        reason = str(error) if isinstance(error, InvalidTrial) else type(error).__name__
        print(json.dumps(dict(step="failed", **stamp, reason=reason)), flush=True)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
