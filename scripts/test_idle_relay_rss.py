"""In-memory fixture, child handles, metrics, time and ps output. No sockets or processes."""

import contextlib
import io
import json
from pathlib import Path, PurePosixPath
import runpy
import signal
import subprocess
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


script = runpy.run_path(str(Path(__file__).with_name("idle-relay-rss.py")))
main = script["main"]
Trial = script["Trial"]
InvalidTrial = script["InvalidTrial"]
CANARY = "synthetic-private-marker"
MAINTENANCE = {
    "actor_maintenance_identity_lookup_errors_total": 0,
    "actor_maintenance_identity_timeouts_total": 0,
    "actor_maintenance_renew_errors_total": 0,
    "actor_maintenance_unknown_owner_writes_total": 0,
    "actor_maintenance_unknown_owner_readbacks_total": 0,
    "actor_maintenance_authority_session_closures_total": 0,
}


class MemoryPath(PurePosixPath):
    """Only the path operations the fleet and this wrapper use."""

    files = {}

    def mkdir(self, **_):
        pass

    def is_file(self):
        return self in self.files

    exists = is_file

    def resolve(self, **_):
        return self

    def write_bytes(self, data):
        self.files[self] = data

    def read_bytes(self):
        if not self.exists():
            raise FileNotFoundError(self)
        return self.files[self]

    def write_text(self, text):
        self.write_bytes(text.encode())

    def read_text(self):
        return self.read_bytes().decode()

    @contextlib.contextmanager
    def open(self, mode):
        if mode == "xb" and self.exists():
            raise FileExistsError(self)
        with io.BytesIO(self.read_bytes() if mode == "rb" else b"") as stream:
            stream.name = str(self)
            stream.fileno = lambda: self
            yield stream
            if mode == "xb":
                self.write_bytes(stream.getvalue())
            elif mode == "ab":
                self.write_bytes(self.read_bytes() + stream.getvalue())


def gauges(n):
    values = {
        "ready": 1, "authority_ready": 1, "authority_checks_total": 1,
        "device_sessions": n, "device_sockets": 2 * n,
        "device_socket_slots": 2 * n, "sessions_rotating": 0, "streams": 0, "sessions_owner_write_unknown": 0,
        "device_ingress_permits_in_use": 2 * n, "device_ingress_permits_high_water": 2 * n,
        "application_dispatches_total": 0, "control_registration_conflicts_total": 0,
        "queue_bytes": 0, "replay_bytes": 0,
        'listener_capacity_refusals_total{listener="consumer"}': 0,
        'listener_capacity_refusals_total{listener="device"}': 0,
        'sessions_by_rotation_phase{phase="active"}': n,
    }
    for label in "preparing quiescing draining committing retiring aborting recovering closed".split():
        values[f'sessions_by_rotation_phase{{phase="{label}"}}'] = 0
    for label in ("fence", "commit", "drain", "first_reply"):
        values[f'rotation_freeze_parts_total{{part="{label}"}}'] = 0
    for label in ("aborted", "recovery", "session_ended"):
        values[f'rotation_freeze_unfinished_total{{outcome="{label}"}}'] = 0
    return values


def response(values):
    body = "".join(f"tunnel_relay_{name} {value}\n" for name, value in values.items())
    return body.encode()


def heartbeat(seconds, n, **extra):
    row = dict(seconds=seconds, ready=n, connects=n, losses=0, ended=0)
    return json.dumps({**row, **extra}).encode() + b"\n"


class Inputs(unittest.TestCase):
    def test_rss_is_one_positive_kib_reading_for_the_requested_pid(self):
        result = SimpleNamespace(stdout=b"   71   11  41   7115\n", returncode=0)
        with (patch.object(subprocess, "run", return_value=result) as run,
              patch.dict(main.__globals__, os=SimpleNamespace(getpid=lambda: 11))):
            self.assertEqual(script["rss_kib"](71, 41), 7115)
            run.assert_called_once_with(["/bin/ps", "-p", "71", "-o", "pid=,ppid=,pgid=,rss="],
                                        timeout=2, capture_output=True, env={"LC_ALL": "C"}, process_group=41)
            for bad in (b"", b"72 11 41 1", b"71 10 41 1", b"71 11 55 1", b"71 11 41 0", b"71 11 41 -2",
                        b"71 11 41 1.5", b"71 11 41 1\n72 11 41 1", b"71 11 41 1 KiB"):
                result.stdout = bad
                with self.subTest(bad=bad), self.assertRaises(InvalidTrial):
                    script["rss_kib"](71, 41)
            result.stdout, result.returncode = b"71 11 41 7115", 1
            with self.assertRaises(InvalidTrial):
                script["rss_kib"](71, 41)

    def test_every_gauge_is_required_unique_and_exact(self):
        good = gauges(64) | MAINTENANCE
        with patch("http.client.HTTPConnection") as connect:
            reply = connect.return_value.getresponse.return_value
            reply.status = 200
            reply.getheader.side_effect = lambda _: str(len(reply.read.return_value))
            reply.read.return_value = response(good)
            self.assertEqual(script["metrics"](3210, 64), gauges(64) | {"tls_refusal_diagnostics": False})
            connect.assert_called_once_with("127.0.0.1", 3210, timeout=2)
            connect.return_value.request.assert_called_once_with("GET", "/metrics", headers={"Connection": "close"})
            for key in good:
                missing = good.copy()
                del missing[key]
                wrong = 1 << 64 if key == "queue_bytes" else good[key] ^ 1
                for bad in (response(missing), response(good) + response({key: good[key]}),
                            response({**good, key: wrong}), response({**good, key: "NaN"})):
                    reply.read.return_value = bad
                    with self.subTest(key=key, bad=bad), self.assertRaises(InvalidTrial):
                        script["metrics"](3210, 64)
            reply.status, reply.read.return_value = 503, response(good)
            with self.assertRaises(InvalidTrial):
                script["metrics"](3210, 64)
            reply.status = 200
            enabled = response(good) + b"# TYPE tunnel_relay_tls_handshakes_refused_total counter\n"
            reply.read.return_value = enabled
            self.assertIs(script["metrics"](3210, 64)["tls_refusal_diagnostics"], True)
            for bad in (response(good)[:-1], response(good) + b'tunnel_relay_ready{x="a"} 1\n',
                        response(good) + b'tunnel_relay_actor_maintenance_identity_lookup_errors_total{x="a"} 0\n',
                        response(good) + b'tunnel_relay_rotation_freeze_parts_total{part="other"} 0\n',
                        response(good) + b'tunnel_relay_authority_check_failures_total{class="timeout"} 1\n',
                        enabled + b'tunnel_relay_tls_handshakes_refused_total{listener="device",reason="x"} 1\n'):
                reply.read.return_value = bad
                with self.assertRaises(InvalidTrial):
                    script["metrics"](3210, 64)
            reply.read.return_value = response(good)
            reply.getheader.side_effect = lambda _: "999999"
            with self.assertRaises(InvalidTrial):
                script["metrics"](3210, 64)

    def test_optional_admission_count_checks_readiness_without_changing_output(self):
        key = "shard_admission_ready_sessions"
        header = b"# TYPE tunnel_relay_shard_admission_ready_sessions gauge\n"
        with patch("http.client.HTTPConnection") as connect:
            reply = connect.return_value.getresponse.return_value
            reply.status = 200
            reply.getheader.side_effect = lambda _: str(len(reply.read.return_value))
            for n in (0, 128, 512):
                body = response(gauges(n) | MAINTENANCE | {
                    "actor_maintenance_due_dispatches_total": n * 2,
                    "actor_maintenance_identity_rechecks_total": n,
                    "actor_maintenance_in_flight": min(n, 10),
                })
                ready = response({key: n})
                for extra in (b"", ready, header + ready):
                    reply.read.return_value = body + extra
                    self.assertEqual(script["metrics"](3210, n), gauges(n) | {"tls_refusal_diagnostics": False})
                for bad in (header, ready * 2, response({key: n + 1}), response({key: "NaN"}),
                            response({key + '{x="a"}': n})):
                    reply.read.return_value = body + bad
                    with self.subTest(n=n, bad=bad), self.assertRaises(InvalidTrial):
                        script["metrics"](3210, n)

    def test_preflight_observes_limits_and_never_changes_them(self):
        namespace = main.__globals__
        resource = namespace["resource"]
        system = SimpleNamespace(environ={}, sysconf=lambda _: 16384,
                                 uname=lambda: SimpleNamespace(release="26.0", machine="arm64"))
        with (patch.dict(namespace, sys=SimpleNamespace(platform="darwin"), os=system),
              patch("socket.getaddrinfo") as resolve,
              patch.object(resource, "getrlimit") as limit,
              patch.object(resource, "setrlimit") as change,
              patch("shutil.disk_usage") as disk):
            disk.return_value.free = 256 * 2**20
            resolve.return_value = [(None, None, None, None, ("127.0.0.1", 0))]
            limit.return_value = (4095, 65536)
            with self.assertRaisesRegex(InvalidTrial, "4096"):
                script["preflight"]()
            limit.return_value = (4096, 65536)
            self.assertEqual(script["preflight"]()["nofile_soft"], 4096)
            resolve.return_value.append((None, None, None, None, ("192.0.2.1", 0)))
            with self.assertRaisesRegex(InvalidTrial, "loopback"):
                script["preflight"]()
            disk.return_value.free -= 1
            with self.assertRaisesRegex(InvalidTrial, "fixture space"):
                script["preflight"]()
            change.assert_not_called()


class LocalTrial(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(MemoryPath, "files", {}))
        self.root = MemoryPath("/synthetic")
        self.directory = self.root / "trial"
        self.args = ["--run", "--transport", "ws"]
        for role in ("relay", "program", "authority", "redis-server"):
            binary = self.root / f"other build {role}"
            binary.write_text(role)
            self.args.extend(["--" + role, str(binary)])
        self.now = 0
        self.suspended = 0
        self.wait_suspensions = {}
        self.extra_counters = {}
        self.slow_reads = set()
        self.next_report = {}
        self.children = {}
        self.groups = []
        self.population = 0
        self.ps_calls = 0
        self.fault = None
        self.config = ""
        self.kind = "ws"
        self.high = 256
        self.handlers = {}
        self.removed = False
        self.pgids = {}
        self.killed = []
        self.system = SimpleNamespace(getpid=lambda: 11, getpgrp=lambda: 12, getpgid=self.pgids.__getitem__,
                                      killpg=self.killpg, fstat=lambda fd: SimpleNamespace(st_dev=1, st_ino=str(fd)),
                                      access=lambda path, mode: path.is_file(), X_OK=1, environ={})
        self.http = Mock()
        self.http.return_value.getresponse.side_effect = self.scrape
        # Simulated Darwin uptime stops during sleep. CLOCK_MONOTONIC advances.
        self.clock = SimpleNamespace(monotonic=Mock(side_effect=lambda: self.now), sleep=self.advance,
                                     CLOCK_MONOTONIC=1, clock_gettime_ns=self.clock_ns)
        self.enterContext(patch.dict(main.__globals__, time=self.clock, Path=MemoryPath, os=self.system,
                                     http=SimpleNamespace(client=SimpleNamespace(HTTPConnection=self.http)),
                                     preflight=lambda: {}, tempfile=SimpleNamespace(mkdtemp=self.temporary),
                                     shutil=SimpleNamespace(rmtree=self.remove)))
        self.enterContext(patch.dict(Trial.prepare.__globals__, os=self.system))
        self.enterContext(patch("subprocess.Popen", side_effect=self.spawn))
        self.enterContext(patch("subprocess.check_output", return_value="a" * 40 + "\n"))
        self.enterContext(patch("subprocess.run", side_effect=self.ps))
        self.enterContext(patch("signal.signal", side_effect=self.handlers.__setitem__))
        self.alarm = self.enterContext(patch("signal.alarm"))
        self.enterContext(patch.object(Trial, "redis_command", side_effect=self.redis_command))

    def temporary(self, *, dir, prefix):
        self.assertEqual(dir, "/private/tmp")
        return str(self.directory)

    def clock_ns(self, name):
        self.assertEqual(name, self.clock.CLOCK_MONOTONIC)
        return round((self.now + self.suspended) * 1_000_000_000)

    def remove(self, directory):
        self.assertEqual(directory, self.directory)
        self.assertTrue(all(child.wait.called for child in self.children.values()))
        self.removed = True

    def killpg(self, pgid, sig):
        self.assertGreater(pgid, 1)
        self.assertNotEqual(pgid, self.system.getpgrp())
        self.assertEqual(pgid, self.children.get("redis", self.children["files"]).pid)
        self.assertEqual(sig, signal.SIGKILL)
        self.killed.append(pgid)
        if self.fault == "interrupt cleanup":
            self.handlers[signal.SIGINT]()
            self.handlers[signal.SIGHUP]()
        if self.fault == "group failed":
            raise PermissionError(CANARY)

    def redis_command(self, *words):
        if words == ("PING",):
            return "PONG"
        self.assertEqual(words, ("INFO", "server"))
        return "process_id:0" if self.fault == "pid" else f"process_id:{self.children['redis'].pid}\r\n"

    def files(self, settings):
        (self.directory / "redis").mkdir()
        (self.directory / "redis/redis.conf").write_text(
            f"bind 127.0.0.1\nport 0\ntls-port 9001\ndir {self.directory}/redis\n")
        (self.directory / "plan.json").write_text('{"redis_port":9001,"namespace":"trial","incarnation":"one"}')
        ports = dict(device_port=9002, consumer_port=9003, public_port=9004, token=CANARY)
        (self.directory / "fleet.json").write_text(json.dumps(ports))
        host = "0.0.0.0" if self.fault == "wildcard" else "127.0.0.1"
        namespace = "other" if self.fault == "wrong plan" else "trial"
        (self.directory / "relay.toml").write_text(
            settings + f'device_masque = true\ndevice_bind = "{host}:9002"\nconsumer_bind = "127.0.0.1:9003"\n'
            f'redis_namespace = "{namespace}"\ndeployment_incarnation = "one"\n'
            'redis_url = "rediss://localhost:9001/0"\n[public]\nbind = "127.0.0.1:9004"\n')

    def spawn(self, args, *, cwd, env, stdin, stdout, stderr, process_group):
        self.assertEqual(cwd, self.directory)
        self.assertEqual(set(env), {"HOME", "TMPDIR", "LC_ALL"})
        self.assertEqual(stdin, subprocess.DEVNULL)
        self.assertEqual(process_group, self.children["redis"].pid if "redis" in self.children else 0)
        child = Mock(pid=40 + len(self.children), args=args)
        self.pgids[child.pid] = process_group or child.pid
        child.poll.return_value = None
        child.wait.return_value = 0 if "prepare" in args else -signal.SIGKILL
        if "private-catalog" not in args:
            stderr.write((CANARY + "\n").encode())
        if args[0] == self.args[self.args.index("--redis-server") + 1]:
            name = "redis"
        elif args[1] == "serve":
            name = "relay"
            self.assertEqual(args[0], self.args[self.args.index("--relay") + 1])
            self.config = MemoryPath(args[-1]).read_text()
            if self.fault != "listener":
                stderr.write(b"tunnel-relay metrics listening: metrics=127.0.0.1:9123\n"
                             b"tunnel-relay listening: consumer=127.0.0.1:9003 device=127.0.0.1:9002\n")
        else:
            self.assertEqual(args[0], self.args[self.args.index("--program") + 1])
            flags = dict(zip(args[2::2], args[3::2], strict=True))
            self.assertEqual(flags["--dir"], str(cwd))
            name = args[1]
            if name == "prepare":
                name = flags["--step"]
                self.assertEqual(flags["--device-host"], "")
                if name in self.wait_suspensions:
                    def finish(*, timeout):
                        self.suspended += self.wait_suspensions[name]
                        return 0
                    child.wait.side_effect = finish
                if name == "files":
                    self.assertNotIn("quiet_tls", flags["--settings"])
                    self.files(flags["--settings"])
                    if self.fault == "files failed":
                        child.wait.return_value = 1
                    if self.fault == "suspended deadline":
                        self.suspended = 360
                else:
                    self.assertEqual(name, "private-catalog")
                    self.assertNotIn("quiet_tls", (cwd / "relay.toml").read_text())
                    self.assertNotIn("[public]", (cwd / "relay.toml").read_text())
                    kinds = ("ws", "h2", "h3", "t3")
                    for kind in kinds:
                        count = self.high if self.kind == kind else 0
                        self.assertEqual(flags["--" + kind], str(count))
                        if kind != "t3" or self.fault not in ("missing line", "legacy"):
                            stderr.write(f"prepared {count} {kind}\n".encode())
                        if self.fault == "short manifest" and count:
                            count -= 1
                        if kind == "t3" and self.fault == "missing t3":
                            continue
                        if kind == "t3" and self.fault == "nonempty t3":
                            count += 1
                        (cwd / f"exits-{kind}.jsonl").write_bytes(b"{}\n" * count)
                    if self.fault in ("legacy", "nonzero"):
                        child.wait.return_value = 1
                    if self.fault == "unsupported":
                        stderr.seek(0)
                        stderr.truncate()
                        stderr.write(b'Error: "--step files or --step catalog"\n')
                        child.wait.return_value = 1
                    if self.fault == "legacy":
                        stderr.write(b'Error: "no [public] table"\n')
                    if self.fault == "catalog error":
                        stderr.write(CANARY.encode())
                    if self.fault == "timeout":
                        child.wait.side_effect = [subprocess.TimeoutExpired(CANARY, 60), -signal.SIGKILL]
            if name == "exits":
                name += flags["--from"]
                self.assertEqual(flags["--kind"], self.kind)
                self.assertEqual(flags["--rate"], "100")
                self.assertEqual(int(flags["--from"]), self.population)
                count = int(flags["--count"])
                path = MemoryPath(stdout.name)
                # Independent half-second producers. A short poll can yield no
                # new line, or a line from only one of the retained processes.
                self.next_report[path] = 0.25 if self.groups and self.slow_reads else 0.375
                self.groups.append((path, count, self.now))
                self.population += count
        self.children[name] = child
        if name == "exits64" and self.fault in ("launch deadline", "launch signal"):
            self.handlers[signal.SIGALRM if self.fault == "launch deadline" else signal.SIGTERM]()
        if name == "files" and self.fault == "first launch":
            child.wait.return_value = -signal.SIGKILL
            self.handlers[signal.SIGALRM]()
        return child

    def advance(self, seconds):
        self.now = round(self.now + seconds, 9)
        if self.fault == "settle gap" and self.now == 1:
            self.now += 28
        if self.fault == "sleep before check" and self.ps_calls == 1:
            self.suspended = 20
        if self.fault == "late final" and self.ps_calls == 30 and not self.population:
            self.now += 1
        if self.fault == "deadline" and self.population:
            self.handlers[signal.SIGALRM]()
        if self.fault == "signal" and self.population:
            self.handlers[signal.SIGTERM]()
        for i, (path, count, start) in enumerate(self.groups):
            if i == 0 and self.population == 256:
                if self.fault == "silent":
                    continue
                if self.fault == "exit":
                    self.children["exits0"].poll.return_value = 0
                if self.fault == "late" and self.ps_calls == 90:
                    count -= 1
                if self.fault == "frozen final" and self.ps_calls == 90:
                    continue
                if self.fault == "exit waiting" and self.ps_calls == 90 and self.now > 184:
                    self.children["exits0"].poll.return_value = 0
                if self.fault == "deadline delivery" and self.ps_calls == 90 and self.now < 185:
                    continue
            if self.fault == "pending":
                count -= 1
            if self.fault == "truncated partial" and self.ps_calls == 90 and i == 0 and self.now > 184:
                path.write_bytes(path.read_bytes().removesuffix(b'{"ready":'))
                continue
            with path.open("ab") as stream:
                elapsed = self.now - start
                if self.fault == "buffered" and self.ps_calls == 90 and i == 0:
                    if self.now == 184:
                        stream.write(heartbeat(elapsed - 1, count))
                    continue
                if self.fault == "producer gap" and self.ps_calls == 90 and i == 0:
                    # The last producer timestamp was 182.875. A new timestamp
                    # at 184.95 meets the tick deadline but hides a long stall.
                    if self.now == 184.95:
                        stream.write(heartbeat(elapsed, count))
                    continue
                if self.fault == "partial" and self.ps_calls == 90 and self.now > 184:
                    continue
                extra = {}
                if self.fault == "poll loss" and self.ps_calls == 90 and i == 0 and self.now > 184:
                    extra["losses"] = 1
                if i == 0 and self.population == 256 and self.fault in (
                        "attempts", "failed", "waited", "answered", "ended", "losses", "connects"):
                    extra[self.fault] = count + 1 if self.fault == "connects" else 1
                while self.next_report[path] <= elapsed:
                    produced = self.next_report[path]
                    self.next_report[path] += 0.5
                    stream.write(heartbeat(produced, min(count, int(100 * produced)), **(self.extra_counters | extra)))
                    extra = {}
                if self.fault in ("partial", "truncated partial") and self.ps_calls == 90 and i == 0:
                    stream.write(b'{"ready":')

    def scrape(self):
        self.http.assert_called_with("127.0.0.1", 9123, timeout=2)
        if self.fault == "delayed metrics":
            self.now += 2.1
        if self.fault == "settle scrape" and self.now == 1:
            self.now += 1
        if self.fault == "final scrape" and self.ps_calls == 30 and not self.population:
            self.now += 1
        values = gauges(self.population) | MAINTENANCE
        # The stock relay can hold an attached session without an unknown
        # owner write. A confirmation does not erase the original error.
        if self.fault == "identity hold" and self.population:
            values["actor_maintenance_identity_lookup_errors_total"] = 1
        if self.fault == "recovered renewal" and self.ps_calls == 90:
            values["actor_maintenance_unknown_owner_writes_total"] = 1
            values["actor_maintenance_unknown_owner_readbacks_total"] = 1
        if self.fault == "admission blocked":
            values["shard_admission_ready_sessions"] = self.population - int(self.ps_calls == 90)
        if self.fault != "frozen authority":
            values["authority_checks_total"] = 1 + int(self.now)
        if self.fault == "authority reset" and self.ps_calls == 89:
            values["authority_checks_total"] = 1
        if self.population and self.ps_calls == 88:
            values["queue_bytes"] = 96
        if self.fault == "stale relay" and self.ps_calls == 85:
            values["device_sessions"] -= 1
        if self.fault == "overlap" and self.ps_calls == 90:
            values["device_ingress_permits_high_water"] += 1
        body = response(values)
        return SimpleNamespace(status=200, read=lambda _: body, getheader=lambda _: str(len(body)))

    def ps(self, command, *, process_group, **_):
        pid = self.children["relay"].pid
        self.assertEqual(command[2], str(pid))
        self.assertEqual(process_group, self.children["redis"].pid)
        self.ps_calls += 1
        if self.ps_calls in self.slow_reads:
            self.now = round(self.now + 0.910, 9)
        if self.fault == "sleep in ps" and self.ps_calls == 1:
            self.suspended = 20
        if self.fault == "sleep between" and self.ps_calls == 2:
            self.suspended = 20
        if self.fault == "slow overrun" and self.ps_calls == 31:
            self.now += 1
        if self.fault == "relay ended" and self.ps_calls == 90:
            self.children["relay"].poll.return_value = 0
        if self.fault == "changed binary" and self.ps_calls == 90:
            MemoryPath(self.children["relay"].args[0]).write_text(CANARY)
        if self.fault == "changed group" and self.ps_calls == 90:
            self.pgids[pid] = self.system.getpgrp()
        if self.fault == "exited before stop" and self.ps_calls == 90:
            self.children["relay"].wait.return_value = 0
        if self.fault == "cleanup timeout" and self.ps_calls == 90:
            def timeout(*, timeout):
                self.now += timeout
                raise subprocess.TimeoutExpired(CANARY, timeout)
            self.children["redis"].wait.side_effect = timeout
        if self.fault == "interrupted wait" and self.ps_calls == 90:
            self.children["redis"].wait.side_effect = [KeyboardInterrupt(), -signal.SIGKILL]
        if self.fault == "all gone" and self.ps_calls == 90:
            for child in self.children.values():
                child.poll.return_value = 0
        rss = 1000 + 3 * self.population + self.ps_calls % 2
        return SimpleNamespace(returncode=0, stdout=f"{pid} 11 {process_group} {rss}\n".encode())

    def simulate(self, *args):
        if self.fault in ("exit waiting", "poll loss"):
            self.slow_reads = {90}
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main([*self.args, *args])
        self.assertEqual([args.args for args in self.alarm.call_args_list], [(360,), (0,)])
        self.clock.monotonic.assert_not_called()
        self.assertNotIn(CANARY, out.getvalue())
        self.assertNotIn(str(self.root), out.getvalue())
        self.assertEqual(self.removed, self.fault != "cleanup timeout")
        for name, child in self.children.items():
            self.assertTrue(child.wait.called, name)
            if self.fault == "group failed" and name not in ("files", "private-catalog"):
                child.kill.assert_called_once()
        if self.fault == "all gone":
            self.assertEqual(self.killed, [])
        elif "redis" in self.children or self.fault == "first launch":
            self.assertTrue(self.killed)
        if self.fault == "cleanup timeout":
            self.assertEqual(self.children["redis"].wait.call_args.kwargs["timeout"], 3)
            for name in ("origin", "relay", "exits0", "exits64"):
                self.children[name].wait.assert_called_once_with(timeout=0)
        if self.fault == "interrupted wait":
            self.assertEqual(self.children["redis"].wait.call_count, 2)
        if self.fault == "suspended deadline":
            self.children["files"].wait.assert_called_once_with(timeout=0)
        if self.fault in ("nonzero", "legacy", "unsupported", "missing line", "short manifest",
                          "nonempty t3", "missing t3", "catalog error"):
            self.assertNotIn("relay", self.children)
        rows = list(map(json.loads, out.getvalue().splitlines()))
        self.assertEqual(rows[0]["fixture_id"], self.directory.name)
        self.assertEqual(rows[0]["nonce"], rows[-1]["nonce"])
        self.assertEqual(rows[0]["head"], rows[-1]["head"])
        self.assertEqual(code, int(self.fault is not None), rows[-1])
        if code == 0:
            self.check_transcript(rows)
        return rows

    def check_transcript(self, rows):
        self.assertEqual(self.ps_calls, 90)
        self.assertEqual([r["step"] for r in rows], ["start", "private_catalog", "prepared", "listening"]
                         + (["sample"] * 30 + ["plateau"]) * 3 + ["summary"])
        for index, level in enumerate((0, self.high // 4, self.high)):
            first = 4 + index * 31
            samples, plateau = rows[first:first + 30], rows[first + 30]
            self.assertEqual(tuple(plateau), ("step", "ready", "median_rss_kib", "rss_kib", "final_check"))
            self.assertEqual(plateau["ready"], level)
            self.assertEqual(plateau["rss_kib"], [row["rss_kib"] for row in samples])
            relay_keys = set(gauges(level)) | {"tls_refusal_diagnostics"}
            for record in [*samples, plateau["final_check"]]:
                self.assertEqual(set(record["relay"]), relay_keys)
            origins = set()
            for tick, (row, following) in enumerate(zip(samples, samples[1:] + [plateau["final_check"]]), 30):
                self.assertEqual(tuple(row), ("step", "ready", "elapsed_s", "after_ps_ns", "rss_kib",
                                              "generators", "relay"))
                self.assertEqual(row["ready"], level)
                self.assertTrue(tick <= row["elapsed_s"] < tick + 1)
                origins.add(row["after_ps_ns"] - round(row["elapsed_s"] * 1_000_000_000))
                self.assertEqual(len(following["generators"]), index)
                for group in following["generators"]:
                    self.assertGreater(group["earliest_ns"], row["after_ps_ns"])
            self.assertEqual(len(origins), 1)

    def reject_late_wait(self, step, seconds):
        self.wait_suspensions[step] = seconds
        self.fault = "late preparation"
        rows = self.simulate()
        self.assertEqual([row["step"] for row in rows], ["start", "failed"])
        self.assertIn(step, rows[-1]["reason"])
        self.assertIn("60 second", rows[-1]["reason"])
        self.children[step].wait.assert_called_once_with(timeout=60)
        self.assertNotIn("redis" if step == "files" else "origin", self.children)

    def test_suspend_during_files_wait(self):
        self.reject_late_wait("files", 61)

    def test_suspend_during_private_catalog_wait(self):
        self.reject_late_wait("private-catalog", 61)

    def test_wait_at_deadline_is_late(self):
        self.reject_late_wait("private-catalog", 60)

    def finish_at(self, seconds):
        report = Trial.report
        checks = []

        def after_report(name):
            checks.append(self.alarm.call_count)
            return self.clock_ns(name)

        def delayed(trial, step, **values):
            report(trial, step, **values)
            if step == "plateau" and values["ready"] == self.high:
                self.suspended = seconds - self.now
                self.clock.clock_gettime_ns = after_report

        with patch.object(Trial, "report", delayed):
            rows = self.simulate()
        self.assertIn(1, checks, "no clock check between the final report and alarm(0)")
        return rows

    def test_both_waits_and_completion_just_inside_deadlines(self):
        self.wait_suspensions = {"files": 59.999999999, "private-catalog": 59.999999999}
        rows = self.finish_at(359.999999999)
        self.assertEqual(rows[-1]["step"], "summary")

    def reject_late_completion(self, seconds):
        self.fault = "late completion"
        rows = self.finish_at(seconds)
        self.assertEqual(self.ps_calls, 90)
        self.assertEqual([row["step"] for row in rows[-2:]], ["plateau", "failed"])
        self.assertEqual(rows[-1]["reason"], "360 second trial deadline")
        self.assertFalse(any(row["step"] == "summary" for row in rows))

    def test_final_report_at_deadline_is_late(self):
        self.reject_late_completion(360)

    def test_suspend_during_final_report_without_alarm_delivery(self):
        self.reject_late_completion(365)

    def test_slow_ps_waits_for_strictly_newer_heartbeats_in_the_same_tick(self):
        self.slow_reads = {31, 61, 90}
        rows = self.simulate()
        samples = [r for r in rows if r["step"] == "sample"]
        self.assertEqual(samples[30]["after_ps_ns"], 91_910_000_000)
        self.assertEqual(samples[31]["generators"][0]["earliest_ns"], 92_374_999_999)
        self.assertLess(samples[31]["after_ps_ns"], 93_000_000_000)
        final = rows[-2]["final_check"]["generators"]
        self.assertEqual(len(final), 2)
        self.assertTrue(all(g["earliest_ns"] > samples[-1]["after_ps_ns"] for g in final))
        self.assertLess(self.now, 185)

    def test_same_generator_two_groups_and_empty_baseline(self):
        rows = self.simulate("--device-quiet-tls", "true")
        self.assertTrue(self.config.startswith("device_quiet_tls = true\n"))
        self.assertNotIn("[public]", self.config)
        self.assertEqual(rows[1]["step"], "private_catalog")
        self.assertEqual(rows[1]["status"], 0)
        self.assertEqual(rows[1]["manifests"], {"ws": 256, "h2": 0, "h3": 0, "t3": 0})
        self.assertIs(rows[0]["device_quiet_tls"], True)
        self.assertEqual([count for _, count, _ in self.groups], [64, 192])
        self.assertEqual(self.now, 3 * 60 + 1 + 3)
        self.assertEqual(set(rows[0]["sha256"]), {"relay", "program", "redis_server", "authority"})
        samples = [row for row in rows if row["step"] == "sample"]
        self.assertEqual(samples[88]["relay"]["queue_bytes"], 96)
        self.assertEqual([len(row["generators"]) for row in samples], [0] * 30 + [1] * 30 + [2] * 30)
        self.assertEqual(set(samples[-1]["generators"][0]),
                         {"pid", "earliest_ns", "ready", "connects", "losses", "ended"})
        self.assertEqual(len({r["generators"][0]["pid"] for r in samples[30:]}), 1)
        baselines = [row for row in rows if row["step"] == "plateau"]
        self.assertEqual([row["median_rss_kib"] for row in baselines], [1000.5, 1192.5, 1768.5])
        self.assertEqual(baselines[0]["rss_kib"], [1001, 1000] * 15)
        self.assertEqual(rows[-1]["step"], "summary")
        self.assertEqual(rows[-1]["slope_bytes_per_exit"], 3072)
        self.assertEqual(rows[-1]["above_empty_bytes_per_exit"], {"64": 3072, "256": 3072})
        self.assertEqual(rows[-1]["total_bytes_per_exit"]["64"], 1192.5 * 16)
        self.assertTrue(all(g["earliest_ns"] > samples[-1]["after_ps_ns"]
                            for g in baselines[-1]["final_check"]["generators"]))

    def test_explicit_false_h2_and_larger_bounded_pair(self):
        self.kind, self.high = "h2", 512
        self.args[2] = "h2"
        # Exercise an extended producer explicitly. Stock H2 omits these too.
        self.extra_counters = dict(attempts=0, waited=0, failed=0, answered=0, joined=8)
        rows = self.simulate("--device-quiet-tls", "false", "--levels", "128,512")
        self.assertIs(rows[0]["device_quiet_tls"], False)
        self.assertTrue(self.config.startswith("device_quiet_tls = false\n"))
        self.assertEqual([count for _, count, _ in self.groups], [128, 384])
        for group in rows[-2]["final_check"]["generators"]:
            for key in ("attempts", "failed", "waited", "answered"):
                self.assertEqual(group[key], 0)
        self.assertEqual(rows[-1]["slope_bytes_per_exit"], 3072)

    def test_stock_h3_omits_quiet_key_and_authority(self):
        self.kind = self.args[2] = "h3"
        i = self.args.index("--authority")
        del self.args[i:i + 2]
        rows = self.simulate()
        self.assertIsNone(rows[0]["device_quiet_tls"])
        self.assertNotIn("device_quiet_tls", self.config)
        self.assertNotIn("authority", rows[0]["sha256"])

    def test_cli_refuses_other_scales_endpoints_and_implicit_execution(self):
        parse = script["arguments"]
        for extra in (["--levels", "1,20000"], ["--settings", "arbitrary"], ["--transport", "t3"],
                      ["--relay", "relative"], ["--authority", str(self.root)], ["--device-quiet-tls", "on"],
                      ["--device-host", "localhost"], ["--redis-server", str(Path(__file__).resolve())]):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse(self.args + extra)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse(self.args[1:])
        self.assertEqual(parse(self.args + ["--levels", "128,512"]).levels, (128, 512))
        self.assertIsNone(parse(self.args).device_quiet_tls)


def failed_case(fault, reason):
    def test(self):
        self.fault = fault
        rows = self.simulate()
        self.assertEqual(rows[-1]["step"], "failed")
        self.assertRegex(rows[-1]["reason"], reason)
        self.assertFalse(any(row["step"] == "summary" for row in rows))
    return test


for failure, why in {
    "settle gap": "interval", "settle scrape": "interval", "sleep between": "interval",
    "late final": "interval", "final scrape": "interval", "sleep in ps": "interval",
    "sleep before check": "interval",
    "slow overrun": "interval", "frozen final": "heartbeat|reporting", "exit waiting": "PID .* exited",
    "producer gap": "generator", "poll loss": "generator", "deadline delivery": "interval",
    "truncated partial": "generator", "suspended deadline": "360 second",
    "pid": "wrong disposable Redis PID", "wildcard": "unexpected fleet endpoint", "timeout": "TimeoutExpired",
    "listener": "relay listeners", "silent": "stopped reporting", "exit": "PID .* exited", "late": "generator",
    "pending": "join timeout", "stale relay": "device_sessions", "catalog error": "preparation lines",
    "nonzero": "private-catalog failed", "legacy": "private-catalog failed", "files failed": "files failed",
    "unsupported": "private-catalog failed", "all gone": "PID .* exited", "interrupted wait": "cleanup",
    "missing line": "preparation lines", "missing t3": "manifest", "nonempty t3": "manifest",
    "deadline": "360 second", "signal": "interrupted", "first launch": "360 second",
    "launch deadline": "360 second", "launch signal": "interrupted", "interrupt cleanup": "interrupted",
    "group failed": "cleanup", "changed group": "process group", "exited before stop": "cleanup",
    "overlap": "device_ingress_permits_high_water",
    "identity hold": "actor_maintenance_identity_lookup_errors_total",
    "recovered renewal": "actor_maintenance_unknown_owner_writes_total",
    "admission blocked": "shard_admission_ready_sessions",
    "wrong plan": "unexpected fleet endpoint", "frozen authority": "stale Redis authority",
    "authority reset": "stale Redis authority",
    "buffered": "heartbeat produced after RSS", "partial": "incomplete final", "relay ended": "PID .* exited",
    "attempts": "generator", "ended": "generator", "losses": "generator", "connects": "generator",
    "failed": "generator", "waited": "generator", "answered": "generator",
    "short manifest": "manifest count", "delayed metrics": "late relay metrics",
    "cleanup timeout": "could not stop", "changed binary": "binaries changed",
}.items():
    setattr(LocalTrial, "test_reject_" + failure.replace(" ", "_"), failed_case(failure, why))


if __name__ == "__main__":
    unittest.main()
