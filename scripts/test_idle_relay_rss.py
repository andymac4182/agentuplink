"""Only synthetic files, child handles, metrics, time and ps output. No sockets or processes."""

import contextlib
import io
import json
from pathlib import Path
import runpy
import signal
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch


script = runpy.run_path(str(Path(__file__).with_name("idle-relay-rss.py")))
main = script["main"]
Trial = script["Trial"]
InvalidTrial = script["InvalidTrial"]
CANARY = "synthetic-private-marker"


def gauges(n):
    return {
        "ready": 1, "authority_ready": 1, "device_sessions": n, "device_sockets": 2 * n,
        "device_socket_slots": 2 * n, "sessions_rotating": 0, "streams": 0, "sessions_owner_write_unknown": 0,
        "application_dispatches_total": 0, 'rotation_freeze_parts_total{part="fence"}': 0,
        'rotation_freeze_parts_total{part="commit"}': 0,
    }


def response(values):
    body = "".join(f"tunnel_relay_{name} {value}\n" for name, value in values.items())
    return body.encode()


def heartbeat(seconds, n, **extra):
    row = dict(seconds=seconds, ready=n, connects=n, losses=0, ended=0)
    return json.dumps({**row, **extra}).encode() + b"\n"


class Inputs(unittest.TestCase):
    def test_rss_is_one_positive_kib_reading_for_the_requested_pid(self):
        result = SimpleNamespace(stdout=b"   71   7115\n", returncode=0)
        with patch.object(subprocess, "run", return_value=result) as run:
            self.assertEqual(script["rss_kib"](71), 7115)
            run.assert_called_once_with(["/bin/ps", "-p", "71", "-o", "pid=,rss="],
                                        timeout=2, capture_output=True, env={"LC_ALL": "C"})
            for bad in (b"", b"72 1", b"71 0", b"71 -2", b"71 1.5", b"71 1\n72 1", b"71 1 KiB"):
                result.stdout = bad
                with self.subTest(bad=bad), self.assertRaises(InvalidTrial):
                    script["rss_kib"](71)
            result.stdout, result.returncode = b"71 7115", 1
            with self.assertRaises(InvalidTrial):
                script["rss_kib"](71)

    def test_every_gauge_is_required_unique_and_exact(self):
        good = gauges(64)
        with patch("http.client.HTTPConnection") as connect:
            reply = connect.return_value.getresponse.return_value
            reply.status = 200
            reply.getheader.side_effect = lambda _: str(len(reply.read.return_value))
            reply.read.return_value = response(good)
            self.assertEqual(script["metrics"](3210, 64), good)
            connect.assert_called_once_with("127.0.0.1", 3210, timeout=2)
            connect.return_value.request.assert_called_once_with("GET", "/metrics", headers={"Connection": "close"})
            for key in good:
                missing = good.copy()
                del missing[key]
                for bad in (response(missing), response(good) + response({key: good[key]}),
                            response({**good, key: good[key] ^ 1}), response({**good, key: "NaN"})):
                    reply.read.return_value = bad
                    with self.subTest(key=key, bad=bad), self.assertRaises(InvalidTrial):
                        script["metrics"](3210, 64)
            reply.status, reply.read.return_value = 503, response(good)
            with self.assertRaises(InvalidTrial):
                script["metrics"](3210, 64)
            reply.status = 200
            for bad in (response(good)[:-1], response(good) + b'tunnel_relay_ready{x="a"} 1\n'):
                reply.read.return_value = bad
                with self.assertRaises(InvalidTrial):
                    script["metrics"](3210, 64)
            reply.read.return_value = response(good)
            reply.getheader.side_effect = lambda _: "999999"
            with self.assertRaises(InvalidTrial):
                script["metrics"](3210, 64)

    def test_preflight_observes_limits_and_never_changes_them(self):
        namespace = main.__globals__
        resource = namespace["resource"]
        with (patch.dict(namespace, sys=SimpleNamespace(platform="darwin")),
              patch.dict("os.environ", SSLKEYLOGFILE=""),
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
        temp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.args = ["--run", "--transport", "ws"]
        for role in ("relay", "program", "authority", "redis-server"):
            binary = self.root / f"other build {role}"
            binary.write_text(role)
            binary.chmod(0o700)
            self.args.extend(["--" + role, str(binary)])
        self.now = 0
        self.children = {}
        self.groups = []
        self.population = 0
        self.ps_calls = 0
        self.fault = None
        self.config = ""
        self.kind = "ws"
        self.high = 256
        self.handlers = {}
        self.http = Mock()
        self.http.return_value.getresponse.side_effect = self.scrape
        self.clock = SimpleNamespace(monotonic=lambda: self.now, sleep=self.advance, CLOCK_MONOTONIC=1,
                                     clock_gettime_ns=lambda _: round(self.now * 1e9))
        self.enterContext(patch.dict(main.__globals__, time=self.clock,
                                     http=SimpleNamespace(client=SimpleNamespace(HTTPConnection=self.http)),
                                     preflight=lambda: {}, tempfile=SimpleNamespace(TemporaryDirectory=self.temporary)))
        self.enterContext(patch.dict(Trial.prepare.__globals__, time=self.clock))
        self.enterContext(patch("subprocess.Popen", side_effect=self.spawn))
        self.enterContext(patch("subprocess.check_output", return_value="a" * 40 + "\n"))
        self.enterContext(patch("subprocess.run", side_effect=self.ps))
        self.enterContext(patch("signal.signal", side_effect=self.handlers.__setitem__))
        self.alarm = self.enterContext(patch("signal.alarm"))
        self.enterContext(patch.object(Trial, "redis_command", side_effect=self.redis_command))

    def temporary(self, *, dir, prefix):
        self.assertEqual(dir, "/private/tmp")
        return tempfile.TemporaryDirectory(dir=self.root, prefix=prefix)

    def redis_command(self, *words):
        if words == ("PING",):
            return "PONG"
        self.assertEqual(words, ("INFO", "server"))
        return "process_id:0" if self.fault == "pid" else f"process_id:{self.children['redis'].pid}\r\n"

    def files(self, settings):
        (self.directory / "redis").mkdir()
        (self.directory / "redis/redis.conf").write_text(
            f"bind 127.0.0.1\nport 0\ntls-port 9001\ndir {self.directory}/redis\n")
        (self.directory / "plan.json").write_text('{"redis_port":9001}')
        ports = dict(device_port=9002, consumer_port=9003, public_port=9004, token=CANARY)
        (self.directory / "fleet.json").write_text(json.dumps(ports))
        host = "0.0.0.0" if self.fault == "wildcard" else "127.0.0.1"
        (self.directory / "relay.toml").write_text(
            settings + f'device_masque = true\ndevice_bind = "{host}:9002"\nconsumer_bind = "127.0.0.1:9003"\n'
            'redis_url = "rediss://localhost:9001/0"\n[public]\nbind = "127.0.0.1:9004"\n')

    def spawn(self, args, *, cwd, env, stdin, stdout, stderr):
        self.directory = cwd
        self.assertEqual(set(env), {"HOME", "TMPDIR", "LC_ALL"})
        self.assertEqual(stdin, subprocess.DEVNULL)
        child = Mock(pid=40 + len(self.children), args=args)
        child.poll.return_value = None
        child.wait.return_value = 0
        if "catalog" not in args:
            stderr.write((CANARY + "\n").encode())
        if args[0] == self.args[self.args.index("--redis-server") + 1]:
            name = "redis"
        elif args[1] == "serve":
            name = "relay"
            self.assertEqual(args[0], self.args[self.args.index("--relay") + 1])
            self.config = Path(args[-1]).read_text()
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
                if name == "files":
                    self.assertNotIn("quiet_tls", flags["--settings"])
                    self.files(flags["--settings"])
                else:
                    self.assertNotIn("quiet_tls", (cwd / "relay.toml").read_text())
                    self.assertNotIn("[public]", (cwd / "relay.toml").read_text())
                    quantities = [self.high if self.kind == k else 0 for k in ("ws", "h2", "h3")]
                    for kind, count in zip(("ws", "h2", "h3"), quantities, strict=True):
                        stderr.write(f"prepared {count} {kind}\n".encode())
                        if self.fault == "short manifest" and count:
                            count -= 1
                        (cwd / f"exits-{kind}.jsonl").write_bytes(b"{}\n" * count)
                    stderr.write(b'Error: "no [public] table"\n')
                    child.wait.return_value = 1 if self.fault != "unexpected success" else 0
                    if self.fault == "catalog error":
                        stderr.write(CANARY.encode())
                    self.assertEqual([flags["--" + k] for k in ("ws", "h2", "h3", "t3")],
                                     list(map(str, quantities)) + ["0"])
                    if self.fault == "timeout":
                        child.wait.side_effect = [subprocess.TimeoutExpired(CANARY, 60), 0]
            if name == "exits":
                name += flags["--from"]
                self.assertEqual(flags["--kind"], self.kind)
                self.assertEqual(flags["--rate"], "100")
                self.assertEqual(int(flags["--from"]), self.population)
                count = int(flags["--count"])
                self.groups.append((Path(stdout.name), count, self.now))
                self.population += count
        self.children[name] = child
        return child

    def advance(self, seconds):
        self.now += seconds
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
            if self.fault == "pending":
                count -= 1
            with path.open("ab") as stream:
                elapsed = self.now - start
                if self.fault == "buffered" and self.ps_calls == 90:
                    stream.write(heartbeat(elapsed - 1, count))
                    continue
                # Older generators omit these. A successful join can take nonzero time.
                activity = dict(attempts=0, waited=0, failed=0, answered=0, joined=8) if self.kind == "h2" else {}
                extra = {}
                if i == 0 and self.population == 256 and self.fault in (
                        "attempts", "failed", "waited", "answered", "ended", "losses", "connects"):
                    extra[self.fault] = count + 1 if self.fault == "connects" else 1
                for lag, counters in ((0.625, extra), (0.125, {})):
                    seconds = elapsed - lag
                    stream.write(heartbeat(seconds, min(count, int(100 * seconds)), **(activity | counters)))
                if self.fault == "partial" and self.ps_calls == 90:
                    stream.write(b'{"ready":')

    def scrape(self):
        self.http.assert_called_with("127.0.0.1", 9123, timeout=2)
        if self.fault == "delayed metrics":
            self.now += 2.1
        values = gauges(self.population)
        if self.fault == "stale relay" and self.ps_calls == 85:
            values["device_sessions"] -= 1
        body = response(values)
        return SimpleNamespace(status=200, read=lambda _: body, getheader=lambda _: str(len(body)))

    def ps(self, command, **_):
        pid = self.children["relay"].pid
        self.assertEqual(command[2], str(pid))
        self.ps_calls += 1
        if self.fault == "relay ended" and self.ps_calls == 90:
            self.children["relay"].poll.return_value = 0
        if self.fault == "changed binary" and self.ps_calls == 90:
            Path(self.children["relay"].args[0]).write_text(CANARY)
        if self.fault == "cleanup timeout" and self.ps_calls == 90:
            self.children["redis"].wait.side_effect = subprocess.TimeoutExpired(CANARY, 3)
        rss = 1000 + 3 * self.population + self.ps_calls % 2
        return SimpleNamespace(returncode=0, stdout=f"{pid} {rss}\n".encode())

    def simulate(self, *args):
        with contextlib.redirect_stdout(io.StringIO()) as out:
            code = main([*self.args, *args])
        self.assertEqual([args.args for args in self.alarm.call_args_list], [(360,), (0,)])
        self.assertNotIn(CANARY, out.getvalue())
        self.assertNotIn(str(self.root), out.getvalue())
        self.assertFalse(self.directory.exists())
        for name, child in self.children.items():
            self.assertTrue(child.wait.called, name)
            if name not in ("files", "catalog") and child.poll.return_value is None:
                child.kill.assert_called_once()
        rows = list(map(json.loads, out.getvalue().splitlines()))
        self.assertEqual(rows[0]["nonce"], rows[-1]["nonce"])
        self.assertEqual(rows[0]["head"], rows[-1]["head"])
        self.assertEqual(code, int(self.fault is not None), rows[-1])
        return rows

    def test_same_generator_two_groups_and_empty_baseline(self):
        rows = self.simulate("--device-quiet-tls", "true")
        self.assertTrue(self.config.startswith("device_quiet_tls = true\n"))
        self.assertNotIn("[public]", self.config)
        self.assertEqual(rows[1]["step"], "private_catalog")
        self.assertEqual(rows[1]["manifests"], {"ws": 256, "h2": 0, "h3": 0})
        self.assertIs(rows[0]["device_quiet_tls"], True)
        self.assertEqual([count for _, count, _ in self.groups], [64, 192])
        self.assertEqual(self.now, 3 * 60 + 1 + 3)
        self.assertEqual(set(rows[0]["sha256"]), {"relay", "program", "redis_server", "authority"})
        samples = [row for row in rows if row["step"] == "sample"]
        self.assertEqual([len(row["generators"]) for row in samples], [0] * 30 + [1] * 30 + [2] * 30)
        self.assertNotIn("attempts", samples[-1]["generators"][0])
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
    "pid": "wrong disposable Redis PID", "wildcard": "unexpected fleet endpoint", "timeout": "TimeoutExpired",
    "listener": "relay listeners", "silent": "stopped reporting", "exit": "PID .* exited", "late": "generator",
    "pending": "join timeout", "stale relay": "device_sessions", "catalog error": "catalog boundary",
    "unexpected success": "catalog boundary", "deadline": "360 second", "signal": "interrupted",
    "buffered": "heartbeat produced after RSS", "partial": "incomplete final", "relay ended": "PID .* exited",
    "attempts": "generator", "ended": "generator", "losses": "generator", "connects": "generator",
    "failed": "generator", "waited": "generator", "answered": "generator",
    "short manifest": "manifest count", "delayed metrics": "late relay metrics",
    "cleanup timeout": "could not stop", "changed binary": "binaries changed",
}.items():
    setattr(LocalTrial, "test_reject_" + failure.replace(" ", "_"), failed_case(failure, why))


if __name__ == "__main__":
    unittest.main()
