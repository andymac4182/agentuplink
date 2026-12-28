"""HTTP load driver contracts. These tests use no operator bundle or network."""
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
import os
from pathlib import Path
import shutil
import socket
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)


def parse(*argv):
    return load.cli().parse_args(argv)


def result():
    return dict(phase=0, profile="small", concurrency=1, peakInFlight=1, attempted=2, ok=2, failed=0,
                uploadBytes=0, downloadBytes=256, latencyMs={"p95": 12}, rps=48.25, unknownPosts=0,
                elapsedMs=2000 / 48.25, exitRps={"a": 24.125, "b": 24.125, "l": 0},
                exits={"a": 1, "b": 1, "l": 0}, intervals=[
                    dict(second=0, ok=1, failed=0, p95Ms=10, exits={"a": 1, "b": 0, "l": 0}),
                    dict(second=1, ok=1, failed=0, p95Ms=35, exits={"a": 0, "b": 1, "l": 0}),
                ], failures=[], errors={})


class FixtureEnvironment(unittest.TestCase):
    def test_probes_use_the_same_curl_and_isolate_tls_settings(self):
        path = "/opt/local/bin:/usr/bin"
        for system in ("darwin", "linux"):
            with self.subTest(system=system), patch.object(load.sys, "platform", system), \
                    patch.object(os, "umask") as mask, patch.dict(os.environ, {
                        "PATH": path, "SSLKEYLOGFILE": "unused", "NODE_OPTIONS": "unused",
                    }, clear=True):
                load.prepare_environment()
                mask.assert_called_once_with(0o077)
                expected = "/opt/homebrew/opt/curl/bin:/usr/local/opt/curl/bin:" + path if system == "darwin" else path
                self.assertEqual(dict(os.environ), {"PATH": expected})
                load.prepare_environment()
                self.assertEqual(os.environ["PATH"], expected)


class OfflineReport(unittest.TestCase):
    def test_render_uses_saved_json_only_and_will_not_replace_files(self):
        with tempfile.TemporaryDirectory() as root, redirect_stdout(io.StringIO()) as output, \
                redirect_stderr(io.StringIO()) as errors, patch.object(load, "prerequisites") as prerequisites, \
                patch.object(load, "local") as local, patch.object(load, "live") as live:
            source = Path(root) / "report.json"
            target = Path(root) / "review.html"
            raw = json.dumps(dict(schema=1, target="local", selector="a", connection="h2",
                                  status="fail", steps=[], ignored="opaque"))
            source.write_text(raw)
            cmd = ["report", str(source), "--out", str(target)]
            self.assertEqual(load.main(cmd), 0)
            html = target.read_text()
            self.assertIn('class="fail">Fail', html)
            self.assertNotIn("opaque", html)
            self.assertNotIn("PASS", output.getvalue())
            self.assertEqual(target.stat().st_mode & 0o077, 0)
            target.write_text("original")
            self.assertEqual(load.main(cmd), 2)
            self.assertEqual(target.read_text(), "original")
            self.assertEqual(source.read_text(), raw)
            self.assertNotIn("opaque", errors.getvalue())
            for call in (prerequisites, local, live):
                call.assert_not_called()

    def test_render_rejects_invalid_and_large_inputs_before_running_node(self):
        with tempfile.TemporaryDirectory() as root, redirect_stderr(io.StringIO()) as errors, \
                patch.object(load.subprocess, "run") as render:
            source = Path(root) / "report.json"
            target = Path(root) / "review.html"
            cmd = ["report", str(source), "--out", str(target)]
            for invalid in (b"opaque", b"[1]", b'{"schema":true,"steps":[]}',
                            b'{"schema":1,"steps":[]}', b'{"schema":1,"target":"local","steps":null}',
                            b'{"schema":1,"target":"local","steps":[],"status":"pass","opaque":"\\xff"}'):
                source.write_bytes(invalid)
                self.assertEqual(load.main(cmd), 2)
            with source.open("wb") as file:
                file.truncate(64 * load.MIB)
            self.assertEqual(load.main(cmd), 2)
            self.assertFalse(target.exists())
            self.assertNotIn("opaque", errors.getvalue())
            render.assert_not_called()
            with self.assertRaises(SystemExit):
                load.parse_command([*cmd, "--bundle", "opaque"])


class Plans(unittest.TestCase):
    def test_transport_choice_is_local_only_and_separate_from_the_caller(self):
        self.assertEqual(parse("local").tunnel_transport, "websocket")
        for mode in ("masque", "masque-h2"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temp:
                args = parse("local", "--connection", "h2", "--tunnel-transport", mode)
                load.plan(args)
                self.assertEqual(args.connection, "h2")
                self.assertEqual(args.tunnel_transport, mode)
                for target in ["aws", "laptop"]:
                    with self.assertRaises(load.LoadError):
                        load.plan(parse(target, "--tunnel-transport", mode))
                root = Path(temp)
                relay = root / "relay" / "relay.toml"
                relay.parent.mkdir()
                relay.write_text('device_bind = "127.0.0.1:8443"\n')
                layout = SimpleNamespace(root=root, device_port=8443, client_a_config=root / "a.toml",
                                         client_b_config=root / "b.toml")
                source = ('relay_url = "wss://127.0.0.1:8443/v1/tunnel/control"\n'
                          '[connection]\ntransport = "websocket"\ndevice_auth = "mtls"\n')
                layout.client_a_config.write_text(source)
                layout.client_b_config.write_text(source.replace("mtls", "proof"))
                with self.assertRaises(load.LoadError):
                    load.configure_local_transport(layout, mode)
                self.assertEqual(layout.client_a_config.read_text(), source)
                self.assertNotIn("device_masque", relay.read_text())
                layout.client_b_config.write_text(source)
                load.configure_local_transport(layout, mode)
                for path in (layout.client_a_config, layout.client_b_config):
                    self.assertEqual(tomllib.loads(path.read_text())["connection"],
                                     {"transport": mode, "device_auth": "mtls"})
                self.assertIs(tomllib.loads(relay.read_text())["device_masque"], True)
                self.assertNotIn("congestion", relay.read_text())
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parse("local", "--tunnel-transport", "auto")

    def test_bbr_selects_both_ends_and_requires_http3(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            layout = SimpleNamespace(root=root, device_port=8443, client_a_config=root / "a.toml",
                                     client_b_config=root / "b.toml")
            (root / "relay").mkdir()
            relay = root / "relay/relay.toml"
            relay.write_text('consumer_bind = "127.0.0.1:1"\n')
            for path in (layout.client_a_config, layout.client_b_config):
                path.write_text('relay_url = "wss://127.0.0.1:8443/v1/tunnel/control"\n'
                                '[connection]\ntransport = "websocket"\ndevice_auth = "mtls"\n')
            load.configure_local_transport(layout, "masque", "bbr")
            for path in (layout.client_a_config, layout.client_b_config):
                self.assertEqual(tomllib.loads(path.read_text())["connection"],
                                 {"transport": "masque", "masque_congestion": "bbr", "device_auth": "mtls"})
            self.assertEqual(tomllib.loads(relay.read_text())["device_masque_congestion"], "bbr")
        for transport in ("websocket", "masque-h2"):
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", "--tunnel-transport", transport, "--masque-congestion", "bbr"))

    @unittest.skipUnless(sys.platform == "linux" and shutil.which("ss"), "asks Linux's ss")
    def test_the_congestion_in_use_comes_from_the_kernel(self):
        def choose(sock, name):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, name.encode())

        with socket.create_server(("127.0.0.1", 0)) as listener, tempfile.TemporaryDirectory() as directory:
            port = listener.getsockname()[1]
            config = Path(directory) / "client.toml"
            config.write_text(f'relay_url = "wss://127.0.0.1:{port}/v1/tunnel/control"\n')
            layout = SimpleNamespace(device_port=port, client_a_config=config)
            with socket.create_connection(("127.0.0.1", port)) as dialled, listener.accept()[0] as accepted:
                choose(dialled, "reno")
                choose(accepted, "cubic")
                self.assertEqual(load.tcp_congestion_in_use(layout), {"relay": ["cubic"], "exit": ["reno"]})

    def test_tcp_congestion_selects_both_ends_and_requires_tcp(self):
        for transport, extra in (("websocket", {}), ("masque-h2", {"device_masque": True})):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                layout = SimpleNamespace(root=root, device_port=8443, client_a_config=root / "a.toml",
                                         client_b_config=root / "b.toml")
                (root / "relay").mkdir()
                relay = root / "relay/relay.toml"
                relay.write_text('consumer_bind = "127.0.0.1:1"\n')
                for path in (layout.client_a_config, layout.client_b_config):
                    path.write_text('relay_url = "wss://127.0.0.1:8443/v1/tunnel/control"\n'
                                    '[connection]\ntransport = "websocket"\ndevice_auth = "mtls"\n')
                load.configure_local_transport(layout, transport, tcp_congestion="bbr")
                for path in (layout.client_a_config, layout.client_b_config):
                    self.assertEqual(tomllib.loads(path.read_text())["connection"],
                                     {"transport": transport, "tcp_congestion": "bbr", "device_auth": "mtls"})
                self.assertEqual(tomllib.loads(relay.read_text()),
                                 {"consumer_bind": "127.0.0.1:1", "device_tcp_congestion": "bbr", **extra})
        with self.assertRaises(load.LoadError):
            load.plan(parse("local", "--tunnel-transport", "masque", "--tcp-congestion", "bbr"))

    def test_recovery_is_one_bounded_local_burst(self):
        for payload in ("upload", "download"):
            cmd = ["recovery", "--payload", payload]
            args = load.parse_command([*cmd, "--concurrency", "48", "--after-kib", "4096",
                                       "--http-window-kib", "512"])
            self.assertEqual((args.target, args.selector, args.connection), ("local", "a", "h2"))
            self.assertEqual((args.interrupt_kib, args.http_window_kib), (4096, 512))
            stage, = load.plan(args)
            self.assertEqual((stage["profile"], stage["warmup"], stage["concurrency"], stage["requests"]),
                             (payload, 0, 48, 48))
            for extra in ("--selector group", "--bundle .", "aws", "laptop", "--concurrency 0",
                          "--concurrency 49", "--after-kib 127", "--after-kib 16385",
                          "--concurrency 1 --after-kib 2049", "--require-rotation", "--warmup 1"):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    load.parse_command([*cmd, *extra.split()])
        for mode in ("local", "aws", "laptop", "capacity"):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                load.parse_command([mode, "--after-kib", "512"])
        self.assertIsNone(load.parse_command(["capacity"]).interrupt_kib)

    def test_recovery_can_use_the_negotiated_profile_without_enlarging_the_burst(self):
        cmd = ["recovery", "--payload", "download", "--http-open-profile", "small-256"]
        args = load.parse_command(cmd)
        stage, = load.plan(args)
        self.assertEqual((args.http_window_kib, args.interrupt_kib), (1024, 512))
        self.assertTrue(args.http_window_large_pool and args.http_open_reservations)
        self.assertEqual(stage["requests"], 12)
        with self.assertRaises(load.LoadError):
            load.plan(load.parse_command([*cmd, "--http-window-kib", "512"]))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command([*cmd, "--concurrency", "49"])

    def test_recovery_tunnel_rtt_is_local_bounded_and_zero_is_unchanged(self):
        plain = load.parse_command(["recovery", "--payload", "download"])
        zero = load.parse_command(["recovery", "--payload", "download", "--tunnel-rtt-ms", "0"])
        self.assertEqual((plain.tunnel_rtt_ms, zero.tunnel_rtt_ms), (0, 0))
        self.assertEqual(load.plan(plain), load.plan(zero))
        for value in (0, 1, 350):
            args = load.parse_command(["recovery", "--payload", "download", "--tunnel-rtt-ms", str(value)])
            self.assertEqual(args.tunnel_rtt_ms, value)
            self.assertTrue(load.plan(args))
        for value in (-1, 351):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                load.parse_command(["recovery", "--payload", "download", "--tunnel-rtt-ms", str(value)])
        for target in ("aws", "laptop"):
            with self.subTest(target=target), self.assertRaises(load.LoadError):
                load.plan(load.parse_command([target, "--tunnel-rtt-ms", "1"]))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["fleet", "recovery", "--payload", "download", "--tunnel-rtt-ms", "1"])

    def test_recovery_bulk64_flags_are_local_and_require_an_explicit_window(self):
        cmd = ["recovery", "--payload", "download", "--http-window-kib", "1024",
               "--http-window-large-pool", "--http-open-reservations"]
        args = load.parse_command(cmd)
        self.assertTrue(load.plan(args))
        self.assertEqual((args.http_window_kib, args.tunnel_rtt_ms), (1024, 0))
        self.assertTrue(args.http_window_large_pool and args.http_open_reservations)
        with self.assertRaises(load.LoadError):
            load.plan(load.parse_command(["recovery", "--payload", "download", "--http-window-large-pool"]))
        for target in ("aws", "laptop"):
            with self.subTest(target=target), self.assertRaises(load.LoadError):
                load.plan(load.parse_command([target, "--profiles", "download", *cmd[3:]]))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["fleet", *cmd])

    def test_one_break_and_only_one_retained_recovery_on_a(self):
        expected = {"a": 1, "b": 0}
        for connections, cuts, rotations, recoveries, failures in (
            (3, 1, expected, expected, []),
            (4, 1, expected, expected, ["INTERRUPTION_MISMATCH"]),
            (3, 0, expected, expected, ["INTERRUPTION_MISMATCH"]),
            (3, 1, expected, None, ["RECOVERY_MISMATCH"]),
            (3, 1, expected, {"a": 0, "b": 0}, ["RECOVERY_MISMATCH"]),
            (3, 1, {"a": 1, "b": 1}, expected, ["RECOVERY_MISMATCH"]),
        ):
            step = dict(failures=[], rotations=rotations, recoveries=recoveries)
            load.check_interruption(step, connections, cuts)
            self.assertEqual(step["failures"], failures)
            self.assertEqual((step["dataInterruptions"], step["tunnelConnectionsA"]), (cuts, connections))

    def test_report_distinguishes_capacity_refusals_without_untrusted_text(self):
        step = result()
        step.update(errors={"STREAM_LIMIT": 1, "ADMISSION_LIMIT": 1, "opaque": 1},
                    failures=["WARMUP", "STREAM_LIMIT"])
        output = io.StringIO()
        with redirect_stdout(output):
            load.report_step(parse("local"), step, step)
        self.assertIn("errors=STREAM_LIMIT:1,ADMISSION_LIMIT:1,OTHER", output.getvalue())
        self.assertIn("failures=WARMUP,STREAM_LIMIT", output.getvalue())
        self.assertNotIn("opaque", output.getvalue())

    def test_report_names_socket_budget_failures_without_accepting_arbitrary_text(self):
        step = result()
        step["failures"] = ["EXIT_SOCKET_BUDGET", "opaque"]
        output = io.StringIO()
        with redirect_stdout(output):
            load.report_step(parse("local"), step, step)
        self.assertIn("failures=EXIT_SOCKET_BUDGET,OTHER", output.getvalue())
        self.assertNotIn("opaque", output.getvalue())

    def test_report_keeps_timing_and_response_validation_failures_distinct(self):
        for code in ("INVALID_TIMING_HEADER", "INVALID_TIMING_RANGE", "INVALID_PREFIX",
                     "SHORT_BODY", "EXTRA_BODY", "INVALID_BODY"):
            with self.subTest(code=code):
                step = result()
                step.update(errors={code: 1, "opaque": 1}, failures=["WARMUP", code, "opaque"])
                output = io.StringIO()
                with redirect_stdout(output):
                    load.report_step(parse("local"), step, step)
                self.assertIn(f"errors={code}:1,OTHER", output.getvalue())
                self.assertIn(f"failures=WARMUP,{code},OTHER", output.getvalue())
                self.assertNotIn("opaque", output.getvalue())

    def test_local_mismatch_offsets_are_bounded_to_the_reply(self):
        args = load.parse_command(["local", "--profiles", "small", "--steps", "1", "--requests", "2"])
        stage, = load.plan(args)
        zero = {"a": 0, "b": 0, "l": 0}
        step = dict(result(), ok=0, failed=2, errors={"INVALID_BODY": 2}, exits=zero, exitRps=zero,
                    rps=0, intervals=[dict(second=0, ok=0, failed=2, exits=zero, p95Ms=None)],
                    failures=["REQUEST_ERRORS"])
        valid = dict(minOffset=0, maxOffset=255, unconfirmed=0)
        for counters, expected in [(valid, "0 to 255"), (dict(valid, maxOffset=0, unconfirmed=1), "0"),
                                   (dict(minOffset=None, maxOffset=None, unconfirmed=2), "none")]:
            checked = dict(step, bodyMismatches=counters)
            load.check_result(args, stage, checked)
            output = io.StringIO()
            with redirect_stdout(output):
                load.report_step(args, stage, checked)
            self.assertIn(f"First differing payload byte (zero-based) · {expected}  ·", output.getvalue())
        headers = dict(step, bodyMismatches=dict(valid, maxOffset=0, repeatedResponseHeads=2))
        load.check_result(args, stage, headers)
        output = io.StringIO()
        with redirect_stdout(output):
            load.report_step(args, stage, headers)
        self.assertIn("matching response headers 2", output.getvalue())
        for bad in (None, {}, dict(valid, minOffset=False), dict(valid, minOffset=-1),
                    *(dict(valid, repeatedResponseHeads=v) for v in [0, True, 3, None, "opaque", 1.0]),
                    dict(valid, maxOffset=0, unconfirmed=1, repeatedResponseHeads=2),
                    dict(valid, maxOffset=256), dict(valid, minOffset=8, maxOffset=7),
                    dict(valid, unconfirmed=1), dict(valid, unconfirmed=2), dict(valid, unconfirmed=3),
                    dict(valid, unconfirmed="opaque"), dict(valid, payload="opaque")):
            with self.subTest(bad=bad):
                checked = dict(step, bodyMismatches=bad)
                with self.assertRaises(load.LoadError):
                    load.check_result(args, stage, checked)
                output = io.StringIO()
                with redirect_stdout(output):
                    load.report_step(args, stage, checked)
                self.assertNotIn("First differing", output.getvalue())
                self.assertNotIn("opaque", output.getvalue())
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, dict(result(), bodyMismatches=valid))
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, step)
        args.target = "aws"
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, dict(step, bodyMismatches=valid))

    def test_profiles_keep_the_same_workload_on_each_direct_transport(self):
        for mode in ("cpu", "cpu-path", "alloc-exit", "alloc-relay"):
            base = ["profile", "--payload", "small", "--mode", mode]
            ordinary = load.parse_command(base)
            self.assertEqual(ordinary.tunnel_transport, "websocket")
            for carrier in ("websocket", "masque", "masque-h2"):
                with self.subTest(mode=mode, carrier=carrier):
                    args = load.parse_command([*base, "--tunnel-transport", carrier,
                                               "--http-open-profile", "small-256"])
                    self.assertEqual(load.plan(args), load.plan(ordinary))
                    self.assertEqual((args.tunnel_transport, args.target, args.connection),
                                     (carrier, "local", "h2"))
                    self.assertTrue(args.http_window_large_pool)
                    self.assertTrue(args.http_open_reservations)
                    self.assertEqual(args.http_window_kib, 1024)

    def test_profile_can_only_target_new_local_processes(self):
        for mode in ("cpu", "cpu-path", "alloc-relay", "alloc-exit"):
            argv = ["profile", "--mode", mode, "--payload", "download"]
            args = load.parse_command(argv)
            self.assertEqual((args.target, args.observer, args.selector),
                             ("local", mode, "group" if mode == "cpu-path" else "a"))
            self.assertEqual(args.path_timing, mode == "cpu-path")
            stage, = load.plan(args)
            self.assertEqual(stage["profile"], "download")
            self.assertEqual(stage["requests"], 0 if mode.startswith("cpu") else 16)
            if mode == "cpu-path":
                self.assertEqual((stage["seconds"], stage["concurrency"], args.generator_workers), (20, 12, 3))
            if mode.startswith("alloc"):
                self.assertEqual(stage["warmup"], 0)
            for extra in ("--pid 1", "--bundle .", "--selector group", "--seconds 600", "--requests 1024"):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    load.parse_command([*argv, *extra.split()])

    def test_path_clock_is_same_host_and_excluded_from_capacity(self):
        for target in ("aws", "laptop"):
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--path-timing"))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["capacity", "--path-timing"])
        self.assertFalse(load.parse_command(["capacity"]).path_timing)

    def test_redis_script_work_is_bounded_and_excludes_nested_commands(self):
        def reply(payload):
            return io.BytesIO(b"$%d\r\n" % len(payload) + payload + b"\r\n")
        line = b"cmdstat_eval:calls=4,usec=21,usec_per_call=5.25\r\n"
        before = load.parse_script_counts(reply(line))
        after = load.parse_script_counts(reply(
            line + b"cmdstat_evalsha:calls=5,usec=25\r\ncmdstat_hget:calls=22,usec=32\r\n"))
        self.assertEqual(before, (4, 21))
        self.assertEqual(load.script_delta(before, after), dict(calls=5, microseconds=25))
        for invalid in (reply(b""), reply(line * 2), io.BytesIO(b"$65537\r\n"), io.BytesIO(b"$22\r\nbad"),
                        reply(b"cmdstat_eval:calls=-1,usec=4\r\n"), reply(b"cmdstat_info:calls=1,usec=1\r\n")):
            with self.assertRaises(load.LoadError):
                load.parse_script_counts(invalid)
        for reset in (before, (3, 23), (5, 20)):
            with self.assertRaises(load.LoadError):
                load.script_delta(before, reset)

    def test_redis_latency_is_a_bounded_step_peak_per_category(self):
        def event(name, peak, last=5):
            return (b"*4\r\n$%d\r\n" % len(name) + name +
                    b"\r\n:100\r\n:%d\r\n:%d\r\n" % (last, peak))

        def read(raw):
            return load.parse_redis_peaks(io.BytesIO(raw))

        self.assertEqual(read(b"*0\r\n"), dict(fsync=0, write=0, command=0, other=0))
        data = (b"*7\r\n" + event(b"command", 29) + event(b"aof-write-active-child", 15)
                + event(b"fast-command", 11) + event(b"aof-fsync-always", 420, 8)
                + event(b"aof-write", 8) + event(b"unknown-private-label", 6) + event(b"fork", 19))
        self.assertEqual(read(data), dict(fsync=420, write=15, command=29, other=19))
        one = b"*1\r\n" + event(b"command", 20)
        for invalid in [b"*-1\r\n", b"*129\r\n", b"-ERR sensitive\r\n", one[:-1],
                        one.replace(b"*4", b"*8"), one.replace(b"$7", b"$129"),
                        one.replace(b"command\r\n", b"command.."),
                        one.replace(b":100", b":-1"), one.replace(b":5", b":4"),
                        one.replace(b":5", b":21"), one.replace(b":20", b":86400001"),
                        b"*2\r\n" + event(b"command", 7) * 2]:
            with self.assertRaises(load.LoadError) as error:
                read(invalid)
            self.assertNotIn("sensitive", str(error.exception))

    def test_timing_uses_one_local_redis_connection_per_boundary_and_discards_previous_peaks(self):
        layout = SimpleNamespace(root=Path("fixture"), redis_port=12345)
        counters = b"cmdstat_eval:calls=4,usec=21\r\n"
        reply = b"$%d\r\n" % len(counters) + counters + b"\r\n"
        with patch.object(load.socket, "create_connection") as connect, \
                patch.object(load.ssl, "create_default_context") as context:
            tls = context.return_value.wrap_socket.return_value.__enter__.return_value
            tls.makefile.side_effect = [io.BytesIO(reply + suffix) for suffix in (
                b":3\r\n", b"*0\r\n", b"-ERR private\r\n")]
            self.assertEqual(load.redis_sample(layout, start=True), ((4, 21), None))
            self.assertEqual(load.redis_sample(layout, start=False),
                             ((4, 21), dict(fsync=0, write=0, command=0, other=0)))
            self.assertEqual(connect.call_count, 2)
            connect.assert_called_with(("127.0.0.1", 12345), timeout=2)
            for call, action in zip(tls.sendall.call_args_list, (b"RESET", b"LATEST"), strict=True):
                self.assertEqual(call.args[0].count(b"INFO\r\n"), 1)
                self.assertEqual(call.args[0].count(b"LATENCY\r\n"), 1)
                self.assertTrue(call.args[0].endswith(action + b"\r\n"))
            with self.assertRaises(load.LoadError) as error:
                load.redis_sample(layout, start=True)
            self.assertNotIn("private", str(error.exception))

    def test_redis_peaks_print_only_fixed_categories_for_local_calls(self):
        valid = dict(fsync=420, command=17, write=0, other=5)
        for target, values, visible in [("local", valid, True), ("aws", valid, False),
                                        ("laptop", valid, False), ("local", dict(valid, private=11), False),
                                        ("local", dict(valid, command=1), False), ("local", None, False)]:
            step = result()
            step.update(redisPeakMs=values, failures=["REQUEST_ERRORS"])
            output = io.StringIO()
            with redirect_stdout(output):
                load.report_step(parse(target), step, step)
            self.assertEqual("file sync 420 ms" in output.getvalue(), visible)
            self.assertNotIn("private", output.getvalue())
            self.assertNotIn("file write 0 ms", output.getvalue())

    def test_path_timings_cover_all_and_only_measured_successes(self):
        args = parse("local", "--steps", "1", "--profiles", "small", "--requests", "2", "--path-timing")
        stage, = load.plan(args)
        def timing(value):
            return dict.fromkeys(("mean", "p50", "p95", "p99", "max"), value)

        path = dict(count=2, toOriginMs=timing(1), uploadMs=timing(0), originMs=timing(2),
                    toHeadersMs=timing(3), receiveMs=timing(4), totalMs=timing(10))
        means = {k: v["mean"] for k, v in path.items() if k != "count"}
        load.check_result(args, stage, dict(result(), pathTiming=path))
        load.check_result(args, stage, dict(result(), pathTiming=path, cpuWindowMs=10))
        for bad in (None, True, 0, -1, 750_001, float("nan"), "untrusted"):
            with self.assertRaises(load.LoadError):
                load.check_result(args, stage, dict(result(), pathTiming=path, cpuWindowMs=bad))
        slow = path["slowest"] = dict(count=1, cutoffMs=10, means=means)
        load.check_result(args, stage, dict(result(), pathTiming=path))
        for wrong in (None, {}, dict(slow, raw=[1]), dict(slow, count=True), dict(slow, count=2),
                      dict(slow, means=dict(means, raw=1)), dict(slow, cutoffMs=11),
                      dict(slow, means=dict(means, totalMs=9)), dict(slow, means=dict(means, uploadMs=1)),
                      dict(slow, means=dict(means, toOriginMs=True)), dict(slow, cutoffMs=float("nan"))):
            with self.subTest(slowest=wrong), self.assertRaises(load.LoadError):
                load.check_path_timing(dict(path, slowest=wrong), 2)
        for bad in [None, {}, dict(path, count=True), dict(path, count=4), dict(path, timestamp=1),
                    dict(path, toOriginMs=None), dict(path, toOriginMs=timing(True)), dict(path, totalMs=timing(11)),
                    dict(path, totalMs=timing(float("nan"))), dict(path, toOriginMs=timing(float("inf"))),
                    dict(path, uploadMs=timing(-1)), dict(path, receiveMs=timing(60001)),
                    dict(path, originMs=dict(timing(2), raw=2)), dict(path, receiveMs=dict(timing(4), p50=5))]:
            with self.subTest(timing=bad), self.assertRaises(load.LoadError):
                load.check_result(args, stage, dict(result(), pathTiming=bad))
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, result())
        args.path_timing = False
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, dict(result(), pathTiming=path))
        empty = {name:timing(None) for name in means}
        empty["slowest"] = None
        load.check_path_timing(dict(empty, count=0), 0)
        with self.assertRaises(load.LoadError):
            load.check_path_timing(dict(empty, count=0, totalMs=timing(0)), 0)

    def test_console_uses_mean_and_same_call_slowest_group_with_closed_labels(self):
        def stats(value):
            return dict(mean=value, p50=value, p95=12, p99=12, max=12)
        means = dict(toOriginMs=1, uploadMs=0, originMs=0, toHeadersMs=2, receiveMs=7, totalMs=10)
        path = {k: stats(v) for k, v in dict(means, toHeadersMs=1, totalMs=9).items()}
        path.update(count=2, slowest=dict(count=1, cutoffMs=10, means=means))
        step = dict(result(), pathTiming=path)
        with redirect_stdout(io.StringIO()) as out:
            load.report_step(parse("local"), step, step)
        self.assertIn("response body 7.000 ms of 9.000 ms", out.getvalue())
        self.assertIn("slowest 1 of 2 verified calls", out.getvalue())
        self.assertIn("returning headers (+1.000 ms)", out.getvalue())
        means["unsafe-field"] = "do-not-print"
        with redirect_stdout(io.StringIO()) as out:
            load.report_step(parse("local"), step, step)
        self.assertNotIn("Largest mean stage", out.getvalue())
        self.assertNotIn("do-not-print", out.getvalue())

    def test_fixed_count_does_not_increase_the_concurrency_limit(self):
        # Plan validation only. Never submit the reported 8,000 calls.
        base = ["local", "--selector", "a", "--profiles", "medium", "--warmup", "0"]
        count = [*base, "--requests", "8000"]
        stage, = load.plan(parse(*count, "--steps", "128"))
        self.assertEqual((stage["requests"], stage["concurrency"]), (8000, 128))
        parallel = ["--steps", "256", "--http-open-profile", "small-256",
                    "--connection", "h2", "--generator-workers", "3"]
        for options in (["--steps", "129"], ["--steps", "128", "--run-through-errors"], parallel):
            with self.subTest(options=options), self.assertRaises(load.LoadError):
                load.plan(parse(*count, *options))
        timed, = load.plan(parse(*base, *parallel, "--seconds", "8", "--rate", "1000"))
        self.assertEqual((timed["requests"], timed["concurrency"]), (0, 256))

    def test_worker_threads_split_the_same_local_h2_budget(self):
        mode = ["local", "--connection", "h2", "--seconds", "3", "--steps", "4,16",
                "--rate", "90", "--generator-workers", "4"]
        self.assertEqual([(s["concurrency"], s["rate"]) for s in load.plan(parse(*mode))],
                         [(4, 90), (16, 90)] * 4)
        args = load.parse_command(["capacity", "--generator-workers", "4"])
        self.assertEqual((args.generator_workers, args.min_exit_rps), (4, 1000))
        self.assertEqual(len(load.plan(args)), 4)
        for invalid in ("--steps 1,8", "--generator-workers 0", "--steps 12 --generator-workers 9",
                        "--connection fresh", "--connection reuse"):
            with self.subTest(invalid=invalid), self.assertRaises(load.LoadError):
                load.plan(parse(*mode, *invalid.split()))
        for target in ("aws", "laptop"):
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--profiles", "small", "--connection", "h2", "--seconds", "10",
                                "--steps", "4", "--generator-workers", "2"))
        with self.assertRaises(load.LoadError):
            load.plan(parse("local", "--connection", "h2", "--steps", "4", "--requests", "12", "--generator-workers", "2"))

    def test_reproducibility_metadata_omits_runtime_suffixes_and_private_inputs(self):
        with patch.object(load.subprocess, "run") as runtime:
            runtime.return_value.stdout = b'["26.15.0","3.5.10+quic"]'
            versions = load.prerequisites("aws")
            self.assertEqual(versions["nodeOpenSSL"], "3.5.10")
            self.assertEqual(versions["node"], "26.15.0")
            runtime.return_value.stdout = b'["26.15.0","3.5.10/arbitrary"]'
            with self.assertRaises(load.LoadError):
                load.prerequisites("aws")
        hashes = load.source_digests()
        self.assertEqual(set(hashes), {"http-load.py", "http-load.cjs", "http-load-metrics.cjs",
                                      "http-load-report.cjs", "http-load-origin.cjs", "http-load-demo.cjs"})
        for digest in hashes.values():
            self.assertRegex(digest, r"^[0-9a-f]{64}$")

    def test_receive_window_is_bounded_and_caller_h2_only(self):
        self.assertIsNone(load.h2_window(parse("aws")))
        self.assertEqual(load.h2_window(parse("local", "--connection", "h2")), 5120)
        for size in (0, 64, 5120, 8192):
            args = parse("laptop", "--connection", "h2", "--h2-window-kib", str(size))
            load.plan(args)
            self.assertEqual(load.h2_window(args), size)
        for mode, size in [("reuse", 5120), ("fresh", 0), ("h2", 63), ("h2", 8193)]:
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", "--connection", mode, "--h2-window-kib", str(size)))

    def test_caller_delay_is_bounded_independent_and_local_http2_only(self):
        with load.delayed_port(1234, 0, 1) as port:
            self.assertEqual(port, 1234)
        for delay in (0, 50, 350):
            args = parse("local", "--connection", "h2", "--caller-rtt-ms", str(delay),
                         "--tunnel-rtt-ms", "100", "--delay-ms", "10")
            load.plan(args)
            self.assertEqual((args.caller_rtt_ms, args.tunnel_rtt_ms, args.delay_ms), (delay, 100, 10))
        for target, mode, delay in [("aws", "h2", 50), ("laptop", "h2", 50), ("local", "h2", -1),
                                    ("local", "h2", 351), ("local", "reuse", 50), ("local", "fresh", 50)]:
            with self.subTest(target=target, mode=mode, delay=delay), self.assertRaises(load.LoadError):
                load.plan(parse(target, "--connection", mode, "--caller-rtt-ms", str(delay)))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["capacity", "--caller-rtt-ms", "50"])

    def test_exit_start_gap_is_only_for_local_group_rotation(self):
        base = ["--profiles", "medium", "--seconds", "335", "--require-rotation"]
        for seconds in ("1", "10", "30"):
            args = parse("local", *base, "--exit-start-gap-seconds", seconds)
            self.assertEqual(load.plan(args), load.plan(parse("local", *base)))
        for selector, seconds in (("a", "10"), ("b", "10"), ("group", "31"), ("group", "0"), ("group", "-1")):
            with self.subTest(selector=selector, seconds=seconds), self.assertRaises(load.LoadError):
                load.plan(parse("local", *base, "--selector", selector, "--exit-start-gap-seconds", seconds))
        for target in ("local", "laptop", "aws"):
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--profiles", "small", "--exit-start-gap-seconds", "10"))
        with self.assertRaises(load.LoadError):
            load.plan(parse("laptop", "--profiles", "small", "--seconds", "335", "--require-rotation",
                            "--exit-start-gap-seconds", "10"))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["capacity", "--exit-start-gap-seconds", "10"])

    def test_only_the_second_exit_waits_for_readiness_and_the_gap(self):
        stack = load.LoadStack.__new__(load.LoadStack)
        calls = []
        with patch.object(load.demo.LocalDemo, "start_client", side_effect=calls.append), \
             patch.object(stack, "_wait_for_direct", side_effect=lambda name: calls.append("ready-" + name)), \
             patch.object(load.time, "sleep", side_effect=calls.append):
            for gap in (None, 10):
                stack.start_gap = gap
                stack.start_client("a")
                stack.start_client("b")
        self.assertEqual(calls, ["a", "b", "a", "ready-a", 10, "b"])

    def test_no_staggered_start_when_the_first_exit_never_becomes_ready(self):
        stack = load.LoadStack.__new__(load.LoadStack)
        stack.start_gap = 10
        with patch.object(load.demo.LocalDemo, "start_client") as launch, \
             patch.object(stack, "_wait_for_direct", side_effect=RuntimeError("not ready")), \
             patch.object(load.time, "sleep") as wait:
            with self.assertRaisesRegex(RuntimeError, "not ready"):
                stack.start_client("b")
        launch.assert_not_called()
        wait.assert_not_called()

    def test_catalog_delay_only_changes_the_private_relay_tls_url(self):
        for delay in (0, 1, 20):
            args = parse("local", "--redis-rtt-ms", str(delay))
            self.assertTrue(load.plan(args))
            self.assertEqual((args.redis_rtt_ms, args.caller_rtt_ms, args.tunnel_rtt_ms), (delay, 0, 0))
        for target, delay in (("aws", 1), ("laptop", 1), ("local", 21), ("local", -1)):
            with self.subTest(target=target, delay=delay), self.assertRaises(load.LoadError):
                load.plan(parse(target, "--redis-rtt-ms", str(delay)))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["capacity", "--redis-rtt-ms", "1"])
        with tempfile.TemporaryDirectory() as tmp:
            fixture = SimpleNamespace(root=Path(tmp), redis_port=7890)
            config = fixture.root / "relay/relay.toml"
            with patch.object(load, "delayed_port", return_value=nullcontext(4321)) as proxy:
                with load.delayed_catalog(fixture, 0):
                    self.assertFalse(config.exists())
                original = 'redis_url = "rediss://127.0.0.1:7890/0"\nother = 7890\n'
                for invalid in (original * 2, original.replace("rediss:", "redis:"), "# " + original):
                    load.demo.prepare._write(config, invalid)
                    with self.assertRaises(load.LoadError), load.delayed_catalog(fixture, 5):
                        self.fail("invalid catalog URL")
                    self.assertEqual(config.read_text(), invalid)
                proxy.assert_not_called()
                load.demo.prepare._write(config, original)
                with load.delayed_catalog(fixture, 5):
                    self.assertEqual(config.read_text(), original.replace(":7890/", ":4321/"))
                    self.assertEqual(fixture.redis_port, 7890)
                proxy.assert_called_once_with(7890, 5, 16)

    def test_relay_queue_override_is_local_and_bounded(self):
        for size in (256, 4096, 65536):
            args = parse("local", "--relay-queue-kib", str(size))
            self.assertTrue(load.plan(args))
            self.assertEqual(args.relay_queue_kib, size)
        for target, size in [("local", 255), ("local", 65537), ("aws", 256), ("laptop", 256)]:
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--relay-queue-kib", str(size)))
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            load.parse_command(["capacity", "--relay-queue-kib", "256"])

    def test_exit_queue_override_is_independent_local_and_bounded(self):
        for size in (256, 4096, 8192):
            args = parse("local", "--exit-queue-kib", str(size), "--relay-queue-kib", "512")
            self.assertTrue(load.plan(args))
            self.assertEqual((args.exit_queue_kib, args.relay_queue_kib), (size, 512))
        for target, size in [("local", 255), ("local", 8193), ("aws", 256), ("laptop", 256)]:
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--exit-queue-kib", str(size)))
        with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
            load.parse_command(["capacity", "--exit-queue-kib", "256"])

    def test_group_can_fill_two_independent_256_stream_exits(self):
        cmd = ["local", "--http-open-profile", "small-256", "--connection", "h2",
               "--seconds", "335", "--rate", "2250", "--selector", "group", "--steps", "512",
               "--generator-workers", "6"]
        self.assertEqual(load.plan(parse(*cmd))[0]["concurrency"], 512)
        for original, replacement in [("group", "a"), ("group", "b"), ("512", "513"), ("6", "5")]:
            with self.subTest(value=replacement), self.assertRaises(load.LoadError):
                load.plan(parse(*(replacement if arg == original else arg for arg in cmd)))

    def test_paced_plan_cannot_outlive_the_generator_call_limit(self):
        cmd = ["local", "--rate", "10000", "--seconds"]
        self.assertEqual(load.plan(parse(*cmd, "100"))[0]["seconds"], 100)
        with self.assertRaisesRegex(load.LoadError, "1,000,000"):
            load.plan(parse(*cmd, "101"))

    def test_small_256_profile_is_matched_and_local(self):
        opts = ["--http-open-profile", "small-256"]
        high = [*opts, "--steps", "256", "--connection", "h2", "--seconds", "10"]
        args = parse("local", *high, "--generator-workers", "3")
        self.assertEqual(load.plan(args)[0]["concurrency"], 256)
        self.assertEqual(args.http_window_kib, 1024)
        self.assertTrue(args.http_window_large_pool and args.http_open_reservations)
        # Only a distant caller can keep more calls than one exit has slots.
        pinned = ["local", *high, "--steps", "448", "--selector", "a", "--generator-workers", "6"]
        args = parse(*pinned, "--caller-rtt-ms", "200")
        self.assertEqual(load.plan(args)[0]["concurrency"], 448)
        for argv in [pinned, [*pinned, "--caller-rtt-ms", "200", "--generator-workers", "5"],
                     [*pinned, "--caller-rtt-ms", "200", "--steps", "513"]]:
            with self.assertRaises(load.LoadError):
                load.plan(parse(*argv))
        for argv in [["aws", *opts], ["laptop", *opts], ["local", *high],
                     ["local", *high, "--generator-workers", "2"], ["local", *opts, "--match-http-queues"],
                     ["local", *opts, "--http-window-kib", "512"], ["local", *opts, "--relay-queue-kib", "256"]]:
            with self.assertRaises(load.LoadError):
                load.plan(parse(*argv))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "relay").mkdir()
            relay = root / "relay/relay.toml"
            layout = SimpleNamespace(root=root, client_a_config=root / "a", client_b_config=root / "b")
            for path in [relay, layout.client_a_config, layout.client_b_config]:
                path.write_text("name = 'test'\n")
            load._configure_http_windows(layout, 1024, True, "small-256")
            self.assertEqual(tomllib.loads(relay.read_text())["max_pending_operations_per_owner"], 256)
            for path in (layout.client_a_config, layout.client_b_config):
                limits = tomllib.loads(path.read_text())["limits"]
                self.assertEqual(limits["http_open_profile"], "small-256")
                self.assertEqual(limits["max_streams"], 256)

    def test_compression_switch_changes_only_the_relay_and_service_records(self):
        marker = 'http_forward_profile = "http-proxy-v1"\n'
        for enabled in (False, True):
            with tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                (root / "relay").mkdir()
                relay = root / "relay/relay.toml"
                relay.write_text("name = 'test'\n")
                layout = SimpleNamespace(root=root, records=root / "records.toml", add_service=root / "add.toml")
                for path in (layout.records, layout.add_service):
                    path.write_text("[service]\n" + marker)
                load.configure_body_zstd(layout, enabled)
                self.assertEqual(tomllib.loads(relay.read_text()), {
                    "name": "test", "http_body_zstd": enabled, "http_body_zstd_min_rtt_ms": 0,
                    "http_body_zstd_max_busy_percent": 100})
                for path in (layout.records, layout.add_service):
                    self.assertIs(tomllib.loads(path.read_text())["service"]["http_body_zstd"], enabled)
        for bad in (["aws", "--body-zstd", "on"], ["aws", "--profiles", "json"],
                    ["local", "--profiles", "events"]):
            with self.assertRaises(load.LoadError):
                load.plan(parse(*bad))
        self.assertTrue(load.plan(parse("local", "--profiles", "json,events", "--path-timing")))

    def test_relay_counters_prove_which_arm_compressed(self):
        def zstd(raw=0, records=0, misses=0, untried=0, selected=0, failures=0, near=0, busy=0):
            return dict(bodyZstdRawBytes=dict(compress=raw, expand=raw),
                        bodyZstdRecords=dict(compress=records, expand=records),
                        bodyZstdMisses=dict(little_saving=misses), bodyZstdUntried=dict(short_body=untried),
                        bodyZstdFailures=dict(corrupt=failures), 
                        bodyZstdStreams=dict(selected=selected, near_exit=near, busy_relay=busy))

        good = zstd(raw=2 * 65536, records=8, selected=2)
        for arm, profile, metrics, proven in (
            ("off", "json", zstd(), True), ("off", "json", good, False), ("off", "small", zstd(selected=1), False),
            ("on", "json", good, True), ("on", "json", zstd(raw=65535, records=4, selected=2), False),
            ("on", "json", dict(good, bodyZstdFailures=dict(corrupt=1)), False), ("on", "json", zstd(), False),
            ("on", "small", zstd(untried=2, selected=2), True), ("on", "events", zstd(selected=2), True),
            ("on", "random", zstd(misses=2, selected=2), True), ("on", "random", zstd(selected=2), False),
            # A near exit goes without only where the relay decides.
            ("on", "json", zstd(near=2), False), ("default", "json", zstd(near=2), True),
            ("default", "json", good, True), ("default", "json", zstd(near=1), False),
            # So does a busy relay, for some calls or for all.
            ("default", "json", zstd(selected=1, busy=1), True), ("default", "json", zstd(busy=1), False),
            ("on", "json", dict(good, bodyZstdStreams=dict(selected=2, near_exit=0, busy_relay=1)), False),
            ("default", "json", zstd(raw=65536, records=8, selected=1, near=1), False),
            ("default", "json", zstd(), False),
            ("on", "json", {}, False), ("off", "json", None, False), (None, "json", None, True),
        ):
            with self.subTest(arm=arm, profile=profile, metrics=metrics):
                upload, download = load.ALL_PROFILES[profile][:2]
                step = dict(result(), profile=profile, uploadBytes=upload, downloadBytes=download, metrics=metrics)
                load.check_body_zstd(SimpleNamespace(body_zstd=arm), step)
                self.assertEqual(step["failures"], [] if proven else ["BODY_ZSTD_MISMATCH"])

    def test_early_data_gate_needs_successful_eligible_requests(self):
        opts = ["--http-open-profile", "small-256"]
        args = parse("local", *opts, "--profiles", "small,download", "--min-early-percent", "50")
        self.assertTrue(load.plan(args))
        for early, failed, passed in [(1, 0, True), (0, 0, False), (1, 1, False), (2, 1, True)]:
            counters = dict(ordinary=2 + failed - early, reserved=early, early_data=early)
            step = dict(result(), metrics={"httpOpenings": counters}, failed=failed, attempted=2 + failed)
            load.check_http_openings(args, step)
            self.assertEqual(step["failures"], [] if passed else ["BELOW_MIN_EARLY_PERCENT"])
        args = parse("local", *opts, "--profiles", "small,medium", "--min-early-percent", "50")
        self.assertTrue(load.plan(args))
        counters = dict(ordinary=1, reserved=1, early_data=1)
        step = dict(result(), metrics={"httpOpenings": counters}, uploadBytes=65536, profile="medium")
        load.check_http_openings(args, step)
        self.assertFalse(step["failures"])
        # Current peers can also start a declared 1 MiB POST on a reservation.
        load.check_http_openings(args, dict(step, profile="upload", uploadBytes=1048576))
        for bad in [dict(step, profile="upload"), dict(step, uploadBytes=65537)]:
            with self.assertRaises(load.LoadError):
                load.check_http_openings(args, bad)
        for options in [[], [*opts, "--profiles", "upload"], ["--http-open-reservations", "--profiles", "medium"]]:
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", *options, "--min-early-percent", "50"))
        for percent in ["0", "101"]:
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", *opts, "--profiles", "small", "--min-early-percent", percent))

    def test_opening_and_pool_opt_ins_are_local_and_measured(self):
        args = parse("local", "--http-open-reservations", "--http-window-kib", "1024",
                     "--http-window-large-pool")
        self.assertTrue(load.plan(args))
        for target in ["aws", "laptop"]:
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--http-open-reservations"))
        for options in [[], ["--match-http-queues"]]:
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", "--http-window-large-pool", *options))
        with tempfile.TemporaryDirectory() as root:
            path = Path(root, "relay.toml")
            path.write_text("name = 'test'\n")
            load._apply_http_window_config(path, {"http_open_reservations": True}, section=None, label="relay")
            self.assertIs(tomllib.loads(path.read_text())["http_open_reservations"], True)
        counters = dict(ordinary=1, reserved=1, early_data=1)
        step = dict(result(), metrics={"httpOpenings": counters})
        load.check_http_openings(args, step)
        for bad in [dict(early_data=2), dict(reserved=2), dict(ordinary=0), dict(extra=1),
                    dict(ordinary=True), dict(reserved=None)]:
            with self.assertRaises(load.LoadError):
                load.check_http_openings(args, dict(step, metrics={"httpOpenings": {**counters, **bad}}))
        with self.assertRaises(load.LoadError):
            load.check_http_openings(args, dict(step, uploadBytes=65536))
        load.check_http_openings(args, dict(step, uploadBytes=65536, metrics={
            "httpOpenings": dict(ordinary=2, reserved=0, early_data=0)}))

    def test_http_window_mode_is_general_local_only_and_has_fixed_queues(self):
        for size in load.HTTP_WINDOW_KIB:
            args = parse("local", "--http-window-kib", str(size))
            self.assertTrue(load.plan(args))
            self.assertEqual(args.http_window_kib, size)
        self.assertIsNone(parse("local").http_window_kib)
        for target in ("aws", "laptop"):
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--http-window-kib", "512"))
        for option in ("--relay-queue-kib", "--exit-queue-kib"):
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", "--http-window-kib", "512", option, "256"))
        for bad in ("0", "511", "513", "2048"):
            with self.subTest(size=bad), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parse("local", "--http-window-kib", bad)
        for command in (
            ["capacity", "--http-window-kib", "512"],
            ["profile", "--mode", "cpu-path", "--payload", "small", "--http-window-kib", "512"],
        ):
            with self.subTest(command=command), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                load.parse_command(command)

    def test_queue_control_keeps_the_relay_standard_and_both_exit_queues_large(self):
        args = parse("local", "--match-http-queues")
        self.assertTrue(load.plan(args))
        self.assertEqual(args.http_window_kib, 128)
        for target in ("aws", "laptop"):
            with self.assertRaises(load.LoadError):
                load.plan(parse(target, "--match-http-queues"))
        for option in ("--relay-queue-kib", "--exit-queue-kib"):
            with self.assertRaises(load.LoadError):
                load.plan(parse("local", "--match-http-queues", option, "256"))
        for command in (["capacity"], ["recovery", "--payload", "download"],
                        ["local", "--http-window-kib", "512"]):
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                load.parse_command([*command, "--match-http-queues"])
        for ceiling in (128, 512, 1024):
            with self.subTest(ceiling=ceiling), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                layout = SimpleNamespace(root=root, client_a_config=root / "a.toml",
                                         client_b_config=root / "b.toml")
                relay = root / "relay/relay.toml"
                relay.parent.mkdir()
                relay.touch()
                layout.client_a_config.touch()
                layout.client_b_config.write_text("[limits]\n")
                load._configure_http_windows(layout, ceiling)
                self.assertEqual(tomllib.loads(relay.read_text()),
                                 {"max_queue_bytes": 67108864, "http_window_kib": ceiling})
                for path in (layout.client_a_config, layout.client_b_config):
                    self.assertEqual(tomllib.loads(path.read_text()), {"limits": {
                        "max_queue_bytes": 134217728, "http_window_kib": 1024 if ceiling == 128 else ceiling}})
        counters = {"le128": 2, "256": 0, "512": 0, "1024": 0}
        step = dict(result(), metrics={"httpInitialResponseWindows": counters})
        load.check_http_initial_response_windows(args, step)
        counters.update({"le128": 1, "256": 1})
        with self.assertRaises(load.LoadError):
            load.check_http_initial_response_windows(args, step)

    def test_http_window_config_has_exact_budgets_and_refuses_collisions(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            relay = root / "relay.toml"
            relay.write_text('redis_url = "rediss://127.0.0.1:6379/0"\n')
            load._apply_http_window_config(
                relay,
                {"max_queue_bytes": load.HTTP_WINDOW_RELAY_QUEUE_KIB * 1024,
                 "http_window_kib": 512},
                section=None, label="relay")
            self.assertTrue(relay.read_text().startswith(
                "max_queue_bytes = 67108864\nhttp_window_kib = 512\n"))

            exit_config = root / "exit.toml"
            exit_config.write_text('device_id = "synthetic"\n')
            load._apply_http_window_config(
                exit_config,
                {"max_queue_bytes": load.HTTP_WINDOW_EXIT_QUEUE_KIB * 1024,
                 "http_window_kib": 1024},
                section="limits", label="exit")
            self.assertTrue(exit_config.read_text().startswith(
                "limits.max_queue_bytes = 134217728\nlimits.http_window_kib = 1024\n"))

            relay_collision = root / "relay-collision.toml"
            relay_collision.write_text("http_window_kib = 512\n")
            original = relay_collision.read_text()
            with self.assertRaises(load.LoadError):
                load._apply_http_window_config(
                    relay_collision,
                    {"max_queue_bytes": load.HTTP_WINDOW_RELAY_QUEUE_KIB * 1024,
                     "http_window_kib": 1024},
                    section=None, label="relay")
            self.assertEqual(relay_collision.read_text(), original)

            exit_collision = root / "exit-collision.toml"
            exit_collision.write_text("[limits]\nmax_queue_bytes = 1\n")
            original = exit_collision.read_text()
            with self.assertRaises(load.LoadError):
                load._apply_http_window_config(
                    exit_collision,
                    {"max_queue_bytes": load.HTTP_WINDOW_EXIT_QUEUE_KIB * 1024,
                     "http_window_kib": 512},
                    section="limits", label="exit")
            self.assertEqual(exit_collision.read_text(), original)

    def test_http_window_config_preserves_an_existing_limits_table_and_other_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "exit.toml"
            limits = {"max_queue_bytes": 134217728, "http_window_kib": 512}
            original = "device_id = 'demo'\n[limits] # existing\nmax_streams = 12\n"
            path.write_text(original)
            load._apply_http_window_config(path, limits, section="limits", label="exit")
            self.assertEqual(load.tomllib.loads(path.read_text()), {
                "device_id": "demo", "limits": {"max_streams": 12, **limits}})
            for fixture in ('note = """\n[limits]\n"""\n' + original,
                            "limits.max_streams = 12\n", "[limits]\ninvalid"):
                path.write_text(fixture)
                with self.assertRaises(load.LoadError):
                    load._apply_http_window_config(path, limits, section="limits", label="exit")
                self.assertEqual(path.read_text(), fixture)

    def test_http_initial_response_windows_allow_lower_grants_but_bound_accounting(self):
        args = parse("local", "--http-window-kib", "512", "--steps", "1",
                     "--profiles", "small", "--requests", "2")
        stage, = load.plan(args)
        lower = {"le128": 2, "256": 0, "512": 0, "1024": 0}
        load.check_result(args, stage, dict(result(), metrics={"httpInitialResponseWindows": lower}))
        for counters in (
            None,
            {"le128": 1, "256": 0, "512": 0, "1024": 0},
            {"le128": 2, "256": 1, "512": 0, "1024": 0},
            {"le128": 2, "256": 0, "512": 0, "1024": 1},
            {"le128": 2, "256": 0, "512": 0},
            {"le128": 2, "256": 0, "512": 0, "1024": 0, "extra": 0},
        ):
            with self.subTest(counters=counters), self.assertRaises(load.LoadError):
                metrics = {} if counters is None else {"httpInitialResponseWindows": counters}
                load.check_result(args, stage, dict(result(), metrics=metrics))

    def test_capacity_preset_is_local_only_and_cannot_silently_lower_the_target(self):
        for selector in ("a", "b", "group"):
            args = load.parse_command(["capacity", "--selector", selector, "--out", "output"])
            self.assertEqual((args.target, args.selector, args.min_exit_rps), ("local", selector, 1000))
            self.assertEqual(args.out, Path("output"))
            self.assertEqual(args.connection, "h2")
            self.assertEqual(args.require_rotation, selector == "group")
            stages = load.plan(args)
            self.assertEqual([s["profile"] for s in stages], ["small", "medium", "upload", "download"])
            for step in stages:
                self.assertEqual(step["seconds"], 335 if selector == "group" else 60)
                self.assertLess(step["seconds"] * step["rate"], 1_000_000)
        self.assertEqual(load.parse_command(["capacity"]).selector, "group")
        for extra in ("--bundle .", "--min-exit-rps 1", "--seconds 2", "--selector l", "--profiles small"):
            with self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                load.parse_command(["capacity", *extra.split()])

    def test_short_live_rotation_plan_uses_only_one_small_route(self):
        for target in ("aws", "laptop"):
            args = parse(target, "--profiles", "small", "--seconds", "335", "--rate", "4")
            stages = load.plan(args)
            self.assertEqual(len(stages), 1)
            self.assertEqual(load.step_ttl(stages[0]), 425)
            self.assertEqual((stages[0]["requests"], stages[0]["concurrency"], stages[0]["rate"]), (0, 4, 4))
            args.require_rotation = True
            if target == "laptop":
                self.assertEqual(load.plan(args), stages)
            else:
                with self.assertRaises(load.LoadError):
                    load.plan(args)

    def test_live_token_covers_warmup_and_low_rate_steps(self):
        for profile, requests, workers, ttl in [("small", 254, 4, 316), ("download", 4, 1, 240),
                                               ("small", 254, 1, 780)]:
            stage, = load.plan(parse("aws", "--profiles", profile, "--requests", str(requests),
                                     "--steps", str(workers), "--rate", "1"))
            self.assertEqual(load.step_ttl(stage), ttl)

    def test_local_and_shared_profiles(self):
        self.assertEqual(load.PROFILES["small"][:2], (0, 256))
        self.assertEqual(load.PROFILES["medium"][:2], (65536, 65536))
        self.assertEqual(load.PROFILES["upload"][:2], (1048576, 256))
        self.assertEqual(load.PROFILES["download"][:2], (0, 4194304))
        self.assertEqual(len(load.plan(parse("local"))), 12)
        for target in ("aws", "laptop"):
            stages = load.plan(parse(target))
            self.assertEqual(len(stages), 8)
            self.assertEqual(sum(s["requests"] for s in stages), 96)
            self.assertEqual({s["rate"] for s in stages}, {8})
            self.assertEqual({s["concurrency"] for s in stages}, {1, 4})
            self.assertEqual(len({s["phase"] for s in stages}), 8)

    def test_guardrails_apply_to_the_whole_remote_run_including_warmups(self):
        for target in ("aws", "laptop"):
            for extra in (
                "--selector a", "--origin-close", "--bin-dir tmp", "--steps 5", "--warmup 5",
                "--delay-ms 1", "--rate 9", "--tunnel-rtt-ms 1", "--seconds 10", "--require-rotation",
                "--profiles small --seconds 361", "--profiles small --seconds 10 --steps 1,2",
                "--profiles small --seconds 10 --connection fresh",
                "--profiles small --steps 1,2 --requests 127",
                "--profiles download --steps 1,2 --requests 15",
                "--profiles upload --steps 1 --requests 126",
            ):
                with self.subTest(target=target, extra=extra), self.assertRaises(load.LoadError):
                    load.plan(parse(target, *extra.split()))

    def test_reject_mistakes_before_launching_services(self):
        for extra in (
            "--profiles small,small", "--profiles large", "--profiles small,",
            "--steps 0", "--steps 129", "--steps 1,1", "--requests 0",
            "--requests 1000001", "--steps 4 --requests 3", "--rate 10001", "--seconds 601",
            "--min-exit-rps nan", "--min-exit-rps 0", "--min-exit-rps -1",
            "--seconds 35 --require-rotation", "--rate 1 --requests 601", "--warmup -1",
            "--max-p95-ms nan", "--min-rps inf", "--max-interval-p95-ms 0", "--delay-ms -1",
            "--tunnel-rtt-ms 351", "--bundle tmp",
        ):
            with self.subTest(extra=extra), self.assertRaises(load.LoadError):
                load.plan(parse("local", *extra.split()))

    @unittest.skipUnless(os.name == "posix", "uses local measurement barriers")
    def test_redis_probe_is_optional_and_only_for_local_timed_http2_calls(self):
        opts = ["--profiles", "small", "--steps", "8", "--connection", "h2", "--seconds", "3"]
        self.assertFalse(parse("local", *opts).redis_probe)
        args = parse("local", *opts, "--redis-probe")
        self.assertTrue(args.redis_probe)
        self.assertTrue(load.plan(args))
        self.assertTrue(args.path_timing)
        fleet = load.parse_command(["fleet", "--connected", "12", "--redis-probe"])
        self.assertTrue(fleet.redis_probe and fleet.path_timing)
        self.assertTrue(load.plan(fleet))
        for target, options in (("aws", opts), ("laptop", opts), ("local", opts[:-2]),
                                ("local", opts + ["--device-port", "26318"]),
                                ("local", opts + ["--connection", "reuse"])):
            with self.subTest(target=target, options=options), self.assertRaisesRegex(load.LoadError, "redis-probe"):
                load.plan(parse(target, *options, "--redis-probe"))
        for mode in (["recovery"], ["fleet", "recovery", "--connected", "3"], ["profile", "--mode", "cpu"]):
            with self.subTest(mode=mode), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                load.parse_command([*mode, "--payload", "download", "--redis-probe"])
        self.assertTrue(load.failure_stops_load({"failures": ["REDIS_PROBE_UNAVAILABLE"]}))

    def test_fixed_device_port_is_bounded_and_only_for_timed_local_loads(self):
        args = parse("local", "--profiles", "small", "--seconds", "1", "--device-port", "26318")
        self.assertEqual(args.device_port, 26318)
        self.assertTrue(load.plan(args))
        for port in (0, 1023, 65536):
            with self.subTest(port=port), self.assertRaises(load.LoadError):
                load.plan(parse("local", "--profiles", "small", "--seconds", "1",
                                "--device-port", str(port)))
        with self.assertRaises(load.LoadError):
            load.plan(parse("local", "--device-port", "26318"))
        with self.assertRaises(load.LoadError):
            load.plan(parse("local", "--profiles", "small", "--seconds", "1",
                            "--device-port", "26318", "--tunnel-rtt-ms", "1"))
        for target in ("aws", "laptop"):
            with self.subTest(target=target), self.assertRaises(load.LoadError):
                load.plan(parse(target, "--profiles", "small", "--seconds", "1", "--device-port", "26318"))
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["recovery", "--payload", "download", "--device-port", "26318"])
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            load.parse_command(["fleet", "--connected", "3", "--device-port", "26318"])

    def test_fixed_device_port_is_only_reported_when_explicit(self):
        def complete(args, stages, report):
            report["steps"].extend(dict(failures=[]) for _ in stages)

        with tempfile.TemporaryDirectory() as root, patch.object(load, "prepare_environment"), \
                patch.object(load, "prerequisites", return_value={}), \
                patch.object(load, "source_digests", return_value={}), \
                patch.object(load, "render_html", return_value="<html></html>"), \
                patch.object(load, "local", side_effect=complete):
            for extra, expected in (([], None), (["--device-port", "26318"], 26318)):
                output = Path(root) / ("explicit" if expected else "default")
                with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                    self.assertEqual(load.main(["local", "--profiles", "small", "--seconds", "1",
                                                "--out", str(output), *extra]), 0)
                report = json.loads((output / "report.json").read_text())
                if expected is None:
                    self.assertNotIn("testDevicePort", report)
                else:
                    self.assertEqual(report["testDevicePort"], expected)

    def test_existing_output_and_arbitrary_urls_are_refused(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(load, "local") as stack, redirect_stderr(io.StringIO()):
            self.assertEqual(load.main(["local", "--out", temp]), 2)
            with self.assertRaises(SystemExit):
                load.main(["aws", "--url", "https://other.invalid/"])
            stack.assert_not_called()

    def test_throughput_and_tail_checks_fail_independently(self):
        args = parse("local", "--steps", "1", "--profiles", "small", "--requests", "2",
                     "--max-p95-ms", "12", "--min-rps", "48.25", "--max-interval-p95-ms", "20")
        stage = load.plan(args)[0]
        step = result()
        load.check_result(args, stage, step)
        self.assertEqual(step["failures"], ["ABOVE_INTERVAL_P95"])
        rounded = {**result(), "elapsedMs": 41.451}
        load.check_result(args, stage, rounded)
        self.assertIn("BELOW_MIN_RPS", rounded["failures"])
        args.max_interval_p95_ms, args.min_rps, args.max_p95_ms = 35, 49, 11
        step = result()
        load.check_result(args, stage, step)
        self.assertEqual(step["failures"], ["BELOW_MIN_RPS", "ABOVE_MAX_P95"])
        for field, value in (("ok", 1), ("attempted", 3), ("intervals", []), ("downloadBytes", 0),
                             ("errors", {"CONNECTION": 2}), ("exits", {"a": 2})):
            with self.subTest(field=field), self.assertRaises(load.LoadError):
                load.check_result(args, stage, {**result(), field:value})

    def test_per_exit_target_is_independent_of_aggregate_and_includes_idle_time(self):
        for selector, a, b, fails in (
            ("group", 1000, 1000, False),
            ("group", 1200, 900, True),
            ("group", 2100, 0, True),
            ("a", 1000, 0, False),
            ("b", 0, 999, True),
        ):
            with self.subTest(selector=selector, a=a, b=b):
                args = parse("local", "--selector", selector, "--min-exit-rps", "1000",
                             "--steps", "1", "--requests", str(a+b), "--rate", "2500")
                stage = load.plan(args)[0]
                exits = {"a": a, "b": b, "l": 0}
                step = dict(result(), elapsedMs=1000, exits=exits, exitRps=exits.copy(),
                            ok=a+b, attempted=a+b, rps=a+b,
                            intervals=[dict(second=0, ok=a+b, failed=0, exits=exits, p95Ms=12)])
                load.check_result(args, stage, step)
                self.assertEqual(step["failures"], ["BELOW_MIN_EXIT_RPS"] if fails else [])
                if a == 1000:
                    step.update(elapsedMs=1000.001, failures=[])
                    load.check_result(args, stage, step)
                    self.assertEqual(step["failures"], ["BELOW_MIN_EXIT_RPS"])
        for altered in ({"elapsedMs": 0}, {"unknownPosts": 1}, {"exitRps": {}},
                        {"exits": {"a": 0, "b": 2, "l": 0}}):
            args = parse("local", "--steps", "1", "--requests", "2")
            with self.assertRaises(load.LoadError):
                load.check_result(args, load.plan(args)[0], {**result(), **altered})

    def test_timed_run_needs_the_whole_interval_and_consistent_counters(self):
        args = parse("local", "--steps", "1", "--seconds", "1")
        stage = load.plan(args)[0]
        item = result()
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, item)
        item.update(elapsedMs=1100)
        load.check_result(args, stage, item)
        item["intervals"][1]["second"] = 0
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, item)
        item["intervals"][1]["second"] = 1
        item["intervals"][0]["exits"].update(a=-1, b=2)
        with self.assertRaises(load.LoadError):
            load.check_result(args, stage, item)

    def test_parallel_generation_cannot_multiply_the_budget(self):
        args = parse("local", "--steps", "3", "--seconds", "1", "--rate", "2", "--warmup", "0",
                     "--connection", "h2", "--generator-workers", "2")
        stage = load.plan(args)[0]
        item = dict(result(), concurrency=3, generatorWorkers=2, peakInFlight=2, elapsedMs=1001)
        load.check_result(args, stage, item)
        for bad in (dict(generatorWorkers=1), dict(peakInFlight=4), dict(peakInFlight=0),
                    dict(peakInFlight=True)):
            with self.subTest(bad=bad), self.assertRaises(load.LoadError):
                load.check_result(args, stage, {**item, **bad})
        with self.assertRaises(load.LoadError):
            load.check_result(args, {**stage, "rate": 1}, item)

    def test_origin_drops_and_unfinished_downloads_leave_different_receipts(self):
        # Replay the counters from test-http-interruption-controls.cjs and a
        # control where all uploads arrived. Neither case permits a POST retry.
        args = parse("local", "--profiles", "medium", "--selector", "a",
                     "--steps", "8", "--requests", "8", "--warmup", "0")
        stage, = load.plan(args)
        exits = dict(a=4, b=0, l=0)
        for error, received, dropped in [("CONNECTION_RESET", 4, 4), ("INCOMPLETE", 8, 0)]:
            with self.subTest(error=error):
                step = dict(result(), profile="medium", uploadBytes=65536, downloadBytes=65536,
                            attempted=8, concurrency=8, peakInFlight=8, ok=4, failed=4,
                            unknownPosts=4, errors={error: 4}, failures=["REQUEST_ERRORS"],
                            exits=exits, elapsedMs=100, rps=40, exitRps=dict(a=40, b=0, l=0),
                            intervals=[dict(second=0, ok=4, failed=4, exits=exits, p95Ms=12)])
                load.check_result(args, stage, step)
                with self.assertRaisesRegex(load.LoadError, "Inconsistent load result"):
                    load.check_result(args, dict(stage, requests=16), step)
                receipts = dict(received=received, unique=received, duplicates=0, connections=received)
                deltas = {name: dict(clientErrors=0, droppedConnections=n)
                          for name, n in (("a", dropped), ("b", 0))}
                origins = {
                    "a": dict(invalid=0, phases={"0": receipts}, responseCounters=dict(
                        **deltas["a"], phases={"0": [received, received, 0, 0]})),
                    "b": dict(invalid=0, phases={}, responseCounters=dict(**deltas["b"], phases={})),
                }
                load.reconcile([step], origins, 0, response_deltas=deltas)
                self.assertEqual(step["originReceipts"], {"a": received, "b": 0})
                self.assertEqual(step["originResponses"]["a"]["finished"], received)
                self.assertEqual(step["originDroppedConnections"], {"a": dropped, "b": 0})
                self.assertEqual((step["ok"], step["unknownPosts"]), (4, 4))
                expected = ["REQUEST_ERRORS"] if dropped else ["REQUEST_ERRORS", "RECEIPT_MISMATCH"]
                self.assertEqual(step["failures"], expected)

    def test_origin_counts_and_duplicate_ledger_are_independent(self):
        receipt = dict(received=1, unique=1, duplicates=0, connections=1)
        origins = {label: dict(invalid=0, phases={"0":receipt.copy(), "50":receipt.copy()}) for label in "ab"}
        step = result()
        load.reconcile([step], origins, 2)
        self.assertEqual(step["originReceipts"], {"a": 1, "b": 1})
        self.assertEqual(step["originConnections"], 2)
        self.assertEqual(step["failures"], [])
        self.assertNotIn("originResponses", step)
        origins["a"]["phases"]["0"].update(received=2, duplicates=1)
        load.reconcile([step], origins, 2)
        self.assertEqual(step["failures"], ["DUPLICATE_RECEIPT", "RECEIPT_MISMATCH"])
        origins["a"]["phases"]["3"] = receipt
        with self.assertRaises(load.LoadError):
            load.reconcile([step], origins, 2)

    def test_path_timing_origin_response_counters_are_exact_and_step_local(self):
        def origin(client_errors, dropped, measured, *, omit_measured=False):
            phases = {
                "0": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
                "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
            }
            response_phases = {"0": measured, "50": [2, 2, 0, 0]}
            if omit_measured:
                del phases["0"]
                del response_phases["0"]
            return {
                "invalid": 0,
                "phases": phases,
                "responseCounters": {
                    "clientErrors": client_errors, "droppedConnections": dropped,
                    "phases": response_phases,
                },
            }

        step = result()
        origins = {"a": origin(2, 1, [1, 1, 0, 0]),
                   "b": origin(0, 0, [0, 0, 0, 0], omit_measured=True)}
        step["exits"]["b"] = 0
        load.reconcile([step], origins, 2,
                       response_deltas={"a": {"clientErrors": 2, "droppedConnections": 1},
                                        "b": {"clientErrors": 0, "droppedConnections": 0}})
        self.assertEqual(step["originResponses"], {
            "a": {"heads": 1, "finished": 1, "closedBeforeHead": 0, "closedAfterHead": 0},
            "b": {"heads": 0, "finished": 0, "closedBeforeHead": 0, "closedAfterHead": 0},
        })
        self.assertEqual(step["originClientErrors"], {"a": 2, "b": 0})
        self.assertEqual(step["originDroppedConnections"], {"a": 1, "b": 0})

    def test_reconnection_is_not_counted_as_rotation(self):
        before = {"a": ("a", 1, 1, 1), "b": ("b", 2, 2, 0)}
        after = {"a": ("a", 1, 2, 1), "b": ("b", 2, 3, 0)}
        step = result()
        load.check_sessions(step, before, after, True)
        self.assertEqual(step["rotations"], {"a": 1, "b": 1})
        self.assertFalse(step["failures"])
        step = result()
        load.check_sessions(step, before, before, True)
        self.assertEqual(step["failures"], ["ROTATION_MISSING"])
        after["b"] = ("replacement", 3, 9, 0)
        step = result()
        load.check_sessions(step, before, after, True)
        self.assertEqual(step["failures"], ["SESSION_CHANGED"])
        self.assertNotIn("replacement", json.dumps(step))

    def test_socket_recovery_cannot_stand_in_for_scheduled_rotation(self):
        before = {"a": ("a", 1, 3, 2), "b": ("b", 2, 0, 0)}
        after = {"a": ("a", 1, 4, 3), "b": ("b", 2, 2, 1)}
        step = result()
        load.check_sessions(step, before, after, True)
        self.assertEqual(step["rotations"], {"a": 1, "b": 2})
        self.assertEqual(step["recoveries"], {"a": 1, "b": 1})
        self.assertEqual(step["failures"], ["ROTATION_MISSING"])
        step = result()
        load.check_sessions(step, before, {**after, "a": ("a", 1, 5, 3)}, True)
        self.assertFalse(step["failures"])
        for invalid in [None, 1, 4]:
            step = result()
            load.check_sessions(step, before, {**after, "a": ("a", 1, 4, invalid)}, False)
            self.assertEqual(step["failures"], ["SESSION_CHANGED"])

    def test_legacy_status_does_not_prove_rotation(self):
        for required in [True, False]:
            step = result()
            load.check_sessions(step, {"l": ("l", 1, 0, None)}, {"l": ("l", 1, 1, None)}, required)
            self.assertEqual(step["failures"], ["ROTATION_UNCLASSIFIED"] if required else [])
            self.assertEqual(step["rotations"], {"l": 1})
            self.assertNotIn("recoveries", step)

    def test_supervisor_status_counters_are_validated_before_subtraction(self):
        def snapshot(**counters):
            session = dict(session_id="private", epoch=1, **counters)
            payload = json.dumps(dict(result=dict(session=session, state="ready")))
            with patch.object(load.subprocess, "run", return_value=SimpleNamespace(stdout=payload)):
                return load.session_snapshot("test", Path("client.toml"))

        self.assertEqual(snapshot(rotations_completed=2), ("private", 1, 2, None))
        self.assertEqual(snapshot(rotations_completed=2, recoveries_completed=1), ("private", 1, 2, 1))
        for total, recovered in [(2, True), (2, 3), (2, -1), (False, 0), (2**64, 0), (-1, 0), (2, None)]:
            with self.subTest(total=total, recovered=recovered), self.assertRaises(load.LoadError):
                snapshot(rotations_completed=total, recoveries_completed=recovered)

    @unittest.skipUnless(os.name == "posix", "uses a private socketpair")
    def test_resource_signals_take_exactly_two_snapshots_and_join_on_abort(self):
        with patch.object(load, "endpoint_snapshot", side_effect=["start", "end"]) as sample:
            with load.measurement_boundaries(None, True) as (fd, snapshots):
                self.assertEqual(snapshots, [])
                for signal, count in [(b"B", 1), (b"E", 2)]:
                    os.write(fd, signal)
                    self.assertEqual(os.read(fd, 1), signal)
                    self.assertEqual(len(snapshots), count)
                self.assertEqual(snapshots, ["start", "end"])
            with load.measurement_boundaries(None, False) as (fd, snapshots):
                self.assertIsNone(fd)
                self.assertEqual(snapshots, [])
            with self.assertRaisesRegex(RuntimeError, "setup"):
                with load.measurement_boundaries(None, True):
                    raise RuntimeError("setup")
            with self.assertRaises(load.LoadError):
                with load.measurement_boundaries(None, True) as (fd, snapshots):
                    os.write(fd, b"E")
            self.assertEqual(sample.call_count, 2)

    @unittest.skipUnless(os.name == "posix", "uses a private socketpair")
    def test_redis_probe_excludes_endpoint_snapshots_and_aborted_warmup(self):
        events = []
        probe = SimpleNamespace(begin=lambda: events.append("begin"), started=lambda: events.append("started"),
                                end=lambda: events.append("end"))
        with patch.object(load, "endpoint_snapshot", side_effect=lambda _: events.append("snapshot")):
            with load.measurement_boundaries(None, True, probe):
                pass
            self.assertEqual(events, [])
            with load.measurement_boundaries(None, True, probe) as (fd, _):
                for signal in (b"B", b"E"):
                    os.write(fd, signal)
                    self.assertEqual(os.read(fd, 1), signal)
                    if signal == b"B":
                        self.assertEqual(events, ["snapshot", "begin"])
                        os.write(fd, b"S")  # One-way marker, no response.
                self.assertEqual(events, ["snapshot", "begin", "started", "end", "snapshot"])

    @unittest.skipUnless(os.name == "posix", "uses a private socketpair")
    def test_parallel_caller_coordinates_snapshots_before_returning_its_summary(self):
        args = parse("local", "--selector", "a", "--profiles", "small", "--steps", "4",
                     "--generator-workers", "2", "--connection", "h2", "--warmup", "2",
                     "--seconds", "1", "--rate", "2", "--path-timing")
        stage, = load.plan(args)
        config = dict(selector="a", pathTiming=True, service="11111111-1111-4111-8111-111111111111",
                      id="22222222-2222-4222-8222-222222222222",
                      ca="-----BEGIN CERTIFICATE-----", port=11223, metricsPort=11224)
        popen = load.subprocess.Popen

        def local_caller(command, **kwargs):
            preload = str(load.HERE / "test-http-load-path.cjs")
            return popen([command[0], "--require", preload, *command[1:]],
                         env={**os.environ, "HTTP_LOAD_PATH_PARALLEL_FIXTURE": "1"}, **kwargs)

        with patch.object(load.subprocess, "Popen", side_effect=local_caller), \
                patch.object(load, "endpoint_snapshot", side_effect=["start", "end"]), \
                load.measurement_boundaries(None, True) as (fd, snapshots):
            step = load.measure(args, stage, config, b"path-fixture-token", timing_fd=fd)
        self.assertEqual(snapshots, ["start", "end"])
        self.assertEqual(step["failures"], [])
        self.assertEqual((step["warmupExits"]["a"], step["ok"], step["pathTiming"]["count"]), (2, 2, 2))
        self.assertEqual(step["pathTiming"]["slowest"]["count"], 1)
        self.assertGreaterEqual(step["cpuWindowMs"], step["elapsedMs"] + 95)
        self.assertGreater(step["generatorCpuMs"], 0)

    def test_process_snapshot_retry_keeps_a_single_observation(self):
        first = (1, {"relay": (0, 10), "redis": (0, 10)})
        different = (2, {"exitA": (0, 10)})
        full = (3, {k: (0, 10) for k in load.FIXTURE_PROCESSES})
        for attempts, expected in [([full], full), ([first, full], full), ([first, different], first),
                                   ([different, first], first), ([(1, {}), (2, {})], (2, {}))]:
            with self.subTest(expected=expected), patch.object(load, "process_snapshot", side_effect=attempts) as take:
                self.assertEqual(load.endpoint_snapshot(object()), expected)
                self.assertEqual(take.call_count, len(attempts))

    def test_timed_barriers_reject_suspend_and_truncated_samples(self):
        for caller_ms, span, valid in [
            (335585.013, 394.578835, False),
            (335585.013, 335.613, True),
            (335585, 336.585, True),
            (335585, 336.586, False),
            (335585, 334.99, False),
            (334999, 335.1, False),
        ]:
            with self.subTest(caller=caller_ms, sampler=span):
                step = dict(elapsedMs=335000, cpuWindowMs=caller_ms, failures=[])
                load.record_process_usage(step, (0, {}), (span, {}), [], None)
                self.assertEqual(step["failures"], [] if valid else ["RESOURCE_WINDOW_MISMATCH"])
                self.assertEqual(load.failure_stops_load(step), not valid)

    def test_cpu_path_requires_all_process_deltas_and_the_caller(self):
        before = (10, {name: (1, 100) for name in load.FIXTURE_PROCESSES})
        after = {name: (2, 100) for name in load.FIXTURE_PROCESSES}
        for observer, caller, missing, fail in [
            ("cpu-path", 0.01, None, False), ("cpu-path", 0, None, True),
            ("cpu-path", 1, "originB", True), ("cpu-path", 1, "relay", True),
            ("cpu-path", None, None, True), ("cpu-path", True, None, True),
            ("cpu-path", float("nan"), None, True), ("cpu-path", -1, None, True),
            (None, 1, "exitA", False), ("alloc-exit", None, "exitB", False),
        ]:
            with self.subTest(observer=observer, caller=caller, missing=missing):
                step = result()
                step["generatorCpuMs"] = caller
                finish = {k: v for k, v in after.items() if k != missing}
                load.record_process_usage(step, before, (11, finish), [], observer)
                self.assertEqual(step["failures"], ["HEALTH_SNAPSHOT_UNAVAILABLE"] if fail else [])
                self.assertEqual(step["processes"].keys(), finish.keys())
                self.assertEqual(step["ok"], 2)
        for value in (0, 1):
            step = {**result(), "generatorCpuMs": 1}
            finish = {**after, "exitA": (value, 100)}
            load.record_process_usage(step, before, (11, finish), [], "cpu-path")
            self.assertEqual(step["failures"], ["HEALTH_SNAPSHOT_UNAVAILABLE"])

    def test_resource_deltas_ignore_missing_or_reset_processes(self):
        before = (10, {"relay": (10, 500), "redis": (6, 400)})
        after = (12, {"relay": (13, 600), "redis": (1, 300), "exitA": (2, 500)})
        self.assertEqual(load.process_usage(before, after),
                         {"relay": dict(cpuPercent=150.0, cpuMs=3000, sampleElapsedMs=2000, endRssKiB=600)})
        samples = [(11, {"relay": (12, 1200)}), (11.95, {"relay": (12.5, 700)})]
        usage = load.process_usage(before, after, samples)
        self.assertEqual(usage["relay"], dict(cpuPercent=150, cpuMs=3000, sampleElapsedMs=2000,
                                              endRssKiB=600, peakSampledRssKiB=1200,
                                              peakSampledCpuPercent=200, observations=4))


class PreparedTarget(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        (self.base / "device").mkdir()
        self.client = self.base / "device/client.toml"
        self.host = "dexample.cloudfront.net"
        self.upstream = "http://127.0.0.1:19485"
        self.group, self.service, self.device = (str(load.uuid.uuid4()) for _ in range(3))
        self.meta = self.base / "load-targets.json"
        self.meta.write_text(json.dumps(dict(domain=load.LIVE_DOMAIN, group=self.group, service=self.service)))
        (self.base / "manifest.json").write_text(json.dumps(dict(synthetic=True, cloudfront_hostname=self.host,
                                                                  fixed_upstream=self.upstream)))
        self.profile = f'''device_id = "{self.device}"
relay_url = "wss://{self.host}/v1/tunnel/control"
[connection]
transport = "websocket"
device_auth = "mtls"
[exports."{self.service}"]
type = "http-forward"
[exports."{self.service}".proxy]
upstream = "{self.upstream}"
'''
        self.client.write_text(self.profile)

    def test_fixed_demo_only(self):
        self.assertEqual(load.live_config(self.base, "laptop")["id"], self.device)
        self.assertEqual(load.live_config(self.base, "aws")["id"], self.group)
        for old, new in ((self.host, "dother.cloudfront.net"), ("mtls", "none"), ("19485", "1111")):
            self.client.write_text(self.profile.replace(old, new))
            with self.assertRaises(load.LoadError):
                load.live_config(self.base, "laptop")
        self.client.write_text(self.profile)
        self.meta.write_text(self.meta.read_text().replace(load.LIVE_DOMAIN, "other.invalid"))
        with self.assertRaises(load.LoadError):
            load.live_config(self.base, "aws")

    def test_existing_laptop_identity_is_not_replaced(self):
        (self.base / "device/supervisor.sock").touch()
        with patch.object(load.subprocess, "Popen") as start, self.assertRaises(load.LoadError):
            with load.laptop(self.base):
                self.fail("must not launch")
        start.assert_not_called()

    def test_laptop_reconnect_between_steps_and_during_final_probe(self):
        first, second = ("unpublished", 1, 2, 0), ("new-session", 2, 0, 0)
        for gap, snapshots, calls in [
            ("between", [first, first, second, second], 1),
            ("final", [first, first, first, first, second], 2),
            ("stable", [first] * 5, 2),
        ]:
            args = parse("laptop", "--bundle", str(self.base), "--profiles", "small", "--steps", "1,2")
            report = {"steps": []}
            with self.subTest(gap=gap), patch.object(load, "laptop", return_value=nullcontext(None)), \
                 patch.object(load, "session_snapshot", side_effect=snapshots), \
                 patch.object(load, "ready", return_value=True), patch.object(load, "report_step"), \
                 patch.object(load.demo, "fresh_token", return_value=b"placeholder-only"), \
                 patch.object(load, "measure", side_effect=[result(), result()]) as send:
                load.live(args, load.plan(args), report)
                self.assertEqual(send.call_count, calls)
                self.assertEqual(report["steps"][-1]["failures"], [] if gap == "stable" else ["SESSION_CHANGED"])
                self.assertNotIn("new-session", json.dumps(report))
                self.assertNotIn("unpublished", json.dumps(report))

    def test_missing_route_stops_before_payload_and_output_hides_issuer_data(self):
        out = self.base / "report"
        console = io.StringIO()
        with patch.object(load, "ready", return_value=False), patch.object(load, "measure") as send, \
             patch.object(load.demo, "fresh_token", return_value=b"placeholder-only"), \
             redirect_stderr(console), redirect_stdout(console):
            code = load.main(["aws", "--out", str(out), "--bundle", str(self.base)])
        self.assertEqual(code, 1)
        send.assert_not_called()
        self.assertEqual(json.loads((out / "report.json").read_text())["status"], "fail")
        for data in (console.getvalue(), (out / "report.json").read_text(), (out / "report.html").read_text()):
            for hidden in ("placeholder-only", self.device, self.group, self.service):
                self.assertNotIn(hidden, data)


if __name__ == "__main__":
    unittest.main()
