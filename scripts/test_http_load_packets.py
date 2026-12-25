#!/usr/bin/env python3
"""Offline checks for the direct packet lab. No Docker or network setup."""
from contextlib import redirect_stdout
from copy import deepcopy
import csv
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch


def module(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    target = module_from_spec(spec)
    spec.loader.exec_module(target)
    return target


packets = module("http-load-packets")
load = module("http-load")
import http_load_packet_tcp as tcp  # noqa: E402
import http_load_packet_probe as probe  # noqa: E402
from http_load_packet_plan import SMALL, SMOKE_LINKS, SOURCES, SUITES, TRANSPORTS, plan  # noqa: E402


TCP_TRANSPORTS = ("websocket", "masque-h2")
TCP_LIMITS = {
    "base": {"net.ipv4.tcp_wmem": "4096 16384 4194304",
             "net.ipv4.tcp_rmem": "4096 131072 6291456"},
    "send": {"net.ipv4.tcp_wmem": "4096 16384 67108864",
             "net.ipv4.tcp_rmem": "4096 131072 6291456"},
    "receive": {"net.ipv4.tcp_wmem": "4096 16384 4194304",
                "net.ipv4.tcp_rmem": "4096 131072 67108864"},
    "wide": {"net.ipv4.tcp_wmem": "4096 16384 67108864",
             "net.ipv4.tcp_rmem": "4096 131072 67108864"},
}
TCP_INFO = {
    "samples": 3, "spanMs": 1000,
    "toExit": {"ackedBytes": 1, "busyMs": 1, "receiveLimitedMs": 0, "sendLimitedMs": 0,
               "retransmits": 0, "peakUnsentBytes": 0, "medianCongestionBytes": 1,
               "medianSendWindowBytes": 1},
    "toRelay": {"ackedBytes": 1, "busyMs": 1, "receiveLimitedMs": 0, "sendLimitedMs": 0,
                "retransmits": 0, "peakUnsentBytes": 0, "medianCongestionBytes": 1,
                "medianSendWindowBytes": 1},
}
TCP_DEFAULTS_BY_MODE = {
    mode: {key.removeprefix("net.ipv4."): list(map(int, value.split())) for key, value in limits.items()}
    for mode, limits in TCP_LIMITS.items()
}


class PacketPlans(unittest.TestCase):
    def test_all_trials_pass_the_real_local_parser_and_keep_delay_outside_the_load_driver(self):
        counts = dict(post=9, concurrency=36, wide=6, edge=6, rotate=3, access=36, loss=36)
        if "tcp" in SUITES:
            counts["tcp"] = 12
        counts["tcp-limits"] = 24
        counts.update(dict.fromkeys(SMOKE_LINKS, 3))
        counts.update({"wide-rotate": 4, "h3": 24, "h3-rotate": 1, "far": 12, "far-bulk": 24, "far-cold": 6, "far-rotate": 2})
        self.assertEqual(set(SUITES), set(counts))
        for suite, expected in counts.items():
            tags = set()
            for mode, trials in plan(suite):
                for tag, args in trials:
                    with self.subTest(tag=tag):
                        self.assertNotIn(tag, tags)
                        tags.add(tag)
                        caller = ["--caller-port", "26319"] if mode == "far" else []
                        parsed = load.parse_command(["local", "--device-port", "26318", *caller,
                            "--connection", "h2", "--selector", "a", "--path-timing", *args])
                        stage, = load.plan(parsed)
                        self.assertEqual((parsed.target, parsed.device_port, parsed.tunnel_rtt_ms),
                                         ("local", 26318, 0))
                        self.assertEqual(parsed.require_rotation, suite in ("rotate", "wide-rotate", "far-rotate", "h3-rotate"))
                        self.assertEqual(parsed.caller_rtt_ms, 0)
                        self.assertEqual(parsed.masque_congestion, "bbr" if tag.endswith("-bbr") else "cubic")
                        if mode == "wide" and suite not in SMOKE_LINKS:
                            self.assertNotEqual(parsed.tunnel_transport, "masque")
                        if suite in SMOKE_LINKS:
                            self.assertEqual((stage["seconds"], stage["concurrency"], mode),
                                             (3, 8, SMOKE_LINKS[suite]))
                        if suite == "access":
                            self.assertEqual(stage["concurrency"],
                                dict(small=232, medium=16, upload=8, download=2)[stage["profile"]])
                            self.assertEqual(parsed.generator_workers, 4 if stage["profile"] == "small" else 1)
            self.assertEqual(len(tags), expected)

    def test_tcp_limits_keep_fixed_sampling_shape_and_balance_carriers(self):
        expected_tail = (SMALL + ["--profiles", "medium", "--steps", "240", "--seconds", "30",
                                 "--warmup", "64", "--generator-workers", "4", "--rate", "1100"] +
                        ["--min-early-percent", "99", "--min-exit-rps", "1000"])
        groups = plan("tcp-limits")
        self.assertEqual(len(groups), 12)
        modes = list(TCP_LIMITS)
        for i in range(3):
            batch = groups[4 * i:4 * (i + 1)]
            self.assertEqual([mode for mode, _ in batch], modes[i:] + modes[:i])
            for mode, trials in batch:
                order = TCP_TRANSPORTS if i % 2 == 0 else TCP_TRANSPORTS[::-1]
                self.assertEqual(trials, [
                    (f"tcp-{mode}-{i+1}-{carrier}", ["--tunnel-transport", carrier, *expected_tail])
                    for carrier in order
                ])

    def test_congestion_pairs_change_only_the_controller(self):
        for mode, trials in plan("h3"):
            self.assertIn(mode, ("delay", "loss"))
            for pair in zip(trials[::2], trials[1::2], strict=True):
                args = sorted((args for _, args in pair), key=len)
                self.assertEqual(args[1], [*args[0][:2], "--masque-congestion", "bbr", *args[0][2:]])

    def test_balanced_order_and_loss_pairs(self):
        groups = plan("loss")
        self.assertEqual([mode for mode, _ in groups], ["delay", "loss", "loss", "delay", "delay", "loss"])
        for i in (0, 2, 4):
            self.assertEqual([args for _, args in groups[i][1]], [args for _, args in groups[i+1][1]])
        for suite in ("post", "access"):
            trials = plan(suite)[0][1]
            for offset in range(0, len(trials) // 3, 3):
                for pos in range(3):
                    firsts = [trials[offset + pos + j * len(trials) // 3][1][1] for j in range(3)]
                    self.assertCountEqual(firsts, TRANSPORTS)

    def test_concurrency_changes_only_the_width_and_balances_every_order(self):
        (mode, trials), = plan("concurrency")
        self.assertEqual(mode, "delay")
        reference = plan("post")[0][1][0][1]
        orders = {width: [] for width in ("24", "64", "128", "240")}
        positions = {width: set() for width in orders}
        for start in range(0, len(trials), 3):
            carriers = []
            width = None
            for _, args in trials[start:start + 3]:
                current = args[args.index("--steps") + 1]
                if width is None:
                    width = current
                self.assertEqual(current, width)
                expected = reference.copy()
                expected[1] = args[1]
                expected[expected.index("--steps") + 1] = width
                self.assertEqual(args, expected)
                carriers.append(args[1])
            orders[width].append(carriers)
            positions[width].add(start // 3 % 4)
        for width, rounds in orders.items():
            self.assertEqual(len(rounds), 3)
            self.assertEqual(len(positions[width]), 3)
            for column in zip(*rounds, strict=True):
                self.assertCountEqual(column, TRANSPORTS)

    def test_offline_plan_never_contacts_docker(self):
        output = io.StringIO()
        with patch.object(subprocess, "Popen") as launch, redirect_stdout(output):
            self.assertEqual(packets.main(["loss", "--plan"]), 0)
        launch.assert_not_called()
        self.assertEqual(len(output.getvalue().splitlines()), 36)


class PacketIsolation(unittest.TestCase):
    def test_network_flags_and_fixed_setup(self):
        for suite in SUITES:
            for batch, (mode, _) in enumerate(plan(suite)):
                cmd = packets.command("image", suite, batch)
                for flag, value in (("--network", "none"), ("--security-opt", "no-new-privileges"),
                                    ("--cap-drop", "ALL"), ("--pids-limit", "1024")):
                    self.assertEqual(cmd[cmd.index(flag)+1], value)
                self.assertTrue({"--read-only", "--rm", "--pull=never"} <= set(cmd))
                self.assertFalse({"--privileged", "--volume", "-v", "--mount", "-p", "--publish"} & set(cmd))
                self.assertEqual([cmd[i+1] for i, k in enumerate(cmd) if k == "--cap-add"],
                                 ["SETUID", "SETGID", "NET_ADMIN"])
                ports = "26318 26319" if mode == "far" else "26318"
                self.assertEqual(cmd[-5:], [ports, mode, suite, str(batch), "65536"])
                self.assertEqual(packets.command("image", suite, batch, 1500), [*cmd[:-1], "1500"])
                sysctls = [cmd[i+1] for i, key in enumerate(cmd[:-1]) if key == "--sysctl"]
                tcp_sysctls = dict(item.split("=", 1) for item in sysctls
                                   if item.startswith("net.ipv4.tcp_"))
                self.assertEqual(tcp_sysctls, TCP_LIMITS.get("wide" if mode == "far" else mode, {}))
        self.assertLess(packets.SETUP.index("exec setpriv"), packets.SETUP.index("tar xf -"))
        subprocess.run(["sh", "-n"], input=packets.SETUP, text=True, check=True)

    def test_sources_are_fixed_regular_files_without_local_state(self):
        stream = io.BytesIO()
        digests = packets.inputs(stream)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            self.assertEqual(archive.getnames(), list(SOURCES))
            self.assertEqual(sorted(digests), sorted(SOURCES))
            for member in archive:
                self.assertTrue(member.isfile())
                self.assertTrue(member.name.startswith(("scripts/", "examples/", "deploy/aws/")))
                self.assertNotIn("..", member.name.split("/"))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            path = root / SOURCES[0]
            path.parent.mkdir()
            path.symlink_to(Path(__file__).resolve())
            with self.assertRaises(RuntimeError):
                packets.inputs(io.BytesIO(), root)

    def test_pins_a_local_fixture_image(self):
        item = {"Id": "sha256:" + "d" * 64, "Config": {"Labels": {}}}
        with patch.object(subprocess, "check_output") as inspect:
            inspect.return_value = json.dumps([item])
            with self.assertRaises(RuntimeError):
                packets.image_id("unrelated")
            item["Config"]["Labels"]["dev.agentuplink.fixture"] = "packet-test"
            inspect.return_value = json.dumps([item])
            self.assertEqual(packets.image_id("local"), item["Id"])

    def test_namespace_checks_precede_socket_probes(self):
        with patch.object(probe.sys, "platform", "linux"), patch.object(probe.os, "geteuid", return_value=65534, create=True), \
                patch.object(Path, "read_text", return_value="CapEff: 0\nNoNewPrivs: 1"), \
                patch.object(probe, "query") as query, patch.object(probe, "echo_samples") as echo:
            links = [{"ifname": name} for name in probe.LINKS]
            query.return_value = links + [{"ifname": "eth0"}]
            with self.assertRaisesRegex(RuntimeError, "interface"):
                probe.calibrate("delay")
            query.side_effect = [links, [{"dst": "default", "dev": "lo"}]]
            with self.assertRaisesRegex(RuntimeError, "route"):
                probe.calibrate("delay")
            echo.assert_not_called()

    def test_only_inert_kernel_fallback_interfaces_can_accompany_loopback(self):
        links = [{"ifname": name} for name in probe.LINKS]
        fallback = [dict(ifname=name, flags=["NOARP"], operstate="DOWN", addr_info=[])
                    for name in probe.FALLBACK_TUNNELS]
        with patch.object(probe.sys, "platform", "linux"), \
                patch.object(probe.os, "geteuid", return_value=65534, create=True), \
                patch.object(Path, "read_text", return_value="CapEff: 0\nNoNewPrivs: 1"), \
                patch.object(probe, "query") as query:
            query.side_effect = [links + fallback, [], []]
            probe.check_namespace("delay")
            for bad in (dict(flags=["UP"]), dict(operstate="UP"), dict(addr_info=[{}]), dict(ifname="eth0")):
                query.side_effect = [links + [dict(fallback[0], **bad)]]
                with self.assertRaisesRegex(RuntimeError, "interface"):
                    probe.check_namespace("delay")

    def test_rejects_an_unexpected_queue_before_counting_packets(self):
        base = {"limit": 16384, "delay": {"delay": .1}}
        probe.check_queue(base, "delay", "")
        probe.check_queue(dict(base, **{"loss-random": {"loss": .001}}), "loss", "")
        for direction, rate in (("toRelay", 2_500_000), ("toExit", 12_500_000)):
            probe.check_queue(dict(base, rate={"rate": rate}), "access", direction)
        for mode, direction, row in (
            ("delay", "", {}),
            ("delay", "", dict(base, limit=1000)),
            ("wide", "", dict(base, delay={"delay": .2})),
            ("delay", "", dict(base, delay={"delay": .1, "jitter": .01})),
            ("delay", "", dict(base, **{"loss-random": {"loss": .001}})),
            ("loss", "", base),
            ("access", "toRelay", base),
            ("access", "toExit", dict(base, rate={"rate": 2_500_000})),
            ("wide", "", dict(base, rate={"rate": 12_500_000})),
        ):
            with self.subTest(mode=mode, row=row), self.assertRaises(RuntimeError):
                probe.check_queue(row, mode, direction)

    def test_calibrates_rate_only_on_access_link_and_checks_wide_buffers(self):
        with patch.object(probe, "check_namespace"), patch.object(probe, "echo_samples", return_value=[]), \
                patch.object(probe.time, "sleep"), patch.object(probe, "measure_rate") as rate, \
                patch.object(probe, "tcp_settings", return_value={"tcp_wmem": [4096], "tcp_rmem": [4096]}) as read:
            with self.assertRaisesRegex(RuntimeError, "ceilings"):
                probe.calibrate("wide")
            for mode in ("wide", "base", "send", "receive"):
                read.return_value = {name: list(values) for name, values in probe.TCP_LIMITS[mode].items()}
                probe.calibrate(mode)
            for mode in ("delay", "loss"):
                read.return_value = {"tcp_wmem": [4096], "tcp_rmem": [4096]}
                probe.calibrate(mode)
            rate.assert_not_called()
            rate.side_effect = [19.9, 99.8]
            observed = probe.calibrate("access")
            self.assertEqual((observed["toRelayMbitSec"], observed["toExitMbitSec"]), (19.9, 99.8))

    def test_clock_jump_remains_signed_and_bounded(self):
        history = []
        with patch.object(probe.time, "monotonic_ns", side_effect=[1, 1, 8_000_001, 8_000_001]), \
                patch.object(probe.time, "time_ns", side_effect=[50_000_000, 12_000_000]), \
                patch.object(probe.threading.Event, "is_set", side_effect=[False, False, True]), \
                patch.object(probe.threading.Event, "wait"):
            probe.observe_clock(history, probe.threading.Event(), 0)
        self.assertEqual(history, [dict(atMs=8, elapsedUs=8000, wallStepUs=-46000, backward=True)])



class TcpObservations(unittest.TestCase):
    @staticmethod
    def rows(tick, port=31001):
        socket = "127.0.0.1:26318"
        other = f"127.0.0.1:{port}"
        stats = (f" bytes_acked:{tick * 1000} busy:{tick * 700}ms"
                 f" rwnd_limited:{tick * 25}ms(3.6%) sndbuf_limited:{tick * 400}ms(57.1%)"
                 f" retrans:0/{tick} notsent:{100 * tick} mss:64000 cwnd:20 snd_wnd:5242880")
        return (f"ESTAB 0 42 {socket} {other} cubic {stats}\n"
                f"0 32 {other} {socket} cubic {stats}\n").encode()

    def test_fixed_local_filter_and_no_raw_identifiers(self):
        with patch.object(subprocess, "check_output", return_value=self.rows(1)) as run:
            _, _, rows = tcp.read_sample()
        self.assertEqual(set(rows), {(31001, "toRelay"), (31001, "toExit")})
        self.assertEqual(run.call_args.args[0][-5:],
                         ["src", "127.0.0.1:26318", "or", "dst", "127.0.0.1:26318"])
        self.assertEqual(run.call_args.kwargs["timeout"], 3)
        self.assertIs(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertNotIn("shell", run.call_args.kwargs)

    def test_largest_bidirectional_data_flow_excludes_setup_and_teardown(self):
        times = [(i * 10**9, i * 10**9 + 5, tcp.snapshot(self.rows(i) + self.rows(0, 31002)))
                 for i in range(5)]
        result, _ = tcp.reduce_samples(times, 1, 4 * 10**9)
        self.assertEqual(result["samples"], 3)
        for direction in ("toRelay", "toExit"):
            self.assertEqual(result[direction], {
                "ackedBytes": 2000, "busyMs": 1400, "receiveLimitedMs": 50,
                "sendLimitedMs": 800, "retransmits": 2, "peakUnsentBytes": 300,
                "medianCongestionBytes": 1280000, "medianSendWindowBytes": 5242880})
        self.assertNotIn("31001", repr(result))
        self.assertNotIn("127.0.0.1", repr(result))
        flat = packets.tcp_summary("tcp-delay-1-websocket", {"tcpInfo": result})
        self.assertEqual(flat["toRelaySendLimitedMs"], 800)
        self.assertEqual(flat["toExitReceiveLimitedMs"], 50)
        missing = packets.tcp_summary("tcp-delay-1-websocket", {})
        self.assertEqual(set(flat), set(missing))
        row = dict(mode="delay", profile="medium", concurrent=240, transport="websocket",
                   complete=True, status="fail", verified=1, attempted=2, unknownPosts=0)
        view = packets.comparison([{**row, **flat}, {**row, **missing}, {**row, **flat, "complete": False}])
        self.assertIn("Relay | 1/3 | 1.40 | 3.6% | 57.1%", view)
        self.assertIn("Exit | 1/3 | 1.40 | 3.6% | 57.1%", view)
        self.assertIn("3 / 6", view)
        self.assertIn("Relay | 0/1 | — | — | —", packets.comparison([{**row, **missing}]))
        with self.assertRaises(RuntimeError):
            packets.tcp_summary("post-1-websocket", {"tcpInfo": result})

    def test_progress_has_redacted_directional_timed_and_drain_samples(self):
        samples = [(i * 10**9, i * 10**9 + 5, tcp.snapshot(self.rows(i)))
                   for i in range(1, 7)]
        info, progress = tcp.reduce_samples(samples, 10**9, 3 * 10**9 + 5, drain_end_ns=7 * 10**9)
        self.assertEqual(info, tcp.reduce_samples(samples, 10**9, 3 * 10**9 + 5)[0])
        timed = progress["timed"]
        drain = progress["drain"]
        self.assertEqual([row["offsetMs"] for row in timed], [0, 1000, 2000])
        self.assertEqual(timed[-1]["toExit"]["ackedBytes"], 2000)
        self.assertEqual(timed[-1]["toExit"]["busyMs"], 1400)
        self.assertEqual(timed[-1]["toExit"]["sendQBytes"], 42)
        self.assertEqual(timed[-1]["toExit"]["peerRecvQBytes"], 0)
        self.assertNotIn("drainStop", progress)
        self.assertEqual([row["offsetMs"] for row in drain], [3000, 4000, 5000])
        self.assertEqual(drain[-1]["toRelay"]["ackedBytes"], 5000)
        self.assertEqual(drain[-1]["toRelay"]["notsentBytes"], 600)
        self.assertEqual(drain[-1]["toRelay"]["sendWindowBytes"], 5242880)
        self.assertNotIn("31001", repr(progress))
        self.assertNotIn("127.0.0.1", repr(progress))

    def test_progress_stops_drain_at_socket_change_or_counter_regression(self):
        changed = [(i * 10**9, i * 10**9 + 5,
                    tcp.snapshot(self.rows(i) if i < 5 else self.rows(i) + self.rows(0, 31002)))
                   for i in range(1, 7)]
        _, progress = tcp.reduce_samples(changed, 10**9, 3 * 10**9 + 5, drain_end_ns=7 * 10**9)
        self.assertEqual(len(progress["drain"]), 1)
        self.assertEqual(progress["drainStop"], "socket_change")
        self.assertNotIn("31002", repr(progress))

        regression = [(i * 10**9, i * 10**9 + 5,
                       tcp.snapshot(self.rows(i if i < 4 else 2)))
                      for i in range(1, 6)]
        _, progress = tcp.reduce_samples(regression, 10**9, 3 * 10**9 + 5, drain_end_ns=6 * 10**9)
        self.assertEqual(progress["drain"], [])
        self.assertEqual(progress["drainStop"], "counter_regression")

    def test_progress_reports_missing_drain_and_rejects_missing_timed_samples(self):
        samples = [(i * 10**9, i * 10**9 + 5, tcp.snapshot(self.rows(i)))
                   for i in range(1, 4)]
        _, progress = tcp.reduce_samples(samples, 10**9, 3 * 10**9 + 5, drain_end_ns=6 * 10**9)
        self.assertEqual(progress["drain"], [])
        self.assertEqual(progress["drainStop"], "no_sample")
        with self.assertRaisesRegex(RuntimeError, "Too few TCP samples"):
            tcp.reduce_samples(samples[:2], 1 * 10**9, 3 * 10**9 + 5)

    def test_trace_alignment_crossing_missing_window_and_bounds(self):
        def sample(i, start, end):
            raw = self.rows(i).replace(b" snd_wnd:5242880", b"").replace(b"0 32 ", b"100 32 ")
            return start * 10**6, end * 10**6, tcp.snapshot(raw)

        samples = [sample(i, i * 1000, i * 1000 + 5) for i in range(5)]
        info, result = tcp.reduce_samples(samples, 250 * 10**6, 4002 * 10**6,
                                          origin_ns=0, drain_end_ns=6000 * 10**6)
        self.assertEqual(info["samples"], 3)
        self.assertEqual(result["timed"][0]["offsetMs"], 1000)
        self.assertEqual(result["drainStop"], "no_sample")
        self.assertIsNone(result["timed"][0]["toExit"]["sendWindowBytes"])
        self.assertEqual(result["timed"][0]["toExit"]["peerRecvQBytes"], 100)
        samples += [sample(5, 5000, 5003), sample(6, 5002, 5006)]
        _, result = tcp.reduce_samples(samples, 250 * 10**6, 4002 * 10**6,
                                       origin_ns=0, drain_end_ns=6000 * 10**6)
        self.assertEqual(result["drainStop"], "nonsequential")
        self.assertEqual([s["offsetMs"] for s in result["drain"]], [5000])
        self.assertEqual(result["drain"][0]["toExit"]["ackedBytes"], 4000)
        with self.assertRaisesRegex(RuntimeError, "Too many TCP samples"):
            tcp.reduce_samples(samples * 32, 0, 10**9)
        with self.assertRaisesRegex(RuntimeError, "boundaries"):
            tcp.reduce_samples(samples, 0, 10**9, drain_end_ns=0)

    def test_no_counter_reversal_socket_change_tie_or_missing_direction(self):
        frames = [self.rows(1), self.rows(2), self.rows(3)]
        for samples in (frames[:2], frames[::-1], [*frames[:2], self.rows(3, 31003)],
                        [frame + self.rows(i + 1, 31002) for i, frame in enumerate(frames)],
                        [frame.splitlines()[0] for frame in frames]):
            with self.assertRaises(RuntimeError):
                tcp.reduce_samples([(i, i, tcp.snapshot(v)) for i,v in enumerate(samples)], 0, 5)

    def test_strict_parser_rejects_unrelated_or_malformed_observations(self):
        sample = self.rows(1)
        for data in (sample + sample, b"bad private row", sample.replace(b"127.0.0.1", b"192.0.2.1"),
                     sample.replace(b"mss:64000", b"mss:private"),
                     sample.replace(b"25ms", b"25bytes"), b"\xff", b"z" * (tcp.MAX_OUTPUT + 1)):
            with self.assertRaises((ValueError, RuntimeError)) as error:
                tcp.snapshot(data)
            self.assertNotIn("private", str(error.exception))

    def test_rejects_nonsequential_samples_or_opposite_direction_winners(self):
        views = [(i, i, tcp.snapshot(self.rows(i))) for i in range(3)]
        with self.assertRaisesRegex(RuntimeError, "sequential"):
            tcp.reduce_samples([views[0], (1, 2, views[1][2]), views[2]], 0, 5)
        shifted = []
        for i, _, fields in views:
            fields.update(tcp.snapshot(self.rows(i, 31002)))
            fields[31001, "toExit"]["bytes_acked"] = 0
            fields[31002, "toRelay"]["bytes_acked"] = 0
            shifted.append((i, i, fields))
        with self.assertRaisesRegex(RuntimeError, "Ambiguous"):
            tcp.reduce_samples(shifted, 0, 5)

    def test_missing_optional_send_window_and_invalid_counts(self):
        views = [(i, i, tcp.snapshot(self.rows(i).replace(b"snd_wnd:5242880", b""))) for i in range(3)]
        info, _ = tcp.reduce_samples(views, 0, 5)
        info["spanMs"] = 2000
        tag = "tcp-wide-2-masque-h2"
        self.assertEqual(packets.tcp_summary(tag, {"tcpInfo": info})["toExitMedianSendWindowBytes"], "")
        for key, value in (("busyMs", 0), ("receiveLimitedMs", False), ("retransmits", 1.2),
                           ("ackedBytes", -1), ("medianCongestionBytes", float("inf"))):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                packets.tcp_summary(tag, {"tcpInfo": dict(info, toRelay={**info["toRelay"], key: value})})

    def test_profile_changes_only_the_tcp_settings_and_order(self):
        legacy_reference = dict(plan("post")[0][1])
        legacy = plan("tcp")
        self.assertEqual([mode for mode, _ in legacy], ["delay", "wide", "wide", "delay", "delay", "wide"])
        for mode, batch in legacy:
            for label, args in batch:
                self.assertTrue(label.startswith(f"tcp-{mode}-"))
                self.assertEqual(args, legacy_reference["post-1-" + args[1]])



class PacketResults(unittest.TestCase):
    def setUp(self):
        self.mode, self.trials = plan("smoke")[0]
        self.tag, self.args = self.trials[0]
        self.row = dict(profile="small", concurrency=8, ok=18, attempted=18, failed=0,
                        unknownPosts=0, latencyMs={"p99": 208}, elapsedMs=3000, failures=[],
                        intervals=[dict(second=0, ok=18, exits=dict(a=18), failed=0)],
                        processes={"relay": dict(cpuMs=36, peakSampledRssKiB=4096),
                                   "exitA": dict(cpuMs=18, peakSampledRssKiB=2048)},
                        rotations={"a": 2, "b": 0}, recoveries={"a": 1, "b": 0})
        self.report = dict(target="local", connection="h2", selector="a", testDevicePort=26318, tunnelRttMs=0,
                           tunnelTransport="websocket", status="pass", steps=[self.row],
                           plan=[dict(profile="small", concurrency=8, seconds=3, warmup=4, rate=100)],
                           requireRotation=False, generatorWorkers=1, pathTiming=True, httpOpenProfile="small-256",
                           httpOpenReservations=True, httpWindowLargePool=True, httpWindowKiB=1024,
                           packetDelay=dict(mode=self.mode, sourceSha256={}, oneWayMs=100, clockChecks=[],
                               counters={"drops": 0, "TcpRetransSegs": 1, "UdpInErrors": 0}))

    def consume(self, raw, table, trailing=b""):
        stream = io.BytesIO(json.dumps([self.tag, self.report]).encode() + b"\n" + trailing)
        with redirect_stdout(io.StringIO()):
            return packets.consume(stream, self.trials[:1], self.mode, {}, "image", raw, table)

    def tcp_fixture(self, mode, transport="websocket", defaults=None):
        args = ["--tunnel-transport", transport, *SMALL, "--profiles", "medium",
                "--steps", "240", "--seconds", "30", "--warmup", "64",
                "--generator-workers", "4", "--rate", "1100",
                "--min-early-percent", "99", "--min-exit-rps", "1000"]
        report = deepcopy(self.report)
        row = deepcopy(self.row)
        row.update(profile="medium", concurrency=240, generatorWorkers=4, elapsedMs=30_000)
        report.update(tunnelTransport=transport, generatorWorkers=4, minEarlyPercent=99, minExitRps=1000,
                      plan=[dict(profile="medium", concurrency=240, seconds=30, warmup=64,
                                 rate=1100)], steps=[row])
        delay = deepcopy(report["packetDelay"])
        delay["mode"] = mode
        delay["tcpInfo"] = deepcopy(TCP_INFO)
        delay["tcpDefaults"] = deepcopy(defaults if defaults is not None else TCP_DEFAULTS_BY_MODE[mode])
        report["packetDelay"] = delay
        return f"tcp-{mode}-1-{transport}", args, report

    def test_tcp_triples_are_full_and_mode_specific_in_host_summary(self):
        for mode in TCP_DEFAULTS_BY_MODE:
            with self.subTest(mode=mode):
                tag, args, report = self.tcp_fixture(mode)
                result = packets.summary(tag, args, mode, report, {})
                self.assertEqual(result["tcpSamples"], 3)

        invalid = [
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_wmem=[4097, 16384, 4194304]),
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_rmem=[4096, 131073, 6291456]),
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_wmem=[4096, 16384, 67108864]),
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_rmem=[4096, 131072, 67108864]),
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_wmem=[4096, 16384, 4194304.0]),
            dict(TCP_DEFAULTS_BY_MODE["base"], tcp_rmem=[4096, 131072, 6291456, 0]),
            {"tcp_wmem": [4096, 16384, 4194304]}, {},
        ]
        for defaults in invalid:
            with self.subTest(defaults=defaults):
                tag, args, report = self.tcp_fixture("base", defaults=defaults)
                with self.assertRaises(RuntimeError):
                    packets.summary(tag, args, "base", report, {})

    def test_uninstrumented_delay_does_not_require_tcp_defaults(self):
        result = packets.summary(self.tag, self.args, self.mode, self.report, {})
        self.assertNotIn("tcpSamples", result)

    def test_accepted_requests_do_not_prove_origin_responses_finished(self):
        row = dict(originReceipts={"a": 4, "b": 1})
        legacy = packets.origin_summary(row)
        self.assertEqual(legacy["originReceipts"], 5)
        self.assertEqual(legacy["originFinished"], "")
        a = dict(heads=3, finished=2, closedBeforeHead=1, closedAfterHead=1)
        b = dict(heads=1, finished=1, closedBeforeHead=0, closedAfterHead=0)
        row.update(originResponses={"a": a, "b": b}, originClientErrors={"a": 1, "b": 0},
                   originDroppedConnections={"a": 2, "b": 1})
        self.assertEqual(packets.origin_summary(row), dict(
            originReceipts=5, originHeads=4, originFinished=3, originClosedBeforeHead=1, originClosedAfterHead=1,
            originClientErrors=1, originDroppedConnections=3))
        for values in (dict(a, heads=4), dict(a, finished=3), dict(a, finished=True), dict(a, extra="invalid"), {}):
            with self.subTest(values=values):
                result = packets.origin_summary(dict(row, originResponses={"a": values, "b": b}))
                self.assertEqual((result["originReceipts"], result["originFinished"]), (5, ""))
                self.assertNotIn("invalid", str(result))

    def test_missing_tcp_measurement_retains_the_call_results_and_fails(self):
        self.tag, self.args, self.report = self.tcp_fixture("base")
        self.mode = "base"
        self.trials = [(self.tag, self.args)]
        self.report["packetDelay"]["tcpInfo"] = None
        raw, table = io.StringIO(), io.StringIO()
        with patch("sys.stderr", new=io.StringIO()) as log:
            self.assertEqual(self.consume(raw, table), 1)
            self.assertIn("TCP profile unavailable", log.getvalue())
        result, = csv.DictReader(io.StringIO(table.getvalue()))
        self.assertEqual((result["status"], result["verified"], result["tcpSamples"]), ("pass", "18", ""))

    def test_status_and_incomplete_rates(self):
        raw, table = io.StringIO(), io.StringIO()
        self.assertEqual(self.consume(raw, table), 0)
        self.report["status"] = "fail"
        self.row.update(failures=["INCOMPLETE_RUN"], elapsedMs=200)
        self.assertEqual(self.consume(raw, table), 1)
        self.assertEqual(len(raw.getvalue().splitlines()), 2)
        first, second = csv.DictReader(io.StringIO(table.getvalue()))
        self.assertEqual((first["verifiedRps"], first["p99Ms"]), ("6.0", "208"))
        self.assertEqual((first["relayCpuUsPerVerified"], first["exitCpuUsPerVerified"],
                          first["relayPeakRssKiB"], first["exitPeakRssKiB"]),
                         ("2000.0", "1000.0", "4096", "2048"))
        self.assertEqual((second["verifiedRps"], second["p99Ms"]), ("", ""))
        self.assertEqual((second["relayCpuUsPerVerified"], second["exitCpuUsPerVerified"],
                          second["relayPeakRssKiB"], second["exitPeakRssKiB"]), ("", "", "", ""))

    def test_empty_and_partial_aggregates_never_invent_process_or_failure_data(self):
        empty = dict(self.row, processes={})
        result = packets.summary(self.tag, self.args, self.mode,
                                 dict(self.report, steps=[empty]), {})
        self.assertEqual((result["relayCpuUsPerVerified"], result["exitCpuUsPerVerified"],
                          result["relayPeakRssKiB"], result["exitPeakRssKiB"]), ("", "", "", ""))

        partial = dict(self.row, processes={"relay": dict(cpuMs=9)}, failures=["untrusted"])
        result = packets.summary(self.tag, self.args, self.mode,
                                 dict(self.report, status="fail", steps=[partial]), {})
        self.assertEqual((result["relayCpuUsPerVerified"], result["exitCpuUsPerVerified"],
                          result["relayPeakRssKiB"], result["exitPeakRssKiB"]), (500.0, "", "", ""))
        self.assertEqual(result["failed"], 0)
        self.assertNotIn("untrusted", str(result))
        self.assertEqual((result["rotationsA"], result["recoveriesA"]), (2, 1))

    def test_zero_validated_reports_zero_rate_but_no_latency_or_per_reply_cost(self):
        zero = dict(self.row, ok=0, attempted=1, failed=1,
                    intervals=[dict(second=0, ok=0, exits=dict(a=0), failed=1)])
        result = packets.summary(self.tag, self.args, self.mode,
                                 dict(self.report, status="fail", steps=[zero]), {})
        self.assertEqual((result["verifiedRps"], result["p99Ms"], result["relayCpuUsPerVerified"],
                          result["exitCpuUsPerVerified"]), (0.0, "", "", ""))
        self.assertEqual((result["relayPeakRssKiB"], result["exitPeakRssKiB"]), (4096, 2048))

    def test_rejects_double_delay_inconsistent_counts_and_extra_output(self):
        with self.assertRaises(RuntimeError):
            self.consume(io.StringIO(), io.StringIO(), b"extra")
        for field, value in (("target", "aws"), ("tunnelRttMs", 200), ("testDevicePort", 443), ("redisProbe", True),
                             ("minExitRps", 1000), ("httpOpenProfile", None), ("httpWindowKiB", 512),
                             ("httpOpenReservations", False), ("httpWindowLargePool", False), ("minEarlyPercent", 99),
                             ("tunnelDelay", {}), ("fleet", {}), ("requireRotation", True), ("generatorWorkers", 2)):
            with patch.dict(self.report, {field: value}), self.assertRaises(RuntimeError):
                self.consume(io.StringIO(), io.StringIO())
        for field, value in (("warmup", 0), ("rate", 200)):
            with patch.dict(self.report["plan"][0], {field: value}), self.assertRaises(RuntimeError):
                self.consume(io.StringIO(), io.StringIO())
        for field, value in (("attempted", 11), ("elapsedMs", 500), ("failures", ["REQUEST_ERRORS"]),
                             ("redisProbe", {}), ("redisProbeFailure", "coverage"), ("generatorWorkers", 4)):
            with patch.dict(self.row, {field: value}), self.assertRaises(RuntimeError):
                self.consume(io.StringIO(), io.StringIO())

    def test_capacity_counters_require_real_counts_and_separate_waits_from_refusals(self):
        def collect():
            result = packets.summary(self.tag, self.args, self.mode, self.report, {})
            return result["streamLimits"], result["journalWaits"]

        self.assertEqual(collect(), (None, None))
        self.row.update(errors={}, metrics={"httpReclamation": {"waits": 7}})
        self.assertEqual(collect(), (0, 7))
        self.report["status"] = "fail"
        self.row.update(errors={"STREAM_LIMIT": 2}, attempted=20, failed=2)
        self.row["intervals"][0]["failed"] = 2
        self.assertEqual(collect(), (2, 7))
        self.row.update(errors={"STREAM_LIMIT": "private"}, metrics={"httpReclamation": {"waits": True}})
        self.assertEqual(collect(), (None, None))

    def test_missing_second_is_zero_and_drain_is_excluded(self):
        def bucket(i, n):
            return dict(second=i, ok=n, exits=dict(a=n), failed=0)

        self.row.update(ok=2300, intervals=[bucket(0, 300), bucket(2, 1000), bucket(3, 1000)])
        self.assertEqual(packets.per_second({"seconds": 3}, self.row),
                         dict(seconds=3, secondsAt1000=1, zeroSeconds=1, minimum=0))
        self.row["intervals"].append(bucket(3, 0))
        with self.assertRaises(RuntimeError):
            packets.per_second({"seconds": 3}, self.row)

    def test_comparison_keeps_every_attempt_and_separates_link_and_concurrency(self):
        base = packets.summary(self.tag, self.args, self.mode, self.report, {})
        sample = dict(base, relayCpuUsPerVerified=201, exitCpuUsPerVerified=302)
        missed = dict(sample, status="fail", verified=17, verifiedRps=5.667, unknownPosts=1)
        early = dict(sample, status="fail", verified=10, complete=False, unknownPosts=2)
        rows = [sample, missed, dict(sample, verifiedRps=8), dict(sample, concurrent=48),
                dict(early, mode="loss"), dict(sample, mode="loss"), dict(sample, transport="masque-h2")]
        lines = [l for l in packets.comparison(rows).splitlines() if l.startswith(("| 200 ms", "| 0.1%"))]
        self.assertEqual(len(lines), 4)
        self.assertIn("WebSocket | 2/3 | 3/3 | 53 / 54 | 1 | 6.000 | 208.000 | 201.000 | 302.000", lines[0])
        self.assertIn("48 | WebSocket | 1/1", lines[1])
        self.assertIn("1/2 | 1/2 | 28 / 36 | 2 | — | — | — | —", lines[2])
        self.assertIn("MASQUE HTTP/2 | 1/1", lines[3])


if __name__ == "__main__":
    unittest.main()
