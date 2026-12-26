#!/usr/bin/env python3
"""Offline checks of the slow-start trials and their report. No Docker or network setup."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from importlib.util import module_from_spec, spec_from_file_location


def module(name):
    spec = spec_from_file_location(name, Path(__file__).with_name(name + ".py"))
    target = module_from_spec(spec)
    spec.loader.exec_module(target)
    return target


packets = module("http-load-packets")
load = module("http-load")
import http_load_slow_start as host  # noqa: E402
import http_load_slow_start_plan as plan  # noqa: E402
import http_load_slow_start_run as run  # noqa: E402

SECOND = 10**9


class Plans(unittest.TestCase):
    def test_same_seed_gives_the_same_order_and_every_block_is_complete(self):
        for stage, spec in plan.STAGES.items():
            listed = plan.trials(stage, 7)
            self.assertEqual(listed, plan.trials(stage, 7))
            self.assertEqual(len(listed), spec.blocks * len(spec.cases) * len(spec.arms))
            self.assertEqual(len({t["tag"] for t in listed}), len(listed))
            size = len(spec.cases) * len(spec.arms)
            for block in range(spec.blocks):
                part = listed[block * size:(block + 1) * size]
                self.assertEqual({(t["link"], t["transport"], t["arm"]) for t in part},
                                 {(*case, arm) for case in spec.cases for arm in spec.arms})
                for one, two in zip(part[::2], part[1::2]) if len(spec.arms) == 2 else ():
                    # The two arms of a case are neighbours and share the delay changes.
                    self.assertEqual({**one, "tag": "", "arm": ""}, {**two, "tag": "", "arm": ""})
        self.assertNotEqual(plan.trials("main", 1), plan.trials("main", 2))
        first = {arm: sum(t["arm"] == arm for t in plan.trials("main", 1)[::2]) for arm in plan.ARMS}
        self.assertTrue(all(15 <= n <= 45 for n in first.values()), first)

    def test_stage_sizes_follow_the_plan(self):
        self.assertEqual({name: stage.blocks for name, stage in plan.STAGES.items()},
                         {"smoke": 1, "main": 60, "main-h2": 60, "confirm": 150, "harm": 20})
        self.assertEqual(len(plan.trials("harm", 1, links=["1g-deep"])), 40)
        for bad in (dict(blocks=0), dict(links=["unknown"]), dict(links=["clean-200", "unknown"])):
            with self.assertRaises(ValueError):
                plan.trials("harm", 1, **bad)

    def test_arms_differ_in_one_value_and_pass_the_real_parser(self):
        for case in {(t["link"], t["transport"]): t for s in plan.STAGES for t in plan.trials(s, 1, 1)}.values():
            old, new = (plan.load_args(dict(case, arm=arm)) for arm in plan.ARMS)
            self.assertEqual([(a, b) for a, b in zip(old, new, strict=True) if a != b], [("system", "until-loss")])
            caller = ["--caller-port", "26319"] if case["link"] == plan.FAR else []
            args = load.parse_command(["local", "--device-port", "26318", *caller, "--connection", "h2",
                                       "--selector", "a", "--path-timing", *new])
            stage, = load.plan(args)
            self.assertEqual((args.tcp_slow_start, args.run_through_errors), ("until-loss", True))
            self.assertEqual(stage["seconds"], case["seconds"])

    def test_cold_load_matches_the_far_cold_suite(self):
        far = packets.plan("far-cold")[0][1][0][1]
        trial = plan.trials("main", 1, 1)[0]
        args = plan.load_args(trial)
        for name in ("--profiles", "--steps", "--seconds", "--warmup", "--generator-workers", "--rate",
                     "--http-open-profile"):
            self.assertEqual(args[args.index(name) + 1], far[far.index(name) + 1], name)

    def test_queue_sizes(self):
        self.assertEqual({name: (link.queue_bytes, link.burst_bytes) for name, link in plan.LINKS.items() if link.mbit},
                         {"100m-shallow": (250_000, 15_000), "100m-deep": (2_500_000, 15_000),
                          "1g-shallow": (2_500_000, 125_000), "1g-deep": (25_000_000, 125_000),
                          "compete": (2_500_000, 15_000)})


class Settings(unittest.TestCase):
    def test_both_ends_get_the_same_explicit_value(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "relay").mkdir()
            (root / "relay/relay.toml").write_text('a = 1\n[table]\nb = 2\n')
            exits = [root / "a.toml", root / "b.toml"]
            for path in exits:
                path.write_text('[connection]\ntransport = "websocket"\n')
            layout = SimpleNamespace(root=root, client_a_config=exits[0], client_b_config=exits[1])
            for path in (root / "relay/relay.toml", *exits):
                path.chmod(0o600)
            load.configure_tcp_start(layout, "until-loss")
            self.assertEqual(load.tomllib.loads((root / "relay/relay.toml").read_text())["device_tcp_slow_start"],
                             "until-loss")
            for path in exits:
                self.assertEqual(load.tomllib.loads(path.read_text())["connection"],
                                 {"transport": "websocket", "tcp_slow_start": "until-loss"})

    def test_rejects_the_setting_where_it_cannot_apply(self):
        for args in (["aws", "--tcp-slow-start", "system"], ["aws", "--run-through-errors"],
                     ["local", "--tcp-slow-start", "until-loss", "--tunnel-transport", "masque"],
                     ["local", "--run-through-errors"]):
            with self.subTest(args=args), self.assertRaises(load.LoadError):
                load.plan(load.parse_command(args))

    def test_relay_counters_keep_only_fixed_names(self):
        text = ('tunnel_relay_tcp_start_total{result="reno"} 2\n'
                'tunnel_relay_tcp_start_total{result="lookup_failed"} 1\n'
                'tunnel_relay_tcp_start_handover_total{reason="loss"} 1\n'
                'tunnel_relay_tcp_start_undo_total 4\ntunnel_relay_tcp_start_active 5\n'
                'tunnel_relay_tcp_start_lookup_failed_total 6\ntunnel_relay_other 9\n')
        self.assertEqual(load.parse_tcp_start(text), {"reno": 2, "lookup_failed": 1, "handover_loss": 1, "undos": 4,
                                                      "active": 5, "lookups_failed": 6})
        with self.assertRaises(load.LoadError):
            load.parse_tcp_start(text + text)


class Container(unittest.TestCase):
    def test_shaped_and_far_containers_are_offline_named_and_limited(self):
        for trial in plan.trials("smoke", 1):
            command = host.trial_command(packets.container, "image", trial, 3)
            self.assertEqual(command[command.index("--network") + 1], "none")
            self.assertEqual(command[command.index("--cpus") + 1], "3")
            self.assertRegex(command[command.index("--name") + 1], r"^reno-[A-Za-z0-9_-]+$")
            self.assertIn("net.ipv4.tcp_wmem=4096 16384 67108864", command)
            tail = command[command.index("packet-test") + 1:]
            self.assertEqual(json.loads(tail[3]), trial)
            self.assertEqual((tail[2], tail[4]), ("slow-start", "1500"))
            if trial["link"] == plan.FAR:
                self.assertEqual((tail[:2], len(tail)), (["26318 26319", "far"], 5))
            else:
                self.assertEqual((tail[0], tail[1], len(tail)),
                                 ("26318 26320" if trial["link"] == "compete" else "26318", "link", 11))
                self.assertEqual(tail[10] != "0", trial["link"] == "jitter")

    def test_only_the_shaped_links_change_the_fixed_setup(self):
        setup = packets.SETUP
        self.assertLess(setup.index("place=root\nlimit=16384\n"), setup.index("pair()"))
        self.assertLess(setup.index("\ndelay=100ms\n"), setup.index('case "$2" in'))
        self.assertEqual(setup.count('shape "$6" "$7" "$8" "$9" "${10}" "${11}"'), 1)
        subprocess.run(["sh", "-n"], input=setup, text=True, check=True)

    def test_archive_holds_the_new_scripts_only_when_asked(self):
        stream = io.BytesIO()
        packets.inputs(stream, sources=packets.SOURCES + plan.SLOW_START_SOURCES)
        stream.seek(0)
        with tarfile.open(fileobj=stream) as archive:
            self.assertEqual(archive.getnames()[-4:], list(plan.SLOW_START_SOURCES))
        # The first shapes the link and the second builds the container and judges.
        self.assertTrue({"scripts/http-load-packets.py", "scripts/http_load_slow_start.py"}
                        <= set(plan.SLOW_START_SOURCES))

    def test_a_queue_that_differs_from_the_plan_is_refused(self):
        netem = dict(kind="netem", handle="10:", packets=5, bytes=500, drops=3,
                     options={"limit": 100_000, "delay": {"delay": .1}})
        tbf = dict(kind="tbf", handle="20:", drops=2, options={"rate": 12_500_000})
        link = plan.LINKS["100m-deep"]
        run.check_shape(link, [netem, tbf])
        with patch.object(run, "query", return_value=[netem, tbf]):
            self.assertEqual(run.shape_counters(link)["toExit"],
                             dict(packets=5, bytes=500, queueDrops=2, randomDrops=1))
        for name, queues in (("100m-deep", [netem]), ("clean-200", [netem, tbf]), ("clean-100", [netem]),
                             ("loss-1", [netem]), ("jitter", [netem]), ("1g-deep", [netem, tbf])):
            with self.subTest(link=name), self.assertRaises(RuntimeError):
                run.check_shape(plan.LINKS[name], queues)
        moved = dict(netem, options={"limit": 100_000, "delay": {"delay": .12}, "rate": {"rate": 1_250_000_000}})
        run.check_shape(plan.LINKS["jitter"], [moved])


def socket_line(local, peer, algorithm="cubic", **fields):
    extra = " ".join(f"{name}:{value}" for name, value in fields.items())
    return f"0 0 127.0.0.1:{local} 127.0.0.1:{peer} {algorithm} wscale:11,11 {extra}\n"


class Observations(unittest.TestCase):
    def test_parses_roles_directions_and_infinite_ssthresh(self):
        text = (socket_line(26318, 40000, "reno", rtt="200.5/3", minrtt=200.1, cwnd=10, bytes_acked=5, retrans="0/7")
                + socket_line(40000, 26318, cwnd=10, ssthresh=9, rcv_ssthresh=64000)
                + socket_line(26319, 40001) + socket_line(26320, 40002))
        found = run.parse_sockets(text.encode())
        self.assertEqual(found["device", 40000, "toExit"],
                         dict(algorithm="reno", rtt=200.5, minrtt=200.1, cwnd=10, bytes_acked=5, retrans=7))
        self.assertEqual(found["device", 40000, "toRelay"], dict(algorithm="cubic", cwnd=10, ssthresh=9))
        self.assertEqual({key[0] for key in found}, {"device", "caller", "flow"})
        for bad in (socket_line(1, 2), text + text, socket_line(26318, 26319)):
            with self.assertRaises(RuntimeError):
                run.parse_sockets(bad.encode())

    def samples(self):
        """One data connection that switches back after a loss, one control connection and one other flow."""
        rows = []
        for tick in range(-2, 11):
            limit = None if tick in (1, 2) or tick < 0 else 500 if tick == 0 else 3000
            data = dict(algorithm="reno" if 0 <= tick < 5 else "cubic", cwnd=100 + tick, rtt=210.0, minrtt=200.0,
                        bytes_acked=1000 * (tick + 2), retrans=tick + 2, **({"ssthresh": limit} if limit else {}))
            idle = dict(algorithm="cubic", cwnd=10, rtt=205.0 + tick, bytes_acked=1)
            rows.append((SECOND * tick, {("device", 1, "toExit"): data, ("device", 1, "toRelay"): idle,
                                         ("device", 2, "toExit"): idle, ("device", 2, "toRelay"): idle,
                                         ("caller", 3, "toExit"): dict(algorithm="cubic", ssthresh=36),
                                         ("flow", 4, "toExit"): dict(algorithm="cubic", bytes_acked=125_000 * (tick + 2)),
                                         ("flow", 4, "toRelay"): dict(algorithm="cubic")}))
        return rows

    def test_reduces_the_data_connection_and_the_other_flow(self):
        result = run.reduce_sockets(self.samples(), 0, 10 * SECOND, flow=True)
        data = result["toExit"]
        self.assertEqual(data["algorithms"], [[-2000, "cubic"], [0, "reno"], [5000, "cubic"]])
        # The first low value was taken back. Only the lasting one ended slow start.
        self.assertEqual((data["slowStartEnd"], data["ssthreshTakenBack"]),
                         (dict(ms=3000, ssthresh=3000, cwnd=103), 1))
        self.assertEqual((data["finalAlgorithm"], data["finalSsthresh"], data["retransmits"], data["ackedBytes"]),
                         ("cubic", 3000, 11, 10_000))
        self.assertIsNone(result["toRelay"]["slowStartEnd"])
        self.assertEqual(result["controlRttMs"], dict(median=210.0, max=215.0))
        self.assertEqual(result["caller"], dict(sockets=1, lowestSsthresh=36))
        self.assertEqual(result["flow"], dict(finalAlgorithm="cubic", mbitPerSecond=[1.0] * 10))

    def test_bytes_between_samples(self):
        history = [(0, dict(bytes_acked=0)), (100, dict(bytes_acked=50))]
        self.assertEqual([run.bytes_at(history, at) for at in (0, 40, 100, 200)], [0, 20, 50, 50])
        self.assertEqual(run.bytes_at([], 5), 0)

    def test_kernel_counters(self):
        def text(n):
            return ("Tcp: OutSegs RetransSegs\nTcp: 9 " + str(n) + "\nUdp: RetransSegs\nUdp: 99\n"
                    "TcpExt: TCPHystartDelayDetect TCPHystartDelayCwnd\nTcpExt: " + f"{n} {n * 100}\n")
        samples = [(at, run.parse_kernel(text(at))) for at in (1, 3, 8, 9)]
        delta = run.kernel_delta(samples, 4, 8)
        self.assertEqual((delta["timed"]["TCPHystartDelayDetect"], delta["timed"]["RetransSegs"],
                          delta["sinceStart"]["TCPHystartDelayCwnd"], delta["timed"]["TCPTimeouts"]), (5, 5, 900, 0))
        with self.assertRaises(RuntimeError):
            run.kernel_delta(samples, 0, 8)

    def test_refusals_are_separate_from_other_failures(self):
        step = dict(attempted=10, ok=4, elapsedMs=3100.04, errors=dict(STREAM_LIMIT=3, ADMISSION_LIMIT=1, TIMEOUT=2),
                    intervals=[dict(second=0, ok=1), dict(second=2, ok=2), dict(second=3, ok=1)],
                    latencyMs=dict(p50=1, p99=2), failures=["REQUEST_ERRORS", "free text"], recoveries=dict(a=0, b=0))
        calls = run.summarize_calls(dict(seconds=3), dict(steps=[step]))
        self.assertEqual((calls["refused"], calls["otherFailures"], calls["answeredPerSecond"], calls["failures"]),
                         (4, 2, [1, 0, 2], ["REQUEST_ERRORS"]))


class Failures(unittest.TestCase):
    """What a trial inside the container prints when something goes wrong."""

    STEP = dict(attempted=0, ok=0, elapsedMs=.001, errors={}, intervals=[], latencyMs=dict(p50=None, p99=None),
                failures=["WARMUP", "STREAM_LIMIT", "INCOMPLETE_RUN"], recoveries=dict(a=0))

    def lines(self, *, prepare=lambda _: {}, report=None, code=1, error=None):
        trial = plan.trials("harm", 1, links=["clean-200"])[0]

        def fake(command, **_):
            if error:
                raise error
            if report is not None:
                out = Path(command[command.index("--out") + 1])
                out.mkdir()
                (out / "report.json").write_text(json.dumps(dict(
                    tcpSlowStart=trial["arm"], tunnelTransport=trial["transport"], binarySha256={}, steps=report)))
            return SimpleNamespace(returncode=code)
        output = io.StringIO()
        with patch.object(run, "prepare", side_effect=prepare), patch.object(run, "shape_counters", return_value={}), \
                patch.object(run, "read_sample", side_effect=OSError), patch.object(run.subprocess, "run", fake), \
                redirect_stdout(output), redirect_stderr(io.StringIO()):
            try:
                run.main(json.dumps(trial))
            except RuntimeError:
                pass
        found = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertTrue(all(tag == trial["tag"] for tag, _ in found))
        return [value for _, value in found]

    def test_a_bad_link_prints_nothing(self):
        def bad(_):
            raise RuntimeError("Incorrect link delay")
        self.assertEqual(self.lines(prepare=bad), [])

    def test_every_failure_after_the_start_is_a_result(self):
        late = dict(self.STEP, attempted=5, ok=3, errors=dict(STREAM_LIMIT=2), failures=["REQUEST_ERRORS"])
        for options, reason, refused in (
                (dict(report=[self.STEP]), "WARMUP", 0), (dict(report=[]), "NO_LOAD", None),
                (dict(report=[late], code=2), "NO_LOAD", None), (dict(code=2), "LOAD_UNFINISHED", None),
                (dict(error=subprocess.TimeoutExpired("x", 1)), "LOAD_UNFINISHED", None),
                # The load is complete, but its start is missing.
                (dict(report=[late]), "MEASUREMENT", 2)):
            with self.subTest(reason=reason):
                started, found = self.lines(**options)
                self.assertEqual((started, found["broken"]), (plan.STARTED, reason))
                self.assertEqual(found["calls"] and found["calls"]["refused"], refused)


def counters(trial):
    """What the setting's own counters say when it works."""
    if trial["arm"] == "system":
        return dict(relay={}, exitA={})
    name = "short_rtt" if trial["link"] in plan.SHORT_LINKS else "reno"
    return dict(relay={"reno": 0, "unsupported": 0, name: 4}, exitA={"reno": 0, "unsupported": 0, name: 2})


def result(trial, *, refused=0, rate=1050, p99=700.0, ssthresh=None, algorithms=None, failures=(), short=False,
           flow=None):
    seconds = trial["seconds"]
    side = dict(algorithms=algorithms or [[-900, "cubic"]], finalAlgorithm=(algorithms or [[0, "cubic"]])[-1][1],
                slowStartEnd=ssthresh and dict(ms=100, ssthresh=ssthresh, cwnd=ssthresh), ssthreshTakenBack=0,
                finalSsthresh=ssthresh, peakCwnd=9000, retransmits=1, ackedBytes=1, kernelMinRttMs=200)
    kernel = dict.fromkeys(run.KERNEL, 0)
    way = dict(packets=1, bytes=1, queueDrops=2, randomDrops=0)
    return dict(calls=dict(attempted=1, answered=1, refused=refused, otherFailures=0, errors={},
                           elapsedMs=1 if short else seconds * 1000 + 5, answeredPerSecond=[0, *[rate] * (seconds - 1)],
                           p50Ms=450.0, p99Ms=p99, failures=list(failures), recoveries=0, tcpStart=counters(trial)),
                sockets=dict(toExit=side, toRelay=side, controlRttMs=dict(median=205, max=210),
                             caller=dict(sockets=8, lowestSsthresh=None),
                             **({"flow": dict(finalAlgorithm="cubic", mbitPerSecond=flow)} if flow else {})),
                kernel=dict(timed=kernel, sinceStart=kernel), link=dict(both=way))


class Reports(unittest.TestCase):
    def saved(self, stage, make, *, skip=0, extra=(), **options):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        out = Path(directory.name)
        listed = plan.trials(stage, 1, **options)
        (out / "manifest.json").write_text(json.dumps(dict(stage=stage, seed=1, trials=listed)))
        rows = [dict(tag=t["tag"], result=make(t)) for t in listed[skip:]]
        (out / "trials.jsonl").write_text("".join(json.dumps(r) + "\n" for r in [*rows, *extra]))
        return host.report(out)

    def test_a_cold_start_that_stays_slow_fails_without_refusals(self):
        def after(seconds, trial):
            made = result(trial)
            made["calls"]["answeredPerSecond"] = ([20] * seconds + [1050] * trial["seconds"])[:trial["seconds"]]
            return made

        trial = next(t for t in plan.trials("main", 1) if t["arm"] == "system")
        self.assertFalse(host.failed(trial, after(10, trial)))
        self.assertTrue(host.failed(trial, after(11, trial)))
        self.assertTrue(host.failed(trial, after(trial["seconds"], trial)))
        other = next(t for t in plan.trials("harm", 1) if t["link"] != plan.FAR)
        self.assertFalse(host.failed(other, after(other["seconds"], other)))
        text = self.saved("main", lambda t: after(15 if t["arm"] == "system" and t["block"] <= 10 else 2, t))
        self.assertIn("| Failures | 10 | 0 |", text)

    def test_fisher_matches_known_tables(self):
        self.assertAlmostEqual(host.fisher(3, 4, 1, 4), 0.4857, 4)
        self.assertAlmostEqual(host.fisher(8, 10, 1, 6), 0.0350, 4)
        self.assertAlmostEqual(host.fisher(0, 60, 0, 60), 1)
        self.assertAlmostEqual(host.fisher(6, 60, 0, 60), 0.0274, 4)
        self.assertEqual(host.fisher(1, 5, 4, 5), host.fisher(4, 5, 1, 5))
        self.assertLess(host.upper_bound(150), .02)

    def test_time_to_the_asked_rate_must_hold(self):
        self.assertEqual(host.reached([0, 1050, 100, 1050, 1000, 1000, 1000], 1050), 3)
        self.assertEqual(host.reached([1000] * 5, 1050), 0)
        self.assertIsNone(host.reached([500] * 9, 1050))
        self.assertIsNone(host.reached([1050, 1050], 1050))

    def test_failure_is_more_than_a_thousand_refusals_and_ssthresh_stays_separate(self):
        text = self.saved("main", lambda t: result(t, refused=1000, ssthresh=150))
        self.assertIn("Failures: 0 of 60 with system, 0 of 60 with until-loss", text)
        self.assertIn("| Trials with ssthresh under 2,000 packets | 60 | 60 |", text)
        self.assertIn("NOT PASSED", text)
        text = self.saved("main", lambda t: result(t, refused=1001 if t["arm"] == "system" and t["block"] <= 10 else 0))
        self.assertIn("10 of 60 with system, 0 of 60", text)
        self.assertIn("**PASS.**", text)

    def test_main_stage_limits(self):
        def failing(old, new):
            return lambda t: result(t, refused=5000 * (t["block"] <= (old if t["arm"] == "system" else new)))
        for old, new, passed in ((10, 1, True), (5, 0, False), (6, 0, True), (20, 2, False), (0, 10, False)):
            with self.subTest(old=old, new=new):
                self.assertEqual("**PASS.**" in self.saved("main", failing(old, new)), passed)

    def test_no_verdict_from_missing_trials(self):
        listed = plan.trials("main", 1)
        void = [dict(tag=listed[0]["tag"], result=None, void="SETUP")]
        text = self.saved("main", result, skip=1, extra=void)
        self.assertIn("**No verdict yet.** 1 planned", text)
        self.assertNotIn("PASS", text)
        self.assertIn(f"{listed[0]['arm']}: SETUP 1", text)
        with self.assertRaises(RuntimeError):
            self.saved("main", result, extra=[dict(tag=listed[0]["tag"], result=result(listed[0]))])

    def test_a_trial_that_started_and_left_no_result_withholds_the_verdict(self):
        def voids(stage, arm, reason, **options):
            tag = next(t["tag"] for t in plan.trials(stage, 1, **options) if t["arm"] == arm)
            return self.saved(stage, self.better, extra=[dict(tag=tag, result=None, **reason)] * 40, **options)
        for stage in ("main", "confirm"):
            for reason in (dict(void="STOPPED"), dict(void="TIMEOUT"), {}):
                text = voids(stage, "until-loss", reason)
                self.assertIn("**No verdict.** Some trials did not test the setting: ", text)
                self.assertNotIn("PASS", text)
            self.assertIn("**PASS.**", voids(stage, "until-loss", dict(void="SETUP")))
        self.assertIn("**PASS.**", voids("main", "system", dict(void="STOPPED")))
        # Only the case of the lost trial has no verdict.
        text = voids("harm", "until-loss", dict(void="STOPPED"), links=["clean-100", "clean-50"])
        self.assertEqual((text.count("**No verdict.**"), text.count("**PASS.**")), (1, 1))

    @staticmethod
    def better(trial):
        """Ten failures with `system`, none with `until-loss`."""
        return result(trial, refused=2000 * (trial["arm"] == "system" and trial["block"] <= 10))

    def test_a_broken_trial_counts_against_the_setting_only(self):
        for bad in (lambda t: result(t, short=True), lambda t: dict(broken="WARMUP", calls=None),
                    lambda t: dict(broken="MEASUREMENT", calls=dict(refused=5))):
            def broke(arm, blocks):
                return lambda t: bad(t) if t["arm"] == arm and t["block"] > 60 - blocks else self.better(t)
            for blocks, failures, passed in ((1, 1, True), (2, 2, False)):
                text = self.saved("main", broke("until-loss", blocks))
                self.assertIn(f"10 of 60 with system, {failures} of 60 with until-loss", text)
                self.assertEqual("**PASS.**" in text, passed)
            # Broken trials with `system` must not make the setting look better.
            text = self.saved("main", lambda t: bad(t) if t["arm"] == "system" else result(t))
            self.assertIn("0 of 60 with system", text)
            self.assertIn("NOT PASSED", text)
            text = self.saved("confirm", lambda t: bad(t) if t["block"] == 9 else result(t))
            self.assertIn("**NOT PASSED.** 1 of 150 trials failed.", text)
        refused = self.saved("main", lambda t: result(t, short=True, refused=1001) if t["arm"] == "system" else result(t))
        self.assertIn("60 of 60 with system", refused)

    def test_a_broken_harm_trial(self):
        def judged(link, arm, blocks):
            return self.saved("harm", lambda t: dict(broken="NO_LOAD", calls=None)
                              if t["arm"] == arm and t["block"] <= blocks else result(t, flow=[50] * 30), links=[link])
        for link in ("100m-deep", "clean-20", "compete"):
            text = judged(link, "until-loss", 1)
            self.assertIn("No broken trial with until-loss: NOT MET (NO_LOAD 1)", text)
            self.assertIn("**NOT PASSED.**", text)
            self.assertIn("**PASS", judged(link, "system", 2))
            self.assertIn("**No verdict.** 3 trials with system broke.", judged(link, "system", 3))
            self.assertIn("**NOT PASSED.**", judged(link, "until-loss", 20))

    def test_no_verdict_from_fewer_blocks_than_the_stage_needs(self):
        for stage, options in (("main", {}), ("confirm", {}), ("harm", dict(links=["clean-200"]))):
            text = self.saved(stage, result, blocks=plan.STAGES[stage].blocks - 1, **options)
            self.assertIn("**No verdict.**", text)
            self.assertNotIn("PASS", text)

    def test_confirm_stage_allows_no_failure(self):
        self.assertIn("under 2.0% with 95% confidence", self.saved("confirm", result))
        self.assertIn("NOT PASSED", self.saved("confirm", lambda t: result(t, refused=2000 * (t["block"] == 3))))

    def test_harm_limits(self):
        def make(**changed):
            return lambda t: result(t, **(changed if t["arm"] == "until-loss" else {}))
        for changed, passed in (({}, True), (dict(rate=1000), True), (dict(rate=990), False), (dict(p99=770), True),
                                (dict(p99=771), False), (dict(failures=["SESSION_CHANGED"]), False)):
            with self.subTest(changed=changed):
                text = self.saved("harm", make(**changed), links=["100m-deep"])
                self.assertEqual("**PASS.**" in text, passed, text)

    def test_short_links_must_never_switch(self):
        reno = [[-500, "cubic"], [-400, "reno"]]
        for algorithms, passed in ((None, True), (reno, False)):
            text = self.saved("harm", lambda t: result(t, algorithms=algorithms if t["arm"] == "until-loss" else None),
                              links=["clean-20"])
            self.assertEqual("**PASS.**" in text, passed)

    def test_short_links_check_every_socket_that_was_counted(self):
        for end in ("relay", "exitA"):
            def make(trial, end=end):
                row = result(trial)
                if trial["arm"] == "until-loss" and trial["block"] == 7:
                    row["calls"]["tcpStart"][end]["reno"] = 1
                return row
            text = self.saved("harm", make, links=["clean-20"])
            self.assertIn("No socket switched: NOT MET (1 trials switched)", text)
            self.assertIn("**NOT PASSED.**", text)

    def test_no_verdict_unless_the_setting_was_active_in_one_arm_only(self):
        off = dict(reno=0, unsupported=6)
        for stage, options in (("main", {}), ("confirm", {}), ("harm", dict(links=["clean-200"])),
                               ("harm", dict(links=["clean-20"]))):
            for arm, start, reason in (
                    ("until-loss", dict(relay=off, exitA=off), "UNSUPPORTED"), ("until-loss", None, "NO_COUNTERS"),
                    ("until-loss", dict(relay=dict(reno=4), exitA={}), "NO_COUNTERS"),
                    ("until-loss", dict(relay=dict(reno=4), exitA=dict(reno=0, no_rtt=2)), "NO_RENO"),
                    ("until-loss", dict(relay=dict(short_rtt=4), exitA=dict(reno=2)), "NO_RENO"),
                    ("system", dict(relay=dict(reno=4), exitA={}), "NOT_OFF")):
                if arm == "system" and stage == "confirm" or reason == "NO_RENO" and options.get("links") == ["clean-20"]:
                    continue

                def make(trial, arm=arm, start=start):
                    row = self.better(trial)
                    if trial["arm"] == arm and trial["block"] == 2:
                        row["calls"]["tcpStart"] = start
                    return row
                with self.subTest(stage=stage, reason=reason, **options):
                    text = self.saved(stage, make, **options)
                    self.assertIn(f"**No verdict.** Some trials did not test the setting: {reason} 1.", text)
                    self.assertNotIn("PASS", text)
        trial = plan.trials("main", 1, 1)[0]
        seen = result(dict(trial, arm="system"), algorithms=[[0, "reno"]])
        self.assertEqual(host.untested(dict(trial, arm="system"), seen), "NOT_OFF")
        self.assertIn("UNTESTED NOT_OFF", host.describe(dict(trial, arm="system"), dict(result=seen)))

    def test_other_flow_is_judged_before_and_after_the_handover(self):
        back = [[-500, "cubic"], [-400, "reno"], [10_000, "cubic"]]

        def make(after):
            return lambda t: result(t, algorithms=back, flow=[50] * 10 + [after] * 20) if t["arm"] == "until-loss" \
                else result(t, flow=[50] * 30)
        self.assertIn("**PASS.**", self.saved("harm", make(45), links=["compete"]))
        text = self.saved("harm", make(44), links=["compete"])
        self.assertIn("before the handover: met (50.0 to 50.0", text)
        self.assertIn("after the handover: NOT MET (50.0 to 44.0", text)
        never = self.saved("harm", lambda t: result(t, flow=[50] * 30), links=["compete"])
        self.assertIn("after the handover: NO DATA", never)
        self.assertIn("PASS, with gaps", never)

    def test_the_settings_own_counters_are_added_up(self):
        def make(trial):
            row = result(trial)
            row["calls"]["tcpStart"] = dict(relay=dict(short_rtt=0, reno=4, handover_loss=1, active=3, undos=0), exitA=dict(reno=2))
            return row
        text = self.saved("confirm", make)
        self.assertIn("relay: handover_loss 150, reno 600; exit: reno 300.", text)

    def test_smoke_never_gives_a_verdict(self):
        text = self.saved("smoke", lambda t: result(t, flow=[1] * 5))
        self.assertNotIn("PASS", text)
        self.assertEqual(text.count("supports no conclusion"), 15)


class Runs(unittest.TestCase):
    def execute(self, out, replies, *extra, stuck=False):
        def fake(command, **_):
            if command[1] == "rm":
                if stuck:
                    raise subprocess.TimeoutExpired(command, 60)
                return SimpleNamespace(returncode=0)
            trial = json.loads(command[command.index("slow-start") + 1])
            started.append(trial["tag"])
            reply = replies.pop(0) if replies else result(trial)
            if reply == 2:
                return SimpleNamespace(returncode=2, stdout=b"")
            lines = json.dumps([trial["tag"], plan.STARTED]) + "\n"
            if reply == 3:
                return SimpleNamespace(returncode=137, stdout=lines.encode())
            if reply == 4:
                raise subprocess.TimeoutExpired(command, 1, output=lines.encode())
            lines += json.dumps([trial["tag"], reply]) + "\n"
            return SimpleNamespace(returncode=0, stdout=lines.encode())
        started = []
        argv = ["run", "main", "--out", str(out), *extra]
        with patch.object(host.subprocess, "run", side_effect=fake), \
                redirect_stdout(io.StringIO()) as self.printed, redirect_stderr(io.StringIO()):
            return host.main(argv, lambda name: name, packets.container, packets.inputs), started

    def test_resume_repeats_only_void_trials_and_keeps_the_plan(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "run"
            code, first = self.execute(out, [result(plan.trials("main", 1, 2)[0]), 2], "--blocks", "2")
            self.assertEqual((code, len(first)), (1, 4))
            self.assertEqual(self.execute(out, [])[0], 2)  # Never writes over a saved run.
            self.assertEqual(self.execute(out, [], "--resume"), (0, [first[1]]))
            self.assertEqual(self.execute(out, [], "--resume"), (0, []))
            self.assertEqual(self.execute(out, [], "--resume", "--cpus", "2")[0], 2)
            self.assertIn("4 of 4 planned trials", host.report(out))
            table = host.per_trial(out).splitlines()
            self.assertEqual(len(table), 5)
            self.assertIn("ssthresh_toExit,ssthresh_toRelay,algorithm_toExit,algorithm_toRelay", table[0])

    def test_a_slow_cleanup_keeps_the_finished_trial_and_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "run"
            code, first = self.execute(out, [], "--blocks", "1", stuck=True)
            self.assertEqual((code, len(first)), (3, 1))
            code, rest = self.execute(out, [], "--resume")
            self.assertEqual((code, len(rest)), (0, 1))
            self.assertNotEqual(first, rest)

    def test_every_attempt_saves_why_it_has_no_result(self):
        with tempfile.TemporaryDirectory() as directory:
            out = Path(directory) / "run"
            warmup = dict(broken="WARMUP", calls=None)
            code, tags = self.execute(out, [2, 3, 4, warmup], "--blocks", "3")
            self.assertEqual((code, len(tags)), (1, 6))
            rows = [json.loads(line) for line in (out / "trials.jsonl").read_text().splitlines()]
            self.assertEqual([row.get("void") for row in rows], ["SETUP", "STOPPED", "TIMEOUT", None, None, None])
            printed = self.printed.getvalue().splitlines()
            self.assertIn("BROKEN WARMUP", printed[3])
            arms = {t["tag"]: t["arm"] for t in plan.trials("main", 1, 3)}
            for tag, line, reason in zip(tags, printed, ("SETUP", "STOPPED", "TIMEOUT")):
                self.assertIn("VOID " + reason, line)
                self.assertEqual("no verdict now" in line, reason != "SETUP" and arms[tag] == "until-loss")
            code, again = self.execute(out, [], "--resume")
            self.assertEqual((code, again), (0, tags[:3]))
            table = host.per_trial(out).splitlines()
            self.assertEqual(len(table), 7)
            self.assertEqual(sum(",WARMUP,," in line for line in table), 1)

    def test_a_trial_cut_short_is_announced(self):
        with tempfile.TemporaryDirectory() as directory:
            short = result(plan.trials("main", 1, 1)[0], short=True)
            code, _ = self.execute(Path(directory) / "run", [short], "--blocks", "1")
            self.assertEqual(code, 1)
            self.assertIn("BROKEN CUT_SHORT", self.printed.getvalue())

    def test_plan_and_report_never_start_docker(self):
        with patch.object(subprocess, "run") as start, patch.object(subprocess, "Popen") as launch, \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(packets.main(["slow-start", "plan", "harm", "--links", "jitter"]), 0)
        start.assert_not_called()
        launch.assert_not_called()
        self.assertEqual(len(output.getvalue().splitlines()), 40)


if __name__ == "__main__":
    unittest.main()
