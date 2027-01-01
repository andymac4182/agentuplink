"""Portable counters and strict whole-fleet throughput accounting."""

import contextlib
import errno
import io
import json
import os
from pathlib import Path
import runpy
import socket
import ssl
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch


script = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))
Fleet = script["Fleet"]


def options(*args):
    with patch.object(sys, "argv", ["relay-fleet.py", *args]):
        return script["arguments"]()


class Capacity(unittest.TestCase):
    def setUp(self):
        self.options = options("--ws", "20000", "--target-rps", "10000", "--calls", "12500x256/256",
                               "--call-seconds", "70", "--trim-seconds", "5")
        self.held = dict(ws=20000, h2=0, h3=0, t3=0)
        self.exits = dict(ws=20000, ready=20000, losses=0, ended=0, connects=20000)
        bins = [12500] * 70
        bins[0], bins[5], bins[64], bins[-1] = 500, 10000, 10002, 1234
        self.metrics = dict(ready=True, min_sessions=20000, max_sessions=20000, max_gap_seconds=0.31)
        self.result = dict(relay_samples=self.metrics, rate=12500, targets=20000, verified_targets=20000, trim_seconds=5,
                           completed_per_second=bins,
                           asked=875000, answered=875000, failures={}, answered_after_window=875000 - sum(bins))

    def check_capacity(self, *, minimum=20000, complete=True, **changes):
        return script["capacity"](self.result, self.held, self.exits, dict(self.exits, **changes),
                                  minimum, complete, 12500, self.options)

    def test_only_the_middle_sixty_full_seconds_count(self):
        result = self.check_capacity()
        self.assertTrue(result["passed"])
        self.assertEqual(result["measured_seconds"], 60)
        self.assertEqual(result["completed_per_second"], [10000] + [12500] * 58 + [10002])
        self.assertEqual(result["minimum_rps"], 10000)
        self.assertEqual(result["verified"], 745002)
        self.assertEqual(result["verified_rps"], 745002 / 60)

    def test_interleaving_requires_the_caller_to_confirm_the_worker_size(self):
        self.options.interleave_workers = True
        self.assertFalse(self.check_capacity()["passed"])
        self.result["worker_span"] = self.options.per_process - 1
        self.assertFalse(self.check_capacity()["passed"])
        self.result["worker_span"] = self.options.per_process
        self.assertTrue(self.check_capacity()["passed"])
        self.options.interleave_workers = False
        self.assertFalse(self.check_capacity()["passed"])

    def test_drain_and_faster_seconds_cannot_cover_a_miss(self):
        self.result["completed_per_second"][15] = 0
        self.result["answered_after_window"] += 12500
        self.assertFalse(self.check_capacity()["passed"])
        self.assertEqual(self.check_capacity()["minimum_rps"], 0)

    def test_failure_outside_the_window_or_incomplete_coverage_fails(self):
        for key, value in (("failures", {"refused": 1}), ("asked", 874999), ("answered", 874999),
                           ("rate", 12000), ("answered_after_window", 0), ("targets", 19999),
                           ("verified_targets", 19999), ("trim_seconds", 4)):
            with self.subTest(key=key), patch.dict(self.result, {key: value}):
                self.assertFalse(self.check_capacity()["passed"])
        for changes in (dict(minimum=19999), dict(complete=False), dict(ended=1), dict(losses=1),
                        dict(ready=19999), dict(connects=20001), dict(ws=19999, h3=1)):
            with self.subTest(changes=changes):
                self.assertFalse(self.check_capacity(**changes)["passed"])

    def test_missing_or_invalid_completion_counts_fail_closed(self):
        for value in (None, [0] * 69, [0] * 71, [True] * 70, [-1] * 70):
            with patch.dict(self.result, completed_per_second=value), self.assertRaises(SystemExit):
                self.check_capacity()

    def test_relay_must_independently_confirm_the_whole_fleet(self):
        for changes in (dict(ready=False), dict(min_sessions=19999), dict(max_sessions=20001),
                        dict(max_gap_seconds=1.01)):
            with self.subTest(changes=changes), patch.dict(self.metrics, changes):
                self.assertFalse(self.check_capacity()["passed"])

    def test_every_relay_must_hold_its_own_population(self):
        self.options.host_relays = 2
        first = dict(self.metrics, min_sessions=10000, max_sessions=10000,
                     min_sockets=10000, max_sockets=20000)
        second = dict(first, max_gap_seconds=0.8)
        self.result["host_relays"] = 2
        self.assertFalse(self.check_capacity()["passed"])  # only aggregate metrics
        self.result["relay_samples"] = script["host_summary"]([first, second], 10000)
        self.assertTrue(self.check_capacity()["passed"])
        with patch.dict(self.result, host_relays=1):
            self.assertFalse(self.check_capacity()["passed"])
        second.update(max_gap_seconds=1.1)
        self.result["relay_samples"] = script["host_summary"]([first, second], 10000)
        self.assertFalse(self.check_capacity()["passed"])
        first.update(min_sessions=9999, max_sessions=9999)
        second.update(min_sessions=10001, max_sessions=10001, max_gap_seconds=0.5)
        summary = script["host_summary"]([first, second], 10000)
        self.assertEqual(summary["min_sessions"], 20000)
        self.assertEqual(summary["max_sessions"], 20000)
        self.result["relay_samples"] = summary
        self.assertFalse(self.check_capacity()["passed"])
        with self.assertRaises(ValueError):
            script["host_summary"]([], 10000)

    def test_cpu_time_is_for_one_continuous_non_root_cgroup(self):
        sample, cores = script["cgroup_cpu"], script["cgroup_cores"]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            membership = root / "current"
            self.assertIsNone(sample(membership, root))
            (root / "cpu.stat").write_text("usage_usec 1234\n")
            for invalid in ["0::/", "1:cpu:/", "0::/child/..", "0:://"]:
                membership.write_text(invalid)
                self.assertIsNone(sample(membership, root))
            membership.write_text("2:cpu:/other\n0::/child\n")
            (root / "child").mkdir()
            stats = root / "child" / "cpu.stat"
            for invalid in ["user_usec 10", "usage_usec bad", "usage_usec -3"]:
                stats.write_text(invalid)
                self.assertIsNone(sample(membership, root))
            stats.write_text("user_usec 100\nusage_usec 1000000\n")
            first = sample(membership, root)
            stats.write_text("usage_usec 4500000\n")
            last = sample(membership, root)
            self.assertEqual(cores(first, last, 2), 1.75)
            self.assertEqual(cores(first, first, 2), 0)
            for a, b in [(None, last), (first, None), (last, first), (first, (0, 0, last[2]))]:
                self.assertIsNone(cores(a, b, 2))

    def test_recorded_host_windows_reconcile_with_live_acceptance(self):
        from hashlib import sha256
        from types import SimpleNamespace

        directory = Path(__file__).resolve().parents[1] / "docs/benchmarks/relay-20261230"
        manifest = json.loads((directory / "manifest.json").read_text())
        outcomes = {}
        for trial in manifest["trials"]:
            filename, config = trial["file"], trial["parameters"]
            with self.subTest(filename=filename):
                self.assertEqual(Path(filename).name, filename)
                self.assertNotIn(filename, outcomes)
                raw = (directory / filename).read_bytes()
                self.assertEqual(sha256(raw).hexdigest(), trial["sha256"])
                rows = [json.loads(line) for line in raw.splitlines()]
                phases = {row["step"]: row for row in rows}
                self.assertEqual(len(rows), len(phases))
                start, prime, calls = (phases[key] for key in ("start", "primed", "calls"))
                clients, relays = config["links"], config["relays"]
                self.assertEqual((start["ws"], start.get("host_relays", 1)), (clients, relays))
                self.assertEqual((start["relay_workers"], start["exit_workers"]),
                                 (config["relay_threads"], config["exit_threads"]))
                self.assertTrue(start["private"] and start["embedded"] and prime["passed"])
                # Priming rounds up to a whole second, even in the 1,000-exit pilot.
                rate = config["prime"]
                self.assertEqual(prime["targets"], clients)
                self.assertEqual(prime["asked"], (clients + rate - 1) // rate * rate)
                self.assertEqual(prime["answered"], prime["asked"])
                self.assertEqual(prime["failures"], {})
                self.assertEqual(config["calls"], f'{calls["rate"]}x{calls["up"]}/{calls["down"]}')
                options = SimpleNamespace(call_seconds=config["seconds"], trim_seconds=config["trim"],
                                          target_rps=config["minimum"], host_relays=relays,
                                          per_process=config["group"], interleave_workers=config["interleave"])
                for phase in (phases["idle"], calls):
                    self.assertEqual(phase["lost"], 0)
                    self.assertEqual(phase["exits"]["connects"], clients)
                    metrics = phase["relay_samples"]
                    parts = metrics.get("by_relay", [metrics])
                    self.assertEqual(len(parts), relays)
                    for part in parts:
                        self.assertTrue(part["ready"])
                        self.assertLessEqual(part["max_gap_seconds"], 1)
                        self.assertEqual(part["max_sessions"], clients // relays)
                        self.assertEqual(part["min_sessions"], clients // relays)
                    for process in ("relay", "exits", "redis"):
                        field = process + "_cores"
                        total = sum(r[field] * r["sample_seconds"] for r in phase.get("by_relay", [phase]))
                        self.assertAlmostEqual(total / phase["sample_seconds"], phase[field], delta=1e-6)
                        if phase is calls:
                            self.assertAlmostEqual(phase[field] * phase["sample_seconds"] * 1e6 / phase["answered"],
                                                   phase[process + "_cpu_us_per_answer"], delta=0.001)
                if filename in ("four-w2-long.jsonl", "eight-durable.jsonl"):
                    self.assertEqual((clients, options.target_rps), (20000, 10000))
                    self.assertEqual(options.call_seconds - 2 * options.trim_seconds, 300)
                if trial["harness"] == "cgroup":
                    self.assertGreater(calls["cgroup_cores"], 0)
                verdict = script["capacity"](calls, {"ws": clients}, prime["exits"], calls["exits"],
                                             calls["worker_min_ready"], calls["worker_samples_complete"],
                                             calls["rate"], options)
                self.assertEqual(verdict, calls["capacity"])
                outcomes[filename] = verdict["passed"]
        self.assertTrue(outcomes["four-w2-long.jsonl"])
        self.assertTrue(outcomes["eight-durable.jsonl"])
        self.assertFalse(outcomes["single-eight.jsonl"])

    def test_host_cpu_covers_one_interval_and_incomplete_totals_are_unknown(self):
        row = dict(sample_seconds=10, relay_mib=80, relay_footprint_mib=None, exits_footprint_mib=None,
                   relay_files=31, redis_mib=10, exits_mib=20, redis_script_us=888,
                   relay_cores=3, redis_cores=0.25, exits_cores=1, computer_cores=16)
        other = dict(row, sample_seconds=8, relay_cores=2, redis_script_us=None)
        result = script["host_usage"]([row, other], 12, dict(computer_cores=16, stolen_cores=None, cgroup_cores=9.5))
        self.assertEqual(result["computer_cores"], 16)
        self.assertEqual(result["cgroup_cores"], 9.5)
        self.assertEqual(result["relay_files"], 62)
        self.assertEqual(result["relay_mib"], 160)
        self.assertEqual(result["relay_cores"], round((30 + 16) / 12, 6))
        self.assertEqual(result["redis_cores"], 0.375)
        self.assertEqual(result["exits_cores"], 1.5)
        self.assertIsNone(result["redis_script_us"])
        self.assertIsNone(result["relay_footprint_mib"])
        self.assertEqual(result["by_relay"], [row, other])

    def test_priming_requires_a_complete_verified_sweep_including_drain(self):
        with tempfile.TemporaryDirectory() as directory:
            self.options.prime_rps = 800
            fleet = Fleet(self.options, Path(directory))
            fleet.counts = Mock(return_value=self.exits)
            fleet.call_coverage = Mock(return_value=(20000, True))
            replies = dict(targets=20000, asked=20000, answered=20000, answered_after_window=50, failures={})
            fleet.run, fleet.report = Mock(return_value=json.dumps(replies)), Mock()
            fleet.prime(self.held)
            args = fleet.run.call_args.args
            self.assertEqual(args[args.index("--seconds") + 1], 25)
            self.assertTrue(fleet.report.call_args.kwargs["passed"])
            fleet.run.return_value = json.dumps(dict(replies, answered=19999))
            with self.assertRaisesRegex(SystemExit, "failed to prime"):
                fleet.prime(self.held)

    def test_park_timer_and_sampling_deadline(self):
        args = ("--ws", "20000", "--target-rps", "1000", "--calls", "1250x256/256", "--park-cycles", "3")
        fragment = Path(__file__).resolve().parents[1] / "deploy/aws/relay-capacity.toml"
        self.assertIn(f"idle_data_park_seconds = {options(*args).park_seconds}", fragment.read_text().splitlines())
        self.assertEqual(options(*args, "--park-seconds", "5").park_check_after, 35)
        self.assertEqual(options(*args, "--park-seconds", "90").park_check_after, 150)
        self.assertEqual(options(*args, "--park-seconds", "90", "--park-check-after", "140").park_check_after, 140)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            options(*args, "--park-check-after", "89")

    def test_park_cycles_enforce_rss_sockets_and_lifetime(self):
        opts = options("--ws", "20000", "--target-rps", "1000", "--calls", "1250x256/256",
                       "--park-cycles", "3", "--idle", "1")
        self.assertIn("idle_data_park_seconds = 90", opts.settings)
        self.assertEqual(opts.park_check_after, 150)
        with tempfile.TemporaryDirectory() as directory, patch.object(time, "sleep"):
            fleet = Fleet(opts, Path(directory))
            fleet.relay = Mock()
            fleet.relay.poll.return_value = None
            fleet.report = Mock()
            valid = dict(self.metrics, min_sockets=20000, max_sockets=20000)
            for peak, sockets, connects, passed in [
                    (900, 20000, 20000, True), (900.01, 20000, 20000, False),
                    (880, 20001, 20000, False), (880, 20000, 20001, False)]:
                with self.subTest(peak=peak, sockets=sockets, connects=connects):
                    fleet.observe = lambda: contextlib.nullcontext(dict(valid, max_sockets=sockets))
                    fleet.counts = Mock(return_value=dict(self.exits, connects=connects))
                    usage = Mock(side_effect=[{"mib": value} for value in (800, peak, 800, 800)])
                    with patch.dict(Fleet.check_parked.__globals__, usage=usage):
                        if passed:
                            fleet.check_parked(1, self.exits)
                        else:
                            with self.assertRaisesRegex(SystemExit, "parked relay"):
                                fleet.check_parked(1, self.exits)
                    self.assertEqual(fleet.report.call_args.kwargs["passed"], passed)

    def test_report_diagnostics_before_a_failed_gate_exits(self):
        with tempfile.TemporaryDirectory() as directory:
            fleet = Fleet(self.options, Path(directory))
            fleet.exits = [Mock()]
            fleet.snapshot, fleet.compare, fleet.report = Mock(), Mock(return_value={}), Mock()
            fleet.call_coverage = Mock(return_value=(20000, True))

            def counts(positions=None):
                if positions is not None:
                    positions["ws"] = 0
                return self.exits

            fleet.counts = counts
            fleet.run = Mock(return_value=json.dumps(self.result))
            observer = lambda _: contextlib.nullcontext(self.metrics)
            with patch.dict(Fleet.call.__globals__, observe_relay=observer):
                fleet.call(self.held)
            report = fleet.report.call_args.kwargs
            self.assertTrue(report["capacity"]["passed"])
            self.assertEqual(report["spread"], "many")
            self.assertEqual(fleet.run.call_count, 1)
            fleet.call_coverage.return_value = (19999, True)
            with patch.dict(Fleet.call.__globals__, observe_relay=observer), self.assertRaisesRegex(SystemExit, "target missed"):
                fleet.call(self.held)
            self.assertFalse(fleet.report.call_args.kwargs["capacity"]["passed"])


class RelayMetrics(unittest.TestCase):
    def setUp(self):
        self.values = dict(ready=1, device_sessions=20000, device_sockets=40000,
                           actor_busy_microseconds_total=500000, actor_commands_total=23000,
                           actor_queue_depth=3, actor_policy_tick_max_microseconds=350)
        self.lines = "".join(f"tunnel_relay_{k} {v}\n" for k, v in self.values.items())

    def test_parse_only_the_required_counters(self):
        with patch("http.client.HTTPConnection") as connect:
            response = connect.return_value.getresponse.return_value
            response.status = 200
            response.read.return_value = (self.lines + "tunnel_relay_other 33\n").encode()
            self.assertEqual(script["relay_metrics"](1234), self.values)
            connect.return_value.request.assert_called_once_with("GET", "/metrics")
            for bad in ("", self.lines * 2, self.lines.replace("ready 1", "ready -1")):
                response.read.return_value = bad.encode()
                with self.assertRaises(RuntimeError):
                    script["relay_metrics"](1234)
            response.status = 503
            with self.assertRaises(RuntimeError):
                script["relay_metrics"](1234)

    def test_samples_include_short_lived_losses_and_counter_deltas(self):
        mid = dict(self.values, ready=0, device_sessions=19999, actor_queue_depth=32)
        end = dict(self.values, actor_busy_microseconds_total=1500000, actor_commands_total=28000)
        rows = [(5, self.values), (5.5, mid), (7, end)]
        report = script["relay_summary"](rows)
        self.assertEqual(report, dict(samples=3, max_gap_seconds=1.5, ready=False,
                                      min_sessions=19999, max_sessions=20000,
                                      min_sockets=40000, max_sockets=40000,
                                      actor_busy_fraction=0.5, actor_commands_per_second=2500,
                                      actor_max_queue=32, largest_policy_tick_us=350))
        for invalid in (rows[:1], [rows[1], rows[0]], rows + [(8, self.values)]):
            with self.assertRaises(RuntimeError):
                script["relay_summary"](invalid)


class RedisCounters(unittest.TestCase):
    @staticmethod
    def read(*commands, total=100, aof=1024, rewrites=0, rewriting=0, run="one"):
        info = "\r\n".join([
            f"run_id:{run}", f"total_commands_processed:{total}", "used_memory:1048576",
            f"total_net_input_bytes:{total * 1024}", f"total_net_output_bytes:{total * 2048}",
            f"aof_current_size:{aof}", f"aof_rewrites:{rewrites}", f"aof_rewrite_in_progress:{rewriting}",
            "# Commandstats", *(f"cmdstat_{line}" for line in commands),
        ])
        return script["redis_info"](info)

    def test_scripts_start_at_zero_and_exclude_nested_command_time(self):
        before = self.read("get:calls=4,usec=24")
        idle = script["redis_rates"](before, before, 2)
        self.assertEqual(idle["redis_script_us"], 0)
        self.assertIsNone(idle["redis_us_per_script"])
        after = self.read("eval:calls=1,usec=10,usec_per_call=10.00",
                          "evalsha:usec=23,calls=5,failed_calls=1",
                          "get:calls=20,usec=50", total=122, aof=5120)
        rates = script["redis_rates"](before, after, 2)
        self.assertEqual(rates["redis_script_us"], 33)
        self.assertEqual(rates["redis_script_us_per_second"], 16.5)
        self.assertEqual(rates["redis_us_per_script"], 5.5)
        self.assertEqual(rates["redis_scripts_per_second"], 3)
        self.assertEqual(rates["redis_ran_per_second"]["get"], 8)
        self.assertEqual(rates["redis_commands_per_second"], 11)
        self.assertEqual(rates["redis_kib_in_per_second"], 11)
        self.assertEqual(rates["redis_kib_out_per_second"], 22)
        self.assertEqual(rates["redis_mib"], 1)
        self.assertEqual(rates["redis_aof_kib_per_second"], 2)
        more = self.read("eval:calls=1,usec=10", "evalsha:calls=6,usec=27", "get:calls=20,usec=50", total=123)
        self.assertEqual(script["redis_rates"](after, more, 2)["redis_script_us"], 4)

    def test_reset_of_one_script_is_not_masked_by_the_other(self):
        first = "eval:calls=3,usec=20"
        before = self.read(first)
        for row in ("eval:calls=2,usec=21", "eval:calls=4,usec=19", "eval:calls=3,usec=21",
                    "eval:calls=-1,usec=25", "eval:calls=4,usec=-1", "eval:calls=4,usec_per_call=6",
                    "eval:failed_calls=5,usec=60", "eval:calls=4,usec=22,usec=23"):
            with self.subTest(row=row):
                after = self.read(row, "evalsha:calls=30,usec=1000", total=1000)
                self.assertIsNone(script["redis_rates"](before, after, 2)["redis_script_us"])
        for after in (self.read(first, first), self.read(first, run="two"), self.read(first, total=99), self.read(),
                      script["redis_info"]("NOPERM command not allowed"),
                      script["redis_info"]("total_commands_processed:150")):
            with self.subTest(after=after):
                rates = script["redis_rates"](before, after, 2)
                self.assertIsNone(rates["redis_script_us"])
                self.assertIsNone(rates["redis_us_per_script"])
                self.assertIsNone(rates["redis_script_us_per_second"])

    def test_missing_elapsed_preserves_call_counts_without_estimating_time(self):
        rates = script["redis_rates"](self.read(), self.read("evalsha:calls=10", total=110), 2)
        self.assertEqual(rates["redis_scripts_per_second"], 5)
        self.assertIsNone(rates["redis_script_us"])

    def test_truncated_info_is_not_an_idle_sample(self):
        fleet = Mock(directory=Path("."), plan={"redis_port": 1})
        context, sock = Mock(verify_flags=0), Mock()
        context.wrap_socket.return_value = contextlib.nullcontext(sock)
        prefix = b"total_commands_processed:100\r\n# Commandstats\r\n"
        sock.makefile.return_value = io.BytesIO(b"$%d\r\n" % (len(prefix) + 40) + prefix)
        with patch.object(ssl, "create_default_context", return_value=context), patch("socket.create_connection"):
            self.assertEqual(Fleet.redis_command(fleet, "INFO", "everything"), "")

    def test_rewritten_aof_has_no_inferred_append_rate(self):
        for after in (self.read(aof=512), self.read(aof=4096, rewrites=1), self.read(aof=4096, rewriting=1)):
            rates = script["redis_rates"](self.read(), after, 2)
            self.assertIsNone(rates["redis_aof_kib_per_second"])
            self.assertEqual(rates["redis_script_us"], 0)


class Runner(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)

    def test_retired_transport_switch_is_rejected_before_launch(self):
        for faults in ("redis-transport", "redis-pause:2,redis-transport:legacy"):
            error = io.StringIO()
            with self.subTest(faults=faults), contextlib.redirect_stderr(error), self.assertRaises(SystemExit):
                options("--ws", "1", "--faults", faults)
            self.assertIn("redis-transport switching was removed", error.getvalue())
        self.assertEqual(options("--ws", "1", "--faults", "redis-pause:2").faults, "redis-pause:2")

    def test_host_relays_partition_fixtures_workers_and_ports(self):
        args = ("--ws", "20000", "--target-rps", "10000", "--private", "--embedded",
                "--calls", "12000x256/256", "--rate", "403", "--host-relays", "4", "--callers", "256", "--loopback-ports")
        for more in (("--host-relays", "0"), ("--host-relays", "33"), ("--ws", "19999"),
                     ("--callers", "255"), ("--rate", "3"), ("--steps", "0.5,1"),
                     ("--faults", "relay-pause:5"), ("--hostile", "ignore"), ("--redis-ms", "3")):
            with self.subTest(more=more), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options(*args, *more)
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            options("--host-relays", "4", "--ws", "20000", "--calls", "12000x256/256", "--target-rps", "10000")
        host = script["RelayHost"](options(*args), self.path)
        self.assertEqual(sum(f.options.rate for f in host.fleets), 403)
        self.assertEqual([f.options.ws for f in host.fleets], [5000] * 4)
        self.assertEqual([f.port_offset for f in host.fleets], [0, 5000, 10000, 15000])
        self.assertEqual([f.directory.name for f in host.fleets], [f"relay-{i}" for i in range(4)])
        self.assertEqual(len({f.logs for f in host.fleets}), 4)
        self.assertEqual(host.program("call")[-2:], ["--host-relays", 4])
        for fleet in host.fleets:
            fleet.relay = Mock()
            fleet.relay.poll.return_value = None
            fleet.grow = Mock(return_value=True)
            fleet.stop = Mock()
        host.fleets[-1].grow.return_value = False
        with patch.object(host, "report"):
            self.assertFalse(host.grow(dict(ws=20000), dict(ws=0)))
        host.stop()
        for fleet in host.fleets:
            fleet.grow.assert_called_once_with(dict(ws=5000), dict(ws=0))
            fleet.stop.assert_called_once_with()

    def test_interleaving_applies_only_to_calls_in_a_single_fleet_step(self):
        args = ("--ws", "50", "--target-rps", "100", "--calls", "150x8/8", "--interleave-workers")
        for more in (("--steps", "0.5,1"), ("--per-process", "0")):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options(*args, *more)
        fleet = Fleet(options(*args, "--per-process", "17"), self.path)
        self.assertEqual(fleet.program("call")[-2:], ["--worker-span", 17])
        self.assertNotIn("--worker-span", fleet.program("exits"))
        self.assertNotIn("--worker-span", fleet.program("prepare"))

    def test_reject_incompatible_options(self):
        for args in (("--relay-workers", "0"), ("--exit-workers", "-1"), ("--private", "--t3", "1"), ("--embedded",), ("--loopback-ports", "--ws", "1"),
                     ("--loopback-ports", "--private", "--ws", "1", "--h2", "1"),
                     ("--loopback-ports", "--private", "--ws", "1", "--device-host", "example.test"),
                     ("--target-rps", "1", "--calls", "100x8/8", "--ws", "1", "--trim-seconds", "10"),
                     ("--target-rps", "1", "--calls", "100x8/8", "--ws", "1", "--spread", "few")):
            with self.subTest(args=args), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options(*args)

    def test_metrics_port_is_held_during_provisioning_and_released_for_startup(self):
        opts = options("--private", "--embedded", "--ws", "2", "--calls", "100x8/8", "--target-rps", "1")
        fleet = Fleet(opts, self.path)

        def provision(settings):
            self.assertIn(f'metrics_bind = "127.0.0.1:{fleet.metrics_port}"', settings)
            with self.assertRaises(OSError) as busy:
                socket.create_server(("127.0.0.1", fleet.metrics_port)).close()
            self.assertEqual(busy.exception.errno, errno.EADDRINUSE)

        def start():
            with socket.create_server(("127.0.0.1", fleet.metrics_port)):
                pass

        with patch.object(ssl, "HAS_TLSv1_3", True), patch.object(fleet, "provision", provision), \
                patch.object(fleet, "start_relay", start):
            fleet.prepare()

    def test_private_configuration_and_embedded_workers(self):
        opts = options("--private", "--embedded", "--loopback-ports", "--ws", "2", "--per-process", "1",
                       "--relay-workers", "3", "--exit-workers", "1")
        fleet = Fleet(opts, self.path)
        fleet.spawn, fleet.run, fleet.report = Mock(), Mock(), Mock()
        fleet.until = lambda ready, *_: self.assertTrue(ready())
        fleet.redis_command = Mock(return_value="PONG")
        config = self.path / "relay.toml"
        config.write_text("[http_forward]\nprofiles = []\n[public]\ndomain = 'example.test'\n")
        (self.path / "plan.json").write_text("{}")
        (self.path / "fleet.json").write_text('{"consumer_port": 9000}')
        listener = Mock(return_value=True)
        with patch.object(ssl, "HAS_TLSv1_3", True), patch.dict(Fleet.start_relay.__globals__, listens=listener):
            fleet.prepare()
        self.assertEqual(config.read_text(), "[http_forward]\nprofiles = []\n")
        self.assertEqual(fleet.run.call_args.args[2], "private-catalog")
        listener.assert_called_once_with(9000)
        self.assertEqual([call.args[0] for call in fleet.spawn.call_args_list], ["redis", "relay"])
        self.assertEqual(fleet.spawn.call_args.kwargs["env"]["TOKIO_WORKER_THREADS"], "3")
        fleet.counts, fleet.snapshot, fleet.compare = Mock(return_value={"ready": 2}), Mock(), Mock(return_value={})
        fleet.grow(dict(ws=2, h2=0, h3=0, t3=0), dict.fromkeys(script["KINDS"], 0))
        for call in fleet.spawn.call_args_list[-2:]:
            self.assertEqual(call.args[1][-4:], ["--embedded", "true", "--loopback-ports", "true"])
            self.assertEqual(call.kwargs["env"]["TOKIO_WORKER_THREADS"], "1")

    def test_complete_worker_samples_cover_both_boundaries(self):
        fleet = Fleet(options("--ws", "3"), self.path)
        worker = Mock()
        worker.poll.return_value = None
        path = self.path / "samples"
        fleet.exits = [(worker, "ws", path)]

        def row(timestamp, ready=3):
            return json.dumps(dict(seconds=timestamp, ready=ready, connects=3, losses=0, ended=0)) + "\n"

        path.write_text("prior samples\n" * 120 + row(1) + row(1.5)[:12])
        positions = {}
        self.assertEqual(fleet.counts(positions)["ready"], 3)
        with path.open("a") as stream:
            stream.write(row(1.5)[12:] + row(2, 2) + row(2.5))

        def publish(ready, *_):
            self.assertFalse(ready())
            with path.open("a") as stream:
                stream.write(row(3))
            self.assertTrue(ready())

        fleet.until = publish
        self.assertEqual(fleet.call_coverage(positions), (2, True))
        path.write_text(row(1))
        fleet.counts(positions)
        self.assertEqual(fleet.call_coverage(positions), (3, False))
        worker.poll.return_value = 1
        with self.assertRaises(SystemExit):
            fleet.counts()

    def test_per_exit_costs_keep_relay_separate(self):
        fleet = Fleet(options(), self.path)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fleet.report("idle", exits=dict(ready=20000), relay_mib=1000, relay_cores=0.005,
                         relay_footprint_mib=1250, exits_mib=2500)
        record = json.loads(out.getvalue())
        self.assertEqual(record["relay_rss_kib_per_exit"], 51.2)
        self.assertEqual(record["relay_footprint_kib_per_exit"], 64.0)
        self.assertEqual(record["relay_cpu_us_per_exit_second"], 0.25)

    def test_active_cost_accounts_for_separate_device_sockets_and_drain(self):
        fleet = Fleet(options(), self.path)
        samples = dict(min_sockets=40000, max_sockets=40000, max_gap_seconds=0.5, ready=True)
        data = dict(exits=dict(ready=20000), relay_samples=samples, relay_mib=1000, relay_cores=2,
                    relay_footprint_mib=1250, exits_cores=1, redis_cores=0.5, sample_seconds=72,
                    asked=720000, answered=720000, failures={}, answered_after_window=250, redis_script_us=9000000)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fleet.report("calls", **data)
        row = json.loads(out.getvalue())
        self.assertEqual(row["relay_rss_kib_per_device_socket"], 25.6)
        self.assertEqual(row["relay_footprint_kib_per_device_socket"], 32.0)
        self.assertEqual(row["relay_cpu_us_per_device_socket_second"], 50.0)
        self.assertEqual(row["relay_cpu_us_per_answer"], 200.0)
        self.assertEqual(row["redis_cpu_us_per_answer"], 50.0)
        self.assertEqual(row["redis_script_us_per_answer"], 12.5)
        self.assertEqual(row["exits_cpu_us_per_answer"], 100.0)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fleet.report("calls", **dict(data, redis_script_us=None))
        self.assertNotIn("redis_script_us_per_answer", json.loads(out.getvalue()))
        samples["min_sockets"] -= 1
        data["answered"] -= 1
        with contextlib.redirect_stdout(io.StringIO()) as out:
            fleet.report("calls", **data)
        row = json.loads(out.getvalue())
        self.assertNotIn("relay_rss_kib_per_device_socket", row)
        self.assertNotIn("relay_cpu_us_per_answer", row)
        self.assertNotIn("redis_script_us_per_answer", row)

    def test_fleet_uses_physical_paths_in_disposable_tls_config(self):
        root = self.path / "root"
        root.mkdir()
        alias = self.path / "alias"
        alias.symlink_to(root, target_is_directory=True)
        self.assertEqual(Fleet(options(), alias).directory, root.resolve())

    def test_capacity_sampler_parses_proc_stat_fields_and_reads_a_live_process(self):
        sampler = runpy.run_path(str(Path(__file__).with_name("peer-connection-cost.py")))
        stat = "1234 (test (name) here) R " + " ".join(str(field) for field in range(4, 27))
        self.assertEqual(sampler["linux_counters"](stat, 100, 4096), (96, 0.29, None, None, None))
        resident, cpu, *_ = sampler["sample"](os.getpid())
        self.assertGreater(resident, 0)
        self.assertAlmostEqual(cpu, time.process_time(), delta=0.1)

    def test_default_linux_and_mac_mode_and_live_counters(self):
        defaults = options()
        self.assertEqual(defaults.spread, "both")
        self.assertFalse(defaults.private or defaults.embedded or defaults.loopback_ports)
        read = script["usage"]
        before = read(os.getpid())
        with open(os.devnull) as _file:
            after = read(os.getpid())
        self.assertEqual(after["files"], before["files"] + 1)
        self.assertGreater(after["mib"], 0)
        self.assertGreaterEqual(after["cpu"], before["cpu"])
        self.assertAlmostEqual(after["cpu"], time.process_time(), delta=0.1)
        self.assertGreater(script["busy"]()[0], 0)
        if sys.platform == "darwin":
            self.assertGreater(after["footprint_mib"], 0)
            self.assertIsNone(after["peak_mib"])
            self.assertIsNone(script["waited"](os.getpid()))
            self.assertIsNone(script["busy"]()[1])


if __name__ == "__main__":
    unittest.main()
