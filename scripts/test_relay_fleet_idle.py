"""Controlled clocks and real local log files. No processes, sockets or services."""

import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import tomllib
from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, Mock, patch

driver = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))
Fleet = driver["Fleet"]
SECOND = 1_000_000_000


def options(*args):
    with patch.object(sys, "argv", ["relay-fleet.py", *args]):
        return driver["arguments"]()


def heartbeat(seconds, count=1, **changes):
    values = dict(seconds=seconds, ready=count, connects=count, losses=0, ended=0, attempts=0)
    return (json.dumps(values | changes) + "\n").encode()


class IdleReads(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "exits.jsonl"
        self.path.touch()
        stat = self.path.stat()
        self.start = 100 * SECOND
        self.now = self.start + SECOND
        self.worker = driver["IdleGenerator"]((None, "ws", self.path), 1, self.start, (stat.st_dev, stat.st_ino))
        self.enterContext(patch.dict(Fleet.idle.__globals__, clock_ns=lambda: self.now))

    def append(self, data):
        with self.path.open("ab") as out:
            out.write(data)
        self.worker.read()

    def test_only_new_complete_lines_receive_a_timestamp(self):
        self.append(heartbeat(0.5) + heartbeat(0.75)[:-1])
        self.assertEqual(self.worker.earliest, self.start + SECOND // 2 - 1)
        first = self.worker.received
        self.now += SECOND // 4
        self.worker.read()
        self.assertEqual(self.worker.received, first)
        self.append(b"\n")
        self.assertEqual(self.worker.received, self.now)
        self.assertEqual(self.worker.earliest, self.start + 750_000_000 - 1)
        self.now += 2 * SECOND + 1
        with self.assertRaisesRegex(SystemExit, "Stale"):
            self.worker.read()

    def test_invalid_elapsed_values_and_bad_counts_never_advance_the_cursor(self):
        bad = [heartbeat(x) for x in (None, True, "0.5", -1, 1.000000001, float("nan"), float("inf"))]
        bad += [b'{"ready":1}\n', b'[]\n', b'incomplete\n', b"x" * 1025, b"x" * 8193,
                heartbeat(0.5).replace(b"{", b'{"ready":0,'), heartbeat(0.5, ready=True),
                heartbeat(0.5, connects=-1), heartbeat(0.5, losses=0.0), heartbeat(0.5, ended=False),
                heartbeat(0.5, attempts=None), heartbeat(0.5, answered=1)]
        for data in bad:
            with self.subTest(prefix=data[:45]), self.assertRaises(SystemExit):
                self.path.write_bytes(data)
                self.worker.read()
            self.assertEqual(self.worker.offset, 0)
            self.assertIsNone(self.worker.received)

    def test_duplicate_decreasing_and_skipped_samples(self):
        self.append(heartbeat(0.1))
        for seconds in (0.1, 0.05, 2.2):
            self.now = self.start + 2_500_000_000
            with self.subTest(seconds=seconds), self.assertRaisesRegex(SystemExit, "Repeated"):
                self.path.write_bytes(heartbeat(0.1) + heartbeat(seconds))
                self.worker.read()

    def test_rereading_cannot_cover_a_late_delivery(self):
        self.append(heartbeat(0.1))
        self.now += 1_900_000_000
        with self.assertRaisesRegex(SystemExit, "Late"):
            self.append(heartbeat(0.8))

    def test_pruning_regrowth_replacement_and_removal(self):
        self.append(heartbeat(0.5) + b'{"sec')
        for rewritten in (b"", heartbeat(0.5), heartbeat(0.6) + heartbeat(0.7)):
            with self.subTest(data=rewritten), self.assertRaisesRegex(SystemExit, "Pruned"):
                self.path.write_bytes(rewritten)
                self.worker.read()
        self.path.rename(self.path.with_suffix(".old"))
        with self.assertRaisesRegex(SystemExit, "Missing"):
            self.worker.read()
        self.path.write_bytes(heartbeat(0.5) + heartbeat(0.7))
        with self.assertRaisesRegex(SystemExit, "Replaced"):
            self.worker.read()

    def test_bad_intermediate_record_cannot_hide_behind_a_good_one(self):
        for change in (dict(ready=2), dict(connects=2), dict(losses=1), dict(ended=1), dict(attempts=1)):
            with self.subTest(change=change), self.assertRaisesRegex(SystemExit, "miscounted"):
                self.path.write_bytes(heartbeat(0.5, **change) + heartbeat(0.75))
                self.worker.read()


class ActorMeasurements(unittest.TestCase):
    body = b"""# HELP tunnel_relay_device_sessions Live device sessions.
# TYPE tunnel_relay_device_sessions gauge
tunnel_relay_ready 1
tunnel_relay_authority_ready 1
tunnel_relay_authority_checks_total 280
tunnel_relay_device_sessions 128
tunnel_relay_device_sockets 256
tunnel_relay_device_socket_slots 256
tunnel_relay_device_ingress_permits_in_use 256
tunnel_relay_device_ingress_permits_high_water 256
tunnel_relay_streams 0
tunnel_relay_sessions_rotating 0
tunnel_relay_sessions_owner_write_unknown 0
tunnel_relay_sessions_by_rotation_phase{phase="active"} 128
tunnel_relay_application_dispatches_total 7
tunnel_relay_rotation_freeze_parts_total{part="fence"} 2
tunnel_relay_rotation_freeze_parts_total{part="commit"} 1
"""

    def setUp(self):
        self.client = MagicMock()
        self.connect = Mock(return_value=self.client)
        self.response = self.client.getresponse.return_value.__enter__.return_value
        self.response.status = 200
        self.response.read.return_value = self.body
        self.response.getheader.side_effect = lambda name: str(len(self.response.read.return_value))
        self.now = 0
        self.enterContext(patch.dict(Fleet.idle.__globals__, clock_ns=lambda: self.now))
        self.enterContext(patch.object(http.client, "HTTPConnection", self.connect))

    def test_bounded_read_contacts_only_the_generated_loopback_port(self):
        self.assertEqual(driver["idle_actor"](2345), dict(sessions=128, sockets=256, slots=256, streams=0,
                                                          ingress_permits_in_use=256, ingress_permits_high_water=256,
                                                          authority_checks=280,
                                                          rotating=0, dispatches=7, fences=2, commits=1))
        self.connect.assert_called_once_with("127.0.0.1", 2345, timeout=2)
        self.client.request.assert_called_once_with("GET", "/metrics", headers={"Connection": "close"})
        self.response.read.assert_called_once_with((1 << 20) + 1)
        self.client.close.assert_called_once()

    def test_permits_and_readiness_are_required_once_and_unlabelled(self):
        for line in (b"tunnel_relay_device_ingress_permits_in_use 256\n",
                     b"tunnel_relay_device_ingress_permits_high_water 256\n",
                     b"tunnel_relay_ready 1\n", b"tunnel_relay_authority_ready 1\n",
                     b"tunnel_relay_authority_checks_total 280\n", b"tunnel_relay_sessions_owner_write_unknown 0\n"):
            for replacement in (b"", line * 2, line.replace(b" ", b'{kind="other"} ')):
                with self.subTest(line=line, replacement=replacement), self.assertRaises(SystemExit):
                    self.response.read.return_value = self.body.replace(line, replacement)
                    driver["idle_actor"](2345)
        for field, bad in ((b"tunnel_relay_ready", b"0"), (b"tunnel_relay_authority_ready", b"0"),
                           (b"tunnel_relay_sessions_owner_write_unknown", b"1")):
            with self.subTest(field=field), self.assertRaisesRegex(SystemExit, "relay not ready"):
                good = b"1" if bad == b"0" else b"0"
                self.response.read.return_value = self.body.replace(field + b" " + good, field + b" " + bad)
                driver["idle_actor"](2345)

    def test_missing_malformed_duplicate_or_truncated_metrics_fail_closed(self):
        for data in (self.body[:-1], self.body.replace(b"tunnel_relay_streams 0\n", b""),
                     self.body + b"tunnel_relay_streams 0\n", self.body + b'tunnel_relay_streams{kind="x"} 0\n',
                     self.body.replace(b"slots 256", b"slots 1.0"), self.body.replace(b"ready 1", b"ready 0"),
                     self.body.replace(b"dispatches_total 7", b"dispatches_total 18446744073709551616"),
                     self.body.replace(b"dispatches_total 7", b"dispatches_total NaN"), self.body + b" " * (1 << 20)):
            with self.subTest(length=len(data)), self.assertRaises(SystemExit):
                self.response.read.return_value = data
                driver["idle_actor"](2345)
        self.response.read.return_value = self.body
        self.response.getheader.side_effect = lambda name: str(len(self.body) + 1)
        with self.assertRaisesRegex(SystemExit, "Incomplete"):
            driver["idle_actor"](2345)

    def test_redirect_busy_dead_or_late_relay_cannot_supply_evidence(self):
        for status in (302, 503):
            with self.subTest(status=status), self.assertRaisesRegex(SystemExit, "unavailable"):
                self.response.status = status
                driver["idle_actor"](2345)
        self.response.status = 200
        self.response.read.side_effect = TimeoutError()
        with self.assertRaisesRegex(SystemExit, "Cannot read"):
            driver["idle_actor"](2345)

        def delay(limit):
            self.now += 2 * SECOND + 1
            return self.body

        self.response.read.side_effect = delay
        with self.assertRaisesRegex(SystemExit, "Late"):
            driver["idle_actor"](2345)

    def test_only_strict_files_get_a_private_metrics_listener(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "plan.json").write_text("{}")
            for extra in ((), ("--strict-idle",)):
                fleet = Fleet(options("--ws", "4", "--settings", "max_devices = 1024", *extra), root)
                fleet.spawn, fleet.run, fleet.until, fleet.start_relay = Mock(), Mock(), Mock(), Mock()
                fleet.report = Mock()
                sock = MagicMock()
                sock.return_value.__enter__.return_value.getsockname.return_value = ("127.0.0.1", 2345)
                with patch.dict(Fleet.prepare.__globals__, socket=SimpleNamespace(socket=sock)):
                    fleet.prepare()
                command = fleet.run.call_args_list[0].args
                config = tomllib.loads(command[command.index("--settings") + 1])
                self.assertEqual(config["max_devices"], 1024)
                if extra:
                    sock.return_value.__enter__.return_value.bind.assert_called_once_with(("127.0.0.1", 0))
                    self.assertEqual(config["metrics_bind"], "127.0.0.1:2345")
                    self.assertEqual(fleet.strict.port, 2345)
                else:
                    sock.assert_not_called()
                    self.assertNotIn("metrics_bind", config)
            fleet.options.settings = 'metrics_bind = "127.0.0.1:4444"'
            with self.assertRaisesRegex(SystemExit, "supplies its own"):
                fleet.prepare()

    def test_linux_usage_keeps_the_raw_kib_value_from_the_same_read(self):
        proc = ["1 (relay) " + "0 " * 16, "VmRSS: 131073 kB\nVmHWM: 140000 kB\nThreads: 4\n"]
        with patch.object(Path, "read_text", side_effect=proc), patch.object(os, "listdir", return_value=[]):
            sample = driver["usage"](1)
        self.assertEqual(sample["rss_kib"], 131073)
        self.assertEqual(sample["mib"], 131073 / 1024)


class IdleFleet(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.now = 100 * SECOND
        self.jobs = []
        self.readings = []
        self.on_sleep = self.on_sample = None
        self.partial = False
        self.held = dict.fromkeys(driver["KINDS"], 0)
        args = options("--strict-idle", "--ws", "512", "--steps", "0.25,1", "--idle", "15")
        fleet = self.fleet = Fleet(args, Path(directory.name))
        fleet.strict.port = 1234
        fleet.spawn = self.spawn
        fleet.relay = SimpleNamespace(pid=1, poll=Mock(return_value=None))
        fleet.redis = SimpleNamespace(pid=2)
        fleet.report = Mock()
        fleet.redis_counters = lambda: dict(commands=0, scripts=0, kib_in=0, kib_out=0, aof_kib=0, saves=0,
                                            mib=1, ran={})
        self.actor = Mock(side_effect=self.metrics)
        self.enterContext(patch.dict(
            Fleet.idle.__globals__, clock_ns=lambda: self.now, usage=self.usage, waited=lambda _: 0,
            busy=lambda: (0, 0), idle_actor=self.actor,
            time=SimpleNamespace(monotonic=lambda: self.now / SECOND, sleep=self.advance)))

    def spawn(self, name, command, *, stdout, env):
        flags = dict(zip(command[2::2], command[3::2], strict=True))
        self.assertNotIn("--mark", flags)
        # Keep a separate writer as the real generator would after spawn.
        out = self.enterContext(os.fdopen(os.dup(stdout.fileno()), "wb", buffering=0))
        job = SimpleNamespace(pid=10 + len(self.jobs), out=out, total=flags["--count"], frozen=False,
                              started=self.now + SECOND // 8, tick=0, status=None)
        job.poll = lambda: job.status
        self.jobs.append(job)
        return job

    def advance(self, seconds):
        self.now += round(seconds * SECOND)
        if self.on_sleep:
            self.on_sleep()
        for job in self.jobs:
            while job.started + job.tick * SECOND // 2 <= self.now:
                if not job.frozen and job.status is None:
                    count = job.total if job.tick and not self.partial else 0
                    job.out.write(heartbeat(job.tick / 2, count))
                job.tick += 1

    def metrics(self, port):
        self.assertEqual(port, 1234)
        n = sum(job.total for job in self.jobs)
        return dict(sessions=n, sockets=2 * n, slots=2 * n, streams=0, rotating=0,
                    ingress_permits_in_use=2 * n, ingress_permits_high_water=2 * n,
                    authority_checks=self.now // SECOND,
                    dispatches=7, fences=0, commits=0)

    def usage(self, pid):
        rss = 1024
        if pid == self.fleet.relay.pid:
            if self.on_sample:
                self.on_sample()
            rss += 1 + len(self.readings)
            self.readings.append((self.now, rss))
        return dict(rss_kib=rss, mib=rss / 1024, peak_mib=2, cpu=0, files=2, threads=1)

    def grow(self, count, kind="ws"):
        wanted = {**self.held, kind: count}
        self.assertTrue(self.fleet.grow(wanted, self.held))
        self.held = wanted
        self.fleet.report.reset_mock()
        self.readings.clear()

    def reject(self, message):
        with self.assertRaisesRegex(SystemExit, message):
            self.fleet.idle()
        self.fleet.report.assert_not_called()

    def test_two_steps_report_both_raw_rss_readings_and_bracket_every_generator(self):
        for count in (128, 512):
            self.grow(count)
            self.fleet.idle()
            self.fleet.report.assert_called_once()
            row = self.fleet.report.call_args
            self.assertEqual(row.args, ("idle",))
            self.assertIs(row.kwargs["strict_idle"], True)
            self.assertEqual(row.kwargs["exits"], dict(ready=count, connects=count, ws=count, losses=0, ended=0))
            self.assertEqual(row.kwargs["lost"], 0)
            self.assertEqual(row.kwargs["actor_before"], row.kwargs["actor_after"])
            self.assertEqual(row.kwargs["actor_before"], dict(sessions=count, sockets=2 * count, slots=2 * count,
                                                             ingress_permits_in_use=2 * count,
                                                             ingress_permits_high_water=2 * count,
                                                             streams=0, rotating=0, dispatches=7))
            (start, before), (end, after) = self.readings
            self.assertGreaterEqual(end - start, 15 * SECOND)
            self.assertEqual((row.kwargs["relay_rss_kib_before"], row.kwargs["relay_rss_kib_after"]),
                             (before, after))
            self.assertEqual((before, after), (1025, 1026))
            for worker in self.fleet.strict.generators:
                self.assertGreater(worker.earliest, end)
        self.assertEqual(self.actor.call_count, 4)
        self.assertEqual([job.total for job in self.jobs], [128, 384])

    def check_private_levels(self, kind, levels):
        self.fleet.options = options("--strict-idle", f"--{kind}", str(levels[-1]), "--steps", "0.25,1")
        for count in levels:
            self.grow(count, kind)
            self.fleet.idle()
            row = self.fleet.report.call_args.kwargs
            self.assertEqual(row["exits"][kind], count)
            for key in ("actor_before", "actor_after"):
                self.assertEqual(row[key]["ingress_permits_in_use"], 2 * count)
                self.assertEqual(row[key]["ingress_permits_high_water"], 2 * count)

    def test_h2_growth_raises_both_gauges_at_the_smaller_levels(self):
        self.check_private_levels("h2", (64, 256))

    def test_h3_growth_raises_both_gauges_at_the_larger_levels(self):
        self.check_private_levels("h3", (128, 512))

    def test_rotation_completed_before_the_final_scrape_with_unpublished_freeze_counts(self):
        self.now = 285 * SECOND
        self.grow(128)
        # Both scrapes see 256 permits in use and no rotation. The overlap
        # at 300.62–300.94 s remains visible only in the handle's peak.
        def metrics(port):
            actor = self.metrics(port)
            if self.now >= 300_620_000_000:
                actor["ingress_permits_high_water"] += 1
            return actor

        self.actor.side_effect = metrics
        self.reject("high-water")
        self.assertEqual(self.readings[-1][0], 300_750_000_000)
        self.assertEqual(self.now, 301_250_000_000)

    def test_reject_stale_low_and_excess_permit_gauges_at_either_boundary(self):
        self.grow(128)
        self.fleet.idle()
        self.grow(512)
        self.fleet.options.idle = 1
        for field in ("ingress_permits_in_use", "ingress_permits_high_water"):
            for value in (256, 1023, 1025):
                for index in (0, 1):
                    with self.subTest(field=field, value=value, index=index):
                        pair = [self.metrics(1234), self.metrics(1234)]
                        pair[1]["authority_checks"] += 1
                        pair[index][field] = value
                        self.actor.side_effect = pair
                        self.reject("ingress permit")

    def test_replayed_or_regressed_scrape_with_correct_socket_counts_is_stale(self):
        self.grow(128)
        for delta in (0, -1):
            with self.subTest(delta=delta):
                before = self.metrics(1234)
                self.actor.side_effect = [before, before | {"authority_checks": before["authority_checks"] + delta}]
                self.reject("Stale idle relay")

    def test_clean_exit_just_after_readiness(self):
        self.grow(128)
        self.jobs[0].status = 0
        self.reject("Generator ended")

    def test_old_log_cannot_supply_readiness_or_be_overwritten(self):
        stale = self.fleet.logs / "exits-ws-0.jsonl"
        stale.write_bytes(heartbeat(0, 128))
        with self.assertRaisesRegex(SystemExit, "fresh generator logs"):
            self.grow(128)
        self.assertFalse(self.jobs)
        self.assertEqual(stale.read_bytes(), heartbeat(0, 128))

    def test_wrapper_receives_the_same_single_json_row_on_stdout_and_in_out(self):
        self.grow(128)
        del self.fleet.report
        self.fleet.options.out = self.fleet.directory / "output.jsonl"
        with contextlib.redirect_stdout(io.StringIO()) as stdout:
            self.fleet.idle()
        self.assertEqual(self.fleet.options.out.read_text(), stdout.getvalue())
        row, = map(json.loads, stdout.getvalue().splitlines())
        self.assertEqual((row["step"], row["strict_idle"], row["exits"]["ws"]), ("idle", True, 128))
        self.assertEqual((row["relay_rss_kib_before"], row["relay_rss_kib_after"]), (1025, 1026))
        self.assertEqual(row["actor_before"], row["actor_after"])

    def test_launch_bound_includes_time_spent_in_spawn(self):
        def slow_spawn(*args, **kwargs):
            self.now += SECOND // 8
            return self.spawn(*args, **kwargs)

        self.fleet.spawn = slow_spawn
        launch = self.now
        self.grow(128)
        self.assertEqual(self.fleet.strict.generators[0].launched, launch)

    def test_death_during_first_interval(self):
        self.grow(128)
        self.on_sleep = lambda: setattr(self.jobs[0], "status", 1)
        self.reject("Generator ended")

    def test_first_generator_dies_during_second_interval(self):
        self.grow(128)
        self.fleet.idle()
        self.grow(512)
        self.on_sleep = lambda: setattr(self.jobs[0], "status", 0)
        self.reject("Generator ended")

    def test_frozen_first_generator_while_the_next_joins(self):
        self.grow(128)
        self.fleet.idle()
        self.fleet.report.reset_mock()
        self.jobs[0].frozen = True
        self.partial = True
        with self.assertRaisesRegex(SystemExit, "Stale"):
            self.grow(512)
        self.fleet.report.assert_not_called()

    def test_missing_output_while_process_is_alive(self):
        self.grow(128)
        self.jobs[0].frozen = True
        self.reject("Stale|No fresh")

    def test_incomplete_growth_with_advancing_heartbeats_cannot_enter_idle(self):
        self.partial = True
        with self.assertRaisesRegex(SystemExit, "Incomplete"):
            self.grow(128)
        self.fleet.report.assert_not_called()
        self.actor.assert_not_called()

    def test_suspension_cannot_be_hidden_by_a_backlog(self):
        self.grow(128)
        self.on_sleep = lambda: setattr(self, "now", self.now + 3 * SECOND)
        self.reject("Stale")

    def test_snapshot_rechecks_liveness_after_reading_rss(self):
        self.grow(128)
        self.on_sample = lambda: setattr(self.jobs[0], "status", 0)
        self.reject("Generator ended")

    def test_relay_dies_during_final_rss(self):
        self.grow(128)

        def die():
            if self.readings:
                self.fleet.relay.poll.return_value = 0

        self.on_sample = die
        self.reject("Relay ended")

    def test_generator_exit_while_comparing_samples_cannot_pass(self):
        self.grow(128)

        def compare(before, after):
            self.jobs[0].status = 0
            return {}

        self.fleet.compare = compare
        self.reject("Generator ended")

    def test_partial_final_record_cannot_hide_a_loss(self):
        self.grow(128)

        def partial(port):
            if self.actor.call_count == 2:
                self.jobs[0].out.write(b'{"losses":1')
            return self.metrics(port)

        self.actor.side_effect = partial
        self.reject("Incomplete final")

    def test_all_generators_must_reach_the_final_rss_cutoff(self):
        self.grow(128)
        self.grow(512)

        def freeze():
            if self.readings:
                self.jobs[0].frozen = True

        self.on_sample = freeze
        self.reject("Stale|No fresh")

    def test_earlier_and_equal_bounds_delivered_after_rss_need_new_proof(self):
        self.grow(128)
        job = self.jobs[0]
        job.frozen = True
        # The snapshot starts at +0.75 s. Actually read RSS at +1 s.
        self.on_sample = lambda: self.advance(0.25)
        evidence = iter([0.9, 1.000000001, 1.1])

        def deliver():
            if self.readings:
                job.out.write(heartbeat(next(evidence), job.total))

        self.on_sleep = deliver
        self.fleet.strict.observe(self.fleet, 0)
        self.assertEqual(self.now - self.readings[0][0], 750_000_000)

    def test_missing_or_duplicated_generators_cannot_hide_behind_an_aggregate(self):
        self.grow(128)
        self.grow(512)
        a, b = self.fleet.exits
        for entries in ([b], [a, a], [b, a]):
            with self.subTest(entries=len(entries)), patch.object(self.fleet, "exits", entries):
                self.reject("generator")

    def test_inconsistent_or_active_actor_cannot_pass(self):
        self.grow(128)
        self.fleet.options.idle = 1
        for key, value in dict(sessions=127, sockets=255, slots=257, streams=1, rotating=1,
                               dispatches=8, fences=1, commits=1).items():
            with self.subTest(key=key):
                self.actor.side_effect = [self.metrics(1234), self.metrics(1234) | {key: value}]
                self.reject("actor|activity")

    def test_missing_or_rounded_rss_is_rejected(self):
        self.grow(128)
        for rss in (None, 0, -1, 1.5, True):
            with self.subTest(rss=rss), patch.object(self.fleet, "snapshot", return_value={"relay": {"rss_kib": rss}}):
                self.reject("raw idle relay RSS")

    def test_default_does_not_request_metrics_or_extra_rss_fields(self):
        fleet = Fleet(options("--ws", "1"), self.fleet.directory)
        fleet.snapshot = lambda: {}
        fleet.counts = lambda: dict(ready=1, connects=1, losses=0, ended=0, ws=1)
        fleet.compare = lambda *_: dict(relay_mib=1)
        fleet.report = Mock()
        start = self.now
        fleet.idle()
        self.assertEqual(self.now - start, 20 * SECOND)
        fleet.report.assert_called_once_with("idle", seconds=20, exits=fleet.counts(), lost=0, relay_mib=1)
        self.actor.assert_not_called()

    def test_strict_idle_cannot_be_combined_with_load_or_empty_steps(self):
        for extra in (("--calls", "1x0/16"), ("--faults", "redis-cut"), ("--drop",), ("--restart", "kill"),
                      ("--hostile", "holds"), ("--t3", "2"), ("--ws", "0"), ("--steps", "0.1,1"),
                      ("--steps", "0.5,0.6,1"), ("--steps", "nan,1"), ("--per-process", "0"), ("--idle", "0")):
            with self.subTest(extra=extra), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                options("--strict-idle", "--ws", "2", *extra)


if __name__ == "__main__":
    unittest.main()
