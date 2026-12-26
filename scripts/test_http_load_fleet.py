"""Contracts for the isolated worker, with no public host or real keys."""

from contextlib import nullcontext, redirect_stderr, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import time
import tomllib
from types import SimpleNamespace
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import http_load_fleet as fleet  # noqa: E402


spec = spec_from_file_location("http_load", HERE / "http-load.py")
runner = module_from_spec(spec)
spec.loader.exec_module(runner)


def snapshot():
    return dict(connected=20, ready=20, not_ready=0, rotations_min=1, rotations_max=2, rotations_sum=22,
                rotated=20, recoveries_min=0, recoveries_max=0, recoveries_sum=0, session_changes=0,
                socket_timeouts=0, candidates=1, startup_count=20, startup_latency_ms_min=10,
                startup_latency_ms_p50=13, startup_latency_ms_p95=43, startup_latency_ms_max=55,
                startup_latency_ms_sum=300, verificationMs=95, leases=dict(verified=20, minRemainingMs=5508),
                rotatedSinceVerification=20)


class FleetTests(unittest.TestCase):
    def test_recovery_keeps_the_fleet_and_uses_a_single_pinned_burst(self):
        for payload in ("upload", "download"):
            args = runner.parse_command(["fleet", "recovery", "--connected", "20000",
                "--registered", "25000", "--payload", payload, "--observe", "--rebuild-index",
                "--after-kib", "2048", "--http-window-kib", "512", "--concurrency", "24"])
            self.assertEqual((args.fleet.connected, args.fleet.registered), (20000, 25000))
            self.assertTrue(args.fleet.observe and args.fleet.rebuild_index)
            self.assertFalse(args.require_rotation or args.fleet.require_rotation)
            self.assertEqual((args.target, args.connection, args.selector, args.generator_workers),
                             ("local", "h2", "a", 1))
            self.assertEqual((args.interrupt_kib, args.http_window_kib), (2048, 512))
            self.assertEqual(runner.plan(args), [dict(phase=0, profile=payload, concurrency=24,
                                                     warmup=0, requests=24, seconds=0, rate=0)])
        default = runner.parse_command("fleet recovery --connected 6 --payload upload".split())
        self.assertEqual(default.fleet.registered, 6)
        self.assertIsNone(runner.parse_command("recovery --payload upload".split()).fleet)

    def test_fleet_recovery_rejects_ambiguous_or_unbounded_plans(self):
        for flags in ("", "--connected 1", "--connected 64 --registered 63",
                      "--connected 25001", "--connected 25000 --connect-rate 1",
                      "--connected 64 --connect-concurrency 257", "--connected 8 --idle-seconds 121",
                      "--connected 64 --selector group", "--connected 64 --concurrency 49",
                      "--connected 64 --after-kib 1024 --concurrency 1", "--connected 64 --seconds 1",
                      "--connected 64 --require-rotation", "--connected 64 --payload all"):
            with self.subTest(flags=flags), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parse_command(["fleet", "recovery", "--payload", "upload", *flags.split()])

    def test_only_an_explicit_interruption_can_recover_and_only_on_a(self):
        start = {"a": ("first", 1, 0, 0), "b": ("second", 2, 0, 0)}
        ok = {**start, "a": ("first", 1, 1, 1)}
        self.assertEqual(fleet.active_exits(start, ok, runner.require, recovery=True), {"a": 1, "b": 0})
        with self.assertRaises(runner.LoadError):
            fleet.active_exits(start, ok, runner.require)
        for bad in (start, {**ok, "b": ("second", 2, 1, 1)}, {**ok, "a": ("first", 1, 0, 1)},
                    {**ok, "a": ("first", 1, 1, 0)}, {**ok, "a": ("first", 1, 2, 2)},
                    {**ok, "a": ("first", 3, 1, 1)}, {**ok, "a": ("other", 1, 1, 1)}):
            with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                fleet.active_exits(start, bad, runner.require, recovery=True)

    def test_all_payload_reuses_one_timed_start_and_followup_durations(self):
        args = runner.parse_command(("fleet --connected 20 --payload all --selector group --seconds 335 "
                                     "--followup-seconds 60 --require-rotation --rate 1000 "
                                     "--min-rps 1000").split())
        stages = runner.plan(args)
        self.assertEqual([stage["profile"] for stage in stages], ["small", "medium", "upload", "download"])
        self.assertEqual([stage["seconds"] for stage in stages], [335, 60, 60, 60])
        self.assertEqual([stage["rate"] for stage in stages], [1000] * 4)
        self.assertEqual([runner.PROFILES[stage["profile"]][:2] for stage in stages],
                         [(0, 256), (65536, 65536), (1048576, 256), (0, 4194304)])
        self.assertEqual((args.selector, args.min_rps, args.fleet.followup_seconds), ("group", 1000, 60))

    def test_fleet_rates_distinguish_group_total_from_each_member(self):
        command = "fleet --connected 20 --payload all --seconds 335 --rate 2950 --min-rps 2000".split()
        default = runner.parse_command(command)
        self.assertIsNone(default.min_exit_rps)
        for selector in ("a", "group"):
            with self.subTest(selector=selector):
                args = runner.parse_command(command + ["--selector", selector, "--min-exit-rps", "1000"])
                self.assertEqual((args.min_rps, args.min_exit_rps), (2000, 1000))
                self.assertEqual(len(runner.plan(args)), 4)
        for bad in ("nan", "inf", "0", "-1"):
            with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                runner.plan(runner.parse_command(command + ["--min-exit-rps", bad]))

    def test_timed_fleet_forwards_bulk_profile_options_to_the_local_plan(self):
        self.assertEqual(runner.parse_command(["fleet", "--connected", "3"]).tunnel_rtt_ms, 0)
        for concurrency in (232, 240):
            with self.subTest(concurrency=concurrency):
                args = runner.parse_command([
                    "fleet", "--connected", "3", "--seconds", "60", "--concurrency", str(concurrency),
                    "--generator-workers", "3", "--http-open-profile", "small-256",
                    "--http-window-large-pool", "--http-open-reservations", "--min-early-percent", "50",
                    "--tunnel-rtt-ms", "350",
                ])
                self.assertEqual((args.http_open_profile, args.http_window_kib), ("small-256", None))
                self.assertTrue(args.http_window_large_pool and args.http_open_reservations)
                self.assertEqual((args.min_early_percent, args.tunnel_rtt_ms), (50, 350))
                self.assertEqual(runner.plan(args)[0]["concurrency"], concurrency)
                self.assertEqual(args.http_window_kib, 1024)
        for value in (-1, 351):
            with self.subTest(value=value):
                args = runner.parse_command(["fleet", "--connected", "3", "--tunnel-rtt-ms", str(value)])
                with self.assertRaises(runner.LoadError):
                    runner.plan(args)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            runner.parse_command(["fleet", "recovery", "--connected", "3", "--payload", "upload",
                                  "--tunnel-rtt-ms", "1"])

    def test_followup_duration_is_only_an_all_payload_option(self):
        for value in ("30", "60"):
            with self.subTest(value=value), self.assertRaises(SystemExit), redirect_stderr(io.StringIO()):
                runner.parse_command(["fleet", "--connected", "3", "--payload", "small",
                                      "--followup-seconds", value])
        for value in (0, 601):
            with self.subTest(value=value), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                runner.parse_command(["fleet", "--connected", "3", "--payload", "all",
                                      "--followup-seconds", str(value)])

    def test_plan_only_permits_one_private_stack_and_a_bounded_rate(self):
        args = runner.parse_command(("fleet --connected 20000 --registered 25000 --require-rotation "
                                     "--seconds 335 --observe --http-window-kib 1024").split())
        plan, = runner.plan(args)
        self.assertEqual((args.connection, args.target, args.selector), ("h2", "local", "a"))
        self.assertEqual((args.fleet.connected, args.fleet.registered), (20000, 25000))
        self.assertEqual((args.min_rps, args.http_window_kib), (1000, 1024))
        self.assertTrue(args.require_rotation and args.path_timing and args.fleet.observe)
        self.assertEqual((plan["profile"], plan["rate"], plan["seconds"]), ("small", 1500, 335))
        group = runner.parse_command("fleet --connected 3 --selector group --payload download".split())
        self.assertEqual((group.fleet.registered, group.selector, group.profiles), (3, "group", "download"))
        self.assertIsNone(runner.parse_command(["local"]).fleet)
        for arguments in ("", "--connected 2", "--connected 4 --registered 3", "--connected 25001",
                          "--connected 20 --registered 25001", "--connected 25000 --connect-rate 20",
                          "--connected 7 --connect-concurrency 257", "--connected 8 --connect-rate 0",
                          "--connected 40 --require-rotation", "--connected 9 --rate 10001",
                          "--connected 4 --min-rps nan", "--connected 3 --bundle /tmp/no-test",
                          "--connected 3 aws", "--connected 6 --idle-seconds -1"):
            with self.subTest(args=arguments), redirect_stderr(io.StringIO()):
                with self.assertRaises((SystemExit, runner.LoadError)):
                    runner.plan(runner.parse_command(["fleet", *arguments.split()]))

    def test_catalog_route_check_is_opt_in_for_fleet_and_recovery(self):
        fleet_args = runner.parse_command(
            "fleet --connected 25000 --registered 25000 --check-catalog-routes".split())
        self.assertTrue(fleet_args.fleet.check_catalog_routes)
        recovery_args = runner.parse_command(
            "fleet recovery --connected 3 --payload upload --check-catalog-routes".split())
        self.assertTrue(recovery_args.fleet.check_catalog_routes)
        self.assertFalse(runner.parse_command("fleet --connected 3".split()).fleet.check_catalog_routes)
        self.assertFalse(runner.parse_command("fleet recovery --connected 3 --payload upload".split())
                         .fleet.check_catalog_routes)

    def test_budget_accounts_for_both_carriers_and_the_ramp(self):
        floor = fleet.budget(20000, 64)
        self.assertEqual(floor["processFiles"], 40157 + 2 * (256 + 16) + 1024)
        self.assertEqual(fleet.budget(3, 1)["processFiles"], 6 + 8 + 2 * (64 + 16) + 1024)
        self.assertGreater(floor["ephemeralPorts"], floor["processFiles"])
        self.assertEqual(floor["systemFiles"], 2 * floor["processFiles"])
        self.assertLess(fleet.budget(25000, 256)["ephemeralPorts"], 64512)
        self.assertGreater(floor["memoryMiB"], 20000)

    def test_preflight_adds_only_bounded_active_exit_delay_queue_headroom(self):
        plain = fleet.budget(3, 1)
        self.assertEqual(fleet.budget(3, 1, tunnel_rtt_ms=0), plain)
        delayed = fleet.budget(3, 1, tunnel_rtt_ms=1)
        self.assertEqual(delayed["memoryMiB"] - plain["memoryMiB"], 2 * 6 * 64)
        for field in ("processFiles", "systemFiles", "ephemeralPorts", "diskMiB"):
            with self.subTest(field=field):
                self.assertEqual(delayed[field], plain[field])

    def test_file_table_and_nested_cgroup_headroom(self):
        self.assertEqual(fleet.linux_file_headroom("400 10 1000\n"), 610)
        self.assertEqual(fleet.linux_file_headroom("500 0 400"), 0)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "tree"
            leaf = root / "workers" / "one"
            leaf.mkdir(parents=True)
            def remaining(membership):
                return fleet.linux_memory_ceiling(100, membership, root)

            self.assertEqual(remaining(""), 100)
            (root / "memory.max").write_text(str(70 << 20))
            (root / "memory.current").write_text(str(10 << 20))
            (leaf / "memory.max").write_text("max\n")
            self.assertEqual(remaining("0::/workers/one"), 60)
            (leaf / "memory.max").write_text(str(80 << 20))
            (leaf / "memory.current").write_text(str(40 << 20))
            self.assertEqual(remaining("0::/workers/one"), 40)
            (leaf / "memory.current").write_text(str(81 << 20))
            self.assertEqual(remaining("0::/workers/one"), 0)
            (root.parent / "memory.max").write_text("0")
            (root.parent / "memory.current").write_text("0")
            self.assertEqual(remaining("0::/../other"), 60)
            self.assertEqual(remaining("0::/"), 60)

    def test_ramp_limits_and_only_fixed_counts_reach_reports(self):
        valid = dict(sampleCount=10, durationMs=10000, peakSessions=20000, peakSockets=40157,
                     peakQueue=5, queueCapacity=512, peakDevicePressure=1, uncertainOwners=0,
                     deviceRefusals=0, registrationConflicts=0, actorBusyMicroseconds=500000)
        def parse(**fields):
            reply = dict(phase="ramp", counters={**valid, **fields})
            return fleet.validate_ramp(reply, 20000, runner.require)
        self.assertEqual(parse(), valid)
        self.assertEqual(parse(peakSockets=40164)["peakSockets"], 40164)
        for invalid in (dict(sampleCount=1), dict(peakSockets=60001), dict(peakQueue=513),
                        dict(actorBusyMicroseconds=10000001), dict(extra="opaque"), dict(deviceRefusals=True)):
            with self.subTest(invalid=invalid), self.assertRaises(runner.LoadError):
                parse(**invalid)

    def test_ramp_carries_pressure_and_closures_even_when_the_worker_fails(self):
        from unittest.mock import MagicMock, patch
        counters = dict(sampleCount=101, durationMs=100000, peakSessions=15024, peakSockets=30048,
                        peakSocketSlots=30048, peakIngressPermits=30048, peakQueue=60, queueCapacity=128,
                        peakDevicePressure=0, uncertainOwners=0, deviceRefusals=0, registrationConflicts=0,
                        actorBusyMicroseconds=750000, peakLeaseAgeMs=29470, peakMaintenanceQueued=13500,
                        peakMaintenanceInFlight=256, dueDispatches=10000, identityRechecks=60000,
                        identityLookupErrors=0, identityTimeouts=0, renewErrors=0,
                        unknownOwnerWrites=0, unknownOwnerReadbacks=0, authoritySessionClosures=12)

        def run(data, values, worker_error=False):
            probe = MagicMock()
            probe.__enter__.return_value = probe
            probe.wait.return_value = 0
            replies = [{"phase": "watching", "counters": {}}, {"phase": "ramp", "counters": values}]
            with patch.object(fleet.subprocess, "Popen", return_value=probe), \
                    patch.object(fleet, "read_reply", side_effect=replies):
                with fleet.observe_ramp(8080, 20000, data, runner.require):
                    if worker_error:
                        raise runner.LoadError("initial SDK failure")

        data = {}
        with self.assertRaisesRegex(runner.LoadError, "initial SDK failure"):
            run(data, counters, True)
        self.assertEqual(data["ramp"], counters)
        for change in ({"peakLeaseAgeMs": True}, {"unknownOwnerWrites": -1}, {"extra": "opaque"},
                       {"peakIngressPermits": 2**53}, {"identityTimeouts": None}):
            with self.subTest(change=change), self.assertRaises(runner.LoadError):
                run({}, {**counters, **change})
        for key in ("peakIngressPermits", "peakSocketSlots", "peakLeaseAgeMs", "authoritySessionClosures"):
            incomplete = {name: value for name, value in counters.items() if name != key}
            data = {}
            with self.subTest(key=key), self.assertRaisesRegex(runner.LoadError, "initial SDK failure"):
                run(data, incomplete, True)
            self.assertEqual(data, {})

        healthy = {**counters, "peakSessions": 20000, "peakSockets": 40157, "peakSocketSlots": 40164,
                   "peakIngressPermits": 40157, "authoritySessionClosures": 0}
        run({}, healthy)
        run({}, {**healthy, "ingressHighWater": 40157})
        # Legacy socket peaks can include reserved slots. Preserve the
        # evidence even if startup fails before the steady-state gate.
        legacy = {name: value for name, value in healthy.items()
                  if name not in ("peakSocketSlots", "peakIngressPermits")}
        legacy["peakSockets"] = 40164
        for aborted in (True, False):
            data = {}
            with self.assertRaisesRegex(runner.LoadError,
                                        "initial SDK failure" if aborted else "socket counts"):
                run(data, legacy, aborted)
            self.assertEqual(data["ramp"], legacy)
        for change in ({"ingressHighWater": 40158}, {"ingressHighWater": 40156},
                       {"authoritySessionClosures": 1}, {"identityLookupErrors": 1}, {"renewErrors": 1},
                       {"unknownOwnerWrites": 1}, {"peakLeaseAgeMs": 30000}, {"peakMaintenanceInFlight": 257},
                       {"peakIngressPermits": 40158}, {"peakSocketSlots": 60001}):
            data = {}
            failed = {**healthy, **change}
            with self.subTest(change=change), self.assertRaises(runner.LoadError):
                run(data, failed)
            self.assertEqual(data["ramp"], failed)

    def test_ingress_high_water_follows_the_same_relay_through_the_run(self):
        def step(low, high):
            return {"metrics": {"sampled": {"deviceIngressHighWater": {"min": low, "max": high},
                                            "deviceIngressPermits": {"min": 40000, "max": 40001}}}}

        old = {"metrics": {"sampled": {}}}
        ramp = {"ingressHighWater": 40002}
        good = step(40002, 40004)
        fleet.check_ingress_history({}, [old], 20000, runner.require)
        fleet.check_ingress_history(ramp, [good, step(40004, 40005)], 20000, runner.require)
        for bad in [old, step(40003, 40004), step(40004, 40158), step(40004, 40003), step(40004, True)]:
            with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                fleet.check_ingress_history(ramp, [good, bad], 20000, runner.require)
        with self.assertRaises(runner.LoadError):
            fleet.check_ingress_history({}, [good], 20000, runner.require)
        with self.assertRaises(runner.LoadError):
            fleet.check_ingress_history({"ingressHighWater": 40003}, [good], 20000, runner.require)

    def test_configuration_is_fresh_and_local(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            path = root / "relay/relay.toml"
            original = ('redis_url = "rediss://127.0.0.1:6300/0"\n'
                        'device_tls_client_ca = "relay/credentials/device-ca.pem"\n'
                        'redis_namespace = "old"\ndeployment_incarnation = "before"\n[http_forward]\n')
            runner.demo.prepare._write(path, original)
            fixture = SimpleNamespace(layout=SimpleNamespace(root=root, redis_port=6300),
                                      opts=SimpleNamespace(connected=20000, connect_concurrency=48),
                                      harness=runner, require=runner.require)
            fleet.Fleet.configure(fixture)
            config = tomllib.loads(path.read_text())
            self.assertEqual((config["max_devices"], config["listener_max_connections"]), (20000, 192))
            self.assertEqual(config["http_forward"], {})
            self.assertRegex(config["redis_namespace"], r"^test-http-fleet-[a-f0-9]{32}$")
            self.assertEqual(config["deployment_incarnation"], fixture.incarnation)
            for bad in [original.replace("127.0.0.1", "example.invalid"),
                        original.replace(":6300", ":6301"), "max_devices = 21\n" + original]:
                path.write_text(bad)
                with self.assertRaises(runner.LoadError):
                    fleet.Fleet.configure(fixture)
                self.assertEqual(path.read_text(), bad)

    def test_every_idle_exit_must_keep_its_identity_and_lease_and_rotate_during_the_test(self):
        expected = snapshot()
        self.assertEqual(fleet.valid_snapshot(expected, 20, runner.require, verify=True, rotation=True), expected)
        for key, value in (("session_changes", 1), ("recoveries_sum", 1), ("socket_timeouts", 1),
                           ("rotatedSinceVerification", 19), ("rotations_min", False), ("rotations_sum", 19),
                           ("startup_count", 19), ("not_ready", 1), ("candidates", 21), ("ready", 19),
                           ("leases", {"verified": 19, "minRemainingMs": 2}),
                           ("leases", {"verified": 20, "minRemainingMs": 0}),
                           ("leases", {"verified": 20, "minRemainingMs": 2, "key": "ignored"}),
                           ("arbitrary", "ignored"), ("elapsedMs", 2)):
            with self.subTest(field=key), self.assertRaises(runner.LoadError):
                fleet.valid_snapshot({**expected, key:value}, 20, runner.require, verify=True, rotation=True)
        for key in expected:
            with self.subTest(missing=key), self.assertRaises(runner.LoadError):
                fleet.valid_snapshot({k:v for k,v in expected.items() if k != key}, 20, runner.require, verify=True)
        self.assertEqual(fleet.idle_delta((1, 6), (1, 6), runner.require), dict(calls=0, microseconds=0))
        with self.assertRaises(runner.LoadError):
            fleet.idle_delta((2, 6), (1, 6), runner.require)

    def test_catalog_route_totals_validate_full_and_small_fleets(self):
        for registered in (3, 6, 25000):
            expected_members = fleet.expected_edges(registered)
            totals = {"devices": registered, "groups": expected_members // 2,
                      "members": expected_members, "elapsedMs": 300000}
            with self.subTest(registered=registered):
                self.assertEqual(fleet.validate_catalog_routes(totals, registered, runner.require), totals)

    def test_catalog_route_totals_reject_malformed_or_partial_counts(self):
        registered = 25000
        members = fleet.expected_edges(registered)
        valid = {"devices": registered, "groups": members // 2, "members": members, "elapsedMs": 42}
        for change in (
                {"devices": registered - 1}, {"groups": valid["groups"] - 1},
                {"members": members - 2}, {"elapsedMs": 300001}, {"devices": True},
                {"groups": -1}, {"members": 2**53}, {"elapsedMs": 1.0},
                {"missing": 1}, {"extra": 1}):
            candidate = {key: value for key, value in valid.items() if key != "missing"}
            candidate.update(change)
            if "missing" in change:
                candidate.pop("elapsedMs")
            with self.subTest(change=change), self.assertRaises(runner.LoadError):
                fleet.validate_catalog_routes(candidate, registered, runner.require)

    def test_catalog_route_report_is_written_only_after_validation(self):
        from unittest.mock import Mock
        worker = fleet.Fleet.__new__(fleet.Fleet)
        worker.opts = SimpleNamespace(registered=25000, check_catalog_routes=True)
        worker.require = runner.require
        worker.harness = SimpleNamespace(LoadError=runner.LoadError)
        worker.data = {"requireCatalogRoutes": True}
        members = fleet.expected_edges(worker.opts.registered)
        worker.exchange = Mock(return_value={"devices": 25000, "groups": members // 2,
                                             "members": members, "elapsedMs": 123})
        worker.check_catalog_routes()
        self.assertEqual(worker.exchange.call_args.args, ("check-routes", "routes", 300))
        self.assertEqual(worker.data["catalogRoutes"], worker.exchange.return_value)

        worker.data.pop("catalogRoutes")
        worker.exchange = Mock(return_value={"devices": 24999, "groups": members // 2,
                                             "members": members, "elapsedMs": 123})
        with self.assertRaises(runner.LoadError):
            worker.check_catalog_routes()
        self.assertNotIn("catalogRoutes", worker.data)
        self.assertEqual(worker.data["failure"], "catalog route verification")

        worker.data.pop("failure")
        worker.exchange = Mock(side_effect=runner.LoadError("Fleet worker timed out."))
        with self.assertRaisesRegex(runner.LoadError, "timed out"):
            worker.check_catalog_routes()
        self.assertEqual(worker.data, {"requireCatalogRoutes": True, "failure": "catalog route verification"})

    def test_failed_counts_are_bounded_and_include_startup_counters(self):
        status = {key: index for index, key in enumerate(fleet.FAILED_COUNT_FIELDS, 1)}
        status.update(opaque="not a counter", nested={"payload": "ignored"}, negative=-1,
                      too_large=2**53, boolean=True)
        self.assertEqual(fleet.failed_counts(status),
                         {key: index for index, key in enumerate(fleet.FAILED_COUNT_FIELDS, 1)})

        self.assertEqual(fleet.failed_counts({"connected": "20", "ready": None}), {})
        for value in (True, -1, 2**53, 1.5, [], {"text": "ignored"}):
            self.assertEqual(fleet.failed_counts({"connected": value, "ready": 0}), {"ready": 0})
        self.assertEqual(fleet.failed_counts([]), {})

    def test_invalid_checkpoint_preserves_only_safe_counters(self):
        from unittest.mock import Mock
        worker = fleet.Fleet.__new__(fleet.Fleet)
        worker.opts = SimpleNamespace(connected=22)
        worker.require = runner.require
        worker.harness = SimpleNamespace(LoadError=runner.LoadError)
        worker.data = {}
        status = snapshot()
        status["leases"] = {"details": "ignored"}
        worker.exchange = Mock(return_value=status)
        with self.assertRaisesRegex(runner.LoadError, "Redis could not confirm"):
            worker.snapshot("medium", checkpoint=True)
        self.assertEqual(worker.data, {
            "stageChecks": {}, "failure": "session check", "failedCountsPhase": "snapshot",
            "failedCounts": {key: status[key] for key in fleet.FAILED_COUNT_FIELDS},
        })

    def test_failed_startup_counts_preserve_validation_error_and_phase(self):
        from unittest.mock import Mock, patch
        worker = fleet.Fleet.__new__(fleet.Fleet)
        worker.opts = SimpleNamespace(connected=22)
        worker.require = runner.require
        worker.harness = SimpleNamespace(LoadError=runner.LoadError)
        worker.stack = SimpleNamespace(metrics=1, snapshots=Mock(return_value={}))
        worker.data = {}
        failed = {key: value for key, value in snapshot().items()
                  if key not in ("verificationMs", "leases", "rotatedSinceVerification")}
        failed.update(ready=19, not_ready=1, session_changes=1, socket_timeouts=2,
                      recoveries_sum=3, rotated=4)
        worker.exchange = Mock(return_value=failed)
        worker.harness.endpoint_snapshot = Mock(return_value=(0, {}))
        worker.harness.process_snapshot = Mock()
        worker.harness.sample_resources = Mock(return_value=nullcontext([]))
        with patch.object(fleet, "observe_ramp", return_value=nullcontext()):
            with redirect_stdout(io.StringIO()), self.assertRaises(runner.LoadError) as caught:
                worker.connect()
        self.assertIn("An idle exit lost its session", str(caught.exception))
        self.assertEqual(worker.data, {"failure": "session check", "failedCountsPhase": "startup",
                                       "failedCounts": {key: failed[key] for key in fleet.FAILED_COUNT_FIELDS
                                                        if key in failed}})

        worker.data = {}
        worker.exchange = Mock(side_effect=runner.LoadError("worker failure"))
        with patch.object(fleet, "observe_ramp", return_value=nullcontext()):
            with redirect_stdout(io.StringIO()), self.assertRaisesRegex(runner.LoadError, "worker failure"):
                worker.connect()
        self.assertEqual(worker.data, {})

    def test_observation_sampler_is_bounded_and_preserves_short_peak(self):
        from threading import Event
        done = Event()
        samples = iter([(1, {"worker": (0.4, 100)}), (2, {"worker": (0.9, 30)})])

        def take():
            sample = next(samples)
            if sample[0] == 2:
                done.set()
            return sample

        with runner.sample_resources(take, True, interval=0.001, limit=2) as window:
            self.assertTrue(done.wait(timeout=2))
        usage = runner.process_usage((0, {"worker": (0, 10)}), (3, {"worker": (1, 20)}), window)
        self.assertEqual(len(window), 2)
        self.assertEqual(usage["worker"]["observations"], 4)
        self.assertEqual(usage["worker"]["peakSampledRssKiB"], 100)
        self.assertEqual(usage["worker"]["cpuMs"], 1000)
        with runner.sample_resources(take, False, interval=0.001, limit=2) as disabled:
            self.assertFalse(disabled)

    def test_active_exits_cannot_reconnect_during_ramp_or_final_probe(self):
        start = {"a": ("first", 1, 0, 0), "b": ("second", 2, 1, 0)}
        later = {**start, "b": ("second", 2, 2, 0)}
        self.assertEqual(fleet.active_exits(start, later, runner.require), {"a": 0, "b": 1})
        for bad in [("another", 2, 2, 0), ("second", 3, 2, 0), ("second", 2, 0, 0),
                    ("second", 2, 2, 1), ("second", 2, 2, None)]:
            with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                fleet.active_exits(start, {**later, "b": bad}, runner.require)

    def test_rebuilt_memberships_require_both_sdk_slots(self):
        self.assertEqual([fleet.expected_edges(n) for n in range(3, 12)], [2, 2, 4, 4, 4, 4, 6, 6, 6])
        self.assertEqual(fleet.expected_edges(32), 16)
        self.assertEqual(fleet.expected_edges(25000), 12500)

    def test_witnesses_validate_independent_ids_and_a_separate_group(self):
        def run(count, answers, direct=lambda i: f"fleet-{i}", *, registered=None):
            labels = iter(answers)
            return fleet.probe_routes(count, registered or count, direct, lambda: next(labels), runner.require)

        self.assertEqual(run(1, []), dict(individual=1, members=0, groupCalls=0))
        self.assertEqual(run(2, []), dict(individual=2, members=0, groupCalls=0))
        self.assertEqual(run(2, ["fleet-1"], registered=3), dict(individual=2, members=1, groupCalls=1))
        self.assertEqual(run(20000, ["fleet-2", "fleet-2", "fleet-1"]),
                         dict(individual=4, members=2, groupCalls=3))
        for wrong in (["fleet-2"] * 8, ["fleet-0"], ["local-demo-a"], [None]):
            with self.subTest(wrong=wrong), self.assertRaises(runner.LoadError):
                run(3, wrong)
        with self.assertRaises(runner.LoadError):
            run(3, [], lambda _: "fleet-0")

    def test_socket_scans_require_listener_budget_and_keep_all_attempts(self):
        for reads in ([40000], [39999, 40157], [40158, 39999, 40001], [40158, 40158, 40158]):
            sample = {}
            with self.subTest(reads=reads):
                if reads[-1] > 40157:
                    with self.assertRaises(runner.LoadError):
                        fleet.check_tunnels(sample, iter(reads).__next__, 20000, runner.require)
                    self.assertNotIn("establishedDeviceSockets", sample)
                else:
                    fleet.check_tunnels(sample, iter(reads).__next__, 20000, runner.require)
                    self.assertEqual(sample["establishedDeviceSockets"], reads[-1])
                self.assertEqual(sample["establishedSocketScans"], reads)
        # Only one extra socket per exit, even on tiny fleets.
        with self.assertRaises(runner.LoadError):
            fleet.check_tunnels({}, lambda: 10, 3, runner.require)

    def test_maintenance_bounds_and_progress_through_a_full_lease(self):
        valid = dict(ticks=60, tickMicroseconds=800, maxTickMicroseconds=20,
                     dueDispatches=20000, identityRechecks=10000,
                     identityLookupErrors=0, identityTimeouts=0, renewErrors=0,
                     unknownOwnerWrites=0, unknownOwnerReadbacks=0, authoritySessionClosures=0,
                     oldestLeaseAgeMs={"max":11000}, queued={"max":20000}, inFlight={"max":64})

        def check(seconds=30, **changes):
            return fleet.check_maintenance({"optional":{"maintenance":dict(valid, **changes)}},
                                           20000, seconds, runner.require)

        check()
        check(2, dueDispatches=0)
        for bad in (dict(inFlight={"max":65}), dict(queued={"max":20001}),
                    dict(oldestLeaseAgeMs={"max":30000}), dict(dueDispatches=19999),
                    dict(identityRechecks=0), dict(ticks=0), dict(ticks=True),
                    dict(identityLookupErrors=1), dict(identityTimeouts=1), dict(renewErrors=1),
                    dict(unknownOwnerWrites=1), dict(unknownOwnerReadbacks=1),
                    dict(authoritySessionClosures=1)):
            with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                check(**bad)

    def test_socket_audit_counts_one_direction_only(self):
        table = """sl local_address rem_address st
          1: 0100007F:20FB 00000000:0000 0A
          2: 0100007F:20FB 0100007F:8000 01
          3: 0100007F:8000 0100007F:20FB 01
          4: 0100007F:20FB 0100007F:8001 06
          5: 0100007F:20FB 0100007F:8002 01
          6: 0100007F:20FB 0200007F:8003 01
          7: 0100007F:20FC 0100007F:8004 01
        """
        self.assertEqual(fleet.established_tunnels(table.splitlines(), 8443), 2)

    def test_worker_progress_is_bounded_ordered_and_accepts_coalesced_reads(self):
        reply = {"phase":"connected", "counters":{}}
        def line(data):
            return json.dumps(data).encode() + b"\n"
        def read(*counters):
            rx, tx = os.pipe()
            with os.fdopen(rx, "rb") as stream, os.fdopen(tx, "wb", buffering=0) as writer:
                writer.write(b"".join(line(dict(phase="progress", counters=c)) for c in counters) + line(reply))
                return fleet.read_reply(stream, time.monotonic() + 1, runner.require, progress=("connected", 2000))
        with redirect_stdout(io.StringIO()) as messages:
            self.assertEqual(read({"connected":1000}, {"connected":2000}), reply)
            for bad in [({"connected":1000}, {"connected":1000}), ({"registered":1000},),
                        ({"connected":1000, "extra":"sensitive"},), ({"connected":3000},),
                        ({"connected":1000.0},), ({"connected":1000}, {"connected":2000}, {"connected":3000})]:
                with self.subTest(bad=bad), self.assertRaises(runner.LoadError):
                    read(*bad)
        self.assertIn("connected 2,000 of 2,000", messages.getvalue())
        self.assertNotIn("sensitive", messages.getvalue())

    def test_command_failure_preserves_only_fixed_labels_and_progress(self):
        from unittest.mock import Mock
        for raw, expected in (("write_unknown_timeout", "write_unknown_timeout"),
                              ("write_unknown_reply", "write_unknown_reply"),
                              ("unrecognized diagnostic", None), ({"reason": "text"}, None)):
            worker = fleet.Fleet.__new__(fleet.Fleet)
            worker.opts = SimpleNamespace(connected=4, registered=25000)
            worker.require = runner.require
            worker.data = {}
            rx, tx = os.pipe()
            with os.fdopen(rx, "rb") as stream, os.fdopen(tx, "wb", buffering=0) as writer:
                worker.child = SimpleNamespace(process=SimpleNamespace(stdout=stream, stdin=Mock()))
                writer.write(b'{"phase":"progress","counters":{"registered":1000}}\n')
                writer.write(json.dumps({"phase": "failed", "counters": {
                    "reason": "unable to add synthetic HTTP fleet service", "class": raw,
                    "progressFloor": 9999}}).encode() + b"\n")
                with redirect_stdout(io.StringIO()), self.assertRaises(runner.LoadError) as caught:
                    worker.exchange("request", "provisioned", 2)
                self.assertEqual(worker.data, {"failure": "service", "registrationFloor": 1000,
                                                **({"failureClass": expected} if expected else {})})
                self.assertNotIn("diagnostic", str(caught.exception))
                worker.child.process.stdin.write.assert_called_once()

    def test_worker_reply_is_bounded_and_redacts_unknown_failures(self):
        good = {"phase": "connected", "counters": {}}
        for data, ok in [(json.dumps(good).encode() + b"\n", True), (b"broken\n", False),
                         (b'{"counters":{}}', False), (b"\0" * 4096 + b"\n", False),
                         (b"\n", False), (b'{"counters":false}\n', False)]:
            rx, tx = os.pipe()
            with os.fdopen(rx, "rb") as stream, os.fdopen(tx, "wb", buffering=0) as writer:
                writer.write(data)
                if ok:
                    self.assertEqual(fleet.read_reply(stream, time.monotonic()+1, runner.require), good)
                else:
                    with self.assertRaises(runner.LoadError):
                        fleet.read_reply(stream, time.monotonic()+0.1, runner.require)
        self.assertEqual(fleet.failure_code("unexpected group membership"), "group")
        self.assertEqual(fleet.failure_code("unable to add synthetic HTTP fleet page"), "registration page")
        self.assertEqual(fleet.failure_code("fleet catalog route verification failed"),
                         "catalog route verification")
        self.assertEqual(fleet.failure_code("unknown diagnostic text"), "worker")


if __name__ == "__main__":
    unittest.main()
