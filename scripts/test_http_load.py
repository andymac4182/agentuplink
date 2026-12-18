"""HTTP load driver contracts. These tests use no operator bundle or network."""
from contextlib import nullcontext, redirect_stderr, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
from pathlib import Path
import tempfile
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


class Plans(unittest.TestCase):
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

    def test_path_timings_cover_all_and_only_measured_successes(self):
        args = parse("local", "--steps", "1", "--profiles", "small", "--requests", "2", "--path-timing")
        stage, = load.plan(args)
        def timing(value):
            return dict.fromkeys(("mean", "p50", "p95", "p99", "max"), value)

        path = dict(count=2, toOriginMs=timing(1), uploadMs=timing(0), originMs=timing(2),
                    toHeadersMs=timing(3), receiveMs=timing(4), totalMs=timing(10))
        load.check_result(args, stage, dict(result(), pathTiming=path))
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
        empty = {name:timing(None) for name in path if name != "count"}
        load.check_path_timing(dict(empty, count=0), 0)
        with self.assertRaises(load.LoadError):
            load.check_path_timing(dict(empty, count=0, totalMs=timing(0)), 0)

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

    def test_origin_counts_and_duplicate_ledger_are_independent(self):
        receipt = dict(received=1, unique=1, duplicates=0, connections=1)
        origins = {label: dict(invalid=0, phases={"0":receipt.copy(), "50":receipt.copy()}) for label in "ab"}
        step = result()
        load.reconcile([step], origins, 2)
        self.assertEqual(step["originReceipts"], {"a": 1, "b": 1})
        self.assertEqual(step["originConnections"], 2)
        self.assertEqual(step["failures"], [])
        origins["a"]["phases"]["0"].update(received=2, duplicates=1)
        load.reconcile([step], origins, 2)
        self.assertEqual(step["failures"], ["DUPLICATE_RECEIPT", "RECEIPT_MISMATCH"])
        origins["a"]["phases"]["3"] = receipt
        with self.assertRaises(load.LoadError):
            load.reconcile([step], origins, 2)

    def test_reconnection_is_not_counted_as_rotation(self):
        before = {"a": ("a", 1, 1), "b": ("b", 2, 2)}
        after = {"a": ("a", 1, 2), "b": ("b", 2, 3)}
        step = result()
        load.check_sessions(step, before, after, True)
        self.assertEqual(step["rotations"], {"a": 1, "b": 1})
        self.assertFalse(step["failures"])
        step = result()
        load.check_sessions(step, before, before, True)
        self.assertEqual(step["failures"], ["ROTATION_MISSING"])
        after["b"] = ("replacement", 3, 9)
        step = result()
        load.check_sessions(step, before, after, True)
        self.assertEqual(step["failures"], ["SESSION_CHANGED"])
        self.assertNotIn("replacement", json.dumps(step))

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
