"""Capacity report reconciliation without live resources."""
from importlib.util import module_from_spec, spec_from_file_location
from collections import Counter
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = spec_from_file_location("summary", Path(__file__).with_name("http-load-summary.py"))
capacity = module_from_spec(spec)
spec.loader.exec_module(capacity)

window_spec = spec_from_file_location("windows", Path(__file__).with_name("http-load-windows.py"))
windows = module_from_spec(window_spec)
window_spec.loader.exec_module(windows)

round_trip_spec = spec_from_file_location("round_trips", Path(__file__).with_name("http-load-round-trips.py"))
round_trips = module_from_spec(round_trip_spec)
round_trip_spec.loader.exec_module(round_trips)


def fixture(selector):
    group = selector == "group"
    seconds, concurrency, rate = (335, 12, 2950) if group else (60, 16, 1800)
    plans, steps = [], []
    for phase, (name, (_, upload, download)) in enumerate(capacity.PAYLOADS.items()):
        plans.append(dict(phase=phase, profile=name, seconds=seconds, concurrency=concurrency,
                          rate=rate, requests=0, warmup=64))
        selected = "ab" if group else selector
        per_second = {k: 1000 if k in selected else 0 for k in "abl"}
        exits = {k: seconds * count for k, count in per_second.items()}
        intervals = [dict(second=i, exits=per_second.copy(), ok=sum(per_second.values()), failed=0)
                     for i in range(seconds)]
        steps.append(dict(
            phase=phase, generatorWorkers=3, peakInFlight=concurrency,
            warmupExits={k: 64 // len(selected) if k in selected else 0 for k in "abl"},
            profile=name, uploadBytes=upload, downloadBytes=download, concurrency=concurrency,
            exits=exits, exitRps=per_second, attempted=sum(exits.values()), ok=sum(exits.values()),
            elapsedMs=seconds * 1000, latencyMs={"p95": 7.5}, errors={}, failed=0, failures=[], unknownPosts=0,
            intervals=intervals, rotations=dict(a=int(group), b=int(group)), recoveries=dict(a=0, b=0),
            originReceipts={k: exits[k] for k in "ab"}, originAborted=dict(a=0, b=0), originRejected=dict(a=0, b=0),
        ))
    return dict(schema=1, target="local", selector=selector, connection="h2", status="pass",
                steps=steps, plan=plans, warmup=64, requestedSteps=4, minExitRps=1000, requireRotation=group,
                originClose=False, delayMs=0, tunnelRttMs=0, generatorWorkers=3,
                binarySha256={"tunnel-relay": "b" * 64, "tunnel-exit-node": "c" * 64},
                scriptSha256={k: "a" * 64 for k in ("http-load.py", "http-load.cjs", "http-load-origin.cjs")},
                h2WindowKiB=5120, host=dict(os="Linux", arch="aarch64", cpus=4),
                runtime=dict(node="test", python="test"))


def round_trip_report(selector, leg, milliseconds, index):
    report = fixture(selector)
    group = selector == "group"
    report["scriptSha256"] = capacity.comparison_scripts()
    exits = dict(a=48 if group else 96, b=48 if group else 0, l=0)
    slope = {"baseline": 0, "caller": 1, "tunnel": 2, "redis": 5 if group else 3}[leg]
    delay = milliseconds * slope
    timing = dict(count=96, toOriginMs=dict(mean=delay+1), uploadMs=dict(mean=0),
                  originMs=dict(mean=0.5), toHeadersMs=dict(mean=1),
                  receiveMs=dict(mean=2.5), totalMs=dict(mean=delay+5))
    duration = (delay + 5) * 96
    rates = {key: n * 1000 / duration for key, n in exits.items()}
    plan = dict(report["plan"][0], seconds=0, requests=96, warmup=8, concurrency=1, rate=0)
    step = dict(report["steps"][0], concurrency=1, peakInFlight=1, elapsedMs=duration,
                attempted=96, ok=96, connections=0, reused=96, originConnections=0, exits=exits, exitRps=rates,
                warmupExits=dict(a=4 if group else 8, b=4 if group else 0, l=0),
                rotations=dict(a=0, b=0), originReceipts={k: exits[k] for k in "ab"},
                latencyMs=dict(p50=delay+5, p95=delay+7.5), pathTiming=timing,
                redisScripts=dict(calls=104 * (6 if group else 3), microseconds=104 * 50),
                metrics=dict(optional=dict(localProxy=dict(heads=96, stageMicroseconds=dict(
                    identity=96000, selection=24000 if group else 0, grant=48000,
                    admission=1000, open=5000, head=12000))),
                             sampled=dict(deviceSessions=dict(min=2, max=2), deviceSockets=dict(min=4, max=4))),
                intervals=[dict(second=0, exits=exits, ok=96, failed=0)])
    del step["generatorWorkers"]
    report.update(startedAt=f"2026-12-01T{index // 60:02}:{index % 60:02}:00+00:00",
                  observer=None, warmup=8, requestedSteps=1, plan=[plan], steps=[step], generatorWorkers=1,
                  requireRotation=False, minRps=None, minExitRps=None, maxP95Ms=None,
                  maxIntervalP95Ms=None, pathTiming=True)
    if milliseconds:
        report[leg + "RttMs"] = milliseconds
    return report


class CallerControlTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "direct.jsonl"
        self.rows = []
        for i, order in enumerate(("0132", "1203", "2310", "3021")):
            for choice in order:
                profile = "upload" if choice in "01" else "download"
                workers = 3 if choice in "02" else 6
                rate = (2100 if profile == "upload" else 600) + workers + i * 10
                self.rows.append(dict(control="direct-loopback", round=i + 1, profile=profile,
                                      workers=workers, seconds=16, ok=16 * rate, totalRps=rate,
                                      elapsedMs=16000, p95Ms=7.25, callerCpuMsPerCall=0.45,
                                      listenerCpuMsPerCall=0.75, hostBusyPercent=97.5))

    def report(self, rows):
        self.path.write_text("".join(json.dumps(row) + "\n" for row in rows))
        return capacity.caller_summary(self.path)

    def test_reports_total_medians_ranges_and_elapsed_drain(self):
        result, code = self.report(self.rows)
        self.assertEqual(code, 0)
        self.assertIn("1 MiB upload | 3 | 135,552 | 2,118.00 | 2,103.00–2,133.00", result)
        self.assertIn("4 MiB reply | 6 | 39,744 | 621.00 | 606.00–636.00 | 7.25 | 0.450 | 0.750 | 97.5%", result)
        self.assertNotIn("Passed", result)
        self.rows[0].update(elapsedMs=20000, totalRps=self.rows[0]["ok"] / 20)
        for row in self.rows:
            row.update(hostBusyPercent=None, listenerCpuMsPerCall=None)
        result, code = self.report(self.rows)
        self.assertEqual(code, 0)
        self.assertIn("1,682.40–2,133.00 | 7.25 | 0.450 | — | —", result)

    def test_rejects_partial_smoke_mixed_or_untrusted_results(self):
        for rows in ([], self.rows[:2], self.rows[:-1], self.rows + self.rows[:1],
                     list(reversed(self.rows)), [self.rows[1], *self.rows[1:]]):
            self.assertEqual(self.report(rows)[1], 2)
        for changes in (dict(seconds=2), dict(round=True), dict(workers=1), dict(elapsedMs=15999),
                        dict(profile="private-error"), dict(ok=0), dict(totalRps=999),
                        dict(totalRps=3000, ok=48000), dict(p95Ms=-1), dict(callerCpuMsPerCall=float("nan")),
                        dict(listenerCpuMsPerCall=True), dict(hostBusyPercent=101), dict(extra="private-error")):
            with self.subTest(changes=changes):
                output, code = self.report([{**self.rows[0], **changes}, *self.rows[1:]])
                self.assertEqual(code, 2)
                self.assertNotIn("private-error", output)
                self.assertNotIn("|", output)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for route in capacity.ROUTES:
            self.save(fixture(route))

    def save(self, report):
        directory = self.root / ("capacity-" + report["selector"])
        directory.mkdir(exist_ok=True)
        (directory / "report.json").write_text(json.dumps(report))

    def test_both_exits_are_independent_and_the_last_partial_second_is_excluded(self):
        report = fixture("group")
        step = report["steps"][0]
        step["intervals"][0]["exits"].update(a=1500, b=500)
        step["intervals"][1]["exits"].update(a=500, b=1500)
        step["intervals"].append(dict(second=335, exits=dict(a=0, b=0, l=0), ok=0, failed=0))
        self.save(report)
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("1,000.00 | 1,000.00 | 500 | 7.50 | Passed", markdown)
        self.assertEqual(markdown.count("| Passed |"), 12)
        self.assertIn("| 256 B reply | 1 / 1 | 500 / 500 | 1 / 0 |", markdown)

    def test_scheduled_rotation_window_keeps_exits_and_seconds_separate(self):
        report = fixture("group")
        buckets = report["steps"][0]["intervals"]
        # Preserve receipts while an entire second stalls. B also dips
        # twice to the same value and first recovers after second 301.
        for second, a, b in [(0, 1000, 1800), (1, 1000, 1800), (299, 1500, 700), (301, 1500, 700)]:
            buckets[second].update(exits=dict(a=a, b=b, l=0), ok=a + b)
        buckets.pop(300)
        self.save(report)
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 256 B reply | 1 / 3 | 0 / 0 | 300 / 300 | 1,500 / 700 | 0 / 0 | 1,500 / 700 |", markdown)
        self.assertIn("| 1 MiB upload | 0 / 0 | 1,000 / 1,000 | 0 / 0 |", markdown)

    def test_drain_time_counts_and_missed_rate_stays_failed(self):
        report = fixture("a")
        step = report["steps"][2]
        step.update(elapsedMs=61_000, failures=["BELOW_MIN_EXIT_RPS"])
        step["exitRps"]["a"] = 60000 / 61
        report["status"] = "fail"
        self.save(report)
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 1)
        self.assertIn("983.61 | — | 1,000 | 7.50 | Below rate", markdown)

    def test_stalled_full_second_counts_as_zero_even_if_drain_has_completions(self):
        # The driver only emits intervals in which a call completed. Move
        # all receipts in one such interval into the drain, preserving totals.
        for second in (0, 27, 334):
            with self.subTest(second=second):
                report = fixture("group")
                step = report["steps"][1]
                bucket = step["intervals"].pop(second)
                bucket["second"] = 335
                step["intervals"].append(bucket)
                step["elapsedMs"] = 335_500
                for key in "ab":
                    step["exitRps"][key] = step["exits"][key] / 335.5
                step["failures"] = ["BELOW_MIN_EXIT_RPS"]
                report["status"] = "fail"
                self.save(report)
                markdown, code = capacity.summary(self.root)
                self.assertEqual(code, 1)
                self.assertIn("998.51 | 998.51 | 0 | 7.50 | Below rate", markdown)

    def test_zero_second_is_visible_when_average_passes(self):
        report = fixture("b")
        intervals = report["steps"][0]["intervals"]
        intervals.pop(0)
        for bucket in intervals[:2]:
            bucket["ok"] += 500
            bucket["exits"]["b"] += 500
        self.save(report)
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("— | 1,000.00 | 0 | 7.50 | Passed", markdown)

    def test_interval_order_and_totals_still_must_match(self):
        for invalid in ("duplicate", "backwards", "future", "lost"):
            with self.subTest(invalid=invalid):
                report = fixture("a")
                buckets = report["steps"][0]["intervals"]
                if invalid == "duplicate":
                    buckets[1]["second"] = 0
                elif invalid == "backwards":
                    buckets[0], buckets[1] = buckets[1], buckets[0]
                elif invalid == "future":
                    buckets[-1]["second"] = 61
                else:
                    buckets.pop(1)
                self.save(report)
                self.assertEqual(capacity.summary(self.root)[1], 2)

    def test_recovery_alone_or_legacy_total_cannot_certify_rotation(self):
        report = fixture("group")
        step = report["steps"][0]
        del step["recoveries"]
        self.save(report)
        self.assertEqual(capacity.summary(self.root)[1], 2)
        step["recoveries"] = {"a": 1, "b": 0}
        self.save(report)
        self.assertEqual(capacity.summary(self.root)[1], 2)
        step["rotations"]["a"] = 2
        self.save(report)
        self.assertEqual(capacity.summary(self.root)[1], 0)

    def test_does_not_report_inconsistent_evidence_or_print_arbitrary_strings(self):
        for field, value in [
            ("failures", ["not-a-public-label"]), ("originAborted", {"a": 0, "b": 1}),
            ("originReceipts", {"a": 335001, "b": 334999}), ("failed", 1), ("unknownPosts", 1),
            ("bodyMismatches", dict(minOffset=0, maxOffset=0, unconfirmed=0)),
            ("intervals", []), ("rotations", {"a": 1, "b": 0}), ("exitRps", {"a": 999, "b": 1000}),
            ("recoveries", {"a": False, "b": 0}), ("recoveries", {"a": 0, "b": 2}),
            ("recoveries", {"a": 0}), ("recoveries", {"a": 0, "b": 0, "other": 1}),
            ("latencyMs", {"p95": "not-a-public-label"}), ("attempted", 0),
            ("phase", 0), ("generatorWorkers", 2), ("peakInFlight", 13),
            ("pathTiming", {}), ("redisScripts", {}), ("diagnostics", {}),
            ("warmupExits", dict(a=32, b=32, l=1)), ("exits", dict(a=335000, b=335000, l=0, extra=1)),
        ]:
            with self.subTest(field=field):
                report = fixture("group")
                report["steps"][3][field] = value
                if field == "failures":
                    report["status"] = "fail"
                self.save(report)
                markdown, code = capacity.summary(self.root)
                self.assertEqual(code, 2)
                self.assertIn("evidence inconsistent", markdown)
                self.assertNotIn("not-a-public-label", markdown)
                self.assertEqual(markdown.count("| Passed |"), 11)
                window = markdown.split("### Group completions by second")[1]
                self.assertNotIn("4 MiB reply", window)

    def test_queue_and_delay_overrides_are_not_a_fixed_capacity_run(self):
        for key in ("httpWindowKiB", "relayQueueKiB", "exitQueueKiB", "callerRttMs", "redisRttMs",
                    "exitStartGapSeconds", "pathTiming", "redisScripts", "diagnostics", "tunnelTransport"):
            report = fixture("group")
            report[key] = 256
            self.save(report)
            markdown, code = capacity.summary(self.root)
            self.assertEqual(code, 2)
            self.assertIn("Missing or inconsistent", markdown)

    def test_incomplete_or_different_build_is_never_a_pass(self):
        report = fixture("group")
        report["binarySha256"]["tunnel-relay"] = "a" * 64
        self.save(report)
        (self.root / "capacity-b" / "report.json").unlink()
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 2)
        self.assertEqual(markdown.count("Missing or inconsistent"), 2)

    def test_three_equally_incomplete_reports_still_fail(self):
        for selector in capacity.ROUTES:
            report = fixture(selector)
            report["binarySha256"] = {}
            self.save(report)
        markdown, code = capacity.summary(self.root)
        self.assertEqual(code, 2)
        self.assertEqual(markdown.count("Missing or inconsistent"), 3)


def cpu_fixture(profile, platform):
    report = fixture("group")
    index = list(capacity.PAYLOADS).index(profile)
    plan, step = report["plan"][index], report["steps"][index]
    report.update(plan=[plan], steps=[step], requestedSteps=1, minExitRps=None,
                  observer="cpu-path", pathTiming=True, requireRotation=False)
    for name in ("http-load-metrics.cjs", "http-load-report.cjs", "http-load-demo.cjs", "http_load_profile.py"):
        report["scriptSha256"][name] = "f" * 64
    report["host"]["os"] = "Darwin" if platform == "darwin" else "Linux"
    plan.update(seconds=20, phase=0)
    step.update(phase=0, intervals=step["intervals"][:20], elapsedMs=20_000, generatorCpuMs=4000,
                rotations=dict(a=0, b=0), originReceipts=dict(a=20000, b=20000), attempted=40000, ok=40000,
                exits=dict(a=20000, b=20000, l=0), redisScripts=dict(calls=440000, microseconds=140000),
                generatorPeakRssKiB=256 * 1024, pathTiming={"count": 40000})
    step["processes"] = {
        key: dict(cpuMs=10000, observations=22, peakSampledRssKiB=i * 1024, endRssKiB=1024)
        for i, key in enumerate(("relay", "exitA", "exitB", "redis", "originA", "originB"), start=1)
    }
    stages = dict(identity=4000000, selection=8000000, grant=12000000, admission=16000000,
                  open=20000000, head=24000000)
    step["metrics"] = dict(
        optional={"localProxy": dict(heads=40000, stageMicroseconds=stages)},
        counters=dict(actorCommands=2400000, actorBusyMicroseconds=5050000),
        durationMs=20200, actorBusyFractionLowerBound=0.25,
        sampled={"queueBytes": dict(min=12, max=6144, peak=6144)},
    )
    for name, value in zip(("toOrigin", "upload", "origin", "toHeaders", "receive", "total"), (2, 1, 0, 1, 2, 6)):
        step["pathTiming"][name + "Ms"] = {"mean": value}
    kind = "wall" if platform == "darwin" else "cpu"
    targets = {}
    for role in ("caller", "relay", "a", "b", "redis", "originA", "originB"):
        stack = dict(kind=kind, samples=10, categories={"crypto": 5, "other": 5},
                     cryptoGroups={"sha256": 2, "aesGcm": 3})
        targets[role] = {"stacks": {kind: stack}}
    step["diagnostics"] = dict(schema=1, mode="cpu-path", status="ok", errors=[], ok=40000,
                               platform=platform, targets=targets)
    return report


class CpuPathTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in capacity.PAYLOADS:
            self.save(cpu_fixture(name, "linux"))

    def save(self, report):
        path = self.root / ("cpu-" + report["plan"][0]["profile"])
        path.mkdir(exist_ok=True)
        (path / "report.json").write_text(json.dumps(report))

    def test_process_sums_and_samples_remain_distinct_from_capacity(self):
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("Linux user-space CPU samples", output)
        self.assertIn("| 64 KiB each way | 2.000 | 1.000 | 0.000 | 1.000 | 2.000 | 6.000 |", output)
        self.assertIn("| 1 MiB upload | 0.250 | 0.500 | 0.250 | 0.100 | 0.500 | 1.600 | 3.20 |", output)
        self.assertIn("| 4 MiB reply | 40,000 | 10 | 2 | 3 | 20 | 4 | 6 |", output)
        self.assertIn("| 4 MiB reply | 70 | 14 (20.00%) | 21 (30.00%) | 35 (50.00%) |", output)
        self.assertNotIn("Passed", output)
        self.assertEqual(capacity.summary(self.root)[1], 2)

    def test_slow_call_stages_are_reported_only_for_a_matched_set(self):
        self.assertNotIn("slowest 5%", capacity.profile_summary(self.root)[0])
        for name in capacity.PAYLOADS:
            report = cpu_fixture(name, "linux")
            path = report["steps"][0]["pathTiming"]
            means = {key: 2 * path[key]["mean"] for key in capacity.PATH_STAGES}
            for key in means:
                path[key]["max"] = means[key]
            path["slowest"] = dict(count=2000, cutoffMs=10, means=means)
            self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("slowest 5%", output)
        self.assertIn("| 4 MiB reply | 2,000 | 10.000 | 4.000 | 2.000 | 0.000 | 2.000 | 4.000 | 12.000 |", output)
        for change in (dict(count=2001), dict(count=True), dict(cutoffMs=12.1),
                       dict(means={**means, "toHeadersMs": 1.0}), dict(means={**means, "receiveMs": 5.0,
                                                                                "toOriginMs": 3.0}),
                       dict(means={**means, "totalMs": float("nan")}), dict(means=["untrusted"])):
            path["slowest"] = {**dict(count=2000, cutoffMs=10, means=means), **change}
            self.save(report)
            self.assertEqual(capacity.profile_summary(self.root)[1], 2)
        del path["slowest"]
        self.save(report)
        self.assertEqual(capacity.profile_summary(self.root)[1], 2)

    def test_post_warmup_cpu_uses_each_interval_and_rejects_mixed_runs(self):
        for name in capacity.PAYLOADS:
            report = cpu_fixture(name, "linux")
            step = report["steps"][0]
            step.update(cpuWindowMs=25_000, hostBusyPercent=98)
            for role in step["processes"].values():
                role["sampleElapsedMs"] = 30_000
            self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        # 4 / 25 + 6 * 10 / 30 is 2.16 cores of four.
        self.assertIn("| 4 MiB reply | 98.0% | 54.0% |", output)
        self.assertIn("exclude warm-up", output)
        for field in ("cpuWindowMs", "hostBusyPercent"):
            for bad in (True, -1, float("nan"), "untrusted", 10**9):
                invalid = {**report, "steps": [{**step, field: bad}]}
                self.save(invalid)
                self.assertEqual(capacity.profile_summary(self.root)[1], 2)
        del step["cpuWindowMs"]
        self.save(report)
        self.assertEqual(capacity.profile_summary(self.root)[1], 2)

    def test_whole_path_linux_uses_counts_and_checks_all_roles(self):
        report = cpu_fixture("upload", "linux")
        targets = report["steps"][0]["diagnostics"]["targets"]
        stack = targets["originB"]["stacks"]["cpu"]
        stack.update(samples=140, categories={"crypto": 20, "other": 120},
                     cryptoGroups={"sha256": 8, "aesGcm": 7, "provider": 5})
        self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 1 MiB upload | 200 | 20 (10.00%) | 25 (12.50%) | 50 (25.00%) |", output)
        self.assertIn("| 1 MiB upload | 40,000 | 10 | 2 | 3 | 20 | 4 | 6 |", output)
        self.assertIn("exclude kernel time and waits", output)
        stack["cryptoGroups"]["sha256"] += 1
        self.save(report)
        self.assertEqual(capacity.profile_summary(self.root)[1], 2)

    def test_projection_uses_group_work_and_per_exit_bandwidth_including_drain(self):
        report = cpu_fixture("download", "linux")
        step = report["steps"][0]
        step.update(elapsedMs=24000, exitRps=dict(a=20000 / 24, b=20000 / 24, l=0))
        step["intervals"][-1]["ok"] -= 1
        step["intervals"][-1]["exits"]["a"] -= 1
        step["intervals"].append(dict(second=24, ok=1, failed=0, exits=dict(a=1, b=0, l=0)))
        self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 4 MiB reply | 10.00 | 12.00 | 3.20 | 0.000 | 33.554 |", output)
        self.assertIn("| 1 MiB upload | 12.00 | 12.00 | 3.20 | 8.389 | 0.002 |", output)

    def test_occupancy_allows_mean_rounding_only(self):
        report = cpu_fixture("small", "linux")
        step = report["steps"][0]
        step["pathTiming"]["totalMs"]["mean"] = 6.001
        step["pathTiming"]["receiveMs"]["mean"] = 2.001
        step.update(elapsedMs=20002, exitRps=dict(a=20000 / 20.002, b=20000 / 20.002, l=0))
        self.save(report)
        self.assertEqual(capacity.profile_summary(self.root)[1], 0)
        step.update(elapsedMs=20000, exitRps=dict(a=1000, b=1000, l=0))
        self.save(report)
        self.assertEqual(capacity.profile_summary(self.root)[1], 2)

    def test_stage_memory_and_work_windows_keep_their_own_denominators(self):
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 256 B reply | 0.100 | 0.200 | 0.300 | 0.400 | 0.500 | 0.600 |", output)
        # 40,000 measured heads. Redis also sees the 64 warm-up calls.
        # Actor busy time spans the 20.2 s scrape interval, including its edges.
        self.assertIn("| 4 MiB reply | 60.00 | 25.0% | 6.0 | 10.98 | 3.49 |", output)
        self.assertIn("| 1 MiB upload | 1.0 | 2.0 | 3.0 | 4.0 | 5.0 | 6.0 | 256.0 |", output)
        # Redis sees 40,064 requests. Derive the projections from the
        # original totals, before rounding to the displayed per-call values.
        self.assertIn("| 4 MiB reply | 120,000 | 126.25 | 252.5 | 21,965 | 7.0 |", output)

    def test_serial_time_can_exceed_the_budget_without_clipping(self):
        report = cpu_fixture("upload", "linux")
        step = report["steps"][0]
        step["metrics"].update(actorBusyFractionLowerBound=1)
        step["metrics"]["counters"]["actorBusyMicroseconds"] = 20_200_000
        step["redisScripts"].update(calls=40_064, microseconds=40_064 * 510)
        self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 1 MiB upload | 120,000 | 505.00 | 1,010.0 | 2,000 | 1,020.0 |", output)

    def test_no_intermediate_memory_sample_is_not_a_zero_peak(self):
        report = cpu_fixture("small", "linux")
        process = report["steps"][0]["processes"]["exitB"]
        del process["observations"], process["peakSampledRssKiB"]
        self.save(report)
        output, code = capacity.profile_summary(self.root)
        self.assertEqual(code, 0)
        self.assertIn("| 256 B reply | 1.0 | 2.0 | — | 4.0 | 5.0 | 6.0 | 256.0 |", output)

    def test_mac_and_linux_samples_are_never_pooled(self):
        for index, name in enumerate(capacity.PAYLOADS):
            self.save(cpu_fixture(name, "darwin"))
            output, code = capacity.profile_summary(self.root)
            self.assertEqual(code, 0 if index == 3 else 2)
        self.assertIn("macOS wall-clock samples, including waits", output)
        self.assertNotIn("Linux", output)

    def test_missing_or_inconsistent_evidence_never_prints_input(self):
        (self.root / "cpu-small" / "report.json").unlink()
        self.assertEqual(capacity.profile_summary(self.root)[1], 2)
        for change in (
            lambda r, s, d: r["binarySha256"].update({"tunnel-relay": "d" * 64}),
            lambda r, s, d: r["scriptSha256"].pop("http_load_profile.py"),
            lambda r, s, d: r.update(scriptSha256=[]),
            lambda r, s, d: r.update(generatorWorkers=4),
            lambda r, s, d: r.update(httpWindowKiB=512, relayQueueKiB=65536, exitQueueKiB=131072),
            lambda r, s, d: r.update(observer=None),
            lambda r, s, d: s.update(unknownPosts=1),
            lambda r, s, d: s["originReceipts"].update(a=19999),
            lambda r, s, d: s["pathTiming"].update(count=39999),
            lambda r, s, d: s.update(peakInFlight=11),
            lambda r, s, d: s["pathTiming"]["originMs"].update(mean=0.01),
            lambda r, s, d: s["metrics"]["optional"]["localProxy"].update(heads=40001),
            lambda r, s, d: s["metrics"]["optional"]["localProxy"]["stageMicroseconds"].pop("grant"),
            lambda r, s, d: s["metrics"]["optional"]["localProxy"]["stageMicroseconds"].update(head="private-error"),
            lambda r, s, d: s["metrics"]["optional"]["localProxy"]["stageMicroseconds"].update(grant=999999999),
            lambda r, s, d: s["metrics"]["counters"].update(actorCommands=True),
            lambda r, s, d: s["metrics"]["counters"].update(actorBusyMicroseconds=20200001),
            lambda r, s, d: s["metrics"].update(actorBusyFractionLowerBound=0.24),
            lambda r, s, d: s["metrics"].update(durationMs=0),
            lambda r, s, d: s["metrics"]["sampled"]["queueBytes"].update(peak=0),
            lambda r, s, d: s["redisScripts"].update(microseconds=-1),
            lambda r, s, d: s["redisScripts"].update(calls=0),
            lambda r, s, d: s["redisScripts"].update(calls=2**53),
            lambda r, s, d: s["processes"]["exitA"].update(peakSampledRssKiB=512),
            lambda r, s, d: s["processes"]["exitA"].pop("observations"),
            lambda r, s, d: s.update(generatorPeakRssKiB=float("inf")),
            lambda r, s, d: s["processes"]["relay"].update(cpuMs=float("nan")),
            lambda r, s, d: s.update(generatorCpuMs=True),
            lambda r, s, d: d.update(errors=["private-error"]),
            lambda r, s, d: d["targets"].pop("originB"),
            lambda r, s, d: d["targets"]["b"]["stacks"]["cpu"].update(samples=12),
            lambda r, s, d: d["targets"]["relay"]["stacks"]["cpu"]["cryptoGroups"].update(sha256=-1),
        ):
            with self.subTest(line=change.__code__.co_firstlineno):
                report = cpu_fixture("small", "linux")
                step = report["steps"][0]
                change(report, step, step["diagnostics"])
                self.save(report)
                output, code = capacity.profile_summary(self.root)
                self.assertEqual(code, 2)
                self.assertNotIn("private-error", output)
                self.assertNotIn("|", output)


class WindowComparisonTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "windows"

    def build_reports(self, *, match_queues=False, concurrency=False):
        from datetime import datetime, timedelta, timezone
        from itertools import product
        base = fixture("group")
        base.update(requireRotation=False, minExitRps=None, observer=None,
                    minRps=None, maxP95Ms=None, maxIntervalP95Ms=None, pathTiming=True)
        base["scriptSha256"] = capacity.comparison_scripts()
        start = datetime(2026, 12, 1, tzinfo=timezone.utc)
        for index, trial in enumerate(windows.cases(self.directory, concurrency=concurrency)):
            start_at = start + timedelta(minutes=(3 if concurrency else 1) * index)
            seconds, warmup = trial.seconds, trial.warmup
            group = trial.selector == "group"
            report = dict(base, startedAt=start_at.isoformat(), warmup=warmup, selector=trial.selector,
                          requestedSteps=len(trial.profiles) * len(trial.levels),
                          tunnelRttMs=trial.delay, plan=[], steps=[])
            if trial.kib > 128 or match_queues:
                report.update(httpWindowKiB=trial.kib, relayQueueKiB=65536, exitQueueKiB=131072)
            for phase, (profile, level) in enumerate(product(trial.profiles, trial.levels)):
                source = list(capacity.PAYLOADS).index(profile)
                # Keep B much faster so using the group total would select too few slots.
                speed = trial.kib
                if concurrency:
                    speed = {3:89, 6:90, 12:97, 24:100, 36:97, 48:80}[level // (2 if group else 1)]
                    if trial.number == 1 and speed == 89:
                        speed = 500  # An outlier must not affect the median.
                per_second = dict(a=speed, b=1200 if group else 0, l=0)
                exits = {k: v * seconds for k, v in per_second.items()}
                calls = sum(exits.values())
                grants = dict.fromkeys(windows.BUCKETS, 0)
                grants["le128" if trial.kib == 128 else str(trial.kib)] = calls
                metrics = dict(optional=dict(localProxy=dict(heads=calls)), httpInitialResponseWindows=grants,
                               sampled=dict(deviceSessions=dict(min=2, max=2), deviceSockets=dict(min=4, max=4)))
                report["plan"].append(dict(base["plan"][source], phase=phase, concurrency=level,
                                           seconds=seconds, warmup=warmup))
                intervals = [dict(second=i, exits=per_second, failed=0, ok=sum(per_second.values()))
                             for i in range(seconds)]
                timing = dict(count=calls)
                if concurrency:
                    means = dict(zip(capacity.PATH_STAGES, (1, 2, 1, 1, 3, 8), strict=True))
                    timing.update({k: dict(mean=v/2, max=v) for k, v in means.items()})
                    timing["slowest"] = dict(means=means, count=(calls + 19) // 20, cutoffMs=7)
                warm_b = warmup // 2 if group else 0
                report["steps"].append(dict(
                    base["steps"][source], phase=phase, concurrency=level, peakInFlight=level, intervals=intervals,
                    connections=0, reused=calls, originConnections=level,
                    warmupExits=dict(a=warmup-warm_b, b=warm_b, l=0), exitRps=per_second, rotations=dict(a=0, b=0),
                    exits=exits, elapsedMs=seconds * 1000, attempted=calls, ok=calls, metrics=metrics,
                    originReceipts={k: exits[k] for k in "ab"}, pathTiming=timing, redisScripts={}))
            trial.path.mkdir(parents=True)
            self.last = trial.path / "report.json"
            self.last.write_text(json.dumps(report))

    def test_concurrency_plan_rotates_all_positions_and_predecessors_per_route(self):
        trials = list(windows.cases(self.directory, concurrency=True))
        self.assertEqual(len(trials), 24)
        self.assertEqual(len({trial.path for trial in trials}), 24)
        with patch.object(windows.subprocess, "run") as run:
            windows.run(self.directory, Path("test-bin"), concurrency=True)
        for (args, options), trial in zip(run.call_args_list, trials, strict=True):
            cmd, = args
            self.assertTrue(options["check"])
            self.assertIn("local", cmd)
            for key, expected in (("steps", ",".join(map(str, trial.levels))), ("selector", trial.selector),
                                  ("seconds", "12"), ("warmup", "24"), ("http-window-kib", "512"),
                                  ("profiles", ",".join(trial.profiles)), ("generator-workers", "3"),
                                  ("rate", "2950"), ("out", str(trial.path)), ("tunnel-rtt-ms", str(trial.delay))):
                self.assertEqual(cmd[cmd.index("--" + key) + 1], expected)
        for selector in ("a", "group"):
            for delay in (0, 10):
                runs = [t for t in trials if (t.selector, t.delay) == (selector, delay)]
                self.assertEqual(Counter(t.profiles[0] for t in runs), {"upload":3, "download":3})
                expected = {3, 6, 12, 24, 36, 48} if selector == "a" else {6, 12, 24, 48, 72, 96}
                for position in zip(*(t.levels for t in runs), strict=True):
                    self.assertEqual(set(position), expected)
                pairs = [(a, b) for t in runs for a, b in zip(t.levels, t.levels[1:])]
                self.assertEqual(len(set(pairs)), 30)

    def test_concurrency_uses_the_lowest_level_at_ninety_percent_of_the_slower_exit_median(self):
        self.build_reports(concurrency=True)
        text = windows.concurrency_summary(self.directory)
        self.assertIn("288 steps", text)
        self.assertEqual(text.count("| **6** | 90.00 | 90.0% | 7.50 |"), 4)
        self.assertEqual(text.count("| **12** | 90.00 | 90.0% | 7.50 |"), 4)
        self.assertEqual(text.count("| 2.00 | 8.00 | 100.0% |"), 24)
        self.assertEqual(text.count("| 3.00 | 8.00 | 100.0% |"), 24)
        with self.assertRaises(FileNotFoundError):
            windows.summary(self.directory)

    def test_concurrency_refuses_an_incomplete_or_unrepresentative_pass(self):
        self.build_reports(concurrency=True)
        original = self.last.read_text()
        for field, value in (("failed", 1), ("recoveries", {"a":1, "b":0}), ("reused", 0),
                             ("connections", 1), ("concurrency", 128), ("originReceipts", {"a":0, "b":0}),
                             ("pathTiming", {"count":0}), ("rotations", {"a":1, "b":0})):
            with self.subTest(field=field):
                report = json.loads(original)
                report["steps"][-1][field] = value
                self.last.write_text(json.dumps(report))
                with self.assertRaises(ValueError):
                    windows.concurrency_summary(self.directory)
        self.last.unlink()
        with self.assertRaises(FileNotFoundError):
            windows.concurrency_summary(self.directory)

    def test_balanced_orders_and_isolation(self):
        with patch.object(windows.subprocess, "run") as run:
            windows.run(self.directory, Path("test-bin"))
            self.assertEqual(run.call_count, 36)
            for args, _ in run.call_args_list:
                command, = args
                self.assertIn("local", command)
                self.assertNotIn("--bundle", command)
                self.assertEqual(command[command.index("--bin-dir") + 1], "test-bin")
                label = Path(command[command.index("--out") + 1]).name
                kib = label.rsplit("-", 1)[1]
                if kib == "128":
                    self.assertNotIn("--http-window-kib", command)
                else:
                    self.assertEqual(command[command.index("--http-window-kib") + 1], kib)
            with self.assertRaises(FileExistsError):
                windows.run(self.directory, None)
        self.build_reports()
        result = windows.summary(self.directory)
        self.assertIn("144 steps", result)
        self.assertIn("start up to 2,950 calls/s", result)
        self.assertIn("| 30 ms | 4 MiB reply | 24 | 1,024 | 1,024.00 | 8.00× |", result)
        self.assertEqual(result.count("× |"), 36)
        with self.assertRaises(ValueError):
            windows.summary(self.directory, match_queues=True)

    def test_matched_queues_change_only_the_128_kib_control_and_cannot_mix_with_defaults(self):
        with patch.object(windows.subprocess, "run") as run:
            windows.run(self.directory, None, match_queues=True)
            self.assertEqual(run.call_count, 36)
            for args, _ in run.call_args_list:
                command, = args
                control = command[command.index("--out") + 1].endswith("-128")
                self.assertEqual("--match-http-queues" in command, control)
                self.assertEqual("--http-window-kib" in command, not control)
        self.build_reports(match_queues=True)
        self.assertIn("Every ceiling uses a 64 MiB queue", windows.summary(self.directory, match_queues=True))
        with self.assertRaises(ValueError):
            windows.summary(self.directory)

    def test_refuses_consistent_drivers_from_another_checkout(self):
        self.build_reports()
        changed = capacity.comparison_scripts()
        changed["http-load.cjs"] = "f" * 64
        with patch.object(windows.evidence, "comparison_scripts", return_value=changed):
            with self.assertRaises(ValueError):
                windows.summary(self.directory)

    def test_refuses_missing_mixed_or_unverified_results(self):
        self.build_reports()
        original = self.last.read_text()
        for field, value in (("binarySha256.tunnel-relay", "a" * 64), ("tunnelRttMs", 30),
                             ("startedAt", "2026-12-01T00:00:00+00:00"), ("httpWindowKiB", 1024),
                             ("startedAt", "2026-12-01T00:34:59+00:00"),
                             ("steps.0.connections", 1), ("steps.1.reused", 0),
                             ("steps.2.originConnections", 1000000), ("steps.3.recoveries.a", 1),
                             ("exitQueueKiB", 8192), ("steps.1.originReceipts.b", 0),
                             ("steps.2.metrics.httpInitialResponseWindows.1024", 1),
                             ("steps.3.latencyMs.p95", 0), ("steps.0.metrics.optional.localProxy.heads", 0)):
            with self.subTest(field=field):
                data = row = json.loads(original)
                *path, key = field.split(".")
                for part in path:
                    row = row[int(part)] if isinstance(row, list) else row[part]
                row[key] = value
                self.last.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    windows.summary(self.directory)
        self.last.unlink()
        with self.assertRaises(FileNotFoundError):
            windows.summary(self.directory)


class RoundTripTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name) / "round-trips"

    def build_reports(self):
        rows = list(round_trips.cases(self.directory))
        for index, (path, _, selector, leg, milliseconds) in enumerate(rows):
            path.mkdir(parents=True)
            (path / "report.json").write_text(json.dumps(
                round_trip_report(selector, leg, milliseconds, index)))
        return rows

    def test_cases_and_run_cover_all_ordered_round_trip_points(self):
        rows = list(round_trips.cases(self.directory))
        self.assertEqual(len(rows), 72)
        self.assertEqual({trial for _, trial, *_ in rows}, {1, 2, 3, 4})
        self.assertEqual({selector for _, _, selector, _, _ in rows}, {"group", "a"})
        points = Counter((leg, milliseconds) for _, _, _, leg, milliseconds in rows)
        self.assertEqual(set(points), {
            ("baseline", 0), ("caller", 10), ("caller", 30), ("caller", 60),
            ("tunnel", 10), ("tunnel", 30), ("tunnel", 60),
            ("redis", 2), ("redis", 5),
        })
        self.assertTrue(all(value == 8 for value in points.values()))

        with patch.object(round_trips.subprocess, "run") as run:
            round_trips.run(self.directory, Path("test-bin"))
            self.assertEqual(run.call_count, 72)
            expected = {str(path): (selector, leg, milliseconds)
                        for path, _, selector, leg, milliseconds in rows}
            for args, kwargs in run.call_args_list:
                (command,) = args
                self.assertTrue(kwargs["check"])
                output = command[command.index("--out") + 1]
                selector, leg, milliseconds = expected[output]
                self.assertEqual(command[command.index("--selector") + 1], selector)
                self.assertEqual(command[command.index("--requests") + 1], "96")
                self.assertEqual(command[command.index("--warmup") + 1], "8")
                self.assertEqual(command[command.index("--profiles") + 1], "small")
                self.assertEqual(command[command.index("--bin-dir") + 1], "test-bin")
                delay_flags = {"--caller-rtt-ms", "--tunnel-rtt-ms", "--redis-rtt-ms"}
                present = delay_flags & set(command)
                if leg == "baseline":
                    self.assertFalse(present)
                else:
                    flag = f"--{leg}-rtt-ms"
                    self.assertEqual(present, {flag})
                    self.assertEqual(command[command.index(flag) + 1], str(milliseconds))
            with self.assertRaises(FileExistsError):
                round_trips.run(self.directory, None)

    def test_summary_reconciles_all_reports_and_exposes_both_routes(self):
        self.build_reports()
        output = round_trips.summary(self.directory)
        self.assertIn("6,912", output)
        self.assertIn("Group", output)
        self.assertIn("Pinned A", output)
        self.assertIn("Tunnel (10 to 60 ms) | 2.00 | 2.00", output)
        self.assertIn("Redis (2 to 5 ms) | 5.00 | 3.00", output)
        self.assertIn("2 ms | Group | 6.00 | 50.00 | 1.25 | 0.50 | 1.75", output)
        self.assertIn("5 ms | Pinned A | 3.00 | 50.00 | 1.00 | 0.50 | 1.50", output)

    def test_service_cost_is_summed_before_taking_the_median(self):
        # Identity or grant can carry the expensive read. The sum of the
        # two column medians would hide its cost in this example.
        for path, trial, selector, leg, ms in self.build_reports():
            if (selector, leg, ms) != ("group", "redis", 2):
                continue
            report = path / "report.json"
            row = json.loads(report.read_text())
            stage = row["steps"][0]["metrics"]["optional"]["localProxy"]["stageMicroseconds"]
            stage.update(identity=96000 * (4 if trial == 1 else 1),
                         grant=96000 * (4 if trial == 2 else 1))
            report.write_text(json.dumps(row))
        output = round_trips.summary(self.directory)
        self.assertIn("2 ms | Group | 6.00 | 50.00 | 1.25 | 1.00 | 3.75", output)

    def test_refuses_consistent_drivers_from_another_checkout(self):
        self.build_reports()
        changed = capacity.comparison_scripts()
        del changed["http-load-metrics.cjs"]
        with patch.object(round_trips.evidence, "comparison_scripts", return_value=changed):
            with self.assertRaises(ValueError):
                round_trips.summary(self.directory)

    def test_timestamp_truncation_allows_a_subsecond_run_but_no_overlap_or_time_reversal(self):
        first = round_trip_report("a", "baseline", 0, 0)
        previous = capacity.verify_comparison_run(first, None)
        second = round_trip_report("a", "tunnel", 30, 0)
        after_second = capacity.verify_comparison_run(second, previous)
        with self.assertRaises(ValueError):
            capacity.verify_comparison_run(first, after_second)
        first["startedAt"] = "2026-11-30T23:59:59+00:00"
        with self.assertRaises(ValueError):
            capacity.verify_comparison_run(first, previous)

    def test_summary_rejects_mixed_build_delay_cold_receipt_rotation_phase_or_timing(self):
        rows = self.build_reports()
        target = next(path for path, _, selector, leg, milliseconds in rows
                      if selector == "group" and leg == "baseline" and milliseconds == 0)
        original = (target / "report.json").read_text()
        changes = (
            ("mixed build", lambda report: report["binarySha256"].update({"tunnel-relay": "d" * 64})),
            ("unexpected delay", lambda report: report.update(callerRttMs=10)),
            ("cold call", lambda report: report["steps"][0].update(connections=1, reused=95)),
            ("new origin connection", lambda report: report["steps"][0].update(originConnections=1)),
            ("unreported reuse", lambda report: report["steps"][0].pop("reused")),
            ("missing script", lambda report: report["steps"][0]["redisScripts"].update(calls=0)),
            ("script timer", lambda report: report["steps"][0]["redisScripts"].update(microseconds=-1)),
            ("missing stage", lambda report: report["steps"][0]["metrics"]["optional"][
                "localProxy"]["stageMicroseconds"].pop("selection")),
            ("inconsistent relay", lambda report: report["steps"][0]["metrics"]["optional"][
                "localProxy"]["stageMicroseconds"].update(identity=500000)),
            ("failed receipt", lambda report: report["steps"][0]["originReceipts"].update(a=47)),
            ("altered rotation", lambda report: report["steps"][0]["rotations"].update(a=1)),
            ("missing phase", lambda report: report["steps"][0].pop("phase")),
            ("inconsistent sum", lambda report: report["steps"][0]["pathTiming"]["uploadMs"].update(mean=1)),
            ("missing socket", lambda report: report["steps"][0]["metrics"]["sampled"]["deviceSockets"].update(min=3)),
            ("nonfinite timing", lambda report: report["steps"][0]["pathTiming"]["toOriginMs"].update(mean=float("nan"))),
        )
        for name, change in changes:
            with self.subTest(change=name):
                report = json.loads(original)
                change(report)
                (target / "report.json").write_text(json.dumps(report))
                with self.assertRaises((ValueError, KeyError)):
                    round_trips.summary(self.directory)


if __name__ == "__main__":
    unittest.main()
