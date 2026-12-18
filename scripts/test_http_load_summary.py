"""Capacity report reconciliation without live resources."""
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import tempfile
import unittest

spec = spec_from_file_location("summary", Path(__file__).with_name("http-load-summary.py"))
capacity = module_from_spec(spec)
spec.loader.exec_module(capacity)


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
            intervals=intervals, rotations=dict(a=int(group), b=int(group)),
            originReceipts={k: exits[k] for k in "ab"}, originAborted=dict(a=0, b=0), originRejected=dict(a=0, b=0),
        ))
    return dict(schema=1, target="local", selector=selector, connection="h2", status="pass",
                steps=steps, plan=plans, warmup=64, requestedSteps=4, minExitRps=1000, requireRotation=group,
                originClose=False, delayMs=0, tunnelRttMs=0, generatorWorkers=3,
                binarySha256={"tunnel-relay": "b" * 64, "tunnel-exit-node": "c" * 64},
                scriptSha256={k: "a" * 64 for k in ("http-load.py", "http-load.cjs", "http-load-origin.cjs")},
                h2WindowKiB=5120, host=dict(os="Linux", arch="aarch64", cpus=4),
                runtime=dict(node="test", python="test"))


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

    def test_does_not_report_inconsistent_evidence_or_print_arbitrary_strings(self):
        for field, value in [
            ("failures", ["not-a-public-label"]), ("originAborted", {"a": 0, "b": 1}),
            ("originReceipts", {"a": 335001, "b": 334999}), ("failed", 1), ("unknownPosts", 1),
            ("intervals", []), ("rotations", {"a": 1, "b": 0}), ("exitRps", {"a": 999, "b": 1000}),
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
        for key in ("relayQueueKiB", "exitQueueKiB", "callerRttMs", "redisRttMs",
                    "exitStartGapSeconds", "pathTiming", "redisScripts", "diagnostics"):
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


if __name__ == "__main__":
    unittest.main()
