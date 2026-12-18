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

    def test_queue_and_delay_overrides_are_not_a_fixed_capacity_run(self):
        for key in ("relayQueueKiB", "exitQueueKiB", "callerRttMs", "redisRttMs", "pathTiming", "redisScripts", "diagnostics"):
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


if __name__ == "__main__":
    unittest.main()
