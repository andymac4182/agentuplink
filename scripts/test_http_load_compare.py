"""Synthetic tests for the paired HTTP replay-hash report comparison."""
from importlib.util import module_from_spec, spec_from_file_location
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest


SPEC = spec_from_file_location("http_load_compare", Path(__file__).with_name("http-load-compare.py"))
COMPARE = module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


def report(algorithm, pair, profile_order, *, candidate_better=False, started=None):
    binaries = {
        "tunnel-relay": (("5" if algorithm == "sha256" else "b") * 64),
        "tunnel-exit-node": (("6" if algorithm == "sha256" else "c") * 64),
    }
    scripts = {name: "a" * 64 for name in COMPARE.SCRIPT_NAMES}
    plans = []
    steps = []
    for phase, profile in enumerate(profile_order):
        is_upload = profile == "upload"
        base_count = 100 if is_upload else 80
        count = base_count + pair * (2 if is_upload else 1)
        if algorithm == "blake3" and candidate_better:
            count += 10
        cpu_percent = 10.0 if is_upload else 8.0
        if algorithm == "blake3" and candidate_better:
            cpu_percent -= 1.0
        p95 = 40.0 if is_upload else 25.0
        if algorithm == "blake3" and candidate_better:
            p95 -= 2.0
        exits = {"a": count // 2, "b": count - count // 2, "l": 0}
        plans.append(
            dict(phase=phase, profile=profile, concurrency=12, warmup=64,
                 requests=0, seconds=18, rate=0)
        )
        steps.append(
            dict(
                phase=phase,
                profile=profile,
                uploadBytes=1048576 if is_upload else 0,
                downloadBytes=256 if is_upload else 4194304,
                concurrency=12,
                generatorWorkers=3,
                peakInFlight=12,
                elapsedMs=18_000,
                attempted=count,
                ok=count,
                failed=0,
                unknownPosts=0,
                errors={},
                failures=[],
                exits=exits,
                exitRps={key: value / 18 for key, value in exits.items()},
                warmupExits={"a": 32, "b": 32, "l": 0},
                originReceipts={"a": exits["a"], "b": exits["b"]},
                originAborted={"a": 0, "b": 0},
                originRejected={"a": 0, "b": 0},
                rotations={"a": 0, "b": 0},
                latencyMs={"p95": p95},
                rps=count / 18,
                intervals=[dict(second=0, ok=count, failed=0, exits=exits)],
                processes={
                    "relay": {"cpuPercent": cpu_percent},
                    "exitA": {"cpuPercent": cpu_percent},
                    "exitB": {"cpuPercent": cpu_percent},
                },
            )
        )
    return dict(
        schema=1,
        target="local",
        selector="group",
        connection="h2",
        h2WindowKiB=5120,
        generatorWorkers=3,
        observer=None,
        startedAt=started,
        status="pass",
        host={"os": "Darwin", "arch": "arm64", "cpus": 10},
        runtime={"node": "26.15.0", "python": "3.11.9"},
        binarySha256=binaries,
        scriptSha256=scripts,
        delayMs=0,
        tunnelRttMs=0,
        originClose=False,
        warmup=64,
        requestedSteps=2,
        requireRotation=False,
        maxP95Ms=None,
        maxIntervalP95Ms=None,
        minRps=None,
        minExitRps=None,
        plan=plans,
        steps=steps,
    )


def make_tree():
    temporary = tempfile.TemporaryDirectory()
    root = Path(temporary.name)
    (root / "builds.json").write_text(json.dumps({
        "sha256": {"tunnel-relay": "5" * 64, "tunnel-exit-node": "6" * 64},
        "blake3": {"tunnel-relay": "b" * 64, "tunnel-exit-node": "c" * 64},
    }))
    for pair in range(1, 9):
        order = ("download", "upload") if pair in (3, 4, 7, 8) else ("upload", "download")
        first = f"2026-12-18T00:{pair * 2:02d}:01+00:00"
        second = f"2026-12-18T00:{pair * 2 + 1:02d}:01+00:00"
        if pair % 2:
            times = {"sha256": first, "blake3": second}
        else:
            times = {"blake3": first, "sha256": second}
        for algorithm in ("sha256", "blake3"):
            directory = root / f"pair-{pair:02d}-{algorithm}"
            directory.mkdir()
            data = report(algorithm, pair, order, candidate_better=algorithm == "blake3", started=times[algorithm])
            (directory / "report.json").write_text(json.dumps(data))
    return temporary, root


class CompareTests(unittest.TestCase):
    def test_validates_and_summarizes_all_sixteen_reports(self):
        temporary, root = make_tree()
        self.addCleanup(temporary.cleanup)
        markdown = COMPARE.compare(root)
        self.assertIn("| 1 MiB upload | -5.801 | -17.6% | +9.2% | 8/8 | -5.0% | 1,824 |", markdown)
        self.assertIn("| 4 MiB reply | -3.708 | -21.8% | +11.8% | 8/8 | -8.0% | 1,432 |", markdown)
        self.assertNotIn("Darwin", markdown)
        self.assertNotIn("bbbb", markdown)

    def test_rejects_receipt_mismatch_without_printing_report_content(self):
        temporary, root = make_tree()
        self.addCleanup(temporary.cleanup)
        path = root / "pair-01-sha256" / "report.json"
        data = json.loads(path.read_text())
        data["steps"][0]["originReceipts"]["a"] += 1
        path.write_text(json.dumps(data))
        with self.assertRaises(ValueError):
            COMPARE.compare(root)

    def test_different_measurements_and_missing_cpu_cannot_be_compared(self):
        temporary, root = make_tree()
        self.addCleanup(temporary.cleanup)
        path = root / "pair-04-blake3" / "report.json"
        good = path.read_bytes()
        for keys, value in (
            (("host", "cpus"), 8), (("binarySha256", "tunnel-relay"), "a" * 64),
            (("scriptSha256", "http-load.py"), "b" * 64), (("delayMs",), 50),
            (("steps", 0, "downloadBytes"), 256), (("steps", 1, "unknownPosts"), 1),
            (("steps", 0, "rotations", "a"), 1),
            (("steps", 0, "intervals"), []), (("steps", 0, "elapsedMs"), 17000),
            (("steps", 0, "processes", "relay", "cpuPercent"), 0),
            (("steps", 1, "processes", "exitB", "cpuPercent"), float("nan")),
            (("plan", 0, "rate"), 100), (("steps", 1, "rps"), 1),
            (("pathTiming",), True), (("steps", 1, "pathTiming"), {}), (("steps", 1, "diagnostics"), {}),
            (("redisScripts",), {}), (("steps", 1, "redisScripts"), {}), (("diagnostics",), {}),
            (("redisRttMs",), 1),
        ):
            with self.subTest(keys=keys):
                data = json.loads(good)
                field = data
                for key in keys[:-1]:
                    field = field[key]
                field[keys[-1]] = value
                path.write_text(json.dumps(data))
                with self.assertRaises(ValueError):
                    COMPARE.compare(root)

    def test_rejects_wrong_run_order_and_main_uses_bounded_error(self):
        temporary, root = make_tree()
        self.addCleanup(temporary.cleanup)
        path = root / "pair-02-blake3" / "report.json"
        data = json.loads(path.read_text())
        data["startedAt"] = "2026-12-18T00:02:03+00:00"
        path.write_text(json.dumps(data))
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = COMPARE.main([str(root)])
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "Invalid or incomplete comparison evidence.\n")


if __name__ == "__main__":
    unittest.main()
