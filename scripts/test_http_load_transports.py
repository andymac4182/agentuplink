"""Synthetic tests for the offline direct-transport comparison."""

from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest


SPEC = spec_from_file_location("http_load_transports", Path(__file__).with_name("http-load-transports.py"))
COMPARE = module_from_spec(SPEC)
SPEC.loader.exec_module(COMPARE)


def report(transport, *, count=3000, cpu=900.0, started="2026-12-22T00:00:00+00:00",
           threshold_failure=None):
    duration = 30_000.0
    scripts = {name: "a" * 64 for name in COMPARE.REQUIRED_SCRIPTS}
    if transport == "masque":
        scripts[COMPARE.UDP_HELPER] = "b" * 64
    failures = [] if threshold_failure is None else [threshold_failure]
    if threshold_failure == "BELOW_MIN_EXIT_RPS":
        status = "fail"
    else:
        status = "fail" if failures else "pass"
    exits = {"a": count, "b": 0, "l": 0}
    plan = [dict(phase=0, profile="small", concurrency=232, warmup=64, requests=0, seconds=30, rate=1120)]
    step = dict(
        phase=0,
        profile="small",
        uploadBytes=0,
        downloadBytes=256,
        concurrency=232,
        elapsedMs=duration,
        attempted=count,
        ok=count,
        failed=0,
        unknownPosts=0,
        errors={},
        failures=failures,
        rps=count * 1000 / duration,
        exits=exits,
        exitRps={key: value * 1000 / duration for key, value in exits.items()},
        warmupExits={"a": 64, "b": 0, "l": 0},
        originReceipts={"a": count, "b": 0},
        originAborted={"a": 0, "b": 0},
        originRejected={"a": 0, "b": 0},
        rotations={"a": 0, "b": 0},
        recoveries={"a": 0, "b": 0},
        latencyMs={"p50": 200.0, "p95": 250.0, "p99": 355.25},
        processes={"relay": {"cpuMs": cpu}, "exitA": {"cpuMs": cpu / 2}},
        intervals=[dict(second=0, ok=count, failed=0, exits=exits)],
        metrics={
            "httpOpenings": {"early_data": count},
            "counters": {"rotation": {"freezeHoldHeld": 0, "freezeHoldReleased": {"commit": 0}}},
            "sampled": {"sessionsRotating": {"min": 0, "max": 0},
                        "sessionsOwnerWriteUnknown": {"min": 0, "max": 0}},
        },
    )
    if transport == "masque":
        direction = dict(maxPendingChunks=20, maxPendingBytes=30_000, fullEvents=0,
                         maxLateMs=4.0, droppedDatagrams=0, droppedBytes=0)
        tunnel_delay = dict(chunkBytes=65535, queueChunks=65536, queueBytes=64 * 1024 * 1024,
                            profiles={"small": dict(connections=4, socketStartMs=[0.0, 1.0, 2.0, 3.0],
                                                     toRelay=direction, toExit=deepcopy(direction))})
    else:
        direction = dict(maxPendingChunks=20, maxPendingBytes=30_000, fullEvents=0, maxLateMs=4.0)
        tunnel_delay = dict(chunkBytes=65536, queueChunks=4096, queueBytes=64 * 1024 * 1024,
                            profiles={"small": dict(connections=4, socketStartMs=[0.0, 1.0, 2.0, 3.0],
                                                     toRelay=direction, toExit=deepcopy(direction))})
    return dict(
        schema=1,
        target="local",
        selector="a",
        connection="h2",
        h2WindowKiB=5120,
        generatorWorkers=4,
        observer=None,
        startedAt=started,
        status=status,
        host={"os": "Darwin", "arch": "arm64", "cpus": 10},
        runtime={"node": "26.15.1", "python": "3.14.5"},
        binarySha256={"tunnel-relay": "c" * 64, "tunnel-exit-node": "d" * 64},
        scriptSha256=scripts,
        delayMs=0,
        tunnelRttMs=200,
        tunnelTransport=transport,
        originClose=False,
        warmup=64,
        requestedSteps=1,
        requireRotation=False,
        maxP95Ms=None,
        maxIntervalP95Ms=None,
        minRps=None,
        minExitRps=70.0,
        minEarlyPercent=99,
        httpOpenProfile="small-256",
        httpOpenReservations=True,
        httpWindowLargePool=True,
        httpWindowKiB=1024,
        relayQueueKiB=65536,
        exitQueueKiB=131072,
        pathTiming=True,
        plan=plan,
        steps=[step],
        tunnelDelay=tunnel_delay,
    )


def save_reports(reports):
    temporary = tempfile.TemporaryDirectory()
    paths = []
    for index, data in enumerate(reports):
        path = Path(temporary.name) / f"report-{index}.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        paths.append(path)
    return temporary, paths


class TransportComparisonTests(unittest.TestCase):
    def test_accepts_rotated_one_round_and_reports_fixed_metrics(self):
        data = [report("masque", count=1800, threshold_failure="BELOW_MIN_EXIT_RPS"),
                report("websocket", count=3000), report("masque-h2", count=2400)]
        temporary, paths = save_reports(data)
        self.addCleanup(temporary.cleanup)
        output = COMPARE.compare(paths)
        self.assertIn("Direct HTTP transport comparison (1 round)", output)
        self.assertIn("| websocket | 1 | 100.000 | 200.000 | 250.000 | 355.250 |", output)
        self.assertIn("| masque-h2 | 1 | 80.000", output)
        self.assertIn("| masque | 1 | 60.000", output)
        self.assertIn("confirmed all 7,200 successful requests.", output)
        self.assertNotIn(str(temporary.name), output)

    def test_groups_three_rotated_rounds_and_allows_threshold_only_miss(self):
        reports = []
        orders = (("masque", "websocket", "masque-h2"),
                  ("masque-h2", "masque", "websocket"),
                  ("websocket", "masque-h2", "masque"))
        counts = {"websocket": (3000, 3300, 3600), "masque-h2": (2400, 2700, 3000),
                  "masque": (1800, 2100, 2400)}
        for round_index, order in enumerate(orders):
            for transport in order:
                miss = "BELOW_MIN_EXIT_RPS" if transport == "masque" and round_index == 0 else None
                reports.append(report(transport, count=counts[transport][round_index],
                                      cpu=900 + round_index * 30, threshold_failure=miss,
                                      started=f"2026-12-22T00:0{round_index}:00+00:00"))
        temporary, paths = save_reports(reports)
        self.addCleanup(temporary.cleanup)
        output = COMPARE.compare(paths)
        self.assertIn("Direct HTTP transport comparison (3 rounds)", output)
        self.assertIn("200 ms of added tunnel RTT, 232 concurrent requests and a 30-second measurement period", output)
        self.assertIn("| websocket | 3 | 110.000", output)
        self.assertIn("| masque-h2 | 3 | 90.000", output)
        self.assertIn("| masque | 3 | 70.000", output)
        self.assertIn("BELOW_MIN_EXIT_RPS 1/3", output)
        self.assertIn("confirmed all 24,300 successful requests.", output)

    def test_rejects_transport_identity_and_measurement_failures(self):
        base = [report("websocket"), report("masque-h2"), report("masque")]
        changes = (
            (("target",), "hosted"),
            (("host", "cpus"), 8),
            (("binarySha256", "tunnel-relay"), "e" * 64),
            (("plan", 0, "rate"), 999),
            (("tunnelRttMs",), 100),
            (("steps", 0, "failed"), 1),
            (("steps", 0, "latencyMs", "p99"), 245.0),
            (("steps", 0, "latencyMs", "p99"), None),
            (("steps", 0, "unknownPosts"), 1),
            (("steps", 0, "originReceipts", "a"), 1),
            (("steps", 0, "recoveries", "a"), 1),
            (("steps", 0, "metrics", "counters", "rotation", "freezeHoldHeld"), 1),
            (("steps", 0, "metrics", "httpOpenings", "early_data"), 1),
            (("steps", 0, "intervals", 0, "ok"), 1),
            (("plan", 0, "seconds"), 0),
            (("steps", 0, "failures"), ["REQUEST_ERRORS"]),
            (("steps", 0, "processes", "relay", "cpuMs"), None),
        )
        for keys, value in changes:
            with self.subTest(keys=keys):
                data = deepcopy(base)
                target = data[0]
                for key in keys[:-1]:
                    target = target[key]
                target[keys[-1]] = value
                temporary, paths = save_reports(data)
                self.addCleanup(temporary.cleanup)
                with self.assertRaises(ValueError):
                    COMPARE.compare(paths)

    def test_accepts_zero_rtt_without_threshold_fields(self):
        data = [report("websocket"), report("masque-h2"), report("masque")]
        for item in data:
            item["tunnelRttMs"] = 0
            item.pop("minExitRps")
            item.pop("minEarlyPercent")
            item.pop("tunnelDelay")
            if item["tunnelTransport"] == "masque":
                item["scriptSha256"].pop(COMPARE.UDP_HELPER)
        temporary, paths = save_reports(data)
        self.addCleanup(temporary.cleanup)
        self.assertIn("0 ms of added tunnel RTT", COMPARE.compare(paths))

    def test_rejects_repeated_file_and_repeated_transport_trial(self):
        data = [report("websocket"), report("masque-h2"), report("masque")]
        temporary, paths = save_reports(data)
        self.addCleanup(temporary.cleanup)
        with self.assertRaises(ValueError):
            COMPARE.compare([paths[0], paths[0], paths[2]])
        nine = []
        for start in ("2026-12-22T00:00:00Z", "2026-12-22T10:00:00+10:00",
                      "2026-12-22T00:05:00Z"):
            for row in data:
                nine.append(dict(row, startedAt=start))
        temporary2, paths2 = save_reports(nine)
        self.addCleanup(temporary2.cleanup)
        with self.assertRaises(ValueError):
            COMPARE.compare(paths2)

    def test_main_reports_only_a_bounded_error(self):
        missing = "/synthetic/private/report.json"
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = COMPARE.main([missing, missing, missing])
        self.assertEqual(status, 2)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "Invalid or incomplete transport comparison evidence.\n")
        self.assertNotIn(missing, errors.getvalue())


if __name__ == "__main__":
    unittest.main()
