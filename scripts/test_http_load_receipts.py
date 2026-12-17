"""Focused receipt protocol and fail-fast tests; no operator bundle or network."""
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import io
import unittest

spec = spec_from_file_location("http_load", Path(__file__).with_name("http-load.py"))
load = module_from_spec(spec)
spec.loader.exec_module(load)


SUMMARY = {
    "invalid": 0,
    "phases": {
        "0": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
        "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
    },
}


class FakeInput:
    def __init__(self):
        self.writes = []

    def write(self, value):
        self.writes.append(value)

    def flush(self):
        pass


class FakeProcess:
    def __init__(self, lines):
        self.stdin = FakeInput()
        self.stdout = io.BytesIO(b"".join(lines))
        self.returncode = 0
        self.waited = False

    def poll(self):
        return None

    def wait(self, timeout=None):
        self.waited = True
        return self.returncode


class FakeOrigin:
    def __init__(self, summary=SUMMARY):
        self.summary = summary
        self.snapshots = 0
        self.finishes = 0

    def snapshot(self):
        self.snapshots += 1
        return self.summary

    def finish(self):
        self.finishes += 1
        return self.summary


def step(phase=0, failures=None):
    return {
        "phase": phase,
        "profile": "small",
        "concurrency": 1,
        "attempted": 1,
        "ok": 1,
        "failed": 0,
        "exits": {"a": 1, "b": 0, "l": 0},
        "intervals": [{"second": 0, "ok": 1, "failed": 0, "p95Ms": 1}],
        "errors": {},
        "failures": list(failures or []),
    }


class ReceiptProtocol(unittest.TestCase):
    def test_origin_commands_are_exact_and_summaries_are_bounded(self):
        payload = (b'{"invalid":0,"phases":{}}\n' * 2)
        process = FakeProcess([payload.splitlines(keepends=True)[0], payload.splitlines(keepends=True)[1]])
        origin = load.Origin.__new__(load.Origin)
        origin.child = SimpleNamespace(process=process)
        origin.finished = False
        origin.last_summary = None
        with patch.object(load.select, "select", return_value=([process.stdout], [], [])):
            self.assertEqual(origin.snapshot(), {"invalid": 0, "phases": {}})
            self.assertEqual(origin.finish(), {"invalid": 0, "phases": {}})
        self.assertEqual(process.stdin.writes, [b"snapshot\n", b"finish\n"])
        self.assertTrue(process.waited)

    def test_reconciliation_does_not_duplicate_fixed_failures(self):
        duplicate = {
            "invalid": 0,
            "phases": {
                "0": {"received": 2, "unique": 1, "duplicates": 1, "connections": 1},
                "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
            },
        }
        item = step()
        origins = {"a": duplicate, "b": SUMMARY}
        load.reconcile([item], origins, 2)
        load.reconcile([item], origins, 2)
        self.assertEqual(item["failures"], ["DUPLICATE_RECEIPT", "RECEIPT_MISMATCH"])

    def test_reconciliation_checks_per_exit_warmup_receipts(self):
        item = step()
        item["warmupExits"] = {"a": 2, "b": 0, "l": 0}
        origins = {
            "a": {"invalid": 0, "phases": {
                "0": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
                "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
            }},
            "b": {"invalid": 0, "phases": {
                "0": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
                "50": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
            }},
        }
        load.reconcile([item], origins, 2)
        self.assertNotIn("RECEIPT_MISMATCH", item["failures"])


class LocalProfileStops(unittest.TestCase):
    def setUp(self):
        self.layout = SimpleNamespace(
            group_id="group", client_a_id="a", client_b_id="b", service_id="service",
            consumer_port=1, consumer_ca=SimpleNamespace(read_text=lambda: "ca"), root=Path("/tmp"),
        )
        process = SimpleNamespace(poll=lambda: None)
        self.process = SimpleNamespace(process=process, poll=process.poll)
        self.origins = {"a": FakeOrigin(), "b": FakeOrigin()}
        self.stack = SimpleNamespace(
            metrics=2, status=self.origins, redis=self.process, relay=self.process,
            clients={"a": self.process, "b": self.process}, start=lambda: None,
            cleanup=lambda: None, probe=lambda name: f"local-demo-{name}",
            snapshots=lambda: {"a": ("a", 1, 0), "b": ("b", 1, 0)},
        )
        self.args = SimpleNamespace(
            target="local", warmup=2, delay_ms=0, origin_close=False,
            selector="group", require_rotation=False, connection="reuse", observer=None, generator_workers=1,
        )
        self.report = {"selector": "group", "steps": []}
        self.stage_one = {"phase": 0, "profile": "small", "concurrency": 1,
                          "warmup": 2, "requests": 1, "seconds": 0, "rate": 0}
        self.stage_two = {"phase": 1, "profile": "small", "concurrency": 1,
                          "warmup": 2, "requests": 1, "seconds": 0, "rate": 0}

    def run_profile(self, results, stages, wait_side_effect=None):
        snapshots = []
        for _ in stages:
            snapshots.extend([{"a": ("a", 1, 0), "b": ("b", 1, 0)},
                              {"a": ("a", 1, 0), "b": ("b", 1, 0)}])
        self.stack.snapshots = lambda: snapshots.pop(0)
        with patch.object(load, "LoadStack", return_value=self.stack), \
             patch.object(load.demo, "fresh_token", return_value=b"token"), \
             patch.object(load, "process_snapshot", return_value=(0, {})), \
             patch.object(load, "report_step"), \
             patch.object(load, "reconcile"), \
             patch.object(load, "measure", side_effect=results), \
             patch.object(load.demo, "_wait_for", side_effect=wait_side_effect):
            return load.local_profile(self.args, stages, self.report, "small", self.layout)

    def test_fixed_failure_stops_before_next_step_but_finishes_both_origins(self):
        first = step(failures=["SESSION_CHANGED"])
        second = step(phase=1)
        result = self.run_profile([first, second], [self.stage_one, self.stage_two])
        self.assertFalse(result)
        self.assertEqual(len(self.report["steps"]), 1)
        self.assertEqual(self.origins["a"].snapshots, 1)
        self.assertEqual(self.origins["b"].snapshots, 1)
        self.assertEqual(self.origins["a"].finishes, 1)
        self.assertEqual(self.origins["b"].finishes, 1)

    def test_threshold_failure_continues(self):
        first = step(failures=["ABOVE_MAX_P95"])
        second = step(phase=1)
        result = self.run_profile([first, second], [self.stage_one, self.stage_two])
        self.assertTrue(result)
        self.assertEqual(len(self.report["steps"]), 2)

    def test_postflight_failure_still_finalizes_receipts(self):
        self.stack.probe = lambda _name: (_ for _ in ()).throw(RuntimeError("fixture"))
        first = step()
        result = self.run_profile([first], [self.stage_one], wait_side_effect=RuntimeError("postflight"))
        self.assertFalse(result)
        self.assertIn("POSTFLIGHT_FAILED", self.report["steps"][0]["failures"])
        self.assertEqual(self.origins["a"].finishes, 1)
        self.assertEqual(self.origins["b"].finishes, 1)


if __name__ == "__main__":
    unittest.main()
