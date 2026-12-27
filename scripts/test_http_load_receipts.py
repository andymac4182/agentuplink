"""Focused receipt protocol and fail-fast tests; no operator bundle or network."""
from importlib.util import module_from_spec, spec_from_file_location
import json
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


def response_summary(*, client_errors=0, dropped_connections=0, counters=None):
    phases = {
        "0": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
        "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
    }
    counters = counters or {"0": [1, 1, 0, 0], "50": [2, 2, 0, 0]}
    return {"invalid": 0, "aborted": 0, "rejected": 0, "phases": phases,
            "responseCounters": {"clientErrors": client_errors,
                                  "droppedConnections": dropped_connections,
                                  "phases": counters}}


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
            self.assertIsNone(origin.last_delta)
            self.assertEqual(origin.finish(), {"invalid": 0, "phases": {}})
        self.assertEqual(process.stdin.writes, [b"snapshot\n", b"finish\n"])
        self.assertTrue(process.waited)

    def test_origin_counter_deltas_do_not_repeat_lifetime_totals(self):
        lines = [
            b'{"invalid":1,"aborted":1,"rejected":2,"phases":{}}\n',
            b'{"invalid":1,"aborted":1,"rejected":2,"phases":{}}\n',
        ]
        process = FakeProcess(lines)
        origin = load.Origin.__new__(load.Origin)
        origin.child = SimpleNamespace(process=process)
        origin.finished = False
        with patch.object(load.select, "select", return_value=([process.stdout], [], [])):
            origin.snapshot()
            self.assertEqual(origin.last_delta, {"invalid": 1, "aborted": 1, "rejected": 2})
            origin.finish()
        self.assertEqual(origin.last_delta, {"invalid": 0, "aborted": 0, "rejected": 0})

    def test_response_counter_snapshot_can_be_incomplete_but_finish_must_be_terminal(self):
        lines = [
            (json.dumps(response_summary(client_errors=2, dropped_connections=1,
                                         counters={"0": [1, 0, 0, 0], "50": [2, 1, 0, 0]})
                       ).encode() + b"\n"),
            (json.dumps(response_summary(client_errors=2, dropped_connections=1)).encode() + b"\n"),
        ]
        process = FakeProcess(lines)
        origin = load.Origin.__new__(load.Origin)
        origin.child = SimpleNamespace(process=process)
        origin.finished = False
        with patch.object(load.select, "select", return_value=([process.stdout], [], [])):
            origin.snapshot()
            self.assertEqual(origin.last_response_delta, {"clientErrors": 2, "droppedConnections": 1})
            origin.finish()
        self.assertEqual(origin.last_response_delta, {"clientErrors": 0, "droppedConnections": 0})

    def test_response_counter_schema_is_bounded_and_disappearing_data_fails_closed(self):
        base = response_summary()
        invalid = [
            {**base, "responseCounters": {"clientErrors": 0, "droppedConnections": 0,
                                           "phases": {"0": [2, 1, 0, 0], "50": [2, 2, 0, 0]}}},
            {**base, "responseCounters": {"clientErrors": 0, "droppedConnections": 0,
                                           "phases": {"0": [1, 1, 0], "50": [2, 2, 0, 0]}}},
            {**base, "responseCounters": {"clientErrors": 0, "droppedConnections": 0,
                                           "phases": {"0": [1, 0, 0, 0], "50": [2, 1, 0, 0]}}},
        ]
        for summary in invalid[:2]:
            with self.subTest(summary=summary), self.assertRaises(load.LoadError):
                load.validated_response_counters(summary)
        with self.assertRaises(load.LoadError):
            load.validated_response_counters(invalid[2], final=True)

        process = FakeProcess([(json.dumps(response_summary()).encode() + b"\n"),
                               (json.dumps(SUMMARY).encode() + b"\n")])
        origin = load.Origin.__new__(load.Origin)
        origin.child = SimpleNamespace(process=process)
        origin.finished = False
        with patch.object(load.select, "select", return_value=([process.stdout], [], [])):
            origin.snapshot()
            with self.assertRaises(load.LoadError):
                origin.finish()

    def test_response_events_and_phase_totals_never_regress(self):
        origin = load.Origin.__new__(load.Origin)
        origin.track_responses = True
        with self.assertRaises(load.LoadError):
            origin._response_delta(None)
        origin.last_responses = load.validated_response_counters(response_summary(client_errors=2))
        for snapshot in (response_summary(client_errors=1),
                         response_summary(client_errors=2, counters={"0": [1, 0, 0, 1], "50": [2, 2, 0, 0]})):
            with self.assertRaises(load.LoadError):
                origin._response_delta(load.validated_response_counters(snapshot))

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
        self.assertNotIn("originAborted", item)
        self.assertNotIn("originRejected", item)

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

    def test_invalid_summary_keeps_receipts_and_adds_per_origin_diagnostics(self):
        item = step()
        origins = {
            "a": {"invalid": 1, "phases": {
                "0": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
                "50": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
            }},
            "b": {"invalid": 0, "phases": {
                "0": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
                "50": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
            }},
        }
        deltas = {
            "a": {"invalid": 1, "aborted": 1, "rejected": 2},
            "b": {"invalid": 0, "aborted": 0, "rejected": 0},
        }
        load.reconcile([item], origins, 2, deltas)
        self.assertEqual(item["originReceipts"], {"a": 1, "b": 0})
        self.assertEqual(item["originConnections"], 1)
        self.assertEqual(item["originAborted"], {"a": 1, "b": 0})
        self.assertEqual(item["originRejected"], {"a": 2, "b": 0})
        self.assertIn("RECEIPT_RECONCILIATION_FAILED", item["failures"])

    def test_repeated_reconciliation_applies_counter_delta_only_to_current_step(self):
        first = step()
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
        load.reconcile([first], origins, 2,
                       {"a": {"invalid": 0, "aborted": 1, "rejected": 0},
                        "b": {"invalid": 0, "aborted": 0, "rejected": 0}})
        second = step(phase=1)
        origins["a"]["phases"].update({
            "1": {"received": 1, "unique": 1, "duplicates": 0, "connections": 1},
            "51": {"received": 2, "unique": 2, "duplicates": 0, "connections": 1},
        })
        origins["b"]["phases"].update({
            "1": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
            "51": {"received": 0, "unique": 0, "duplicates": 0, "connections": 0},
        })
        load.reconcile([first, second], origins, 2,
                       {"a": {"invalid": 0, "aborted": 0, "rejected": 0},
                        "b": {"invalid": 0, "aborted": 0, "rejected": 0}})
        self.assertEqual(first["originAborted"], {"a": 1, "b": 0})
        self.assertEqual(second["originAborted"], {"a": 0, "b": 0})

    def test_same_step_deltas_accumulate_and_zero_final_delta_preserves_totals(self):
        item = step()
        origins = {label: {"invalid": 0, "phases": {
            "0": {"received": 1 if label == "a" else 0, "unique": 1 if label == "a" else 0,
                   "duplicates": 0, "connections": 1 if label == "a" else 0},
            "50": {"received": 2 if label == "a" else 0, "unique": 2 if label == "a" else 0,
                    "duplicates": 0, "connections": 1 if label == "a" else 0},
        }} for label in "ab"}
        zero = {"invalid": 0, "aborted": 0, "rejected": 0}
        load.reconcile([item], origins, 2,
                       {"a": {"invalid": 0, "aborted": 1, "rejected": 1}, "b": zero})
        load.reconcile([item], origins, 2,
                       {"a": {"invalid": 0, "aborted": 2, "rejected": 1}, "b": zero})
        self.assertEqual(item["originAborted"], {"a": 3, "b": 0})
        self.assertEqual(item["originRejected"], {"a": 2, "b": 0})
        load.reconcile([item], origins, 2, {"a": zero, "b": zero})
        self.assertEqual(item["originAborted"], {"a": 3, "b": 0})
        self.assertEqual(item["originRejected"], {"a": 2, "b": 0})

    def test_rejection_including_capacity_refusal_fails_without_invalid_or_abort(self):
        item = step()
        origins = {label: {"invalid": 0, "phases": {
            "0": {"received": 1 if label == "a" else 0, "unique": 1 if label == "a" else 0,
                   "duplicates": 0, "connections": 1 if label == "a" else 0},
            "50": {"received": 2 if label == "a" else 0, "unique": 2 if label == "a" else 0,
                    "duplicates": 0, "connections": 1 if label == "a" else 0},
        }} for label in "ab"}
        # The origin counts a 429 as rejected while preserving legacy invalid=0.
        load.reconcile([item], origins, 2,
                       {"a": {"invalid": 0, "aborted": 0, "rejected": 1},
                        "b": {"invalid": 0, "aborted": 0, "rejected": 0}})
        self.assertIn("RECEIPT_RECONCILIATION_FAILED", item["failures"])

    def test_response_counters_map_measured_phase_and_step_local_deltas(self):
        item = step()
        origins = {
            "a": response_summary(client_errors=3, dropped_connections=2,
                                  counters={"0": [1, 1, 0, 0], "50": [2, 2, 0, 0]}),
            "b": response_summary(counters={"0": [0, 0, 0, 0], "50": [0, 0, 0, 0]}),
        }
        load.reconcile([item], origins, 2,
                       response_deltas={"a": {"clientErrors": 3, "droppedConnections": 2},
                                        "b": {"clientErrors": 0, "droppedConnections": 0}})
        self.assertEqual(item["originResponses"], {
            "a": {"heads": 1, "finished": 1, "closedBeforeHead": 0, "closedAfterHead": 0},
            "b": {"heads": 0, "finished": 0, "closedBeforeHead": 0, "closedAfterHead": 0},
        })
        self.assertEqual(item["originClientErrors"], {"a": 3, "b": 0})
        self.assertEqual(item["originDroppedConnections"], {"a": 2, "b": 0})
        load.reconcile([item], origins, 2,
                       response_deltas={"a": {"clientErrors": 0, "droppedConnections": 0},
                                        "b": {"clientErrors": 0, "droppedConnections": 0}})
        self.assertEqual(item["originClientErrors"], {"a": 3, "b": 0})

    def test_response_counters_preserve_all_zero_measured_phases(self):
        item = step()
        item.update(ok=0, attempted=0, exits={"a": 0, "b": 0, "l": 0})
        idle = response_summary(counters={"50": [0, 0, 0, 0]})
        del idle["phases"]["0"]
        origins = {"a": response_summary(counters={"0": [0, 0, 0, 0], "50": [0, 0, 0, 0]}),
                   "b": idle}
        load.reconcile([item], origins, 2,
                       response_deltas={"a": {"clientErrors": 0, "droppedConnections": 0},
                                        "b": {"clientErrors": 0, "droppedConnections": 0}})
        self.assertEqual(item["originResponses"], {
            "a": {"heads": 0, "finished": 0, "closedBeforeHead": 0, "closedAfterHead": 0},
            "b": {"heads": 0, "finished": 0, "closedBeforeHead": 0, "closedAfterHead": 0},
        })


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
            metrics=2, status=self.origins, redis=self.process, relay=self.process, fleet=None,
            clients={"a": self.process, "b": self.process}, start=lambda: None,
            cleanup=lambda: None, probe=lambda name: f"local-demo-{name}",
            snapshots=lambda: {"a": ("a", 1, 0, 0), "b": ("b", 1, 0, 0)},
        )
        self.args = SimpleNamespace(
            body_zstd=None,
            tcp_slow_start=None,
            tcp_congestion="system",
            target="local", http_open_profile=None, warmup=2, delay_ms=0, caller_rtt_ms=0, origin_close=False, path_timing=False,
            selector="group", require_rotation=False, connection="reuse", observer=None, generator_workers=1,
            exit_start_gap_seconds=None, fleet=None,
        )
        self.report = {"selector": "group", "steps": []}
        self.stage_one = {"phase": 0, "profile": "small", "concurrency": 1,
                          "warmup": 2, "requests": 1, "seconds": 0, "rate": 0}
        self.stage_two = {"phase": 1, "profile": "small", "concurrency": 1,
                          "warmup": 2, "requests": 1, "seconds": 0, "rate": 0}

    def run_profile(self, results, stages, wait_side_effect=None):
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

    def test_probe_failure_retains_request_failures_and_finalizes_origins(self):
        first = dict(step(failures=["REQUEST_ERRORS"]), elapsedMs=1100)
        self.report["redisProbe"] = True
        with patch("http_load_redis_probe.RedisProbe") as constructor:
            probe = constructor.return_value.__enter__.return_value
            probe.summary.side_effect = RuntimeError("private observation")
            result = self.run_profile([first, step(phase=1)], [dict(self.stage_one, seconds=1), self.stage_two])
        self.assertFalse(result)
        constructor.assert_called_once()
        probe.summary.assert_called_once_with(1100, 1, 1)
        self.assertEqual(self.report["steps"], [first])
        self.assertIn("REQUEST_ERRORS", first["failures"])
        self.assertIn("REDIS_PROBE_UNAVAILABLE", first["failures"])
        self.assertEqual(first["redisProbeFailure"], "collector")
        self.assertNotIn("private observation", repr(self.report))
        self.assertEqual([self.origins[x].finishes for x in "ab"], [1, 1])

    def test_threshold_failure_continues(self):
        first = step(failures=["ABOVE_MAX_P95"])
        second = step(phase=1)
        result = self.run_profile([first, second], [self.stage_one, self.stage_two])
        self.assertTrue(result)
        self.assertEqual(len(self.report["steps"]), 2)

    def test_session_gap_after_measurement_cannot_hide_behind_successful_probes(self):
        start = {"a": ("private-a", 1, 2, 0), "b": ("private-b", 2, 2, 0)}
        end = {key: (*value[:2], 3, 0) for key, value in start.items()}
        for last_b, failure in [(("new-exit", 3, 4, 0), "SESSION_CHANGED"),
                                (("private-b", 3, 3, 0), "SESSION_CHANGED"),
                                (start["b"], "SESSION_CHANGED"),
                                (OSError("unprinted"), "SESSION_SNAPSHOT_UNAVAILABLE"),
                                (("private-b", 2, 4, 1), None)]:
            last = last_b if isinstance(last_b, Exception) else {**end, "b": last_b}
            with self.subTest(expected=failure), patch.object(self.stack, "snapshots", side_effect=[start, end, last]):
                current = step()
                self.assertEqual(self.run_profile([current], [self.stage_one]), failure is None)
                self.assertEqual(current["failures"], [failure] if failure else [])
                self.assertEqual(current["rotations"], {"a": 1, "b": 1})
                self.assertEqual(current["recoveries"], {"a": 0, "b": 0})
                self.assertNotIn("unprinted", repr(current))
                self.assertNotIn("private-", repr(current))
                self.assertNotIn("new-exit", repr(current))
                self.report["steps"].clear()

    def test_changed_session_between_steps_stops_before_next_request(self):
        first = self.stack.snapshots()
        second = {**first, "b": ("replacement", 2, 0, 0)}
        with patch.object(self.stack, "snapshots", side_effect=[first, first, second, second]):
            ok = self.run_profile([step(), step(phase=1)], [self.stage_one, self.stage_two])
        self.assertFalse(ok)
        measured, = self.report["steps"]
        self.assertEqual(measured["failures"], ["SESSION_CHANGED"])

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
