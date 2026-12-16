"""Focused fail-closed tests for the M6 soak drivers."""

from __future__ import annotations

import asyncio
import copy
from contextlib import redirect_stdout
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import AsyncMock, Mock
from pathlib import Path


SCRIPT = Path(__file__).with_name("m6-soak.py")
SPEC = importlib.util.spec_from_file_location("m6_soak", SCRIPT)
assert SPEC and SPEC.loader
M6 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(M6)


def scope() -> dict:
    return copy.deepcopy(M6.PRODUCTION_SCOPE)


def section() -> dict:
    return {"requests": 1, "ok": 1, "errors": 0, "errors_by_code": {}}


def valid(experiment: str) -> dict:
    base = {"experiment": experiment, "evidence_scope": scope(), "mcp_session_leaks": 0}
    if experiment == "soak":
        return {
            **base,
            "device_sessions": ["session"],
            "echo": section(),
            "mcp": section(),
            "mcp_tool_calls_ok_seen_by_consumer": 1,
            "mcp_backend_invocations_including_warmup": 2,
        }
    if experiment == "load":
        return {
            **base,
            "requested_steps": [1],
            "requested_kinds": ["echo"],
            "steps": [{**section(), "kind": "echo", "concurrency": 1,
                       "generator_processes": 0}],
        }
    if experiment == "fairness":
        phases = {}
        for target in ("b", "a"):
            for phase_name in ("baseline", "flood", "recovery"):
                phases[f"{phase_name}-quiet-on-{target}"] = {
                    "quiet_user_b": section(),
                    "quiet_user_b_off_loop": section(),
                    "quiet_user_b_first_ok_s": {"workers": {"worker": 0.1},
                                                "all_served": True, "max": 0.1},
                    "flooding_user_a": section(),
                    "off_loop_clients": [{"exit": 0}],
                    "flood_processes": [],
                }
        return {**base, "flood_processes": 0, "phases": phases}
    if experiment == "flood":
        return {**base, "device_exit_code": None, "device_session_ends": [],
                "device_terminal_errors": [], "flood": section(),
                "after": {"requests": 10, "ok": 10, "errors": 0,
                           "errors_by_code": {}}}
    if experiment == "chaos":
        labels = ("device-sigkill", "device-sigterm", "device-sigstop-10s",
                  "device-sigstop-40s", "device-sigstop-70s", "redis-pause-5s",
                  "relay-sigkill")
        return {**base, "faults": [{"fault": label, "recovery_after_restart_s": 0.1}
                                    for label in labels],
                "integrity_mismatches": 0,
                "mcp_non_ok_not_proven_undispatched": 0,
                "mcp_dispatch_receipts": {"attempted": 2, "begun": 2, "completed": 2,
                                          "warmup_ok": 1, "probe_ok": 1, "errors": 0,
                                          "completed_without_reply": 0, "no_invocation_seen": 0},
                "mcp_tool_calls_ok_seen_by_consumer": 1,
                "mcp_backend_tool_invocations": 2,
                "per_phase": {"steady": {"echo": section(), "mcp": section()}}}
    raise AssertionError(experiment)


class ResponseTests(unittest.IsolatedAsyncioTestCase):
    async def test_socket_eof_is_distinct_from_invalid_http(self):
        for data, expected in ((b"", M6.ClosedBeforeStatus),
                               (b"HTTP/1.1 200 OK\r\n", asyncio.IncompleteReadError),
                               (b"oops 200 OK\r\n\r\n", ValueError),
                               (b"HTTP/1.1 200 OK\r\nbroken\r\n", ValueError)):
            conn = M6.HttpConn(0, None)
            conn.writer = Mock(drain=AsyncMock())
            conn.reader = asyncio.StreamReader()
            conn.reader.feed_data(data)
            conn.reader.feed_eof()
            with self.subTest(data=data), self.assertRaises(expected):
                await conn.request("GET", "/", {}, b"")


class SummaryValidationTests(unittest.TestCase):
    def test_closed_socket_only_allowed_in_fault_experiment(self):
        for code in ("CONN_ClosedBeforeStatus", "CONN_ConnectionError", "CONN_ValueError"):
            with self.subTest(code=code):
                errors = {code: 1}
                summary = valid("chaos")
                summary["per_phase"]["steady"]["echo"]["errors_by_code"] = errors
                self.assertEqual(not M6.validate_summary(summary), code == "CONN_ClosedBeforeStatus")
                load = valid("load")
                load["steps"][0]["errors_by_code"] = errors
                self.assertTrue(M6.validate_summary(load))

    def test_each_experiment_requires_its_complete_shape(self):
        for experiment in ("soak", "load", "fairness", "flood", "chaos"):
            with self.subTest(experiment=experiment):
                self.assertEqual(M6.validate_summary(valid(experiment)), [])

    def test_skipped_redis_fault_is_red(self):
        summary = valid("chaos")
        summary["faults"][5] = {"fault": "redis-pause-5s", "not_run": "Docker unavailable"}
        issues = M6.validate_summary(summary)
        self.assertTrue(any("skipped" in issue for issue in issues), issues)

    def test_echo_reset_is_only_expected_during_faults(self):
        summary = valid("chaos")
        errors = {"DEVICE_RESET/unknown": 1}
        summary["per_phase"]["steady"]["echo"] = {
            "requests": 1, "ok": 0, "errors": 1, "errors_by_code": errors,
        }
        self.assertEqual(M6.validate_summary(summary), [])
        load = valid("load")
        load["steps"][0]["errors_by_code"] = errors
        self.assertTrue(M6.validate_summary(load))

    def test_missing_receipts_or_unknown_execution_remain_red(self):
        for key, value in [("mcp_dispatch_receipts", None),
                           ("mcp_non_ok_not_proven_undispatched", 1),
                           ("mcp_backend_tool_invocations", 3)]:
            with self.subTest(key=key):
                summary = valid("chaos")
                summary[key] = value
                self.assertTrue(M6.validate_summary(summary))
        summary = valid("chaos")
        summary["per_phase"]["steady"]["mcp"]["errors_by_code"] = {"CONN_SSLError": 1}
        self.assertTrue(M6.validate_summary(summary))

    def test_exact_mcp_echo_response_including_sse(self):
        marker = "probe-m1-1"
        def response(response_id, echoed):
            text = json.dumps({"arguments": {"marker": echoed}, "meta": {}})
            return json.dumps({"jsonrpc": "2.0", "id": response_id, "result": {
                "content": [{"type": "text", "text": text}]}}).encode()
        good = response(marker, marker)
        self.assertTrue(M6.echoed_mcp_marker(good, marker))
        self.assertTrue(M6.echoed_mcp_marker(b"event: message\ndata: " + good + b"\n\n", marker))
        for bad in (response(marker + "0", marker), response(marker, marker + "0"),
                    marker.encode(), b"{}", b"data:" + good + b"\ndata:" + good):
            self.assertFalse(M6.echoed_mcp_marker(bad, marker))

    def test_reconcile_fault_receipts_and_keep_lost_replies_separate(self):
        rows = [
            (0, "mcp", "warm-a-mcp", "warmup", 1, 200, "", "", 1, "tool:1"),
            (1, "mcp", "probe-m0", "steady", 1, 200, "", "", 1, "tool:1"),
            (2, "mcp", "probe-m0", "fault", 1, 502, "HTTP_STREAM_INTERRUPTED",
             "unknown", 0, "tool:2"),
            (3, "mcp", "probe-m1", "fault", 1, 0, "CONN_ConnectionResetError",
             "", 0, "tool:1"),
        ]
        log = "begin 0 1\ncomplete 0 1\nbegin 1 1\ncomplete 1 1\nbegin 1 2\ncomplete 1 2\n"
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d)
            (directory / "invocations.log").write_text("echo\n" * 3)
            ledger = directory / "soak-receipts.log"
            ledger.write_text(log)
            summary = valid("chaos")
            summary.update(M6.reconcile_chaos_tools(rows, directory))
            self.assertEqual(summary["mcp_non_ok_not_proven_undispatched"], 2)
            self.assertEqual(summary["mcp_dispatch_receipts"]["completed_without_reply"], 1)
            self.assertEqual(summary["mcp_dispatch_receipts"]["no_invocation_seen"], 1)
            self.assertEqual(M6.validate_summary(summary), [])

            # Same totals cannot cover up a missing success and a duplicate,
            # a tool called after a guaranteed refusal, or a partial receipt.
            for altered in (log.replace("1 2", "1 1"), log.replace("1 1", "1 3"),
                            log[:-1], log + "begin 2 1\n", log + "complete 1 1\n",
                            log.replace("begin 1 2", "unexpected")):
                ledger.write_text(altered)
                summary.update(M6.reconcile_chaos_tools(rows, directory))
                self.assertTrue(M6.validate_summary(summary))
            ledger.write_text(log)
            refused = rows.copy()
            refused[2] = (*rows[2][:7], "not_dispatched", 0, "tool:2")
            summary.update(M6.reconcile_chaos_tools(refused, directory))
            self.assertTrue(M6.validate_summary(summary))

    def test_dead_generator_and_incomplete_load_matrix_are_red(self):
        summary = valid("load")
        summary["requested_steps"] = [1, 2]
        summary["steps"][0]["generator_processes"] = 1
        summary["steps"][0]["off_loop_clients"] = [{"exit": 9}]
        issues = M6.validate_summary(summary)
        self.assertTrue(any("matrix incomplete" in issue for issue in issues), issues)
        self.assertTrue(any("exited 9" in issue for issue in issues), issues)

    def test_unexpected_transport_failure_is_not_a_capacity_pass(self):
        summary = valid("load")
        summary["steps"][0]["errors_by_code"] = {"CONN_ConnectionResetError": 1}
        issues = M6.validate_summary(summary)
        self.assertTrue(any("unexpected error CONN_ConnectionResetError" in issue
                            for issue in issues), issues)

    def test_mcp_lost_session_is_a_known_chaos_witness(self):
        summary = valid("chaos")
        summary["per_phase"]["steady"]["mcp"]["errors_by_code"] = {"-32600": 1}
        self.assertEqual(M6.validate_summary(summary), [])

    def test_write_summary_records_failed_status_before_refusing(self):
        summary = valid("flood")
        summary["device_session_ends"] = [{"code": "RESOURCE_EXHAUSTED"}]
        with tempfile.TemporaryDirectory() as directory:
            run_dir = Path(directory)
            with self.assertRaises(SystemExit), redirect_stdout(io.StringIO()):
                M6.write_summary(run_dir, summary)
            written = json.loads((run_dir / "summary.json").read_text())
        self.assertEqual(written["status"], "failed")
        self.assertFalse(written["production_pass"])
        self.assertFalse(written["validation"]["ok"])


class DriverCompatibilityTests(unittest.TestCase):
    def test_current_driver_names_and_direct_tls_profile_are_present(self):
        source = SCRIPT.read_text()
        self.assertNotIn("tunnel-client", source)
        self.assertIn("tunnel-exit-node", source)
        self.assertGreaterEqual(source.count("ML-DSA-65"), 2)
        self.assertIn("public.ecr.aws/docker/library/redis:8.4.0-alpine@sha256:", source)

    def test_sequencer_rejects_unknown_experiment_before_running_a_driver(self):
        with tempfile.TemporaryDirectory() as directory:
            env = os.environ.copy()
            env["M6_SOAK_EXPERIMENTS"] = "not-an-experiment"
            result = subprocess.run(
                ["sh", str(SCRIPT.with_name("m6-soak-all.sh")), "/bin", "head", directory],
                env=env, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown experiment", result.stderr)

    def test_sequencer_rejects_an_empty_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            env = os.environ.copy()
            env["M6_SOAK_EXPERIMENTS"] = "   "
            result = subprocess.run(
                ["sh", str(SCRIPT.with_name("m6-soak-all.sh")), "/bin", "head", directory],
                env=env, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 2)
        self.assertIn("no experiments selected", result.stderr)

    def test_invalid_host_load_limits_stop_before_the_experiment(self):
        with tempfile.TemporaryDirectory() as directory:
            for limit in ("0", "-1", "nan", "inf", "invalid"):
                with self.subTest(limit=limit):
                    result = subprocess.run(
                        ["sh", str(SCRIPT.with_name("m6-soak-all.sh")), "/bin", "head", directory],
                        env={**os.environ, "M6_SOAK_EXPERIMENTS": "load", "M6_SOAK_MAX_LOAD": limit},
                        capture_output=True, text=True, timeout=5, check=False,
                    )
                    self.assertEqual(result.returncode, 2)
                    self.assertIn("M6_SOAK_MAX_LOAD", result.stderr)
                    self.assertNotIn("load start", result.stdout)

    def test_sequencer_propagates_a_driver_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_bin = Path(directory) / "fake-bin"
            fake_bin.mkdir()
            fake_python = fake_bin / "python3"
            fake_python.write_text("#!/bin/sh\n[ \"$1\" = -c ] && exit 0\nexit 7\n")
            fake_python.chmod(0o755)
            env = os.environ.copy()
            env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
            env["M6_SOAK_EXPERIMENTS"] = "load"
            env["M6_SOAK_MAX_LOAD"] = "20"
            result = subprocess.run(
                ["sh", str(SCRIPT.with_name("m6-soak-all.sh")), "/bin", "head", directory],
                env=env, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 7)
        self.assertIn("load exit=7", result.stdout)


if __name__ == "__main__":
    unittest.main()
