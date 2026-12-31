#!/usr/bin/env python3
"""Offline unit cases for the opt-in M5 CUA lost-answer guest adapter."""

import importlib.util
import json
import os
import stat
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "tests/cua-fixture/cua-lost-answer.py"
SPEC = importlib.util.spec_from_file_location("cua_lost_answer", SOURCE)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


NONCE = "0123456789ab"
SUCCESS = b'data: {"success":true,"result":{}}\n\n'
FAILURE = b'data: {"success":false,"error":"unavailable"}\n\n'


class FixedRouteTests(unittest.TestCase):
    def test_only_fixed_cua_routes_are_forwardable(self):
        self.assertTrue(MODULE.fixed_route("GET", "/status"))
        self.assertTrue(MODULE.fixed_route("GET", "/commands"))
        self.assertTrue(MODULE.fixed_route("POST", "/cmd"))
        for method, path in (
            ("GET", "/"),
            ("GET", "/status?target=elsewhere"),
            ("POST", "/commands"),
            ("PUT", "/cmd"),
            ("POST", "http://127.0.0.1:9999/cmd"),
        ):
            self.assertFalse(MODULE.fixed_route(method, path), (method, path))

    def test_only_post_cmd_with_json_left_click_is_counted(self):
        body = b'{"command":"left_click","params":{"x":1,"y":2}}'
        self.assertTrue(MODULE.is_left_click_request("POST", "/cmd", body))
        self.assertFalse(MODULE.is_left_click_request("GET", "/cmd", body))
        self.assertFalse(MODULE.is_left_click_request("POST", "/cmd?x=1", body))
        self.assertFalse(MODULE.is_left_click_request("POST", "/cmd", b"not-json"))
        self.assertFalse(
            MODULE.is_left_click_request("POST", "/cmd", b'{"command":"screenshot"}')
        )

    def test_only_complete_success_event_qualifies(self):
        self.assertTrue(MODULE.backend_click_succeeded(200, SUCCESS))
        self.assertFalse(MODULE.backend_click_succeeded(200, FAILURE))
        self.assertFalse(MODULE.backend_click_succeeded(500, SUCCESS))
        self.assertFalse(MODULE.backend_click_succeeded(200, b""))
        self.assertFalse(MODULE.backend_click_succeeded(200, SUCCESS + SUCCESS))
        self.assertFalse(MODULE.backend_click_succeeded(200, b'data: {"success":1}\n\n'))


class FaultStateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.address_file = Path(self.directory.name) / "backend.address"
        self.state = MODULE.FaultState(self.address_file, NONCE, run_id="a" * 32)
        self.arm_path, self.evidence_path = MODULE.evidence_paths(self.address_file, NONCE)

    def arm(self):
        self.arm_path.write_bytes(NONCE.encode("ascii") + b"\n")
        os.chmod(self.arm_path, 0o600)

    def evidence(self):
        return json.loads(self.evidence_path.read_text(encoding="utf-8"))

    def test_network_shaped_click_cannot_arm_without_local_file(self):
        self.assertFalse(self.state.begin_left_click_dispatch())
        self.assertFalse(self.evidence_path.exists())

    def test_arm_requires_exact_nonce_newline_and_is_consumed(self):
        self.arm_path.write_bytes((NONCE + "x\n").encode("ascii"))
        self.assertFalse(self.state.begin_left_click_dispatch())
        self.assertTrue(self.arm_path.exists())
        self.arm_path.unlink()
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertFalse(self.arm_path.exists())
        self.assertEqual(self.evidence()["armed_click_dispatches"], 1)

    def test_only_next_successful_click_reply_is_dropped_and_replays_count(self):
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertFalse(self.state.should_drop_successful_reply(False))
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertTrue(self.state.should_drop_successful_reply(True))
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertFalse(self.state.should_drop_successful_reply(True))

        evidence = self.evidence()
        self.assertEqual(
            evidence,
            {
                "run_id": "a" * 32,
                "armed_click_dispatches": 3,
                "replies_dropped": 1,
                "backend_succeeded": True,
            },
        )
        self.assertEqual(stat.S_IMODE(self.evidence_path.stat().st_mode), 0o600)
        self.assertEqual(list(Path(self.directory.name).glob(".*.tmp-*")), [])

    def test_failed_result_does_not_consume_the_one_successful_drop(self):
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertFalse(self.state.should_drop_successful_reply(False))
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.assertTrue(self.state.should_drop_successful_reply(True))
        self.assertEqual(self.evidence()["replies_dropped"], 1)
        self.assertEqual(self.evidence()["backend_succeeded"], True)

    def test_stale_arm_or_evidence_refuses_startup(self):
        self.evidence_path.write_text("{}\n", encoding="utf-8")
        with self.assertRaises(FileExistsError):
            MODULE.FaultState(self.address_file, NONCE)
        self.evidence_path.unlink()
        self.arm_path.write_bytes(NONCE.encode("ascii") + b"\n")
        with self.assertRaises(FileExistsError):
            MODULE.FaultState(self.address_file, NONCE)

    def test_symlink_arm_is_not_accepted(self):
        target = Path(self.directory.name) / "arm-target"
        target.write_bytes(NONCE.encode("ascii") + b"\n")
        self.arm_path.symlink_to(target)
        self.assertFalse(self.state.begin_left_click_dispatch())
        self.assertFalse(self.evidence_path.exists())


if __name__ == "__main__":
    unittest.main()
