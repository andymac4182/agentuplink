#!/usr/bin/env python3
"""Offline unit cases for the opt-in M5 CUA lost-answer guest adapter."""

import http.client
import http.server
import importlib.util
import json
import os
import stat
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch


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
        self.assertFalse(MODULE.backend_click_succeeded(200, b'data: {"success":1}\n\n'))
        for incomplete in (SUCCESS[:-1], SUCCESS[:-2], SUCCESS + b"\n", SUCCESS + SUCCESS):
            self.assertFalse(MODULE.backend_click_succeeded(200, incomplete))


class AdapterLoopbackTests(unittest.TestCase):
    """Both endpoints are in-memory fixtures with loopback listeners."""

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_process_loss_publishes_only_after_success_and_withholds_reply(self):
        replies = iter((FAILURE, SUCCESS))

        class Backend(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                reply = next(replies)
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

        backend_port = self.serve(http.server.HTTPServer(("127.0.0.1", 0), Backend))
        with tempfile.TemporaryDirectory() as directory:
            address = Path(directory) / "backend.address"
            generation = "f" * 32
            state = MODULE.FaultState(address, NONCE, process_loss_generation=generation)
            state.arm_path.write_text(NONCE + "\n")
            port = self.serve(MODULE.AdapterServer(0, backend_port, state))
            payload = b'{"command":"left_click","params":{"x":1,"y":2}}'
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=1)
            self.addCleanup(connection.close)
            connection.request("POST", "/cmd", payload, {"Content-Type": "application/json"})
            self.assertEqual(connection.getresponse().read(), FAILURE)
            self.assertFalse(state.process_loss_marker.exists())
            with patch.object(MODULE, "PROCESS_LOSS_HOLD_SECONDS", 0):
                connection.request("POST", "/cmd", payload, {"Content-Type": "application/json"})
                with self.assertRaises(http.client.RemoteDisconnected):
                    connection.getresponse()
            self.assertEqual(state.process_loss_marker.read_bytes(),
                             f"click-success {NONCE} {generation}\n".encode("ascii"))

    def test_drop_real_chunked_reply_after_execution_then_read_again(self):
        calls = []

        class Backend(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_args):
                pass

            def do_POST(self):
                command = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                calls.append(command["command"])
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Transfer-Encoding", "chunked")
                self.end_headers()
                for section in (SUCCESS[:5], SUCCESS[5:]):
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(section), section))
                self.wfile.write(b"0\r\n\r\n")

        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        state = MODULE.FaultState(Path(directory.name) / "address", NONCE)
        backend = self.serve(http.server.HTTPServer(("127.0.0.1", 0), Backend))
        port = self.serve(MODULE.AdapterServer(0, backend, state))

        def send(command):
            client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                client.request("POST", "/cmd", json.dumps({"command": command}),
                               {"Content-Type": "application/json"})
                answer = client.getresponse()
                return answer.status, answer.read()
            finally:
                client.close()

        self.assertEqual(send("left_click"), (200, SUCCESS))
        self.assertFalse(state.evidence_path.exists())
        state.arm_path.write_text(NONCE + "\n")
        self.assertEqual(send("screenshot"), (200, SUCCESS))
        with self.assertRaises(http.client.RemoteDisconnected):
            send("left_click")
        self.assertEqual(send("screenshot"), (200, SUCCESS))
        self.assertEqual(calls, ["left_click", "screenshot", "left_click", "screenshot"])
        evidence = json.loads(state.evidence_path.read_text())
        self.assertEqual(evidence["armed_click_dispatches"], 1)
        self.assertEqual(evidence["replies_dropped"], 1)
        self.assertIs(evidence["backend_succeeded"], True)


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
                "nonce": NONCE,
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


HOST_SPEC = importlib.util.spec_from_file_location("lost_host", ROOT / "scripts/m5-cua-lost-answer.py")
HOST = importlib.util.module_from_spec(HOST_SPEC)
HOST_SPEC.loader.exec_module(HOST)


class GuestOnlyConsumer:
    """In-memory replies only. No I/O to any relay or desktop."""

    def __init__(self, *, click=None, release=False, reused=False):
        self.log = []
        self.reply = click or {"outcome": "unknown", "error": {
            "code": "unknown_transport_lost", "retryable": False}}
        self.capture = 0
        self.release = release
        self.reused = reused

    def call(self, operation, params=None):
        self.log.append({"operation": operation, "http_version": "2", "http_status": "200",
                         "curl_exit": 0, "params": params})
        answer = {"version": "computer.v1", "operation": operation}
        if operation == "click":
            return dict(answer, **self.reply)
        if operation == "capture":
            self.capture += 1
            return dict(answer, outcome="ok", _png=b"synthetic",
                        result={"capture": 1 if self.reused else self.capture})
        return dict(answer, outcome="answered_locally",
                    result={"held": operation == "acquire_input_lease" or self.release,
                            "lease": 17})


class HostControls(unittest.TestCase):
    def setUp(self):
        from types import SimpleNamespace
        root = tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.root = Path(root.name)
        self.args = SimpleNamespace(fixture=self.root, run_id=NONCE, out=self.root / "lost-answer",
                                    cluster_dir=self.root)
        self.state = {"title": "agentuplink-cua-fixture", "text": "agentuplink-demo",
                      "screen": {"width": 640, "height": 480},
                      "button": {"x": 112, "y": 210, "width": 64, "height": 32}}
        for clicks, phase in enumerate(("before", "after-first", "after")):
            self.write(f"fixture-state-{phase}.json", dict(self.state, clicks=clicks))
        for phase in ("first", "second"):
            self.write(f"consumer-{phase}/consumer.json",
                       {"markers_match_fixture": True, "button_click": "ok",
                        "release": "answered_locally"})
        self.backend = {"run_id": "a" * 32, "nonce": NONCE, "armed_click_dispatches": 1,
                        "replies_dropped": 1, "backend_succeeded": True}
        self.after = dict(self.state, clicks=3)

    def write(self, relative, document):
        path = self.root / relative
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps(document))

    def run_flow(self, consumer, *, valid_markers=True, fail_at=None):
        self.seen = []

        def snapshot(directory, phase, nonce):
            self.assertEqual((directory, nonce), (self.root, NONCE))
            self.seen.append((phase, len(consumer.log)))
            if phase == fail_at:
                raise TimeoutError("no snapshot")

        with patch.object(HOST, "checkpoint", side_effect=snapshot), \
                patch.object(HOST.demo, "markers", return_value={"png_width": 640, "png_height": 480}), \
                patch.object(HOST.demo, "markers_match", return_value=valid_markers):
            return HOST.lost_answer_flow(self.args, consumer)

    def test_only_click_between_snapshots_and_no_coordinates_in_report(self):
        consumer = GuestOnlyConsumer()
        self.assertEqual(self.run_flow(consumer), 0)
        self.assertEqual(self.seen, [("before", 2), ("after", 3)])
        self.assertEqual(consumer.log[2]["params"], {"capture": 1, "x": 144, "y": 226})
        self.assertEqual(tuple(item["operation"] for item in consumer.log), HOST.OPERATIONS)
        contents = (self.args.out / "consumer.json").read_text()
        for secret in ("synthetic", "agentuplink-demo", '"lease"', '"params"', "144", "226"):
            self.assertNotIn(secret, contents)
        self.assertTrue(HOST.verify(self.root, NONCE, self.backend, self.after)["ok"])

    def test_no_input_without_markers_or_baseline(self):
        for options, error in [({"valid_markers": False}, ValueError),
                               ({"fail_at": "before"}, TimeoutError)]:
            consumer = GuestOnlyConsumer()
            with self.assertRaises(error):
                self.run_flow(consumer, **options)
            self.assertNotIn("click", [event["operation"] for event in consumer.log])
        self.write("fixture-state-after.json", dict(self.state, clicks=3))
        consumer = GuestOnlyConsumer()
        with self.assertRaises(ValueError):
            self.run_flow(consumer)
        self.assertFalse(consumer.log)

    def test_unexpected_click_answers_and_failed_recovery_never_retry(self):
        valid = {"code": "unknown_transport_lost", "retryable": False}
        for reply in (
            {"outcome": "ok"}, {"outcome": "unknown", "error": dict(valid, retryable=True)},
            {"outcome": "unknown", "error": dict(valid, retryable=0)},
            {"outcome": "unknown", "error": dict(valid, code="unknown_other")},
            {"outcome": "unknown", "error": valid, "result": {}},
            {"outcome": "unknown", "error": valid, "operation": "type_text"},
            {"outcome": "unknown", "error": valid, "version": "computer.v2"},
        ):
            consumer = GuestOnlyConsumer(click=reply)
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                self.run_flow(consumer)
            self.assertEqual([event["operation"] for event in consumer.log].count("click"), 1)
        for kwargs in ({"release": True}, {"reused": True}):
            consumer = GuestOnlyConsumer(**kwargs)
            with self.assertRaises(ValueError):
                self.run_flow(consumer)
        consumer = GuestOnlyConsumer()
        with self.assertRaises(TimeoutError):
            self.run_flow(consumer, fail_at="after")
        self.assertEqual(len(consumer.log), 3)
        self.assertFalse((self.args.out / "consumer.json").exists())

    def test_witness_rejects_stale_run_duplicate_or_wrong_effect(self):
        self.run_flow(GuestOnlyConsumer())
        for change in ({"armed_click_dispatches": 2}, {"armed_click_dispatches": True},
                       {"replies_dropped": 0}, {"replies_dropped": True},
                       {"backend_succeeded": False}, {"nonce": "0" * 12}, {"run_id": "bad"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                HOST.verify(self.root, NONCE, dict(self.backend, **change), self.after)
        for change in ({"clicks": 2}, {"clicks": 4}, {"text": "changed"}, {"title": "other"}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                HOST.verify(self.root, NONCE, self.backend, dict(self.after, **change))

    def test_checkpoint_commits_complete_nonce_and_rejects_stale_or_wrong_reply(self):
        request = self.root / "lost-before.request"
        ready = self.root / "lost-before.ready"
        expected = (NONCE + "\n").encode("ascii")
        link = os.link

        def acknowledge(source, destination):
            link(source, destination)
            self.assertEqual(request.read_bytes(), expected)
            self.assertEqual(stat.S_IMODE(request.stat().st_mode), 0o600)
            ready.write_bytes(expected)

        with patch.object(HOST.os, "link", side_effect=acknowledge):
            HOST.checkpoint(self.root, "before", NONCE)
        with self.assertRaises(ValueError):
            HOST.checkpoint(self.root, "before", NONCE)
        ready.unlink()
        with self.assertRaises(FileExistsError):
            HOST.checkpoint(self.root, "before", NONCE)
        request.unlink()
        with self.assertRaises(TimeoutError):
            HOST.checkpoint(self.root, "before", NONCE, timeout=0)
        request.unlink()
        with patch.object(HOST.os, "link", side_effect=lambda *_: ready.write_bytes(b"wrong\n")):
            with self.assertRaises(ValueError):
                HOST.checkpoint(self.root, "before", NONCE)


if __name__ == "__main__":
    unittest.main()
