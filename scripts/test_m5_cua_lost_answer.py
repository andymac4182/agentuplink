#!/usr/bin/env python3
"""Offline unit cases for the opt-in M5 CUA lost-answer guest adapter."""

import http.client
import http.server
import importlib.util
import json
import os
import stat
import socket
import tempfile
import threading
import time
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


class CancellationStateTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.address_file = Path(self.directory.name) / "backend.address"
        (self.arm_path, self.checkpoint_path, self.release_path,
         self.evidence_path) = MODULE.cancellation_paths(self.address_file, NONCE)
        self.state = MODULE.CancellationState(
            self.address_file, NONCE, run_id="b" * 32, release_timeout=1,
        )

    def arm(self):
        self.arm_path.write_bytes(NONCE.encode("ascii") + b"\n")
        os.chmod(self.arm_path, 0o600)

    def test_checkpoint_waits_after_success_and_returns_to_recovery(self):
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())

        result = []
        waiting = threading.Thread(
            target=lambda: result.append(self.state.should_drop_successful_reply(True)),
            daemon=True,
        )
        waiting.start()
        deadline = time.monotonic() + 2
        while not self.checkpoint_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(self.checkpoint_path.is_file())
        checkpoint = json.loads(self.checkpoint_path.read_text())
        self.assertEqual(checkpoint["schema"], "agentuplink.m5-cua-cancel-checkpoint.v1")
        self.assertEqual(checkpoint["nonce"], NONCE)
        self.assertEqual(checkpoint["phase"], "post_dispatch_backend_success")
        self.assertEqual(checkpoint["run_id"], "b" * 32)
        self.assertEqual(result, [])

        self.release_path.write_bytes(NONCE.encode("ascii") + b"\n")
        waiting.join(2)
        self.assertFalse(waiting.is_alive())
        self.assertEqual(result, [False])
        evidence = json.loads(self.evidence_path.read_text())
        self.assertEqual(evidence["armed_click_dispatches"], 1)
        self.assertIs(evidence["backend_succeeded"], True)
        self.assertIs(evidence["checkpoint_reached"], True)
        self.assertIs(evidence["release_seen"], True)
        self.assertIs(evidence["release_timed_out"], False)
        self.assertFalse(self.release_path.exists())

    def test_wrong_release_nonce_does_not_release_the_checkpoint(self):
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())
        self.release_path.write_text("wrong-nonce\n")
        self.assertFalse(self.state.should_drop_successful_reply(True))
        evidence = json.loads(self.evidence_path.read_text())
        self.assertEqual(evidence["armed_click_dispatches"], 1)
        self.assertIs(evidence["release_seen"], False)
        self.assertIs(evidence["release_timed_out"], True)

    def test_replay_after_release_increments_the_nonce_scoped_dispatch_count(self):
        self.arm()
        self.assertTrue(self.state.begin_left_click_dispatch())
        release = threading.Thread(target=self.state.should_drop_successful_reply,
                                   args=(True,), daemon=True)
        release.start()
        deadline = time.monotonic() + 2
        while not self.checkpoint_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.release_path.write_bytes(NONCE.encode("ascii") + b"\n")
        release.join(2)
        self.assertFalse(release.is_alive())
        self.assertTrue(self.state.begin_left_click_dispatch())
        evidence = json.loads(self.evidence_path.read_text())
        self.assertEqual(evidence["armed_click_dispatches"], 2)

    def test_stale_cancel_arm_checkpoint_release_or_evidence_refuses_startup(self):
        for stale in (self.arm_path, self.checkpoint_path, self.release_path, self.evidence_path):
            with self.subTest(stale=stale.name):
                stale.write_text("stale\n")
                with self.assertRaises(FileExistsError):
                    MODULE.CancellationState(self.address_file, NONCE)
                stale.unlink()

    def test_wrong_or_symlinked_arm_does_not_count_a_dispatch(self):
        self.arm_path.write_text("wrong\n")
        self.assertFalse(self.state.begin_left_click_dispatch())
        self.arm_path.unlink()
        target = Path(self.directory.name) / "arm-target"
        target.write_text(NONCE + "\n")
        self.arm_path.symlink_to(target)
        self.assertFalse(self.state.begin_left_click_dispatch())
        self.assertFalse(self.evidence_path.exists())


class CancellationAdapterLoopbackTests(unittest.TestCase):
    """Hold the real adapter response after a synthetic backend click."""

    def serve(self, server):
        thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return server.server_port

    def test_disconnected_client_gets_no_answer_and_adapter_recovers(self):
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
        state = MODULE.CancellationState(Path(directory.name) / "address", NONCE,
                                         run_id="c" * 32, release_timeout=2)
        backend = self.serve(http.server.HTTPServer(("127.0.0.1", 0), Backend))
        port = self.serve(MODULE.AdapterServer(0, backend, state))
        state.arm_path.write_bytes(NONCE.encode("ascii") + b"\n")
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        results = []
        client_sockets = []

        def cancelled_request():
            try:
                client.request("POST", "/cmd", json.dumps({"command": "left_click"}),
                               {"Content-Type": "application/json"})
                client_sockets.append(client.sock)
                answer = client.getresponse()
                results.append(("response", answer.status, answer.read()))
            except Exception as error:
                results.append(("closed", type(error).__name__))

        request = threading.Thread(target=cancelled_request, daemon=True)
        request.start()
        deadline = time.monotonic() + 3
        while not state.checkpoint_path.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        self.assertTrue(state.checkpoint_path.is_file())
        self.assertEqual(calls, ["left_click"])
        self.assertEqual(results, [])
        self.assertEqual(len(client_sockets), 1)
        client_sockets[0].shutdown(socket.SHUT_RDWR)
        client_sockets[0].close()
        client.close()
        state.release_path.write_bytes(NONCE.encode("ascii") + b"\n")
        request.join(3)
        self.assertFalse(request.is_alive())
        self.assertTrue(results)
        self.assertEqual(results[0][0], "closed")

        def send(command):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                connection.request("POST", "/cmd", json.dumps({"command": command}),
                                   {"Content-Type": "application/json"})
                response = connection.getresponse()
                return response.status, response.read()
            finally:
                connection.close()

        self.assertEqual(send("screenshot"), (200, SUCCESS))
        self.assertEqual(calls, ["left_click", "screenshot"])
        evidence = json.loads(state.evidence_path.read_text())
        self.assertEqual(evidence["armed_click_dispatches"], 1)
        self.assertIs(evidence["backend_succeeded"], True)
        self.assertIs(evidence["checkpoint_reached"], True)
        self.assertIs(evidence["release_seen"], True)


HOST_SPEC = importlib.util.spec_from_file_location("lost_host", ROOT / "scripts/m5-cua-lost-answer.py")
HOST = importlib.util.module_from_spec(HOST_SPEC)
HOST_SPEC.loader.exec_module(HOST)

CANCEL_SPEC = importlib.util.spec_from_file_location(
    "m5_cua_tunnel_cancel", ROOT / "scripts/m5-cua-tunnel-cancel.py"
)
assert CANCEL_SPEC is not None and CANCEL_SPEC.loader is not None
CANCEL = importlib.util.module_from_spec(CANCEL_SPEC)
CANCEL_SPEC.loader.exec_module(CANCEL)


class CancellationVerdictTests(unittest.TestCase):
    def setUp(self):
        self.nonce = NONCE
        self.consumer = {
            "schema": "agentuplink.m5-cua-tunnel-cancel.v1",
            "nonce": NONCE,
            "operations": list(CANCEL.OPERATIONS),
            "abort_signal_sent": True,
            "curl_return_code": -15,
            "curl_stdout_bytes": 0,
            "status_trailer_observed": False,
            "caller_response_observed": False,
            "fresh_capture": True,
            "capture_identity_changed": True,
            "lease_released": True,
            "quiet_window_ms": CANCEL.MIN_QUIET_WINDOW_MS,
        }
        self.checkpoint = {
            "schema": CANCEL.CHECKPOINT_SCHEMA,
            "nonce": NONCE,
            "run_id": "a" * 32,
            "phase": "post_dispatch_backend_success",
        }
        self.backend = {
            "run_id": "a" * 32,
            "nonce": NONCE,
            "armed_click_dispatches": 1,
            "backend_succeeded": True,
            "checkpoint_reached": True,
            "release_seen": True,
            "release_timed_out": False,
        }
        self.before = {"title": "agentuplink-cua-fixture", "clicks": 7, "text": "synthetic"}
        self.after = {"title": "agentuplink-cua-fixture", "clicks": 8, "text": "synthetic"}

    def test_cancelled_caller_is_disconnected_but_guest_effect_and_recovery_are_known(self):
        result = CANCEL.validate_documents(self.nonce, self.consumer, self.checkpoint,
                                           self.backend, self.before, self.after)
        self.assertTrue(result["ok"])
        self.assertFalse(result["caller_response_observed"])
        self.assertEqual(result["backend_dispatches"], 1)
        self.assertEqual(result["fixture_click_delta"], 1)
        self.assertEqual(result["no_retry_observed_for_ms"], CANCEL.MIN_QUIET_WINDOW_MS)

    def test_verdict_rejects_duplicate_dispatch_response_or_incomplete_recovery(self):
        mutations = (
            ("backend", {"armed_click_dispatches": 2}),
            ("backend", {"release_timed_out": True}),
            ("consumer", {"curl_stdout_bytes": 1}),
            ("consumer", {"curl_return_code": 0}),
            ("consumer", {"caller_response_observed": True}),
            ("consumer", {"fresh_capture": False}),
            ("consumer", {"lease_released": False}),
            ("consumer", {"quiet_window_ms": CANCEL.MIN_QUIET_WINDOW_MS - 1}),
            ("after", {"clicks": 9}),
            ("after", {"text": "changed"}),
        )
        for target, change in mutations:
            with self.subTest(target=target, change=change):
                documents = {
                    "consumer": dict(self.consumer), "backend": dict(self.backend),
                    "after": dict(self.after),
                }
                documents[target].update(change)
                with self.assertRaises(ValueError):
                    CANCEL.validate_documents(self.nonce, documents["consumer"],
                                              self.checkpoint, documents["backend"],
                                              self.before, documents["after"])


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
