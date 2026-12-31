"""Offline controls for the integration consumer; no sockets or input."""
import importlib.util
import json
from pathlib import Path
import tempfile
import os
import signal
import subprocess
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("demo", Path(__file__).with_name("m5-cua-demo.py"))
demo = importlib.util.module_from_spec(spec)
spec.loader.exec_module(demo)


class FakeConsumer:
    def __init__(self, overrides=None):
        self.overrides = overrides or {}
        self.log = []
        self.clicks = 0
        self.captures = 0
        self.header_file = "/nonexistent/task11-test-header"

    def call(self, operation, params=None):
        self.log.append({"operation": operation, "params": params})
        if operation in self.overrides:
            return self.overrides[operation]
        if operation == "capture":
            self.captures += 1
            return {"outcome": "ok", "result": {"capture": str(self.captures)}, "_png": b"fake"}
        if operation == "click":
            self.clicks += 1
            if self.clicks in (1, 4, 5):
                return {"outcome": "not_dispatched", "error": {"code": "lease_not_held" if self.clicks in (1, 5) else "capture_superseded"}}
        if operation in ("acquire_input_lease", "release_input_lease"):
            return {"outcome": "answered_locally"}
        return {"outcome": "ok", "result": {}}


class FakeRecoveryConsumer:
    def __init__(self, *, old_release=None, stale_capture=None, reuse_ids=False, missing_warning=None):
        self.missing_warning = missing_warning
        self.log = []
        self.header_file = "/nonexistent/task11-test-header"
        self.lease_held = False
        self.captures = 0
        self.leases = 0
        self.old_release = old_release
        self.stale_capture = stale_capture
        self.reuse_ids = reuse_ids

    def call(self, operation, params=None):
        record = {"operation": operation, "params": params}
        self.log.append(record)
        def answer(value):
            record["outcome"] = value.get("outcome")
            record["error"] = value.get("error")
            return value
        if operation == "capture":
            self.captures += 1
            return answer({"outcome": "ok", "result": {"capture": self.captures}, "_png": b"fake"})
        if operation == "acquire_input_lease":
            self.leases += 1
            self.lease_held = True
            lease_id = 9 if self.reuse_ids else self.leases
            result = {"held": True, "lease": lease_id}
            if self.leases != self.missing_warning:
                result["prior_input_residue"] = {
                    "pointer_button_may_be_down": True,
                    "key_may_be_held": True,
                    "effect_may_be_partial": True,
                }
            return answer({"outcome": "answered_locally", "result": result})
        if operation == "release_input_lease":
            if self.old_release is None:
                if sum(call["operation"] == operation for call in self.log) == 1:
                    return answer({"outcome": "not_dispatched", "error": {"code": "lease_not_held"}})
            elif sum(call["operation"] == operation for call in self.log) == 1:
                return answer(self.old_release)
            self.lease_held = False
            return answer({"outcome": "answered_locally", "result": {"held": False}})
        if operation == "screen_info":
            return answer({"outcome": "ok", "result": {"width": 1280, "height": 800}})
        if operation == "click":
            return answer(self.stale_capture or {"outcome": "not_dispatched", "error": {"code": "capture_unknown"}})
        return answer({"outcome": "ok", "result": {}})


class LeaseRevocationControls(unittest.TestCase):
    def run_fixture(self, holder_lease=41, replacement_lease=42):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            holder = root / "holder"
            competitor = root / "competitor"
            for token in (holder, competitor):
                token.write_text(token.name)
            args = SimpleNamespace(
                run_id="0123456789ab", request_path=root / "request.json",
                signal_path=root / "signal.json", out=root / "proof.json",
                holder_token_file=holder, competitor_token_file=competitor,
                device="device", service="service", consumer_port=8443, ca="unused",
                signal_timeout=1, max_elapsed_ms=30_000, lease_idle_expiry_ms=300_000,
            )
            target = "fixture-desktop"
            answers = iter([
                ("holder", "acquire_input_lease", "200", {
                    "outcome": "answered_locally",
                    "result": {"held": True, "lease": holder_lease, "target": target},
                }),
                ("competitor", "acquire_input_lease", "200", {
                    "outcome": "not_dispatched", "error": {"code": "lease_held_by_another_session"},
                }),
                ("holder", "acquire_input_lease", "404", {
                    "execution": "not_dispatched", "code": "DEVICE_NOT_FOUND",
                }),
                ("competitor", "acquire_input_lease", "200", {
                    "outcome": "answered_locally",
                    "result": {"held": True, "lease": replacement_lease, "target": target},
                }),
                ("competitor", "release_input_lease", "200", {
                    "outcome": "answered_locally", "result": {"held": False, "target": target},
                }),
            ])

            def reply(command, **options):
                principal, operation, status, body = next(answers)
                header = Path(command[command.index("-H") + 1].removeprefix("@"))
                self.assertEqual(header.read_text().strip(), f"authorization: Bearer {principal}")
                self.assertEqual(json.loads(options["input"])["operation"], operation)
                return subprocess.CompletedProcess(command, 0, json.dumps(body) + f"\n{status} 2", "")

            write_json_new = demo.write_json_new

            def write_with_signal(path, payload):
                write_json_new(path, payload)
                if path == args.request_path:
                    write_json_new(args.signal_path, {
                        "schema": "agentuplink.m5-cua-cluster-lease-revocation-signal.v1",
                        **{key: payload[key] for key in ("run_id", "holder_lease_sha256", "target_sha256")},
                    })

            with patch.object(demo, "supervised", side_effect=reply), patch.object(
                demo, "write_json_new", side_effect=write_with_signal
            ):
                self.assertEqual(demo.cmd_lease_revocation(args), 0)
            self.assertIsNone(next(answers, None))
            return json.loads(args.out.read_text())

    def test_revocation_carries_numeric_wire_lease_ids(self):
        proof = self.run_fixture()
        self.assertTrue(proof["distinct_lease"])
        self.assertTrue(proof["same_target"])
        self.assertEqual(proof["desktop_action_count"], 0)

    def test_revocation_rejects_non_integer_and_out_of_range_lease_ids(self):
        for value in ("41", True, 41.0, 0, 2**64):
            with self.subTest(value=value):
                with self.assertRaisesRegex(ValueError, "holder did not acquire"):
                    self.run_fixture(holder_lease=value)


class ControllerControls(unittest.TestCase):
    """Exercise the actual consumer and temporary headers with no network."""

    def attempt(self, change=None, *, warned=True):
        peer_denial = {"outcome": "not_dispatched", "error": {"code": "lease_held_by_another_session"}}
        no_grant = {"execution": "not_dispatched", "code": "DEVICE_NOT_FOUND"}
        responses = {
            ("rival", "screen_info"): ({"outcome": "ok", "result": {"width": 1280}}, "200 2"),
            ("rival", "acquire_input_lease"): (peer_denial, "200 2"),
            ("rival", "press_key"): (peer_denial, "200 2"),
            ("rival", "release_input_lease"): ({"outcome": "answered_locally"}, "200 2"),
            ("outside", "devices"): ([], "200 2"),
            ("outside", "capture"): (no_grant, "404 2"),
            ("outside", "press_key"): (no_grant, "404 2"),
        }
        if change:
            responses.update(change)
        observed = []
        evidence = {}

        def reply(command, **options):
            self.assertNotIn("synthetic-rival", " ".join(command))
            self.assertNotIn("synthetic-outside", " ".join(command))
            header = Path(command[command.index("-H") + 1].removeprefix("@"))
            self.assertEqual(header.stat().st_mode & 0o777, 0o600)
            who = header.read_text().strip().split("synthetic-")[1]
            operation = json.loads(options["input"])["operation"] if "input" in options else "devices"
            observed.append((who, operation))
            body, trailer = responses[who, operation]
            return subprocess.CompletedProcess(command, 0, json.dumps(body) + "\n" + trailer, "")

        with tempfile.TemporaryDirectory() as root:
            files = [Path(root) / name for name in ("rival", "outside")]
            for path in files:
                path.write_text("synthetic-" + path.name)
            args = SimpleNamespace(controller_tokens=files, device="device", service="service",
                                   consumer_port=8443, ca="unused")
            lease = {"held": True, "prior_input_residue": {
                "key_may_be_held": warned, "pointer_button_may_be_down": True, "effect_may_be_partial": True,
            }}
            with patch.object(demo, "supervised", side_effect=reply):
                result = demo.check_controllers(args, lease, evidence)
            self.assertCountEqual(Path(root).iterdir(), files)
        self.assertNotIn("synthetic", json.dumps(evidence))
        return result, observed, evidence

    def test_same_tenant_competing_and_ungranted_users(self):
        passed, observed, evidence = self.attempt()
        self.assertTrue(passed)
        self.assertEqual(observed, [
            ("rival", "screen_info"), ("rival", "acquire_input_lease"), ("rival", "press_key"),
            ("outside", "devices"), ("outside", "capture"), ("outside", "press_key"),
        ])
        self.assertTrue(evidence["ungranted_identity_confirmed"])
        self.assertTrue(evidence["ungranted_press_key_denied"])

    def test_unexpected_grant_is_released_without_input(self):
        passed, observed, _ = self.attempt({
            ("rival", "acquire_input_lease"): ({"outcome": "answered_locally", "result": {"held": True}}, "200 2"),
        })
        self.assertFalse(passed)
        self.assertEqual(observed[-1], ("rival", "release_input_lease"))
        self.assertNotIn(("rival", "press_key"), observed)

    def test_unrelated_errors_and_unsuccessful_fences_fail(self):
        for who, op, body, status in (
            ("rival", "screen_info", {"outcome": "ok"}, "503 2"),
            ("rival", "press_key", {"outcome": "ok"}, "200 2"),
            ("rival", "press_key", {"outcome": "not_dispatched", "error": {"code": "lease_not_held"}}, "200 2"),
            ("outside", "devices", [], "401 2"),
            ("outside", "devices", [{"id": "visible"}], "200 2"),
            ("outside", "capture", {"code": "DEVICE_NOT_FOUND", "execution": "not_dispatched"}, "404 1.1"),
            ("outside", "capture", {"code": "DEVICE_NOT_FOUND", "execution": "unknown"}, "404 2"),
            ("outside", "capture", {"code": "DEVICE_NOT_FOUND", "execution": "not_dispatched", "result": {}}, "404 2"),
            ("outside", "press_key", {"code": "UNAUTHORIZED", "execution": "not_dispatched"}, "401 2"),
        ):
            with self.subTest(who=who, operation=op, status=status, body=body):
                self.assertFalse(self.attempt({(who, op): (body, status)})[0])

    def test_missing_holder_warning_precedes_new_requests(self):
        passed, observed, _ = self.attempt(warned=False)
        self.assertFalse(passed)
        self.assertEqual(observed, [])


class ConsumerControls(unittest.TestCase):
    def run_flow(self, consumer, marker_ok=True):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / "state.json"
            state.write_text(json.dumps({"entry": {"x": 100, "y": 100, "width": 400, "height": 32}, "button": {"x": 100, "y": 160, "width": 160, "height": 40}}))
            args = SimpleNamespace(state=str(state), out=root, text="synthetic", reset_entry=True)
            with patch.object(demo, "markers", return_value={}), patch.object(demo, "markers_match", return_value=marker_ok):
                result = demo.consumer_flow(args, consumer)
                if not marker_ok:
                    self.assertFalse((Path(root) / "screenshot-tunnel.png").exists())
                return result

    def test_repeat_flow_clears_entry_after_lease_and_focus(self):
        consumer = FakeConsumer()
        self.assertEqual(self.run_flow(consumer), 0)
        operations = [call["operation"] for call in consumer.log]
        self.assertLess(operations.index("acquire_input_lease"), operations.index("hotkey"))
        self.assertLess(operations.index("hotkey"), len(operations) - 1 - operations[::-1].index("press_key"))
        self.assertLess(operations.index("press_key"), operations.index("type_text"))
        self.assertEqual(operations[-2], "release_input_lease")

    def test_wrong_markers_send_no_input(self):
        consumer = FakeConsumer()
        self.assertEqual(self.run_flow(consumer, marker_ok=False), 3)
        self.assertNotIn("click", [call["operation"] for call in consumer.log])

    def test_failed_lease_does_not_clear_or_type(self):
        consumer = FakeConsumer({"acquire_input_lease": {"outcome": "not_dispatched"}})
        self.assertEqual(self.run_flow(consumer), 4)
        self.assertNotIn("type_text", [call["operation"] for call in consumer.log])

    def test_release_failure_is_not_success(self):
        consumer = FakeConsumer({"release_input_lease": {"outcome": "not_dispatched"}})
        self.assertEqual(self.run_flow(consumer), 4)

    def test_unknown_typing_is_not_success(self):
        consumer = FakeConsumer({"type_text": {"outcome": "unknown"}})
        self.assertEqual(self.run_flow(consumer), 4)
        self.assertEqual(consumer.clicks, 2)

    def test_failed_clear_does_not_type(self):
        consumer = FakeConsumer({"hotkey": {"outcome": "unknown"}})
        self.assertEqual(self.run_flow(consumer), 4)
        self.assertNotIn("type_text", [call["operation"] for call in consumer.log])

        self.assertNotIn({"key": "backspace"}, [call["params"] for call in consumer.log])

    def recovery_flow(self, consumer, marker_ok=True):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            state = root / "state.json"
            state.write_text("{}")
            go = root / "go"
            ready = root / "ready"
            go.write_text("0123456789ab\n")
            args = SimpleNamespace(state=str(state), out=str(root), nonce="0123456789ab",
                                   ready_file=str(ready), go_file=str(go), timeout=0.5)
            with patch.object(demo, "markers", return_value={"png_width": 1280, "png_height": 800}), \
                 patch.object(demo, "markers_match", return_value=marker_ok):
                result = demo.c23_recovery_flow(args, consumer)
            evidence = json.loads((root / "recovery.json").read_text())
            return result, evidence, consumer.log

    def test_m5_c23_recovery_succeeds_without_dispatched_input(self):
        consumer = FakeRecoveryConsumer()
        result, evidence, calls = self.recovery_flow(consumer)
        self.assertEqual(result, 0)
        self.assertTrue(evidence["ok"])
        self.assertTrue(evidence["old_lease_invalidated"])
        self.assertTrue(evidence["old_capture_invalidated"])
        self.assertTrue(evidence["input_calls_not_dispatched"])
        self.assertEqual([call["operation"] for call in calls], [
            "capture", "acquire_input_lease", "screen_info", "release_input_lease",
            "capture", "acquire_input_lease", "click", "release_input_lease",
        ])
        click = next(call for call in calls if call["operation"] == "click")
        self.assertEqual((click["params"]["x"], click["params"]["y"]), (1280, 800))

    def test_m5_c23_waits_for_a_ready_backend_before_testing_the_old_lease(self):
        consumer = FakeRecoveryConsumer()
        with patch.object(demo, "c23_read_until_ready", return_value={"outcome": "unknown"}):
            result, evidence, calls = self.recovery_flow(consumer)
        self.assertEqual(result, 4)
        self.assertEqual(evidence["failure"], "replacement_not_ready")
        self.assertEqual([call["operation"] for call in calls], ["capture", "acquire_input_lease"])

    def test_m5_c23_wrong_initial_markers_send_no_lease_or_input(self):
        consumer = FakeRecoveryConsumer()
        result, evidence, calls = self.recovery_flow(consumer, marker_ok=False)
        self.assertEqual(result, 3)
        self.assertFalse(evidence["ok"])
        self.assertNotIn("acquire_input_lease", [call["operation"] for call in calls])
        self.assertNotIn("click", [call["operation"] for call in calls])

    def test_m5_c23_old_lease_still_held_fails(self):
        consumer = FakeRecoveryConsumer(old_release={"outcome": "answered_locally"})
        result, evidence, _ = self.recovery_flow(consumer)
        self.assertEqual(result, 4)
        self.assertFalse(evidence["old_lease_invalidated"])

    def test_m5_c23_accepted_old_capture_fails(self):
        consumer = FakeRecoveryConsumer(stale_capture={"outcome": "ok", "result": {}})
        result, evidence, _ = self.recovery_flow(consumer)
        self.assertEqual(result, 4)
        self.assertFalse(evidence["old_capture_invalidated"])
        self.assertFalse(evidence["input_calls_not_dispatched"])

    def test_recovery_requires_both_warnings_and_still_releases_the_lease(self):
        for grant in (1, 2):
            with self.subTest(grant=grant):
                result, evidence, calls = self.recovery_flow(FakeRecoveryConsumer(missing_warning=grant))
                self.assertEqual(result, 4)
                self.assertIs(evidence["initial_input_warning"], grant != 1)
                self.assertIs(evidence["replacement_input_warning"], grant != 2)
                self.assertEqual(calls[-1]["operation"], "release_input_lease")

    def test_warning_needs_all_three_boolean_flags(self):
        warning = {"pointer_button_may_be_down": True, "key_may_be_held": True,
                   "effect_may_be_partial": True}
        for field in warning:
            for value in (False, 1, "true", None):
                with self.subTest(field=field, value=value):
                    self.assertFalse(demo.prior_input_warning({"prior_input_residue": {**warning, field: value}}))

    def test_m5_c23_reused_lease_identity_fails(self):
        consumer = FakeRecoveryConsumer(reuse_ids=True)
        result, evidence, _ = self.recovery_flow(consumer)
        self.assertEqual(result, 4)
        self.assertFalse(evidence["new_lease_changed"])

    def test_m5_c23_verdict_requires_replacement_and_same_device_process(self):
        consumer = {"ok": True, "post_restart_screen_info": "ok", "fresh_capture": "ok",
                    "fresh_markers_match_fixture": True, "fresh_capture_changed": True,
                    "old_lease_invalidated": True,
                    "old_capture_invalidated": True, "new_lease_changed": True,
                    "initial_input_warning": True, "replacement_input_warning": True,
                    "new_lease_release": "answered_locally", "input_calls_not_dispatched": True}
        guest = {"retirement_marker_matches": True, "old_child_exit_status": 143,
                 "nonce_scoped": True, "old_generation": "a" * 32,
                 "new_generation": "b" * 32, "old_address": "127.0.0.1:40000",
                 "new_address": "127.0.0.1:40001", "same_device_process": True,
                 "old_endpoint_closed": True}
        self.assertTrue(demo.c23_recovery_verdict(consumer, guest)["ok"])
        for field in ("initial_input_warning", "replacement_input_warning"):
            incomplete = {**consumer, field: False}
            self.assertFalse(demo.c23_recovery_verdict(incomplete, guest)["ok"])
        for field, value in (("new_generation", "a" * 32),
                             ("retirement_marker_matches", False),
                             ("same_device_process", False),
                             ("new_address", "0.0.0.0:40001"),
                             ("nonce_scoped", False),
                             ("old_endpoint_closed", False),
                             ("new_address", "127.0.0.1:40000")):
            with self.subTest(field=field):
                broken = dict(guest)
                broken[field] = value
                self.assertFalse(demo.c23_recovery_verdict(consumer, broken)["ok"])

    def test_exception_releases_lease_and_deletes_header(self):
        with tempfile.TemporaryDirectory() as root:
            token = Path(root) / "token"
            token.write_text("synthetic-token")
            header = Path(root) / "header"
            header.write_text("synthetic-header")
            consumer = FakeConsumer()
            consumer.header_file = str(header)
            consumer.lease_held = True
            args = SimpleNamespace(token_file=str(token))
            with patch.object(demo, "Consumer", return_value=consumer), patch.object(demo, "consumer_flow", side_effect=RuntimeError("synthetic failure")):
                with self.assertRaises(RuntimeError):
                    demo.cmd_consumer(args)
            self.assertFalse(header.exists())
            self.assertEqual(consumer.log[-1]["operation"], "release_input_lease")

    def test_header_stays_inside_the_token_directory(self):
        with tempfile.TemporaryDirectory() as root:
            args = SimpleNamespace(consumer_port=18443, device="synthetic", service="synthetic",
                                   token="synthetic", token_file=str(Path(root) / "token"))
            consumer = demo.Consumer(args)
            try:
                self.assertEqual(Path(consumer.header_file).parent, Path(root))
                self.assertEqual(os.stat(consumer.header_file).st_mode & 0o777, 0o600)
            finally:
                Path(consumer.header_file).unlink()

    def test_loopback_consumer_uses_one_host_for_both_routes(self):
        with tempfile.TemporaryDirectory() as root:
            args = SimpleNamespace(consumer_port=18443, device="synthetic", service="synthetic",
                                   token="synthetic", token_file=str(Path(root) / "token"), ca="ca")
            for host in ("127.0.0.1", "localhost"):
                with self.subTest(host=host):
                    if host == "localhost":
                        args.consumer_host = host
                    consumer = demo.Consumer(args)
                    try:
                        devices = f"https://{host}:18443/v1/devices"
                        self.assertEqual(consumer.url, devices + "/synthetic/services/synthetic/http/computer")
                        answer = SimpleNamespace(stdout="[]\n200 2", returncode=0)
                        with patch.object(demo, "supervised", return_value=answer) as request:
                            self.assertTrue(consumer.authenticated_without_devices())
                        self.assertEqual(request.call_args.args[0][-1], devices)
                    finally:
                        Path(consumer.header_file).unlink()

    def test_reject_non_loopback_host_before_creating_header(self):
        with patch.object(tempfile, "mkstemp") as create:
            for host in ("remote.invalid", "", None):
                with self.subTest(host=host), self.assertRaisesRegex(ValueError, "consumer host"):
                    demo.Consumer(SimpleNamespace(consumer_host=host))
            create.assert_not_called()

    def test_constructor_failure_removes_header(self):
        with tempfile.TemporaryDirectory() as root:
            args = SimpleNamespace(consumer_port=18443, device="synthetic", service="synthetic",
                                   token="synthetic", token_file=str(Path(root) / "token"))
            with patch.object(demo.os, "fdopen", side_effect=RuntimeError("synthetic header failure")):
                with self.assertRaises(RuntimeError):
                    demo.Consumer(args)
            self.assertEqual(list(Path(root).glob("m5-cua-demo-auth.*")), [])

    @unittest.skipIf(os.name == "nt", "POSIX process groups")
    def test_bounded_child_timeout_kills_descendants(self):
        with tempfile.TemporaryDirectory() as root:
            marker = Path(root) / "child"
            code = "import subprocess,time,sys; p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)']);open(sys.argv[1],'w').write(str(p.pid));time.sleep(30)"
            with self.assertRaises(subprocess.TimeoutExpired):
                demo.supervised([sys.executable, "-c", code, str(marker)], timeout=.5)
            pid = int(marker.read_text())
            status = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
            self.assertTrue(not status.stdout.strip() or status.stdout.strip().startswith("Z"))

    @unittest.skipIf(os.name == "nt", "POSIX process groups")
    def test_inflight_child_is_joined_on_both_signals(self):
        for signum in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(signum=signum), tempfile.TemporaryDirectory() as root:
                marker = Path(root) / "child"
                code = "import importlib.util,sys,signal;spec=importlib.util.spec_from_file_location('demo',sys.argv[1]);demo=importlib.util.module_from_spec(spec);spec.loader.exec_module(demo);demo.cmd_bounded(type('Args',(),{'timeout':30,'argv':[sys.executable,'-c',\"import os,time,sys;open(sys.argv[1],'w').write(str(os.getpid()));time.sleep(30)\",sys.argv[2]]})())"
                child = subprocess.Popen([sys.executable, "-c", code, demo.__file__, str(marker)])
                try:
                    import time
                    deadline = time.monotonic() + 5
                    while not marker.exists() and time.monotonic() < deadline:
                        time.sleep(.02)
                    pid = int(marker.read_text())
                    child.send_signal(signum)
                    self.assertEqual(child.wait(timeout=5), 128 + signum)
                    status = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True)
                    self.assertFalse(status.stdout.strip())
                finally:
                    if child.poll() is None:
                        child.kill(); child.wait()

    @unittest.skipIf(os.name == "nt", "POSIX signal control")
    def test_sigterm_releases_lease_and_removes_header(self):
        self.check_signal(signal.SIGTERM)

    @unittest.skipIf(os.name == "nt", "POSIX signal control")
    def test_sigint_releases_lease_and_removes_header(self):
        self.check_signal(signal.SIGINT)

    def check_signal(self, signum):
        with tempfile.TemporaryDirectory() as root:
            token = Path(root) / "token"
            token.write_text("synthetic")
            marker = Path(root) / "released"
            code = '''import importlib.util,json,time,sys
from pathlib import Path
from types import SimpleNamespace
spec=importlib.util.spec_from_file_location("demo",sys.argv[1])
demo=importlib.util.module_from_spec(spec);spec.loader.exec_module(demo)
def flow(args,consumer):
    consumer.lease_held=True
    def call(operation,params=None):
        if operation=="release_input_lease":
            Path(sys.argv[3]).write_text("released")
            consumer.lease_held=False
        return {"outcome":"answered_locally"}
    consumer.call=call
    print(json.dumps({"header":consumer.header_file}),flush=True)
    time.sleep(30)
demo.consumer_flow=flow
demo.cmd_consumer(SimpleNamespace(consumer_port=18443,device="synthetic",service="synthetic",token_file=sys.argv[2]))
'''
            child = subprocess.Popen([sys.executable, "-c", code, str(Path(demo.__file__)),
                                      str(token), str(marker)], stdout=subprocess.PIPE, text=True)
            try:
                header = Path(json.loads(child.stdout.readline())["header"])
                child.send_signal(signum)
                self.assertEqual(child.wait(timeout=5), 128 + signum)
                self.assertFalse(header.exists())
                self.assertEqual(marker.read_text(), "released")
                self.assertTrue(token.exists())
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
                child.stdout.close()


class SupervisedWrapperRecoveryControls(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "POSIX guest wrapper process control")
    def test_replacement_wait_requires_new_generation_and_endpoint(self):
        helper = Path(__file__).with_name("m5-cua-recovery.sh").resolve()
        with tempfile.TemporaryDirectory() as root:
            # Substitute just the guest boundary. Use the real wait script
            # on temporary files and advance its clock without a VM or sudo.
            probe = r"""
set -eu
source "$1"
C23_GENERATION=generation
address_file=address
OLD_GENERATION=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
OLD_ADDRESS=127.0.0.1:41001
CONSUMER_PID=$$
gexec() {
    [[ "$1 $2 $3 $4 $5" = "sudo -u cua bash -c" ]] || return 1
    local body="$6"
    shift 6
    bash -c "sleep() { :; }; $body" "$@"
}
c23_wait_for_replacement "$address_file"
"""
            for generation, endpoint, expected in (
                ("a" * 32, 41002, 1), ("b" * 32, 41001, 1),
                ("invalid", 41002, 1), ("b" * 32, 41002, 0),
            ):
                with self.subTest(generation=generation, endpoint=endpoint):
                    Path(root, "generation").write_text(generation + "\n")
                    Path(root, "address").write_text(f"127.0.0.1:{endpoint}")
                    proc = subprocess.run(["bash", "-c", probe, "probe", str(helper)], cwd=root,
                                          capture_output=True, text=True, timeout=5)
                    self.assertEqual(proc.returncode, expected, proc.stderr)
                    self.assertEqual(proc.stderr, "")

    @unittest.skipIf(os.name == "nt", "POSIX guest wrapper process control")
    def test_nonce_trigger_retires_only_its_child_and_rejects_wrong_nonce(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            stubs = root / "bin"
            stubs.mkdir()
            uname = stubs / "uname"
            uname.write_text("#!/bin/sh\nprintf 'Linux\\n'\n")
            uname.chmod(0o755)
            curl = stubs / "curl"
            curl.write_text("#!/bin/sh\nexit 0\n")
            curl.chmod(0o755)
            pid_file = root / "server.pid"
            server_start = root / "cua-server-start"
            server_start.write_text(
                "#!/bin/sh\n"
                "echo $$ >\"$FAKE_PID_FILE\"\n"
                "exec python3 -c 'import signal,time,sys; "
                "signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0)); time.sleep(60)'\n"
            )
            server_start.chmod(0o755)
            source = (Path(demo.__file__).resolve().parent.parent
                      / "tests/cua-fixture/cua-backend-supervised.sh").read_text()
            source = source.replace("/usr/local/bin/cua-server-start", f'"{server_start}"')
            wrapper = root / "cua-backend-supervised.sh"
            wrapper.write_text(source)
            wrapper.chmod(0o755)

            address = root / "backend.address"
            nonce = "0123456789ab"
            trigger = Path(f"{address}.m5-c23-{nonce}.trigger")
            generation_file = Path(f"{address}.m5-c23-{nonce}.generation")
            env = dict(os.environ, PATH=f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
                       FAKE_PID_FILE=str(pid_file))
            process = subprocess.Popen(
                [str(wrapper), str(address), "native", "--m5-c23-test-nonce", nonce],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                env=env, start_new_session=True,
            )
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline and not (address.exists() and generation_file.exists() and pid_file.exists()):
                    if process.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(address.exists())
                self.assertTrue(generation_file.exists())
                server_pid = int(pid_file.read_text())
                generation = generation_file.read_text().strip()
                self.assertRegex(generation, r"^[0-9a-f]{32}$")

                trigger.write_text("wrong-nonce\n")
                deadline = time.monotonic() + 3
                while trigger.exists() and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertFalse(trigger.exists())
                self.assertIsNone(process.poll())
                os.kill(server_pid, 0)

                tmp = Path(f"{trigger}.tmp")
                tmp.write_text(f"{nonce}\n")
                os.replace(tmp, trigger)
                self.assertEqual(process.wait(timeout=5), 0)
                retired = Path(f"{address}.m5-c23-{nonce}.retired-{generation}")
                fields = retired.read_text().split()
                self.assertEqual(fields[:3], [nonce, generation, "signaled"])
                self.assertEqual(fields[3], "0")
                self.assertFalse(trigger.exists())
                with self.assertRaises(ProcessLookupError):
                    os.kill(server_pid, 0)
            finally:
                if process.poll() is None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=5)
                if process.stdout:
                    process.stdout.close()
                if process.stderr:
                    process.stderr.close()

    @unittest.skipIf(os.name == "nt", "POSIX guest wrapper process control")
    def test_process_loss_marker_is_generation_scoped_and_records_replacement(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            stubs = root / "bin"
            stubs.mkdir()
            uname = stubs / "uname"
            uname.write_text("#!/bin/sh\nprintf 'Linux\\n'\n")
            uname.chmod(0o755)
            curl = stubs / "curl"
            curl.write_text("#!/bin/sh\nexit 0\n")
            curl.chmod(0o755)
            pid_file = root / "server.pids"
            server_start = root / "cua-server-start"
            server_start.write_text(
                "#!/bin/sh\n"
                "echo $$ >>\"$FAKE_PID_FILE\"\n"
                "exec python3 -c 'import signal,time,sys; "
                "signal.signal(signal.SIGTERM, lambda signum, frame: sys.exit(0)); time.sleep(60)'\n"
            )
            server_start.chmod(0o755)
            source = (Path(demo.__file__).resolve().parent.parent
                      / "tests/cua-fixture/cua-backend-supervised.sh").read_text()
            source = source.replace("/usr/local/bin/cua-server-start", f'"{server_start}"')
            adapter = root / "fake-adapter.py"
            adapter.write_text("import time\ntime.sleep(60)\n")
            source = source.replace("/opt/cua-fixture/cua-lost-answer.py", f'"{adapter}"')
            wrapper = root / "cua-backend-supervised.sh"
            wrapper.write_text(source)
            wrapper.chmod(0o755)

            address = root / "backend.address"
            nonce = "fedcba987654"
            prefix = Path(f"{address}.m5-process-loss-{nonce}")
            marker = Path(f"{prefix}.success")
            generation_file = Path(f"{prefix}.generation")
            env = dict(os.environ, PATH=f"{stubs}{os.pathsep}{os.environ.get('PATH', '')}",
                       FAKE_PID_FILE=str(pid_file))

            def start_wrapper(address_file, run_nonce):
                return subprocess.Popen(
                    [str(wrapper), str(address_file), "native", "--m5-process-loss-nonce", run_nonce],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                    env=env, start_new_session=True,
                )

            def wait_until(predicate, process, timeout=5):
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    if process.poll() is not None:
                        break
                    time.sleep(0.02)
                self.assertTrue(predicate(), "condition did not become true before timeout")

            def publish_marker(value):
                tmp = Path(f"{marker}.tmp")
                tmp.write_text(value + "\n")
                os.replace(tmp, marker)

            process = None
            replacement = None
            try:
                process = start_wrapper(address, nonce)
                wait_until(lambda: address.exists() and generation_file.exists() and pid_file.exists(), process)
                old_generation = generation_file.read_text().strip()
                self.assertRegex(old_generation, r"^[0-9a-f]{32}$")
                old_pid = int(pid_file.read_text().splitlines()[-1])

                publish_marker(f"click-success {nonce} {'0' * 32}")
                wait_until(lambda: not marker.exists(), process)
                self.assertIsNone(process.poll(), "mismatched marker must not stop the wrapper")
                os.kill(old_pid, 0)

                publish_marker(f"click-success {nonce} {old_generation}\n")
                wait_until(lambda: not marker.exists(), process)
                self.assertIsNone(process.poll(), "extra newline must not arm process loss")
                os.kill(old_pid, 0)

                publish_marker(f"click-success {nonce} {old_generation}")
                self.assertEqual(process.wait(timeout=5), 0)
                retired = Path(f"{prefix}.retired-{old_generation}")
                self.assertEqual(retired.read_text().split(), [nonce, old_generation, "signaled", "0"])
                with self.assertRaises(ProcessLookupError):
                    os.kill(old_pid, 0)

                stale_address = root / "stale.address"
                stale_nonce = "0123456789ab"
                stale_marker = Path(f"{stale_address}.m5-process-loss-{stale_nonce}.success")
                stale_marker.write_text(f"click-success {stale_nonce} {'1' * 32}\n")
                stale_start = subprocess.run(
                    [str(wrapper), str(stale_address), "native", "--m5-process-loss-nonce", stale_nonce],
                    capture_output=True, text=True, env=env, timeout=5,
                )
                self.assertEqual(stale_start.returncode, 2)
                self.assertIn("stale M5 process-loss success marker", stale_start.stderr)
                self.assertEqual(len(pid_file.read_text().splitlines()), 1)

                replacement = start_wrapper(address, nonce)
                wait_until(
                    lambda: generation_file.exists()
                    and generation_file.read_text().strip() != old_generation
                    and Path(f"{prefix}.replacement-{old_generation}").exists()
                    and len(pid_file.read_text().splitlines()) == 2,
                    replacement,
                )
                new_generation = generation_file.read_text().strip()
                new_pid = int(pid_file.read_text().splitlines()[-1])
                self.assertRegex(new_generation, r"^[0-9a-f]{32}$")
                self.assertNotEqual(old_generation, new_generation)
                evidence = Path(f"{prefix}.replacement-{old_generation}").read_text().split()
                self.assertEqual(evidence, [nonce, old_generation, new_generation, "replacement"])

                publish_marker(f"click-success {nonce} {new_generation}")
                time.sleep(0.2)
                self.assertIsNone(replacement.poll(), "one-shot replacement must ignore later markers")
                os.kill(new_pid, 0)
            finally:
                for child in (replacement, process):
                    if child is not None and child.poll() is None:
                        try:
                            os.killpg(child.pid, signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                        try:
                            child.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            os.killpg(child.pid, signal.SIGKILL)
                            child.wait(timeout=3)
                for child in (replacement, process):
                    if child is not None:
                        if child.stdout:
                            child.stdout.close()
                        if child.stderr:
                            child.stderr.close()


if __name__ == "__main__":
    unittest.main()
