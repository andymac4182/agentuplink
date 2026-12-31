import copy
import os
from pathlib import Path
import runpy
import subprocess
import unittest

VERIFY = runpy.run_path(str(Path(__file__).with_name("m5-cua-owner-loss.py")))["verify"]
NONCE = "0123456789ab"
CLICK = "12345678-1234-4321-9876-123456789abc"


class OwnerLossProofTests(unittest.TestCase):
    def setUp(self):
        self.route = dict(run_id=NONCE, ingress_request_id=CLICK, owner_request_id=CLICK,
                          final_ingress_request_id=CLICK, initial_owner="relay-a",
                          ingress="relay-b", stopped_owner="relay-a", replacement_owner="relay-c",
                          same_device=True, owner_session_replaced=True, ingress_click_requests=1)
        self.guest = dict(run_id=NONCE, clicks_before=2, clicks_after_recovery=3,
                          armed_click_dispatches=1, backend_succeeded=True,
                          reply_held_at_owner_shutdown=True, text_unchanged=True)
        self.consumer = dict(run_id=NONCE, click_calls=1, curl_exit=0, http_version="2",
                             http_status="502",
                             answer={"error": {"code": "HTTP_STREAM_INTERRUPTED",
                                               "execution": "unknown"}},
                             fresh_capture_matches_fixture=True, fresh_lease_released=True)

    def test_accepts_correlated_terminal_unknown_and_reconnection(self):
        self.assertEqual(VERIFY(NONCE, self.route, self.guest, self.consumer)["click_delta"], 1)

    def test_fresh_runner_rejects_incompatible_fault_modes_before_guest_start(self):
        runner = Path(__file__).with_name("m5-cua-demo.sh")
        env = {key: value for key, value in os.environ.items()
               if not key.startswith("M5_") and key != "KEEP_VM"}
        for flags, expected in (
            ({"M5_CUA_CLUSTER_OWNER_LOSS": "yes"}, "must be 0 or 1"),
            ({"M5_CUA_CLUSTER_MODE": "0"}, "separate three-relay guest run"),
            ({"M5_CUA_CLUSTER_MODE": "1", "KEEP_VM": "1"}, "disposable guest"),
            ({"M5_CUA_CLUSTER_MODE": "1", "M5_CUA_CANCEL_AFTER_DISPATCH": "1"},
             "separate three-relay guest run"),
        ):
            with self.subTest(flags=flags):
                process = subprocess.run(
                    ["bash", str(runner)], env={**env, "M5_CUA_CLUSTER_OWNER_LOSS": "1", **flags},
                    capture_output=True, text=True, timeout=5,
                )
                self.assertEqual(process.returncode, 1, process.stderr)
                self.assertIn(expected, process.stderr)

    def test_rejects_stale_replayed_or_pre_dispatch_evidence(self):
        for witness, field, replacement in (
            (0, "run_id", "000000000000"),
            (0, "owner_request_id", "12345678-1234-4321-9876-123456789abd"),
            (0, "final_ingress_request_id", None),
            (0, "replacement_owner", "relay-a"),
            (0, "same_device", False),
            (0, "ingress_click_requests", 2),
            (1, "clicks_after_recovery", 4),
            (1, "armed_click_dispatches", True),
            (1, "reply_held_at_owner_shutdown", False),
            (2, "click_calls", 2),
            (2, "curl_exit", False),
            (2, "http_status", "503"),
            (2, "answer", {"error": {"code": "HTTP_STREAM_INTERRUPTED",
                                     "execution": "not_dispatched"}}),
            (2, "fresh_lease_released", False),
        ):
            with self.subTest(field=field):
                evidence = copy.deepcopy((self.route, self.guest, self.consumer))
                evidence[witness][field] = replacement
                with self.assertRaises(ValueError):
                    VERIFY(NONCE, *evidence)


if __name__ == "__main__":
    unittest.main()
