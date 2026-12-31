#!/usr/bin/env python3
"""Offline fail-closed controls for the M5 CUA cluster proof validator."""

import importlib.util
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path


MODULE_PATH = Path(__file__).with_name("m5-cua-cluster.py")
SPEC = importlib.util.spec_from_file_location("m5_cua_cluster", MODULE_PATH)
cluster = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cluster)


class HarnessEnvironment(unittest.TestCase):
    def test_consumer_and_harness_share_run_scoped_revocation_paths(self):
        helper = MODULE_PATH.with_name("m5-cua-cluster-env.sh")
        prefix = "M5_CUA_CLUSTER_LEASE_REVOCATION_"
        for inherited in ({}, {prefix + "REQUEST_PATH": "old", prefix + "SIGNAL_PATH": "old"}):
            with self.subTest(inherited=bool(inherited)):
                proc = subprocess.run(
                    ["bash", "-eu", "-c", """
                        source "$1"
                        CLUSTER_DIR='private fixture'
                        S=certs OUT='public evidence' NONCE=0123456789ab
                        CLUSTER_LEASE_REVOCATION=1
                        m5_cua_cluster_paths
                        bash -eu -c '
                            test "$M5_CUA_CLUSTER_LEASE_REVOCATION" = 1
                            test "$M5_CUA_CLUSTER_LEASE_REVOCATION_REQUEST_PATH" = "$1"
                            test "$M5_CUA_CLUSTER_LEASE_REVOCATION_SIGNAL_PATH" = "$2"
                        ' harness "$CLUSTER_LEASE_REVOCATION_REQUEST_PATH" "$CLUSTER_LEASE_REVOCATION_SIGNAL_PATH"
                        printf '%s\\n' "$CLUSTER_LEASE_REVOCATION_REQUEST_PATH" "$CLUSTER_LEASE_REVOCATION_SIGNAL_PATH"
                    """, "demo", str(helper)],
                    env={"PATH": os.environ["PATH"], **inherited},
                    capture_output=True, text=True,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertEqual(proc.stdout.splitlines(), [
                    "private fixture/lease-revocation-request.json",
                    "public evidence/cluster-lease-revocation-signal.json",
                ])


class ProofControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.run_id = "0123456789ab"
        self.run_started = 1_000_000
        self.now = self.run_started + 1_000

    def tearDown(self):
        self.temp.cleanup()

    def write(self, name, payload):
        path = self.root / name
        path.write_text(json.dumps(payload))
        os.utime(path, (self.now / 1000, self.now / 1000))
        return path

    def rotation(self):
        return {
            "schema": "agentuplink.m5-cua-cluster-rotation.v1",
            "run_id": self.run_id,
            "observed_at_ms": self.now,
            "owner_node": "relay-a",
            "ingress_node": "relay-b",
            "owner_session_id": "session-a",
            "owner_epoch": 4,
            "generation_before_rotation": 1,
            "generation_after_rotation": 2,
            "rotations_completed": 1,
            "matched_request_ids": ["request-before"],
        }

    def final(self):
        return {
            "schema": "agentuplink.m5-cua-cluster-proof.v1",
            "run_id": self.run_id,
            "observed_at_ms": self.now,
            "owner_node": "relay-a",
            "ingress_node": "relay-b",
            "owner_session_id": "session-a",
            "owner_epoch": 4,
            "rotations_completed": 1,
            "active_generation": 2,
            "candidate_generation": None,
            "generation_before_rotation": 1,
            "generation_after_rotation": 2,
            "pre_rotation_request_ids": ["request-before"],
            "post_rotation_request_ids": ["request-after"],
            "matched_request_ids": ["request-before", "request-after"],
        }

    def revocation_signal(self):
        return {
            "schema": "agentuplink.m5-cua-cluster-lease-revocation-signal.v1",
            "run_id": self.run_id,
            "observed_at_ms": self.now,
            "catalog_operation": "tenant_scoped_revoke_grant",
            "tenant_id": "tenant-a",
            "principal_id": "revoked-holder",
            "device_id": "device-a",
            "service_id": "computer-a",
            "grant_revision_before": 1,
            "grant_revision": 2,
            "control_message": "PRINCIPAL_SESSIONS_END",
            "control_reason": "AUTHORIZATION_REVOKED",
            "control_owner_node": "relay-a",
            "owner_session_id": "session-a",
            "owner_session_id_before": "session-a",
            "owner_session_id_after": "session-a",
            "owner_epoch": 4,
            "owner_epoch_before": 4,
            "owner_epoch_after": 4,
            "active_generation_before": 2,
            "active_generation_after": 2,
            "control_sent_before": 0,
            "control_sent_after": 1,
            "control_sent_delta": 1,
            "control_failed_delta": 0,
            "control_unsupported_delta": 0,
            "elapsed_ms": 350,
            "holder_lease_sha256": "a" * 64,
            "target_sha256": "b" * 64,
            "holder_acquired": True,
            "competitor_refused_before_revoke": True,
        }

    def revocation_consumer(self):
        return {
            "schema": "agentuplink.m5-cua-cluster-lease-revocation-consumer.v1",
            "run_id": self.run_id,
            "observed_at_ms": self.now,
            "holder_acquired": True,
            "competitor_refused_before_revoke": True,
            "former_holder_refused_by_relay": True,
            "holder_refusal_status": "404",
            "holder_refusal_code": "SERVICE_NOT_FOUND",
            "holder_refusal_execution": "not_dispatched",
            "holder_release_attempted": False,
            "competitor_acquired_after_revoke": True,
            "competitor_released": True,
            "same_target": True,
            "distinct_lease": True,
            "operation_order": [
                "holder.acquire_input_lease",
                "competitor.acquire_input_lease",
                "holder.acquire_input_lease",
                "competitor.acquire_input_lease",
                "competitor.release_input_lease",
            ],
            "desktop_action_count": 0,
            "holder_lease_sha256": "a" * 64,
            "replacement_lease_sha256": "c" * 64,
            "target_sha256": "b" * 64,
            "replacement_target_sha256": "b" * 64,
            "elapsed_ms": 1_250,
            "lease_idle_expiry_ms": 300_000,
            "max_elapsed_ms": 30_000,
        }

    def backend_witness(self):
        return {
            "schema": "agentuplink.m5-cua-cluster-backend-witness.v1",
            "run_id": self.run_id,
            "observed_at_ms": self.now,
            "endpoint_sha256": "d" * 64,
            "pid": 123,
            "start_ticks": 987,
        }

    def assert_rejected(self, callback):
        with self.assertRaises(cluster.ProofError):
            callback()

    def rotation_check(self, path, *, now_ms=None):
        return cluster.validate_rotation(
            path,
            run_id=self.run_id,
            run_started_ms=self.run_started,
            now_ms=self.now if now_ms is None else now_ms,
        )

    def final_check(self, path, rotation_path, *, lost_answer=False):
        return cluster.validate_final(
            path,
            rotation_path,
            run_id=self.run_id,
            run_started_ms=self.run_started,
            now_ms=self.now,
            lost_answer=lost_answer,
        )

    def revocation_check(self, signal=None, consumer=None, before=None, after=None):
        signal_path = self.write("revocation-signal.json", self.revocation_signal() if signal is None else signal)
        consumer_path = self.write("revocation-consumer.json", self.revocation_consumer() if consumer is None else consumer)
        before_path = self.write("backend-before.json", self.backend_witness() if before is None else before)
        after_path = self.write("backend-after.json", self.backend_witness() if after is None else after)
        return cluster.validate_revocation(
            signal_path,
            consumer_path,
            before_path,
            after_path,
            run_id=self.run_id,
            run_started_ms=self.run_started,
            now_ms=self.now,
        )

    def test_accepts_current_correlated_non_owner_rotation_proof(self):
        path = self.write("rotation.json", self.rotation())
        result = self.rotation_check(path)
        self.assertTrue(result["ok"])
        self.assertEqual(result["owner_node"], "relay-a")
        self.assertEqual(result["ingress_node"], "relay-b")

    def test_accepts_repeat_after_same_owner_rotation(self):
        rotation = self.write("rotation.json", self.rotation())
        final = self.write("final.json", self.final())
        result = self.final_check(final, rotation)
        self.assertTrue(result["ok"])
        self.assertEqual(result["post_rotation_requests"], 1)

    def test_lost_answer_must_be_a_single_new_matched_request(self):
        rotation = self.write("rotation.json", self.rotation())
        proof = dict(self.final(), lost_answer_request_id="request-after")
        final = self.write("final.json", proof)
        result = self.final_check(final, rotation, lost_answer=True)
        self.assertEqual(result["lost_answer_request_id"], "request-after")
        with self.assertRaises(cluster.ProofError):
            self.final_check(final, rotation)
        for changes in [
            {"lost_answer_request_id": value}
            for value in (None, "", False, "unknown", "request-before")
        ] + [
            {"matched_request_ids": ["request-before", "request-after", "request-after"]},
            {"post_rotation_request_ids": ["request-after", "request-after"]},
            {"matched_request_ids": ["request-before"]},
            {"pre_rotation_request_ids": ["request-after"]},
        ]:
            with self.subTest(changes=changes), self.assertRaises(cluster.ProofError):
                final = self.write("final.json", dict(proof, **changes))
                self.final_check(final, rotation, lost_answer=True)

        ambiguous = self.rotation()
        ambiguous["matched_request_ids"].append("request-after")
        rotation = self.write("rotation.json", ambiguous)
        with self.assertRaises(cluster.ProofError):
            self.final_check(self.write("final.json", proof), rotation, lost_answer=True)

    def test_accepts_controlled_revocation_and_same_target_transfer(self):
        result = self.revocation_check()
        self.assertTrue(result["ok"])
        self.assertEqual(result["control_message"], "PRINCIPAL_SESSIONS_END")
        self.assertTrue(result["backend_unchanged"])

    def test_rejects_revocation_without_control_send(self):
        signal = self.revocation_signal()
        signal["control_sent_after"] = 0
        signal["control_sent_delta"] = 0
        self.assert_rejected(lambda: self.revocation_check(signal=signal))

    def test_rejects_grant_revision_that_did_not_advance(self):
        signal = self.revocation_signal()
        signal["grant_revision"] = signal["grant_revision_before"]
        self.assert_rejected(lambda: self.revocation_check(signal=signal))

    def test_rejects_owner_session_reconnect_during_revocation(self):
        signal = self.revocation_signal()
        signal["owner_session_id_after"] = "replacement-session"
        self.assert_rejected(lambda: self.revocation_check(signal=signal))

    def test_rejects_owner_epoch_replacement_during_revocation(self):
        signal = self.revocation_signal()
        signal["owner_epoch_after"] = 5
        self.assert_rejected(lambda: self.revocation_check(signal=signal))

    def test_rejects_backend_replacement_during_revocation(self):
        after = self.backend_witness()
        after["pid"] = 124
        self.assert_rejected(lambda: self.revocation_check(after=after))

    def test_rejects_revoked_holder_release(self):
        consumer = self.revocation_consumer()
        consumer["holder_release_attempted"] = True
        self.assert_rejected(lambda: self.revocation_check(consumer=consumer))

    def test_rejects_transfer_to_a_different_target(self):
        consumer = self.revocation_consumer()
        consumer["replacement_target_sha256"] = "e" * 64
        self.assert_rejected(lambda: self.revocation_check(consumer=consumer))

    def test_rejects_transfer_after_idle_expiry(self):
        consumer = self.revocation_consumer()
        consumer["elapsed_ms"] = 300_000
        self.assert_rejected(lambda: self.revocation_check(consumer=consumer))

    def test_rejects_desktop_action_in_revocation_subcase(self):
        consumer = self.revocation_consumer()
        consumer["desktop_action_count"] = 1
        consumer["operation_order"].append("holder.click")
        self.assert_rejected(lambda: self.revocation_check(consumer=consumer))

    def test_rejects_control_path_failure_or_unsupported_device(self):
        signal = self.revocation_signal()
        signal["control_failed_delta"] = 1
        self.assert_rejected(lambda: self.revocation_check(signal=signal))

    def test_rejects_missing_proof(self):
        self.assert_rejected(lambda: self.rotation_check(self.root / "absent.json"))

    def test_rejects_stale_proof(self):
        payload = self.rotation()
        payload["observed_at_ms"] = self.now
        path = self.write("stale.json", payload)
        fresh_mtime_now = self.now + cluster.MAX_PROOF_AGE_MS + 1
        os.utime(path, (fresh_mtime_now / 1000, fresh_mtime_now / 1000))
        self.assert_rejected(lambda: self.rotation_check(path, now_ms=fresh_mtime_now))

    def test_rejects_stale_proof_file_even_with_recent_payload_timestamp(self):
        now = self.now + cluster.MAX_PROOF_AGE_MS + 2_000
        payload = self.rotation()
        payload["observed_at_ms"] = now
        path = self.write("stale-file.json", payload)
        os.utime(path, (self.now / 1000, self.now / 1000))
        self.assert_rejected(lambda: self.rotation_check(path, now_ms=now))

    def test_rejects_proof_from_another_run(self):
        payload = self.rotation()
        payload["run_id"] = "fedcba987654"
        path = self.write("other-run.json", payload)
        self.assert_rejected(lambda: self.rotation_check(path))

    def test_rejects_owner_ingress_collapse(self):
        payload = self.rotation()
        payload["ingress_node"] = "relay-a"
        path = self.write("local-only.json", payload)
        self.assert_rejected(lambda: self.rotation_check(path))

    def test_rejects_rotation_without_commit(self):
        payload = self.rotation()
        payload["rotations_completed"] = 0
        path = self.write("uncommitted.json", payload)
        self.assert_rejected(lambda: self.rotation_check(path))

    def test_rejects_uncorrelated_ingress_evidence(self):
        payload = self.rotation()
        payload["matched_request_ids"] = []
        path = self.write("unmatched.json", payload)
        self.assert_rejected(lambda: self.rotation_check(path))

    def test_rejects_final_owner_change(self):
        rotation = self.write("rotation.json", self.rotation())
        payload = self.final()
        payload["owner_session_id"] = "successor-session"
        final = self.write("changed-owner.json", payload)
        self.assert_rejected(lambda: self.final_check(final, rotation))

    def test_rejects_missing_post_rotation_repeat(self):
        rotation = self.write("rotation.json", self.rotation())
        payload = self.final()
        payload["post_rotation_request_ids"] = []
        final = self.write("no-repeat.json", payload)
        self.assert_rejected(lambda: self.final_check(final, rotation))

    def test_rejects_missing_final_proof(self):
        rotation = self.write("rotation.json", self.rotation())
        self.assert_rejected(lambda: self.final_check(self.root / "absent-final.json", rotation))

    def test_rejects_final_proof_that_loses_rotation_count(self):
        rotation_payload = self.rotation()
        rotation_payload["rotations_completed"] = 2
        rotation = self.write("rotation.json", rotation_payload)
        payload = self.final()
        final = self.write("lost-rotation.json", payload)
        self.assert_rejected(lambda: self.final_check(final, rotation))

    def test_rejects_reused_request_as_post_rotation_repeat(self):
        rotation = self.write("rotation.json", self.rotation())
        payload = self.final()
        payload["post_rotation_request_ids"] = ["request-before"]
        payload["matched_request_ids"] = ["request-before"]
        final = self.write("reused-request.json", payload)
        self.assert_rejected(lambda: self.final_check(final, rotation))


if __name__ == "__main__":
    unittest.main()
