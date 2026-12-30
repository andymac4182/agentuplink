"""Synthetic controls for the pinned peer compatibility report logic."""

import importlib.util
import hashlib
import pathlib
import tempfile
import unittest
from unittest import mock


SCRIPT = pathlib.Path(__file__).with_name("mesh-compat-qualify.py")
SPEC = importlib.util.spec_from_file_location("mesh_compat_qualify", SCRIPT)
qualify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qualify)


def identity(revision, digest):
    return {
        "revision": revision,
        "sha256": digest,
        "features": [],
    }


class CompatibilityReportControls(unittest.TestCase):
    def test_consumer_rehearsal_requires_distinct_safe_consumer_ids(self):
        with self.assertRaisesRegex(qualify.QualificationError, "require --consumer-rehearsal"):
            qualify.validate_consumer_rehearsal_args(False, "affected", "healthy")
        with self.assertRaisesRegex(qualify.QualificationError, "invalid format"):
            qualify.validate_consumer_rehearsal_args(True, "affected/../other", "healthy")
        with self.assertRaisesRegex(qualify.QualificationError, "must differ"):
            qualify.validate_consumer_rehearsal_args(True, "same", "same")
        qualify.validate_consumer_rehearsal_args(True, "affected", "healthy")

    def test_pki_requires_only_the_selected_adapter_files(self):
        for adapter in (qualify.SHARED_H3_ADAPTER, qualify.TUNNEL_ADAPTER):
            with self.subTest(adapter=adapter), tempfile.TemporaryDirectory() as work:
                directory = pathlib.Path(work)
                paths = qualify.pki_paths(directory)
                required = [path for name, path in paths.items()
                            if name.endswith("_der") == (adapter == qualify.SHARED_H3_ADAPTER)]
                for path in required:
                    path.write_bytes(b"fixture")
                with mock.patch.object(qualify.subprocess, "run", return_value=mock.Mock(returncode=0)):
                    args = ({"path": "fixture"}, directory, 1, adapter)
                    self.assertEqual(qualify.generate_pki(*args), paths)
                    for path in required:
                        path.unlink()
                        with self.assertRaisesRegex(qualify.QualificationError, path.name):
                            qualify.generate_pki(*args)
                        path.write_bytes(b"fixture")

    def test_mixed_evidence_requires_distinct_executable_and_revision(self):
        baseline = identity("a" * 40, "1" * 64)
        candidate = identity("b" * 40, "2" * 64)
        self.assertEqual(qualify.validate_identity_pair(baseline, candidate), [])

        same_binary = dict(candidate, sha256=baseline["sha256"])
        self.assertIn(
            "baseline and candidate executable SHA-256 values are identical",
            qualify.validate_identity_pair(baseline, same_binary),
        )
        same_revision = dict(candidate, revision=baseline["revision"])
        self.assertIn(
            "baseline and candidate embedded revisions are identical",
            qualify.validate_identity_pair(baseline, same_revision),
        )
        different_adapter = dict(candidate, adapter=qualify.SHARED_H3_ADAPTER)
        self.assertIn(
            "baseline and candidate fixture adapters differ",
            qualify.validate_identity_pair(baseline, different_adapter),
        )

    def test_application_profile_keeps_the_five_carrier_wire_matrix(self):
        profile = qualify.matrix_profile(qualify.TUNNEL_ADAPTER)
        self.assertEqual(
            set(profile["supported_carriers"]),
            {"http1", "http1-plain", "http2", "http2-plain", "http3"},
        )
        self.assertEqual(profile["common_carrier"], "http2-plain")
        self.assertEqual(profile["unsupported_carrier"], "http2")
        self.assertIn("http2", profile["candidate_tcp_carriers"])
        self.assertNotIn("http2", profile["baseline_tcp_carriers"])

    def test_shared_adapter_profile_is_h3_only_and_names_non_wire_refusal(self):
        profile = qualify.matrix_profile(qualify.SHARED_H3_ADAPTER)
        self.assertEqual(profile["supported_carriers"], ["http3"])
        self.assertEqual(profile["common_carrier"], "http3")
        self.assertEqual(profile["baseline_tcp_carriers"], [])
        self.assertEqual(profile["candidate_tcp_carriers"], [])
        self.assertEqual(profile["unsupported_carrier"], "http2")
        self.assertTrue(
            any(
                item["combination"] == "HTTP/1 and HTTP/2 carrier pairs"
                for item in profile["uncovered_combinations"]
            )
        )

    def test_refused_mutation_requires_prompt_failure_and_unchanged_count(self):
        refusal = {
            "ok": False,
            "process_exit_status": 1,
            "timed_out": False,
            "failure": "peer HTTP operation failed: carrier refused",
            "elapsed_ms": 14,
        }
        before = {"ok": True, "body_text": "0"}
        after = {"ok": True, "body_text": "0"}
        self.assertTrue(qualify.safe_refusal_observed(refusal, before, after, 2000))
        self.assertFalse(
            qualify.safe_refusal_observed(refusal, before, {"ok": True, "body_text": "1"}, 2000)
        )
        timeout = dict(refusal, failure="peer transport operation timed out", elapsed_ms=2001)
        self.assertFalse(qualify.safe_refusal_observed(timeout, before, after, 2000))

    def test_case_requires_exact_body_and_success_exit(self):
        endpoints = identity("a" * 40, "1" * 64)
        limits = {
            "client_config": {"max_chunk_bytes": 1024, "stream_timeout_ms": 5000},
            "server_config": {"max_chunk_bytes": 4096, "stream_timeout_ms": 8000},
        }
        result = {"ok": True, "process_exit_status": 0, "exact": True}
        case = qualify.case_record(
            "round-trip",
            endpoints,
            identity("b" * 40, "2" * 64),
            "http2-plain",
            limits,
            result,
            expected_ok=True,
            expected_exact=True,
        )
        self.assertEqual(case["verdict"], "passed")
        self.assertTrue(case["client_chunk_limit_fits_server"])
        endpoints["enabled_carriers"] = ["http3"]
        case = qualify.case_record(
            "unsupported-carrier",
            endpoints,
            identity("b" * 40, "2" * 64),
            "http2",
            limits,
            {"ok": False, "process_exit_status": 1, "wire_attempted": False},
            expected_ok=False,
        )
        self.assertEqual(case["client_enabled_carriers"], ["http3"])
        self.assertEqual(case["attempted_carriers"], ["http2"])
        result["exact"] = False
        case = qualify.case_record(
            "round-trip",
            endpoints,
            identity("b" * 40, "2" * 64),
            "http2-plain",
            limits,
            result,
            expected_ok=True,
            expected_exact=True,
        )
        self.assertEqual(case["verdict"], "failed")

    def test_sender_chunk_limit_cannot_exceed_receiver_limit(self):
        endpoints = identity("a" * 40, "1" * 64)
        limits = {
            "client_config": {"max_chunk_bytes": 4096, "stream_timeout_ms": 5000},
            "server_config": {"max_chunk_bytes": 1024, "stream_timeout_ms": 8000},
        }
        case = qualify.case_record(
            "round-trip",
            endpoints,
            identity("b" * 40, "2" * 64),
            "http2-plain",
            limits,
            {"ok": True, "process_exit_status": 0, "exact": True},
            expected_ok=True,
            expected_exact=True,
        )
        self.assertFalse(case["client_chunk_limit_fits_server"])
        self.assertEqual(case["verdict"], "failed")

    def test_pinned_executable_must_describe_the_expected_revision(self):
        description = (
            "import json,sys; "
            "print(json.dumps({'fixture_protocol':1,'revision':'" + "a" * 40 + "',"
            "'toolchain':'rustc test','features':[],'carriers':"
            + repr(qualify.matrix_profile(qualify.TUNNEL_ADAPTER)["supported_carriers"])
            + "}))"
        )
        with tempfile.TemporaryDirectory(prefix="mesh-compat-control-") as directory:
            binary = pathlib.Path(directory) / "fixture"
            binary.write_text("#!/usr/bin/env python3\n" + description + "\n", encoding="utf-8")
            binary.chmod(0o755)
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            found = qualify.describe_binary(binary, digest, "a" * 40)
            self.assertEqual(found["revision"], "a" * 40)
            with self.assertRaises(qualify.QualificationError):
                qualify.describe_binary(binary, "0" * 64, "a" * 40)
            with self.assertRaises(qualify.QualificationError):
                qualify.describe_binary(binary, digest, "b" * 40)

    def test_shared_fixture_must_identify_its_adapter_profile(self):
        description = (
            "import json; "
            "print(json.dumps({'fixture_protocol':1,'revision':'" + "a" * 40 + "',"
            "'toolchain':'rustc test','features':['http3'],"
            "'adapter':'mesh-transport-http3','carriers':['http3']}))"
        )
        with tempfile.TemporaryDirectory(prefix="mesh-compat-control-") as directory:
            binary = pathlib.Path(directory) / "fixture"
            binary.write_text("#!/usr/bin/env python3\n" + description + "\n", encoding="utf-8")
            binary.chmod(0o755)
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            found = qualify.describe_binary(
                binary,
                digest,
                "a" * 40,
                qualify.SHARED_H3_ADAPTER,
            )
            self.assertEqual(found["adapter"], qualify.SHARED_H3_ADAPTER)
            self.assertEqual(found["carriers"], ["http3"])
            with self.assertRaisesRegex(qualify.QualificationError, "reports adapter"):
                qualify.describe_binary(binary, digest, "a" * 40, qualify.TUNNEL_ADAPTER)

    def test_fixture_carrier_description_must_match_adapter_profile(self):
        description = (
            "import json; "
            "print(json.dumps({'fixture_protocol':1,'revision':'" + "a" * 40 + "',"
            "'toolchain':'rustc test','features':[],'carriers':['http3']}))"
        )
        with tempfile.TemporaryDirectory(prefix="mesh-compat-control-") as directory:
            binary = pathlib.Path(directory) / "fixture"
            binary.write_text("#!/usr/bin/env python3\n" + description + "\n", encoding="utf-8")
            binary.chmod(0o755)
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            with self.assertRaisesRegex(qualify.QualificationError, "reports carriers"):
                qualify.describe_binary(binary, digest, "a" * 40)

    def test_unsupported_fixture_cli_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="mesh-compat-control-") as directory:
            binary = pathlib.Path(directory) / "old-fixture"
            binary.write_text("#!/usr/bin/env python3\nimport sys\nsys.exit(2)\n", encoding="utf-8")
            binary.chmod(0o755)
            digest = hashlib.sha256(binary.read_bytes()).hexdigest()
            with self.assertRaisesRegex(qualify.QualificationError, "does not provide the fixture CLI"):
                qualify.describe_binary(binary, digest, "a" * 40)


if __name__ == "__main__":
    unittest.main()
