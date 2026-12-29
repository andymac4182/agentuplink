"""Synthetic controls for the pinned peer compatibility report logic."""

import importlib.util
import hashlib
import pathlib
import tempfile
import unittest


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
            "'toolchain':'rustc test','features':[],'carriers':['http2']}))"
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
