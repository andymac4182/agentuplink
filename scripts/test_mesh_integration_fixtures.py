"""Focused offline tests for the fixed #373 integration fixture adapters."""

import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest


SCRIPT = Path(__file__).with_name("mesh-integration-fixtures.py")
SPEC = importlib.util.spec_from_file_location("mesh_integration_fixtures", SCRIPT)
fixtures = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fixtures)
GATE_SCRIPT = Path(__file__).with_name("mesh-integration-gate.py")
GATE_SPEC = importlib.util.spec_from_file_location("mesh_integration_gate", GATE_SCRIPT)
gate = importlib.util.module_from_spec(GATE_SPEC)
GATE_SPEC.loader.exec_module(gate)

CANDIDATE = "1" * 40


def raw_jsonl(records):
    return "".join(json.dumps(record, separators=(",", ":")) + "\n" for record in records)


def identity_child(protocol, revision=CANDIDATE):
    scenario, fixture_name = fixtures.IDENTITY_SCENARIOS[protocol]
    evidence = {"protocol": protocol, **fixtures.IDENTITY_EVIDENCE}
    return {
        "schema_version": 1,
        "scenario": scenario,
        "seed": 1,
        "revision": revision,
        "toolchain": "1.100.1",
        "features": ["http2", "http3"],
        "environment": {"os": "test", "arch": "test"},
        "evidence": evidence,
        "fixtures": [{"name": fixture_name, "required": True, "status": "available"}],
        "load": {"offered": 10, "completed": 10, "concurrency": 2, "duration_ms": 1},
        "units": "rotation checks",
        "timeout_ms": 40_000,
        "success_count": 10,
        "failure_count": 0,
        "verdict": "passed",
        "failure": None,
        "phases_ms": {"setup": 0, "run": 1, "check": 0, "teardown": 0},
        "cleanup": {"teardown_completed": True, "scratch_removed": True, "checks": {}},
    }


def hedge_measurement(scenario, variant, repeat):
    match_id = f"mesh-hedge-354-{scenario}"
    return {
        "schema_version": 1,
        "scenario": scenario,
        "seed": 741,
        "revision": CANDIDATE,
        "toolchain": "1.100.1",
        "features": ["hedge-qualification"],
        "fixtures": [
            {"name": "synthetic_verified_peer_stages", "required": True, "status": "available"}
        ],
        "load": {
            "offered": 16,
            "completed": 16,
            "concurrency": 1,
            "model": "closed_loop",
            "payload_bytes": 4096,
            "match_id": match_id,
            "variant": variant,
            "repeat": repeat,
            "max_attempts_per_operation": 2,
        },
        "units": "verified logical operations",
        "success_count": 16,
        "failure_count": 0,
        "verdict": "passed",
        "failure": None,
        "measurement": {
            "verified_operations": 16,
            "failed_operations": 0,
            "useful_bytes": 65_536,
            "deadline_met": True,
            "timeouts": 0,
            "rejections": 0,
            "errors": 0,
            "corrupt_responses": 0,
        },
    }


def hedge_observation(scenario, variant, repeat):
    slow = fixtures.HEDGE_SCENARIOS[scenario]["slow"]
    hedge_started = variant == "hedged" and slow
    attempts = 2 if hedge_started else 1
    cancelled = 1 if hedge_started else 0
    loser_before = 1024 if scenario == "midstream-stall" and hedge_started else 0
    winner = "alternate" if hedge_started else "primary"
    operations = []
    for operation_id in range(16):
        operations.append(
            {
                "start_order": ["primary", "alternate"] if hedge_started else ["primary"],
                "id": operation_id,
                "winner_peer": winner,
                "winner_latency_ns": 50_000_000 if hedge_started else 100_000_000,
                "primary_start_ns": 1_000,
                "alternate_start_ns": 40_001_000 if hedge_started else None,
                "attempts": attempts,
                "logical_bytes": 4096,
                "peer_payload_bytes_received": 4096 + loser_before,
                "loser_bytes_before_cancel": loser_before,
                "loser_bytes_after_cancel": 0,
                "origin_calls": 0,
                "attempt_limit": 2,
                "concurrency_limit": 2 if variant == "hedged" else 1,
                "peak_peer_concurrency": attempts,
                "canceled_attempts": cancelled,
                "stages_created": attempts,
                "stages_dropped": attempts,
                "stage_cleanup_verified": True,
            }
        )
    wasted = loser_before * 16
    return {
        "schema_version": 1,
        "record_type": "hedge_observation",
        "scenario": scenario,
        "seed": 741,
        "repeat": repeat,
        "variant": variant,
        "match_id": f"mesh-hedge-354-{scenario}",
        "load_model": "closed_loop",
        "load_concurrency": 1,
        "hedge_after_ms": 40,
        "attempts": attempts * 16,
        "logical_bytes": 65_536,
        "peer_payload_bytes_received": 65_536 + wasted,
        "wasted_peer_payload_bytes": wasted,
        "loser_bytes_before_cancel": wasted,
        "loser_bytes_after_cancel": 0,
        "origin_calls": 0,
        "peak_peer_concurrency": attempts,
        "canceled_attempts": cancelled * 16,
        "stages_created": attempts * 16,
        "stages_dropped": attempts * 16,
        "stage_cleanup_verified": True,
        "operations": operations,
    }


def hedge_source_records():
    records = []
    for scenario in fixtures.HEDGE_SCENARIOS:
        for repeat in range(4):
            for variant in ("unhedged", "hedged"):
                records.append(hedge_measurement(scenario, variant, repeat))
                records.append(hedge_observation(scenario, variant, repeat))
        records.append(
            {
                "schema_version": 1,
                "record_type": "matched_comparison",
                "match_id": f"mesh-hedge-354-{scenario}",
                "baseline_variant": "unhedged",
                "candidate_variant": "hedged",
                "repeat_count": 4,
            }
        )
        slow = fixtures.HEDGE_SCENARIOS[scenario]["slow"]
        wasted = 16_384 if scenario == "midstream-stall" else 0
        records.append(
            {
                "schema_version": 1,
                "record_type": "hedge_latency_waste_tradeoff",
                "scenario": scenario,
                "seed": 741,
                "match_id": f"mesh-hedge-354-{scenario}",
                "load_model": "closed_loop",
                "load_concurrency": 1,
                "operations_per_repeat": 16,
                "pairs": [
                    {
                        "repeat": repeat,
                        "unhedged_p50_latency_ns": 100_000_000,
                        "hedged_p50_latency_ns": 50_000_000 if slow else 100_000_000,
                        "hedged_wasted_peer_payload_bytes": wasted,
                        "hedged_loser_bytes_before_cancel": wasted,
                        "hedged_loser_bytes_after_cancel": 0,
                        "unhedged_duplicate_attempts": 0,
                        "hedged_duplicate_attempts": 16 if slow else 0,
                        "unhedged_origin_calls": 0,
                        "hedged_origin_calls": 0,
                    }
                    for repeat in range(4)
                ],
            }
        )
    return records


def replace_embedded_raw(row, records):
    raw = raw_jsonl(records)
    row["evidence"]["raw_jsonl"] = raw
    row["evidence"]["raw_sha256"] = hashlib.sha256(raw.encode()).hexdigest()
    row["evidence"]["raw_record_count"] = len(records)


def qualification(case_id, source_records, run_id="a" * 32):
    raw = raw_jsonl(source_records).encode()
    return fixtures.build_qualification_record(
        case_id,
        CANDIDATE,
        raw,
        timeout_ms=300_000,
        elapsed_ms=100,
        run_id=run_id,
    )


class MeshIntegrationFixtureTests(unittest.TestCase):
    def test_revision_and_timeout_inputs_are_bounded(self):
        with self.assertRaises(fixtures.FixtureError):
            fixtures.fixture_command("issue-354-fault", "short", Path("/shared/target"), None)
        for value in ("999", "3600001", "not-a-number"):
            with self.subTest(timeout=value), self.assertRaises(argparse.ArgumentTypeError):
                fixtures._positive_timeout(value)
        self.assertEqual(fixtures._positive_timeout("300000"), 300_000)

    def test_fixed_scope_mapping_and_commands_are_separate(self):
        self.assertEqual(
            {
                case_id: (
                    spec["scenario"],
                    spec["scenario_features"],
                    spec["report_filename"],
                )
                for case_id, spec in fixtures.CASE_SPECS.items()
            },
            {
                "issue-354-fault": (
                    "paired-hedge-qualification",
                    ["hedge-qualification"],
                    "issue-354-hedge.jsonl",
                ),
                "issue-358-fault": (
                    "peer-identity-rotation-both",
                    ["http2", "http3"],
                    "issue-358-peer-identity-rotation.jsonl",
                ),
                "identity-isolation": (
                    "authenticated-identity-isolation",
                    ["http2", "http3"],
                    "identity-isolation.jsonl",
                ),
            },
        )
        target = Path("/shared/target")
        revision = CANDIDATE
        hedge = fixtures.fixture_command("issue-354-fault", revision, target, Path("/tmp/raw.jsonl"))
        rotation = fixtures.fixture_command("issue-358-fault", revision, target, None)
        isolation = fixtures.fixture_command("identity-isolation", revision, target, None)
        self.assertIn("hedge-qualification", hedge)
        self.assertIn("--rounds", hedge)
        self.assertIn("4", hedge)
        self.assertIn("16", hedge)
        self.assertEqual(rotation, isolation)
        self.assertIn("both", rotation)
        self.assertIn(str(target), rotation)
        with self.assertRaises(fixtures.FixtureError):
            fixtures.fixture_command("free-form", revision, target, None)

    def test_identity_reports_validate_both_carriers_for_each_distinct_scope(self):
        records = [identity_child("http2"), identity_child("http3")]
        rotation = qualification("issue-358-fault", records, "b" * 32)
        isolation = qualification("identity-isolation", records, "c" * 32)
        self.assertEqual(fixtures.case_evidence_errors(rotation, "issue-358-fault", CANDIDATE), [])
        self.assertEqual(fixtures.case_evidence_errors(isolation, "identity-isolation", CANDIDATE), [])
        self.assertNotEqual(rotation["evidence"]["scope"], isolation["evidence"]["scope"])
        self.assertNotEqual(rotation["evidence"]["run_id"], isolation["evidence"]["run_id"])
        self.assertEqual(
            gate.validate_qualification_record(
                rotation,
                fixtures.CASE_SPECS["issue-358-fault"]["scenario"],
                CANDIDATE,
                fixtures.CASE_SPECS["issue-358-fault"]["scenario_features"],
                "issue-358-fault",
            ),
            [],
        )
        self.assertEqual(
            gate.validate_qualification_record(
                isolation,
                fixtures.CASE_SPECS["identity-isolation"]["scenario"],
                CANDIDATE,
                fixtures.CASE_SPECS["identity-isolation"]["scenario_features"],
                "identity-isolation",
            ),
            [],
        )

    def test_wrong_revision_is_rejected(self):
        valid_rows = [identity_child("http2"), identity_child("http3")]
        row = qualification("issue-358-fault", valid_rows)
        row["revision"] = "2" * 40
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("candidate revision" in error for error in errors))
        wrong_child = copy.deepcopy(valid_rows)
        wrong_child[0]["revision"] = "2" * 40
        row = qualification("issue-358-fault", valid_rows)
        replace_embedded_raw(row, wrong_child)
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("http2 identity row has the wrong revision" in error for error in errors))

    def test_omitted_carrier_is_rejected(self):
        row = qualification("issue-358-fault", [identity_child("http2"), identity_child("http3")])
        replace_embedded_raw(row, [identity_child("http2")])
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("omitted one" in error for error in errors))

    def test_incomplete_identity_phases_are_rejected(self):
        rows = [identity_child("http2"), identity_child("http3")]
        del rows[1]["phases_ms"]["teardown"]
        row = qualification("issue-358-fault", [identity_child("http2"), identity_child("http3")])
        replace_embedded_raw(row, rows)
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("incomplete phases" in error for error in errors))

    def test_skipped_and_error_rows_are_rejected(self):
        valid = [identity_child("http2"), identity_child("http3")]
        for extra in (
            {"schema_version": 1, "scenario": "extra", "verdict": "skipped"},
            {"schema_version": 1, "record_type": "error", "status": "error"},
        ):
            with self.subTest(extra=extra):
                row = qualification("issue-358-fault", valid)
                replace_embedded_raw(row, valid + [extra])
                errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
                self.assertTrue(errors)

    def test_incomplete_cleanup_is_rejected(self):
        row = qualification("issue-358-fault", [identity_child("http2"), identity_child("http3")])
        row["cleanup"]["scratch_removed"] = False
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("scratch directory" in error for error in errors))
        incomplete_child = [identity_child("http2"), identity_child("http3")]
        incomplete_child[1]["cleanup"]["scratch_removed"] = False
        row = qualification("issue-358-fault", [identity_child("http2"), identity_child("http3")])
        replace_embedded_raw(row, incomplete_child)
        errors = fixtures.case_evidence_errors(row, "issue-358-fault", CANDIDATE)
        self.assertTrue(any("http3 identity scratch cleanup" in error for error in errors))

    def test_hedge_delay_and_primary_order_use_the_operation_clock(self):
        scenario = "first-byte-stall"
        for primary, alternate, failure in (
            (2_000_000, 40_000_000, None),
            (2_000_000, 39_999_999, "the 40 ms hedge"),
            (42_000_000, 41_000_000, "the primary"),
        ):
            with self.subTest(primary=primary, alternate=alternate):
                observation = hedge_observation(scenario, "hedged", 0)
                observation["operations"][0].update(
                    primary_start_ns=primary, alternate_start_ns=alternate
                )
                errors = fixtures._hedge_observation_errors(observation, scenario, "hedged", 0)
                if failure:
                    self.assertEqual(errors, [f"hedge operation 0 started before {failure}"])
                else:
                    self.assertEqual(errors, [])

    def test_fast_winner_preserves_the_configured_hedge_limit(self):
        scenario = "fast-primary-control"
        observation = hedge_observation(scenario, "hedged", 0)
        operation = observation["operations"][0]
        self.assertEqual(operation["concurrency_limit"], 2)
        self.assertEqual(operation["peak_peer_concurrency"], 1)
        self.assertEqual(operation["attempts"], 1)
        self.assertEqual(
            fixtures._hedge_observation_errors(observation, scenario, "hedged", 0), []
        )
        for field, wrong in (("concurrency_limit", 1), ("peak_peer_concurrency", 2), ("attempts", 2)):
            with self.subTest(field=field):
                changed = copy.deepcopy(observation)
                changed["operations"][0][field] = wrong
                errors = fixtures._hedge_observation_errors(changed, scenario, "hedged", 0)
                self.assertIn(f"hedge operation 0 has wrong {field}", errors)

    def test_paired_hedge_requires_all_exact_scenarios_and_cleanup_metrics(self):
        records = hedge_source_records()
        row = qualification("issue-354-fault", records)
        self.assertEqual(fixtures.case_evidence_errors(row, "issue-354-fault", CANDIDATE), [])
        self.assertEqual(
            gate.validate_qualification_record(
                row,
                fixtures.CASE_SPECS["issue-354-fault"]["scenario"],
                CANDIDATE,
                fixtures.CASE_SPECS["issue-354-fault"]["scenario_features"],
                "issue-354-fault",
            ),
            [],
        )
        incomplete = copy.deepcopy(records)
        incomplete = [record for record in incomplete if record.get("scenario") != "midstream-stall"]
        bad_row = qualification("issue-354-fault", records)
        replace_embedded_raw(bad_row, incomplete)
        errors = fixtures.case_evidence_errors(bad_row, "issue-354-fault", CANDIDATE)
        self.assertTrue(any("missing or unexpected measurement pairs" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
