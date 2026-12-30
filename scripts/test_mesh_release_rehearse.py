"""Offline adversarial controls for the local mesh recovery rehearsal driver."""

import importlib.util
import pathlib
import unittest


SCRIPT = pathlib.Path(__file__).with_name("mesh-release-rehearse.py")
SPEC = importlib.util.spec_from_file_location("mesh_release_rehearse", SCRIPT)
rehearse = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rehearse)


BASELINE_REVISION = "a" * 40
CANDIDATE_REVISION = "b" * 40
BASELINE_SHA256 = "1" * 64
CANDIDATE_SHA256 = "2" * 64
ADAPTER = "tunnel-transport"
SEED = 741
PHASE_CASES = {
    "healthy_before": "healthy-candidate-serves-before-rehearsal",
    "affected_drain": "affected-baseline-active-read-drains-during-rehearsal",
    "healthy_during": "healthy-candidate-serves-during-affected-drain",
    "affected_candidate": "affected-candidate-serves-after-rehearsal-upgrade",
    "affected_rollback": "affected-baseline-serves-after-rehearsal-rollback",
    "healthy_after": "healthy-candidate-serves-after-affected-rollback",
}


def case(name, client, server, *, exact=None, body_text=None, elapsed_ms=None, **extra):
    result = {
        "ok": True,
        "process_exit_status": 0,
        "timed_out": False,
    }
    if exact is not None:
        result["exact"] = exact
    if body_text is not None:
        result["body_text"] = body_text
    if elapsed_ms is not None:
        result["elapsed_ms"] = elapsed_ms
    row = {
        "name": name,
        "client_revision": client,
        "server_revision": server,
        "result": result,
        "verdict": "passed",
        "failure": None,
    }
    row.update(extra)
    return row


def stopped(accepted_mutations):
    return {
        "process_exited": True,
        "exit_status": 0,
        "termination_requested": False,
        "timed_out": False,
        "port_reusable": True,
        "stdout_records": [
            {
                "event": "stopped",
                "planned_shutdown": True,
                "accepted_mutations": accepted_mutations,
            }
        ]
    }


def fixture_report():
    cases = [
        case(
            "admitted-read-drains-during-one-peer-replacement",
            CANDIDATE_REVISION,
            BASELINE_REVISION,
            exact=True,
        ),
        case(
            "candidate-serves-new-streams-after-replacement",
            BASELINE_REVISION,
            CANDIDATE_REVISION,
            exact=True,
        ),
        case(
            "baseline-serves-new-streams-after-rollback",
            CANDIDATE_REVISION,
            BASELINE_REVISION,
            exact=True,
        ),
        case(
            "admitted-mutation-drains-during-one-peer-replacement",
            CANDIDATE_REVISION,
            BASELINE_REVISION,
            body_text="1",
            server_stop=stopped(1),
        ),
        case(
            "candidate-mutation-count-after-replacement-is-zero",
            BASELINE_REVISION,
            CANDIDATE_REVISION,
            body_text="0",
        ),
        case(
            "baseline-mutation-count-after-rollback-is-zero",
            CANDIDATE_REVISION,
            BASELINE_REVISION,
            body_text="0",
        ),
        case(PHASE_CASES["healthy_before"], CANDIDATE_REVISION, CANDIDATE_REVISION, exact=True),
        case(
            PHASE_CASES["affected_drain"], BASELINE_REVISION, BASELINE_REVISION,
            exact=True, elapsed_ms=770, server_stop=stopped(0),
        ),
        case(
            PHASE_CASES["healthy_during"], CANDIDATE_REVISION, CANDIDATE_REVISION,
            exact=True, overlapped_active_affected_call=True,
        ),
        case(PHASE_CASES["affected_candidate"], CANDIDATE_REVISION, CANDIDATE_REVISION, exact=True),
        case(PHASE_CASES["affected_rollback"], BASELINE_REVISION, BASELINE_REVISION, exact=True),
        case(
            PHASE_CASES["healthy_after"], CANDIDATE_REVISION, CANDIDATE_REVISION,
            exact=True, server_alive_before_probe=True,
        ),
    ]
    events = {
        "affected_call_started": 10,
        "healthy_during_call_started": 40,
        "healthy_during_call_completed": 75,
        "affected_call_completed": 780,
        "rollback_started": 820,
        "rollback_probe_completed": 870,
    }
    rehearsal_row = {
        "schema_version": 1,
        "affected_consumer": "affected",
        "healthy_consumer": "healthy",
        "revision_sequence": {
            "affected": [BASELINE_REVISION, CANDIDATE_REVISION, BASELINE_REVISION],
            "healthy": [CANDIDATE_REVISION, CANDIDATE_REVISION, CANDIDATE_REVISION],
        },
        "phase_cases": PHASE_CASES.copy(),
        "events_ms": events,
        "active_work_hold_ms": rehearse.ACTIVE_HOLD_MS,
        "elapsed_recovery_ms": events["rollback_probe_completed"] - events["rollback_started"],
        "payload": {
            "bytes": rehearse.CHUNK_BYTES,
            "sha256": rehearse.expected_payload_sha256(SEED),
        },
        "duplicate_dispatch_cases": [
            "admitted-mutation-drains-during-one-peer-replacement",
            "candidate-mutation-count-after-replacement-is-zero",
            "baseline-mutation-count-after-rollback-is-zero",
        ],
        "healthy_alive_after_rollback": True,
        "verdict": "passed",
    }
    return {
        "schema_version": 1,
        "verdict": "passed",
        "failure_count": 0,
        "success_count": len(cases),
        "cleanup": {
            "checks": {
                "fixture_processes_reaped": True,
                "fixture_stops_completed": True,
                "loopback_ports_reusable": True,
                "temporary_directory_removed": True,
                "pki_and_payload_removed": True,
            },
            "teardown_completed": True,
            "scratch_removed": True,
        },
        "compatibility": {
            "adapter": ADAPTER,
            "baseline": {"revision": BASELINE_REVISION, "sha256": BASELINE_SHA256},
            "candidate": {"revision": CANDIDATE_REVISION, "sha256": CANDIDATE_SHA256},
            "cases": cases,
            "consumer_rehearsal": rehearsal_row,
        },
    }


class MeshReleaseRehearsalTests(unittest.TestCase):
    def validate(self, report=None, **changes):
        parameters = {
            "adapter": ADAPTER,
            "seed": SEED,
            "affected_consumer": "affected",
            "healthy_consumer": "healthy",
            "baseline_revision": BASELINE_REVISION,
            "baseline_sha256": BASELINE_SHA256,
            "candidate_revision": CANDIDATE_REVISION,
            "candidate_sha256": CANDIDATE_SHA256,
        }
        parameters.update(changes)
        return rehearse.validate_compatibility_report(report or fixture_report(), **parameters)

    def test_exact_pinned_revisions_and_payload_controls_are_accepted(self):
        evidence = self.validate()
        self.assertEqual(evidence["rehearsal"]["elapsed_recovery_ms"], 50)
        self.assertEqual(evidence["rehearsal"]["revision_sequence"]["healthy"], [CANDIDATE_REVISION] * 3)
        self.assertEqual(len(evidence["duplicate_dispatch_cases"]), 3)

    def test_output_preflight_rejects_repository_paths(self):
        with self.assertRaisesRegex(rehearse.RehearsalError, "outside the source checkout"):
            rehearse.prepare_outputs(SCRIPT, (SCRIPT, SCRIPT))

    def test_wrong_consumer_labels_are_rejected(self):
        with self.assertRaisesRegex(rehearse.RehearsalError, "IDs or verdict"):
            self.validate(affected_consumer="another")

    def test_wrong_active_peer_revision_is_rejected_even_when_summary_passes(self):
        report = fixture_report()
        active = next(
            row for row in report["compatibility"]["cases"]
            if row["name"] == PHASE_CASES["affected_drain"]
        )
        active["server_revision"] = CANDIDATE_REVISION
        with self.assertRaisesRegex(rehearse.RehearsalError, "wrong peer revisions"):
            self.validate(report)

    def test_wrong_baseline_or_candidate_pin_is_rejected(self):
        with self.assertRaisesRegex(rehearse.RehearsalError, "exact pin"):
            self.validate(baseline_revision="c" * 40)
        report = fixture_report()
        report["compatibility"]["candidate"]["sha256"] = "3" * 64
        with self.assertRaisesRegex(rehearse.RehearsalError, "exact pin"):
            self.validate(report)

    def test_incomplete_or_fabricated_payload_and_dispatch_evidence_is_rejected(self):
        report = fixture_report()
        report["compatibility"]["cases"] = [
            row for row in report["compatibility"]["cases"]
            if row["name"] != "admitted-mutation-drains-during-one-peer-replacement"
        ]
        report["success_count"] = len(report["compatibility"]["cases"])
        with self.assertRaisesRegex(rehearse.RehearsalError, "exactly one"):
            self.validate(report)

        report = fixture_report()
        next(
            row for row in report["compatibility"]["cases"]
            if row["name"] == PHASE_CASES["affected_drain"]
        )["result"]["exact"] = False
        with self.assertRaisesRegex(rehearse.RehearsalError, "exact expected payload"):
            self.validate(report)

    def test_missing_rollback_evidence_is_rejected(self):
        report = fixture_report()
        report["compatibility"]["cases"] = [
            row for row in report["compatibility"]["cases"]
            if row["name"] != PHASE_CASES["affected_rollback"]
        ]
        report["success_count"] = len(report["compatibility"]["cases"])
        with self.assertRaisesRegex(rehearse.RehearsalError, "exactly one"):
            self.validate(report)

    def test_healthy_consumer_drift_during_or_after_rollback_is_rejected(self):
        report = fixture_report()
        report["compatibility"]["consumer_rehearsal"]["revision_sequence"]["healthy"][2] = BASELINE_REVISION
        with self.assertRaisesRegex(rehearse.RehearsalError, "changed an exact consumer revision"):
            self.validate(report)

        report = fixture_report()
        healthy_after = next(
            row for row in report["compatibility"]["cases"]
            if row["name"] == PHASE_CASES["healthy_after"]
        )
        healthy_after["server_revision"] = BASELINE_REVISION
        with self.assertRaisesRegex(rehearse.RehearsalError, "wrong peer revisions"):
            self.validate(report)

    def test_non_overlapping_or_inconsistent_recovery_time_is_rejected(self):
        report = fixture_report()
        events = report["compatibility"]["consumer_rehearsal"]["events_ms"]
        events["healthy_during_call_started"] = 900
        with self.assertRaisesRegex(rehearse.RehearsalError, "timing does not prove overlap"):
            self.validate(report)

        report = fixture_report()
        report["compatibility"]["consumer_rehearsal"]["elapsed_recovery_ms"] += 1
        with self.assertRaisesRegex(rehearse.RehearsalError, "missing or inconsistent"):
            self.validate(report)

    def test_same_consumer_ids_are_rejected_before_a_fixture_run(self):
        args = type("Args", (), {
            "baseline_revision": BASELINE_REVISION,
            "candidate_revision": CANDIDATE_REVISION,
            "baseline_sha256": BASELINE_SHA256,
            "candidate_sha256": CANDIDATE_SHA256,
            "affected_consumer": "same",
            "healthy_consumer": "same",
            "baseline_bin": SCRIPT,
            "candidate_bin": SCRIPT,
        })()
        with self.assertRaisesRegex(rehearse.RehearsalError, "must differ"):
            rehearse.verify_identity_args(args)

    def test_cli_requires_explicit_development_evidence_label(self):
        action = next(
            item for item in rehearse.parser_for()._actions
            if item.dest == "development_evidence"
        )
        self.assertTrue(action.required)
        self.assertEqual(action.option_strings, ["--development-evidence"])


if __name__ == "__main__":
    unittest.main()
