import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("mesh-mixed-load.py")
SPEC = importlib.util.spec_from_file_location("mesh_mixed_load", SCRIPT)
mesh = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mesh)


class MixedLoadReportTests(unittest.TestCase):
    REVISION = "a" * 40
    SETTINGS = {
        "call_c": 2,
        "call_in": 256,
        "call_out": 1024,
        "bulk_k": 4,
        "bulk_bytes": 4096,
        "rpc_slots": 2,
        "bulk_slots": 2,
        "pause_ms": 500,
        "warm_ms": 100,
        "duration_s": 5,
        "min_samples": 4,
        "streams": 4,
        "workers": 2,
        "seed": 741,
        "repeat": 1,
    }

    def test_counterbalanced_trials_share_one_loopback_runner(self):
        # Exercise the actual trial loop, without launching peer processes.
        loaded = object()

        def trial(args, *, side, **kwargs):
            self.assertIs(args.loopback_runner, loaded)
            return {"variant": side}

        with (tempfile.TemporaryDirectory() as directory,
              mock.patch.object(mesh.runpy, "run_path", return_value=loaded) as load,
              mock.patch.object(mesh.subprocess, "check_output", side_effect=[self.REVISION, ""]),
              mock.patch.object(mesh, "run_one", side_effect=trial) as run,
              mock.patch.object(mesh, "summarize", return_value=[]),
              mock.patch("builtins.print")):
            out = Path(directory)
            code = mesh.main([
                "--link", "loopback", "--rounds", "2", "--calibration-only",
                "--mode", "h3", "--profile", "rpc-only", "--toolchain", "test",
                "--baseline-revision", self.REVISION, "--candidate-revision", self.REVISION,
                "--baseline-binary", mesh.sys.executable, "--candidate-binary", mesh.sys.executable,
                "--baseline-out", str(out / "base"), "--candidate-out", str(out / "candidate"),
            ])
            self.assertEqual(code, 0)
            self.assertEqual(run.call_count, 4)
            load.assert_called_once_with(str(SCRIPT.with_name("mesh-loopback.py").resolve()))

    def phase(self, profile="mixed-down-paused", side="baseline", repeat=1):
        match = "b" * 24
        phase = mesh.phase_parts(
            profile,
            side=side,
            match_id=match,
            repeat=repeat,
            call_c=self.SETTINGS["call_c"],
            call_in=self.SETTINGS["call_in"],
            call_out=self.SETTINGS["call_out"],
            bulk_k=self.SETTINGS["bulk_k"],
            bulk_bytes=self.SETTINGS["bulk_bytes"],
            pause_ms=self.SETTINGS["pause_ms"],
            warm_ms=self.SETTINGS["warm_ms"],
            duration_s=self.SETTINGS["duration_s"],
            min_samples=self.SETTINGS["min_samples"],
        )
        return phase, match

    def valid_row(self, side="baseline", profile="mixed-down-paused", done=4):
        phase, match = self.phase(profile, side)
        call_bytes = done * (self.SETTINGS["call_in"] + self.SETTINGS["call_out"])
        bulk_direction = "up" if profile.endswith("up") else "down"
        call = {
            "load": "call",
            "done": done,
            "latency_samples": done,
            "warmup_completions": 0,
            "drained_completions": 0,
            "p50_ms": 2.0,
            "p95_ms": 3.0,
            "p99_ms": 3.0,
            "elapsed_ns": 5_000_000_000,
            "errors": 0,
            "bytes": call_bytes,
            "verified_requests": done,
            "verified_replies": done,
            "verified_request_bytes": done * self.SETTINGS["call_in"],
            "verified_reply_bytes": done * self.SETTINGS["call_out"],
            "refusals": 0,
            "timeouts": 0,
            "peak_charged_bytes": 65536,
            "peak_queue": 2,
            "queue_delay_total_ms": 3.5,
            "queue_delay_max_ms": 0.7,
            "measurement": {
                "schema_version": 1,
                "revision": self.REVISION,
                "load": {
                    "offered": done,
                    "completed": done,
                    "duration_ms": self.SETTINGS["duration_s"] * 1000,
                    "warmup_ms": self.SETTINGS["warm_ms"],
                    "payload_bytes": self.SETTINGS["call_in"] + self.SETTINGS["call_out"],
                    "connection_count": 1,
                    "connection_reuse": True,
                    "concurrency": self.SETTINGS["call_c"],
                    "minimum_latency_samples": self.SETTINGS["min_samples"],
                    "variant": side,
                    "match_id": match,
                    "repeat": self.SETTINGS["repeat"],
                },
                "success_count": done,
                "failure_count": 0,
                "verdict": "passed",
                "measurement": {
                    "verified_operations": done,
                    "failed_operations": 0,
                    "timeouts": 0,
                    "rejections": 0,
                    "refusals": 0,
                    "errors": 0,
                    "deadline_met": True,
                    "latency": {
                        "samples_ns": [1_000_000, 2_000_000, 2_500_000, 3_000_000],
                        "sample_count": done,
                        "minimum_sample_count": done,
                        "status": "sufficient",
                        "p50_ns": 2_000_000,
                        "p95_ns": 3_000_000,
                        "p99_ns": 3_000_000,
                    },
                },
            },
        }
        bulk = {
            "load": "bulk",
            "done": done,
            "elapsed_ns": 5_000_000_000,
            "errors": 0,
            "bytes": done * self.SETTINGS["bulk_bytes"],
            "verified_requests": done,
            "verified_replies": done,
            "verified_request_bytes": (done * self.SETTINGS["bulk_bytes"]
                                        if bulk_direction == "up" else 0),
            "verified_reply_bytes": (done * self.SETTINGS["bulk_bytes"]
                                     if bulk_direction == "down" else 0),
            "refusals": 0,
            "timeouts": 0,
            "peak_charged_bytes": 262144,
            "peak_queue": 1,
            "queue_delay_total_ms": 4.8,
            "queue_delay_max_ms": 1.2,
        }
        return {
            "mode": "h2",
            "phase": phase,
            "variant": side,
            "source_commit": self.REVISION,
            "source_clean": True,
            "actual_dials": 1,
            "overlapped_operations": 2,
            "loads": [call, bulk],
            "round": self.SETTINGS["repeat"],
            "profile": profile,
        }, phase, match

    def validate(self, row, phase, match):
        return mesh.validate_native_row(
            row,
            mode="h2",
            profile=row["profile"],
            side=row["variant"],
            revision=self.REVISION,
            match=match,
            expected_phase=phase,
            settings=self.SETTINGS,
        )

    def test_mixed_phase_keeps_call_and_bulk_overlapping_with_reader_pause(self):
        row, phase, _ = self.valid_row()
        options = mesh.phase_options(phase)
        self.assertEqual(set(options), {"call", "bulk"})
        self.assertEqual(options["bulk"]["dir"], "down")
        self.assertEqual(options["bulk"]["pause-ms"], "500")
        self.assertEqual(options["call"]["variant"], "baseline")
        self.assertEqual(options["call"]["dur"], options["bulk"]["dur"])
        self.assertEqual(mesh.normalized_phase(phase), mesh.normalized_phase(phase.replace("baseline", "candidate")))
        self.assertIn("call", row["phase"])

    def test_validation_counts_only_complete_verified_bulk_exchanges(self):
        row, phase, match = self.valid_row(done=4)
        values = self.validate(row, phase, match)
        self.assertEqual(values["bulk"]["useful_bytes"], 4 * self.SETTINGS["bulk_bytes"])
        self.assertEqual(values["bulk"]["bytes_per_second"], 4 * self.SETTINGS["bulk_bytes"] / 5)

    def test_upload_counts_verified_request_bytes_and_zero_reply_bytes(self):
        row, phase, match = self.valid_row(profile="mixed-up")
        values = self.validate(row, phase, match)
        bulk = row["loads"][1]
        self.assertEqual(bulk["verified_request_bytes"], 4 * self.SETTINGS["bulk_bytes"])
        self.assertEqual(bulk["verified_reply_bytes"], 0)
        self.assertEqual(values["bulk"]["useful_bytes"], 4 * self.SETTINGS["bulk_bytes"])
        bulk["verified_reply_bytes"] = self.SETTINGS["bulk_bytes"]
        with self.assertRaisesRegex(mesh.ReportError, "not fully verified"):
            self.validate(row, phase, match)

    def test_refused_work_invalidates_even_when_error_count_is_zero(self):
        row, phase, match = self.valid_row()
        row["loads"][1]["refusals"] = 1
        with self.assertRaisesRegex(mesh.ReportError, "refusals=1"):
            self.validate(row, phase, match)

    def test_inspection_retains_only_verified_bulk_bytes_when_a_refusal_occurs(self):
        row, phase, match = self.valid_row()
        row["loads"][1]["refusals"] = 1
        metrics, errors = mesh.inspect_native_row(
            row,
            mode="h2",
            profile=row["profile"],
            side=row["variant"],
            revision=self.REVISION,
            match=match,
            expected_phase=phase,
            settings=self.SETTINGS,
        )
        self.assertEqual(metrics["bulk"]["useful_bytes"], 4 * self.SETTINGS["bulk_bytes"])
        self.assertEqual(metrics["bulk"]["refusals"], 1)
        self.assertTrue(any("refusals=1" in error for error in errors))

    def test_class_usage_snapshot_supplies_refusals_queue_and_delay_metrics(self):
        row, phase, match = self.valid_row()
        for load in row["loads"]:
            for field in ("refusals", "timeouts", "peak_charged_bytes", "peak_queue",
                          "queue_delay_total_ms", "queue_delay_max_ms"):
                load.pop(field)
        row["isolation_usage"] = {
            "rpc": {
                "queue_refusal_count": 0,
                "admission_refusal_count": 0,
                "deadline_count": 0,
                "charged_bytes_high_water": 65536,
                "queued_high_water": 2,
                "total_queue_delay_micros": 3500,
                "max_queue_delay_micros": 700,
            },
            "bulk": {
                "queue_refusal_count": 0,
                "admission_refusal_count": 0,
                "deadline_count": 0,
                "charged_bytes_high_water": 262144,
                "queued_high_water": 1,
                "total_queue_delay_micros": 4800,
                "max_queue_delay_micros": 1200,
            },
        }
        metrics = self.validate(row, phase, match)
        self.assertEqual(metrics["bulk"]["refusals"], 0)
        self.assertEqual(metrics["bulk"]["timeouts"], 0)
        self.assertEqual(metrics["bulk"]["peak_queue"], 1)
        self.assertEqual(metrics["bulk"]["peak_charged_bytes"], 262144)
        self.assertEqual(metrics["bulk"]["queue_delay_total_ms"], 4.8)
        self.assertEqual(metrics["bulk"]["queue_delay_max_ms"], 1.2)

    def test_bulk_bytes_cannot_claim_an_incomplete_or_unverified_exchange(self):
        row, phase, match = self.valid_row()
        row["loads"][1]["bytes"] += self.SETTINGS["bulk_bytes"]
        with self.assertRaisesRegex(mesh.ReportError, "useful bytes"):
            self.validate(row, phase, match)

    def test_mixed_row_requires_observed_call_bulk_overlap(self):
        row, phase, match = self.valid_row()
        row["overlapped_operations"] = 0
        with self.assertRaisesRegex(mesh.ReportError, "did not report overlapping"):
            self.validate(row, phase, match)

    def test_all_percentiles_must_match_in_both_units(self):
        for rank in (50, 95, 99):
            for unit in ("ms", "ns"):
                with self.subTest(rank=rank, unit=unit):
                    row, phase, match = self.valid_row()
                    call = row["loads"][0]
                    target = call if unit == "ms" else call["measurement"]["measurement"]["latency"]
                    target[f"p{rank}_{unit}"] = 111
                    with self.assertRaisesRegex(mesh.ReportError, f"p{rank}"):
                        self.validate(row, phase, match)

    def test_rejects_wrong_concurrency_reuse_or_sample_floor(self):
        for field, value in (("connection_reuse", False), ("concurrency", 1),
                             ("minimum_latency_samples", 1)):
            with self.subTest(field=field):
                row, phase, match = self.valid_row()
                row["loads"][0]["measurement"]["load"][field] = value
                with self.assertRaisesRegex(mesh.ReportError, "nested measurement differs"):
                    self.validate(row, phase, match)

    def test_wait4_usage_replaces_native_placeholders_and_keeps_peaks_separate(self):
        row, phase, match = self.valid_row()
        row["resources"] = {"server_rss_kib": 0, "host_tcp_kib": 43}
        row["validated"] = self.validate(row, phase, match)
        mesh.attach_process_usage(row, {"cpu_s": 0.25, "peak_rss_bytes": 1025},
                                  {"cpu_s": 0.125, "peak_rss_bytes": 4096})
        self.assertEqual(row["client_rss_kib"], 2)
        self.assertEqual(row["resources"]["server_rss_kib"], 4)
        self.assertEqual(row["resources"]["host_tcp_kib"], 43)
        self.assertEqual(row["resources"]["client_cpu_s"], 0.25)
        summary = mesh.summarize([row])[0]
        self.assertEqual(summary["client_peak_rss_bytes"], 1025)
        self.assertEqual(summary["server_peak_rss_bytes"], 4096)
        for rank, expected in ((50, 2.0), (95, 3.0), (99, 3.0)):
            self.assertEqual(summary[f"rpc_p{rank}_ms"]["median"], expected)

    def test_call_p99_must_match_the_verified_raw_samples(self):
        row, phase, match = self.valid_row()
        row["loads"][0]["p99_ms"] = 2.0
        with self.assertRaisesRegex(mesh.ReportError, "reported p99 differs"):
            self.validate(row, phase, match)

    def test_call_latency_sample_count_must_match_completed_calls(self):
        row, phase, match = self.valid_row()
        row["loads"][0]["latency_samples"] = 3
        with self.assertRaisesRegex(mesh.ReportError, "latency sample count differs"):
            self.validate(row, phase, match)

    def test_warmup_and_drain_are_verified_against_the_correct_cohort(self):
        for warm, drained in ((1, 0), (0, 1), (1, 1)):
            row, phase, match = self.valid_row()
            call = row["loads"][0]
            done = call["done"] + warm - drained
            call.update(done=done, verified_requests=done, verified_replies=done,
                        warmup_completions=warm, drained_completions=drained,
                        verified_request_bytes=done * 256, verified_reply_bytes=done * 1024,
                        bytes=done * 1280)
            self.validate(row, phase, match)
            call["drained_completions"] += 1
            with self.assertRaisesRegex(mesh.ReportError, "warmup/drain reconciliation"):
                self.validate(row, phase, match)

    def test_minimum_sample_count_cannot_be_lowered_in_report(self):
        row, phase, match = self.valid_row()
        row["loads"][0]["measurement"]["measurement"]["latency"]["minimum_sample_count"] = 1
        with self.assertRaisesRegex(mesh.ReportError, "raw latency sample"):
            self.validate(row, phase, match)

    def test_counterbalanced_pairs_preserve_same_match_settings(self):
        first, first_phase, first_match = self.valid_row("baseline")
        candidate, candidate_phase, candidate_match = self.valid_row("candidate")
        self.assertEqual(mesh.normalized_phase(first_phase), mesh.normalized_phase(candidate_phase))
        self.assertEqual(first_match, candidate_match)
        baseline_values = self.validate(first, first_phase, first_match)
        candidate_values = self.validate(candidate, candidate_phase, candidate_match)
        self.assertEqual(baseline_values["bulk"]["bytes_per_second"], candidate_values["bulk"]["bytes_per_second"])

    def test_repeat_order_alternates_baseline_first_and_candidate_first(self):
        self.assertEqual(mesh.counterbalanced_order(1), ["baseline", "candidate"])
        self.assertEqual(mesh.counterbalanced_order(2), ["candidate", "baseline"])

    def test_offered_work_can_exceed_shared_stream_cap(self):
        # Four active streams are split 2+2, while the six offered streams
        # (two calls plus four bulk exchanges) create real admission pressure.
        mesh.validate_shared_stream_limits(streams=4, rpc_slots=2, bulk_slots=2)
        with self.assertRaisesRegex(ValueError, "exceeds the shared"):
            mesh.validate_shared_stream_limits(streams=3, rpc_slots=2, bulk_slots=2)

    def test_profile_summary_reports_throughput_variation_and_queue_peaks(self):
        first, first_phase, first_match = self.valid_row("baseline")
        first["validated"] = self.validate(first, first_phase, first_match)
        second = dict(first)
        second["round"] = 2
        second["validated"] = {
            name: dict(metrics) for name, metrics in first["validated"].items()
        }
        second["validated"]["bulk"]["bytes_per_second"] *= 2
        summary = mesh.summarize([first, second])[0]
        self.assertEqual(summary["peak_charged_bytes"], 262144)
        self.assertEqual(summary["peak_queue"], 2)
        self.assertGreater(summary["useful_bulk_throughput"]["coefficient_of_variation"], 0)

    def test_reviewed_policy_is_bound_to_exact_revisions_and_settings(self):
        policy = {
            "schema_version": 1,
            "status": "reviewed",
            "basis": "Reviewed against the calibration artifact.",
            "reviewed_by": "reviewer",
            "reviewed_at": "2026-12-30T12:00:00+10:00",
            "baseline_revision": self.REVISION,
            "candidate_revision": "c" * 40,
            "configuration_sha256": "d" * 64,
            "limits": {"h2/mixed-down-paused": {
                "basis": "Measured baseline p99 and useful bulk rates for this profile.",
                "max_p99_regression_percent": 20,
                "min_bulk_throughput_ratio": 0.9,
            }},
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "reviewed.json"
            path.write_text(json.dumps(policy), encoding="utf-8")
            loaded = mesh.load_threshold_policy(
                path, ["h2"], ["mixed-down-paused"],
                baseline_revision=self.REVISION,
                candidate_revision="c" * 40,
                configuration_sha256="d" * 64,
            )
            self.assertEqual(loaded["status"], "reviewed")
            with self.assertRaisesRegex(ValueError, "different revisions or run settings"):
                mesh.load_threshold_policy(
                    path, ["h2"], ["mixed-down-paused"],
                    baseline_revision=self.REVISION,
                    candidate_revision="c" * 40,
                    configuration_sha256="e" * 64,
                )

    def test_reviewed_limits_check_p99_and_useful_bulk_rate(self):
        base, base_phase, base_match = self.valid_row("baseline")
        candidate, candidate_phase, candidate_match = self.valid_row("candidate")
        base["validated"] = self.validate(base, base_phase, base_match)
        candidate["validated"] = self.validate(candidate, candidate_phase, candidate_match)
        candidate["validated"]["call"]["p99_ms"] = 2.8
        policy = {"limits": {"h2/mixed-down-paused": {
            "max_p99_regression_percent": 20,
            "min_bulk_throughput_ratio": 0.9,
        }}}
        self.assertEqual(mesh.compare_thresholds([base, candidate], policy), [])
        candidate["validated"]["bulk"]["bytes_per_second"] *= 0.5
        self.assertEqual(len(mesh.compare_thresholds([base, candidate], policy)), 1)


if __name__ == "__main__":
    unittest.main()
