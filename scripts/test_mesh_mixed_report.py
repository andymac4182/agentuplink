"""Offline orchestration and sanitization tests for mesh-mixed-report.py."""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import runpy
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("mesh-mixed-report.py")
SPEC = importlib.util.spec_from_file_location("mesh_mixed_report", SCRIPT)
report = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(report)
calibration = runpy.run_path(str(SCRIPT.with_name("mesh-mixed-calibration.py")))


class PublishedMixedLoadTests(unittest.TestCase):
    """Recompute the published decision using only the public window records."""

    def replay(self, prefix, policy_name=None):
        directory = SCRIPT.resolve().parents[1] / "docs/evidence/mesh-mixed"
        result = json.loads((directory / f"{prefix}report.json").read_bytes())
        compressed = (directory / f"{prefix}trials.jsonl.gz").read_bytes()
        evidence = result["sanitized_evidence"]
        self.assertEqual(report.sha256(compressed), evidence["sha256"])
        self.assertEqual(len(compressed), evidence["compressed_bytes"])
        records = [json.loads(line) for line in gzip.decompress(compressed).splitlines()]
        self.assertEqual(len(records), evidence["record_count"])
        validator, _, _ = report.load_validator()
        config, policy = result["configuration"], result["policy"]
        if policy_name:
            raw = (directory / policy_name).read_bytes()
            self.assertEqual(report.sha256(raw), policy["sha256"])
            frozen = json.loads(raw)
            for field in ("limits", "basis", "configuration_sha256",
                          "baseline_revision", "candidate_revision"):
                self.assertEqual(frozen[field], policy[field])

        expected = {(mode, profile, repeat, side)
                    for mode in config["modes"] for profile in config["profiles"]
                    for repeat in range(1, config["rounds"] + 1)
                    for side in ("baseline", "candidate")}
        self.assertEqual(len(records), 2 * len(expected))
        for campaign in ("calibration", "holdout"):
            rows = [dict(row, round=row["repeat"],
                         validated={load["load"]: load for load in row["loads"]})
                    for row in records if row["campaign"] == campaign]
            saved = result[campaign]
            self.assertEqual(len(rows), saved["row_count"])
            self.assertCountEqual(
                [(r["mode"], r["profile"], r["round"], r["variant"]) for r in rows],
                expected,
            )
            self.assertEqual(saved["configuration_sha256"], policy["configuration_sha256"])
            pairs = {}
            for row in rows:
                side = row["variant"]
                self.assertEqual(row["binary_revision"], policy[f"{side}_revision"])
                self.assertEqual(row["binary_sha256"], result["source"]["binary_sha256"][side])
                self.assertEqual(row["runner_source_commit"], saved["runner_source_commit"])
                self.assertTrue(row["runner_source_clean"])
                order = validator.counterbalanced_order(row["round"])
                self.assertEqual(row["pair_order"], order)
                self.assertEqual(row["trial_order"], order.index(side))
                self.assertEqual(row["isolation"], validator.SIDES[side])
                key = (row["mode"], row["profile"], row["round"])
                self.assertEqual(pairs.setdefault(key, row["match_id"]), row["match_id"])
            self.assertEqual(len(set(pairs.values())), saved["matched_pair_count"])
            self.assertEqual(report.overlap_summary(rows), saved["overlap"])
            self.assertEqual(report.byte_verification(rows), saved["byte_verification"])
            summaries = validator.summarize(rows)
            self.assertEqual(summaries, saved["summaries"])
            if campaign == "calibration":
                for name, limits in policy["limits"].items():
                    baseline = [row["validated"] for row in rows
                                if row["variant"] == "baseline"
                                and name == row["mode"] + "/" + row["profile"]]
                    self.assertEqual(calibration["profile_limits"](baseline), limits)
            else:
                failures = validator.compare_thresholds(rows, policy)
                self.assertEqual(failures, saved["threshold_failures"])
                self.assertEqual(len(failures), saved["threshold_failure_count"])
                self.assertEqual("failed" if failures else "passed", saved["log_verdict"])
                checked = dict(rows=rows, settings=config, summaries=summaries)
                self.assertEqual(report.build_profile_report(checked, policy, failures),
                                 result["profile_interpretations"])

    def test_five_streams(self):
        self.replay("")

    def test_six_streams(self):
        self.replay("fifo-six-", "fifo-six-calibration.limits.json")

    def test_eight_streams(self):
        self.replay("eight-855c7bd2b.", "eight-855c7bd2b.limits.json")


class FakeValidator:
    def __init__(self):
        self.failures = [
            "h2/mixed-down/repeat=1: useful bulk throughput ratio 0.7000 is below reviewed floor 0.80",
            "h2/mixed-down/repeat=2: candidate RPC p99 9.000 ms exceeds reviewed limit 8.000 ms",
        ]

    @staticmethod
    def counterbalanced_order(repeat):
        return ["baseline", "candidate"] if repeat % 2 else ["candidate", "baseline"]

    @staticmethod
    def match_id(mode, profile, repeat, settings):
        return f"match-{mode}-{profile}-{repeat}"

    @staticmethod
    def phase_parts(profile, *, side, match_id, repeat, **settings):
        return f"{profile}:{side}:{match_id}:{repeat}"

    @staticmethod
    def inspect_native_row(row, **kwargs):
        if row.get("synthetic_native_valid") is not True:
            return {}, ["synthetic row rejected"]
        return row["synthetic_metrics"], []

    @staticmethod
    def load_threshold_policy(path, modes, profiles, **kwargs):
        return json.loads(Path(path).read_text(encoding="utf-8"))

    def compare_thresholds(self, rows, policy):
        return list(self.failures)

    @staticmethod
    def summarize(rows):
        groups = {}
        for row in rows:
            key = (row["mode"], row["profile"], row["variant"])
            groups.setdefault(key, []).append(row)
        result = []
        for (mode, profile, variant), samples in sorted(groups.items()):
            calls = [row["validated"].get("call") for row in samples]
            calls = [item for item in calls if item is not None]
            bulks = [row["validated"].get("bulk") for row in samples]
            bulks = [item for item in bulks if item is not None]

            def stat(values):
                if not values:
                    return None
                return {"min": min(values), "median": sum(values) / len(values), "max": max(values)}

            rates = [item["bytes_per_second"] for item in bulks]
            result.append({
                "mode": mode,
                "profile": profile,
                "variant": variant,
                "repeat_count": len(samples),
                "invalid_rows": 0,
                "rpc_p50_ms": stat([item["p50_ms"] for item in calls]),
                "rpc_p95_ms": stat([item["p95_ms"] for item in calls]),
                "rpc_p99_ms": stat([item["p99_ms"] for item in calls]),
                "useful_bulk_throughput": (
                    {"median_bytes_per_second": sum(rates) / len(rates)} if rates else None
                ),
            })
        return result


class MeshMixedReportTests(unittest.TestCase):
    REVISION = "a" * 40
    BINARY_SHA = "b" * 64
    RUNNER_COMMIT = "c" * 40
    CONFIG_SHA = "d" * 64

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="mesh-mixed-report-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.validator = FakeValidator()
        self.settings = {
            "baseline_revision": self.REVISION,
            "candidate_revision": self.REVISION,
            "binary_sha256": {"baseline": self.BINARY_SHA, "candidate": self.BINARY_SHA},
            "modes": ["h2"],
            "profiles": ["rpc-only", "mixed-down"],
            "rounds": 2,
            "link": "loopback",
            "call_c": 2,
            "call_in": 256,
            "call_out": 1024,
            "bulk_k": 2,
            "bulk_bytes": 4096,
            "pause_ms": 100,
            "warm_ms": 20,
            "duration_s": 1,
            "min_samples": 2,
            "streams": 4,
            "rpc_slots": 2,
            "bulk_slots": 2,
            "workers": 2,
            "seed": 741,
            "toolchain": "rustc-test",
        }
        self.policy = {
            "schema_version": 1,
            "status": "reviewed",
            "baseline_revision": self.REVISION,
            "candidate_revision": self.REVISION,
            "configuration_sha256": self.CONFIG_SHA,
            "basis": "Synthetic frozen policy for the offline unit test.",
            "reviewed_by": "synthetic test",
            "reviewed_at": "2026-12-30T00:00:00+00:00",
            "limits": {
                "h2/rpc-only": {
                    "basis": "synthetic",
                    "max_p99_regression_percent": 25,
                },
                "h2/mixed-down": {
                    "basis": "synthetic",
                    "max_p99_regression_percent": 25,
                    "min_bulk_throughput_ratio": 0.8,
                },
            },
        }
        self.policy_path = self.root / "policy.json"
        self.write_json(self.policy_path, self.policy)
        self.policy_digest = hashlib.sha256(self.policy_path.read_bytes()).hexdigest()

    def write_json(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
                        encoding="utf-8")

    def metrics(self, profile, side):
        call = {
            "done": 2,
            "latency_samples": 2,
            "p50_ms": 1.0 if side == "baseline" else 1.1,
            "p95_ms": 2.0 if side == "baseline" else 2.2,
            "p99_ms": 3.0 if side == "baseline" else 3.3,
            "refusals": 0,
            "timeouts": 0,
            "peak_charged_bytes": 4096,
            "peak_queue": 1,
            "queue_delay_total_ms": 2.0,
            "queue_delay_max_ms": 1.0,
            "useful_bytes": 2560,
        }
        if profile == "rpc-only":
            return {"call": call}
        return {
            "call": call,
            "bulk": {
                "done": 2,
                "refusals": 0,
                "timeouts": 0,
                "peak_charged_bytes": 8192,
                "peak_queue": 2,
                "queue_delay_total_ms": 4.0,
                "queue_delay_max_ms": 2.0,
                "useful_bytes": 8192,
                "bytes_per_second": 8192.0 if side == "baseline" else 7168.0,
            },
        }

    def native_load(self, name, profile, metrics):
        value = metrics[name]
        return {
            "load": name,
            "errors": 0,
            "verified_requests": value["done"],
            "verified_replies": value["done"],
            "verified_request_bytes": value["done"] * (256 if name == "call" else 4096),
            "verified_reply_bytes": value["done"] * (1024 if name == "call" else 0),
        }

    def make_campaign(self, name, threshold_policy=None, failures=None, verdict=None):
        directory = self.root / f"{name}-artifacts"
        directory.mkdir()
        workload = {field: self.settings[field] for field in report.WORKLOAD_FIELDS}
        rows_by_side = {"baseline": [], "candidate": []}
        for repeat in range(1, self.settings["rounds"] + 1):
            order = self.validator.counterbalanced_order(repeat)
            for mode in self.settings["modes"]:
                for profile in self.settings["profiles"]:
                    row_workload = {**workload, "repeat": repeat}
                    match = self.validator.match_id(mode, profile, repeat, row_workload)
                    for side in order:
                        metrics = self.metrics(profile, side)
                        phase = self.validator.phase_parts(
                            profile, side=side, match_id=match, repeat=repeat,
                        )
                        loads = [self.native_load(key, profile, metrics) for key in metrics]
                        row = {
                            "mode": mode,
                            "profile": profile,
                            "variant": side,
                            "round": repeat,
                            "repeat": repeat,
                            "match_id": match,
                            "pair_order": order,
                            "trial_order": order.index(side),
                            "phase": phase,
                            "revision": self.REVISION,
                            "source_commit": self.REVISION,
                            "binary_sha256": self.BINARY_SHA,
                            "isolation": report.SIDE_ISOLATION[side],
                            "workload_settings": row_workload,
                            "actual_dials": 1,
                            "overlapped_operations": 1 if profile.startswith("mixed-") else 0,
                            "runner_source_commit": self.RUNNER_COMMIT,
                            "runner_source_clean": True,
                            "process_usage": {
                                "client": {"cpu_s": 0.2, "peak_rss_bytes": 1048576,
                                           "hostname": "must-not-leak"},
                                "server": {"cpu_s": 0.3, "peak_rss_bytes": 2097152},
                            },
                            "host": "must-not-leak",
                            "raw_payload": "must-not-leak",
                            "loads": loads,
                            "synthetic_native_valid": True,
                            "synthetic_metrics": metrics,
                        }
                        rows_by_side[side].append(row)
        for side in report.SIDES:
            self.write_jsonl(directory / f"{side}.jsonl", rows_by_side[side])
        rows = rows_by_side["baseline"] + rows_by_side["candidate"]
        for row in rows:
            row["validated"] = row["synthetic_metrics"]
        summary = self.validator.summarize(rows)
        if failures is None:
            failures = []
        log = {
            "schema_version": 1,
            "configuration_sha256": self.CONFIG_SHA,
            "experiment_settings": self.settings,
            "artifacts": {
                side: str((directory / f"{side}.jsonl").resolve()) for side in report.SIDES
            },
            "summaries": summary,
            "threshold_failures": failures,
            "threshold_policy": threshold_policy,
            "verdict": verdict or ("failed" if failures else "calibration-only"),
        }
        self.write_json(self.root / f"{name}.log", log)
        outpath = self.root / f"{name}.outpath"
        outpath.write_text(str(directory.resolve()) + "\n", encoding="utf-8")
        return report.load_campaign(outpath, name)

    def write_jsonl(self, path, rows):
        path.write_text(
            "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n"
                    for row in rows),
            encoding="utf-8",
        )

    def draft_campaign(self, rounds=4):
        self.settings["rounds"] = rounds
        self.CONFIG_SHA = report.sha256(report.canonical(self.settings).encode())
        return self.make_campaign("calibration")

    def test_draft_is_bound_to_calibration_and_requires_review(self):
        campaign = self.draft_campaign()
        proposal = calibration["draft"](campaign, self.validator)
        self.assertEqual(proposal["configuration_sha256"], self.CONFIG_SHA)
        self.assertIn(campaign["input_sha256"]["baseline_jsonl"], proposal["basis"])
        self.assertIsNone(proposal["reviewed_by"])
        self.assertIsNone(proposal["reviewed_at"])
        self.assertEqual(proposal["status"], "draft")
        rpc = proposal["limits"]["h2/rpc-only"]
        self.assertEqual(rpc["max_p99_regression_percent"], 10)
        self.assertNotIn("min_bulk_throughput_ratio", rpc)
        self.assertIn("median 3.00000", rpc["basis"])
        self.assertEqual(proposal["limits"]["h2/mixed-down"]["min_bulk_throughput_ratio"], .95)
        path = self.root / "draft.json"
        self.write_json(path, proposal)
        validator, _, _ = report.load_validator()
        with self.assertRaisesRegex(ValueError, "reviewed"):
            validator.load_threshold_policy(
                path, ["h2"], self.settings["profiles"], baseline_revision=self.REVISION,
                candidate_revision=self.REVISION, configuration_sha256=self.CONFIG_SHA,
            )

    def test_draft_rejects_holdout_or_stale_configuration(self):
        campaign = self.draft_campaign()
        campaign["log"]["threshold_policy"] = self.policy
        with self.assertRaisesRegex(calibration["ReportError"], "holdout"):
            calibration["draft"](campaign, self.validator)
        campaign["log"]["threshold_policy"] = None
        campaign["log"]["configuration_sha256"] = "0" * 64
        with self.assertRaisesRegex(calibration["ReportError"], "digest"):
            calibration["draft"](campaign, self.validator)

    def test_draft_needs_four_counterbalanced_repeats(self):
        with self.assertRaisesRegex(calibration["ReportError"], "four"):
            calibration["draft"](self.draft_campaign(2), self.validator)

    def test_draft_rounding_and_caps(self):
        limits = calibration["profile_limits"]([
            {"call": {"p99_ms": ms}, "bulk": {"bytes_per_second": rate}}
            for ms, rate in [(96, 10), (96, 20), (104, 180), (104, 190)]
        ])
        self.assertEqual(limits["max_p99_regression_percent"], 15)
        self.assertEqual(limits["min_bulk_throughput_ratio"], .80)
        for bad in [0, float("nan"), -1, True]:
            with self.assertRaises(calibration["ReportError"]):
                calibration["profile_limits"]([{"call": {"p99_ms": bad}}])

    def test_bundled_validator_needs_no_git_history(self):
        validator, source, digest = report.load_validator()
        self.assertEqual(source, "scripts/mesh-mixed-load.py")
        self.assertEqual(digest, hashlib.sha256(SCRIPT.with_name("mesh-mixed-load.py").read_bytes()).hexdigest())
        self.assertTrue(callable(validator.inspect_native_row))

    def test_peer_measure_campaign_requires_same_revision_and_explicit_budgets(self):
        experiment = {
            "modes": ["h2", "h3"],
            "profiles": ["rpc-only"],
            "rounds": 2,
            "link": "loopback",
            "peer_measure": True,
            "queue_slots": 8,
            "conn_window": 524288,
            "toolchain": "rustc-1.100.1",
            "call_c": 2, "call_in": 256, "call_out": 1024,
            "bulk_k": 4, "bulk_bytes": 4096, "pause_ms": 500,
            "warm_ms": 0, "duration_s": 5, "min_samples": 4,
            "streams": 4, "rpc_slots": 2, "bulk_slots": 2,
            "workers": 2, "seed": 741,
            "baseline_revision": "a" * 40,
            "candidate_revision": "a" * 40,
            "binary_sha256": {"baseline": "b" * 64, "candidate": "b" * 64},
        }
        campaign = {"label": "peer", "log": {
            "schema_version": 1,
            "configuration_sha256": "c" * 64,
            "experiment_settings": experiment,
        }}
        parsed = report.campaign_settings(campaign)
        workload = report.expected_workload_settings(parsed, "peer")
        self.assertEqual(workload["queue_slots"], 8)
        self.assertEqual(workload["conn_window"], 524288)
        self.assertEqual(workload["toolchain"], "rustc-1.100.1")
        experiment["candidate_revision"] = "d" * 40
        with self.assertRaisesRegex(report.ReportError, "same-revision"):
            report.campaign_settings(campaign)

    def test_recorded_trials_match_the_published_report(self):
        directory = SCRIPT.parent.parent / "docs" / "evidence" / "mesh-mixed"
        result = json.loads((directory / "report.json").read_bytes())
        archive = (directory / "trials.jsonl.gz").read_bytes()
        metadata = result["sanitized_evidence"]
        self.assertEqual(len(archive), metadata["compressed_bytes"])
        self.assertEqual(hashlib.sha256(archive).hexdigest(), metadata["sha256"])
        self.assertEqual(len(gzip.decompress(archive).splitlines()), metadata["record_count"])
        self.assertEqual(result["holdout"]["threshold_failure_count"], 27)

    def test_report_reuses_validator_and_counts_profile_specific_misses(self):
        calibration = self.make_campaign("calibration", verdict="calibration-only")
        failures = list(self.validator.failures)
        holdout = self.make_campaign(
            "holdout", threshold_policy=self.policy, failures=failures, verdict="failed",
        )
        validated_holdout = report.validate_campaign(holdout, self.validator)
        validated_calibration = report.validate_campaign(calibration, self.validator)
        validated_holdout["configuration_sha256"] = self.CONFIG_SHA
        output, evidence, _ = report.prepare_report(
            calibration,
            holdout,
            self.policy_path,
            self.policy_digest,
            self.validator,
            "synthetic-validator",
            "e" * 64,
        )
        self.assertEqual(output["holdout"]["threshold_failure_count"], 2)
        self.assertEqual(output["holdout"]["threshold_misses_by_kind"],
                         {"latency": 1, "throughput": 1, "other": 0})
        mixed = next(item for item in output["profile_interpretations"]
                     if item["mode"] == "h2" and item["profile"] == "mixed-down")
        self.assertEqual(mixed["misses"], {"latency": 1, "throughput": 1, "other": 0})
        self.assertIn("RPC p99 misses 1/2", mixed["interpretation"])
        self.assertEqual(output["holdout"]["overlap"]["positive_overlap_row_count"], 4)
        self.assertEqual(output["holdout"]["byte_verification"]["call"]["errors"], 0)
        self.assertEqual(output["holdout"]["byte_verification"]["bulk"]["useful_bytes"], 32768)
        self.assertEqual(len(validated_calibration["rows"]), 8)
        self.assertEqual(len(validated_holdout["rows"]), 8)
        self.assertEqual(output["sanitized_evidence"]["sha256"], hashlib.sha256(evidence).hexdigest())

    def test_sanitized_evidence_is_deterministic_and_omits_host_and_payload(self):
        calibration = self.make_campaign("calibration", verdict="calibration-only")
        holdout = self.make_campaign(
            "holdout", threshold_policy=self.policy, failures=list(self.validator.failures),
            verdict="failed",
        )
        validated = {
            "calibration": report.validate_campaign(calibration, self.validator),
            "holdout": report.validate_campaign(holdout, self.validator),
        }
        first = report.sanitized_evidence_bytes(validated)
        second = report.sanitized_evidence_bytes(validated)
        self.assertEqual(first, second)
        contents = gzip.decompress(first).decode("utf-8")
        self.assertNotIn("must-not-leak", contents)
        self.assertNotIn("hostname", contents)
        self.assertNotIn("raw_payload", contents)
        record = json.loads(contents.splitlines()[0])
        self.assertEqual(set(record["process_usage"]["client"]), {"cpu_s", "peak_rss_bytes"})
        self.assertIn("verified_request_bytes", contents)

    def test_policy_digest_mismatch_is_rejected(self):
        calibration = self.make_campaign("calibration", verdict="calibration-only")
        holdout = self.make_campaign(
            "holdout", threshold_policy=self.policy, failures=list(self.validator.failures),
            verdict="failed",
        )
        with self.assertRaisesRegex(report.ReportError, "frozen policy"):
            report.prepare_report(
                calibration,
                holdout,
                self.policy_path,
                "f" * 64,
                self.validator,
                "synthetic-validator",
                "e" * 64,
            )

    def test_cross_campaign_configuration_mismatch_is_rejected(self):
        calibration = self.make_campaign("calibration", verdict="calibration-only")
        holdout = self.make_campaign(
            "holdout", threshold_policy=self.policy, failures=list(self.validator.failures),
            verdict="failed",
        )
        holdout["log"]["configuration_sha256"] = "f" * 64
        with self.assertRaisesRegex(report.ReportError, "configuration digests differ"):
            report.prepare_report(
                calibration,
                holdout,
                self.policy_path,
                self.policy_digest,
                self.validator,
                "synthetic-validator",
                "e" * 64,
            )

    def test_saved_summary_must_match_recomputed_summary(self):
        calibration = self.make_campaign("calibration", verdict="calibration-only")
        calibration["log"]["summaries"] = []
        with self.assertRaisesRegex(report.ReportError, "saved summary differs"):
            report.validate_campaign(calibration, self.validator)


if __name__ == "__main__":
    unittest.main()
