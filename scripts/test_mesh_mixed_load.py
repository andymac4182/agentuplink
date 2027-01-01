import importlib.util
import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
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

    def peer_settings(self):
        return {
            **self.SETTINGS,
            "warm_ms": 0,
            "queue_slots": 8,
            "conn_window": 524288,
            "toolchain": "rustc-1.100.1",
        }

    def valid_peer_row(self, side="baseline", profile="mixed-down-paused", done=4, mode="h2"):
        settings = self.peer_settings()
        match = "c" * 24
        phase = mesh.phase_parts(
            profile, side=side, match_id=match, repeat=settings["repeat"],
            call_c=settings["call_c"], call_in=settings["call_in"],
            call_out=settings["call_out"], bulk_k=settings["bulk_k"],
            bulk_bytes=settings["bulk_bytes"], pause_ms=settings["pause_ms"],
            warm_ms=0, duration_s=settings["duration_s"],
            min_samples=settings["min_samples"], peer_measure=True,
        )
        legacy, _, _ = self.valid_row(side=side, profile=profile, done=done)
        row = copy.deepcopy(legacy)
        row.update({
            "phase": phase,
            "mode": mode,
            "native_mode": mesh.PEER_NATIVE_MODES[mode],
            "adapter": "relay",
            "dials": 1,
            "actual_dials": 1,
            "isolation": mesh.SIDES[side],
            "connections_per_peer": 1,
            "streams_per_connection": settings["streams"],
            "connection_body_bytes": settings["conn_window"],
            "peer_measure_settings": {
                "queue_slots": settings["queue_slots"],
                "conn_window": settings["conn_window"],
                "toolchain": settings["toolchain"],
            },
            "peer_admission": {
                "carrier": mesh.PEER_CARRIERS[mode],
                "pool_links": 1,
                "isolation": mesh.SIDES[side],
                "overlapped_operations": 2,
                "connections": {"used": 1, "high_water": 1, "limit": 1, "refusals": 0},
                "active_streams": {"used": 0, "high_water": 2, "limit": 4, "refusals": 0},
                "queued_work": {"used": 0, "high_water": 1, "limit": 8, "refusals": 0},
                "charged_bytes": {
                    "used": 0, "high_water": 262144, "limit": 524288, "refusals": 0,
                },
            },
        })
        if mesh.SIDES[side]:
            class_usage = {
                "active": 0, "active_high_water": 2, "queued": 0,
                "queued_high_water": 1, "saturation_count": 0,
                "queue_refusal_count": 0, "admission_refusal_count": 0,
                "deadline_count": 0, "cancellation_count": 0,
                "queue_delay_total_us": 3500, "queue_delay_max_us": 700,
            }
            row["peer_admission"]["rpc_queue"] = copy.deepcopy(class_usage)
            class_usage.update(queue_delay_total_us=4800, queue_delay_max_us=1200)
            row["peer_admission"]["bulk_queue"] = class_usage
        native_variant = "isolated" if mesh.SIDES[side] else "unisolated"
        native_limits = {
            "peer_active_stream_limit": "4",
            "peer_queue_limit": "8",
            "peer_charged_byte_limit": "524288",
            "peer_rpc_slots": "2",
            "peer_bulk_slots": "2",
            "peer_isolation_enabled": str(mesh.SIDES[side]),
            "peer_admission_source": "PeerClient",
        }
        for load in row["loads"]:
            name = load["load"]
            load["verified_operations"] = load["latency_samples"] if name == "call" else done
            load["peer_open_wait_samples"] = 2
            load["peer_open_wait_total_ms"] = 3.5 if name == "call" else 4.8
            load["peer_open_wait_max_ms"] = 0.7 if name == "call" else 1.2
            record = load.get("measurement")
            if not isinstance(record, dict):
                record = copy.deepcopy(row["loads"][0]["measurement"])
                load["measurement"] = record
            record.update({
                "scenario": "mesh-bench-actual-peer",
                "toolchain": settings["toolchain"],
                "environment": {
                    "mode": mesh.PEER_NATIVE_MODES[mode], "adapter": "relay",
                    "peer_client_count": "1", "workers": str(settings["workers"]),
                },
            })
            record["load"].update({
                "warmup_ms": 0,
                "max_operations": 100_000,
                "concurrency": settings["call_c"] if name == "call" else settings["bulk_k"],
                "variant": native_variant,
                "match_id": match,
                "repeat": settings["repeat"],
                "resource_limits": dict(native_limits),
            })
            record["measurement"]["operation_class"] = (
                "actual_peer_rpc" if name == "call" else "actual_peer_bulk"
            )
            if name == "bulk":
                load.update(latency_samples=done, warmup_completions=0, drained_completions=0)
                record["load"]["payload_bytes"] = settings["bulk_bytes"]
                record["measurement"]["useful_bytes"] = done * settings["bulk_bytes"]
        return row, phase, match, settings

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

    def validate_peer(self, row, phase, match, settings):
        return mesh.validate_native_row(
            row, mode=row["mode"], profile=row["profile"], side=row["variant"],
            revision=self.REVISION, match=match, expected_phase=phase,
            settings=settings,
        )

    def test_peer_measure_accepts_real_peer_rows_for_both_isolation_policies(self):
        rows = []
        for mode in ("h2", "h3"):
            for side in ("baseline", "candidate"):
                row, phase, match, settings = self.valid_peer_row(side, mode=mode)
                values = self.validate_peer(row, phase, match, settings)
                self.assertEqual(values["call"]["done"], 4)
                self.assertEqual(values["bulk"]["useful_bytes"], 4 * settings["bulk_bytes"])
                self.assertEqual(values["bulk"]["peak_charged_bytes"], 262144)
                rows.append(row)
        self.assertEqual(mesh.validate_peer_pairs(rows), [])

    def test_peer_bulk_drain_is_verified_but_earns_no_throughput(self):
        for profile in ("mixed-up", "mixed-down-paused"):
            row, phase, match, settings = self.valid_peer_row("candidate", profile=profile)
            bulk = row["loads"][1]
            record = bulk["measurement"]
            cohort = 4 + settings["bulk_k"]
            bulk.update(latency_samples=cohort, verified_operations=cohort,
                        drained_completions=settings["bulk_k"])
            record["load"].update(offered=cohort, completed=cohort)
            record["success_count"] = cohort
            record["measurement"].update(verified_operations=cohort,
                                         useful_bytes=cohort * settings["bulk_bytes"])
            latency = record["measurement"]["latency"]
            latency["sample_count"] = cohort
            latency["samples_ns"] *= 2
            values = self.validate_peer(row, phase, match, settings)["bulk"]
            self.assertEqual(values["done"], 4)
            self.assertEqual(values["useful_bytes"], 4 * settings["bulk_bytes"])
            self.assertEqual(values["bytes_per_second"],
                             4 * settings["bulk_bytes"] / settings["duration_s"])
            for mutate in (
                lambda b: b.update(drained_completions=settings["bulk_k"] + 1),
                lambda b: b.update(drained_completions=0),
                lambda b: b.update(warmup_completions=1),
                lambda b: b.update(bytes=cohort * settings["bulk_bytes"]),
                lambda b: b.update(latency_samples=4),
                lambda b: b["measurement"]["load"].update(completed=4),
                lambda b: b["measurement"].update(success_count=4),
                lambda b: b["measurement"]["measurement"].update(useful_bytes=b["bytes"]),
                lambda b: b["measurement"]["measurement"]["latency"]["samples_ns"].pop(),
            ):
                with self.subTest(profile=profile, mutate=mutate):
                    bad = copy.deepcopy(row)
                    mutate(bad["loads"][1])
                    with self.assertRaises(mesh.ReportError):
                        self.validate_peer(bad, phase, match, settings)

    def test_peer_measure_rejects_a_window_at_its_operation_limit(self):
        for load_index in (0, 1):
            with self.subTest(load_index=load_index):
                row, phase, match, settings = self.valid_peer_row("candidate")
                load = row["loads"][load_index]
                load["measurement"]["load"]["max_operations"] = load["verified_operations"]
                with self.assertRaisesRegex(mesh.ReportError, "operation limit was reached"):
                    self.validate_peer(row, phase, match, settings)

    def test_peer_measure_rejects_missing_or_false_policy_evidence(self):
        mutations = (
            lambda row: row.pop("peer_admission"),
            lambda row: row["peer_admission"].update(isolation=0),
            lambda row: row["peer_admission"]["charged_bytes"].update(limit=262143),
            lambda row: row["loads"][0]["measurement"]["load"]["resource_limits"].update(
                peer_admission_source="synthetic-scheduler"),
            lambda row: row["peer_admission"].pop("rpc_queue"),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                row, phase, match, settings = self.valid_peer_row("candidate")
                mutate(row)
                with self.assertRaises(mesh.ReportError):
                    self.validate_peer(row, phase, match, settings)

    def test_peer_measure_rejects_errors_refusals_payload_mismatch_and_bad_delay(self):
        mutations = (
            lambda row: row["loads"][1].update(refusals=1),
            lambda row: row["loads"][0].update(errors=1),
            lambda row: row["loads"][1].update(verified_reply_bytes=1),
            lambda row: row["loads"][1].update(peer_open_wait_max_ms=99),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                row, phase, match, settings = self.valid_peer_row()
                mutate(row)
                with self.assertRaises(mesh.ReportError):
                    self.validate_peer(row, phase, match, settings)

    def test_peer_pair_rejects_unequal_observed_budgets_or_phases(self):
        baseline = self.valid_peer_row("baseline")[0]
        candidate = self.valid_peer_row("candidate")[0]
        self.assertEqual(mesh.validate_peer_pairs([baseline, candidate]), [])
        candidate["peer_admission"]["queued_work"]["limit"] += 1
        failures = mesh.validate_peer_pairs([baseline, candidate])
        self.assertEqual(len(failures), 1)
        self.assertIn("budgets differ", failures[0])
        self.assertTrue(baseline.get("failed"))
        self.assertTrue(candidate.get("failed"))

    def test_peer_phase_uses_native_isolation_names_and_explicit_wait(self):
        baseline, phase, _, _ = self.valid_peer_row("baseline")
        candidate, candidate_phase, _, _ = self.valid_peer_row("candidate")
        baseline_call = mesh.phase_options(phase)["call"]
        candidate_call = mesh.phase_options(candidate_phase)["call"]
        self.assertEqual(baseline_call["variant"], "unisolated")
        self.assertEqual(candidate_call["variant"], "isolated")
        self.assertEqual(baseline_call["wait"], "1")
        baseline_bulk = mesh.phase_options(phase)["bulk"]
        self.assertEqual(baseline_bulk["variant"], "unisolated")
        self.assertEqual(baseline_bulk["match"], mesh.phase_options(phase)["call"]["match"])
        self.assertEqual(baseline_bulk["min-samples"], str(self.SETTINGS["min_samples"]))
        self.assertEqual(mesh.normalized_phase(phase), mesh.normalized_phase(candidate_phase))
        self.assertEqual(baseline["peer_admission"]["isolation"], 0)
        self.assertEqual(candidate["peer_admission"]["isolation"], 1)

    def peer_args(self, directory, **overrides):
        values = {
            "--link": "loopback",
            "--mode": ["h2", "h3"],
            "--rounds": "2",
            "--peer-measure": None,
            "--queue-slots": "8",
            "--conn-window": "524288",
            "--warm-ms": "0",
            "--profile": "rpc-only",
            "--baseline-revision": self.REVISION,
            "--candidate-revision": self.REVISION,
            "--baseline-binary": mesh.sys.executable,
            "--candidate-binary": mesh.sys.executable,
            "--toolchain": "rustc-1.100.1",
            "--calibration-only": None,
            "--baseline-out": str(Path(directory) / "baseline.jsonl"),
            "--candidate-out": str(Path(directory) / "candidate.jsonl"),
        }
        values.update(overrides)
        argv = []
        for key, value in values.items():
            if isinstance(value, list):
                for member in value:
                    argv.extend((key, str(member)))
            elif value is None:
                argv.append(key)
            else:
                argv.extend((key, str(value)))
        return mesh.parser().parse_args(argv)

    def test_peer_measure_cli_requires_one_binary_explicit_limits_and_both_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            args = self.peer_args(directory)
            modes, profiles = mesh.validate_args(args)
            self.assertEqual(set(modes), {"h2", "h3"})
            self.assertEqual(profiles, ["rpc-only"])
            self.assertTrue(args.experiment_settings["peer_measure"])
            self.assertEqual(args.experiment_settings["queue_slots"], 8)
            self.assertEqual(args.experiment_settings["conn_window"], 524288)

            bad_cases = (
                {"--warm-ms": "1000"},
                {"--link": "veth"},
                {"--mode": ["h2"]},
                {"--candidate-revision": "b" * 40},
                {"--candidate-binary": "/bin/sh"},
                {"--workers": "33"},
                {"--streams": "4097"},
            )
            for changes in bad_cases:
                with self.subTest(changes=changes):
                    invalid = self.peer_args(directory, **changes)
                    with self.assertRaises(ValueError):
                        mesh.validate_args(invalid)
            for field in ("queue_slots", "conn_window"):
                invalid = self.peer_args(directory)
                setattr(invalid, field, None)
                with self.subTest(field=field), self.assertRaisesRegex(
                        ValueError, "requires explicit"):
                    mesh.validate_args(invalid)

    def test_peer_loopback_propagates_all_native_admission_arguments(self):
        calls = []

        def run_local(item, certs, phase, *, mode, options, client_options, timeout):
            calls.append((item, certs, phase, mode, list(options), list(client_options), timeout))
            return ({"dials": 1, "peer_admission": {"overlapped_operations": 2}},
                    {"cpu_s": 1.0, "peak_rss_bytes": 1024},
                    {"cpu_s": 1.0, "peak_rss_bytes": 1024})

        runner = {"variant": lambda binary, revision, adapter: (binary, revision, adapter),
                  "run_local": run_local}
        args = SimpleNamespace(
            loopback_runner=runner, streams=4, rpc_slots=2, bulk_slots=2,
            workers=2, seed=741, toolchain="rustc-1.100.1", peer_measure=True,
            queue_slots=8, conn_window=524288, trial_timeout_s=330,
            runner_commit=self.REVISION, runner_clean=True,
        )
        with tempfile.TemporaryDirectory() as directory:
            work_dir = Path(directory)
            (work_dir / "certs").mkdir()
            row = mesh.run_loopback(
                args, Path(mesh.sys.executable), self.REVISION,
                "call,c=2,in=256,out=1024,wait=1,warm=0,dur=5,min-samples=4,"
                "variant=unisolated,match=cccccccccccccccccccccccc,repeat=1",
                "h2", 0, work_dir,
            )
        self.assertEqual(len(calls), 1)
        item, _certs, _phase, mode, argv_options, client_options, timeout = calls[0]
        self.assertEqual(mode, "http2")
        self.assertEqual(item[2], "relay")
        self.assertEqual(timeout, 330)
        native = dict(zip(argv_options[::2], argv_options[1::2]))
        for flag, value in {
            "--measure": "1",
            "--isolation": "0", "--conns": "1", "--streams": "4",
            "--rpc-slots": "2", "--bulk-slots": "2", "--queue-slots": "8",
            "--conn-window": "524288", "--workers": "2",
            "--revision": self.REVISION, "--toolchain": "rustc-1.100.1",
        }.items():
            self.assertEqual(native.get(flag), value)
        self.assertNotIn("--peer-measure", argv_options)
        self.assertEqual(client_options, ["--peer-measure", "1"])
        self.assertEqual(row["actual_dials"], 1)
        self.assertEqual(row["native_mode"], "http2")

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
