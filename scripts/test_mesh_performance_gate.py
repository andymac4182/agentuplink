"""Synthetic controls and public replays for the #374 performance gate."""

import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch


SCRIPT = Path(__file__).with_name("mesh-performance-gate.py")
SPEC = importlib.util.spec_from_file_location("mesh_performance_gate", SCRIPT)
GATE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(GATE)
RELEASE_SCRIPT = SCRIPT.with_name("mesh-candidate-release.py")
RELEASE_SPEC = importlib.util.spec_from_file_location("mesh_candidate_release", RELEASE_SCRIPT)
RELEASE = importlib.util.module_from_spec(RELEASE_SPEC)
RELEASE_SPEC.loader.exec_module(RELEASE)


class PublishedOrderTests(unittest.TestCase):
    def test_replay_requires_the_recorded_revision_in_each_position(self):
        repo = SCRIPT.resolve().parent.parent
        root = repo / "docs/evidence/mesh/performance-855c7bd2b"
        replay = root / "order-control/replay.py"
        for directory in ("order-control", "same-binary"):
            data = root / directory
            for same in (False, True):
                with self.subTest(directory=directory, same_candidate=same):
                    args = [sys.executable, "-I", "-B", str(replay), str(root), str(data)]
                    if same:
                        args.append("--same-candidate")
                    result = subprocess.run(args, cwd=repo, capture_output=True, timeout=30)
                    if same == (directory == "same-binary"):
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(json.loads(result.stdout),
                                         json.loads((data / "summary.json").read_bytes()))
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b"baseline line 1 names revision", result.stderr)
                        self.assertEqual(result.stdout, b"")


class MeshPerformanceGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="mesh-performance-gate-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.repo = self.root / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic Gate Fixture")
        self.git("config", "user.email", "gate-fixture@example.invalid")
        (self.repo / "fixture.txt").write_text("baseline\n", encoding="utf-8")
        self.git("add", "fixture.txt")
        self.git("commit", "-qm", "baseline")
        self.baseline = self.git("rev-parse", "HEAD")
        (self.repo / "fixture.txt").write_text("candidate\n", encoding="utf-8")
        self.git("commit", "-qam", "candidate")
        self.candidate = self.git("rev-parse", "HEAD")
        self.evidence = self.root / "evidence"
        self.evidence.mkdir()
        self.profile = {
            "id": "fixture-host",
            "os": "linux",
            "arch": "x86_64",
            "cpu_model": "synthetic-cpu",
            "logical_cores": 8,
            "memory_bytes": 16 * 1024**3,
        }
        self.manifest_path = self.root / "comparison.json"
        self.manifest = self.write_comparison()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True).strip()

    def write(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(data, encoding="utf-8")
        return path

    def jsonl(self, issue, side, rows):
        path = self.evidence / f"{issue}-{side}.jsonl"
        body = "".join(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n" for row in rows)
        path.write_text(body, encoding="utf-8")
        return path

    def context(self, issue):
        scopes = {
            "349": ["integrated_cache", "integrated_relay"],
            "350": ["integrated_cache", "integrated_relay"],
            "351": ["shared_cache_api", "shared_peer_api", "coordination_api"],
            "352": ["shared_cache_api", "shared_peer_api", "coordination_api"],
            "361": ["integrated_relay_mixed"],
        }
        context = {
            "topology": {"kind": "synthetic-local", "nodes": 1 if issue in ("351", "352") else 2},
            "link": {"kind": "none" if issue in ("351", "352") else "veth", "rtt_ms": 0},
            "connection_limits": {"count": 0 if issue in ("351", "352") else 1,
                                  "streams_per_connection": 128},
            "queue_limits": {"max_in_flight": 1 if issue in ("351", "352") else 4,
                             "application_bytes": 65536},
            "workload_scope": scopes[issue],
            "recorded_from": "synthetic test fixture; never measured product data",
        }
        if issue in ("349", "350"):
            context["workload_cases"] = {
                "integrated_cache": ["integrated_cache_read"],
                "integrated_relay": ["integrated_relay_call"],
            }
        if issue == "361":
            context["bulk_payload_profile"] = {
                "envelope": {"bytes": 8, "sha256": hashlib.sha256(b"test-envelope").hexdigest()},
                "record": {"bytes": 16, "sha256": hashlib.sha256(b"test-record").hexdigest()},
            }
        return context

    def measurement(self, revision, side, scenario, match_id, repeat, payload=64,
                    latency=(2_000_000, 3_000_000, 4_000_000), verified=3,
                    failed=0, timeouts=0):
        elapsed = 1_000_000_000
        useful_bytes = verified * payload
        samples = list(latency)[:verified]
        ordered = sorted(samples)
        p99 = ordered[max(0, __import__("math").ceil(0.99 * len(ordered)) - 1)] if ordered else None
        record = {
            "schema_version": 1,
            "scenario": scenario,
            "seed": 741,
            "revision": revision,
            "toolchain": "rustc 1.95.0 fixture",
            "features": [],
            "environment": {"os": "linux", "arch": "x86_64", "ci": "false"},
            "fixtures": [{"name": "integrated_fixture", "required": True, "status": "available"}],
            "load": {
                "offered": verified + failed,
                "completed": verified,
                "concurrency": 2,
                "duration_ms": 1000,
                "model": "closed_loop",
                "offered_rate_per_second": None,
                "warmup_ms": 100,
                "measurement_limit_ms": 1000,
                "timeout_ms": 5000,
                "max_operations": 100,
                "max_attempts_per_operation": 1,
                "payload_bytes": payload,
                "connection_count": 1,
                "connection_reuse": True,
                "minimum_latency_samples": 3,
                "impairment": {},
                "resource_limits": {"max_in_flight": 2},
                "fixture_control": {"response": "synthetic-verified"},
                "match_id": f"match-{scenario}",
                "variant": side,
                "repeat": repeat,
            },
            "units": "verified logical operations",
            "timeout_ms": 5000,
            "success_count": verified,
            "failure_count": failed,
            "verdict": "failed" if failed else "passed",
            "failure": "synthetic timeout" if failed else None,
            "measurement": {
                "operation_class": scenario,
                "elapsed_ns": elapsed,
                "run_wall_time_ns": 1_100_000_000,
                "deadline_met": True,
                "attempted_operations": verified + failed,
                "operations_without_attempts": 0,
                "verified_operations": verified,
                "failed_operations": failed,
                "retries": 0,
                "duplicate_attempts": 0,
                "corrupt_responses": 0,
                "timeouts": timeouts,
                "rejections": failed - timeouts,
                "refusals": failed - timeouts,
                "errors": 0,
                "useful_bytes": useful_bytes,
                "useful_bytes_per_second": useful_bytes,
                "attempted_wire_bytes": None,
                "attempted_wire_bytes_known": 0,
                "wire_accounted_operations": 0,
                "wire_unaccounted_operations": verified + failed,
                "operations_per_second": verified,
                "latency": {
                    "status": "sufficient" if verified >= 3 else "insufficient",
                    "sample_count": len(samples),
                    "minimum_sample_count": 3,
                    "p50_ns": ordered[max(0, __import__("math").ceil(0.50 * len(ordered)) - 1)] if ordered else None,
                    "p95_ns": ordered[max(0, __import__("math").ceil(0.95 * len(ordered)) - 1)] if ordered else None,
                    "p99_ns": p99,
                    "worst_ns": ordered[-1] if ordered else None,
                    "samples_ns": samples,
                },
                "queue_delay": {"status": "empty", "sample_count": 0,
                                "minimum_sample_count": 3, "p50_ns": None, "p95_ns": None,
                                "p99_ns": None, "worst_ns": None, "samples_ns": []},
                "in_flight_capacity": 2,
                "peak_in_flight": min(2, verified),
                "in_flight_capacity_reached": False,
            },
        }
        return record

    def shared_record(self, issue, side, revision, scenario):
        match_id = f"match-{issue}-shared"
        offered = 6
        size = 64 if scenario.endswith("_64") else 16384
        allocations = 0 if scenario.startswith("warm_cache") else 4
        peak = 0 if allocations == 0 else size + 32
        if issue == "351":
            evidence = {
                "operations_per_repeat": "2",
                "repeats": "3",
                "allocations_per_operation": str(allocations / 2),
                "reallocations_per_operation": "0.000000",
                "requested_bytes_per_operation": str(0 if allocations == 0 else size + 32),
                "net_live_delta_bytes_per_operation": "0.000000",
                "peak_extra_live_bytes": str(peak),
                "retained_buffer_bytes": str(size),
                "allocation_limit_per_operation": "0" if allocations == 0 else "2",
                "allocations_by_repeat": ",".join([str(allocations)] * 3),
                "peak_extra_live_bytes_by_repeat": ",".join([str(peak)] * 3),
                "variant": side,
                "match_id": match_id,
                "negative_control": "none",
            }
            features = ["peak-allocation"]
        else:
            totals = [20, 22, 18]
            costs = [10.0, 11.0, 9.0]
            evidence = {
                "cpu_status": "measured",
                "cpu_counter": "synthetic counter for test only",
                "cpu_unit": "retired_instructions",
                "cpu_verified_operations": str(offered),
                "cpu_operations_per_repeat": "2",
                "cpu_sample_count": "3",
                "cpu_total_by_repeat": ",".join(map(str, totals)),
                "cpu_cost_per_verified_operation_by_repeat": ",".join(map(str, costs)),
                "cpu_cost_min_per_verified_operation": "9",
                "cpu_cost_median_per_verified_operation": "10",
                "cpu_cost_max_per_verified_operation": "11",
                "warmup_operations": "256",
                "repeat_count": "3",
                "payload_bytes": str(size),
                "variant": side,
                "match_id": match_id,
                "negative_control": "none",
            }
            features = ["cpu"]
        return {
            "schema_version": 1,
            "scenario": scenario,
            "seed": 741,
            "revision": revision,
            "toolchain": "rustc 1.95.0 fixture",
            "features": features,
            "environment": {"os": "linux", "arch": "x86_64", "host": self.profile["id"],
                            "available_parallelism": "8", "ci": "false", "build_profile": "release",
                            "variant": side, "match_id": match_id},
            "fixtures": [{"name": "synthetic_in_memory_mesh_apis", "required": True,
                          "status": "available"}],
            "load": {"offered": offered, "completed": offered, "concurrency": 1,
                     "duration_ms": 10 if side == "baseline" else 12},
            "units": "operation",
            "timeout_ms": 30000,
            "success_count": offered,
            "failure_count": 0,
            "verdict": "passed",
            "failure": None,
            "cleanup": {"teardown_completed": True, "scratch_removed": True, "checks": {}},
            "evidence": evidence,
        }

    def mixed_row(self, side, revision, repeat=1):
        profile, mode = "mixed-down", "h2"
        settings = dict(call_c=2, call_in=8, call_out=16, warm_ms=0, duration_s=1,
                        bulk_k=2, bulk_bytes=500, pause_ms=0, min_samples=3, repeat=repeat)
        workload = dict(settings, streams=4, rpc_slots=2, bulk_slots=2, seed=741, workers=2)
        match_id = GATE.MIXED["match_id"](mode, profile, repeat, workload)
        phase = GATE.MIXED["phase_parts"](profile, side=side, match_id=match_id, **settings)
        order = GATE.MIXED["counterbalanced_order"](repeat)
        measurement = self.measurement(revision, side, "mesh-bench-call", match_id, repeat, payload=24)
        measurement["load"].update(warmup_ms=0, match_id=match_id)
        measurement["environment"]["mode"] = mode
        bulk_done = 4 if side == "baseline" else 5
        bulk_bytes = bulk_done * settings["bulk_bytes"]
        common = dict(errors=0, elapsed_ns=1_000_000_000, timeouts=0, refusals=0,
                      peak_charged_bytes=1024, peak_queue=1,
                      queue_delay_total_ms=0.5, queue_delay_max_ms=0.25,
                      warmup_completions=0, drained_completions=0)
        return {
            "source_commit": revision, "revision": revision, "source_clean": True,
            "variant": side, "mode": mode, "profile": profile, "isolation": GATE.MIXED["SIDES"][side],
            "settings": "adapter=relay", "workload_settings": workload,
            "match_id": match_id, "repeat": repeat, "round": repeat,
            "pair_order": order, "trial_order": order.index(side),
            "actual_dials": 1, "overlapped_operations": 2, "client_node": 0,
            "connections_per_peer": 1, "streams_per_connection": 4, "rpc_slots": 2, "bulk_slots": 2,
            "phase": phase, "link": "0:0", "rate_mbit": 400, "mtu": 1500,
            "loads": [
                dict(common, load="call", done=3, latency_samples=3, bytes=72,
                     verified_replies=3, verified_reply_bytes=48,
                     verified_requests=3, verified_request_bytes=24,
                     p50_ms=3.0, p95_ms=4.0, p99_ms=4.0, measurement=measurement),
                dict(common, load="bulk", done=bulk_done, bytes=bulk_bytes,
                     verified_requests=bulk_done, verified_replies=bulk_done,
                     verified_request_bytes=0, verified_reply_bytes=bulk_bytes,
                     mb_per_second=bulk_bytes / 1_000_000),
            ],
        }

    def test_rpc_only_budgets_group_repeats_but_require_each_exact_match(self):
        def read(side):
            revision = self.baseline if side == "baseline" else self.candidate
            rows = []
            for mode in ("h2", "h3"):
                for repeat in (1, 2):
                    item = self.mixed_row(side, revision, repeat)["loads"][0]["measurement"]
                    item["environment"]["mode"] = mode
                    item["load"]["match_id"] = f"rpc-only-{mode}-{repeat}"
                    rows.append(item)
            source = {"rows": rows, "sha256": "1" * 64,
                      "context": {"workload_cases": {"integrated_relay": ["mesh-bench-call"]}}}
            observations, reasons = GATE.direct_measurement_observations(
                "349", side, source, revision, self.profile)
            self.assertFalse(reasons)
            return observations

        baseline, candidate = read("baseline"), read("candidate")
        self.assertEqual(baseline[0]["case_key"], baseline[1]["case_key"])
        self.assertNotEqual(baseline[0]["match_id"], baseline[1]["match_id"])
        self.assertNotEqual(baseline[0]["case_key"], baseline[2]["case_key"])
        GATE.compare_observation_profiles(baseline, candidate, "349")
        with self.assertRaisesRegex(GATE.GateError, "match IDs differ"):
            GATE.compare_observation_profiles(
                baseline, [{**candidate[0], "match_id": "wrong"}, *candidate[1:]], "349")
        with self.assertRaisesRegex(GATE.GateError, "case/repeat samples differ"):
            GATE.compare_observation_profiles(baseline, candidate[:-1], "349")
        with self.assertRaisesRegex(GATE.GateError, "duplicates comparison key"):
            GATE.compare_observation_profiles(baseline, candidate + [candidate[0]], "349")

    def test_mixed_sample_requires_overlap_and_counts_only_verified_bulk_exchanges(self):
        def read(rows):
            source = {"rows": rows, "context": self.context("361"), "sha256": "1" * 64}
            return GATE.mixed_observations("baseline", source, self.baseline, self.profile)

        rows = [self.mixed_row("baseline", self.baseline, repeat) for repeat in (1, 2)]
        checked, reasons = read(rows)
        self.assertFalse(reasons)
        self.assertEqual(checked[0]["case_key"], checked[1]["case_key"])
        self.assertNotEqual(checked[0]["match_id"], checked[1]["match_id"])
        self.assertEqual(checked[0]["bulk"]["verified_exchanges"], 4)
        for change in (
            lambda r: r.update(overlapped_operations=0),
            lambda r: r.update(actual_dials=2),
            lambda r: r.update(match_id="another-pair"),
            lambda r: r.update(isolation=1),
            lambda r: r.update(link="loopback"),
            lambda r: r.update(phase=r["phase"] + ",k=4"),
            lambda r: r["loads"][0].update(warmup_completions=2),
            lambda r: r["loads"][1].update(verified_replies=0),
            lambda r: r["loads"][1].update(verified_reply_bytes=1000),
            lambda r: r["loads"][1].update(timeouts=1),
            lambda r: r["loads"][1].update(refusals=1),
        ):
            row = self.mixed_row("baseline", self.baseline)
            change(row)
            with self.subTest(change=change), self.assertRaises(GATE.GateError):
                read([row])

    def test_mixed_throughput_counts_in_window_completions_and_latency_follows_drain(self):
        row = self.mixed_row("baseline", self.baseline)
        row.update(link="loopback", rate_mbit=None, mtu=None)
        row["loads"][0].update(done=2, drained_completions=1, bytes=48, verified_requests=2,
                               verified_replies=2, verified_request_bytes=16, verified_reply_bytes=32)
        source = {"rows": [row], "context": self.context("361"), "sha256": "1" * 64}
        checked, reasons = GATE.mixed_observations("baseline", source, self.baseline, self.profile)
        self.assertEqual(reasons, [])
        self.assertEqual(checked[0]["values"]["verified_operations_per_second"], 2)
        self.assertEqual(checked[0]["counts"]["verified"], 3)

    def write_comparison(self, mutate=None):
        sources = {}
        scenarios = sorted(GATE.SHARED_SCENARIOS)
        for issue in ("349", "350"):
            for side, revision in (("baseline", self.baseline), ("candidate", self.candidate)):
                rows = [
                    self.measurement(revision, side, scenario, f"match-{issue}-{scenario}", 0,
                                     payload=64 if scenario.startswith("integrated_cache") else 1200)
                    for scenario in ("integrated_cache_read", "integrated_relay_call")
                ]
                if mutate:
                    rows = mutate(issue, side, rows)
                path = self.jsonl(issue, side, rows)
                if issue not in sources:
                    sources[issue] = {}
                sources[issue][side] = self.source_entry(path, issue)
        for issue in ("351", "352"):
            for side, revision in (("baseline", self.baseline), ("candidate", self.candidate)):
                rows = [self.shared_record(issue, side, revision, scenario) for scenario in scenarios]
                if mutate:
                    rows = mutate(issue, side, rows)
                path = self.jsonl(issue, side, rows)
                if issue not in sources:
                    sources[issue] = {}
                sources[issue][side] = self.source_entry(path, issue)
        for side, revision in (("baseline", self.baseline), ("candidate", self.candidate)):
            path = self.jsonl("361", side, [self.mixed_row(side, revision)])
            if "361" not in sources:
                sources["361"] = {}
            sources["361"][side] = self.source_entry(path, "361")
        manifest = {
            "schema": 1,
            "gate": "mesh-performance-input",
            "baseline_commit": self.baseline,
            "candidate_commit": self.candidate,
            "machine_profiles": {"baseline": self.profile, "candidate": self.profile},
            "sources": sources,
        }
        self.write(self.manifest_path, json.dumps(manifest, sort_keys=True, indent=2))
        return manifest

    def source_entry(self, path, issue):
        data = path.read_bytes()
        return {
            "path": path.relative_to(self.root).as_posix(),
            "sha256": hashlib.sha256(data).hexdigest(),
            "source_clean": True,
            "exit_status": 0,
            "context": self.context(issue),
        }

    def write_budget(self, too_tight=False):
        manifest, loaded = GATE.load_input_manifest(self.manifest_path)
        grouped, _ = GATE.read_observations(manifest, loaded)
        data = GATE.metric_observations(grouped)
        specs = {}
        for metric in GATE.METRICS:
            cases = {}
            for case_key, observations in sorted(data[metric]["baseline"].items()):
                baseline_fields = {
                    field: GATE.summary([item["values"][field] for item in observations])
                    for field in observations[0]["values"]
                }
                limits = {
                    "tail_latency": {"max_ns": 1 if too_tight and metric == "tail_latency" else 100_000_000},
                    "verified_throughput": {"min_operations_per_second": 1,
                                             "min_useful_bytes_per_second": 1},
                    "allocations": {"max_allocations_per_operation": 100,
                                    "max_requested_bytes_per_operation": 100_000,
                                    "max_peak_extra_live_bytes": 100_000},
                    "cpu": {"max_retired_instructions_per_operation": 100_000},
                    "mixed_workload": {"min_verified_operations_per_second": 1,
                                       "min_bulk_bytes_per_second": 1},
                }[metric]
                cases[case_key] = {
                    **limits,
                    "baseline_artifact_sha256": loaded["sources"][case_key.split("/", 1)[0]]["baseline"]["sha256"],
                    "measured_baseline": baseline_fields,
                }
            specs[metric] = {
                "basis_method": "synthetic fixture values used only to exercise schema validation",
                "cases": cases,
            }
        budget = {
            "schema": 1,
            "gate": "mesh-performance-budgets",
            "status": "reviewed",
            "reviewed_by": "synthetic fixture only",
            "reviewed_at": "2026-12-30T10:00:00+10:00",
            "rationale": "Test-only limits; not product budgets or measured results.",
            "baseline_commit": manifest["baseline_commit"],
            "candidate_commit": manifest["candidate_commit"],
            "machine_profiles": loaded["profiles"],
            "source_artifact_sha256": GATE.source_digests(loaded),
            "metrics": specs,
        }
        budget_path = self.root / "budgets.json"
        self.write(budget_path, json.dumps(budget, sort_keys=True, indent=2))
        return budget_path

    def run_compare(self, budget_path, stem="result"):
        args = type("Args", (), {
            "comparison": self.manifest_path,
            "budgets": budget_path,
            "repository": self.repo,
            "report": self.root / f"{stem}-performance.json",
            "benchmark": self.root / f"{stem}-benchmark.jsonl",
        })()
        status = GATE.compare_command(args)
        return status, args.report, args.benchmark

    def test_pass_emits_the_existing_381_contract_and_raw_pairs(self):
        budget = self.write_budget()
        status, report_path, benchmark_path = self.run_compare(budget)
        self.assertEqual(status, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["gate"], "mesh-performance")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["candidate_commit"], self.candidate)
        self.assertEqual(report["baseline_commit"], self.baseline)
        self.assertEqual(set(report["metrics"]), set(GATE.METRICS))
        self.assertEqual(report["candidate_counts"]["timeouts"], 0)
        self.assertEqual(report["candidate_counts"]["rejections"], 0)
        self.assertEqual(report["candidate_counts"]["refusals"], 0)
        self.assertEqual(report["candidate_counts"]["errors"], 0)
        self.assertEqual(report["candidate_mixed_bulk"]["verified_exchanges"], 5)
        self.assertEqual(report["candidate_mixed_bulk"]["transferred_bytes"], 2500)
        self.assertEqual(report["candidate_mixed_bulk"]["errors"], 0)
        self.assertEqual(report["negative_controls"], {
            "passing": "passed",
            "deliberately_regressed": "rejected",
            "incomparable": "rejected",
            "missing_sample": "rejected",
        })
        rows = [json.loads(line) for line in benchmark_path.read_text(encoding="utf-8").splitlines()]
        self.assertGreater(len(rows), 20)
        self.assertTrue(all(row["source_commit"] == self.candidate for row in rows))
        self.assertTrue(all(row["source_clean"] is True for row in rows))
        self.assertTrue(all("baseline_raw" in row and "candidate_raw" in row for row in rows))
        self.assertEqual(hashlib.sha256(benchmark_path.read_bytes()).hexdigest(),
                         report["raw_results_sha256"])
        checked, _ = RELEASE.check_performance(report_path, benchmark_path, self.repo, self.candidate)
        self.assertEqual(checked["status"], "passed")

    def redis_records(self, revision, side):
        rows = []
        for case, operation in GATE.REDIS_WORKLOADS.items():
            for script in sorted(GATE.REDIS_SCRIPTS):
                row = self.measurement(revision, side, case, f"match-{case}", 0)
                row["environment"].update(
                    redis_address="127.0.0.1:64111",
                    redis_keyspace="mesh-cache-load-qualification",
                    fixture_key_prefix="p123" if side == "baseline" else "p345",
                )
                row["measurement"]["operation_class"] = operation
                row["load"]["variant"] = script
                row["fixtures"] = [
                    {"name": name, "required": True, "status": "available"}
                    for name in ("dedicated_loopback_redis", "known_size_negative_control")
                ]
                row["load"]["fixture_control"].update(
                    redis_fixture="dedicated_loopback",
                    same_length_corrupt_negative_control="rejected_before_run",
                    known_size_bytes=str(row["load"]["payload_bytes"]),
                )
                rows.append(row)
        return rows

    def test_native_redis_scripts_pair_by_revision_without_rewriting_raw_results(self):
        def native(issue, side, rows):
            if issue not in ("349", "350"):
                return rows
            return [*self.redis_records(rows[0]["revision"], side), rows[1]]

        manifest = self.write_comparison(native)
        for issue in ("349", "350"):
            for entry in manifest["sources"][issue].values():
                entry["context"]["workload_cases"]["integrated_cache"] = sorted(GATE.REDIS_WORKLOADS)
        self.write(self.manifest_path, json.dumps(manifest))
        status, report, raw = self.run_compare(self.write_budget())
        self.assertEqual(status, 0)
        RELEASE.check_performance(report, raw, self.repo, self.candidate)
        pairs = [json.loads(line) for line in raw.read_text().splitlines()]
        paired = [row for row in pairs if "redis_script" in row["measurement_profile"]]
        self.assertEqual(len(paired), 8)
        for row in paired:
            profile = row["measurement_profile"]
            self.assertNotIn("fixture_key_prefix", profile["environment"])
            self.assertEqual(profile["environment"]["redis_address"], "127.0.0.1:64111")
            for side, expected in [("baseline", "p123"), ("candidate", "p345")]:
                original = row[side + "_raw"]
                self.assertEqual(original["environment"]["fixture_key_prefix"], expected)
                self.assertEqual(original["load"]["variant"], profile["redis_script"])

    def test_native_redis_rejects_partial_mislabelled_and_incomparable_samples(self):
        context = self.context("349")
        context["workload_cases"]["integrated_cache"] = sorted(GATE.REDIS_WORKLOADS)

        def observations(side, change=None):
            rev = self.baseline if side == "baseline" else self.candidate
            rows = self.redis_records(rev, side)
            if change:
                change(rows)
            rows.append(self.measurement(rev, side, "integrated_relay_call", "rpc", 0))
            source = {"rows": rows, "context": context, "sha256": "0" * 64}
            return GATE.direct_measurement_observations("349", side, source, rev, self.profile)[0]

        for change in (
            lambda r: r.pop(),
            lambda r: r[0]["load"].update(variant="baseline"),
            lambda r: r[0]["measurement"].update(operation_class="unverified"),
            lambda r: r[0]["load"].update(repeat=99),
            lambda r: r[0]["load"].update(payload_bytes=2),
            lambda r: r[0]["load"].update(warmup_ms=0),
            lambda r: r[0]["load"].update(minimum_latency_samples=100),
            lambda r: r[0]["measurement"].update(useful_bytes=999),
            lambda r: r[0]["fixtures"].pop(),
            lambda r: r[0]["load"]["fixture_control"].update(same_length_corrupt_negative_control="skipped"),
            lambda r: r[0]["environment"].update(fixture_key_prefix="p987"),
            lambda r: r[0]["environment"].update(variant="candidate"),
            lambda r: r[0]["load"]["fixture_control"].update(redis_fixture="shared"),
            lambda r: r[0]["environment"].update(redis_address="192.0.2.1:6379"),
            lambda r: r[0]["environment"].update(redis_keyspace="other"),
            lambda r: r[0]["environment"].update(fixture_key_prefix="shared"),
        ):
            with self.subTest(change=change), self.assertRaises(GATE.GateError):
                observations("baseline", change)

        def other_port(rows):
            for row in rows:
                row["environment"]["redis_address"] = "127.0.0.1:64112"

        with self.assertRaisesRegex(GATE.GateError, "incomparable"):
            GATE.compare_observation_profiles(
                observations("baseline"), observations("candidate", other_port), "349"
            )

    def test_controls_exercise_each_field_even_when_a_later_metric_misses_regressions(self):
        budget = json.loads(self.write_budget().read_text())
        grouped, reasons = GATE.read_observations(*GATE.load_input_manifest(self.manifest_path))
        metrics = GATE.build_metric_report(GATE.metric_observations(grouped), budget, reasons)
        decide = GATE.metric_case_result
        mutations = set()

        def broken_comparison(metric, key, base, candidate, case):
            result = decide(metric, key, base, candidate, case)
            for name, field in result["fields"].items():
                if field["status"] == "failed":
                    mutations.add((metric, name))
                    if name == "bulk_bytes_per_second":
                        result["status"] = "passed"
            return result

        with patch.object(GATE, "metric_case_result", broken_comparison):
            controls = GATE.run_controls(metrics, grouped, budget)
        expected = {(m, f) for m in GATE.METRICS for f in metrics[m]["comparisons"][0]["fields"]}
        self.assertEqual(mutations, expected)
        self.assertNotEqual(controls["deliberately_regressed"], "rejected")

    def test_deliberately_tight_budget_reports_a_regression(self):
        budget = self.write_budget(too_tight=True)
        status, report_path, _ = self.run_compare(budget, "regressed")
        self.assertEqual(status, 2)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["metrics"]["tail_latency"]["status"], "failed")
        self.assertEqual(report["negative_controls"]["passing"], "passed")
        self.assertEqual(report["negative_controls"]["deliberately_regressed"], "rejected")
        self.assertTrue(any(case["status"] == "failed"
                            for case in report["metrics"]["tail_latency"]["comparisons"]))

    def test_toolchain_drift_blocks_incomparable_sources(self):
        def mutate(issue, side, rows):
            if issue == "349" and side == "candidate":
                rows[0]["toolchain"] = "rustc 1.100.1 fixture"
                path = self.jsonl(issue, side, rows)
                self.manifest["sources"][issue][side] = self.source_entry(path, issue)
            return rows

        self.manifest = self.write_comparison(mutate)
        with self.assertRaisesRegex(GATE.GateError, "incomparable"):
            GATE.read_observations(*GATE.load_input_manifest(self.manifest_path))

    def test_one_artifact_used_for_two_metrics_contributes_once_to_grand_totals(self):
        for side in ("baseline", "candidate"):
            self.manifest["sources"]["350"][side] = self.manifest["sources"]["349"][side]
        self.write(self.manifest_path, json.dumps(self.manifest))
        grouped, reasons = GATE.read_observations(*GATE.load_input_manifest(self.manifest_path))
        self.assertFalse(reasons)
        grand, per_issue = GATE.count_totals(grouped, "candidate")
        self.assertEqual(per_issue["349"]["verified"], 6)
        self.assertEqual(per_issue["350"]["verified"], 6)
        self.assertEqual(grand["verified"], 6 + 5 * 6 * 2 + 3)

    def test_missing_shared_scenario_blocks(self):
        def mutate(issue, side, rows):
            if issue == "351" and side == "candidate":
                return rows[:-1]
            return rows

        self.manifest = self.write_comparison(mutate)
        with self.assertRaisesRegex(GATE.GateError, "exactly the five"):
            manifest, loaded = GATE.load_input_manifest(self.manifest_path)
            GATE.read_observations(manifest, loaded)

    def test_dropped_or_timed_out_operations_are_counted_and_fail_portable_correctness(self):
        def mutate(issue, side, rows):
            if issue == "350" and side == "candidate":
                row = rows[0]
                row["load"]["offered"] = 4
                row["measurement"].update({"attempted_operations": 4, "failed_operations": 1,
                                            "timeouts": 1, "rejections": 0, "refusals": 0})
                row["failure_count"] = 1
                row["verdict"] = "failed"
            return rows

        self.manifest = self.write_comparison(mutate)
        budget = self.write_budget()
        status, report_path, _ = self.run_compare(budget, "dropped")
        self.assertEqual(status, 2)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["portable_correctness"]["status"], "failed")
        self.assertEqual(report["candidate_counts"]["timeouts"], 1)
        self.assertEqual(report["candidate_counts"]["verified"], 3 * 2 * 2 + 5 * 6 * 2 + 3)


if __name__ == "__main__":
    unittest.main()
