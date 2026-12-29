import importlib.util
import json
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "compare_shared_cpu.py"
SPEC = importlib.util.spec_from_file_location("compare_shared_cpu", SCRIPT)
compare_shared_cpu = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare_shared_cpu)


def record(
    variant,
    revision,
    costs,
    *,
    scenario="warm_cache_hit_64",
    status="measured",
    toolchain="rustc 1.95.0",
):
    operations_per_repeat = 100
    totals = [int(cost * operations_per_repeat) for cost in costs]
    ordered_costs = sorted(costs)
    median = (
        "none"
        if not ordered_costs
        else f"{ordered_costs[len(ordered_costs) // 2]:.6f}"
    )
    evidence = {
        "cpu_status": status,
        "cpu_counter": "macOS proc_pid_rusage RUSAGE_INFO_V4 ri_instructions",
        "cpu_unit": "retired_instructions",
        "cpu_verified_operations": str(operations_per_repeat * len(costs)),
        "cpu_operations_per_repeat": str(operations_per_repeat),
        "cpu_sample_count": str(len(costs)),
        "cpu_total_by_repeat": ",".join(map(str, totals)),
        "cpu_cost_per_verified_operation_by_repeat": ",".join(
            f"{cost:.6f}" for cost in costs
        ),
        "cpu_cost_min_per_verified_operation": (
            f"{min(costs):.6f}" if costs else "none"
        ),
        "cpu_cost_median_per_verified_operation": median,
        "cpu_cost_max_per_verified_operation": (
            f"{max(costs):.6f}" if costs else "none"
        ),
        "payload_bytes": scenario.rsplit("_", 1)[-1],
        "warmup_operations": "256",
        "repeat_count": str(len(costs)),
    }
    return {
        "schema_version": 1,
        "scenario": scenario,
        "seed": 741,
        "revision": revision,
        "toolchain": toolchain,
        "features": ["cpu"],
        "environment": {
            "cpu_boundary": "one benchmark process",
            "cpu_client_included": "yes",
            "cpu_fixture_included": "yes",
            "cpu_server_included": "no",
            "os": "macos",
            "arch": "aarch64",
            "host": "cpu-test-host",
            "available_parallelism": "8",
            "ci": "false",
            "build_profile": "release",
            "variant": variant,
            "match_id": "mesh-cpu-test",
        },
        "fixtures": [{"name": "synthetic_in_memory_mesh_apis", "status": "available"}],
        "load": {"completed": operations_per_repeat * len(costs)},
        "success_count": operations_per_repeat * len(costs),
        "verdict": "passed",
        "evidence": evidence,
    }


def write_records(path, records):
    path.write_text("".join(json.dumps(item) + "\n" for item in records), encoding="utf-8")


class CompareSharedCpuTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.baseline = self.directory / "baseline.jsonl"
        self.candidate = self.directory / "candidate.jsonl"
        scenarios = sorted(compare_shared_cpu.EXPECTED_SCENARIOS)
        write_records(
            self.baseline,
            [record("baseline", "a" * 40, [10, 11, 9], scenario=name) for name in scenarios],
        )
        write_records(
            self.candidate,
            [record("candidate", "b" * 40, [12, 13, 11], scenario=name) for name in scenarios],
        )

    def test_emits_paired_cost_and_run_to_run_ranges(self):
        rows = compare_shared_cpu.compare(self.baseline, self.candidate)
        self.assertEqual(len(rows), 5)
        row = next(item for item in rows if item["scenario"] == "warm_cache_hit_64")
        self.assertEqual(row["baseline"]["median"], 10)
        self.assertEqual(row["candidate"]["median"], 12)
        self.assertEqual(row["paired_delta_candidate_minus_baseline"]["median"], 2)
        self.assertEqual(row["paired_change_percent"]["median"], 20)

    def test_rejects_toolchain_mismatch(self):
        write_records(
            self.candidate,
            [
                record("candidate", "b" * 40, [12, 13, 11], scenario=name, toolchain="rustc 1.100.1")
                for name in sorted(compare_shared_cpu.EXPECTED_SCENARIOS)
            ],
        )
        with self.assertRaisesRegex(ValueError, "unlike host, toolchain"):
            compare_shared_cpu.compare(self.baseline, self.candidate)

    def test_rejects_host_mismatch(self):
        records = [
            record("candidate", "b" * 40, [12, 13, 11], scenario=name)
            for name in sorted(compare_shared_cpu.EXPECTED_SCENARIOS)
        ]
        for item in records:
            item["environment"]["host"] = "another-host"
        write_records(self.candidate, records)
        with self.assertRaisesRegex(ValueError, "unlike host, toolchain"):
            compare_shared_cpu.compare(self.baseline, self.candidate)

    def test_rejects_unsupported_or_no_sample_cpu_rows(self):
        for status in ("unsupported", "no_samples"):
            write_records(
                self.candidate,
                [
                    record("candidate", "b" * 40, [], scenario=name, status=status)
                    for name in sorted(compare_shared_cpu.EXPECTED_SCENARIOS)
                ],
            )
            with self.subTest(status=status), self.assertRaisesRegex(
                ValueError, f"CPU status is {status}"
            ):
                compare_shared_cpu.compare(self.baseline, self.candidate)

    def test_rejects_partial_cpu_samples(self):
        item = record("candidate", "b" * 40, [12, 13])
        item["evidence"]["cpu_verified_operations"] = "300"
        item["success_count"] = 300
        item["load"]["completed"] = 300
        write_records(self.candidate, [item])
        with self.assertRaisesRegex(ValueError, "incomplete CPU samples"):
            compare_shared_cpu.compare(self.baseline, self.candidate)


if __name__ == "__main__":
    unittest.main()
