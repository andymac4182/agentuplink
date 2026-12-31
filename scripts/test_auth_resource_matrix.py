"""Validate the sampling design without live services."""

import importlib.util
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("matrix", Path(__file__).with_name("auth_resource_matrix.py"))
matrix = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matrix)


def sample(ready):
    memory = dict(heap_bytes=1234, stack_kib=32, stack_kib_by_thread={"0": 16, "1": 16})
    server = dict(memory, instructions=100, switches=0, unix_calls=6, mach_calls=8,
                  threads=2, after_close=memory)
    if ready:
        server["before_open"] = memory
    return dict(streams=64, size=1024, workers="1", count=32768, elapsed_ns=456,
                p50_ns=33, p99_ns=55, redis_transport="default", device_quiet_tls=False,
                relay=server.copy(), exit=server.copy())


class Matrix(unittest.TestCase):
    def test_balance_by_block_position_and_reversal(self):
        trials = list(matrix.trials(8))
        self.assertEqual(len(trials), 64)
        expected = set(itertools.product(range(2), repeat=3))
        for i in range(1, 9):
            self.assertEqual({t[2:] for t in trials if t[0] == i}, expected)
            self.assertEqual({t[2:] for t in trials if t[1] == i}, expected)
        for start in range(0, 64, 16):
            cases = [t[2:] for t in trials[start:start + 16]]
            self.assertEqual(cases[:8], cases[8:][::-1])

    def test_reject_wrong_workload_missing_probe_or_inconsistent_stack(self):
        trial = (1, 1, 0, 0, 0)
        for data in (sample(True), dict(sample(False), count=123), dict(sample(False), workers="4")):
            with self.assertRaises(ValueError):
                matrix.record(data, trial, 512)
        for phase in ("open", "after_close"):
            data = sample(False)
            entry = data["exit"] if phase == "open" else data["exit"][phase]
            entry["stack_kib"] = 16
            with self.assertRaises(ValueError):
                matrix.record(data, trial, 512)

    def test_binary_selection_and_stable_csv_columns(self):
        with tempfile.TemporaryDirectory() as root:
            builds = (Path(root) / "old", Path(root) / "new")
            for folder in builds:
                folder.mkdir()
                for binary in ("tunnel-relay", "tunnel-exit-node", "tunnel-mcp-fixture"):
                    (folder / binary).touch()

            def probe(cmd, env):
                folder = Path(cmd[3])
                self.assertEqual(env["TOKIO_WORKER_THREADS"], "1")
                for name, source in (("tunnel-relay", relay), ("tunnel-exit-node", exit_node),
                                     ("tunnel-mcp-fixture", 0)):
                    self.assertTrue((folder / name).samefile(builds[source] / name))
                self.assertEqual("--skip-ready-memory" in cmd, not ready)
                return json.dumps(sample(ready))

            fields = None
            with patch.object(matrix.subprocess, "check_output", probe):
                for trial in matrix.trials(1):
                    _, _, relay, exit_node, ready = trial
                    row = matrix.run(builds, trial, 512)
                    self.assertEqual(row["relay_before_open_heap_bytes"], 1234 if ready else "")
                    fields = fields or list(row)
                    self.assertEqual(list(row), fields)


if __name__ == "__main__":
    unittest.main()
