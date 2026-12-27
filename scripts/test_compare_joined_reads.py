"""The paired MPATH-09 report must reject incomplete or local calls."""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import json
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

spec = spec_from_file_location("reads", Path(__file__).with_name("compare-joined-reads.py"))
reads = module_from_spec(spec)
spec.loader.exec_module(reads)


class JoinedReads(unittest.TestCase):
    def setUp(self):
        self.samples = [
            [1, 2, 0, i, 200, "", f"/{i}", i in (1, 2), (i + 1) * 1000, 500]
            for i in range(4)
        ]
        self.hops = [[dict(sessions=0, ingress=i, owner=0), dict(sessions=8, ingress=0, owner=i)]
                     for i in range(1, 5)]
        self.measured = dict(asked=[2, 0], answered=2, failed=0, offered_all=4,
                             cpu_seconds=[1, 2], rss_kib_start=[10, 20], rss_kib_end=[20, 30],
                             p50_ms=2, p95_ms=3, p99_ms=3)
        self.events = dict(exits=dict(up=[8], spread=dict(sessions=[0, 8])), steady=dict(up=[8]),
                           result=dict(exits_up_at_the_end=[8], spread=dict(sessions=[0, 8]),
                                       exits_with_a_second_session=0, before=dict(seconds=1, p99_ms=0),
                                       before_by_relay=self.measured,
                                       peer_hops_before_mid_after_drained=self.hops))

    def verify(self):
        return reads.verify(self.events, self.samples, 2, 2)

    def test_build_must_match_revision_features_and_recorded_bytes(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            for name in ("tunnel-authority", "tunnel-relay", "relay_groups"):
                (directory / name).write_text(name)
            record = dict(head="expected", rustc="pinned", lock_sha256="lock",
                          transport_artifact=dict(target=dict(name="tunnel_transport"),
                                                  profile=dict(opt_level="3"),
                                                  features=[reads.FEATURE]),
                          sha256={p.name: reads.digest(p) for p in directory.iterdir()})
            manifest = directory / "build.json"
            manifest.write_text(json.dumps(record))
            with patch.object(reads, "output", return_value="relay commit=expected-local") as version:
                check = lambda: reads.verify_build(directory, "expected", True)
                self.assertEqual(check()["sha256"], record["sha256"])
                version.return_value = "relay commit=other-local"
                self.assertRaises(ValueError, check)
                version.return_value = "relay commit=expected-local"
                record["transport_artifact"]["features"] = []
                manifest.write_text(json.dumps(record))
                self.assertRaises(ValueError, check)
                record["transport_artifact"]["features"] = [reads.FEATURE]
                manifest.write_text(json.dumps(record))
                (directory / "tunnel-relay").write_text("replaced binary")
                self.assertRaises(ValueError, check)

    def test_use_offers_and_both_relays_cost(self):
        row, paths = self.verify()
        self.assertEqual(paths, {"/1", "/2"})
        self.assertEqual(row["p99_ms"], 3)
        self.assertEqual(row["scheduling_p99_ms"], 0.5)
        self.assertEqual(row["cpu_seconds_per_gib"], 1536)

    def test_missing_duplicate_failed_or_late_offer(self):
        for column, value in [(6, "/2"), (4, 0), (7, False), (9, 5000), (2, 1)]:
            with self.subTest(column=column):
                saved = self.samples[1][column]
                self.samples[1][column] = value
                self.assertRaises(ValueError, self.verify)
                self.samples[1][column] = saved
        self.samples.pop()
        self.assertRaises(ValueError, self.verify)

    def test_local_calls_and_stalled_or_inconsistent_counters(self):
        for point, role, field, value in [(0, 0, "sessions", 1), (1, 1, "owner", 1),
                                          (3, 0, "ingress", 3), (2, 0, "owner", 1)]:
            with self.subTest(field=field):
                saved = self.hops[point][role][field]
                self.hops[point][role][field] = value
                self.assertRaises(ValueError, self.verify)
                self.hops[point][role][field] = saved
        for ingress, owner in self.hops:
            ingress["ingress"] = owner["owner"] = 0
        self.assertRaises(ValueError, self.verify)

    def test_invalid_percentile_outcomes_or_rate(self):
        for key, value in [("p99_ms", 0), ("failed", 1), ("asked", [1, 0]), ("cpu_seconds", [])]:
            saved = self.measured[key]
            self.measured[key] = value
            self.assertRaises(ValueError, self.verify)
            self.measured[key] = saved
        self.events["result"]["before"]["seconds"] = 1.5
        self.assertRaises(ValueError, self.verify)

    def test_mismatched_or_empty_pair(self):
        for a, b in [({"/1"}, {"/2"}), (set(), set())]:
            with patch.object(reads, "trial", side_effect=[({}, a), ({}, b)]):
                self.assertRaises(ValueError, reads.pair, SimpleNamespace(seed=1), 0)


if __name__ == "__main__":
    unittest.main()
