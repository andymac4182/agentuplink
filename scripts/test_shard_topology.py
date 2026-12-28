"""Small, synthetic fixtures for the offline topology preflight."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import runpy
import sys
import unittest


main = runpy.run_path(str(Path(__file__).with_name("check-shard-topology.py")))["main"]


def example(seconds=2):
    # Different local clocks, all labelling the same controller boundaries.
    offsets = (-2, 0, 3)
    return {
        "schema": 1, "profile": "echo", "start_ms": 4500, "seconds": seconds,
        "boundaries": [
            [
                dict(relay=i, host=10 + i, node=20 + i, boot=30 + i,
                     trial=41, shard=42, deployment=43, incarnation=44,
                     redis=45, redis_run=46, redis_namespace=47,
                     at_ms=4500 + t * 1000 + offset, offset_ms=offset)
                for i, offset in enumerate(offsets)
            ]
            for t in range(seconds + 1)
        ],
        "live_min": [[3, 3, 3] for _ in range(seconds)],
    }


class Topology(unittest.TestCase):
    def check(self, data, code, *flags, seconds=2):
        raw = data if isinstance(data, bytes) else json.dumps(data).encode()
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            result = main(["--seconds", str(seconds), *flags], io.BytesIO(raw))
        self.assertEqual(err.getvalue(), "")
        self.assertNotIn("MARKER", out.getvalue())
        report = json.loads(out.getvalue())
        self.assertEqual(result, code, report)
        self.assertIs(report["production_pass"], False)
        self.assertEqual(report["scope"], "topology_only")
        return report

    def test_consistent_labels_never_prove_release(self):
        data = example(20)
        data["live_min"] = [[20_000] * 3 for _ in range(20)]
        data["boundaries"][1].reverse()
        result = self.check(data, 0, seconds=20)
        self.assertEqual(result["status"], "consistent")
        self.assertEqual(result["max_relay_skew_ms"], 5)
        for field in ("shared_redis_confirmed", "distinct_physical_hosts",
                      "continuous_session_occupancy", "replay_excluded"):
            self.assertIsNone(result["evidence"][field])

    def test_distinct_within_each_kind(self):
        for key in ("relay", "host", "node", "boot"):
            with self.subTest(key=key):
                data = example()
                for rows in data["boundaries"]:
                    rows[2][key] = rows[0][key]
                self.check(data, 1)

    def test_all_relays_share_the_same_trial_and_catalog(self):
        for key in ("trial", "shard", "deployment", "incarnation", "redis",
                    "redis_run", "redis_namespace"):
            with self.subTest(key=key):
                data = example()
                for rows in data["boundaries"]:
                    rows[2][key] += 1
                self.check(data, 1)

    def test_changes_between_or_at_the_last_boundary(self):
        for t in (1, 2):
            for key in ("host", "node", "boot", "redis_run", "incarnation", "trial"):
                with self.subTest(boundary=t, key=key):
                    data = example()
                    data["boundaries"][t][0][key] += 100
                    self.check(data, 1)

    def test_even_a_coordinated_redis_change_or_host_swap_is_visible(self):
        data = example()
        for row in data["boundaries"][1]:
            row["redis_run"] += 1
        self.check(data, 1)
        data = example()
        a, b, _ = data["boundaries"][1]
        a["host"], b["host"] = b["host"], a["host"]
        self.check(data, 1)

    def test_one_millisecond_misalignment_cannot_be_averaged_away(self):
        for t in (0, 1, 2):
            data = example()
            data["boundaries"][t][1]["at_ms"] += 1
            self.check(data, 1, "--max-skew-ms", "100")

    def test_signed_offsets_and_explicit_pairwise_skew_budget(self):
        data = example()
        self.check(data, 0, "--max-skew-ms", "5")
        self.check(data, 1, "--max-skew-ms", "4")
        middle = data["boundaries"][1][2]
        middle["at_ms"] += 30
        middle["offset_ms"] += 30
        self.assertEqual(self.check(data, 0)["max_relay_skew_ms"], 35)
        self.check(data, 1, "--max-skew-ms", "5")

    def test_reused_local_timestamp_even_with_a_matching_correction(self):
        data = example()
        middle = data["boundaries"][1][0]
        middle["at_ms"] -= 1000
        middle["offset_ms"] -= 1000
        self.check(data, 1)

    def test_corrected_end_must_fit_the_receipt_clock(self):
        data = example()
        data["start_ms"] = 2**64 - 2000
        for t, rows in enumerate(data["boundaries"]):
            for row in rows:
                row["offset_ms"] = -1
                row["at_ms"] = data["start_ms"] + t * 1000 - 1
        self.check(data, 2)

    def test_independent_alias_spaces_and_zero_is_a_known_count(self):
        data = example()
        for rows in data["boundaries"]:
            for row in rows:
                row["node"] = row["host"]
        data["live_min"][0][1] = 0
        result = self.check(data, 0)
        self.assertIsNone(result["evidence"]["continuous_session_occupancy"])

    def test_missing_boundary_or_session_history(self):
        for key in ("boundaries", "live_min"):
            data = example()
            data[key].pop(0)
            self.check(data, 3)
            data = example()
            data[key][1].pop()
            self.check(data, 3)
        data = example()
        data["live_min"][1][2] = None
        self.check(data, 3)

    def test_window_and_shape(self):
        self.check(example(), 1, seconds=5)
        self.check(example(60), 0, seconds=60)
        self.check(example(), 2, seconds=1)
        self.check(example(), 2, seconds=61)
        self.check(dict(example(), schema=True), 2)
        self.check(dict(example(), profile="MARKER"), 2)
        self.check(dict(example(), production_pass=True), 2)
        self.check(dict(example(), scope="physical"), 2)
        data = example()
        data["boundaries"][0].append(data["boundaries"][0][0])
        self.check(data, 2)
        data = example()
        del data["boundaries"][0][2]["offset_ms"]
        self.check(data, 3)

    def test_malformed_inputs_and_diagnostics_do_not_echo_data(self):
        for raw in (b'{"MARKER":1,"MARKER":2}', b'MARKER', b'\xff', b'NaN',
                    json.dumps(example()).replace('"trial": 41', '"trial":41,"trial":41').encode()):
            self.check(raw, 2)
        for value in (True, -1, 1.5, 2**64, "MARKER", {}, []):
            data = example()
            data["boundaries"][0][0]["host"] = value
            self.check(data, 2)
        self.check(dict(example(), MARKER=1), 2)
        self.check(example(), 2, "--MARKER")
        self.check(example(), 2, "--max-skew-ms", "-1")


if __name__ == "__main__":
    if sys.argv[1:] == ["--example"]:
        print(json.dumps(example()))
    else:
        unittest.main()
