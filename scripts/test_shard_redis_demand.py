"""Small synthetic exports only. --example prints the positive input to stdout."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import shard_redis_demand as demand  # noqa: E402


def add(snapshot, **increments):
    for key, value in increments.items():
        snapshot[key] += value


def fixture():
    # Hand-counted background: 12 polls, 2 fences, 2 beacons, one directory
    # publication and two clock samples. Each one-second bin has 3 callers.
    before = dict.fromkeys(demand.COMMANDS, 0)
    before.update(at_us=0, epoch=7, script_usec=100)
    background = dict(at_us=2_000_000, evalsha=17, time=2, get=62, hget=1,
                      hset=1, expire=1, set=4, script_usec=170)
    idle_end = before.copy()
    add(idle_end, **background)
    load_start = idle_end.copy()
    add(load_start, at_us=1_000_000)
    end = load_start.copy()
    add(end, **background)
    # Six pinned requests, four remote. Two full lease groups, one identity
    # recheck, two rotations (one forwarded) and no stream refresh.
    add(end, evalsha=32, time=44, get=82, smembers=6, sismember=20, hget=235,
        hmget=143, hset=132, pexpireat=70, zadd=2, zrem=2, exists=4, zcard=2,
        zremrangebyscore=2, script_usec=320)
    idle = dict(before=before, after=idle_end, due=[0, 0, 0], renewal_executions=0, identity_only=0,
                rotations=0, remote_rotations=0, refreshes=0, unknown_writes=0,
                readbacks=0, renew_errors=0, retries=0, boundary_pending=0)
    load = dict(idle, before=load_start, after=end, due=[32, 32, 0], renewal_executions=2,
                identity_only=1, rotations=2, remote_rotations=1)
    offers, replies, receipts = [], [], []
    for second in range(2):
        for ingress, owner in enumerate((0, 2, 1)):
            route = [10 + ingress, second + 1, ingress, owner + 3 * second]
            start = second * 1_000_000 + 900_000
            offers.append(route + [start, 1])
            replies.append(route + [start + 99_000, "verified"])
            receipts.append(route + [owner])
    return dict(profile="fixed-ws-pinned-get-v1", seconds=2, fixture_floor=1,
                exits_per_relay=64, live_min=[[64, 64, 64], [64, 64, 64]],
                offers=offers, replies=replies, receipts=receipts, idle=idle, load=load)


def cli(value):
    source = value if isinstance(value, str) else json.dumps(value)
    out, err = io.StringIO(), io.StringIO()
    with patch.object(sys, "stdin", io.StringIO(source)), redirect_stdout(out), redirect_stderr(err):
        code = demand.main()
    return code, out.getvalue(), err.getvalue()


class Demand(unittest.TestCase):
    def test_exact_control_same_sequence_numbers_different_callers(self):
        code, out, err = cli(fixture())
        self.assertEqual((code, err), (0, ""))
        report = json.loads(out)
        self.assertIsNone(report["physical_readiness"])
        self.assertEqual(report["issues"], [])
        redis = report["redis"]
        self.assertEqual(redis["expected_forwarded"], 4)
        self.assertEqual(redis["forwarded_lookup_proxy"], 4)
        self.assertEqual(redis["challenge_read_proxy"], 6)
        self.assertEqual(redis["expected_http_scripts"], 16)
        self.assertEqual(redis["background_scripts_range"], [17, 17])
        load = redis["load"]
        self.assertEqual(load["executions"], 49)
        self.assertEqual(load["renewal_groups_range"], [2, 2])
        self.assertEqual(load["core_write_scripts_range"], [6, 6])
        self.assertEqual(load["device_read_proxy"], 5)
        self.assertEqual(load["script_usec"], 490)
        self.assertIsNone(load["sync_calls"])
        self.assertIsNone(load["aof_bytes"])
        self.assertEqual([row["shard"]["verified"] for row in report["intervals"]], [3, 3])

    def test_seven_counter_controls(self):
        for changes in (
            dict(hset=-1), dict(pexpireat=-1), dict(zrem=-1),
            dict(time=3, evalsha=1, hget=5, hmget=4), dict(time=-1),
            dict(time=-1, evalsha=-1), dict(hmget=1),
        ):
            with self.subTest(changes=changes):
                data = fixture()
                add(data["load"]["after"], **changes)
                code, out, _ = cli(data)
                self.assertEqual(code, 1)
                self.assertTrue(json.loads(out)["issues"])

    def test_each_single_counter_change_is_detected(self):
        for field in demand.COMMANDS:
            for step in (-1, 1):
                data = fixture()
                end = data["load"]["after"]
                if end[field] + step >= 0:
                    end[field] += step
                    self.assertNotEqual(cli(data)[0], 0, (field, step))

    def test_read_only_signature_cannot_create_a_renewal_execution(self):
        data = fixture()
        add(data["load"]["after"], evalsha=1, time=1, get=3)
        code, out, _ = cli(data)
        self.assertEqual(code, 1)
        report = json.loads(out)
        self.assertIn("background mismatch", report["issues"][0])
        self.assertIsNone(report["redis"])

        # Identical command totals also fit three genuine renewal groups.
        data["load"]["renewal_executions"] = 3
        redis = demand.analyze(data)["redis"]
        self.assertEqual(redis["load"]["renewal_groups_range"], [3, 3])
        self.assertEqual(redis["load"]["core_write_scripts_range"], [7, 7])

    def test_matching_read_only_scripts_stay_in_background(self):
        data = fixture()
        for window, side in (("idle", "after"), ("load", "before"), ("load", "after")):
            add(data[window][side], evalsha=1, time=1, get=3)
        add(data["load"]["after"], evalsha=1, time=1, get=3)
        redis = demand.analyze(data)["redis"]
        self.assertEqual(redis["background_scripts_range"], [18, 18])
        self.assertEqual(redis["load"]["renewal_executions"], 2)
        self.assertEqual(redis["load"]["core_write_scripts_range"], [6, 6])

    def test_renewal_executions_need_independent_evidence_even_for_zero_rows(self):
        for side in ("idle", "load"):
            for value in ("missing", None, False, -1, 2.0, "2"):
                with self.subTest(side=side, value=value):
                    data = fixture()
                    if value == "missing":
                        del data[side]["renewal_executions"]
                    else:
                        data[side]["renewal_executions"] = value
                    code, _, err = cli(data)
                    self.assertEqual(code, 2)
                    self.assertIn(f"{side}.renewal_executions", err)

    def test_zero_renewals_and_inconsistent_execution_counts(self):
        idle = demand.analyze(fixture())["redis"]["idle"]
        self.assertEqual(idle["renewal_groups_range"], [0, 0])
        self.assertEqual(idle["core_write_scripts_range"], [0, 0])
        for side, value in (("idle", 1), ("load", 0), ("load", 1), ("load", 3), ("load", 65)):
            with self.subTest(side=side, value=value):
                data = fixture()
                data[side]["renewal_executions"] = value
                self.assertEqual(cli(data)[0], 1)

    def test_at_most_one_execution_per_renewed_row_even_if_totals_fit(self):
        for groups, expected in ((64, 0), (65, 1)):
            data = fixture()
            extra = groups - 2
            add(data["load"]["after"], evalsha=extra, time=extra, get=3 * extra)
            data["load"]["renewal_executions"] = groups
            self.assertEqual(cli(data)[0], expected)

    def test_idle_and_load_evidence_must_agree_on_one_background(self):
        data = fixture()
        data["idle"]["due"] = [2, 0, 0]
        data["idle"]["renewal_executions"] = 1
        for window, side in (("idle", "after"), ("load", "before"), ("load", "after")):
            add(data[window][side], evalsha=1, time=1, get=3, hget=2, hmget=2,
                hset=4, pexpireat=2)
        redis = demand.analyze(data)["redis"]
        self.assertEqual(redis["idle"]["renewal_groups_range"], [1, 1])
        self.assertEqual(redis["load"]["renewal_groups_range"], [2, 2])
        self.assertEqual(redis["load"]["renewal_row_proxy"], 64)
        # Both counts separately fit the rows and the old inferred ranges.
        data["idle"]["renewal_executions"] = 2
        self.assertEqual(cli(data)[0], 1)

    def test_groups_cannot_cross_holders(self):
        data = fixture()
        data["load"]["due"] = [31, 32, 1]
        self.assertEqual(cli(data)[0], 1)

    def test_identity_alongside_renewal_and_stream_refresh_are_distinct(self):
        data = fixture()
        add(data["load"]["after"], evalsha=1, time=1, get=2, hmget=2)
        add(data["load"]["after"], evalsha=1, time=3, get=4, hget=5, hmget=4)
        self.assertEqual(cli(data)[0], 1)
        data["load"]["refreshes"] = 1
        redis = demand.analyze(data)["redis"]
        self.assertEqual(redis["load"]["identity_alongside_renewal_proxy"], 1)
        self.assertEqual(redis["challenge_read_proxy"], 7)
        self.assertEqual(redis["expected_http_scripts"], 17)

    def test_noscript_pair_is_one_execution_two_attempts(self):
        data = fixture()
        add(data["load"]["after"], eval=1, failed_evalsha=1, errors=1, noscript=1)
        result = demand.analyze(data)["redis"]["load"]
        self.assertEqual((result["script_attempts"], result["executions"]), (50, 49))
        self.assertEqual(result["renewal_executions"], 2)
        self.assertEqual(result["core_write_scripts_range"], [6, 6])
        for name in ("eval", "failed_evalsha", "errors", "noscript"):
            with self.subTest(name=name):
                data["load"]["after"][name] -= 1
                self.assertEqual(cli(data)[0], 2)
                data["load"]["after"][name] += 1

    def test_new_cohort_all_local_or_all_forwarded(self):
        for remote in (0, 1):
            with self.subTest(remote=remote):
                data = fixture()
                for source in ("offers", "replies", "receipts"):
                    for row in data[source]:
                        row[3] = (row[2] + remote) % 3
                        if source == "receipts":
                            row[4] = row[3]
                load = data["load"]
                load.update(due=[0, 0, 0], renewal_executions=0, rotations=0,
                            remote_rotations=0, identity_only=0)
                # Just the background plus six successful HTTP calls.
                end = load["after"] = load["before"].copy()
                add(end, at_us=2_000_000, evalsha=17, time=2, get=62, hget=1,
                    hset=1, expire=1, set=4)
                add(end, evalsha=12, time=24, get=36, hget=48, hmget=48,
                    smembers=6, sismember=12)
                if remote:
                    add(end, evalsha=6, time=6, get=12, hget=18, hmget=24, sismember=12)
                redis = demand.analyze(data)["redis"]
                self.assertEqual(redis["expected_http_scripts"], 12 + 6 * remote)
                self.assertEqual(redis["load"]["core_write_scripts_range"], [0, 0])

    def test_matching_zero_calibration_or_mismatched_epochs_are_insufficient(self):
        data = fixture()
        for key in demand.COMMANDS:
            data["idle"]["after"][key] = 0
            data["load"]["after"][key] -= data["load"]["before"][key]
            data["load"]["before"][key] = 0
        self.assertNotEqual(cli(data)[0], 0)
        data = fixture()
        for side in ("before", "after"):
            data["load"][side]["epoch"] = 8
        self.assertEqual(cli(data)[0], 2)
        data = fixture()
        for side in ("before", "after"):
            data["load"][side]["at_us"] -= 1_000_001
        self.assertEqual(cli(data)[0], 2)

    def test_missing_is_never_zero(self):
        for field in demand.COMMANDS:
            data = fixture()
            del data["idle"]["before"][field]
            self.assertEqual(cli(data)[0], 2, field)
        for bad in (False, None, -1, 1.0, "0", 2**64):
            data = fixture()
            data["load"]["after"]["zrem"] = bad
            self.assertEqual(cli(data)[0], 2, bad)
        data = fixture()
        data["load"]["before"]["script_usec"] = None
        data["load"]["before"]["sync_calls"] = 21
        data["load"]["after"]["sync_calls"] = 24
        load = demand.analyze(data)["redis"]["load"]
        self.assertIsNone(load["script_usec"])
        self.assertEqual(load["sync_calls"], 3)
        for field in ("rotations", "remote_rotations", "due", "refreshes", "identity_only"):
            data = fixture()
            data["load"][field] = None
            code, _, err = cli(data)
            self.assertEqual(code, 2)
            self.assertIn(field, err)

    def test_hazards_and_unmatched_controls(self):
        for field in demand.HAZARDS:
            data = fixture()
            data["load"][field] = 1
            self.assertEqual(cli(data)[0], 2, field)
        for field in ("get", "hget", "other_writes", "set", "expire", "smembers", "sismember"):
            data = fixture()
            data["load"]["after"][field] += 1
            self.assertEqual(cli(data)[0], 1, field)
        for field in ("epoch", "at_us", "script_usec"):
            data = fixture()
            data["load"]["after"][field] = 0
            self.assertEqual(cli(data)[0], 2, field)

    def test_cli_errors_do_not_echo_input(self):
        for raw in ('{"marker":1,"marker":2}', '{"marker":', '{"marker":false}'):
            code, out, err = cli(raw)
            self.assertEqual((code, out), (2, ""))
            self.assertNotIn("marker", err)


class Accounting(unittest.TestCase):
    def test_eight_accounting_controls(self):
        for case in ("redistributed", "missing", "duplicate reply", "duplicate receipt",
                     "drain", "rejected", "empty second", "warmup masks drain"):
            with self.subTest(case=case):
                data = fixture()
                offers, replies, receipts = data["offers"], data["replies"], data["receipts"]
                if case == "redistributed":
                    for source in (offers, replies, receipts):
                        source[0][0], source[0][2] = 15, 1
                elif case == "missing":
                    replies.pop()
                elif case == "duplicate reply":
                    replies.append(replies[0])
                elif case == "duplicate receipt":
                    receipts.append(receipts[0])
                elif case == "drain":
                    replies[-1][4] = 2_000_000
                elif case == "rejected":
                    replies[-1][-1] = "rejected"
                    receipts.pop()
                elif case == "empty second":
                    for row in replies[:3]:
                        row[4] = 1_000_000
                else:
                    offers.append([99, 1, 2, 1, -1, 1])
                    replies.append([99, 1, 2, 1, 1_901_000, "verified"])
                    receipts.append([99, 1, 2, 1, 1])
                    replies[-2][4] = 2_001_000
                self.assertEqual(cli(data)[0], 1)
                if case == "redistributed":
                    row = demand.analyze(data)["intervals"][0]
                    self.assertEqual(row["shard"]["verified"], 3)
                    self.assertEqual([b["verified"] for b in row["ingress"]], [0, 2, 1])

    def test_no_borrowed_identity_receipt_or_retry(self):
        for source, column, replacement in (
            ("replies", 0, 100), ("receipts", 0, 100), ("receipts", 3, 6),
            ("receipts", 4, 1), ("replies", 2, 1), ("offers", 5, 2),
        ):
            data = fixture()
            data[source][0][column] = replacement
            self.assertEqual(cli(data)[0], 1, (source, column))
        data = fixture()
        data["receipts"].pop()
        self.assertEqual(cli(data)[0], 1)
        data = fixture()
        data["offers"][0][5] = 2
        first = demand.analyze(data)["intervals"][0]["shard"]
        self.assertEqual((first["offered"], first["verified"], first["invalid"]), (3, 2, 1))
        data = fixture()
        for key in ("offers", "replies", "receipts"):
            data[key][3][2] = 2
        self.assertIn("caller changed ingress", cli(data)[2])

    def test_owner_shortfall_is_visible_with_balanced_ingress_and_shard(self):
        data = fixture()
        # Keep one forwarded call forwarded. One owner loses all work in second 0.
        for key in ("offers", "replies", "receipts"):
            data[key][1][3] = 0
        data["receipts"][1][4] = 0
        result = demand.analyze(data)
        self.assertTrue(result["issues"])
        first = result["intervals"][0]
        self.assertEqual([b["verified"] for b in first["ingress"]], [1, 1, 1])
        self.assertEqual([b["verified"] for b in first["owner"]], [2, 1, 0])
        self.assertEqual(result["redis"]["expected_forwarded"], 4)

    def test_every_second_in_flight_and_percentiles_from_individual_calls(self):
        data = fixture()
        for reply, time in zip(data["replies"], (1_000_000, 910_000, 920_000)):
            reply[4] = time
        first, second = demand.analyze(data)["intervals"]
        self.assertEqual(first["shard"]["in_flight_end"], 1)
        self.assertEqual(second["shard"]["in_flight_start"], 1)
        self.assertEqual(second["shard"]["in_flight_end"], 0)
        self.assertIsNone(first["ingress"][0]["p50_us"])
        self.assertEqual([first["shard"][k] for k in ("p50_us", "p95_us", "p99_us")],
                         [10_000, 20_000, 20_000])
        self.assertEqual(second["shard"]["p99_us"], 100_000)

    def test_terminal_loss_late_and_unresolved_are_separate(self):
        data = fixture()
        data["replies"][0][-1] = "lost"
        data["receipts"].pop(0)
        data["replies"][1][4] = 2_000_000
        del data["replies"][2]
        first, second = demand.analyze(data)["intervals"]
        self.assertEqual([first["shard"][k] for k in ("lost", "late", "unresolved")], [1, 1, 1])
        self.assertEqual(second["shard"]["in_flight_end"], 2)
        self.assertEqual(first["shard"]["drain_outcomes"]["verified"], 1)

    def test_valid_warmup_is_excluded_and_late_rejection_stays_rejected(self):
        data = fixture()
        data["offers"].append([20, 1, 0, 0, -99, 1])
        data["replies"].append([20, 1, 0, 0, -1, "verified"])
        data["receipts"].append([20, 1, 0, 0, 0])
        result = demand.analyze(data)
        self.assertEqual((result["warmup_excluded"], result["issues"]), (1, []))
        data["replies"][0][4:] = [2_000_002, "rejected"]
        data["receipts"].pop(0)
        result = demand.analyze(data)
        self.assertIsNone(result["redis"])
        first = result["intervals"][0]["shard"]
        self.assertEqual((first["late"], first["drain_outcomes"]["rejected"]), (1, 1))

    def test_live_population_requires_full_coverage(self):
        data = fixture()
        data["live_min"][0][1] -= 1
        self.assertEqual(cli(data)[0], 1)
        data["live_min"].pop()
        self.assertEqual(cli(data)[0], 2)


if __name__ == "__main__":
    if sys.argv[1:] == ["--example"]:
        print(json.dumps(fixture(), indent=2))
    else:
        unittest.main()
