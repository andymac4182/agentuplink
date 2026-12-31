import argparse
import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path
from unittest import mock

script = runpy.run_path(str(Path(__file__).with_name("mixed-relay-versions.py")))


def stdout_for(phases, *, prior=2, candidate=1, teardown=True, redis=True):
    acceptance = {
        "same_disposable_redis": redis,
        "prior_relays": prior,
        "candidate_relays": candidate,
        "relays": 3,
        "return_to_off_confirmed_for_every_relay": True,
        "managed_mode_checks": [
            {"mode": mode, "relays": list(range(candidate))}
            for mode in ("maintenance", "authorization", "off")
        ],
        "answered_per_traffic_exit": [9, 8, 14, 13, 18, 19],
        "admitted_receipts": 10,
        "denied_receipts": 0,
        "prior_relays_after_rollback": 3,
        "lanes": [
            {
                "phase": phase,
                "route": route,
                "owner_relay": 0 if route == "prior_to_candidate" else 1,
                "ingress_relay": 1 if route == "prior_to_candidate" else 0,
                "exit": 6 if route == "prior_to_candidate" else 7,
                "denied_status": 403,
            }
            for phase, route in phases
        ],
    }
    result = [
        {"event": "mixed_version_acceptance", "facts": acceptance},
        {
            "event": "mixed_version_teardown",
            "facts": {
                "relay_children_reaped": 3,
                "authority_reaped": teardown,
                "disposable_redis_reaped": True,
            },
        },
    ]
    return "\n".join(json.dumps(record) for record in result)


class MixedRelayVersions(unittest.TestCase):
    def test_rollout_paces_departure_without_turning_off_traffic(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            pins = {"harness": "relay_groups", "authority": "tunnel-authority"}
            for name in ("prior", "candidate", "authority"):
                path = root / f"bin-{name}"
                path.write_bytes(name.encode())
                pins[name] = str(path) if name == "authority" else {"path": str(path)}
            command = script["command_for"](pins, root)
        self.assertEqual(command[command.index("--cluster-settings") + 1], "leave_seconds = 20")
        self.assertEqual(command[command.index("--rps") + 1], "3")
        self.assertEqual(command[command.index("--placement") + 1], "same")
        self.assertEqual(command[command.index("--exits") + 1], "9")
        self.assertEqual(command[command.index("--stop") + 1], "roll")
        self.assertEqual(command[command.index("--mixed-version-acceptance") + 1], "true")


    def test_source_and_binary_pins_require_full_lengths(self):
        commit_pin = script["commit_pin"]
        sha256_pin = script["sha256_pin"]
        self.assertEqual(len(commit_pin("1b1c6975bbc033f16440bd6552bf8f170c7e2607")), 40)
        self.assertEqual(len(sha256_pin("a" * 64)), 64)
        with self.assertRaises(argparse.ArgumentTypeError):
            commit_pin("1b1c6975")
        with self.assertRaises(argparse.ArgumentTypeError):
            sha256_pin("a" * 63)
        check_revisions = script["check_commit_revisions"]
        prior, candidate = "a" * 40, "b" * 40
        with self.assertRaisesRegex(ValueError, "must differ"):
            check_revisions(prior, prior)
        good, missing = mock.Mock(returncode=0), mock.Mock(returncode=1)
        with mock.patch("subprocess.run", return_value=good) as run:
            check_revisions(prior, candidate)
            self.assertEqual(run.call_args.args[0][-4:],
                             ["merge-base", "--is-ancestor", prior, candidate])
        with mock.patch("subprocess.run", return_value=missing):
            with self.assertRaisesRegex(ValueError, "not available"):
                check_revisions(prior, candidate)
        with mock.patch("subprocess.run", side_effect=[good, good, missing]):
            with self.assertRaisesRegex(ValueError, "descend"):
                check_revisions(candidate, prior)

    def test_binary_hashes_must_match_and_differ(self):
        with tempfile.TemporaryDirectory() as temporary:
            prior = Path(temporary) / "prior"
            candidate = Path(temporary) / "candidate"
            prior.write_bytes(b"prior relay")
            candidate.write_bytes(b"candidate relay")
            prior_hash = hashlib.sha256(prior.read_bytes()).hexdigest()
            candidate_hash = hashlib.sha256(candidate.read_bytes()).hexdigest()
            verify = script["verify_relay_hashes"]
            self.assertEqual(
                verify(prior, candidate, prior_hash, candidate_hash),
                (prior_hash, candidate_hash),
            )
            candidate.write_bytes(prior.read_bytes())
            same_hash = hashlib.sha256(prior.read_bytes()).hexdigest()
            with self.assertRaisesRegex(ValueError, "must differ"):
                verify(prior, candidate, same_hash, same_hash)
            candidate.write_bytes(b"candidate relay")
            with self.assertRaisesRegex(ValueError, "mismatch"):
                verify(prior, candidate, "0" * 64, candidate_hash)

    def test_acceptance_requires_both_versions_all_lanes_and_teardown(self):
        phases = script["EXPECTED_LANES"]
        evidence, _ = script["acceptance_records"](stdout_for(phases))
        self.assertEqual(evidence["prior_relays"], 2)
        with self.assertRaisesRegex(ValueError, "lane order"):
            script["acceptance_records"](stdout_for(phases[:-1]))
        with self.assertRaisesRegex(ValueError, "one shared disposable Redis"):
            script["acceptance_records"](stdout_for(phases, redis=False))
        with self.assertRaisesRegex(ValueError, "teardown"):
            script["acceptance_records"](stdout_for(phases, teardown=False))

    def test_both_routes_and_exact_receipts_are_required(self):
        def duplicate(row):
            row["lanes"].append(row["lanes"][1])

        for change in (
            duplicate,
            lambda row: row["lanes"][1].update(ingress_relay=0),
            lambda row: row["lanes"][2].update(ingress_relay=2),
            lambda row: row["lanes"][2].update(exit=6),
            lambda row: row["lanes"][1].update(exit=0),
            lambda row: row.pop("answered_per_traffic_exit"),
            lambda row: row.update(answered_per_traffic_exit=[1] * 5),
            lambda row: row.update(answered_per_traffic_exit=[1] * 5 + [0]),
            lambda row: row.update(answered_per_traffic_exit=[1] * 5 + [True]),
            lambda row: row["lanes"][1].update(route="candidate_to_prior"),
            lambda row: row.update(admitted_receipts=9),
            lambda row: row.update(denied_receipts=1),
            lambda row: row.update(denied_receipts=False),
            lambda row: row.update(prior_relays_after_rollback=2),
            lambda row: row.update(return_to_off_confirmed_for_every_relay=1),
            lambda row: row.pop("managed_mode_checks"),
            lambda row: row["managed_mode_checks"][0].update(relays=[False]),
            lambda row: row["managed_mode_checks"][0].update(relays=[0.0]),
            lambda row: row.update(managed_mode_checks=[
                {"mode": "maintenance", "relays": [0, 1]},
                {"mode": "authorization", "relays": [0, 1]},
                {"mode": "off", "relays": [0, 1]},
            ]),
            lambda row: row.update(managed_mode_checks=[
                {"mode": "authorization", "relays": [0]},
                {"mode": "maintenance", "relays": [0]},
                {"mode": "off", "relays": [0]},
            ]),
        ):
            before, after = stdout_for(script["EXPECTED_LANES"]).splitlines()
            data = json.loads(before)
            change(data["facts"])
            with self.assertRaises(ValueError):
                script["acceptance_records"](json.dumps(data) + "\n" + after)

    def test_duplicated_or_reordered_events_fail_closed(self):
        first, second = stdout_for(script["EXPECTED_LANES"]).splitlines()
        for rows in ([first], [first, first, second], [first, second, second], [second, first]):
            with self.assertRaises(ValueError):
                script["acceptance_records"]("\n".join(rows))

    def test_acceptance_requires_denied_cross_relay_outcome(self):
        phases = script["EXPECTED_LANES"]
        output = json.loads(stdout_for(phases).splitlines()[0])
        output["facts"]["lanes"][0]["denied_status"] = 200
        stdout = "\n".join(
            [json.dumps(output), *stdout_for(phases).splitlines()[1:]]
        )
        with self.assertRaisesRegex(ValueError, "deny"):
            script["acceptance_records"](stdout)


if __name__ == "__main__":
    unittest.main()
