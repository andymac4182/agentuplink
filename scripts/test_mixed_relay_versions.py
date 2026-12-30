import argparse
import hashlib
import json
import runpy
import tempfile
import unittest
from pathlib import Path

script = runpy.run_path(str(Path(__file__).with_name("mixed-relay-versions.py")))


def stdout_for(phases, *, prior=2, candidate=1, teardown=True, redis=True):
    acceptance = {
        "same_disposable_redis": redis,
        "prior_relays": prior,
        "candidate_relays": candidate,
        "relays": 3,
        "return_to_off_confirmed_for_every_relay": True,
        "lanes": [
            {
                "phase": phase,
                "cross_relay": True,
                "cross_version": phase != "default_before_roll",
                "denied_status": 403,
            }
            for phase in phases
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
        check_revisions(
            "1b1c6975bbc033f16440bd6552bf8f170c7e2607",
            "0e96d6190fa24db961583f4b53ab3154465c9cfd",
        )
        with self.assertRaisesRegex(ValueError, "must match"):
            check_revisions(
                "0e96d6190fa24db961583f4b53ab3154465c9cfd",
                "1b1c6975bbc033f16440bd6552bf8f170c7e2607",
            )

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
        evidence = script["validate_acceptance"](stdout_for(phases))
        self.assertEqual(evidence["prior_relays"], 2)
        with self.assertRaisesRegex(ValueError, "lane order"):
            script["validate_acceptance"](stdout_for(phases[:-1]))
        with self.assertRaisesRegex(ValueError, "one shared disposable Redis"):
            script["validate_acceptance"](stdout_for(phases, redis=False))
        with self.assertRaisesRegex(ValueError, "teardown"):
            script["validate_acceptance"](stdout_for(phases, teardown=False))

    def test_acceptance_requires_denied_cross_relay_outcome(self):
        phases = script["EXPECTED_LANES"]
        output = json.loads(stdout_for(phases).splitlines()[0])
        output["facts"]["lanes"][0]["denied_status"] = 200
        stdout = "\n".join(
            [json.dumps(output), *stdout_for(phases).splitlines()[1:]]
        )
        with self.assertRaisesRegex(ValueError, "deny"):
            script["validate_acceptance"](stdout)


if __name__ == "__main__":
    unittest.main()
