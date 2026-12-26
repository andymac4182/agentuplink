"""What network-change-check.py makes of a step."""

import importlib.util
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location(
    "network_change_check", Path(__file__).with_name("network-change-check.py"))
CHECK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECK)


def times(*spans, every=0.1):
    """Marks through each span of seconds."""
    return [begin + at * every for begin, end in spans for at in range(round((end - begin) / every))]


class Judge(unittest.TestCase):
    def judge(self, kind="move", good=((0, 100),), bad=(), network=((0, 100),), sessions=(1, 1), asleep=0):
        # The change comes at 20 and is watched until 80.
        return CHECK.judge(kind, 20, 80, times(*good), times(*bad), times(*network), sessions, asleep)

    def test_a_connection_that_stays_up_passes(self):
        result = self.judge()
        self.assertEqual((result["reasons"], result["late"], result["new_sessions"]), ([], 0, 0))

    def test_time_counts_from_the_network_and_not_from_the_change(self):
        result = self.judge(good=((0, 22), (39, 100)), bad=((22, 39),), network=((0, 22), (34, 100)), sessions=(1, 2))
        self.assertEqual(result["reasons"], [])
        self.assertAlmostEqual(result["late"], 5, delta=0.3)
        self.assertAlmostEqual(result["away"], 12, delta=0.3)
        self.assertEqual(result["failed"], 170)

    def test_thirty_seconds_without_a_call_fail_a_move_and_not_a_vpn(self):
        silent = {"good": ((0, 20), (50, 100)), "bad": ((20, 50),), "sessions": (1, 2)}
        self.assertIn("allowed are 10", self.judge(**silent)["reasons"][0])
        self.assertEqual(self.judge(kind="join", **silent)["reasons"], [])

    def test_sessions_that_take_turns_fail(self):
        result = self.judge(sessions=(1, 4))
        self.assertEqual(result["reasons"], ["3 new sessions for one change"])

    def test_calls_that_never_work_again_fail(self):
        reasons = self.judge(good=((0, 20),), bad=((20, 100),))["reasons"]
        self.assertEqual(len(reasons), 2)

    def test_an_exit_that_ended_or_a_network_that_stays_away_fails(self):
        self.assertIn("the exit node ended", self.judge(sessions=(1, None))["reasons"])
        reasons = self.judge(good=((0, 20),), network=((0, 20),))["reasons"]
        self.assertIn("the relay was never reachable again", reasons)

    def test_a_short_sleep_shows_nothing(self):
        self.assertTrue(self.judge(kind="sleep", asleep=20)["reasons"])
        self.assertEqual(self.judge(kind="sleep", asleep=90)["reasons"], [])


class Begun(unittest.TestCase):
    def test_a_move_begins_when_the_old_address_goes(self):
        seen = [(1, "a"), (2, "a"), (3, None), (4, None)]
        self.assertIsNone(CHECK.begun("move", seen))
        self.assertEqual(CHECK.begun("move", [*seen, (5, "b")]), 2)

    def test_the_same_address_again_is_no_move(self):
        self.assertIsNone(CHECK.begun("move", [(1, "a"), (2, None), (3, "a")]))

    def test_a_sleep_is_a_long_time_without_a_look(self):
        self.assertIsNone(CHECK.begun("sleep", [(1, "a"), (2, None), (12, "a")]))
        self.assertEqual(CHECK.begun("sleep", [(1, "a"), (2, "a"), (80, None)]), 2)


if __name__ == "__main__":
    unittest.main()
