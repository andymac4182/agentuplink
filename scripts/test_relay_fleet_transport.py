import runpy
import unittest
from pathlib import Path

check = runpy.run_path(str(Path(__file__).with_name("relay-fleet.py")))["check_transport_changes"]


class TransportChanges(unittest.TestCase):
    def test_requires_every_confirmation_in_order(self):
        requested = ["authorization", "off", "authorization"]

        def lines(modes):
            return "".join(f"tunnel-relay: Redis transport in use: {mode}\n" for mode in modes)

        self.assertEqual(check(lines(requested), requested), 3)
        fallback = ("tunnel-relay: an answer from Redis could not be read; "
                    "1 lane changes so far back to redis-rs, until SIGHUP or a restart\n")
        for failure in (fallback, "Redis transport authorization is not in use on every lane",
                        "Redis transport unchanged"):
            with self.assertRaises(SystemExit):
                check(lines(requested[:1]) + failure + "\n" + lines(requested[1:]), requested)
        for wrong in (requested[:-1], requested + ["off"], ["authorization"] * 3,
                      ["off", "authorization", "authorization"]):
            with self.assertRaises(SystemExit):
                check(lines(wrong), requested)


if __name__ == "__main__":
    unittest.main()
