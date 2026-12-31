import unittest
from aws_relay_rates import measure


class RateTest(unittest.TestCase):
    def setUp(self):
        self.calls = dict(start_unix=10, end_unix=70, rate=1250, targets=20000, up=256, down=256,
                          asked=81250, answered=81250, warmup_seconds=5, failures={}, unverified=0,
                          wall_seconds=[dict(unix_second=i, verified=1250, failed=0) for i in range(10,70)],
                          before_window=dict(verified=6200, failed=0), after_window=dict(verified=50, failed=0),
                          milliseconds=dict(p99=73), queue_ms=dict(p99=2), service_ms=dict(p99=72))
        self.samples = [dict(pid=6, scheduled_unix_ms=t, observed_unix_ms=t+1,
                             tunnel_relay_ready=1, tunnel_relay_device_sessions=20000)
                        for t in range(10000,70000,250)]
        self.exits = [dict(unix_ms=t, ready=20000, errors=0, losses=0, ready_losses=0, ended=0)
                      for t in range(9000,71000,1000)]

    def check(self):
        return measure(self.calls, self.samples, self.exits, 10, 1250)

    def test_complete(self):
        result = self.check()
        self.assertTrue(result["sweep_pass"])
        self.assertEqual(result["peak_second_rps"],1250)

    def test_late_work_cannot_cover_a_miss(self):
        self.calls["wall_seconds"][1]["verified"] -= 251
        self.calls["after_window"]["verified"] += 251
        self.assertFalse(self.check()["launch_floor"])

    def test_floor_pass_distinct_from_sustaining_offer(self):
        for row in self.calls["wall_seconds"]:
            row["verified"] -= 20
        self.calls["after_window"]["verified"] += 1200
        self.assertTrue(self.check()["launch_floor"])
        self.assertFalse(self.check()["sweep_pass"])

    def test_duplicate_second(self):
        self.calls["wall_seconds"][1]["unix_second"] = 10
        with self.assertRaises(ValueError):
            self.check()

    def test_unreconciled_drain(self):
        self.calls["after_window"]["verified"] += 1
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_sample(self):
        self.samples.pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_changed_population(self):
        self.exits[2]["losses"] = 1
        self.assertFalse(self.check()["sweep_pass"])

    def test_restart(self):
        self.samples[100]["pid"] += 1
        self.assertFalse(self.check()["sweep_pass"])


if __name__ == "__main__":
    unittest.main()
