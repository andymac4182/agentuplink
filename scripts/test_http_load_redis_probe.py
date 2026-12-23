"""Unit contracts for the local Redis diagnostic probe."""

from pathlib import Path
from contextlib import nullcontext
import sys
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import http_load_redis_probe as probe  # noqa: E402


def synthetic_probe(begin, end, pings, timers):
    value = probe.RedisProbe(None)
    value._closed = True
    value._begin_ns = begin
    value._started_ns = end  # Loose bound unless the test supplies an earlier marker.
    value._end_ns = end
    value._error = None
    value._pings = list(pings)
    value._timers = list(timers)
    return value


class RedisProbeTests(unittest.TestCase):
    def test_boundaries_use_a_synthetic_monotonic_clock(self):
        ticks = iter((123_000_000, 123_500_000, 456_000_000))
        value = probe.RedisProbe(None, clock=ticks.__next__)
        with patch.object(value, "_require_entered"):
            value.begin()
            value.started()
            value.end()
        self.assertEqual((value._begin_ns, value._started_ns, value._end_ns),
                         (123_000_000, 123_500_000, 456_000_000))

    def test_start_marker_excludes_teardown_but_requires_consistent_clocks(self):
        for workers in (1, 4):
            value = synthetic_probe(0, 5_100_000_000,
                                    [(200_000_000, 4_200_000_000, 4000)],
                                    [(200_000_000, 4_200_000_000, 4000)])
            value._started_ns = 750_000
            result = value.summary(4000, 4, workers)
            self.assertEqual(result["startUncertaintyMs"], 0.75)
            self.assertEqual([x["pingMs"] for x in result["intervals"]], [4000] * 4)
            for marker, elapsed in ((None, 4000), (51_000_000, 4000), (750_000, 5200)):
                value._started_ns = marker
                with self.assertRaises(probe.RedisProbeError) as error:
                    value.summary(elapsed, 4, workers)
                self.assertEqual(probe.failure_reason(error.exception), "alignment")

    def test_unanswered_ping_retains_full_seconds_and_marks_only_clipped_peaks(self):
        value = synthetic_probe(0, 4_112_345_678,
                                [(5_000_000, 12_000_000, 7)],
                                [(i, i, 0) for i in range(100, 4_000_000_000, 1_000_000_000)])
        value._started_ns = 10_000
        value._pending_ping_ns = 1_500_000_000
        result = value.summary(4100, 5, 1)
        a, *clipped = result["intervals"]
        self.assertEqual(result["pingCount"], 2)
        self.assertEqual(a, {"second": 0, "pingMs": 7.0, "timerLateMs": 0})
        self.assertEqual([r["pingMs"] for r in clipped], [2612.345] * 3)
        self.assertTrue(all(r["pingLowerBound"] for r in clipped))
        value._pending_ping_ns = 5_000_000
        value._pings = []
        self.assertEqual(value.summary(4100, 5, 1)["pingCount"], 1)
        value._pending_ping_ns = 2_250_000_000
        with self.assertRaises(probe.RedisProbeError) as error:
            value.summary(4100, 5, 1)
        self.assertEqual(probe.failure_reason(error.exception), "coverage")

    def test_diagnostic_timeout_is_specific_and_redacted(self):
        tls, reader = Mock(), Mock()
        reader.readline.side_effect = TimeoutError("private peer")
        with probe.RedisProbe(nullcontext((tls, reader))) as value:
            value.begin()
            value.started()
            self.assertTrue(value._stop_event.wait(1))
            value.end()
        tls.settimeout.assert_called_once_with(probe.PING_TIMEOUT_SECONDS)
        self.assertLess(probe.PING_TIMEOUT_SECONDS, probe.JOIN_TIMEOUT_SECONDS)
        with self.assertRaises(probe.RedisProbeError) as error:
            value.summary(1000, 1, 1)
        self.assertEqual(probe.failure_reason(error.exception), "ping_timeout")
        self.assertNotIn("private", str(error.exception))
        self.assertEqual(probe.failure_reason(probe.RedisProbeError("message", "private")), "collector")

    def test_drain_does_not_charge_an_incomplete_sample_to_the_last_second(self):
        for reply in (probe.PONG, TimeoutError("late")):
            tls, reader = Mock(), Mock()
            value = probe.RedisProbe(nullcontext((tls, reader)), clock=iter((10, 30)).__next__)
            value._begin_event.set()

            def finish_after_end(_):
                value._end_ns = 20
                value._stop_event.set()
                if isinstance(reply, TimeoutError):
                    raise reply
                return reply

            reader.readline.side_effect = finish_after_end
            value._ping_loop()
            reader.readline.assert_called_once_with(16)
            self.assertEqual(value._pings, [])
            self.assertEqual(value._pending_ping_ns, 10)
            self.assertIsNone(value._error)

        def ticks():
            yield 0
            yield probe.TIMER_INTERVAL_NS
            value._end_ns = probe.TIMER_INTERVAL_NS
            value._stop_event.set()
            yield 2 * probe.TIMER_INTERVAL_NS

        value = probe.RedisProbe(None, clock=ticks().__next__)
        value._begin_event.set()
        value._timer_loop()
        self.assertEqual(value._timers, [])
        self.assertIsNone(value._error)

    def test_conservative_overlap_includes_buckets_for_every_possible_start(self):
        buckets = list(probe._sample_seconds(1_090_000_000, 1_160_000_000,
                                             100_000_000, 150_000_000, 3))
        self.assertEqual(buckets, [0, 1])

    def test_summary_returns_only_full_second_maxima(self):
        value = synthetic_probe(
            0, 3_000_000_000,
            [(100_000_000, 110_000_000, 7.125),
             (1_100_000_000, 1_110_000_000, 21.25),
             (2_100_000_000, 2_110_000_000, 3.5)],
            [(200_000_000, 200_000_000, 1.25),
             (1_200_000_000, 1_200_000_000, 9.5),
             (2_200_000_000, 2_200_000_000, 0.25)],
        )
        result = value.summary(3000, 3, 1)
        self.assertEqual(set(result), {"startUncertaintyMs", "pingCount", "timerCount", "intervals"})
        self.assertEqual((result["startUncertaintyMs"], result["pingCount"], result["timerCount"]),
                         (0.0, 3, 3))
        self.assertEqual(result["intervals"], [
            {"second": 0, "pingMs": 7.125, "timerLateMs": 1.25},
            {"second": 1, "pingMs": 21.25, "timerLateMs": 9.5},
            {"second": 2, "pingMs": 3.5, "timerLateMs": 0.25},
        ])

    def test_summary_uses_the_start_bracket_and_reports_float_uncertainty(self):
        value = synthetic_probe(
            0, 3_150_000_000,
            [(100_000_000, 110_000_000, 2.0),
             (1_090_000_000, 1_160_000_000, 31.0),
             (2_100_000_000, 2_110_000_000, 4.0)],
            [(200_000_000, 200_000_000, 1.0),
             (1_100_000_000, 1_120_000_000, 8.0),
             (2_200_000_000, 2_200_000_000, 2.0)],
        )
        result = value.summary(3000, 3, 2)
        self.assertEqual(result["startUncertaintyMs"], 50.0)
        self.assertEqual(result["intervals"][0]["pingMs"], 31.0)
        self.assertEqual(result["intervals"][1]["pingMs"], 31.0)
        self.assertEqual(result["intervals"][0]["timerLateMs"], 8.0)
        self.assertEqual(result["intervals"][1]["timerLateMs"], 8.0)

    def test_summary_rejects_missing_coverage_no_full_seconds_and_large_uncertainty(self):
        complete = synthetic_probe(0, 2_000_000_000,
                                   [(100_000_000, 110_000_000, 1.0),
                                    (1_100_000_000, 1_110_000_000, 1.0)],
                                   [(200_000_000, 200_000_000, 0.0),
                                    (1_200_000_000, 1_200_000_000, 0.0)])
        with self.assertRaises(probe.RedisProbeError):
            complete.summary(0, 1, 1)
        incomplete = synthetic_probe(0, 2_000_000_000,
                                     [(100_000_000, 110_000_000, 1.0)],
                                     [(200_000_000, 200_000_000, 0.0)])
        with self.assertRaises(probe.RedisProbeError):
            incomplete.summary(2000, 2, 1)
        uncertain = synthetic_probe(0, 3_151_000_000,
                                    [(100_000_000, 110_000_000, 1.0),
                                     (1_100_000_000, 1_110_000_000, 1.0),
                                     (2_100_000_000, 2_110_000_000, 1.0)],
                                    [(200_000_000, 200_000_000, 0.0),
                                     (1_200_000_000, 1_200_000_000, 0.0),
                                     (2_200_000_000, 2_200_000_000, 0.0)])
        with self.assertRaises(probe.RedisProbeError):
            uncertain.summary(3000, 3, 2)

    def test_no_ping_outside_measurement_and_bounded_cleanup_on_abort(self):
        tls = Mock()
        value = probe.RedisProbe(nullcontext((tls, Mock())))
        with self.assertRaisesRegex(RuntimeError, "warm-up"):
            with value:
                raise RuntimeError("warm-up")
        tls.sendall.assert_not_called()
        self.assertFalse(any(thread.is_alive() for thread in value._threads))
        with self.assertRaisesRegex(probe.RedisProbeError, "incomplete"):
            value.summary(1000, 1, 1)

    def test_setup_and_ping_failures_are_redacted(self):
        connection = nullcontext()
        with patch.object(type(connection), "__enter__", side_effect=OSError("private path")):
            with self.assertRaisesRegex(probe.RedisProbeError, "Could not connect") as error:
                with probe.RedisProbe(connection):
                    self.fail("probe started")
        self.assertNotIn("private", str(error.exception))
        for reply in (b"-ERR private", b"", OSError("private socket")):
            tls, reader = Mock(), Mock()
            reader.readline.side_effect = [reply]
            with probe.RedisProbe(nullcontext((tls, reader))) as value:
                value.begin()
                self.assertTrue(value._stop_event.wait(1))
                value.end()
            tls.sendall.assert_called_once_with(probe.PING)
            reader.readline.assert_called_once_with(16)
            with self.assertRaises(probe.RedisProbeError) as error:
                value.summary(1000, 1, 1)
            self.assertNotIn("private", str(error.exception))

    def test_late_timer_crossing_an_entire_second_and_cap(self):
        value = synthetic_probe(0, 3_000_000_000, [(0, 2_500_000_000, 2500)],
                                [(800_000_000, 2_100_000_000, 1300)])
        result = value.summary(3000, 3, 1)
        self.assertEqual([row["timerLateMs"] for row in result["intervals"]], [1300] * 3)
        with patch.object(probe, "MAX_PINGS", 1):
            tls, reader = Mock(), Mock()
            reader.readline.return_value = probe.PONG
            with probe.RedisProbe(nullcontext((tls, reader))) as value:
                value.begin()
                self.assertTrue(value._stop_event.wait(1))
                value.end()
            with self.assertRaisesRegex(probe.RedisProbeError, "limit"):
                value.summary(1000, 1, 1)


if __name__ == "__main__":
    unittest.main()
