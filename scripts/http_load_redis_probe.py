"""Bounded local Redis and scheduler observations for timed HTTP stages."""

from __future__ import annotations

import math
from threading import Event, Thread
import time


PING = b"*1\r\n$4\r\nPING\r\n"
PONG = b"+PONG\r\n"
PING_INTERVAL_NS = 50_000_000
TIMER_INTERVAL_NS = 25_000_000
SECOND_NS = 1_000_000_000
ROUNDING_NS = 1_000_000
MAX_PINGS = 16_000
MAX_TIMERS = 32_000
# The diagnostic needs to observe stalls that already exceed a request's
# authorization deadline. Only the probe's connected TLS socket uses this.
PING_TIMEOUT_SECONDS = 8
JOIN_TIMEOUT_SECONDS = PING_TIMEOUT_SECONDS + 0.5


class RedisProbeError(RuntimeError):
    """A safe, fixed diagnostic failure without process or credential details."""

    def __init__(self, message, reason="collector"):
        super().__init__(message)
        self.reason = reason


def failure_reason(error):
    if isinstance(error, RedisProbeError) and error.reason in (
            "ping_timeout", "ping_response", "timer", "alignment", "coverage"):
        return error.reason
    return "collector"


def _ceil_div(numerator, denominator):
    return -((-numerator) // denominator)


def _sample_seconds(start_ns, end_ns, bracket_start_ns, bracket_end_ns, count):
    """Return all buckets a sample may overlap for any bracketed start."""
    if end_ns < start_ns or count <= 0:
        return range(0)
    first = _ceil_div(start_ns - bracket_end_ns - SECOND_NS, SECOND_NS)
    last = (end_ns - bracket_start_ns) // SECOND_NS
    first = max(0, first)
    last = min(count - 1, last)
    return range(first, last + 1) if first <= last else range(0)


class RedisProbe:
    """Collect only while the caller is measuring. The PING thread owns its socket."""

    def __init__(self, connection, *, clock=None):
        self._connection = connection
        self._clock = clock or time.monotonic_ns
        self._ready = Event()
        self._begin_event = Event()
        self._stop_event = Event()
        self._threads = []
        self._closed = False
        self._begin_ns = None
        self._started_ns = None
        self._end_ns = None
        self._error = None
        self._pings = []
        self._pending_ping_ns = None
        self._timers = []

    def __enter__(self):
        if self._threads or self._closed:
            raise RedisProbeError("Redis probe was entered twice.")
        try:
            for name, target in (("ping", self._ping_loop), ("timer", self._timer_loop)):
                thread = Thread(target=target, name="redis-probe-" + name, daemon=True)
                thread.start()
                self._threads.append(thread)
            if not self._ready.wait(5) or self._error:
                raise RedisProbeError("Could not connect to fixture Redis for diagnostics.")
        except BaseException:
            self._finish()
            raise
        return self

    def __exit__(self, *_):
        self._finish()

    def _finish(self):
        self._stop_event.set()
        self._begin_event.set()  # Unblock both workers on warm-up or setup failure.
        for thread in self._threads:
            thread.join(JOIN_TIMEOUT_SECONDS)
            if thread.is_alive():
                self._set_error("Redis diagnostic cleanup timed out.")
        self._closed = True

    def begin(self):
        self._require_entered()
        if self._begin_ns is not None or self._end_ns is not None:
            self._set_error("Redis diagnostic start was signaled twice.")
            return
        self._begin_ns = self._now()
        self._begin_event.set()

    def started(self):
        """The caller has just read its start clock, before sending any work."""
        self._require_entered()
        if self._begin_ns is None or self._started_ns is not None or self._end_ns is not None:
            self._set_error("Redis diagnostic start marker was out of order.", "alignment")
            return
        self._started_ns = self._now()

    def end(self):
        self._require_entered()
        if self._end_ns is not None or self._begin_ns is None:
            self._set_error("Redis diagnostic end was out of order.")
            return
        self._end_ns = self._now()
        self._stop_event.set()

    def summary(self, elapsed_ms, planned_seconds, generator_workers):
        """Return only bounded full-second diagnostics after the context closes."""
        if not self._closed:
            raise RedisProbeError("Redis diagnostics must be summarized after cleanup.")
        if self._error is not None:
            raise self._error
        if self._begin_ns is None or self._started_ns is None or self._end_ns is None:
            raise RedisProbeError("Redis diagnostic boundaries are incomplete.", "alignment")
        if (type(planned_seconds) is not int or planned_seconds <= 0 or
                type(generator_workers) is not int or not 1 <= generator_workers <= 8 or
                type(elapsed_ms) not in (int, float) or isinstance(elapsed_ms, bool) or
                not math.isfinite(elapsed_ms) or elapsed_ms <= 0):
            raise RedisProbeError("Redis diagnostic timing parameters are invalid.")
        planned_seconds = min(planned_seconds, 600)
        full_seconds = min(planned_seconds, int(elapsed_ms / 1000))
        if full_seconds <= 0:
            raise RedisProbeError("Redis diagnostics contain no full seconds.", "coverage")
        # The caller reads its clock between the B acknowledgement and S.
        # Parallel callers arm the shared start 100 ms ahead. A late E
        # (e.g. a draining worker) cannot widen this bracket.
        delay = 100_000_000 if generator_workers > 1 else 0
        lower = self._begin_ns + delay
        upper = min(self._started_ns + delay, self._end_ns - round(elapsed_ms * 1_000_000))
        if lower > upper:
            if lower - upper <= ROUNDING_NS:
                upper = lower
            else:
                raise RedisProbeError("Redis diagnostic start boundaries do not overlap.", "alignment")
        uncertainty = upper - lower
        if uncertainty > 50 * 1_000_000:
            raise RedisProbeError("Redis diagnostic start uncertainty is too large.", "alignment")

        intervals = [{"second": second, "pingMs": 0.0, "timerLateMs": 0.0}
                     for second in range(full_seconds)]
        ping_seen = [False] * full_seconds
        timer_seen = [False] * full_seconds
        for start_ns, end_ns, duration_ms in self._pings:
            for second in _sample_seconds(start_ns, end_ns, lower, upper, full_seconds):
                intervals[second]["pingMs"] = max(intervals[second]["pingMs"], duration_ms)
                ping_seen[second] = True
        pending = self._pending_ping_ns
        # A stopped caller may finish during an outage. Mark a lower bound
        # instead of losing the preceding seconds or inventing a PONG.
        if pending is not None and pending < self._end_ns:
            waited_ms = (self._end_ns - pending) // 1000 / 1000
            for second in _sample_seconds(pending, self._end_ns, lower, upper, full_seconds):
                if not ping_seen[second] or waited_ms >= intervals[second]["pingMs"]:
                    intervals[second].update(pingMs=waited_ms, pingLowerBound=True)
                ping_seen[second] = True
        for scheduled_ns, observed_ns, late_ms in self._timers:
            for second in _sample_seconds(scheduled_ns, observed_ns, lower, upper, full_seconds):
                intervals[second]["timerLateMs"] = max(intervals[second]["timerLateMs"], late_ms)
                timer_seen[second] = True
        if not all(ping_seen) or not all(timer_seen):
            raise RedisProbeError("Redis diagnostics do not cover every full second.", "coverage")
        for interval in intervals:
            interval["pingMs"] = round(interval["pingMs"], 3)
            interval["timerLateMs"] = round(interval["timerLateMs"], 3)
        return {"startUncertaintyMs": round(uncertainty / 1_000_000, 3),
                "pingCount": len(self._pings) + int(pending is not None), "timerCount": len(self._timers),
                "intervals": intervals}

    def _require_entered(self):
        if not self._threads or self._closed:
            raise RedisProbeError("Redis diagnostics are not active.")

    def _now(self):
        try:
            value = self._clock()
        except Exception:
            self._set_error("Redis diagnostic clock failed.")
            raise RedisProbeError("Redis diagnostic clock failed.") from None
        if type(value) is not int or value < 0:
            self._set_error("Redis diagnostic clock failed.")
            raise RedisProbeError("Redis diagnostic clock failed.")
        return value

    def _ping_loop(self):
        try:
            with self._connection as (tls, reader):
                tls.settimeout(PING_TIMEOUT_SECONDS)
                self._ready.set()
                self._begin_event.wait()
                while not self._stop_event.is_set():
                    started = self._now()
                    if self._stop_event.is_set():
                        return
                    self._pending_ping_ns = started
                    tls.sendall(PING)
                    response = reader.readline(16)
                    finished = self._now()
                    # Retain only the wait up to the end signal if this PING
                    # spans teardown. A late reply cannot inflate that wait.
                    if self._end_ns is not None and finished > self._end_ns:
                        return
                    self._pending_ping_ns = None
                    if response != PONG or finished < started:
                        self._set_error("Invalid Redis diagnostic PING response or duration.", "ping_response")
                        return
                    self._pings.append((started, finished, (finished - started) / 1_000_000))
                    if len(self._pings) >= MAX_PINGS:
                        self._set_error("Redis diagnostic PING limit reached.")
                        return
                    if self._stop_event.wait(PING_INTERVAL_NS / SECOND_NS):
                        return
        except TimeoutError:
            if self._end_ns is None:
                self._set_error("Redis diagnostic PING timed out.", "ping_timeout")
            self._ready.set()
        except Exception:
            self._set_error("Redis diagnostic PING failed.")
            self._ready.set()  # Wake a caller still waiting for TLS.

    def _timer_loop(self):
        self._begin_event.wait()
        try:
            scheduled = self._now() + TIMER_INTERVAL_NS
            while not self._stop_event.is_set():
                now = self._now()
                remaining = scheduled - now
                if remaining > 0 and self._stop_event.wait(remaining / 1_000_000_000):
                    return
                observed = self._now()
                if self._end_ns is not None and observed > self._end_ns:
                    return
                late = max(0, observed - scheduled) / 1_000_000
                self._timers.append((scheduled, observed, late))
                if len(self._timers) >= MAX_TIMERS:
                    self._set_error("Redis diagnostic timer limit reached.")
                    return
                scheduled += TIMER_INTERVAL_NS
                if scheduled <= observed:
                    scheduled = observed + TIMER_INTERVAL_NS
        except Exception:
            self._set_error("Redis diagnostic timer failed.", "timer")

    def _set_error(self, message, reason="collector"):
        if self._error is None:
            self._error = RedisProbeError(message, reason)
        self._stop_event.set()
