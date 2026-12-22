"""Bounded loopback UDP delay fixture for the local transport comparison.

This module deliberately models only the local leg of a synthetic QUIC test.
It does not inspect, decode, or log UDP payloads. Every source endpoint gets
its own connected upstream UDP socket, so two local associations cannot share
a peer or a receive queue.

The fixture uses one selector thread instead of one thread per association.
Datagrams are timestamped when they arrive and are sent after one half of the
requested RTT. Each direction has a bounded byte and datagram budget; an
overflow is counted and the incoming datagram is dropped. The context manager
joins the worker with a fixed deadline and reports worker failures on exit.
"""

from __future__ import annotations

from collections import deque
from contextlib import contextmanager, nullcontext
import errno
import math
import selectors
import socket
import threading
import time
from typing import Deque, Dict, Optional, Tuple


HOST = "127.0.0.1"

# Keep the protocol bound explicit even though IPv4's practical maximum is a
# little lower than this value on most systems.
UDP_MAX_DATAGRAM_BYTES = 65_535

# Per direction, across all live associations. Tests patch these constants to
# make overflow observable without constructing a large burst.
UDP_DELAY_BYTES = 64 * 1024 * 1024
UDP_DELAY_DATAGRAMS = 65_536

# Ask the OS for burst-friendly kernel buffers. Platforms are free to cap or
# reject these options; the bounded user-space queue remains authoritative.
UDP_SOCKET_BUFFER_BYTES = 4 * 1024 * 1024

# The local fixture never has more than six live associations. An inactive
# retained session is reclaimed to permit a rotation to create a fresh one.
UDP_MAX_ASSOCIATIONS = 6
UDP_IDLE_RECLAIM_SECONDS = 30.0

# Bound work per selector turn and shutdown latency.
UDP_MAX_DATAGRAMS_PER_TURN = 256
UDP_MAX_DELIVERIES_PER_TURN = 1024
UDP_POLL_SECONDS = 0.05
UDP_RETRY_SECONDS = 0.001
UDP_WORKER_START_TIMEOUT = 5.0
UDP_WORKER_STOP_TIMEOUT = 5.0

Address = Tuple[str, int]


def _direction_stats() -> dict:
    """Return the stats shape shared with ``scripts/http-load.py``."""

    return {
        "maxPendingChunks": 0,
        "maxPendingBytes": 0,
        "fullEvents": 0,
        "maxLateMs": 0,
        # UDP-specific queue/drop counters. ``maxPendingChunks`` remains for
        # compatibility with the TCP report; here it counts datagrams.
        "droppedDatagrams": 0,
        "droppedBytes": 0,
    }


def tunnel_delay_stats() -> dict:
    """Create a stats dictionary accepted by :func:`delayed_udp_port`."""

    return {
        "connections": 0,
        "socketStartMs": [],
        "toRelay": _direction_stats(),
        "toExit": _direction_stats(),
    }


def _prepare_stats(stats: Optional[dict]) -> None:
    if stats is None:
        return
    defaults = tunnel_delay_stats()
    for key, value in defaults.items():
        if key not in stats:
            stats[key] = _direction_stats() if key in ("toRelay", "toExit") else value
    for direction in ("toRelay", "toExit"):
        if not isinstance(stats.get(direction), dict):
            stats[direction] = _direction_stats()
        for key, value in _direction_stats().items():
            stats[direction].setdefault(key, value)


def _valid_port(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65_535:
        raise ValueError(f"{name} must be an IPv4 loopback UDP port")
    return value


def _valid_rtt(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("rtt_ms must be a finite non-negative number")
    result = float(value)
    if not math.isfinite(result) or result < 0:
        raise ValueError("rtt_ms must be a finite non-negative number")
    return result


def _valid_maximum(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("maximum must be a positive integer")
    return min(value, UDP_MAX_ASSOCIATIONS)


class _PendingDatagram:
    __slots__ = ("due", "ready", "data")

    def __init__(self, due: float, data: bytes) -> None:
        # Preserve the original target when a nonblocking write retries.
        self.due = self.ready = due
        self.data = data


class _Association:
    __slots__ = ("client", "upstream", "last_activity", "to_relay", "to_exit")

    def __init__(self, client: Address, upstream: socket.socket, last_activity: float) -> None:
        self.client = client
        self.upstream = upstream
        self.last_activity = last_activity
        self.to_relay: Deque[_PendingDatagram] = deque()
        self.to_exit: Deque[_PendingDatagram] = deque()


class _UdpDelayLoop:
    """Selector-owned state for one delayed UDP listener."""

    def __init__(
        self,
        listener: socket.socket,
        wake_reader: socket.socket,
        wake_writer: socket.socket,
        destination: int,
        one_way: float,
        maximum: int,
        stats: Optional[dict],
        stop: threading.Event,
        started: threading.Event,
        errors: list[BaseException],
    ) -> None:
        self.listener = listener
        self.wake_reader = wake_reader
        self.wake_writer = wake_writer
        self.destination = destination
        self.one_way = one_way
        self.maximum = maximum
        self.stats = stats
        self.stop = stop
        self.started = started
        self.errors = errors
        self.selector = selectors.DefaultSelector()
        self.associations: Dict[Address, _Association] = {}
        self.pending_bytes = {"toRelay": 0, "toExit": 0}
        self.pending_datagrams = {"toRelay": 0, "toExit": 0}
        self.first_ns: Optional[int] = None

    def run(self) -> None:
        try:
            self.selector.register(self.listener, selectors.EVENT_READ, ("listener", None))
            self.selector.register(self.wake_reader, selectors.EVENT_READ, ("wake", None))
            self.started.set()
            while not self.stop.is_set():
                now = time.monotonic()
                self._reclaim_idle(now)
                self._deliver_due(now)
                timeout = self._next_timeout(now)
                for key, mask in self.selector.select(timeout):
                    kind, association = key.data
                    if kind == "wake":
                        self._drain_wake()
                    elif kind == "listener":
                        if mask & selectors.EVENT_READ:
                            self._drain_listener()
                    elif kind == "upstream":
                        if mask & selectors.EVENT_READ:
                            self._drain_upstream(association)
        except BaseException as error:  # surfaced by the context manager
            self.errors.append(error)
            self.started.set()
        finally:
            for association in list(self.associations.values()):
                self._close_association(association, count_drops=False)
            self.associations.clear()
            try:
                self.selector.close()
            finally:
                self.listener.close()
                self.wake_reader.close()
                self.wake_writer.close()

    def _direction(self, name: str) -> dict:
        if self.stats is None:
            return {}
        return self.stats[name]

    def _record_drop(self, direction: str, length: int, *, full: bool) -> None:
        if self.stats is None:
            return
        direction_stats = self._direction(direction)
        direction_stats["droppedDatagrams"] += 1
        direction_stats["droppedBytes"] += length
        if full:
            direction_stats["fullEvents"] += 1

    def _record_start(self, now_ns: int) -> None:
        if self.stats is None:
            return
        if self.first_ns is None:
            self.first_ns = now_ns
        self.stats["connections"] += 1
        starts = self.stats["socketStartMs"]
        if len(starts) < 6:
            starts.append(round((now_ns - self.first_ns) / 1_000_000, 3))

    def _record_queue(self, direction: str) -> None:
        if self.stats is None:
            return
        direction_stats = self._direction(direction)
        depth = self.pending_datagrams[direction]
        direction_stats["maxPendingChunks"] = max(direction_stats["maxPendingChunks"], depth)
        direction_stats["maxPendingBytes"] = max(direction_stats["maxPendingBytes"], self.pending_bytes[direction])

    def _record_late(self, direction: str, due: float, now: float) -> None:
        if self.stats is None:
            return
        late_ms = max(0.0, (now - due) * 1000)
        direction_stats = self._direction(direction)
        direction_stats["maxLateMs"] = max(direction_stats["maxLateMs"], round(late_ms, 3))

    def _enqueue(self, association: _Association, direction: str, data: bytes, now: float) -> bool:
        length = len(data)
        if length > UDP_MAX_DATAGRAM_BYTES:
            self._record_drop(direction, length, full=False)
            return False
        if (
            self.pending_datagrams[direction] >= UDP_DELAY_DATAGRAMS
            or self.pending_bytes[direction] + length > UDP_DELAY_BYTES
        ):
            self._record_drop(direction, length, full=True)
            return False
        queue = association.to_relay if direction == "toRelay" else association.to_exit
        queue.append(_PendingDatagram(now + self.one_way, data))
        self.pending_datagrams[direction] += 1
        self.pending_bytes[direction] += length
        self._record_queue(direction)
        return True

    def _new_association(self, client: Address, now: float) -> Optional[_Association]:
        if len(self.associations) >= self.maximum:
            self._reclaim_idle(now)
        if len(self.associations) >= self.maximum:
            return None
        upstream: Optional[socket.socket] = None
        try:
            upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            upstream.setblocking(False)
            _raise_socket_buffers(upstream)
            # Explicitly bind the upstream source to IPv4 loopback before
            # connecting it to the local relay destination.
            upstream.bind((HOST, 0))
            upstream.connect((HOST, self.destination))
            association = _Association(client, upstream, now)
            self.selector.register(upstream, selectors.EVENT_READ, ("upstream", association))
        except BaseException:
            if upstream is not None:
                upstream.close()
            raise
        self.associations[client] = association
        self._record_start(time.monotonic_ns())
        return association

    def _close_association(self, association: _Association, *, count_drops: bool) -> None:
        current = self.associations.get(association.client)
        if current is association:
            self.associations.pop(association.client, None)
        try:
            self.selector.unregister(association.upstream)
        except (KeyError, ValueError, OSError):
            pass
        for direction, queue in (("toRelay", association.to_relay), ("toExit", association.to_exit)):
            while queue:
                item = queue.popleft()
                self.pending_datagrams[direction] -= 1
                self.pending_bytes[direction] -= len(item.data)
                if count_drops:
                    self._record_drop(direction, len(item.data), full=False)
        association.upstream.close()

    def _reclaim_idle(self, now: float) -> None:
        if UDP_IDLE_RECLAIM_SECONDS < 0:
            return
        for association in list(self.associations.values()):
            if now - association.last_activity >= UDP_IDLE_RECLAIM_SECONDS:
                self._close_association(association, count_drops=True)

    def _drain_wake(self) -> None:
        while True:
            try:
                if not self.wake_reader.recv(64):
                    return
            except BlockingIOError:
                return

    def _drain_listener(self) -> None:
        for _ in range(UDP_MAX_DATAGRAMS_PER_TURN):
            try:
                data, client = self.listener.recvfrom(UDP_MAX_DATAGRAM_BYTES)
            except BlockingIOError:
                return
            if client[0] != HOST:
                self._record_drop("toRelay", len(data), full=False)
                continue
            now = time.monotonic()
            association = self.associations.get(client)
            if association is None:
                try:
                    association = self._new_association(client, now)
                except OSError:
                    # A local relay may have gone away between datagrams. It
                    # is a fixture-level drop, not a worker failure.
                    self._record_drop("toRelay", len(data), full=False)
                    continue
            if association is None:
                self._record_drop("toRelay", len(data), full=True)
                continue
            association.last_activity = now
            self._enqueue(association, "toRelay", data, now)

    def _drain_upstream(self, association: _Association) -> None:
        if self.associations.get(association.client) is not association:
            return
        for _ in range(UDP_MAX_DATAGRAMS_PER_TURN):
            try:
                data = association.upstream.recv(UDP_MAX_DATAGRAM_BYTES)
            except BlockingIOError:
                return
            except OSError:
                # A per-association receive failure must not take down other
                # local associations.
                self._close_association(association, count_drops=True)
                return
            now = time.monotonic()
            association.last_activity = now
            self._enqueue(association, "toExit", data, now)

    def _deliver_due(self, now: float) -> None:
        delivered = 0
        for association in list(self.associations.values()):
            for direction, queue in (("toRelay", association.to_relay), ("toExit", association.to_exit)):
                while queue and queue[0].ready <= now and delivered < UDP_MAX_DELIVERIES_PER_TURN:
                    item = queue[0]
                    try:
                        if direction == "toRelay":
                            sent = association.upstream.send(item.data)
                        else:
                            sent = self.listener.sendto(item.data, association.client)
                    except BlockingIOError:
                        item.ready = time.monotonic() + UDP_RETRY_SECONDS
                        break
                    except OSError as error:
                        if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.ENOBUFS):
                            item.ready = time.monotonic() + UDP_RETRY_SECONDS
                            break
                        self._close_association(association, count_drops=True)
                        break
                    if sent != len(item.data):
                        self._close_association(association, count_drops=True)
                        break
                    queue.popleft()
                    self.pending_datagrams[direction] -= 1
                    self.pending_bytes[direction] -= len(item.data)
                    self._record_late(direction, item.due, time.monotonic())
                    delivered += 1
                if delivered >= UDP_MAX_DELIVERIES_PER_TURN:
                    return

    def _next_timeout(self, now: float) -> float:
        earliest: Optional[float] = None
        for association in self.associations.values():
            for queue in (association.to_relay, association.to_exit):
                if queue and (earliest is None or queue[0].ready < earliest):
                    earliest = queue[0].ready
        if earliest is None:
            return UDP_POLL_SECONDS
        return min(UDP_POLL_SECONDS, max(0.0, earliest - now))


def _notify(wake_writer: socket.socket) -> None:
    try:
        wake_writer.send(b"x")
    except (BlockingIOError, OSError):
        pass


def _raise_socket_buffers(sock: socket.socket) -> None:
    """Request larger local buffers where the platform supports them."""

    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        for size in (UDP_SOCKET_BUFFER_BYTES, 1024 * 1024, 256 * 1024):
            try:
                if sock.getsockopt(socket.SOL_SOCKET, option) < size:
                    sock.setsockopt(socket.SOL_SOCKET, option, size)
                break
            except OSError:
                continue


@contextmanager
def delayed_udp_port(destination, rtt_ms, maximum, *, tunnel_stats=None):
    """Expose a delayed IPv4 loopback UDP port forwarding to ``destination``.

    ``destination`` is an explicit local relay UDP port. The fixture always
    connects to ``127.0.0.1`` and never accepts a hostname or arbitrary
    address. The yielded value is the proxy's loopback UDP port.

    Delay is split evenly in both directions. Datagrams from one client source
    endpoint use one connected upstream socket and FIFO queue. Up to six
    associations are live regardless of a larger ``maximum`` argument; idle
    associations are reclaimed for a rotation. A zero RTT follows
    ``delayed_port`` and returns the explicit destination without a proxy.
    """

    relay_port = _valid_port(destination, "destination")
    rtt = _valid_rtt(rtt_ms)
    association_limit = _valid_maximum(maximum)
    if rtt == 0:
        with nullcontext(relay_port) as port:
            yield port
        return

    _prepare_stats(tunnel_stats)
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        wake_reader, wake_writer = socket.socketpair()
    except BaseException:
        listener.close()
        raise
    stop = threading.Event()
    started = threading.Event()
    errors: list[BaseException] = []
    loop = _UdpDelayLoop(
        listener,
        wake_reader,
        wake_writer,
        relay_port,
        rtt / 2000.0,
        association_limit,
        tunnel_stats,
        stop,
        started,
        errors,
    )
    worker: Optional[threading.Thread] = None
    joined = False

    def stop_worker() -> None:
        nonlocal joined
        stop.set()
        _notify(wake_writer)
        if worker is not None and not joined:
            worker.join(UDP_WORKER_STOP_TIMEOUT)
            joined = True

    try:
        _raise_socket_buffers(listener)
        listener.bind((HOST, 0))
        listener.setblocking(False)
        wake_reader.setblocking(False)
        wake_writer.setblocking(False)
        port = listener.getsockname()[1]
        worker = threading.Thread(target=loop.run, name="http-load-udp-delay", daemon=True)
        worker.start()
        if not started.wait(UDP_WORKER_START_TIMEOUT):
            stop_worker()
            raise RuntimeError("UDP delay worker did not start")
        if errors:
            raise RuntimeError("UDP delay worker failed during startup") from errors[0]
        try:
            yield port
        except BaseException:
            stop_worker()
            raise
        else:
            stop_worker()
            if worker.is_alive():
                raise RuntimeError("UDP delay worker did not stop within 5 seconds")
            if errors:
                raise RuntimeError("UDP delay worker failed") from errors[0]
    finally:
        if worker is not None and worker.is_alive() and not joined:
            # Startup failures still get one bounded join. The worker is
            # daemonized so a pathological selector implementation cannot hold
            # process shutdown indefinitely.
            stop_worker()
        if worker is None or not started.is_set():
            listener.close()
            wake_reader.close()
            wake_writer.close()


__all__ = [
    "HOST",
    "UDP_DELAY_BYTES",
    "UDP_DELAY_DATAGRAMS",
    "UDP_IDLE_RECLAIM_SECONDS",
    "UDP_MAX_ASSOCIATIONS",
    "UDP_MAX_DATAGRAM_BYTES",
    "delayed_udp_port",
    "tunnel_delay_stats",
]
