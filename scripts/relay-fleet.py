#!/usr/bin/env python3
"""Hold a whole relay's worth of exits on this computer and measure the relay.

Runs the real `tunnel-relay serve` against a disposable Redis with TLS, and
exits over WebSocket, MASQUE over HTTP/2, MASQUE over HTTP/3 and T3 Connect.
Use Python 3.11 or later. Build first:

  cargo build --release --locked -p tunnel-relay
  cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet

T3's connectors look up the fleet's names, so the computer has to know them:

  echo '127.0.0.1 home.fleet.test relay.fleet.test' >> /etc/hosts

To count what Redis saves, and to give the disk a speed:

  cc -shared -fPIC -O2 -o /tmp/count-saves.so scripts/count-saves.c
  scripts/relay-fleet.py --saves /tmp/count-saves.so --save-ms 3 ...

Each step prints one line of JSON. docs/relay-capacity.md says what they mean.
"""

import argparse
import asyncio
import contextlib
import datetime
from decimal import Decimal, InvalidOperation
import http.client
import json
import math
import os
from pathlib import Path
import re
import resource
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
KINDS = ("ws", "h2", "h3", "t3")
SECOND_NS = 1_000_000_000
POLL_NS = SECOND_NS // 4
# Four 500 ms generator periods, including startup and observation lag.
IDLE_GRACE_NS = 2 * SECOND_NS
TICK = os.sysconf("SC_CLK_TCK")
TRANSPORT_TIMEOUT = 10
CLEANUP_TIMEOUT = 5
SWITCH_RATE = 500
SWITCH_POLL = 0.005
# glibc's own threshold grows, and then the large and mostly unused receive
# buffer of each HTTP/3 exit would be filled with zeros. One exit alone would
# not notice, and the relay has one such buffer for all.
EXITS_ENVIRONMENT = {**os.environ, "MALLOC_MMAP_THRESHOLD_": "131072", "MALLOC_ARENA_MAX": "2"}


def answer_limit(value):
    try:
        seconds = Decimal(value)
    except InvalidOperation:
        raise argparse.ArgumentTypeError("expected seconds") from None
    if not seconds.is_finite() or seconds <= 0:
        raise argparse.ArgumentTypeError("expected positive finite seconds")
    return seconds


def beside_problem(options, held=None):
    if not options.beside:
        return None
    if options.beside < 0 or not options.calls.strip(","):
        return "--beside needs a positive rate and --calls"
    if options.callers < 1 or options.call_seconds < 1 or options.few < 1:
        return "--beside needs positive --callers, --call-seconds and --few"
    if any(not re.fullmatch(r"0*[1-9][0-9]*x[0-9]+/[0-9]+", offer)
           for offer in filter(None, options.calls.split(","))):
        return "--beside needs a positive primary rate in each --calls offer"
    if not any((held[kind] if held is not None else getattr(options, kind)) > 0
               for kind in KINDS if kind != "t3"):
        return "--beside needs private exits at every step (--ws, --h2 or --h3), a T3-only fleet has none"
    return None


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for kind in KINDS:
        parser.add_argument(f"--{kind}", type=int, default=0, help=f"exits over {kind}")
    parser.add_argument("--steps", default="1", help="fractions of the fleet to measure at, like 0.25,0.5,1")
    parser.add_argument("--rate", type=int, default=100, help="exits started per second, all kinds together")
    parser.add_argument("--per-process", type=int, default=2500, help="exits in one process")
    parser.add_argument("--idle", type=int, default=20, help="seconds to measure without calls")
    parser.add_argument("--strict-idle", action="store_true",
                        help="require live private exits and relay metrics around both idle RSS readings")
    parser.add_argument("--calls", default="", help="calls like 1000x256/256 as rate x up/down, comma separated")
    parser.add_argument("--call-seconds", type=int, default=20)
    parser.add_argument("--few", type=int, default=2, help="busy exits of each kind in the second round of calls")
    parser.add_argument("--callers", type=int, default=256)
    parser.add_argument("--beside", type=int, default=0,
                        help="calls per second to private exits from another sign-in of the same user, "
                        "requiring overlapping successful requests with --calls")
    parser.add_argument("--restart", choices=["none", "kill", "stop"], default="none")
    parser.add_argument("--drop", action="store_true",
                        help="end one process with all its exits at once, as when a network goes")
    parser.add_argument("--within", type=answer_limit, metavar="SECONDS",
                        help="require an answer from each exit within this time from the final stop signal")
    parser.add_argument("--crashes", type=int, default=1, help="end the relay this often, before it has all exits back")
    parser.add_argument("--crash-seconds", type=float, default=3, help="how long it serves between two of them")
    parser.add_argument("--hostile", default="", help="ways to attack the relay, one after the other, like "
                        "still,holds,drips,wakes,deaf,churns,keys")
    parser.add_argument("--hostiles", type=int, default=500, help="hostile exits in each attack")
    parser.add_argument("--hostile-every", type=int, default=10, help="milliseconds between two acts of one of them")
    parser.add_argument("--restart-seconds", type=int, default=600)
    parser.add_argument("--faults", default="", help="after the calls, one after another, like "
                        "redis-pause:2,redis-flap:60,redis-restart,redis-full:3,redis-cut,relay-pause:5,revoke:20,revoke-many:500,"
                        "redis-transport:maintenance, or with --redis-ms, revoke-cut-off:3")
    parser.add_argument("--fault-calls", type=int, default=0,
                        help="calls per second to --few exits of each kind while a fault lasts")
    parser.add_argument("--redis-ms", type=float, default=0,
                        help="put Redis this many milliseconds away, there and back, for the relay alone")
    parser.add_argument("--relay-cores", type=int, default=0, help="let the relay have this many cores only")
    parser.add_argument("--revoke-with", type=Path, help="another release's tunnel-relay to revoke with")
    parser.add_argument("--settings", default="", help="lines for the top of the relay's configuration")
    parser.add_argument("--device-host", default="", help="another name of this computer at which exits reach the relay")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    parser.add_argument("--saves", type=Path, help="scripts/count-saves.c, built: counts Redis's disk saves")
    parser.add_argument("--save-ms", type=float, default=0, help="with --saves: what a save takes at least")
    parser.add_argument("--out", type=Path, help="also write the lines here")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
    options = parser.parse_args()
    if options.crashes < 1 or not math.isfinite(options.crash_seconds) or options.crash_seconds < 0:
        parser.error("--crashes must be positive and --crash-seconds finite and nonnegative")
    if options.within is not None or options.crashes > 1:
        if options.restart == "none" or options.drop:
            parser.error("--within and repeated crashes need --restart kill or stop without --drop")
    if options.within is not None:
        if not 0 < options.within <= options.restart_seconds:
            parser.error("--within must be positive and no larger than --restart-seconds")
    if options.strict_idle:
        if (options.t3 or options.calls or options.beside or options.faults or options.fault_calls
                or options.hostile or options.drop or options.restart != "none"):
            parser.error("--strict-idle measures only idle private exits, without calls, faults or restarts")
        if options.idle < 1 or options.rate < 1:
            parser.error("--strict-idle needs positive --idle and --rate")
    if options.within is not None or options.strict_idle:
        check = "--strict-idle" if options.strict_idle else "--within"
        sizes = [getattr(options, kind) for kind in KINDS]
        if min(sizes) < 0 or not sum(sizes) or options.per_process <= 0:
            parser.error(f"{check} needs a nonempty fleet and positive --per-process")
        try:
            steps = [float(step) for step in options.steps.split(",")]
        except ValueError:
            parser.error("invalid --steps")
        if steps[-1] != 1 or any(not 0 < step <= 1 for step in steps) or steps != sorted(steps):
            parser.error(f"{check} needs increasing --steps ending at the full fleet")
        if options.strict_idle:
            previous = 0
            for step in steps:
                total = sum(round(size * step) for size in sizes)
                if total <= previous:
                    parser.error("--strict-idle needs a larger nonempty fleet at each step")
                previous = total
    if problem := beside_problem(options):
        parser.error(problem)
    return options


def clock_ns():
    """The same clock as the exit processes, independent of wall time."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class RestartMark:
    """One checked response per named exit, after the last relay's death."""

    def __init__(self, held, files, started, ended):
        self.held = held
        self.target = sum(held.values())
        self.files = files
        self.started = started
        self.ended = ended
        self.ready = {}
        self.answers = {}
        self.offsets = dict.fromkeys(files, 0)

    def read(self):
        for path, (kind, start, count) in self.files.items():
            try:
                source = path.open("rb")
            except FileNotFoundError:
                raise SystemExit("missing fleet answer log, check the relay_fleet example version") from None
            with source:
                if os.fstat(source.fileno()).st_size < self.offsets[path]:
                    raise SystemExit("truncated fleet answer log")
                source.seek(self.offsets[path])
                while line := source.readline(256):
                    if not line.endswith(b"\n"):
                        if len(line) == 256:
                            raise SystemExit("oversized fleet answer")
                        break  # An incomplete last line will be read again.
                    try:
                        record = json.loads(line)
                        index, ready, answered = (record[key] for key in ("exit", "ready_ns", "answered_ns"))
                    except (ValueError, TypeError, KeyError):
                        raise SystemExit("invalid fleet answer") from None
                    now = clock_ns()
                    if (type(index) is not int or type(ready) is not int
                            or not start <= index < start + count or not 0 <= index < self.held[kind]
                            or not self.ended < ready <= now):
                        raise SystemExit("wrong exit or stale fleet observation")
                    key = kind, index
                    if answered is None:
                        if key in self.ready:
                            raise SystemExit("duplicate fleet readiness")
                        self.ready[key] = ready - self.started
                    else:
                        if (type(answered) is not int or not ready <= answered <= now
                                or key not in self.ready or ready - self.started < self.ready[key]):
                            raise SystemExit("invalid fleet answer time or missing readiness")
                        if key in self.answers:
                            raise SystemExit("duplicate fleet answer")
                        self.answers[key] = answered - self.started
                    self.offsets[path] = source.tell()

    def times(self, observations):
        values = sorted(observations.values())
        return {share: values[n - 1] / SECOND_NS for share in (50, 90, 99, 100)
                if 0 < (n := (self.target * share + 99) // 100) <= len(values)}

    def passed(self, within):
        # Compare raw elapsed nanoseconds. Never round a late answer down
        # or round a fractional limit up to the next representable tick.
        return (0 < self.target == len(self.answers)
                and Decimal(f"{max(self.answers.values())}e-9") <= Decimal(str(within)))


def usage(pid):
    """What one process holds: seconds of CPU, MiB and open files."""
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    rss_kib = int(status["VmRSS"].split()[0])
    return {
        "cpu": (int(fields[11]) + int(fields[12])) / TICK,
        "rss_kib": rss_kib,
        "mib": rss_kib / 1024,
        "peak_mib": int(status["VmHWM"].split()[0]) / 1024,
        "files": len(os.listdir(f"/proc/{pid}/fd")),
        "threads": int(status["Threads"]),
    }


def waited(pid):
    """Seconds that a process's threads were ready to run and got no core."""
    total = 0
    for thread in Path(f"/proc/{pid}/task").iterdir():
        with contextlib.suppress(OSError):
            total += int((thread / "schedstat").read_text().split()[1])
    return total / 1e9


def busy():
    """Seconds of CPU that the whole computer has used, and those that its host took."""
    user, nice, system, _, _, irq, softirq, steal = map(int, Path("/proc/stat").read_text().split()[1:9])
    return (user + nice + system + irq + softirq) / TICK, steal / TICK


def listens(port):
    with contextlib.suppress(OSError):
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    return False


async def far_away(port, target, seconds):
    """Pass bytes on between the relay and Redis, each after half of `seconds`."""
    loop = asyncio.get_running_loop()

    async def one_way(reader, writer):
        # Written in order: loop.call_later keeps the order of equal delays.
        with contextlib.suppress(OSError):
            while data := await reader.read(1 << 16):
                loop.call_later(seconds / 2, writer.write, data)
        loop.call_later(seconds / 2, writer.close)

    async def accept(reader, writer):
        try:
            far_reader, far_writer = await asyncio.open_connection("127.0.0.1", target)
        except OSError:
            writer.transport.abort()
            return
        for one in (writer, far_writer):
            one.get_extra_info("socket").setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        await asyncio.gather(one_way(reader, far_writer), one_way(far_reader, writer))

    async with await asyncio.start_server(accept, "127.0.0.1", port) as server:
        await server.serve_forever()


class TransportLog:
    """Consume only this relay's records, from before spawn through process exit."""

    def __init__(self, path, mode):
        self.path = path
        self.offset = path.stat().st_size if path.exists() else 0
        self.mode = mode
        self.verified = False

    @staticmethod
    def confirmation(line):
        if b"lane changes so far back to redis-rs" in line:
            raise SystemExit("Redis transport fell back during measurement")
        if b"is not in use on every lane" in line or b"Redis transport unchanged" in line:
            raise SystemExit("Redis transport change failed during measurement")
        if b"Redis transport in use" not in line:
            return None
        match = re.fullmatch(
            rb"tunnel-relay: Redis transport in use: (off|maintenance|authorization) fallbacks=([0-9]+)\n",
            line)
        if not match:
            raise SystemExit("Malformed Redis transport acknowledgement or missing fallback counter")
        if match[2] != b"0":
            raise SystemExit("Redis transport fell back during measurement")
        return match[1].decode()

    def expect(self, requested, relay=None, *, public_address=None, calls=None, until=None):
        """Wait for complete lines in order. Never count a partial or previous acknowledgement."""
        deadline = time.monotonic() + TRANSPORT_TIMEOUT
        if until is not None:
            deadline = min(deadline, until)
        confirmed = 0
        with self.path.open("rb") as log:
            log.seek(self.offset)
            while time.monotonic() < deadline:
                if relay is not None and relay.poll() is not None:
                    raise SystemExit("Relay exited before Redis transport verification")
                if calls is not None and calls.poll() is not None:
                    raise SystemExit("Calls ended before Redis transport confirmation")
                end = os.fstat(log.fileno()).st_size
                if end < self.offset:
                    raise SystemExit("Redis transport log was truncated")
                while self.offset < end and time.monotonic() < deadline:
                    line = log.readline(min(end - self.offset, 1 << 20))
                    if not line.endswith(b"\n"):
                        if self.offset + len(line) < end:
                            raise SystemExit("Incomplete or oversized relay log line")
                        log.seek(self.offset)
                        break
                    self.offset += len(line)
                    if line.startswith(b"tunnel-relay public listening:"):
                        if (public_address is None or confirmed != len(requested)
                                or line != f"tunnel-relay public listening: {public_address}\n".encode()):
                            raise SystemExit("Unexpected public listener during Redis transport verification")
                        public_address = None
                    mode = self.confirmation(line)
                    if mode is not None:
                        if confirmed >= len(requested) or requested[confirmed] != mode:
                            raise SystemExit("Unexpected or out-of-order Redis transport acknowledgement")
                        confirmed += 1
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                if confirmed == len(requested) and public_address is None and self.offset == end:
                    return confirmed
                if relay is None:
                    raise SystemExit("Incomplete Redis transport log at relay exit")
                time.sleep(min(SWITCH_POLL if calls is not None else 0.05, remaining))
        if public_address is not None and confirmed == len(requested):
            raise SystemExit("Public listener startup timeout after Redis transport activation")
        raise SystemExit(f"Redis transport acknowledgement timeout ({confirmed}/{len(requested)})")

    def verify(self, relay):
        # Drain earlier records before sending the signal. A successful reload
        # can repair a lane, but it cannot erase its cumulative fallback count.
        self.expect([], relay)
        if not self.verified:
            relay.send_signal(signal.SIGHUP)
            self.expect([self.mode], relay)
            self.verified = True


def switch_time_ns():
    """Same host clock as the call worker, including across process launches."""
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


class SwitchTraffic:
    """Whole successful requests, with actual start and answer times in nanoseconds."""

    def __init__(self, stream, total):
        self.stream = stream
        self.total = total
        self.launched = switch_time_ns()
        self.until_ns = None
        self.answers = {}

    def record(self, line):
        match = re.fullmatch(rb"call ([0-9]+) ([0-9]+) ([0-9]+)\n", line)
        if not match:
            raise SystemExit("Missing or malformed switch call evidence")
        index, start, end = map(int, match.groups())
        if (index >= self.total or index in self.answers
                or not self.launched <= start < end <= switch_time_ns()):
            raise SystemExit("Duplicate or invalid switch call evidence")
        if self.until_ns is not None and end >= self.until_ns:
            raise SystemExit("Switch call outside the observation window")
        self.answers[index] = (start, end)
        return start

    def wait_for_call(self, calls, after, deadline):
        """Require a fresh dispatch and checked reply before sending another signal."""
        while time.monotonic() < deadline:
            if calls.poll() is not None:
                raise SystemExit("Calls ended before fresh switch traffic")
            line = self.stream.readline(128)
            if line.endswith(b"\n"):
                if self.record(line) > after:
                    return
            elif len(line) == 128:
                raise SystemExit("Oversized switch call evidence")
            else:
                self.stream.seek(-len(line), os.SEEK_CUR)
                time.sleep(max(0, min(SWITCH_POLL, deadline - time.monotonic())))
        raise SystemExit("Timeout waiting for a fresh successful switch call")

    def finish(self, windows):
        # Workers can finish out of order. Include all completed observations
        # before checking for a distinct call intersecting each measured switch.
        while (line := self.stream.readline(128)).startswith(b"call "):
            self.record(line)
        self.stream.seek(-len(line), os.SEEK_CUR)
        summary = self.stream.readline(1 << 20)
        if not summary.endswith(b"\n") or self.stream.read(1):
            raise SystemExit("Incomplete or oversized switch call summary")
        try:
            result = json.loads(summary)
        except ValueError:
            raise SystemExit("Malformed switch call summary") from None
        if (not isinstance(result, dict) or type(result.get("asked")) is not int
                or result["asked"] != self.total or type(result.get("answered")) is not int
                or not len(self.answers) <= result["answered"] <= self.total):
            raise SystemExit("Switch call totals disagree with progress")
        overlap = []
        previous = self.launched
        for sent, confirmed in windows:
            for index, (start, end) in self.answers.items():
                if previous < start < confirmed and sent < end:
                    overlap.append(dict(call=index, start_ns=start - self.launched,
                                        signal_ns=sent - self.launched, confirmed_ns=confirmed - self.launched,
                                        answer_ns=end - self.launched))
                    break
            else:
                raise SystemExit(f"No successful call overlapped Redis switch {len(overlap) + 1}")
            previous = confirmed
        if windows and not any(start > previous for start, _ in self.answers.values()):
            raise SystemExit("No fresh successful switch call after the final confirmation")
        return result, overlap


def beside_overlap(primary, beside):
    """Find one pair of successful requests with positive time in common."""
    origin = min(primary.launched, beside.launched)

    def ordered(traffic):
        # Workers can report out of order. Walk the two sorted lists once,
        # skipping intervals that end before the other side's next start.
        return iter(sorted((start, end, index) for index, (start, end) in traffic.answers.items()))

    def relative(span):
        start, end, index = span
        return dict(call=index, start_ns=start - origin, answer_ns=end - origin)

    left, right = ordered(primary), ordered(beside)
    main, other = next(left, None), next(right, None)
    while main and other:
        if main[1] <= other[0]:
            main = next(left, None)
        elif other[1] <= main[0]:
            other = next(right, None)
        else:
            return dict(primary=relative(main), beside=relative(other),
                        overlap_ns=min(main[1], other[1]) - max(main[0], other[0]))
    raise SystemExit("--beside needs overlapping successful requests from both callers")


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate heartbeat field")
    return fields


class IdleGenerator:
    """Consume each complete heartbeat once, retaining only a bounded file cursor."""

    def __init__(self, entry, count, launched, identity):
        self.entry = entry
        self.count = count
        self.launched = launched
        self.identity = identity
        self.offset = 0
        self.last = self.partial = b""
        self.received = self.earliest = None
        self.ready = self.connects = 0

    def record(self, line, received):
        try:
            values = json.loads(line, object_pairs_hook=unique_fields)
        except (ValueError, RecursionError):
            raise SystemExit("Malformed or duplicate idle heartbeat") from None
        if not isinstance(values, dict):
            raise SystemExit("Missing idle heartbeat fields")
        seconds = values.get("seconds")
        if type(seconds) not in (int, float) or not 0 <= seconds <= (received - self.launched) / SECOND_NS:
            raise SystemExit("Invalid or future idle heartbeat time")
        # Counts::tell starts after spawn and fixture loading. Even an immediate
        # read cannot place the producer clock origin more precisely. Round down
        # with a nanosecond of slack for the short trial's floating-point seconds.
        earliest = self.launched + max(0, math.floor(seconds * SECOND_NS) - 1)
        if self.earliest is not None and not 0 < earliest - self.earliest <= IDLE_GRACE_NS:
            raise SystemExit("Repeated, reversed or missing idle heartbeat")
        if received - earliest > IDLE_GRACE_NS:
            raise SystemExit("Late idle heartbeat")
        for key in ("ready", "connects", "losses", "ended"):
            if type(values.get(key)) is not int:
                raise SystemExit("Missing or invalid idle generator count")
        ready, connects = values["ready"], values["connects"]
        activity = [values.get(key, 0) for key in ("attempts", "failed", "waited", "answered")]
        if (not self.ready <= ready <= self.count or not self.connects <= connects <= self.count
                or values["losses"] or values["ended"] or any(type(n) is not int or n != 0 for n in activity)):
            raise SystemExit("Idle generator lost, reconnected or miscounted exits")
        self.ready, self.connects = ready, connects
        self.received, self.earliest = received, earliest

    def read(self):
        path = self.entry[2]
        try:
            with path.open("rb") as stream:
                stat = os.fstat(stream.fileno())
                if (stat.st_dev, stat.st_ino) != self.identity:
                    raise SystemExit("Replaced idle generator log")
                # Anchor the offset to the last complete record and any pending
                # bytes. A truncate followed by regrowth must not skip records.
                stream.seek(self.offset - len(self.last))
                if stream.read(len(self.last)) != self.last:
                    raise SystemExit("Pruned idle generator log")
                block = stream.read(8193)
        except OSError:
            raise SystemExit("Missing or unreadable idle generator log") from None
        received = clock_ns()
        previous = self.launched if self.received is None else self.received
        if not 0 <= received - previous <= IDLE_GRACE_NS:
            raise SystemExit("Stale idle generator or delayed observation")
        if not block.startswith(self.partial) or len(block) > 8192:
            raise SystemExit("Pruned or oversized idle generator output")
        lines = block.split(b"\n")
        if any(len(line) > 1024 for line in lines):
            raise SystemExit("Oversized idle heartbeat")
        self.partial = lines.pop()
        for line in lines:
            self.record(line, received)
            self.last = line + b"\n"
            self.offset += len(self.last)

    def check_age(self, now):
        since = self.launched if self.earliest is None else self.earliest
        if not 0 <= now - since <= IDLE_GRACE_NS:
            raise SystemExit("Stale idle generator heartbeat")


def idle_actor(port):
    """One private actor snapshot. Do not follow redirects or use an HTTP proxy."""
    started = clock_ns()
    limit = 1 << 20
    try:
        with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=2)) as client:
            client.request("GET", "/metrics", headers={"Connection": "close"})
            with client.getresponse() as response:
                if response.status != 200:
                    raise SystemExit("Idle relay metrics unavailable")
                body = response.read(limit + 1)
                if (len(body) > limit or response.getheader("Content-Length") != str(len(body))
                        or not body.endswith(b"\n")):
                    raise SystemExit("Incomplete or oversized idle relay metrics")
    except (OSError, http.client.HTTPException):
        raise SystemExit("Cannot read idle relay metrics") from None
    if clock_ns() - started > IDLE_GRACE_NS:
        raise SystemExit("Late idle relay metrics")

    names = {
        b"tunnel_relay_ready": "ready",
        b"tunnel_relay_authority_ready": "authority_ready",
        b"tunnel_relay_authority_checks_total": "authority_checks",
        b"tunnel_relay_device_sessions": "sessions",
        b"tunnel_relay_device_sockets": "sockets",
        b"tunnel_relay_device_socket_slots": "slots",
        b"tunnel_relay_device_ingress_permits_in_use": "ingress_permits_in_use",
        b"tunnel_relay_device_ingress_permits_high_water": "ingress_permits_high_water",
        b"tunnel_relay_streams": "streams",
        b"tunnel_relay_sessions_rotating": "rotating",
        b"tunnel_relay_sessions_owner_write_unknown": "owner_unknown",
        b"tunnel_relay_application_dispatches_total": "dispatches",
        # A whole rotation could fit between two zero rotating gauges.
        b'tunnel_relay_rotation_freeze_parts_total{part="fence"}': "fences",
        b'tunnel_relay_rotation_freeze_parts_total{part="commit"}': "commits",
    }
    actor = {}
    for line in body.splitlines():
        fields = line.split()
        if not fields or fields[0].startswith(b"#"):
            continue
        name = names.get(fields[0])
        if name is None:
            if fields[0].partition(b"{")[0] in names:
                raise SystemExit("Unexpected labels on idle relay metric")
            continue
        if (name in actor or len(fields) != 2 or not re.fullmatch(rb"[0-9]{1,20}", fields[1])
                or int(fields[1]) >= 1 << 64):
            raise SystemExit("Duplicate or invalid idle relay metric")
        actor[name] = int(fields[1])
    if (len(actor) != len(names) or actor.pop("ready") != 1 or actor.pop("authority_ready") != 1
            or actor.pop("owner_unknown") != 0):
        raise SystemExit("Missing idle relay metrics or relay not ready")
    return actor


class StrictIdle:
    """Keep every generator accountable across successive fleet growth steps."""

    def __init__(self):
        self.generators = []
        self.target = 0
        self.activity = None
        self.authority_checks = None

    def live(self, fleet):
        if fleet.relay.poll() is not None:
            raise SystemExit("Relay ended during strict idle measurement")
        if len(fleet.exits) != len(self.generators):
            raise SystemExit("Missing or extra idle generator")
        seen = {fleet.relay.pid}
        now = clock_ns()
        for worker, entry in zip(self.generators, fleet.exits, strict=True):
            child, _, _ = entry
            if entry != worker.entry or child.pid in seen:
                raise SystemExit("Duplicate or replaced idle generator")
            seen.add(child.pid)
            if child.poll() is not None:
                raise SystemExit("Generator ended during strict idle measurement")
            worker.check_age(now)

    def counts(self, fleet):
        self.live(fleet)
        total = dict(ready=0, connects=0, losses=0, ended=0)
        for worker in self.generators:
            worker.read()
            kind = worker.entry[1]
            total[kind] = total.get(kind, 0) + worker.ready
            total["ready"] += worker.ready
            total["connects"] += worker.connects
        self.live(fleet)
        return total

    def full(self, fleet):
        counts = self.counts(fleet)
        if (not self.target or counts["ready"] != self.target or counts["connects"] != self.target
                or any(g.ready != g.count or g.connects != g.count for g in self.generators)):
            raise SystemExit("Incomplete fleet for strict idle measurement")
        return counts

    def actor(self, *, after=False):
        actor = idle_actor(self.port)
        n = self.target
        if (actor["sessions"] != n or actor["sockets"] != 2 * n or actor["slots"] != 2 * n
                or actor["streams"] or actor["rotating"]):
            raise SystemExit("Relay actor disagrees with the idle fleet")
        # Freeze counters can settle two seconds after the old socket closes.
        # The handle's ingress high-water mark records even a short overlap.
        # Each increasing level must reach its own exact two-per-exit peak.
        if actor["ingress_permits_in_use"] != 2 * n or actor["ingress_permits_high_water"] != 2 * n:
            raise SystemExit("Unexpected idle relay ingress permit count or high-water mark")
        activity = actor["dispatches"], actor.pop("fences"), actor.pop("commits")
        if self.activity is not None and self.activity != activity:
            raise SystemExit("Application dispatch or rotation activity changed during strict idle")
        # The single-relay authority probe runs once a second. Require a new
        # check across each idle interval even when every gauge looks steady.
        checks = actor.pop("authority_checks")
        previous = self.authority_checks
        if previous is not None and (checks < previous or (after and checks == previous)):
            raise SystemExit("Stale idle relay metrics or regressed authority checks")
        self.authority_checks = checks
        self.activity = activity
        return actor

    def observe(self, fleet, seconds):
        self.full(fleet)
        sample = fleet.snapshot()
        # snapshot()['at'] precedes the RSS read. Only a heartbeat provably
        # generated after this later cutoff can bracket the reading.
        cutoff = clock_ns()
        rss = sample["relay"].get("rss_kib")
        if type(rss) is not int or rss <= 0:
            raise SystemExit("Missing raw idle relay RSS")
        until = cutoff + seconds * SECOND_NS
        deadline = cutoff + IDLE_GRACE_NS
        confirmed = False
        while True:
            self.full(fleet)
            now = clock_ns()
            if not confirmed:
                if now > deadline:
                    raise SystemExit("No fresh idle heartbeat after RSS")
                confirmed = all(worker.earliest > cutoff for worker in self.generators)
            if confirmed and now >= until:
                return sample
            wake = until if confirmed else deadline
            if now >= wake:
                raise SystemExit("No fresh idle heartbeat after RSS")
            time.sleep(min(POLL_NS, wake - now) / SECOND_NS)

    def measure(self, fleet):
        self.full(fleet)
        actor_before = self.actor()
        before = self.observe(fleet, fleet.options.idle)
        after = self.observe(fleet, 0)
        actor_after = self.actor(after=True)
        comparison = fleet.compare(before, after)
        exits = self.full(fleet)
        if any(worker.partial for worker in self.generators):
            raise SystemExit("Incomplete final idle heartbeat")
        fleet.report("idle", strict_idle=True, seconds=fleet.options.idle, exits=exits, lost=exits["losses"],
                     relay_rss_kib_before=before["relay"]["rss_kib"], relay_rss_kib_after=after["relay"]["rss_kib"],
                     actor_before=actor_before, actor_after=actor_after, **comparison)


class Fleet:
    def __init__(self, options, directory):
        self.options = options
        self.directory = directory
        self.logs = options.log or directory / "logs"
        self.mark_files = {}
        self.logs.mkdir(parents=True, exist_ok=True)
        self.children = []
        self._starting = None
        self._launching = False
        self._interruptible = False
        self._cancel_signal = None
        self.exits = []
        self.strict = StrictIdle() if getattr(options, "strict_idle", False) else None
        self.relay = None
        self.transport = None

    def _on_interrupt(self, number, _frame):
        if self._cancel_signal is None:
            self._cancel_signal = number
            if self._interruptible and not self._launching:
                self._check_interrupt()

    def _check_interrupt(self):
        if self._cancel_signal is not None:
            raise SystemExit(128 + self._cancel_signal)

    def _launch(self, command, **options):
        # A signal may arrive after the fork but before Popen returns. Defer
        # cancellation through registration without masking signals in the child.
        self._launching = True
        try:
            self._check_interrupt()
            if self._starting is not None:
                raise SystemExit("Previous fleet child registration was interrupted")
            self._starting = subprocess.Popen([str(it) for it in command], **options)
            child = self._starting
            self.children.append(child)
            self._starting = None
        finally:
            self._launching = False
        self._check_interrupt()
        return child

    def spawn(self, name, command, **more):
        with open(self.logs / f"{name}.log", "ab") as log:
            return self._launch(command, stderr=log, stdout=more.pop("stdout", log), **more)

    def _capture(self, command):
        child = self._launch(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        out, err = child.communicate()
        self.children.remove(child)
        return subprocess.CompletedProcess(command, child.returncode, out, err)

    def program(self, *words, **more):
        return [self.options.program, words[0], "--dir", self.directory, *words[1:]]

    def run(self, *words):
        done = self._capture(self.program(*words))
        if done.returncode:
            raise SystemExit(f"{words[0]}: {done.stderr[-2000:]}")
        return done.stdout

    def report(self, step, **values):
        line = json.dumps({"step": step, **values})
        print(line, flush=True)
        if self.options.out:
            with open(self.options.out, "a") as out:
                out.write(line + "\n")

    def prepare(self):
        extra = []
        if self.options.beside:
            extra.extend(["--beside", "true"])
        if self.options.within:
            extra.extend(["--mark", "true"])
        settings = self.options.settings + "\n"
        with contextlib.ExitStack() as files:
            if self.strict:
                # Keep this port out of the fixture's port selection. The relay
                # binds the private listener before serving, or fails startup.
                if "metrics_bind" in tomllib.loads(settings):
                    raise SystemExit("--strict-idle supplies its own loopback metrics_bind")
                reserved = files.enter_context(socket.socket())
                reserved.bind(("127.0.0.1", 0))
                self.strict.port = reserved.getsockname()[1]
                settings = f'metrics_bind = "127.0.0.1:{self.strict.port}"\n' + settings
            self.run("prepare", "--step", "files", "--settings", settings,
                     "--device-host", self.options.device_host, *extra)
        self.plan = json.loads((self.directory / "plan.json").read_text())
        environment = {**os.environ}
        if self.options.saves:
            environment |= {"LD_PRELOAD": str(self.options.saves), "SAVES_FILE": str(self.directory / "saves"),
                            "SAVE_MS": str(self.options.save_ms)}
        self.redis_env = environment
        self.redis = self.spawn("redis", ["redis-server", self.directory / "redis/redis.conf"], env=environment)
        self.until(lambda: self.redis_command("PING") == "PONG", 10, "Redis")
        started = time.monotonic()
        wanted = {kind: getattr(self.options, kind) for kind in KINDS}
        if self.options.hostile:
            wanted["ws"] += self.options.hostiles
        counts = [word for kind in KINDS for word in (f"--{kind}", str(wanted[kind]))]
        self.run("prepare", "--step", "catalog", "--device-host", self.options.device_host, *counts)
        self.report("prepared", seconds=round(time.monotonic() - started, 1))
        self.origin = self.spawn("origin", self.program("origin"))
        if self.options.redis_ms:
            with socket.create_server(("127.0.0.1", 0)) as free:
                port = free.getsockname()[1]
            near = self.plan["redis_port"]
            config = self.directory / "relay.toml"
            text = config.read_text()
            assert text.count(f"localhost:{near}/") == 1
            config.write_text(text.replace(f"localhost:{near}/", f"localhost:{port}/"))
            self.far_command = [sys.executable, __file__, "--far-away", port, near, self.options.redis_ms / 1000]
            self.reach_redis()
        self.start_relay()

    def reach_redis(self):
        """Start what stands between the relay and Redis, and wait until it listens."""
        self.far = self.spawn("far-redis", self.far_command)
        self.until(lambda: listens(self.far_command[3]), 10, "way to Redis")

    def redis_command(self, *words):
        """One command on a connection of its own, without a client library."""
        context = ssl.create_default_context(cafile=str(self.directory / "public-ca.pem"))
        # The fleet's CA is as small as rustls takes one.
        context.verify_flags &= ~ssl.VERIFY_X509_STRICT
        try:
            plain = socket.create_connection(("127.0.0.1", self.plan["redis_port"]), 5)
            with context.wrap_socket(plain, server_hostname="localhost") as sock:
                sock.settimeout(10)
                sock.sendall(b"*%d\r\n" % len(words) + b"".join(b"$%d\r\n%s\r\n" % (len(w), w.encode()) for w in words))
                stream = sock.makefile("rb")
                head = stream.readline().strip()
                if head[:1] == b"$":
                    return stream.read(int(head[1:])).decode()
                return head[1:].decode()
        except OSError:
            return ""

    def redis_counters(self):
        info = self.redis_command("INFO", "everything")
        values = dict(line.split(":", 1) for line in info.splitlines() if ":" in line and line[0] != "#")
        # Redis counts what a script runs beside the script itself.
        ran = {name[8:]: int(value.split("calls=")[1].split(",")[0])
               for name, value in values.items() if name.startswith("cmdstat_")}
        return {
            "commands": int(values["total_commands_processed"]),
            "scripts": sum(ran.get(name, 0) for name in ("eval", "evalsha")),
            "kib_in": int(values["total_net_input_bytes"]) / 1024,
            "kib_out": int(values["total_net_output_bytes"]) / 1024,
            # Everything since the start: Redis does not rewrite the file here.
            "aof_kib": int(values.get("aof_current_size", 0)) / 1024,
            "saves": self.saves(),
            "mib": int(values["used_memory"]) / 2**20,
            "ran": ran,
        }

    def saves(self):
        """How often Redis waited for the disk, if a library counts it (--saves)."""
        if not self.options.saves:
            return 0
        return int.from_bytes((self.directory / "saves").read_bytes()[:8], sys.byteorder)

    def until(self, ready, seconds, what):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            if ready():
                return
            for child in self.children:
                if child.poll() is not None and child.returncode:
                    raise SystemExit(f"a program ended while waiting for {what}: {child.args[:2]}; see {self.logs}")
            time.sleep(0.1)
        raise SystemExit(f"no {what} after {seconds} s; see {self.logs}")

    def start_relay(self):
        environment = {**os.environ, "RUST_LOG": os.environ.get("RELAY_LOG", "warn")}
        config = tomllib.loads((self.directory / "relay.toml").read_text())
        mode = config.get("redis_transport")
        self.transport = TransportLog(self.logs / "relay.log", mode) if mode is not None else None
        started = time.monotonic()
        cores = sorted(os.sched_getaffinity(0))[:self.options.relay_cores or None]
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", self.directory / "relay.toml"],
                                env=environment, preexec_fn=lambda: os.sched_setaffinity(0, cores))
        port = json.loads((self.directory / "fleet.json").read_text())["public_port"]
        self.until(lambda: listens(port), 60, "relay")
        if self.transport:
            # Only [public] retries startup on Redis errors. Its temporary 503
            # listener also accepts TCP, after activation but before serving.
            address = config["public"]["bind"] if "public" in config else None
            self.transport.expect([mode], self.relay, public_address=address)
        return time.monotonic() - started

    def counts(self):
        """The newest line of every process that holds exits."""
        if self.strict:
            return self.strict.counts(self)
        total = {}
        for _, kind, path in self.exits:
            with open(path, "rb") as text:
                text.seek(0, 2)
                text.seek(max(0, text.tell() - 1024))
                lines = text.read().split(b"\n")
            if len(lines) < 2 or not lines[-2].startswith(b"{"):
                continue
            newest = json.loads(lines[-2])
            # Keep the original counters mandatory. Earlier examples do not
            # report probe totals or attempt timing.
            names = ["ready", "connects", "losses", "ended"]
            if getattr(self.options, "within", None):
                optional = ("answered", "waited", "failed", "joined", "attempts")
                names.extend(key for key in optional if key in newest)
            for name in names:
                total[name] = total.get(name, 0) + newest[name]
            total[kind] = total.get(kind, 0) + newest["ready"]
        return total

    def grow(self, wanted, held):
        """Start exits until there are `wanted` of each kind."""
        missing = {kind: wanted[kind] - held[kind] for kind in KINDS}
        everything = sum(missing.values())
        if self.strict:
            expected = dict.fromkeys(KINDS, 0)
            for worker in self.strict.generators:
                expected[worker.entry[1]] += worker.count
            if expected != held or min(missing.values()) < 0 or everything <= 0:
                raise SystemExit("Unexpected idle fleet growth step")
            self.strict.target = sum(wanted.values())
        started = time.monotonic()
        before = self.snapshot()
        for kind in KINDS:
            start = held[kind]
            groups = -(-missing[kind] // self.options.per_process)
            while start < wanted[kind]:
                count = min(self.options.per_process, wanted[kind] - start)
                rate = max(1, self.options.rate * missing[kind] // everything // groups)
                path = self.logs / f"exits-{kind}-{start}.jsonl"
                extra = []
                if self.options.within:
                    answers = self.directory / f"answers-{kind}-{start}.jsonl"
                    self.mark_files[answers] = (kind, start, count)
                    extra = ["--mark", answers, "--last", self.logs / f"last-{kind}-{start}.jsonl"]
                command = self.program("exits", "--kind", kind, "--from", start, "--count", count,
                                       "--rate", rate, *extra)
                try:
                    output = path.open("xb" if self.strict else "wb")
                except FileExistsError:
                    raise SystemExit("--strict-idle needs fresh generator logs") from None
                with output:
                    if self.strict:
                        stat = os.fstat(output.fileno())
                        launched = clock_ns()
                    child = self.spawn(f"exits-{kind}-{start}", command, stdout=output, env=EXITS_ENVIRONMENT)
                entry = child, kind, path
                self.exits.append(entry)
                if self.strict:
                    self.strict.generators.append(IdleGenerator(entry, count, launched, (stat.st_dev, stat.st_ino)))
                start += count
        target = sum(wanted.values())
        ready, at = 0, time.monotonic()
        while ((counts := self.counts()).get("ready", 0) < target
               or (self.strict and counts["connects"] < target)):
            if counts.get("ready", 0) > ready:
                ready, at = counts["ready"], time.monotonic()
            if time.monotonic() - at > 45 or self.relay.poll() is not None:
                break
            time.sleep(0.25)
        if self.strict:
            self.strict.full(self)
        self.report("connected", wanted=target, took=round(time.monotonic() - started, 1), exits=self.counts(),
                    **self.compare(before, self.snapshot()))
        return self.counts().get("ready", 0) >= target

    def snapshot(self):
        # Every measurement takes a snapshot. Work after a verified switch
        # needs a fresh check before this relay is stopped or restarted.
        if self.transport:
            self.transport.verified = False
        if self.strict:
            self.strict.live(self)
        exits = [usage(child.pid) for child, _, _ in self.exits if self.strict or child.poll() is None]
        sample = {
            "at": time.monotonic(),
            "relay": {**usage(self.relay.pid), "waited": waited(self.relay.pid)},
            "computer": busy(),
            "redis": usage(self.redis.pid),
            "counters": self.redis_counters(),
            "exits": {name: sum(one[name] for one in exits) for name in ("cpu", "mib", "files")},
        }
        if self.strict:
            self.strict.live(self)
        return sample

    @staticmethod
    def compare(before, after):
        seconds = after["at"] - before["at"]

        def rate(name):
            return round((after[name]["cpu"] - before[name]["cpu"]) / seconds, 3)

        return {
            "relay_mib": round(after["relay"]["mib"]),
            "relay_peak_mib": round(after["relay"]["peak_mib"]),
            "relay_cores": rate("relay"),
            # Seconds in each second, all threads together. Much more than the
            # relay's cores means that the computer is full, not the relay.
            "relay_waited": round((after["relay"]["waited"] - before["relay"]["waited"]) / seconds, 2),
            "computer_cores": round((after["computer"][0] - before["computer"][0]) / seconds, 2),
            "stolen_cores": round((after["computer"][1] - before["computer"][1]) / seconds, 2),
            "relay_files": after["relay"]["files"],
            "redis_cores": rate("redis"),
            "redis_mib": round(after["counters"]["mib"]),
            **{f"redis_{name}_per_second": round(
                (after["counters"][name] - before["counters"][name]) / seconds)
               for name in ("commands", "scripts", "kib_in", "kib_out", "aof_kib", "saves")},
            "redis_ran_per_second": {
                name: each for name, count in sorted(after["counters"]["ran"].items())
                if (each := round((count - before["counters"]["ran"].get(name, 0)) / seconds))},
            "exits_cores": rate("exits"),
            "exits_mib": round(after["exits"]["mib"]),
        }

    def idle(self):
        if self.strict:
            return self.strict.measure(self)
        before, counted = self.snapshot(), self.counts()
        time.sleep(self.options.idle)
        after = self.counts()
        self.report("idle", seconds=self.options.idle, exits=after, lost=after["losses"] - counted["losses"],
                    **self.compare(before, self.snapshot()))

    def call(self, held):
        if problem := beside_problem(self.options, held):
            raise SystemExit(problem)
        for asked in filter(None, self.options.calls.split(",")):
            rate, sizes = asked.split("x")
            up, down = sizes.split("/")
            for spread in ("many", "few"):
                counts = {kind: held[kind] if spread == "many" else min(held[kind], self.options.few)
                          for kind in KINDS}
                before, counted = self.snapshot(), self.counts()
                words = [word for kind, count in counts.items() for word in (f"--{kind}", count)]
                primary = [*words, "--rate", rate, "--up", up, "--down", down,
                           "--seconds", self.options.call_seconds, "--callers", self.options.callers]
                if self.options.beside:
                    result, after, snapshot = self.call_beside(held, primary, int(rate))
                else:
                    result = json.loads(self.run("call", *primary))
                    after, snapshot = self.counts(), self.snapshot()
                self.report("calls", spread=spread, **result, lost=after["losses"] - counted["losses"],
                            **self.compare(before, snapshot))

    def _reap_caller(self, child):
        # On cancellation leave the caller registered. Fleet shutdown must
        # signal the relay and all other children before spending any wait time.
        if self._cancel_signal is not None:
            return
        if child.poll() is None:
            child.kill()
            child.wait(timeout=TRANSPORT_TIMEOUT)
        self.children.remove(child)

    def call_beside(self, held, primary, rate):
        """Require concurrent checked calls in this spread, even if both summaries look good."""
        seconds = self.options.call_seconds
        private = [word for kind in KINDS if kind != "t3" for word in (f"--{kind}", held[kind])]
        other = [*private, "--other", "true", "--rate", self.options.beside,
                 "--seconds", seconds, "--callers", 32]

        with contextlib.ExitStack() as resources:
            def launch(name, words, offered):
                # Separate files let both workers flush progress without waiting
                # for the driver to read the other worker's output.
                stream = resources.enter_context(tempfile.TemporaryFile(dir=self.directory))
                traffic = SwitchTraffic(stream, offered * seconds)
                child = self.spawn(name, self.program("call", *words, "--switch-progress", "true"), stdout=stream)
                resources.callback(self._reap_caller, child)
                return child, traffic

            secondary, side = launch("beside", other, self.options.beside)
            main, first = launch("calls", primary, rate)
            # One shared budget for setup, the one-second lead and the offer.
            # The final 30 s can drain outstanding calls, never extend evidence.
            until = side.launched + (TRANSPORT_TIMEOUT + 1 + seconds) * SECOND_NS
            deadline = until + 30 * SECOND_NS

            def finish(role, child):
                timeout = f"Timeout waiting for --beside {role} caller"
                remaining = deadline - switch_time_ns()
                if remaining < 0:
                    raise SystemExit(timeout)
                try:
                    status = child.wait(timeout=remaining / SECOND_NS)
                except subprocess.TimeoutExpired:
                    raise SystemExit(timeout) from None
                ended = switch_time_ns()
                if ended > deadline:
                    raise SystemExit(timeout)
                if status:
                    raise SystemExit(f"--beside {role} caller failed with status {status}")
                return ended

            def summary(role, traffic, ended):
                # A clean exit may leave the entire stream buffered. Reuse the
                # switch driver's index, timestamp, record size and total checks.
                traffic.stream.seek(0)
                try:
                    result, _ = traffic.finish([])
                except SystemExit as error:
                    raise SystemExit(f"--beside {role} evidence failed. {error}") from None
                if any(end > ended or end >= until for _, end in traffic.answers.values()):
                    raise SystemExit(f"--beside {role} call outside the observation window")
                return result

            side_end, main_end = finish("secondary", secondary), finish("primary", main)
            # Exclude parsing and sorting progress records from CPU and rate samples.
            after, snapshot = self.counts(), self.snapshot()
            result = summary("primary", first, main_end)
            result["beside"] = summary("secondary", side, side_end)
            result["beside_overlap"] = beside_overlap(first, side)
            return result, after, snapshot

    def attack(self, held):
        """Let hostile exits do each of their worst for a while, beside calls to the others."""
        for mode in self.options.hostile.split(","):
            path = self.logs / f"hostile-{mode}.jsonl"
            before = self.snapshot()
            child = self.spawn(f"hostile-{mode}", self.program(
                "hostile", "--mode", mode, "--from", self.options.ws, "--count", self.options.hostiles,
                "--every", self.options.hostile_every, "--rate", self.options.rate),
                stdout=open(path, "wb"), env=EXITS_ENVIRONMENT)
            time.sleep(self.options.hostiles / self.options.rate + 3)
            joined, at, counted = self.snapshot(), time.monotonic(), self.counts()
            time.sleep(self.options.idle)
            hostile = json.loads(open(path, "rb").read().split(b"\n")[-2])
            self.report("attacked", mode=mode, hostile=hostile, start_mib=round(before["relay"]["mib"]),
                        **self.compare(joined, self.snapshot()))
            if sum(held.values()):
                self.call(held)
            child.kill()
            child.wait()
            self.children.remove(child)
            time.sleep(5)
            after = self.counts()
            self.report("attack over", mode=mode, seconds=round(time.monotonic() - at, 1),
                        lost=after.get("losses", 0) - counted.get("losses", 0), **self.compare(joined, self.snapshot()))

    def drop(self):
        """End one process's exits together. The others must not notice."""
        child, kind, path = self.exits.pop(0)
        gone = json.loads(open(path, "rb").read().split(b"\n")[-2])["ready"]
        before, counted = self.snapshot(), self.counts()
        child.kill()
        child.wait()
        self.children.remove(child)
        time.sleep(10)
        after = self.counts()
        self.report("dropped", gone=gone, kind=kind, exits=after, lost=after["losses"] - counted["losses"],
                    **self.compare(before, self.snapshot()))

    def fault(self, what):
        """Something goes wrong. How many exits notice, and when are all back?"""
        name, _, amount = what.partition(":")
        if name == "redis-transport":
            return self.change_transport(amount)
        amount = float(amount or 1)
        before, counted, started = self.snapshot(), self.counts(), time.monotonic()
        more = {}
        calls = None
        if self.options.fault_calls:
            counts = [word for kind in KINDS for word in
                      (f"--{kind}", min(getattr(self.options, kind), self.options.few))]
            calls = self._launch(self.program(
                "call", *counts, "--rate", self.options.fault_calls, "--up", 64, "--down", 64,
                "--seconds", round(amount) + 8, "--callers", self.options.callers),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            time.sleep(2)
        if name in ("redis-pause", "relay-pause"):
            child = self.redis if name == "redis-pause" else self.relay
            child.send_signal(signal.SIGSTOP)
            time.sleep(amount)
            child.send_signal(signal.SIGCONT)
        elif name in ("redis-flap", "redis-flap-slow"):
            # Silent, back for less than a third of a second, and silent again.
            # Only the slow one outlasts the relay's patience with a reply.
            while time.monotonic() - started < amount:
                self.redis.send_signal(signal.SIGSTOP)
                time.sleep(1 if name == "redis-flap" else 3)
                self.redis.send_signal(signal.SIGCONT)
                time.sleep(0.3)
        elif name == "redis-restart":
            self.redis.kill()
            self.redis.wait()
            self.children.remove(self.redis)
            time.sleep(amount if ":" in what else 0)
            self.redis = self.spawn("redis", ["redis-server", self.directory / "redis/redis.conf"], env=self.redis_env)
            self.until(lambda: self.redis_command("PING") == "PONG", 60, "Redis")
            before = self.snapshot()
        elif name == "redis-full":
            self.redis_command("CONFIG", "SET", "maxmemory", "1")
            time.sleep(amount)
            self.redis_command("CONFIG", "SET", "maxmemory", "0")
        elif name == "redis-cut":
            for _ in range(int(amount)):
                self.redis_command("CLIENT", "KILL", "TYPE", "normal")
                time.sleep(0.2)
        elif name == "revoke":
            more = self.revoke(int(amount))
        elif name == "revoke-many":
            more = self.revoke_many(int(amount))
        elif name == "revoke-cut-off":
            more = self.revoke_cut_off(amount)
        else:
            raise SystemExit(f"no fault {name}")
        target = counted["ready"] - more.get("revoked", 0)
        time.sleep(1.5)
        lowest = target
        while time.monotonic() - started < amount + 90:
            ready = self.counts()["ready"]
            lowest = min(lowest, ready)
            # Exits notice a lost relay after some seconds only.
            if ready >= target and time.monotonic() - started > amount * (":" in what) + 12:
                break
            time.sleep(0.25)
        after = self.counts()
        if calls:
            output, _ = calls.communicate()
            self.children.remove(calls)
            result = json.loads(output)
            more["calls"] = {name: result[name] for name in ("asked", "answered", "failures")}
        self.report("fault", what=what, lost=after["losses"] - counted["losses"], lowest=lowest, target=target,
                    ready=after["ready"], seconds=round(time.monotonic() - started, 1), **more,
                    **self.compare(before, self.snapshot()))

    def change_transport(self, which):
        """Change the setting in the running relay, there and back ten times, under calls."""
        path = self.directory / "relay.toml"
        original = path.read_text()
        lines = [line for line in original.splitlines(True) if not line.startswith("redis_transport")]
        if which not in ("maintenance", "authorization"):
            raise SystemExit("expected redis-transport:maintenance or redis-transport:authorization")
        settings = [line.strip() for line in original.splitlines() if line.startswith("redis_transport")]
        if settings != ['redis_transport = "off"'] or not self.transport or self.transport.mode != "off":
            raise SystemExit("redis-transport needs --settings 'redis_transport = \"off\"'")
        seconds = self.options.call_seconds
        if seconds < 1 or self.options.callers < 1:
            raise SystemExit("redis-transport needs positive --call-seconds and --callers")
        self.transport.expect([], self.relay)
        before, counted = self.snapshot(), self.counts()
        words = [word for kind in KINDS for word in (f"--{kind}", counted.get(kind, 0))]
        command = self.program("call", *words, "--rate", SWITCH_RATE, "--up", 256, "--down", 256,
                               "--seconds", seconds, "--callers", self.options.callers, "--switch-progress", "true")
        requested = [which, "off"] * 10 + [which]
        # A private file keeps a stalled driver from backpressuring the callers.
        with tempfile.NamedTemporaryFile(dir=self.directory) as output, open(output.name, "rb") as stream:
            traffic = SwitchTraffic(stream, SWITCH_RATE * seconds)
            calls = self._launch(command, stdout=output)
            try:
                windows = self.switch_under_calls(calls, traffic, requested, path, "".join(lines))
            finally:
                self._reap_caller(calls)
            after, snapshot = self.counts(), self.snapshot()
            result, overlap = traffic.finish(windows)
        self.transport.mode = which
        self.transport.verify(self.relay)
        self.report("transport", which=which, signals=len(requested), changed=len(windows), overlap=overlap, **result,
                    lost=after["losses"] - counted["losses"], ready=after["ready"],
                    **self.compare(before, snapshot))

    def switch_under_calls(self, calls, traffic, requested, path, config):
        # The caller schedules its first request one second after setup.
        traffic.wait_for_call(calls, traffic.launched, time.monotonic() + 1 + TRANSPORT_TIMEOUT)
        first = time.monotonic()
        until = first + self.options.call_seconds
        # The caller enforces its own offer cutoff. Do not admit replies from
        # the extra drain time even if the driver reads them after a long pause.
        traffic.until_ns = switch_time_ns() + self.options.call_seconds * 1_000_000_000
        windows = []
        for index, mode in enumerate(requested, 1):
            due = first + index * self.options.call_seconds / 25
            time.sleep(max(0, due - time.monotonic()))
            self.transport.expect([], self.relay, calls=calls, until=until)
            path.write_text(f'redis_transport = "{mode}"\n' + config)
            sent = switch_time_ns()
            self.relay.send_signal(signal.SIGHUP)
            self.transport.expect([mode], self.relay, calls=calls, until=until)
            confirmed = switch_time_ns()
            windows.append((sent, confirmed))
            if index < len(requested):
                traffic.wait_for_call(calls, confirmed, min(until, time.monotonic() + TRANSPORT_TIMEOUT))
        # No further signal needs pacing. An on-time reply can be buffered
        # while the caller drains, so finish() checks it after a clean exit.
        deadline = until + 30
        try:
            status = calls.wait(timeout=max(0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            raise SystemExit("Timed out waiting for switch calls to finish") from None
        if time.monotonic() > deadline:
            raise SystemExit("Timed out waiting for switch calls to finish")
        if status:
            raise SystemExit("Switch caller failed")
        return windows

    def devices(self, count, which=""):
        """Connected devices that were not revoked yet: any, or the last to be renewed."""
        keys = self.redis_command("EVAL", """
local found, names = {}, {}
for _, key in ipairs(redis.call('KEYS', ARGV[1])) do
  local seen = redis.call('HGET', key, 'last_seen_at_us')
  if seen and redis.call('HGET', key, 'active') == '1' then found[#found + 1] = {tonumber(seen), key} end
end
if ARGV[3] == 'newest' then table.sort(found, function(a, b) return a[1] > b[1] end) end
for i = 1, math.min(#found, tonumber(ARGV[2])) do names[i] = found[i][2] end
return table.concat(names, ' ')
""", "0", "tunnel-catalog:*:device:*", str(count), which)
        return [key.rsplit(":", 2) for key in keys.split()]

    def ended(self, since, wanted):
        """When the relay logged the end of each revoked session."""
        path, ends, deadline = self.logs / "relay.log", {}, time.monotonic() + 15
        while len(ends) < len(wanted) and time.monotonic() < deadline:
            with open(path, "rb") as text:
                text.seek(since)
                for line in text.read().decode(errors="replace").splitlines():
                    # A renewal under way finds out first that the owner is fenced.
                    if "AUTHORIZATION_REVOKED" not in line and "OWNER_FENCED" not in line:
                        continue
                    entry = json.loads(line)
                    device = entry["fields"]["device_id"]
                    if device in wanted:
                        at = datetime.datetime.fromisoformat(entry["timestamp"].replace("Z", "+00:00"))
                        ends.setdefault(device, at.timestamp())
            time.sleep(0.05)
        return ends

    def revoke(self, count):
        """One after another with the operator's command: from its end to the end of the session."""
        took, missing = [], 0
        binary = self.options.revoke_with or self.options.relay
        for _, tenant, device in self.devices(count):
            since = (self.logs / "relay.log").stat().st_size
            done = self._capture([binary, "revoke-device", "--config", self.directory / "relay.toml",
                                  "--tenant", tenant, "--device", device])
            at = time.time()
            if done.returncode:
                raise SystemExit(f"revoke-device: {done.stderr[-500:]}")
            ends = self.ended(since, [device])
            if device in ends:
                took.append(round((ends[device] - at) * 1000))
            else:
                missing += 1
        return {"revoked": count, "with": str(binary), "milliseconds": sorted(took), "not_ended": missing}

    def revoke_many(self, count, which="", then=lambda: None):
        """All in one instant, written as the catalog's own script writes them."""
        devices = self.devices(count, which)
        prefix = devices[0][0].rsplit("device", 1)[0]
        since = (self.logs / "relay.log").stat().st_size
        self.redis_command("EVAL", """
for i = 2, #ARGV do
  redis.call('HSET', ARGV[1] .. 'device:' .. ARGV[i], 'active', '0')
  local generation = redis.call('INCR', ARGV[1] .. 'meta:catalog_generation')
  local number = generation - tonumber(redis.call('GET', ARGV[1] .. 'coord:device_changes:kept') or '0')
  redis.call('ZADD', ARGV[1] .. 'coord:device_changes', number, number .. ':' .. ARGV[i])
end
redis.call('ZREMRANGEBYRANK', ARGV[1] .. 'coord:device_changes', 0, -4097)
return 'done'
""", "0", prefix, *(f"{tenant}:{device}" for _, tenant, device in devices))
        then()
        at = time.time()
        ends = self.ended(since, {device for _, _, device in devices})
        times = sorted(round((end - at) * 1000) for end in ends.values())
        return {"revoked": count, "not_ended": count - len(times),
                "milliseconds": [times[int(share * (len(times) - 1))] for share in (0, 0.5, 0.99, 1)] if times else []}

    def revoke_cut_off(self, seconds):
        """The relay alone loses Redis, and 200 devices are revoked there meanwhile.

        They are those whose leases are the newest, so the relay confirms them
        last. The times count from when it can reach Redis again.
        """
        self.far.kill()
        self.far.wait()
        self.children.remove(self.far)
        cut = time.monotonic()
        time.sleep(0.5)
        more = self.revoke_many(200, "newest", lambda: (
            time.sleep(max(0, cut + seconds - time.monotonic())),
            self.reach_redis()))
        return more

    def measure_answers(self, held, started, ended, before, serving):
        mark = RestartMark(held, self.mark_files, started, ended)
        # Allow one final poll for an on-time reply still being flushed.
        # This never extends the workers' observation window or the pass mark.
        deadline = started + self.options.restart_seconds * SECOND_NS + POLL_NS
        while True:
            if self.relay.poll() is not None or any(child.poll() is not None for child, _, _ in self.exits):
                raise SystemExit("a fleet process ended during the restart check")
            mark.read()
            left = deadline - clock_ns()
            if len(mark.answers) == mark.target or left <= 0:
                break
            time.sleep(min(POLL_NS, left) / SECOND_NS)
        passed = mark.passed(self.options.within)
        within = float(self.options.within)
        exact = {} if Decimal(str(within)) == self.options.within else {"within_exact": str(self.options.within)}
        self.report("restarted", how=self.options.restart, ended=round((ended - started) / 1e9, 1),
                    serving=round(serving, 1), back_seconds=mark.times(mark.ready), answered_seconds=mark.times(mark.answers),
                    answered=len(mark.answers), target=mark.target, within=within, passed=passed, **exact,
                    crashes=self.options.crashes, exits=self.counts(), **self.compare(before, self.snapshot()))
        if not passed:
            raise SystemExit(f"not every exit answered within {self.options.within} s of the final stop signal")

    def restart(self, held, *, again=False):
        """End the relay, start it at once and wait for every exit."""
        if self.transport:
            self.transport.verify(self.relay)
        target = sum(held.values())
        connects = self.counts()["connects"]
        marked = not again and getattr(self.options, "within", None)
        if (again or marked) and self.relay.poll() is not None:
            raise SystemExit("the relay ended before the restart signal")
        started = time.monotonic()
        if marked:
            started_ns = clock_ns()
        self.relay.send_signal(signal.SIGKILL if self.options.restart == "kill" else signal.SIGTERM)
        self.relay.wait()
        if again or marked:
            expected = (-signal.SIGKILL,) if self.options.restart == "kill" else (0, -signal.SIGTERM)
            if self.relay.returncode not in expected:
                raise SystemExit(f"the relay did not exit on the requested {self.options.restart} signal")
        if marked:
            ended_ns = clock_ns()
            # Publish the limit before the atomic go-ahead. A worker that
            # starts late has only the remainder of this same window.
            until = started_ns + self.options.restart_seconds * SECOND_NS
            (self.directory / "mark-until").write_text(str(until))
            tmp = self.directory / "mark-after.tmp"
            tmp.write_text(str(ended_ns))
            tmp.replace(self.directory / "mark-after")
        self.children.remove(self.relay)
        ended = time.monotonic() - started
        if self.transport:
            self.transport.expect([])
        self.start_relay()
        serving = time.monotonic() - started
        if again:
            time.sleep(self.options.crash_seconds)
            return
        if marked:
            return self.measure_answers(held, started_ns, ended_ns, self.snapshot(), serving)
        before, back = self.snapshot(), {}
        while time.monotonic() - started < self.options.restart_seconds:
            counts = self.counts()
            fresh = counts["connects"] - connects
            for share in (50, 90, 99, 100):
                if share not in back and fresh >= target * share / 100 and (share < 100 or counts["ready"] >= target):
                    back[share] = round(time.monotonic() - started, 1)
            if 100 in back:
                break
            time.sleep(0.25)
        self.report("restarted", how=self.options.restart, ended=round(ended, 1), serving=round(serving, 1),
                    back_seconds=back, exits=self.counts(), **self.compare(before, self.snapshot()))

    def stop(self, *, verify=True):
        try:
            if verify and self.transport:
                self.transport.verify(self.relay)
        finally:
            self._stop_children()
        if verify and self.transport:
            self.transport.expect([])

    def _stop_children(self):
        # Even an exception during list insertion must leave us the handle.
        if self._starting is not None:
            if not any(child is self._starting for child in self.children):
                self.children = [*self.children, self._starting]
            self._starting = None

        deadline = time.monotonic() + CLEANUP_TIMEOUT
        error = None

        def attempt(action, child):
            nonlocal error
            for _ in range(2):
                try:
                    action(child)
                    return True
                except BaseException as exc:
                    if error is None:
                        error = exc
                    if not isinstance(exc, (InterruptedError, KeyboardInterrupt, SystemExit)):
                        break
            return False

        def kill(child):
            if child.poll() is None:
                child.kill()

        def reap(child):
            child.wait(timeout=max(0, deadline - time.monotonic()))
            for pipe in (getattr(child, "stdout", None), getattr(child, "stderr", None)):
                if pipe is not None:
                    pipe.close()

        # Signal every child before waiting. One stalled child can spend only
        # the shared budget. Keep unconfirmed handles and their files together.
        for child in reversed(self.children):
            attempt(kill, child)
        self.children = [child for child in self.children if not attempt(reap, child)]
        if self.children:
            raise SystemExit(f"fleet child exit unconfirmed, retaining {self.directory}") from error
        if error is not None:
            raise error


@contextlib.contextmanager
def managed_fleet(options):
    with contextlib.ExitStack() as handlers:
        directory = Path(tempfile.mkdtemp(prefix="relay-fleet-"))
        fleet = None
        verify = False
        try:
            fleet = Fleet(options, directory)
            for kind in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
                previous = signal.signal(kind, fleet._on_interrupt)
                handlers.callback(signal.signal, kind, previous)
            try:
                fleet._interruptible = True
                fleet._check_interrupt()
                yield fleet
                verify = True
            finally:
                # Keep the outer cleanup active even at this transition.
                fleet._interruptible = False
        finally:
            try:
                if fleet is not None:
                    fleet.stop(verify=verify and fleet._cancel_signal is None)
            finally:
                if fleet is None or (not fleet.children and fleet._starting is None):
                    shutil.rmtree(directory)
    # A signal first received during cleanup also invalidates the run.
    fleet._check_interrupt()


def main():
    options = arguments()
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    with managed_fleet(options) as fleet:
        fleet.report("start", files_each=hard, cores=os.cpu_count(),
                     **{kind: getattr(options, kind) for kind in KINDS})
        fleet.prepare()
        held = dict.fromkeys(KINDS, 0)
        for step in options.steps.split(","):
            wanted = {kind: round(getattr(options, kind) * float(step)) for kind in KINDS}
            whole = fleet.grow(wanted, held)
            held = wanted
            if fleet.relay.poll() is not None:
                raise SystemExit("the relay ended")
            if options.within and not whole:
                raise SystemExit("the full fleet must connect before measuring a restart")
            fleet.idle()
            fleet.call(held)
            if not whole:
                break
        for what in filter(None, options.faults.split(",")):
            fleet.fault(what)
        if options.hostile:
            fleet.attack(held)
        if options.drop:
            fleet.drop()
        elif options.restart != "none":
            for _ in range(options.crashes - 1):
                fleet.restart(held, again=True)
            fleet.restart(held)
            fleet.idle()


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    if sys.argv[1:2] == ["--far-away"]:
        asyncio.run(far_away(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])))
    main()
