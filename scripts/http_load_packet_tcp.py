"""Per-sender TCP_INFO for the two halves of one synthetic data connection."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import re
from statistics import median
import subprocess
from threading import Event
import time

from http_load_packet_probe import LOOPBACK, PORT, require


DIRECTIONS = ("toExit", "toRelay")
CUMULATIVE = ("bytes_acked", "busy", "rwnd_limited", "sndbuf_limited", "retrans")
METRICS = (*CUMULATIVE, "notsent", "cwnd", "mss", "snd_wnd")
MAX_OUTPUT = 128 * 1024


def snapshot(output):
    """Index the two directions in memory. Only aggregates leave the fixture."""
    require(len(output) <= MAX_OUTPUT, "TCP sample too large")
    records = {}
    require(output.isascii(), "Invalid TCP sample")
    for line in output.decode("ascii").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "ESTAB":
            parts.pop(0)
        require(len(parts) >= 4 and len(line) <= 8192 and all(q.isdecimal() for q in parts[:2]),
                "Invalid TCP sample")
        local, peer = parts[2:4]
        endpoint = f"{LOOPBACK}:{PORT}"
        direction = "toExit" if local == endpoint else "toRelay"
        other = peer if local == endpoint else local
        host, _, port = other.rpartition(":")
        require((local == endpoint) != (peer == endpoint) and host == LOOPBACK
                and port.isdecimal() and 0 < int(port) <= 65535, "Unexpected TCP sample")
        fields = {}
        for token in parts[4:]:
            name, sep, value = token.partition(":")
            if not sep or name not in METRICS:
                continue
            if name in ("busy", "rwnd_limited", "sndbuf_limited"):
                match = re.fullmatch(r"([0-9]+)ms(?:\([0-9.]+%\))?", value)
                require(match, "Invalid TCP duration")
                value = match[1]
            if name == "retrans":
                value = value.rsplit("/", 1)[-1]
            require(name not in fields and len(value) <= 18 and value.isdecimal(), "Invalid TCP metric")
            fields[name] = int(value)
        # ss omits zero counters. Control connections can be quiet.
        key = (int(port), direction)
        require(key not in records and len(records) < 16, "Invalid TCP flow count")
        records[key] = fields
    return records


def read_sample():
    # Called only after the packet lab checks the isolated network namespace
    # and drops privileges. Never collect application data or process metadata.
    endpoint = f"{LOOPBACK}:{PORT}"
    before = time.monotonic_ns()
    raw = subprocess.check_output(["ss", "-4tnHiO", "state", "established",
                                   "src", endpoint, "or", "dst", endpoint],
                                  stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    after = time.monotonic_ns()
    return before, after, snapshot(raw)


def reduce_samples(samples, start_ns, end_ns):
    # Discard snapshots that touch setup or teardown. The 30 s POST workload
    # has no planned rotation. A changed socket set invalidates the sample.
    timed = [(a, b, rows) for a, b, rows in samples if start_ns <= a <= b <= end_ns]
    require(len(timed) >= 3, "Too few TCP samples")
    require(all(b < c for (_, b, _), (c, _, _) in zip(timed, timed[1:])),
            "TCP samples were not sequential")
    first, last = timed[0], timed[-1]
    keys = set(first[2])
    require(keys and all(set(rows) == keys for _, _, rows in timed), "TCP flow set changed")
    ports = {port for port, _ in keys}
    require(keys == {(port, direction) for port in ports for direction in DIRECTIONS},
            "Incomplete TCP flow pair")
    result = {"samples": len(timed), "spanMs": round((last[1] - first[0]) / 1e6, 3)}
    selected = None
    for direction in DIRECTIONS:
        changes = {}
        for port in ports:
            key = port, direction
            changes[port] = last[2][key].get("bytes_acked", 0) - first[2][key].get("bytes_acked", 0)
        port = max(ports, key=changes.get)
        require(changes[port] > 0 and changes[port] * 2 > sum(changes.values())
                and min(changes.values()) >= 0 and (selected is None or selected == port),
                "Ambiguous TCP data connection")
        selected = port
        rows = [values[port, direction] for _, _, values in timed]
        for name in CUMULATIVE:
            require(all(a.get(name, 0) <= b.get(name, 0) for a, b in zip(rows, rows[1:])),
                    "TCP counter moved backwards")

        def diff(name):
            return rows[-1].get(name, 0) - rows[0].get(name, 0)

        require(diff("busy") > 0 and all(r.get("cwnd") and r.get("mss") for r in rows),
                "Incomplete TCP diagnostics")
        result[direction] = dict(ackedBytes=diff("bytes_acked"), busyMs=diff("busy"),
                                 receiveLimitedMs=diff("rwnd_limited"), sendLimitedMs=diff("sndbuf_limited"),
                                 retransmits=diff("retrans"), peakUnsentBytes=max(r.get("notsent", 0) for r in rows),
                                 medianCongestionBytes=median(r["cwnd"] * r["mss"] for r in rows),
                                 medianSendWindowBytes=median(r.get("snd_wnd", 0) for r in rows)
                                 if any("snd_wnd" in r for r in rows) else None)
    return result


@contextmanager
def observe_tcp():
    stop = Event()
    samples = []

    def collect():
        # Each 30 s run has an additional 180 s process timeout.
        while len(samples) < 220 and not stop.wait(1):
            try:
                samples.append(read_sample())
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                # Preserve the HTTP results. A partial collection cannot
                # support a reliable per-socket counter difference.
                samples.clear()
                return

    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(collect)
        try:
            yield samples
        finally:
            stop.set()
            worker.result()
