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
COUNTERS = {"bytes_acked": "ackedBytes", "busy": "busyMs", "rwnd_limited": "receiveLimitedMs",
            "sndbuf_limited": "sendLimitedMs", "retrans": "retransmits"}
METRICS = (*COUNTERS, "bytes_sent", "notsent", "cwnd", "mss", "snd_wnd")
MAX_OUTPUT = 128 * 1024
MAX_PROGRESS_SAMPLES = 220


def snapshot(output):
    """Index the two directions in memory. Only numeric counters leave the fixture."""
    require(len(output) <= MAX_OUTPUT, "TCP sample too large")
    records = {}
    require(output.isascii(), "Invalid TCP sample")
    for line in output.decode("ascii").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "ESTAB":
            parts.pop(0)
        require(len(parts) >= 4 and len(line) <= 8192
                and all(q.isdecimal() and len(q) <= 18 for q in parts[:2]),
                "Invalid TCP sample")
        local, peer = parts[2:4]
        endpoint = f"{LOOPBACK}:{PORT}"
        direction = "toExit" if local == endpoint else "toRelay"
        other = peer if local == endpoint else local
        host, _, port = other.rpartition(":")
        require((local == endpoint) != (peer == endpoint) and host == LOOPBACK
                and port.isdecimal() and len(port) <= 5 and 0 < int(port) <= 65535, "Unexpected TCP sample")
        fields = {"_recv_q": int(parts[0]), "_send_q": int(parts[1])}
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


def wire_bytes(before, after):
    """What the kernel sent each way on all device connections, control and data.
    This has TLS records and retransmissions, not headers.

    Do not pick out the data connection by volume: a call with a small body can
    send more on control. Opting in also adds to OPEN, which is on control."""
    require(before and before.keys() == after.keys(), "TCP flow set changed")
    ports = {port for port, _ in before}
    sent = {port: [after[port, d].get("bytes_sent", 0) - before[port, d].get("bytes_sent", 0) for d in DIRECTIONS]
            for port in ports if all((port, d) in before for d in DIRECTIONS)}
    require(len(sent) == len(ports) and min(map(min, sent.values())) >= 0, "Incomplete TCP byte counters")
    totals = dict(zip(DIRECTIONS, map(sum, zip(*sent.values()))))
    require(min(totals.values()) > 0, "No TCP bytes on the device connections")
    return totals


def _delta(row, baseline):
    return {label: row.get(key, 0) - baseline.get(key, 0) for key, label in COUNTERS.items()}


def _progress(timed, tail, selected, origin_ns, end_ns, drain_end_ns):
    # Reuse the selected data connection and the first timed counters as a
    # single baseline. An ACK is TCP progress only, never an origin receipt.
    baseline = timed[0][2]

    def point(at, values):
        record = {"offsetMs": round((at - origin_ns) / 1e6, 3)}
        for side, peer in (("toExit", "toRelay"), ("toRelay", "toExit")):
            current = values[selected, side]
            record[side] = dict(
                **_delta(current, baseline[selected, side]),
                notsentBytes=current.get("notsent", 0),
                sendWindowBytes=current.get("snd_wnd"),
                sendQBytes=current["_send_q"],
                peerRecvQBytes=values[selected, peer]["_recv_q"],
            )
        return record

    progress = {"timed": [point(a, values) for a, _, values in timed], "drain": []}
    # Teardown must never erase or extend the timed aggregate. Stop at
    # the first ambiguous transition, including one across the boundary.
    _, previous_end, previous = timed[-1]
    for a, b, values in tail:
        if a <= previous_end or a > b:
            progress["drainStop"] = "nonsequential"
            break
        if values.keys() != baseline.keys():
            progress["drainStop"] = "socket_change"
            break
        if any(values[selected, side].get(key, 0) < previous[selected, side].get(key, 0)
               for side in DIRECTIONS for key in COUNTERS):
            progress["drainStop"] = "counter_regression"
            break
        previous_end, previous = b, values
        if a >= end_ns:  # Keep samples straddling the boundary out of both phases.
            progress["drain"].append(point(a, values))
    if drain_end_ns > end_ns and not progress["drain"]:
        progress.setdefault("drainStop", "no_sample")
    return progress


def reduce_samples(samples, start_ns, end_ns, *, drain_end_ns=None, origin_ns=None):
    # Discard snapshots that touch setup or teardown. The 30 s POST workload
    # has no planned rotation. A changed socket set invalidates the sample.
    require(len(samples) <= MAX_PROGRESS_SAMPLES, "Too many TCP samples")
    origin_ns = start_ns if origin_ns is None else origin_ns
    drain_end_ns = end_ns if drain_end_ns is None else drain_end_ns
    require(origin_ns <= start_ns <= end_ns <= drain_end_ns, "Invalid TCP sample boundaries")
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
        for name in COUNTERS:
            require(all(a.get(name, 0) <= b.get(name, 0) for a, b in zip(rows, rows[1:])),
                    "TCP counter moved backwards")

        delta = _delta(rows[-1], rows[0])
        require(delta["busyMs"] > 0 and all(r.get("cwnd") and r.get("mss") for r in rows),
                "Incomplete TCP diagnostics")
        result[direction] = dict(**delta,
                                 peakUnsentBytes=max(r.get("notsent", 0) for r in rows),
                                 medianCongestionBytes=median(r["cwnd"] * r["mss"] for r in rows),
                                 medianSendWindowBytes=median(r.get("snd_wnd", 0) for r in rows)
                                 if any("snd_wnd" in r for r in rows) else None)
    tail = ((a, b, rows) for a, b, rows in samples if end_ns < b <= drain_end_ns)
    return result, _progress(timed, tail, selected, origin_ns, end_ns, drain_end_ns)


@contextmanager
def observe_tcp():
    stop = Event()
    samples = []

    def collect():
        # Each 30 s run has an additional 180 s process timeout.
        while len(samples) < MAX_PROGRESS_SAMPLES and not stop.wait(1):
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
