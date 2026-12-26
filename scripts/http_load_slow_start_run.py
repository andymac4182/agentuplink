"""Run and observe one slow-start trial inside its own container (M6-C846)."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from pathlib import Path
import re
import socket
from statistics import median
import subprocess
import sys
import tempfile
from threading import Event
import time

from http_load_packet_probe import (
    CALLER_PORT, LOOPBACK, PORT, calibrate, check_namespace, check_tcp_defaults, counters, echo_samples,
    query, require, tcp_settings,
)
from http_load_slow_start_plan import FAR, FLOW_PORT, JITTER_MS, LINKS, STARTED, load_args

ALGORITHMS = ("cubic", "reno", "bbr")
HYSTART = ("TCPHystartTrainDetect", "TCPHystartTrainCwnd", "TCPHystartDelayDetect", "TCPHystartDelayCwnd")
RETRANSMITS = ("RetransSegs", "TCPFastRetrans", "TCPSlowStartRetrans", "TCPLostRetransmit", "TCPTimeouts",
               "TCPLossProbes")
KERNEL = (*HYSTART, *RETRANSMITS)
MAX_SAMPLES = 1500
MAX_SAMPLE_BYTES = 256 * 1024
SAMPLE_SECONDS = .2
# Refused before the exit could act on them. The caller may safely try again.
REFUSALS = frozenset(("ROTATION_FREEZE", "CONNECTION_LIMIT", "RESOURCE_EXHAUSTED", "ADMISSION_LIMIT",
                      "STREAM_LIMIT", "OWNER_NOT_READY", "DEVICE_OFFLINE", "AUTHORIZATION_UNAVAILABLE",
                      "FORBIDDEN", "DEVICE_REJECTED", "NOT_DISPATCHED"))


def parse_sockets(output):
    """Index numeric socket state by role and direction. No other text leaves this function."""
    require(len(output) <= MAX_SAMPLE_BYTES and output.isascii(), "Invalid TCP sample")
    roles = {f"{LOOPBACK}:{PORT}": "device", f"{LOOPBACK}:{CALLER_PORT}": "caller",
             f"{LOOPBACK}:{FLOW_PORT}": "flow"}
    found = {}
    for line in output.decode("ascii").splitlines():
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "ESTAB":
            parts.pop(0)
        require(len(parts) >= 5, "Invalid TCP sample")
        local, peer = parts[2:4]
        near, far = roles.get(local), roles.get(peer)
        require((near is None) != (far is None), "Unexpected TCP sample")
        client = int((peer if near else local).rpartition(":")[2])
        # Name each socket after the way its data goes. The listener is the relay's end.
        key = (near or far, client, "toExit" if near else "toRelay")
        fields = {"algorithm": next((t for t in parts[4:] if t in ALGORITHMS), None)}
        for token in parts[4:]:
            name, sep, value = token.partition(":")
            if sep and name in ("cwnd", "ssthresh", "bytes_acked"):
                fields[name] = int(value)
            elif sep and name in ("rtt", "minrtt"):
                fields[name] = float(value.partition("/")[0])
            elif sep and name == "retrans":
                fields[name] = int(value.rpartition("/")[2])
        require(key not in found and len(found) < 64, "Invalid TCP flow count")
        found[key] = fields
    return found


def parse_kernel(text):
    values = {}
    lines = text.splitlines()
    for keys, counts in zip(lines[::2], lines[1::2]):
        if keys.partition(":")[0] in ("Tcp", "TcpExt"):
            values.update(zip(keys.split()[1:], map(int, counts.split()[1:])))
    return {name: values.get(name, 0) for name in KERNEL}


def bytes_at(history, at):
    """Acknowledged bytes at a moment, on a straight line between the two nearest samples."""
    previous = None
    for when, fields in history:
        count = fields.get("bytes_acked", 0)
        if when >= at:
            if previous is None or when == at:
                return count
            share = (at - previous[0]) / (when - previous[0])
            return previous[1] + share * (count - previous[1])
        previous = when, count
    return previous[1] if previous else 0


def sender(history, start, end):
    """Describe one sending socket. Offsets are milliseconds from the timed start."""
    def offset(when):
        return round((when - start) / 1e6)

    algorithms, slow_start_end, takebacks, previous = [], None, 0, None
    for when, fields in history:
        if fields["algorithm"] and (not algorithms or algorithms[-1][1] != fields["algorithm"]):
            algorithms.append([offset(when), fields["algorithm"]])
        # `ss` leaves ssthresh out while it is still infinite.
        limit = fields.get("ssthresh")
        if limit is not None and previous is None:
            slow_start_end = dict(ms=offset(when), ssthresh=limit, cwnd=fields.get("cwnd"))
        if limit is None and previous is not None:
            slow_start_end, takebacks = None, takebacks + 1
        previous = limit
    timed = [fields for when, fields in history if start <= when <= end]
    require(timed and algorithms, "Too few TCP samples")
    before = [fields for when, fields in history if when < start]
    base = (before or timed)[-1 if before else 0].get("retrans", 0)
    return dict(algorithms=algorithms, finalAlgorithm=timed[-1]["algorithm"],
                slowStartEnd=slow_start_end, ssthreshTakenBack=takebacks,
                finalSsthresh=timed[-1].get("ssthresh"), peakCwnd=max(f.get("cwnd", 0) for f in timed),
                retransmits=timed[-1].get("retrans", 0) - base,
                ackedBytes=round(bytes_at(history, end) - bytes_at(history, start)),
                kernelMinRttMs=timed[-1].get("minrtt"))


def reduce_sockets(samples, start, end, *, flow=False):
    """Pick the exit's data connection by bytes, then describe every kind of socket."""
    histories = {}
    for when, found in samples:
        for key, fields in found.items():
            histories.setdefault(key, []).append((when, fields))

    def acked(key):
        return bytes_at(histories.get(key, []), end) - bytes_at(histories.get(key, []), start)

    devices = {client for role, client, _ in histories if role == "device"}
    require(devices, "No device connection was seen")
    data = max(devices, key=lambda c: acked(("device", c, "toExit")) + acked(("device", c, "toRelay")))
    result = {way: sender(histories["device", data, way], start, end) for way in ("toExit", "toRelay")}
    # The other device sockets are the control sockets and the idle exit's.
    slowest = [max(rtts) for when, found in samples if start <= when <= end
               and (rtts := [f["rtt"] for (role, client, _), f in found.items()
                             if role == "device" and client != data and "rtt" in f])]
    result["controlRttMs"] = dict(median=round(median(slowest), 1), max=round(max(slowest), 1)) if slowest else None
    limits = [f["ssthresh"] for (role, _, _), history in histories.items() if role == "caller"
              for when, f in history if "ssthresh" in f]
    result["caller"] = dict(sockets=sum(role == "caller" for role, _, _ in histories),
                            lowestSsthresh=min(limits, default=None))
    if flow:
        key, = [key for key in histories if key[0] == "flow" and key[2] == "toExit"]
        marks = [bytes_at(histories[key], start + second * 10**9) for second in range((end - start) // 10**9 + 1)]
        result["flow"] = dict(finalAlgorithm=histories[key][-1][1]["algorithm"],
                              mbitPerSecond=[round((b - a) * 8 / 1e6, 2) for a, b in zip(marks, marks[1:])])
    return result


def kernel_delta(samples, start, end):
    """Counters for the timed part, and since the container started. They cover every socket in it."""
    before = [values for when, values in samples if when <= start]
    after = [values for when, values in samples if when <= end]
    require(before and after, "Too few kernel samples")
    return dict(timed={k: after[-1][k] - before[-1][k] for k in KERNEL}, sinceStart=dict(samples[-1][1]))


def read_sample():
    ports = [word for port in (PORT, CALLER_PORT, FLOW_PORT)
             for word in ("or", "src", f"{LOOPBACK}:{port}", "or", "dst", f"{LOOPBACK}:{port}")][1:]
    sockets = subprocess.check_output(["ss", "-4tnHiO", "state", "established", *ports],
                                      stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
    when = time.monotonic_ns()
    kernel = Path("/proc/net/snmp").read_text() + Path("/proc/net/netstat").read_text()
    return when, sockets, kernel


@contextmanager
def observe():
    """Keep raw samples in memory and read them after the load, so parsing costs the load nothing."""
    stop, samples = Event(), []

    def collect():
        while len(samples) < MAX_SAMPLES and not stop.wait(SAMPLE_SECONDS):
            try:
                samples.append(read_sample())
            except (OSError, subprocess.SubprocessError):
                continue

    with ThreadPoolExecutor(max_workers=1) as pool:
        worker = pool.submit(collect)
        try:
            yield samples
        finally:
            stop.set()
            worker.result()


def pump():
    """One bulk sender from the relay's end to the exit's end, until the container stops it."""
    with socket.create_server((LOOPBACK, FLOW_PORT)) as listener, \
            socket.create_connection((LOOPBACK, FLOW_PORT)) as reader:
        writer = listener.accept()[0]
        with ThreadPoolExecutor(max_workers=1) as pool:
            def drain():
                while reader.recv(1024 * 1024):
                    pass
            pool.submit(drain)
            block = bytes(256 * 1024)
            while True:
                writer.sendall(block)


def check_shape(link, queues):
    """Compare what the kernel reports with the plan, for one direction."""
    netem, = [q for q in queues if q["kind"] == "netem" and q["handle"] == "10:"]
    options = netem["options"]
    delay = options.get("delay", {}).get("delay", 0) * 1000
    low, high = (link.one_way_ms + extra for extra in (JITTER_MS if link.jitter else (0, 0)))
    require(options.get("limit") == 100_000 and low - .01 <= delay <= high + .01, "Incorrect link delay")
    require(abs(options.get("loss-random", {}).get("loss", 0) * 100 - link.loss_percent) < 1e-4,
            "Incorrect random loss")
    require(options.get("rate", {}).get("rate", 0) == (1_250_000_000 if link.jitter else 0),
            "Incorrect packet order setting")
    tbf = [q for q in queues if q["kind"] == "tbf" and q["handle"] == "20:"]
    require(len(tbf) == bool(link.mbit), "Unexpected bottleneck")
    if tbf:
        require(tbf[0]["options"]["rate"] == link.mbit * 125_000, "Incorrect bottleneck rate")
    return netem, tbf[0] if tbf else None


def shape_counters(link):
    result = {}
    for device, way in (("aubuf", "toRelay"), ("auback", "toExit")):
        netem, tbf = check_shape(link, query("tc", "-j", "-s", "qdisc", "show", "dev", device))
        full = tbf["drops"] if tbf else 0
        # netem also counts what its child refused.
        result[way] = dict(packets=netem["packets"], bytes=netem["bytes"], queueDrops=full,
                           randomDrops=max(0, netem["drops"] - full))
    return result


def prepare(link):
    if link == FAR:
        return calibrate("far")
    check_namespace("access")  # The shaped links use the same two pairs.
    check_tcp_defaults("wide", tcp_settings())
    shape = LINKS[link]
    shape_counters(shape)
    # Loss can delay one echo. The median of three still shows the link.
    low = 2 * shape.one_way_ms
    delayed = (low * .97, low + 60 + (2 * JITTER_MS[1] if shape.jitter else 0))
    return dict(tcpControlMs=echo_samples(PORT - 1, socket.SOCK_STREAM, allow_loss=False),
                tcpDelayedMs=echo_samples(PORT, socket.SOCK_STREAM, allow_loss=False, delayed=delayed))


def drops(link, before):
    if link == FAR:
        after = counters("far")
        return dict(both=dict(packets=after["packets"] - before["packets"], bytes=after["bytes"] - before["bytes"],
                              queueDrops=after["drops"] - before["drops"], randomDrops=0))
    after = shape_counters(LINKS[link])
    return {way: {k: n - before[way][k] for k, n in values.items()} for way, values in after.items()}


def summarize_calls(trial, report):
    """Keep fixed error names and numbers from the load report."""
    step, = report["steps"]
    errors = {code: count for code, count in step["errors"].items() if re.fullmatch(r"[A-Z0-9_]{1,48}", code)}
    answered = {bucket["second"]: bucket["ok"] for bucket in step["intervals"]}
    return dict(attempted=step["attempted"], answered=step["ok"], elapsedMs=round(step["elapsedMs"], 1),
                refused=sum(n for code, n in errors.items() if code in REFUSALS),
                otherFailures=sum(n for code, n in errors.items() if code not in REFUSALS), errors=errors,
                answeredPerSecond=[answered.get(i, 0) for i in range(trial["seconds"])],
                p50Ms=step["latencyMs"]["p50"], p99Ms=step["latencyMs"]["p99"],
                failures=sorted(f for f in step["failures"] if re.fullmatch(r"[A-Z0-9_]{1,48}", f)),
                recoveries=(step.get("recoveries") or {}).get("a"), tcpStart=step.get("tcpStart"))


class Broken(Exception):
    """The trial started and then failed. The setting may be the reason, so the trial counts."""

    def __init__(self, reason, calls=None):
        super().__init__(reason)
        self.result = dict(broken=reason, calls=calls)


def measure(trial, calibration, before):
    link = trial["link"]
    shape = LINKS.get(link)
    flow, stopped = None, False
    with tempfile.TemporaryDirectory(dir="/tmp") as root, observe() as raw:
        if shape and shape.flow:
            flow = subprocess.Popen([sys.executable, "-IB", "scripts/http_load_packet_run.py", "slow-start-flow", "-"],
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            path = Path(root) / "trial"
            command = [sys.executable, "-IB", "scripts/http-load.py", "local", "--bin-dir", "/usr/local/bin",
                       "--out", str(path), "--connection", "h2", "--selector", "a", "--path-timing",
                       "--device-port", str(PORT), *(["--caller-port", str(CALLER_PORT)] if link == FAR else []),
                       *load_args(trial)]
            try:
                code = subprocess.run(command, stdout=sys.stderr, timeout=trial["seconds"] + 180).returncode
                report = json.loads((path / "report.json").read_bytes())
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                raise Broken("LOAD_UNFINISHED") from error
            stopped = flow is not None and flow.poll() is not None
        finally:
            if flow:
                flow.kill()
                flow.wait()
    if code not in (0, 1) or not report["steps"]:
        raise Broken("NO_LOAD")
    calls = None
    try:
        calls = summarize_calls(trial, report)
        if "WARMUP" in report["steps"][0]["failures"]:
            raise Broken("WARMUP", calls)
        if stopped:
            raise Broken("FLOW_STOPPED", calls)
        return dict(calls=calls, **figures(trial, report, raw, before, flow is not None), calibration=calibration)
    except (OSError, LookupError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, RuntimeError) else "Could not read the measurement", file=sys.stderr)
        raise Broken("MEASUREMENT", calls) from error


def figures(trial, report, raw, before, flow):
    require(len(report["steps"]) == 1 and report["tcpSlowStart"] == trial["arm"]
            and report["tunnelTransport"] == trial["transport"], "Unexpected load report")
    step = report["steps"][0]
    start = step["testResourceStartNs"]
    end = start + min(trial["seconds"] * 10**9, int(step["elapsedMs"] * 1e6))
    samples = [(when, parse_sockets(sockets)) for when, sockets, _ in raw]
    return dict(sockets=reduce_sockets(samples, start, end, flow=flow),
                kernel=kernel_delta([(when, parse_kernel(text)) for when, _, text in raw], start, end),
                link=drops(trial["link"], before), samples=len(raw), binarySha256=report["binarySha256"])


def main(text):
    """Print one line when the link is ready, and one with the result. Only what comes before is setup."""
    def say(value):
        print(json.dumps([trial["tag"], value], separators=(",", ":"), allow_nan=False), flush=True)

    trial = json.loads(text)
    calibration = prepare(trial["link"])
    before = counters("far") if trial["link"] == FAR else shape_counters(LINKS[trial["link"]])
    say(STARTED)
    try:
        say(measure(trial, calibration, before))
    except Broken as error:
        say(error.result)
