"""Unprivileged observations inside the isolated packet-test container."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import socket
from statistics import median
import subprocess
import sys
import threading
import time

from http_load_packet_plan import CALLER_MODES, ONE_WAY_MS, TCP_LIMITS

PORT = 26318
CALLER_PORT = PORT + 1
LOOPBACK = "127.0.0.1"
LINKS = ("lo", "aubuf", "auin")
EXTRA_LINKS = ("auback", "aubackin")
FALLBACK_TUNNELS = ("tunl0", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6_vti0", "sit0",
                    "ip6tnl0", "ip6gre0")


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def query(*command):
    return json.loads(subprocess.check_output(command, timeout=5))


def check_namespace(mode):
    require(mode in ("delay", "loss", "access", *TCP_LIMITS), "Unknown test mode")
    require(sys.platform == "linux" and os.geteuid() != 0, "Expected an unprivileged Linux process")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    require(int(status["CapEff"], 16) == 0 and int(status["NoNewPrivs"]) == 1,
            "The load process still has privileges")
    expected = LINKS[:1] if mode == "direct" else LINKS + (EXTRA_LINKS if mode == "access" else ())
    links = query("ip", "-j", "addr", "show")
    # Some kernels create empty fallback tunnels even with --network none.
    # Only ignore these if down and unnumbered.
    present = {row["ifname"] for row in links
               if row["ifname"] not in FALLBACK_TUNNELS
               or "UP" in row.get("flags", []) or row.get("addr_info")
               or row.get("operstate") != "DOWN"}
    require(present == set(expected), "Unexpected network interface")
    require(not any(row.get("addr_info") for row in links if row["ifname"] != "lo"),
            "Expected unnumbered virtual links")
    for family in ("-4", "-6"):
        require(not query("ip", family, "-j", "route", "show"), "Unexpected route in the test network")


def tcp_settings():
    settings = {}
    for name in ("tcp_wmem", "tcp_rmem", "tcp_limit_output_bytes", "tcp_moderate_rcvbuf"):
        path = Path("/proc/sys/net/ipv4", name)
        if path.is_file():
            settings[name] = list(map(int, path.read_text().split()))
    return settings


def check_tcp_defaults(mode, settings):
    """Verify the requested triples. Other kernel defaults remain observations."""
    if mode not in TCP_LIMITS:
        return
    require(isinstance(settings, dict)
            and all(settings.get(key) == values and all(type(n) is int for n in settings[key])
                    for key, values in TCP_LIMITS[mode].items()),
            f"Unexpected TCP auto-tuning ceilings for {mode}")


def check_queue(options, mode, direction):
    delay = options.get("delay", {})
    require(options.get("limit") == 16384 and abs(delay.get("delay", 0) - ONE_WAY_MS.get(mode, 100) / 1000) < 1e-6
            and delay.get("jitter", 0) == 0,
            "Expected a 16,384 packet queue with the fixed delay of this link")
    loss = options.get("loss-random", {}).get("loss", 0)
    require(abs(loss - (.001 if mode == "loss" else 0)) < 1e-6, "Incorrect random loss setting")
    expected = {"toRelay": 2_500_000, "toExit": 12_500_000} if mode == "access" else {}
    require(options.get("rate", {}).get("rate", 0) == expected.get(direction, 0),
            "Incorrect link rate setting")


def counters(mode):
    keys = ("bytes", "packets", "drops", "overlimits", "requeues")
    stats = dict.fromkeys(keys, 0) if mode == "direct" else {}
    devices = {"access": [("aubuf", "toRelay")], "direct": []}.get(mode, [("aubuf", "")])
    if mode == "access":
        devices.append(("auback", "toExit"))
    for device, direction in devices:
        queues = query("tc", "-j", "-s", "qdisc", "show", "dev", device)
        netem, = [q for q in queues if q["kind"] == "netem" and q["handle"] == "10:"]
        check_queue(netem["options"], mode, direction)
        for key in keys:
            stats[key] = stats.get(key, 0) + netem[key]
            if direction:
                stats[f"{direction}_{key}"] = netem[key]
    groups = {
        "Tcp": ("OutSegs", "RetransSegs", "InErrs"),
        "Udp": ("OutDatagrams", "InDatagrams", "InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts"),
        "TcpExt": ("TCPTimeouts", "TCPRcvQDrop", "ListenDrops"),
    }
    for name in ("snmp", "netstat"):
        lines = Path("/proc/net", name).read_text().splitlines()
        for keys, values in zip(lines[::2], lines[1::2], strict=True):
            proto = keys.partition(":")[0]
            if proto in groups:
                data = dict(zip(keys.split()[1:], map(int, values.split()[1:]), strict=True))
                stats.update({proto + k: data[k] for k in groups[proto] if k in data})
    for link in query("ip", "-s", "-j", "link", "show"):
        for side, counts in link.get("stats64", link.get("stats", {})).items():
            for key in ("packets", "dropped", "errors"):
                stats[f"{link['ifname']}_{side}_{key}"] = counts[key]
    return stats


def echo_samples(port, protocol, *, allow_loss, one_way_ms=100, delayed=None):
    tcp = protocol == socket.SOCK_STREAM
    samples = []
    with socket.socket(type=protocol) as listener, socket.socket(type=protocol) as client:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.settimeout(3)
        client.settimeout(3)
        listener.bind((LOOPBACK, port))
        if tcp:
            listener.listen(1)
        client.connect(listener.getsockname())
        peer = listener.accept()[0] if tcp else listener
        with peer:
            peer.settimeout(3)
            if tcp:
                for end in (client, peer):
                    end.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for i in range(6 if allow_loss and not tcp else 3):
                token = bytes([i])
                start = time.monotonic_ns()
                client.sendall(token)
                try:
                    if tcp:
                        peer.sendall(peer.recv(1))
                    else:
                        body, address = peer.recvfrom(2)
                        peer.sendto(body, address)
                    require(client.recv(1 if tcp else 2) == token, "Echo mismatch")
                except TimeoutError:
                    if allow_loss and not tcp:
                        continue
                    raise
                samples.append(round((time.monotonic_ns() - start) / 1e6, 3))
                if len(samples) == 3:
                    break
    observed = median(samples) if samples else 0
    trip = 2 * one_way_ms if port in (PORT, CALLER_PORT) else 0
    low, high = (delayed or (.975 * trip, 1.3 * trip + 5)) if trip else (0, 20)
    ok = low <= observed <= high if trip else 0 < observed < 20
    require(len(samples) == 3 and ok, "Check the delayed and undelayed echo round trips")
    return samples


def measure_rate(outbound, speed, count):
    # Delay and rate are independent per direction. Skip the first and last
    # 50 packets. Include the IPv4 and UDP headers in the bit rate.
    key = "toRelay_packets" if outbound else "toExit_packets"
    with socket.socket(type=socket.SOCK_DGRAM) as relay, socket.socket(type=socket.SOCK_DGRAM) as exit_node:
        relay.bind((LOOPBACK, PORT))
        exit_node.bind((LOOPBACK, 0))
        relay.connect(exit_node.getsockname())
        exit_node.connect(relay.getsockname())
        sender, receiver = (exit_node, relay) if outbound else (relay, exit_node)
        # Give the calibration reader room for host scheduling pauses, subject
        # to the kernel's existing ceiling. Workload sockets are untouched.
        receiver.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 * 1024 * 1024)
        sender.settimeout(4)
        receiver.settimeout(4)
        before = counters("access")
        padding = bytes(1196)
        for i in range(count):
            require(sender.send(i.to_bytes(4, "big") + padding) == 1200, "Short UDP calibration send")
        times = []
        for i in range(count):
            body = receiver.recv(1201)
            times.append(time.monotonic_ns())
            require(len(body) == 1200 and int.from_bytes(body[:4], "big") == i,
                    f"UDP calibration gap at packet {i} of {count} for {key}")
        after = counters("access")
    measured_count = after[key] - before[key]
    lost = after["drops"] - before["drops"]
    require(measured_count == count and not lost,
            f"Expected {count} {key} during calibration, saw {measured_count} with {lost} drops")
    measured = (count - 101) * 1228 * 8 * 1000 / (times[-51] - times[50])
    require(.90 <= measured / speed <= 1.06, "Link rate outside calibration range")
    return round(measured, 3)


def calibrate(mode):
    check_namespace(mode)
    if mode in TCP_LIMITS:
        check_tcp_defaults(mode, tcp_settings())
    timings = {}
    for port, path in ((PORT - 1, "Control"), (PORT, "Delayed"),
                       *(((CALLER_PORT, "Caller"),) if mode in CALLER_MODES else ())):
        for kind, protocol in (("udp", socket.SOCK_DGRAM), ("tcp", socket.SOCK_STREAM)):
            timings[kind + path + "Ms"] = echo_samples(
                port, protocol, allow_loss=mode == "loss" and port == PORT, one_way_ms=ONE_WAY_MS.get(mode, 100))
    time.sleep(.65)
    if mode == "access":
        timings["toRelayMbitSec"] = measure_rate(True, 20, 1250)
        timings["toExitMbitSec"] = measure_rate(False, 100, 5000)
    return timings


def observe_clock(history, stop, start):
    previous = None
    while not stop.is_set() and len(history) < 300:
        before = time.monotonic_ns()
        wall = time.time_ns()
        after = time.monotonic_ns()
        if after - before < 200_000:
            now = (before + after) // 2
            if previous is not None:
                elapsed = now - previous[0]
                delta = wall - previous[1]
                if abs(delta - elapsed) > 2_000_000 or delta < 0:
                    history.append(dict(atMs=(now - start) // 1_000_000, elapsedUs=elapsed // 1000,
                                        wallStepUs=(delta - elapsed) // 1000, backward=delta < 0))
            previous = (now, wall)
        stop.wait(.008)


@contextmanager
def clock_observer():
    history, stop = [], threading.Event()
    start = time.monotonic_ns()
    thread = threading.Thread(target=observe_clock, args=(history, stop, start), daemon=True)
    thread.start()
    try:
        yield start, history
    finally:
        stop.set()
        thread.join(timeout=1)
