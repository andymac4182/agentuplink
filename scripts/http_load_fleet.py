"""Bounded local fleet fixture for http-load.py.

Only the disposable stack can invoke this helper. The two active CLI exits
share the relay with real SDK sessions, each with a different key and grant.
No configuration, authority data, token, or process output goes into reports.
"""

import argparse
from contextlib import contextmanager
from dataclasses import replace
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import sys
import time
import tomllib
import uuid


def add_population_options(command):
    command.add_argument("--connected", type=int, required=True, help="total live exits, including A and B")
    command.add_argument("--registered", type=int, help="catalog size including offline exits, default connected")
    command.add_argument("--connect-rate", type=int, default=200, help="maximum new SDK sessions/s")
    command.add_argument("--connect-concurrency", type=int, default=32)
    command.add_argument("--idle-seconds", type=int, default=10)
    command.add_argument("--observe", action="store_true", help="also validate the fleet recovery snapshot before serving")
    command.add_argument("--rebuild-index", action="store_true", help="test an offline group index rebuild on this fixture")
    command.add_argument("--check-catalog-routes", action="store_true",
                         help="verify the full catalog's direct and group route index before serving")


def validate_population(command, fleet):
    if fleet.registered is None:
        fleet.registered = fleet.connected
    if not 3 <= fleet.connected <= fleet.registered <= 25000:
        command.error("Use 3 to 25,000 connected exits and at most 25,000 total registrations.")
    if not 1 <= fleet.connect_rate <= 1000 or not 1 <= fleet.connect_concurrency <= 256:
        command.error("Use 1 to 1,000 starts/s and 1 to 256 concurrent connections.")
    if not 0 <= fleet.idle_seconds <= 120 or fleet.connected > fleet.connect_rate * 600:
        command.error("Use 0 to 120 idle seconds and a ramp of at most 600 seconds.")


def parse(parser, argv):
    command = argparse.ArgumentParser(prog=f"{parser.prog} fleet", allow_abbrev=False,
        description="Hold real exit connections on loopback while testing a busy exit or its pair.",
        epilog=f"To interrupt one transfer with the fleet connected, see {parser.prog} fleet recovery --help.")
    add_population_options(command)
    command.add_argument("--payload", choices=["small", "medium", "upload", "download", "all"], default="small",
                         help="one profile, or all four profiles on the same provisioned fleet")
    command.add_argument("--selector", choices=["a", "group"], default="a")
    command.add_argument("--seconds", type=int, default=60)
    command.add_argument("--followup-seconds", type=int,
                         help="duration of each later profile when --payload all (default: 60)")
    command.add_argument("--concurrency", type=int, default=16)
    command.add_argument("--generator-workers", type=int, default=3)
    command.add_argument("--rate", type=int, default=1500, help="caller starts per second")
    command.add_argument("--min-rps", type=float, default=1000, help="required total verified goodput")
    command.add_argument("--min-exit-rps", type=float,
                         help="also require this verified rate from each selected exit independently")
    command.add_argument("--require-rotation", action="store_true")
    command.add_argument("--http-window-kib", choices=[512, 1024], type=int)
    command.add_argument("--http-open-profile", choices=["small-256"],
                         help="set the matched 256-stream profile (local timed fleet only)")
    command.add_argument("--http-window-large-pool", action="store_true",
                         help="negotiate a 32 MiB HTTP pool with --http-window-kib")
    command.add_argument("--http-open-reservations", action="store_true",
                         help="request single-round-trip openings for warm bodyless proxy reads")
    command.add_argument("--min-early-percent", type=int,
                         help="minimum percentage of eligible requests with DATA before OPENED")
    command.add_argument("--redis-probe", action="store_true",
                         help="time direct fixture Redis PINGs and timer wakeups during measurements")
    command.add_argument("--tunnel-rtt-ms", type=int, default=0,
                         help="add 0 to 350 ms round-trip to local busy exit sockets")
    command.add_argument("--bin-dir", type=Path)
    command.add_argument("--out", type=Path)
    fleet = command.parse_args(argv)
    validate_population(command, fleet)
    if fleet.payload != "all" and fleet.followup_seconds is not None:
        command.error("Use --followup-seconds only with --payload all.")
    if fleet.followup_seconds is None:
        fleet.followup_seconds = 60
    if not 1 <= fleet.followup_seconds <= 600:
        command.error("Use --followup-seconds from 1 to 600 seconds.")
    profiles = ",".join(("small", "medium", "upload", "download")) if fleet.payload == "all" else fleet.payload
    args = parser.parse_args(["local", "--connection", "h2", "--profiles", profiles,
                              "--selector", fleet.selector, "--warmup", str(min(64, fleet.rate)),
                              "--seconds", str(fleet.seconds), "--steps", str(fleet.concurrency),
                              "--generator-workers", str(fleet.generator_workers), "--rate", str(fleet.rate),
                              "--min-rps", str(fleet.min_rps), "--path-timing"])
    args.fleet = fleet
    args.min_exit_rps = fleet.min_exit_rps
    args.http_window_kib = fleet.http_window_kib
    args.http_open_profile = fleet.http_open_profile
    args.http_window_large_pool = fleet.http_window_large_pool
    args.http_open_reservations = fleet.http_open_reservations
    args.min_early_percent = fleet.min_early_percent
    args.tunnel_rtt_ms = fleet.tunnel_rtt_ms
    args.redis_probe = fleet.redis_probe
    args.require_rotation, args.bin_dir, args.out = fleet.require_rotation, fleet.bin_dir, fleet.out
    return args


def listener_capacity(concurrency):
    return max(64, 4 * concurrency)


TUNNEL_DELAY_QUEUE_MIB = 64
TUNNEL_DELAY_DIRECTIONS = 2
TUNNEL_DELAY_SOCKETS = 6


def budget(count, concurrency, *, tunnel_rtt_ms=0):
    """Mirror listener_descriptor_demand for this WebSocket-only relay.

    Include both listener pools and refusal margins, the replacements of rotations,
    and extra files for Redis, metrics, the fixture and the caller.
    """
    descriptors = 2 * count + max(8, replacement_slots(count)) + 2 * (listener_capacity(concurrency) + 16) + 1024
    ports = descriptors + (2 * count + 9) // 10
    memory = 1024 + 2 * count
    if tunnel_rtt_ms:
        # delayed_tunnel covers two busy exits, with two steady sockets and
        # one rotation socket per exit. Each direction is bounded to 64 MiB.
        memory += TUNNEL_DELAY_QUEUE_MIB * TUNNEL_DELAY_DIRECTIONS * TUNNEL_DELAY_SOCKETS
    return dict(processFiles=descriptors, systemFiles=2 * descriptors,
                ephemeralPorts=ports, memoryMiB=memory,
                diskMiB=512 + (count + 19) // 20)


def _sysctl(name):
    return int(subprocess.check_output(["/usr/sbin/sysctl", "-n", name], timeout=4))


def linux_memory_ceiling(available, membership, root):
    """Clamp MemAvailable to visible cgroup v2 budgets, in MiB."""
    current = root
    # Namespaced mounts may expose only the root, or relative parent
    # references. Never resolve a membership outside the mounted tree.
    for line in membership.splitlines():
        if line.startswith("0::/"):
            parts = Path(line[3:]).parts[1:]
            if ".." not in parts:
                current = root.joinpath(*parts)
            break
    while True:
        try:
            limit = (current / "memory.max").read_text().strip()
            if limit != "max":
                used = int((current / "memory.current").read_text())
                available = min(available, max(0, int(limit) - used) // (1024 * 1024))
        except (FileNotFoundError, PermissionError):
            # An ancestor can still apply even if this level is hidden.
            pass
        if current == root:
            return available
        current = current.parent


def linux_file_headroom(counters):
    allocated, unused, maximum = map(int, counters.split())
    return max(0, maximum - max(0, allocated - unused))


def preflight(fleet, helper, require):
    import resource
    require(helper.is_file() and os.access(helper, os.X_OK),
            "Build the matching Rust example with cargo build --locked --release -p tunnel-test-harness --example http_fleet.")
    floor = budget(fleet.connected, fleet.connect_concurrency,
                   tunnel_rtt_ms=getattr(fleet, "tunnel_rtt_ms", 0))
    soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    system_files = None
    if sys.platform.startswith("linux"):
        low, high = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
        basis = "available"
        available = int(re.search(r"^MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(), re.M)[1]) // 1024
        try:
            membership = Path("/proc/self/cgroup").read_text()
        except (FileNotFoundError, PermissionError):
            membership = ""
        limited = linux_memory_ceiling(available, membership, Path("/sys/fs/cgroup"))
        if limited < available:
            available, basis = limited, "cgroup"
        try:
            system_files = linux_file_headroom(Path("/proc/sys/fs/file-nr").read_text())
        except (FileNotFoundError, PermissionError):
            pass
    elif sys.platform == "darwin":
        low, high = (_sysctl(f"net.inet.ip.portrange.{key}") for key in ("first", "last"))
        soft = min(soft, _sysctl("kern.maxfilesperproc")) if soft >= 0 else _sysctl("kern.maxfilesperproc")
        system_files = max(0, _sysctl("kern.maxfiles") - _sysctl("kern.num_files"))
        basis = "physical"
        available = _sysctl("hw.memsize") // (1024 * 1024)
    else:
        require(False, "Use a dedicated Linux host or a small local macOS fixture.")
    free = shutil.disk_usage("/tmp").free // (1024 * 1024)
    require(soft == resource.RLIM_INFINITY or soft >= floor["processFiles"],
            f"Raise the open file limit to at least {floor['processFiles']} for this test.")
    require(system_files is None or system_files >= floor["systemFiles"],
            f"This loopback test needs at least {floor['systemFiles']} spare system file handles.")
    require(high - low + 1 >= floor["ephemeralPorts"],
            f"This ramp needs an ephemeral port range of at least {floor['ephemeralPorts']}. Use an isolated host.")
    require(available >= floor["memoryMiB"] and free >= floor["diskMiB"],
            f"Reserve at least {floor['memoryMiB']} MiB memory and {floor['diskMiB']} MiB temporary disk for this run.")
    return dict(fileLimit=soft, portRange=high-low+1, memoryMiB=available, memoryBasis=basis,
                systemFilesChecked=system_files is not None, freeDiskMiB=free, floor=floor)


FAILED_COUNT_FIELDS = ("connected", "ready", "not_ready", "startup_count", "session_changes",
                       "socket_timeouts", "recoveries_sum", "rotated", "rotatedSinceVerification")


def failed_counts(status):
    """Return only bounded scalar counters that are safe to put in a report."""
    if not isinstance(status, dict):
        return {}
    return {key: value for key in FAILED_COUNT_FIELDS
            if type(value := status.get(key)) is int and 0 <= value < 2**53}


def valid_snapshot(status, expected, require, *, verify=False, rotation=False):
    fields = {"connected", "ready", "not_ready", "rotations_min", "rotations_max", "rotations_sum",
              "rotated", "recoveries_min", "recoveries_max", "recoveries_sum", "session_changes",
              "socket_timeouts", "candidates", "startup_count", "startup_latency_ms_min",
              "startup_latency_ms_p50", "startup_latency_ms_p95", "startup_latency_ms_max",
              "startup_latency_ms_sum"}
    allowed = fields | ({"verificationMs", "leases", "rotatedSinceVerification"} if verify else {"elapsedMs"})
    require(isinstance(status, dict) and (status.keys() == allowed if verify else fields <= status.keys() <= allowed) and
            all(type(v) is int and 0 <= v < 2**53 for k,v in status.items() if k != "leases"),
            "Invalid aggregate fleet counters.")
    if verify:
        lease = status.get("leases", {})
        require(isinstance(lease, dict) and set(lease) == {"verified", "minRemainingMs"}
                and all(type(v) is int and 0 < v < 2**53 for v in lease.values()) and lease["verified"] == expected,
                "Redis could not confirm every idle owner.")
    require(status["connected"] == status["ready"] == status["startup_count"] == expected and
            status["not_ready"] == status["session_changes"] == status["socket_timeouts"] == 0 and
            status["recoveries_sum"] == 0, "An idle exit lost its session or data carrier.")
    require(0 <= status["rotated"] <= expected and 0 <= status["candidates"] <= expected and
            0 <= status["rotations_min"] * expected <= status["rotations_sum"] <= status["rotations_max"] * expected and
            status["recoveries_min"] == status["recoveries_max"] == 0 and
            (not verify or status["rotatedSinceVerification"] <= status["rotated"]),
            "Inconsistent fleet counts.")
    if rotation:
        require(verify, "A rotation check needs a full Redis verification.")
        require(status["rotated"] == status["rotatedSinceVerification"] == expected and status["rotations_min"] >= 1,
                "A scheduled replacement was not observed on every idle exit.")
    return status


CATALOG_ROUTE_FIELDS = {"devices", "groups", "members", "elapsedMs"}


def validate_catalog_routes(status, registered, require):
    """Validate the bounded aggregate route-index check returned by the worker."""
    require(isinstance(status, dict) and set(status) == CATALOG_ROUTE_FIELDS and
            all(type(value) is int and 0 <= value < 2**53 for value in status.values()) and
            status["devices"] == registered and
            status["members"] == expected_edges(registered) and
            status["groups"] * 2 == status["members"] and
            status["elapsedMs"] <= 300_000,
            "Invalid fleet catalog route verification.")
    return status


def active_exits(initial, latest, require, *, recovery=False):
    """Check each active session against the start of the ramp. Export counts only."""
    require(set(initial) == set(latest) == {"a", "b"}, "Both active exits must be present.")
    counts = {}
    for label in ("a", "b"):
        first, last = initial[label], latest[label]
        expected = int(recovery and label == "a")
        require(first[:2] == last[:2] and last[2] - first[2] >= expected and
                first[3] == 0 and last[3] == expected,
                "An active exit changed session or reported an unexpected recovery count.")
        counts[label] = last[2] - first[2]
    return counts


def expected_edges(registered):
    # Two named exits, then slots 1 and 2 in each four-SDK block.
    # A trailing block only forms a pair when both slots are registered.
    complete, trailing = divmod(registered - 2, 4)
    return 2 + 2 * (complete + int(trailing >= 3))


def probe_routes(connected, registered, direct, group, require):
    """The SDK sample includes independents and both members of a separate pair."""
    count = min(connected, 4)
    for index in range(count):
        require(direct(index) == f"fleet-{index}", "A direct SDK probe did not reach the selected exit.")
    expected = {f"fleet-{i}" for i in (1, 2) if i < count and registered >= 3}
    replies = set()
    calls = 0
    while replies != expected and calls < 8:
        label = group()
        require(label in expected, "The SDK group probe returned an unexpected exit or did not answer.")
        replies.add(label)
        calls += 1
    require(replies == expected, "The SDK group probe did not reach every online member.")
    return dict(individual=count, members=len(replies), groupCalls=calls)


def established_tunnels(lines, port):
    """Count only this fresh IPv4 loopback listener's accepted sockets."""
    local = f"0100007F:{port:04X}"
    count = 0
    for line in lines:
        fields = line.split(None, 4)
        if len(fields) >= 4 and fields[1] == local and fields[2].startswith("0100007F:") and fields[3] == "01":
            count += 1
    return count


def replacement_slots(connected):
    """The data sockets that rotations may add: the relay's
    `scheduled_rotations_preparing`, for a `max_devices` of `connected`."""
    return min(connected, max(8, min(256, (connected + 127) // 128)))


def check_tunnels(sample, read_count, connected, require):
    # Linux walks a changing table. A scan can miss or double-count a
    # handover. Preserve all attempts and require a count inside the
    # actual listener budget, even at the payload boundaries.
    lower = 2 * connected
    upper = lower + replacement_slots(connected)
    scans = sample["establishedSocketScans"] = []
    for _ in range(3):
        count = read_count()
        scans.append(count)
        if lower <= count <= upper:
            sample["establishedDeviceSockets"] = count
            return
    require(False, "Established sockets disagree with fleet session count.")


MAINTENANCE_ERRORS = ("identityLookupErrors", "identityTimeouts", "renewErrors", "unknownOwnerWrites",
                      "unknownOwnerReadbacks", "authoritySessionClosures")


def check_ingress_history(ramp, steps, connected, require):
    """One fresh local relay supplies the ramp and all measured stages."""
    previous = ramp.get("ingressHighWater")
    limit = 2 * connected + replacement_slots(connected)
    for step in steps:
        gauges = step["metrics"]["sampled"]
        if previous is None and "deviceIngressHighWater" not in gauges:
            continue  # Older relay throughout.
        high = gauges.get("deviceIngressHighWater")
        require(isinstance(high, dict) and type(previous) is int and
                type(high.get("min")) is int and type(high.get("max")) is int and
                previous <= high["min"] <= high["max"] <= limit and
                high["max"] >= gauges["deviceIngressPermits"]["max"],
                "Inconsistent fleet ingress high-water mark.")
        previous = high["max"]


def check_maintenance(metrics, connected, seconds, require):
    # The local stack uses a 30 s lease. A complete lease interval must
    # include renewal work for every session, in addition to periodic
    # identity checks. The checkpoint reads verify the exact owners.
    m = metrics["optional"]["maintenance"]
    errors = [m[key] for key in MAINTENANCE_ERRORS]
    counters = (m["ticks"], m["tickMicroseconds"], m["maxTickMicroseconds"],
                m["dueDispatches"], m["identityRechecks"], m["oldestLeaseAgeMs"]["max"],
                m["queued"]["max"], m["inFlight"]["max"])
    require(all(type(n) is int and n == 0 for n in errors) and
            all(type(n) is int and 0 <= n < 2**53 for n in counters) and
            m["queued"]["max"] <= connected and m["inFlight"]["max"] <= 64 and
            m["oldestLeaseAgeMs"]["max"] < 30_000 and
            (seconds < 30 or (m["ticks"] > 0 and m["dueDispatches"] >= connected and
                              m["identityRechecks"] > 0)),
            "Fleet maintenance exceeded its bounds or stopped making progress.")


def read_reply(stream, deadline, require, *, progress=None):
    """Read bounded progress and one result under a single absolute deadline."""
    raw = bytearray()
    completed = 0
    while True:
        while b"\n" not in raw:
            remaining = deadline - time.monotonic()
            require(remaining > 0 and select.select([stream], [], [], remaining)[0], "Fleet worker timed out.")
            chunk = os.read(stream.fileno(), 4097 - len(raw))
            require(chunk, "Fleet worker closed its output.")
            raw.extend(chunk)
            require(len(raw) <= 4096 or b"\n" in raw[:4096], "Oversized fleet response.")
        line, _, raw = raw.partition(b"\n")
        try:
            reply = json.loads(line)
        except (ValueError, UnicodeError, RecursionError):
            require(False, "Malformed fleet response.")
        require(isinstance(reply, dict) and isinstance(reply.get("counters"), dict), "Invalid fleet response.")
        if reply.get("phase") != "progress":
            require(not raw, "Unexpected data after fleet response.")
            if reply.get("phase") == "failed" and progress:
                reply["progressFloor"] = completed
            return reply
        completed += 1000
        counters = reply["counters"]
        require(progress and set(counters) == {progress[0]} and
                type(counters[progress[0]]) is int and completed == counters[progress[0]] <= progress[1],
                "Invalid fleet progress.")
        print(f"  {progress[0]} {completed:,} of {progress[1]:,} SDK exits", flush=True)


def validate_ramp(reply, connected, require):
    counters = reply["counters"]
    fields = {"sampleCount", "durationMs", "peakSessions", "peakSockets", "peakQueue", "queueCapacity",
              "peakDevicePressure", "uncertainOwners", "deviceRefusals", "registrationConflicts",
              "actorBusyMicroseconds"}
    # Older relays omit entire families. Reject partial sets before saving
    # anything, but keep well-formed failure counts for the offline report.
    for family in ({"peakSocketSlots", "peakIngressPermits"},
                   {"peakLeaseAgeMs", "peakMaintenanceQueued", "peakMaintenanceInFlight",
                    "dueDispatches", "identityRechecks", *MAINTENANCE_ERRORS}):
        if family.intersection(counters):
            fields.update(family)
    if "ingressHighWater" in counters and "peakIngressPermits" in counters:
        fields.add("ingressHighWater")
    require(reply.get("phase") == "ramp" and set(counters) == fields and
            all(type(value) is int and 0 <= value < 2**53 for value in counters.values()) and
            2 <= counters["sampleCount"] <= 903 and counters["durationMs"] > 0 and
            counters["peakDevicePressure"] <= 1 and counters["peakQueue"] <= counters["queueCapacity"] and
            counters["peakSessions"] <= connected and counters["peakSockets"] <= 3 * connected and
            counters["actorBusyMicroseconds"] <= counters["durationMs"] * 1000,
            "Invalid ramp counters.")
    return counters


@contextmanager
def observe_ramp(port, connected, data, require):
    # Stop before checking leases and the idle baseline. If startup fails,
    # keep the measured peaks and preserve the original connection error.
    command = ["node", str(Path(__file__).with_name("http-load-metrics.cjs")), "--ramp", str(port)]
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as probe:
        try:
            ack = read_reply(probe.stdout, time.monotonic() + 8, require)
            require(ack == {"phase": "watching", "counters": {}}, "Cannot start ramp sampler.")
            try:
                yield
            finally:
                failed = sys.exc_info()[0] is not None
                try:
                    probe.stdin.close()
                    reply = read_reply(probe.stdout, time.monotonic() + 8, require)
                    require(probe.wait(timeout=3) == 0, "Ramp sampler failed.")
                    data["ramp"] = validate_ramp(reply, connected, require)
                except Exception:  # preserve a connection failure if the sampler also failed
                    if not failed:
                        raise
        finally:
            if probe.poll() is None:
                probe.kill()
    r = data["ramp"]
    if "peakLeaseAgeMs" in r:
        # Sessions arrive throughout the ramp. Unlike steady traffic a full
        # renewal round for the final population is not due at the endpoint.
        require(r["peakLeaseAgeMs"] < 30_000 and r["peakMaintenanceInFlight"] <= 256 and
                r["peakMaintenanceQueued"] <= connected and all(r[key] == 0 for key in MAINTENANCE_ERRORS),
                "Lease maintenance exceeded its bounds or reported an error during the ramp.")
    # Enforce the same socket budget on every version. Older relays
    # counted slots, so persist even a failing observation for diagnosis.
    steady = 2 * connected
    limit = steady + replacement_slots(connected)
    message = "Device socket counts exceeded their bounds during the ramp."
    require(steady <= r["peakSockets"] <= limit, message)
    if "peakIngressPermits" in r:
        high = r.get("ingressHighWater", r["peakIngressPermits"])
        require(steady <= r["peakIngressPermits"] <= high <= limit and
                steady <= r["peakSocketSlots"] <= 3 * connected, message)
    require(r["peakSessions"] == connected and
            r["uncertainOwners"] == r["deviceRefusals"] == r["registrationConflicts"] == 0,
            "The ramp lost sessions, refused connections or observed owner uncertainty.")


def failure_class(value):
    # Only stable labels from the worker's typed errors may enter the report.
    allowed = {"write_unknown_timeout", "write_unknown_connection", "write_unknown_reply",
               "timeout", "io", "not_found",
               "conflict", "dns", "refused", "tls_certificate", "tls_alert", "tls", "auth", "noperm",
               "reply", "invalid_reply", "run_id_conflict", "unbound", "run_changed", "unprovisioned",
               "continuity", "persistence", "config", "catalog"}
    return value if isinstance(value, str) and value in allowed else None


def failure_code(reason):
    # Only fixed labels cross the worker boundary. No arbitrary output
    # from a process, config, credential, or parser is ever reflected.
    return {
        "invalid local fixture": "fixture",
        "local authority check failed": "catalog",
        "unexpected group membership": "group",
        "fixture PKI unavailable": "issuer",
        "unable to generate synthetic HTTP fleet certificate": "issuance",
        "unable to add synthetic HTTP fleet page": "registration page",
        "unable to add synthetic HTTP fleet owner": "user",
        "unable to add synthetic HTTP fleet device": "device",
        "unable to add synthetic HTTP fleet service": "service",
        "unable to add synthetic HTTP fleet grant": "grant",
        "fleet recovery observation failed": "recovery observation",
        "fleet credentials could not be pinned": "credentials",
        "fleet session could not connect": "connect",
        "fleet session did not become ready": "readiness",
        "owner read failed": "owner lookup",
        "owner missing": "missing owner",
        "owner changed or expired": "owner fence",
        "private profile cleanup failed": "profile cleanup",
        "fleet session could not stop": "shutdown",
        "fleet scheduled rotation count regressed": "rotation regression",
        "fleet catalog route verification failed": "catalog route verification",
        "fleet teardown deadline elapsed": "shutdown deadline",
    }.get(reason, "worker") if isinstance(reason, str) else "worker"


def idle_delta(start, end, require):
    calls = end[0] - start[0]
    micros = end[1] - start[1]
    require(calls >= 0 and micros >= 0, "Inconsistent Redis idle script counters.")
    return dict(calls=calls, microseconds=micros)


class Fleet:
    def __init__(self, opts, stack, report, harness):
        self.opts, self.stack, self.layout = opts, stack, stack.layout
        self.harness = harness
        self.require = harness.require
        self.helper = self.layout.relay_binary.parent / "examples/http_fleet"
        self.child = None
        self.connected = False
        self.recovery = "interruptAfterKiB" in report
        self.data = report["fleet"] = dict(registered=opts.registered, connected=opts.connected,
            idle=opts.connected-2, idleSeconds=opts.idle_seconds, connectRate=opts.connect_rate,
            connectConcurrency=opts.connect_concurrency)
        # The local delay proxy rewrites only the two busy A/B profiles;
        # idle SDK sessions continue to connect directly to the device port.
        if getattr(opts, "tunnel_rtt_ms", 0):
            self.data["delayScope"] = "active_exits"
        if opts.check_catalog_routes:
            self.data["requireCatalogRoutes"] = True
        self.data["preflight"] = preflight(opts, self.helper, self.require)
        report["binarySha256"]["http_fleet"] = harness.fingerprint(self.helper)
        report["scriptSha256"]["http_load_fleet.py"] = harness.fingerprint(Path(__file__))
        self.configure()

    def configure(self):
        path = self.layout.root / "relay/relay.toml"
        original = path.read_text(encoding="utf-8")
        config = tomllib.loads(original)
        nonce = uuid.uuid4().hex
        self.namespace = f"test-http-fleet-{nonce}"
        self.incarnation = f"fleet-{nonce}"
        self.require(config["redis_url"] == f"rediss://127.0.0.1:{self.layout.redis_port}/0" and
                     config["device_tls_client_ca"] == "relay/credentials/device-ca.pem" and
                     "max_devices" not in config and "listener_max_connections" not in config,
                     "Unexpected local authority or listener template.")
        for field, value in (("redis_namespace", self.namespace), ("deployment_incarnation", self.incarnation)):
            key = f'{field} = "{config[field]}"'
            self.require(original.count(key) == 1, "Missing local authority field.")
            original = original.replace(key, f'{field} = "{value}"')
        listener = listener_capacity(self.opts.connect_concurrency)
        text = f"max_devices = {self.opts.connected}\nlistener_max_connections = {listener}\n" + original
        self.harness.demo.prepare._write(path, text)

    def exchange(self, command, phase, timeout):
        process = self.child.process
        process.stdin.write(command.encode("ascii") + b"\n")
        process.stdin.flush()
        progress = {
            "provisioned": ("registered", self.opts.registered-2),
            "connected": ("connected", self.opts.connected-2),
        }.get(phase)
        reply = read_reply(process.stdout, time.monotonic() + timeout, self.require, progress=progress)
        if reply.get("phase") == "failed":
            failure = failure_code(reply["counters"].get("reason"))
            self.data["failure"] = failure
            detail = failure_class(reply["counters"].get("class"))
            if detail:
                self.data["failureClass"] = detail
            if phase == "provisioned":
                self.data["registrationFloor"] = reply["progressFloor"]
            suffix = f" ({detail})" if detail else ""
            self.require(False, f"Fleet {phase} failed during {failure}{suffix}.")
        self.require(reply.get("phase") == phase, "Unexpected fleet response.")
        return reply["counters"]

    def record_failed_counts(self, counters, phase):
        self.data["failure"] = "session check"
        self.data["failedCounts"] = failed_counts(counters)
        self.data["failedCountsPhase"] = phase

    def provision(self):
        h, opts, layout = self.harness, self.opts, self.layout
        records = tomllib.loads(layout.records.read_text(encoding="utf-8"))
        self.probe_ids = [str(uuid.uuid4()) for _ in range(4)]
        self.probe_group = str(uuid.uuid4())
        parameters = dict(tenant_id=records["tenant"]["id"], user_id=records["user"]["id"],
            probe_ids=self.probe_ids, probe_group=self.probe_group,
            group_id=layout.group_id, service_id=layout.service_id, namespace=self.namespace,
            incarnation=self.incarnation, port=layout.device_port, redis_port=layout.redis_port,
            origin_port=layout.status_a_port, registered=opts.registered-2, connected=opts.connected-2,
            per_second=opts.connect_rate, concurrency=opts.connect_concurrency, observe=opts.observe)
        if opts.check_catalog_routes:
            parameters["route_pair"] = [layout.client_a_id, layout.client_b_id]
        scripts = h.redis_sample(layout, start=True)[0]
        print(f"Provisioning {opts.registered:,} exits under one tenant", flush=True)
        process = subprocess.Popen([str(self.helper)], cwd=layout.root, start_new_session=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.child = h.demo.Child("idle exits", process)
        try:
            result = self.exchange(json.dumps(parameters), "provisioned", 900)
        finally:
            # Report even a partial run. A failed probe must not hide the
            # original failure or trigger a retry of an uncertain write.
            try:
                totals, peaks = h.redis_sample(layout, start=False)
                self.data["registrationRedisScripts"] = idle_delta(scripts, totals, self.require)
                self.data["registrationRedisPeakMs"] = peaks
                print(f"Registration Redis peaks (ms) · fsync {peaks['fsync']}, "
                      f"write {peaks['write']}, command {peaks['command']}", flush=True)
            except (h.LoadError, OSError, ValueError):
                self.data["registrationSampleMissing"] = True
        self.require(type(result.get("registered")) is int and result["registered"] == opts.registered-2 and
                     type(result.get("elapsedMs")) is int and result["elapsedMs"] >= 0,
                     "Incomplete fleet catalog.")
        self.require(type(result.get("pages")) is int and result["pages"] == (opts.registered-2+15)//16,
                     "Unexpected fleet registration page count.")
        # The worker also checks the seeded two-member group before and
        # after setup. Connection binding may add more authority commands.
        if "registrationRedisScripts" in self.data:
            self.require(self.data["registrationRedisScripts"]["calls"] >= result["pages"] + 2,
                         "Missing fleet registration scripts.")
        self.data["registrationPages"] = result["pages"]
        self.data["provisionMs"] = result["elapsedMs"]
        print(f"Registered {opts.registered:,} exits in {result['elapsedMs']/1000:.1f}s", flush=True)
        if opts.observe:
            print("Checking the offline recovery snapshot", flush=True)
            # This staging boundary keeps registration and the full-catalog
            # comparison separate. Never export Redis slow logs or payloads.
            children = {"redis": self.stack.redis, "worker": self.child}

            def snapshot():
                return h.child_snapshot(children)

            scripts = h.redis_sample(layout, start=True)[0]
            before = snapshot()
            with h.sample_resources(snapshot, True, interval=0.1, limit=2000) as samples:
                stats = self.exchange("observe", "observed", 210)
            after = snapshot()
            totals, peaks = h.redis_sample(layout, start=False)
            usage = h.process_usage(before, after, samples)
            self.require(usage.keys() == children.keys(), "Incomplete fleet observation resource samples.")
            self.data["recoveryProcesses"] = usage
            self.data["recoveryRedisScripts"] = h.script_delta(scripts, totals)
            self.data["recoveryRedisPeakMs"] = peaks
            self.require(isinstance(stats, dict) and set(stats) == {"keys", "bytes", "elapsedMs"}
                         and all(type(n) is int and n >= 0 for n in stats.values())
                         and stats["keys"] >= opts.registered and stats["bytes"] > 0,
                         "Missing fleet recovery observation.")
            self.data["recovery"] = stats
            print(f"Checked {stats['keys']:,} recovery keys in {stats['elapsedMs']/1000:.1f}s", flush=True)
        if opts.rebuild_index:
            print("Rebuilding the offline group index", flush=True)
            start = time.monotonic()
            result = subprocess.run([str(layout.relay_binary), "rebuild-exit-node-group-index", "--config",
                                     "relay/relay.toml", "--writers-stopped"], cwd=layout.root, timeout=300,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            edges = expected_edges(opts.registered)
            self.require(result.returncode == 0 and result.stdout.startswith(
                f"Rebuilt {edges} exit group memberships in namespace ".encode()), "Fleet index rebuild failed.")
            self.data["rebuild"] = dict(edges=edges, elapsedMs=round(1000 * (time.monotonic()-start)))
        if opts.check_catalog_routes:
            self.check_catalog_routes()
        ca = layout.root / "relay/credentials/device-ca.pem"
        h.demo.prepare._write(ca, ca.read_bytes().rstrip() + b"\n" + (layout.root / "idle-fleet-ca.pem").read_bytes())

    def check_catalog_routes(self):
        try:
            routes = self.exchange("check-routes", "routes", 300)
            totals = validate_catalog_routes(routes, self.opts.registered, self.require)
        except self.harness.LoadError:
            self.data.setdefault("failure", "catalog route verification")
            raise
        self.data["catalogRoutes"] = totals
        print(f"Checked {totals['devices']:,} HTTP grants and {totals['groups']:,} groups "
              f"in {totals['elapsedMs']:,} ms before opening tunnels", flush=True)

    def snapshot(self, name, *, checkpoint=False, rotation=False):
        request = "checkpoint" if checkpoint else "verify"
        snapshot = self.exchange(request, "verified", 90)
        bucket = self.data.setdefault("stageChecks", {}) if checkpoint else self.data
        try:
            sample = bucket[name] = valid_snapshot(snapshot, self.opts.connected-2, self.require,
                                                   verify=True, rotation=rotation)
        except self.harness.LoadError:
            self.record_failed_counts(snapshot, "snapshot")
            raise
        if sys.platform.startswith("linux"):
            def read_count():
                with Path("/proc/net/tcp").open(encoding="ascii") as table:
                    return established_tunnels(table, self.layout.device_port)

            check_tunnels(sample, read_count, self.opts.connected, self.require)
            for label, child in [("relay", self.stack.relay), ("sdk", self.child)]:
                path = Path(f"/proc/{child.process.pid}")
                descriptors = len(os.listdir(path / "fd"))
                self.require(descriptors >= 2 * (self.opts.connected - (2 if label == "sdk" else 0)),
                             "The file descriptor count fell below the number of required sockets.")
                sample[label + "Files"] = descriptors
                status = (path / "status").read_text()
                for key, field in (("RssKiB", "VmRSS"), ("HighWaterRssKiB", "VmHWM")):
                    sample[label + key] = int(re.search(rf"^{field}:\s+(\d+)", status, re.M)[1])

    def check_routes(self):
        # Use the demo's authenticated curl probe with a temporary layout.
        # Host labels are selected by the SDK export on each exit, never by
        # the caller. Neither exit IDs nor the bearer enter the report.
        demo = self.harness.demo

        def direct(index):
            return demo.LocalDemo(replace(self.layout, client_a_id=self.probe_ids[index])).probe("a")

        group = demo.LocalDemo(replace(self.layout, group_id=self.probe_group))
        return probe_routes(self.opts.connected - 2, self.opts.registered - 2,
                            direct, lambda: group.probe("group"), self.require)

    def connect(self):
        opts, stack, h = self.opts, self.stack, self.harness
        print(f"Connecting {opts.connected:,} exits with two sockets each", flush=True)
        self.active_start = stack.snapshots()
        ramp_start = h.endpoint_snapshot(stack)
        with observe_ramp(stack.metrics, opts.connected, self.data, self.require), \
                h.sample_resources(lambda: h.process_snapshot(stack), True, interval=0.5, limit=1800) as samples:
            startup = self.exchange("connect", "connected", 900)
            try:
                self.data["startup"] = valid_snapshot(startup, opts.connected-2, self.require)
            except self.harness.LoadError:
                self.record_failed_counts(startup, "startup")
                raise
            self.connected = True
        self.data["rampProcesses"] = h.process_usage(ramp_start, h.endpoint_snapshot(stack), samples)
        self.require(self.data["rampProcesses"].keys() == h.FIXTURE_PROCESSES | {"idleSdk"},
                     "Incomplete ramp resource samples.")
        self.snapshot("initial")
        # Probe both group members independently of the timed selector.
        self.require(stack._group_labels() == {"local-demo-a", "local-demo-b"},
                     "The active pair did not both answer through the group.")
        self.data["routesBefore"] = self.check_routes()
        if opts.idle_seconds:
            before = h.endpoint_snapshot(stack)
            start = h.redis_sample(self.layout, start=True)[0]
            time.sleep(opts.idle_seconds)
            after = h.endpoint_snapshot(stack)
            end, peaks = h.redis_sample(self.layout, start=False)
            self.data["idleProcesses"] = h.process_usage(before, after)
            self.require(self.data["idleProcesses"].keys() == h.FIXTURE_PROCESSES | {"idleSdk"},
                         "Incomplete idle fleet resource samples.")
            self.data["idleRedisScripts"] = idle_delta(start, end, self.require)
            self.data["idleRedisPeakMs"] = peaks
        self.snapshot("before")
        self.data["activeRotationsBefore"] = active_exits(self.active_start, stack.snapshots(), self.require)
        print(f"Verified live ownership of {opts.connected-2:,} idle "
              f"{'exit' if opts.connected == 3 else 'exits'} and reached both CLI exits", flush=True)

    def finish(self):
        self.snapshot("after", rotation=self.opts.require_rotation)
        self.data["routesAfter"] = self.check_routes()
        self.require(self.stack._group_labels() == {"local-demo-a", "local-demo-b"},
                     "The active pair did not both answer after traffic.")
        self.data["activeRotationsTotal"] = active_exits(
            self.active_start, self.stack.snapshots(), self.require, recovery=self.recovery)
        print(f"Verified {self.opts.connected:,} exits, {self.data['after']['rotated']:,} idle exits rotated",
              flush=True)

    def stop(self):
        if self.child is None:
            return
        process = self.child.process
        try:
            if self.connected and process.poll() is None:
                status = self.exchange("stop", "stopped", 75)
                self.require(process.wait(timeout=10) == 0 and type(status["elapsedMs"]) is int,
                             "Idle exits did not stop cleanly.")
                self.data["stopMs"] = status["elapsedMs"]
        finally:
            self.child.stop()
            process.stdin.close()
            process.stdout.close()
