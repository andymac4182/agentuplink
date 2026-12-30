#!/usr/bin/env python3
"""Hold a whole relay's worth of exits on this computer and measure the relay.

Runs the real `tunnel-relay serve` against a disposable Redis with TLS, and
exits over WebSocket, MASQUE over HTTP/2, MASQUE over HTTP/3 and T3 Connect.
Build first:

  cargo build --release --locked -p tunnel-relay
  cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet

Use Python 3.9+ linked with TLS 1.3 for the Redis fixture. For a local WebSocket
or MASQUE trial use --private to omit the public listener and provider discovery.
To check 60 full seconds and allow five seconds on each side, add:

  --calls 12500x256/256 --call-seconds 70 --trim-seconds 5 --target-rps 10000

T3's connectors look up the fleet's names, so the computer has to know them:

  echo '127.0.0.1 home.fleet.test relay.fleet.test' >> /etc/hosts

On Linux, to count what Redis saves, and to give the disk a speed:

  cc -shared -fPIC -O2 -o /tmp/count-saves.so scripts/count-saves.c
  scripts/relay-fleet.py --saves /tmp/count-saves.so --save-ms 3 ...

Each step prints one line of JSON. docs/relay-capacity.md says what they mean.
On macOS relay_peak_mib, relay_waited and stolen_cores are unavailable (null).
cgroup_cores measures the runner's non-root Linux cgroup v2, including
other processes in that group. It is null when unavailable or discontinuous.
redis_script_us covers all EVAL and EVALSHA work during the sample, including
maintenance. Unavailable or reset counters have null rates.
"""

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import contextlib
import copy
import datetime
import http.client
import json
import os
from pathlib import Path
import resource
import runpy
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
KINDS = ("ws", "h2", "h3", "t3")
TICK = os.sysconf("SC_CLK_TCK")
DARWIN = runpy.run_path(str(Path(__file__).with_name("relay_fleet_darwin.py"))) if sys.platform == "darwin" else None
# glibc's own threshold grows, and then the large and mostly unused receive
# buffer of each HTTP/3 exit would be filled with zeros. One exit alone would
# not notice, and the relay has one such buffer for all.
EXITS_ENVIRONMENT = {**os.environ, "MALLOC_MMAP_THRESHOLD_": "131072", "MALLOC_ARENA_MAX": "2"}


def arguments():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for kind in KINDS:
        parser.add_argument(f"--{kind}", type=int, default=0, help=f"exits over {kind}")
    parser.add_argument("--steps", default="1", help="fractions of the fleet to measure at, like 0.25,0.5,1")
    parser.add_argument("--rate", type=int, default=100, help="exits started per second, all kinds together")
    parser.add_argument("--per-process", type=int, default=2500, help="exits in one process")
    parser.add_argument("--interleave-workers", action="store_true",
                        help="cycle across exit processes instead of calling each process's exits in a burst")
    parser.add_argument("--idle", type=int, default=20, help="seconds to measure without calls")
    parser.add_argument("--calls", default="", help="calls like 1000x256/256 as rate x up/down, comma separated")
    parser.add_argument("--call-seconds", type=int, default=20,
                        help="total offered seconds, including warmup and tail")
    parser.add_argument("--target-rps", type=int, help="require this many verified calls in each measured second")
    parser.add_argument("--trim-seconds", type=int, default=0,
                        help="with --target-rps, drop this many offered seconds from each end")
    parser.add_argument("--park-cycles", type=int, default=0,
                        help="repeat load and verify parked RSS on the same relay")
    parser.add_argument("--park-seconds", type=int, default=90, help="idle park timer in seconds (default 90)")
    parser.add_argument("--park-check-after", type=int,
                        help="fixed seconds from load completion to the first parked sample")
    parser.add_argument("--parked-limit-mib", type=int, default=900, help="maximum sampled parked RSS")
    parser.add_argument("--prime-rps", type=int, default=0,
                        help="before measuring, cycle through every exit to open lazy data carriers at this rate")
    parser.add_argument("--spread", choices=["both", "many", "few"],
                        help="call every exit, just a few, or both in turn")
    parser.add_argument("--few", type=int, default=2, help="busy exits of each kind in the second round of calls")
    parser.add_argument("--callers", type=int, default=256)
    parser.add_argument("--restart", choices=["none", "kill", "stop"], default="none")
    parser.add_argument("--drop", action="store_true",
                        help="end one process with all its exits at once, as when a network goes")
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
    parser.add_argument("--host-relays", type=int, default=1,
                        help="independent local relay and Redis pairs sharing one caller clock (1 to 32)")
    parser.add_argument("--relay-workers", type=int, help="Tokio workers for the relay only")
    parser.add_argument("--exit-workers", type=int, help="Tokio workers per exit process")
    parser.add_argument("--relay-cores", type=int, default=0, help="let the relay have this many cores only")
    parser.add_argument("--revoke-with", type=Path, help="another release's tunnel-relay to revoke with")
    parser.add_argument("--settings", default="", help="lines for the top of the relay's configuration")
    parser.add_argument("--private", action="store_true", help="skip the public listener and provider discovery")
    parser.add_argument("--embedded", action="store_true",
                        help="use an in-process response at each exit instead of the TCP origin (needs --private)")
    parser.add_argument("--loopback-ports", action="store_true",
                        help="bind device source ports explicitly (private WebSocket exits only)")
    parser.add_argument("--device-host", default="", help="another name of this computer at which exits reach the relay")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    parser.add_argument("--saves", type=Path, help="scripts/count-saves.c, built: counts Redis's disk saves")
    parser.add_argument("--save-ms", type=float, default=0, help="with --saves: what a save takes at least")
    parser.add_argument("--out", type=Path, help="also write the lines here")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
    options = parser.parse_args()
    if options.park_check_after is not None and (
            not options.park_cycles or not options.park_seconds <= options.park_check_after <= 86430):
        parser.error("--park-check-after requires --park-cycles and a delay from --park-seconds to 86430")
    if options.park_cycles:
        if options.park_check_after is None:
            # Keep the launch check at 150 s. Other timers retain their 30 s allowance.
            options.park_check_after = 150 if options.park_seconds == 90 else options.park_seconds + 30
        if (options.park_cycles < 1 or not 1 <= options.park_seconds <= 86400 or options.parked_limit_mib < 1
                or options.idle < 1 or options.host_relays != 1 or options.steps != "1"
                or not options.target_rps or not options.ws or options.h2 or options.h3 or options.t3
                or options.embedded or "idle_data_park_seconds" in options.settings):
            parser.error("--park-cycles requires one standalone WebSocket fleet, --target-rps, "
                         "positive durations and memory limit, and manages idle_data_park_seconds")
        options.settings += f"\nidle_data_park_seconds = {options.park_seconds}"
    if options.private and options.t3:
        parser.error("--private cannot be used with T3 exits")
    if options.embedded and not options.private:
        parser.error("--embedded needs --private")
    if options.loopback_ports and (
            not options.private or options.ws <= 0 or options.h2 or options.h3 or options.device_host):
        parser.error("--loopback-ports requires a private WebSocket-only fleet on loopback")
    if options.prime_rps < 0 or (options.prime_rps and options.target_rps is None):
        parser.error("--prime-rps needs a positive rate and --target-rps")
    if options.spread is None:
        options.spread = "many" if options.target_rps is not None else "both"
    if options.target_rps is not None:
        if options.target_rps <= 0 or options.trim_seconds < 0 or 2 * options.trim_seconds >= options.call_seconds:
            parser.error("need a positive --target-rps and at least one full second after trimming")
        if options.spread != "many" or not any(options.calls.split(",")):
            parser.error("--target-rps needs --calls spread over all exits")
        sizes = [getattr(options, kind) for kind in KINDS]
        if not any(sizes) or min(sizes) < 0:
            parser.error("--target-rps needs a nonempty fleet")
        if float(options.steps.split(",")[-1]) != 1:
            parser.error("--target-rps needs a final step with the entire fleet")
    elif options.trim_seconds:
        parser.error("--trim-seconds needs --target-rps")
    if any(n is not None and n < 1 for n in (options.relay_workers, options.exit_workers)):
        parser.error("worker counts must be positive")
    if options.interleave_workers and (not options.target_rps or "," in options.steps or options.per_process < 1):
        parser.error("--interleave-workers needs one full capacity step and positive --per-process")
    if not 1 <= options.host_relays <= 32:
        parser.error("--host-relays must be between 1 and 32")
    if options.host_relays > 1:
        if (not options.target_rps or not options.private or not options.embedded or options.device_host
                or not options.ws or options.h2 or options.h3 or options.steps != "1"):
            parser.error("multiple relays need one private embedded WebSocket capacity run on loopback")
        if (options.hostile or options.drop or options.restart != "none" or options.faults or options.redis_ms
                or options.relay_cores or options.saves):
            parser.error("faults, affinity and disk simulation only work with a single relay")
        if (options.rate < options.host_relays or options.per_process < 1 or options.callers < 1
                or options.ws % options.host_relays or options.callers % options.host_relays):
            parser.error("split exits and callers evenly and allow at least one join per second per relay")
    if options.relay_cores and not hasattr(os, "sched_setaffinity"):
        parser.error("--relay-cores needs CPU affinity support (Linux)")
    if options.saves and not sys.platform.startswith("linux"):
        parser.error("--saves needs Linux")
    return options


def files_each():
    """Raise the process soft limit within the inherited hard and kernel limits."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    target = hard
    if DARWIN:
        ceiling = int(subprocess.check_output(["/usr/sbin/sysctl", "-n", "kern.maxfilesperproc"]))
        target = ceiling if hard == resource.RLIM_INFINITY else min(hard, ceiling)
    if soft != resource.RLIM_INFINITY and (soft < target or target == resource.RLIM_INFINITY):
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
    return target


def usage(pid):
    """What one process holds: seconds of CPU, MiB and open files."""
    if DARWIN:
        return DARWIN["usage"](pid)
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    status = dict(line.split(":", 1) for line in Path(f"/proc/{pid}/status").read_text().splitlines() if ":" in line)
    return {
        "cpu": (int(fields[11]) + int(fields[12])) / TICK,
        "mib": int(status["VmRSS"].split()[0]) / 1024,
        "peak_mib": int(status["VmHWM"].split()[0]) / 1024,
        "files": len(os.listdir(f"/proc/{pid}/fd")),
        "threads": int(status["Threads"]),
    }


def waited(pid):
    """Seconds that a process's threads were ready to run and got no core."""
    if DARWIN:
        return None
    total = 0
    for thread in Path(f"/proc/{pid}/task").iterdir():
        with contextlib.suppress(OSError):
            total += int((thread / "schedstat").read_text().split()[1])
    return total / 1e9


def busy():
    """Seconds of CPU that the whole computer has used, and those that its host took."""
    if DARWIN:
        return DARWIN["busy"]()
    user, nice, system, _, _, irq, softirq, steal = map(int, Path("/proc/stat").read_text().split()[1:9])
    return (user + nice + system + irq + softirq) / TICK, steal / TICK


def cgroup_cpu(membership=Path("/proc/self/cgroup"), root=Path("/sys/fs/cgroup")):
    """Read the current non-root cgroup v2's scheduler CPU time in microseconds."""
    try:
        for line in membership.read_text().splitlines():
            if not line.startswith("0::/"):
                continue
            relative = Path(line[4:])
            if not relative.parts or relative.is_absolute() or ".." in relative.parts:
                return None
            with (root / relative / "cpu.stat").open() as stats:
                identity = os.fstat(stats.fileno())
                for field in stats:
                    name, _, value = field.partition(" ")
                    if name == "usage_usec":
                        usage = int(value)
                        if usage >= 0:
                            return identity.st_dev, identity.st_ino, usage
    except (OSError, ValueError):
        return None
    return None


def cgroup_cores(before, after, seconds):
    # Never difference unrelated groups, a reset or a partial observation.
    if before is None or after is None or before[:2] != after[:2] or after[2] < before[2]:
        return None
    return round((after[2] - before[2]) / (seconds * 1e6), 6)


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


def check_transport_changes(log, requested):
    if "lane changes so far back to redis-rs" in log:
        raise SystemExit("Redis transport fell back during measurement")
    if "is not in use on every lane" in log or "Redis transport unchanged" in log:
        raise SystemExit("Redis transport change failed during measurement")
    prefix = "Redis transport in use: "
    confirmed = [line.partition(prefix)[2].strip() for line in log.splitlines() if prefix in line]
    if confirmed != requested:
        raise SystemExit(f"Redis transport switches incomplete or out of order: {confirmed!r} vs {requested!r}")
    return len(confirmed)


def redis_info(info, saves=0):
    """Keep the two script counters separate so one reset cannot hide behind the other."""
    def number(value):
        if value and len(value) <= 20 and value.isascii() and value.isdecimal():
            return int(value)
        return None

    values, ran, elapsed = {}, {}, {}
    stats = False
    for line in info.splitlines():
        if line == "# Commandstats":
            stats = True
        name, _, value = line.partition(":")
        if not name.startswith("cmdstat_"):
            values[name] = value
            continue
        stats = True
        command = name[8:]
        fields = {}
        for field in value.split(","):
            key, _, data = field.partition("=")
            fields[key] = number(data) if key not in fields else None
        ran[command] = fields.get("calls") if command not in ran else None
        if command in ("eval", "evalsha"):
            elapsed[command] = fields.get("usec") if command not in elapsed else None

    return dict(run_id=values.get("run_id"), saves=saves, commands=number(values.get("total_commands_processed")),
                bytes_in=number(values.get("total_net_input_bytes")),
                bytes_out=number(values.get("total_net_output_bytes")),
                used=number(values.get("used_memory")), ran=ran if stats else None, elapsed=elapsed,
                aof=number(values.get("aof_current_size")), rewrites=values.get("aof_rewrites"),
                rewriting=values.get("aof_rewrite_in_progress") == "1", base=values.get("aof_base_size"))


def redis_rates(before, after, seconds):
    """Missing INFO or a restarted Redis cannot give a reliable delta."""
    def rate(name, divisor=1):
        first, last = before[name], after[name]
        if first is None or last is None or last < first or before["run_id"] != after["run_id"]:
            return None
        return round((last - first) / divisor / seconds)

    # An AOF rewrite can shrink the file, or finish between samples while
    # subsequent writes make the file larger than it was at the start.
    rewritten = (before["rewriting"] or after["rewriting"] or before["rewrites"] != after["rewrites"]
                 or before["base"] != after["base"])
    result = dict(redis_mib=None if after["used"] is None else round(after["used"] / 2**20),
                  redis_commands_per_second=rate("commands"), redis_kib_in_per_second=rate("bytes_in", 1024),
                  redis_kib_out_per_second=rate("bytes_out", 1024), redis_saves_per_second=rate("saves"),
                  redis_aof_kib_per_second=None if rewritten else rate("aof", 1024),
                  redis_ran_per_second=None, redis_scripts_per_second=None, redis_script_us=None,
                  redis_script_us_per_second=None, redis_us_per_script=None)
    if result["redis_commands_per_second"] is None or before["ran"] is None or after["ran"] is None:
        return result
    counts = {}
    for name in sorted(before["ran"].keys() | after["ran"].keys()):
        first, last = before["ran"].get(name, 0), after["ran"].get(name)
        if first is None or last is None or last < first:
            return result
        counts[name] = last - first
    result["redis_ran_per_second"] = {name: each for name, count in counts.items() if (each := round(count / seconds))}
    # EVAL and EVALSHA already include time spent executing nested commands.
    calls = counts.get("eval", 0) + counts.get("evalsha", 0)
    result["redis_scripts_per_second"] = round(calls / seconds)
    micros = 0
    for name in ("eval", "evalsha"):
        first, last = before["elapsed"].get(name, 0), after["elapsed"].get(name, 0)
        count = counts.get(name, 0)
        if first is None or last is None or last < first or (not count and last != first):
            return result
        micros += last - first
    result.update(redis_script_us=micros, redis_script_us_per_second=round(micros / seconds, 3),
                  redis_us_per_script=round(micros / calls, 3) if calls else None)
    return result


def relay_metrics(port):
    """The independent relay view, always through a private loopback listener."""
    with contextlib.closing(http.client.HTTPConnection("127.0.0.1", port, timeout=3)) as httpd:
        httpd.request("GET", "/metrics")
        response = httpd.getresponse()
        if response.status != 200:
            raise RuntimeError(f"invalid relay metrics response {response.status}")
        names = ("ready", "device_sessions", "device_sockets", "actor_busy_microseconds_total",
                 "actor_commands_total", "actor_queue_depth", "actor_policy_tick_max_microseconds")
        fields = {}
        for line in response.read().decode().splitlines():
            name, _, value = line.partition(" ")
            key = name.removeprefix("tunnel_relay_")
            if key != name and key in names:
                if key in fields or not value.isascii() or not value.isdecimal():
                    raise RuntimeError(f"invalid or duplicate relay metric {name}")
                fields[key] = int(value)
        if fields.keys() != set(names):
            raise RuntimeError(f"missing relay metrics: {sorted(set(names) - fields.keys())}")
        return fields


def relay_summary(samples):
    """Do not turn missing samples or a stalled metrics listener into a pass."""
    gaps = [b[0] - a[0] for a, b in zip(samples, samples[1:])]
    if not gaps or min(gaps) <= 0:
        raise RuntimeError("incomplete or unordered relay samples")
    elapsed = samples[-1][0] - samples[0][0]
    gap = max(gaps)

    def series(name):
        return [values[name] for _, values in samples]

    def delta(name):
        values = series(name)
        if any(b < a for a, b in zip(values, values[1:])):
            raise RuntimeError(f"relay counter reset: {name}")
        return values[-1] - values[0]

    return dict(samples=len(samples), max_gap_seconds=gap, ready=all(v == 1 for v in series("ready")),
                min_sessions=min(series("device_sessions")), max_sessions=max(series("device_sessions")),
                min_sockets=min(series("device_sockets")), max_sockets=max(series("device_sockets")),
                actor_busy_fraction=delta("actor_busy_microseconds_total") / 1e6 / elapsed,
                actor_commands_per_second=delta("actor_commands_total") / elapsed,
                actor_max_queue=max(series("actor_queue_depth")),
                largest_policy_tick_us=max(series("actor_policy_tick_max_microseconds")))


@contextlib.contextmanager
def observe_relay(port):
    if port is None:
        yield {}
        return
    samples, summary = [], {}
    stop = threading.Event()
    failures = []

    def sample():
        values = relay_metrics(port)
        samples.append((time.monotonic(), values))

    def watch():
        try:
            while not stop.wait(0.25):
                sample()
        except (OSError, ValueError, RuntimeError, http.client.HTTPException) as error:
            failures.append(error)

    sample()
    worker = threading.Thread(target=watch)
    worker.start()
    try:
        yield summary
    finally:
        stop.set()
        worker.join()
    if failures:
        raise SystemExit(f"relay sampling failed: {failures[0]}")
    sample()
    summary.update(relay_summary(samples))


def capacity(result, held, before, after, minimum, complete, rate, options):
    """Check the full offered interval and count only in-window completions for throughput."""
    seconds, trim = options.call_seconds, options.trim_seconds
    bins = result.get("completed_per_second")
    drain = result.get("answered_after_window")
    if (not isinstance(bins, list) or len(bins) != seconds
            or any(type(value) is not int or value < 0 for value in bins)
            or type(drain) is not int or drain < 0):
        raise SystemExit("missing or invalid per-second completion counts, rebuild the fleet example")
    window = bins[trim:seconds - trim]
    requested = seconds * rate
    clients = sum(held.values())
    misses = []
    if result.get("host_relays", 1) != options.host_relays:
        misses.append("caller used the wrong number of relays")
    if result.get("worker_span", 0) != (options.per_process if options.interleave_workers else 0):
        misses.append("caller used the wrong destination order")
    if result.get("rate") != rate or result.get("asked") != requested:
        misses.append("offered load differs from requested schedule")
    if result.get("answered") != requested or sum(bins) + drain != requested or result.get("failures") != {}:
        misses.append("failed or unaccounted calls")
    if (result.get("targets") != clients or result.get("verified_targets") != clients
            or result.get("trim_seconds") != trim or sum(window) < clients):
        misses.append("calls did not cover all exits")
    if not complete or minimum != clients:
        misses.append("missing samples or insufficient ready exits")
    for counts in (before, after):
        if (counts["ready"] != clients or counts["ended"] != 0
                or any(counts.get(kind, 0) != count for kind, count in held.items())):
            misses.append("incomplete fleet")
            break
    if before["losses"] != after["losses"] or before["connects"] != after["connects"]:
        misses.append("session changed during calls")
    relay = result.get("relay_samples", {})
    if options.host_relays > 1 and len(relay.get("by_relay", [])) != options.host_relays:
        misses.append("missing per-relay samples")
    if (not relay.get("ready") or relay.get("min_sessions") != clients or relay.get("max_sessions") != clients
            or relay.get("max_gap_seconds", float("inf")) > 1):
        misses.append("relay lost readiness, live sessions or metrics coverage")
    if min(window) < options.target_rps:
        misses.append("a measured second missed the target")
    verified = sum(window)
    return dict(passed=not misses, misses=misses, target_rps=options.target_rps, trim_seconds=trim,
                measured_seconds=len(window), completed_per_second=window, minimum_rps=min(window),
                verified=verified, verified_rps=verified / len(window))


class Fleet:
    def __init__(self, options, directory):
        self.options = options
        # macOS often supplies a /var -> /private/var temporary root.
        # Supply the physical path to the relay's no-symlink loader.
        self.directory = directory.resolve()
        self.logs = options.log or self.directory / "logs"
        self.logs.mkdir(parents=True, exist_ok=True)
        self.children = []
        self.exits = []
        self.relay = None
        self.metrics_port = None
        self.port_offset = 0
        self.exit_environment = EXITS_ENVIRONMENT.copy()
        if options.exit_workers:
            self.exit_environment["TOKIO_WORKER_THREADS"] = str(options.exit_workers)

    def spawn(self, name, command, **more):
        with open(self.logs / f"{name}.log", "ab") as log:
            child = subprocess.Popen([str(it) for it in command], stderr=log, stdout=more.pop("stdout", log), **more)
        self.children.append(child)
        return child

    def program(self, *words, **more):
        command = [self.options.program, words[0], "--dir", self.directory, *words[1:]]
        if words[0] == "call" and self.options.interleave_workers:
            command.extend(["--worker-span", self.options.per_process])
        return command

    def run(self, *words):
        done = subprocess.run([str(it) for it in self.program(*words)], capture_output=True, text=True)
        if done.returncode:
            raise SystemExit(f"{words[0]}: {done.stderr[-2000:]}")
        return done.stdout

    def report(self, step, **values):
        if step in ("calls", "idle") and (ready := values["exits"].get("ready", 0)):
            units = {"exit": ready}
            samples = values.get("relay_samples", {})
            sockets = samples.get("min_sockets")
            # An idle data carrier can park or wake mid-phase. Do not
            # divide by a single socket count if it changed.
            if (sockets and sockets == samples.get("max_sockets") and samples.get("ready")
                    and samples.get("max_gap_seconds", float("inf")) <= 1):
                units["device_socket"] = sockets
            for unit, count in units.items():
                values[f"relay_rss_kib_per_{unit}"] = round(1024 * values["relay_mib"] / count, 3)
                values[f"relay_cpu_us_per_{unit}_second"] = round(1e6 * values["relay_cores"] / count, 4)
                if values.get("relay_footprint_mib") is not None:
                    values[f"relay_footprint_kib_per_{unit}"] = round(1024 * values["relay_footprint_mib"] / count, 3)
            # CPU covers the whole call phase, including setup and drain.
            # Charge it only on an entirely successful run, using the same
            # scope for the numerator and denominator.
            if (step == "calls" and values.get("answered") and values["answered"] == values.get("asked")
                    and not values.get("failures") and "sample_seconds" in values):
                for process in ("relay", "exits", "redis"):
                    micros = values[f"{process}_cores"] * values["sample_seconds"] * 1e6
                    values[f"{process}_cpu_us_per_answer"] = round(micros / values["answered"], 3)
                if values.get("redis_script_us") is not None:
                    values["redis_script_us_per_answer"] = round(values["redis_script_us"] / values["answered"], 3)
        if self.options.host_relays > 1:
            values.setdefault("host_relays", self.options.host_relays)
        line = json.dumps({"step": step, **values})
        print(line, flush=True)
        if self.options.out:
            with open(self.options.out, "a") as out:
                out.write(line + "\n")

    def prepare(self):
        if not ssl.HAS_TLSv1_3:
            raise SystemExit("Redis requires TLS 1.3. Use Python linked with a TLS 1.3 capable library such as OpenSSL.")
        settings = self.options.settings + "\n"
        # Hold the metrics port while the fixture chooses its own ports and
        # connects to Redis. Release it only when the relay can take it over.
        with contextlib.ExitStack() as reservations:
            if self.options.target_rps is not None:
                if "metrics_bind" in settings:
                    raise SystemExit("--target-rps manages its own loopback metrics_bind")
                listener = reservations.enter_context(socket.create_server(("127.0.0.1", 0)))
                self.metrics_port = listener.getsockname()[1]
                settings += f'metrics_bind = "127.0.0.1:{self.metrics_port}"\n'
            self.provision(settings)
        self.start_relay()

    def provision(self, settings):
        self.run("prepare", "--step", "files", "--settings", settings,
                 "--device-host", self.options.device_host)
        if self.options.private:
            config = self.directory / "relay.toml"
            settings, marker, public = config.read_text().partition("\n[public]\n")
            if not marker or "\n[" in public:
                raise SystemExit("expected [public] as the final fleet configuration table")
            config.write_text(settings + "\n")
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
        step = "private-catalog" if self.options.private else "catalog"
        self.run("prepare", "--step", step, "--device-host", self.options.device_host, *counts)
        self.report("prepared", seconds=round(time.monotonic() - started, 1))
        if not self.options.embedded:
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
                    # A partial INFO reply could look like an idle command.
                    size = int(head[1:])
                    payload = stream.read(size) if size > 0 else b""
                    return payload.decode() if len(payload) == size else ""
                return head[1:].decode()
        except OSError:
            return ""

    def redis_counters(self):
        return redis_info(self.redis_command("INFO", "everything"), self.saves())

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
        if self.options.relay_workers:
            environment["TOKIO_WORKER_THREADS"] = str(self.options.relay_workers)
        started = time.monotonic()
        affinity = None
        if self.options.relay_cores:
            cores = sorted(os.sched_getaffinity(0))[:self.options.relay_cores]
            affinity = lambda: os.sched_setaffinity(0, cores)
        self.relay = self.spawn("relay", [self.options.relay, "serve", "--config", self.directory / "relay.toml"],
                                env=environment, preexec_fn=affinity)
        listener = "consumer_port" if self.options.private else "public_port"
        port = json.loads((self.directory / "fleet.json").read_text())[listener]
        self.until(lambda: listens(port), 60, "relay")
        return time.monotonic() - started

    def counts(self, positions=None):
        """Collect the newest complete sample and optionally its file offset for each worker."""
        total = {}
        for child, kind, path in self.exits:
            if child.poll() is not None:
                raise SystemExit(f"exit process ended before measurement completed, see {self.logs}")
            with open(path, "rb") as text:
                text.seek(0, 2)
                start = text.seek(max(0, text.tell() - 1024))
                tail = text.read()
            end = tail.rfind(b"\n")
            begin = tail.rfind(b"\n", 0, end) + 1
            if end < 0 or (start and begin == 0):
                continue
            if positions is not None:
                positions[path] = start + begin
            newest = json.loads(tail[begin:end])
            for name in ("ready", "connects", "losses", "ended"):
                total[name] = total.get(name, 0) + newest[name]
            total[kind] = total.get(kind, 0) + newest["ready"]
        return total

    def call_coverage(self, positions):
        """Bracket the calls with complete worker samples, even on a short run."""
        ends = {path: path.stat().st_size for path in positions}
        latest = {}

        def fresh():
            latest.clear()
            self.counts(latest)
            return all(latest.get(path, -1) >= end for path, end in ends.items())

        self.until(fresh, 5, "an exit sample after the calls from every worker")
        # The workers' clocks are independent. Adding each worker's minimum
        # is a conservative lower bound across all sampling instants.
        minimum, complete = 0, True
        for path, start in positions.items():
            with open(path, "rb") as text:
                text.seek(start)
                sample = json.loads(text.readline())
                low, previous = sample["ready"], sample["seconds"]
                while text.tell() <= latest[path]:
                    sample = json.loads(text.readline())
                    # Workers emit every half second. A gap over a second leaves
                    # the live population unconfirmed for a full rate interval.
                    if not 0 < sample["seconds"] - previous <= 1:
                        complete = False
                    previous = sample["seconds"]
                    low = min(low, sample["ready"])
                minimum += low
        return minimum, complete

    def grow(self, wanted, held):
        """Start exits until there are `wanted` of each kind."""
        missing = {kind: wanted[kind] - held[kind] for kind in KINDS}
        everything = sum(missing.values())
        started = time.monotonic()
        before = self.snapshot()
        for kind in KINDS:
            start = held[kind]
            groups = -(-missing[kind] // self.options.per_process)
            while start < wanted[kind]:
                count = min(self.options.per_process, wanted[kind] - start)
                rate = max(1, self.options.rate * missing[kind] // everything // groups)
                path = self.logs / f"exits-{kind}-{start}.jsonl"
                extra = ["--embedded", "true"] if self.options.embedded else []
                if self.options.loopback_ports:
                    extra.extend(["--loopback-ports", "true"])
                    if self.port_offset:
                        extra.extend(["--port-offset", self.port_offset])
                with open(path, "wb") as output:
                    child = self.spawn(f"exits-{kind}-{start}", self.program(
                        "exits", "--kind", kind, "--from", start, "--count", count, "--rate", rate, *extra),
                        stdout=output, env=self.exit_environment)
                self.exits.append((child, kind, path))
                start += count
        target = sum(wanted.values())
        ready, at = 0, time.monotonic()
        while (counts := self.counts()).get("ready", 0) < target:
            if counts.get("ready", 0) > ready:
                ready, at = counts["ready"], time.monotonic()
            if time.monotonic() - at > 45 or self.relay.poll() is not None:
                break
            time.sleep(0.25)
        self.report("connected", wanted=target, took=round(time.monotonic() - started, 1), exits=self.counts(),
                    **self.compare(before, self.snapshot()))
        return self.counts().get("ready", 0) >= target

    def snapshot(self):
        exits = [usage(child.pid) for child, _, _ in self.exits if child.poll() is None]
        return {
            "at": time.monotonic(),
            "relay": {**usage(self.relay.pid), "waited": waited(self.relay.pid)},
            "computer": busy(),
            "cgroup": cgroup_cpu() if sys.platform.startswith("linux") else None,
            "redis": usage(self.redis.pid),
            "counters": self.redis_counters(),
            "exits": {name: sum(one[name] for one in exits) for name in ("cpu", "mib", "files")},
            "exits_footprint_mib": sum(one["footprint_mib"] for one in exits) if DARWIN else None,
        }

    @staticmethod
    def compare(before, after):
        seconds = after["at"] - before["at"]

        def rate(name):
            return round((after[name]["cpu"] - before[name]["cpu"]) / seconds, 6)

        def optional_rate(name, field):
            if after[name][field] is not None:
                return round((after[name][field] - before[name][field]) / seconds, 2)
            return None

        peak = after["relay"]["peak_mib"]
        return {
            "sample_seconds": seconds,
            "relay_mib": round(after["relay"]["mib"], 3),
            "relay_footprint_mib": after["relay"].get("footprint_mib"),
            "exits_footprint_mib": after["exits_footprint_mib"],
            "relay_peak_mib": None if peak is None else round(peak),
            "relay_cores": rate("relay"),
            # Seconds in each second, all threads together. Much more than the
            # relay's cores means that the computer is full, not the relay.
            "relay_waited": optional_rate("relay", "waited"),
            "computer_cores": round((after["computer"][0] - before["computer"][0]) / seconds, 2),
            "stolen_cores": optional_rate("computer", 1),
            "cgroup_cores": cgroup_cores(before["cgroup"], after["cgroup"], seconds),
            "relay_files": after["relay"]["files"],
            "redis_cores": rate("redis"),
            **redis_rates(before["counters"], after["counters"], seconds),
            "exits_cores": rate("exits"),
            "exits_mib": round(after["exits"]["mib"]),
        }

    def observe(self):
        return observe_relay(self.metrics_port)

    def idle(self):
        before, counted = self.snapshot(), self.counts()
        with self.observe() as samples:
            time.sleep(self.options.idle)
        after = self.counts()
        self.report("idle", seconds=self.options.idle, relay_samples=samples, exits=after, lost=after["losses"] - counted["losses"],
                    **self.compare(before, self.snapshot()))

    def check_parked(self, cycle, baseline):
        # Let the last call drain and the park handshake finish before sampling.
        time.sleep(self.options.park_check_after)
        rss = []
        with self.observe() as samples:
            for _ in range(self.options.idle * 4):
                rss.append(usage(self.relay.pid)["mib"])
                time.sleep(0.25)
        exits = self.counts()
        expected = self.options.ws
        passed = (self.relay.poll() is None and exits == baseline and exits["ready"] == expected
                  and exits["connects"] == expected and not exits["losses"] and not exits["ended"]
                  and samples["ready"] and samples["max_gap_seconds"] <= 1
                  and samples["min_sessions"] == samples["max_sessions"] == expected
                  and samples["min_sockets"] == samples["max_sockets"] == expected
                  and 0 < min(rss) <= max(rss) <= self.options.parked_limit_mib)
        self.report("parked", cycle=cycle, passed=passed, exits=exits, relay_samples=samples,
                    max_rss_mib=max(rss), limit_mib=self.options.parked_limit_mib)
        if not passed:
            raise SystemExit("parked relay exceeded memory or lost fleet stability")

    def prime(self, held):
        """Start every lazy data carrier before the sustained measurement."""
        rate = self.options.prime_rps
        if not rate:
            return
        clients = sum(held.values())
        seconds = (clients + rate - 1) // rate
        up, down = self.options.calls.split(",")[0].split("x")[1].split("/")
        words = [word for kind, count in held.items() for word in (f"--{kind}", count)]
        positions = {}
        before = self.counts(positions)
        result = json.loads(self.run("call", *words, "--rate", rate, "--up", up, "--down", down,
                                     "--seconds", seconds, "--callers", self.options.callers))
        minimum, complete = self.call_coverage(positions)
        after = self.counts()
        # The sender is round-robin. Full success for at least one complete
        # sweep proves coverage even when the last few calls finish in drain.
        passed = (result.get("host_relays", 1) == self.options.host_relays
                  and result.get("worker_span", 0) == (self.options.per_process if self.options.interleave_workers else 0)
                  and result["targets"] == clients and result["asked"] == result["answered"] == seconds * rate
                  and not result["failures"] and complete and minimum == clients
                  and before == after and not after["ended"])
        self.report("primed", passed=passed, **result, exits=after)
        if not passed:
            raise SystemExit("failed to prime the entire fleet")

    def call(self, held):
        spreads = ("many", "few") if self.options.spread == "both" else (self.options.spread,)
        for asked in filter(None, self.options.calls.split(",")):
            rate, sizes = asked.split("x")
            up, down = sizes.split("/")
            for spread in spreads:
                counts = {kind: held[kind] if spread == "many" else min(held[kind], self.options.few)
                          for kind in KINDS}
                positions = {}
                before, counted = self.snapshot(), self.counts(positions)
                if not positions or len(positions) != len(self.exits):
                    raise SystemExit("missing exit sample before the calls")
                words = [word for kind, count in counts.items() for word in (f"--{kind}", count)]
                with self.observe() as samples:
                    result = json.loads(self.run("call", *words, "--rate", rate, "--up", up, "--down", down,
                                                 "--seconds", self.options.call_seconds,
                                                 "--trim-seconds", self.options.trim_seconds,
                                                 "--callers", self.options.callers))
                result["relay_samples"] = samples
                measured = self.compare(before, self.snapshot())
                minimum, complete = self.call_coverage(positions)
                after = self.counts()
                if self.options.target_rps is not None:
                    result["capacity"] = capacity(result, held, counted, after, minimum, complete, int(rate), self.options)
                self.report("calls", spread=spread, **result, exits=after, worker_min_ready=minimum,
                            worker_samples_complete=complete, lost=after["losses"] - counted["losses"], **measured)
                if self.options.target_rps is not None and not result["capacity"]["passed"]:
                    raise SystemExit("relay capacity target missed")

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
            self.children.remove(child)
            child.kill()
            child.wait()
            time.sleep(5)
            after = self.counts()
            self.report("attack over", mode=mode, seconds=round(time.monotonic() - at, 1),
                        lost=after.get("losses", 0) - counted.get("losses", 0), **self.compare(joined, self.snapshot()))

    def drop(self):
        """End one process's exits together. The others must not notice."""
        child, kind, path = self.exits.pop(0)
        gone = json.loads(open(path, "rb").read().split(b"\n")[-2])["ready"]
        before, counted = self.snapshot(), self.counts()
        self.children.remove(child)
        child.kill()
        child.wait()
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
            calls = subprocess.Popen([str(it) for it in self.program(
                "call", *counts, "--rate", self.options.fault_calls, "--up", 64, "--down", 64,
                "--seconds", round(amount) + 8, "--callers", self.options.callers)],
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
            self.children.remove(self.redis)
            self.redis.kill()
            self.redis.wait()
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
            result = json.loads(calls.communicate()[0])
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
        if settings != ['redis_transport = "off"']:
            raise SystemExit("redis-transport needs --settings 'redis_transport = \"off\"'")
        before, counted = self.snapshot(), self.counts()
        words = [word for kind in KINDS for word in (f"--{kind}", counted.get(kind, 0))]
        calls = subprocess.Popen([str(it) for it in self.program(
            "call", *words, "--rate", 500, "--up", 256, "--down", 256, "--seconds", self.options.call_seconds,
            "--callers", self.options.callers)], stdout=subprocess.PIPE, text=True)
        log = self.logs / "relay.log"
        since = log.stat().st_size
        requested = [which, "off"] * 10 + [which]
        for each in requested:
            time.sleep(self.options.call_seconds / 25)
            path.write_text(f'redis_transport = "{each}"\n' + "".join(lines))
            self.relay.send_signal(signal.SIGHUP)
        result = json.loads(calls.communicate()[0])
        changed = check_transport_changes(log.read_bytes()[since:].decode(errors="replace"), requested)
        after = self.counts()
        self.report("transport", which=which, signals=len(requested), changed=changed, **result,
                    lost=after["losses"] - counted["losses"], ready=after["ready"],
                    **self.compare(before, self.snapshot()))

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
            done = subprocess.run([str(binary), "revoke-device", "--config", str(self.directory / "relay.toml"),
                                   "--tenant", tenant, "--device", device], capture_output=True, text=True)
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
        self.children.remove(self.far)
        self.far.kill()
        self.far.wait()
        cut = time.monotonic()
        time.sleep(0.5)
        more = self.revoke_many(200, "newest", lambda: (
            time.sleep(max(0, cut + seconds - time.monotonic())),
            self.reach_redis()))
        return more

    def restart(self, held):
        """End the relay, start it at once and wait for every exit."""
        target = sum(held.values())
        connects = self.counts()["connects"]
        started = time.monotonic()
        self.relay.send_signal(signal.SIGKILL if self.options.restart == "kill" else signal.SIGTERM)
        self.relay.wait()
        self.children.remove(self.relay)
        ended = time.monotonic() - started
        self.start_relay()
        serving = time.monotonic() - started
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

    def stop(self):
        for child in reversed(self.children):
            if child.poll() is None:
                child.kill()
        for child in self.children:
            child.wait()


def host_summary(summaries, expected):
    """An intermittent loss in one relay cannot hide behind a surplus in another."""
    if not summaries or expected < 1:
        raise ValueError("no relay sessions to measure")
    return dict(
        ready=all(s["ready"] and s["min_sessions"] == s["max_sessions"] == expected for s in summaries),
        max_gap_seconds=max(s["max_gap_seconds"] for s in summaries),
        by_relay=summaries,
        **{field: sum(s[field] for s in summaries)
           for field in ("min_sessions", "max_sessions", "min_sockets", "max_sockets")},
    )


def host_usage(rows, seconds, host):
    """Combine process totals. Sample host CPU once and keep the separate process costs."""
    result = dict(sample_seconds=seconds, computer_cores=host["computer_cores"],
                  stolen_cores=host["stolen_cores"], cgroup_cores=host["cgroup_cores"], by_relay=rows)
    for field in ("relay_mib", "relay_footprint_mib", "exits_footprint_mib", "relay_files",
                  "redis_mib", "exits_mib", "redis_script_us"):
        values = [r[field] for r in rows]
        result[field] = sum(values) if None not in values else None
    for process in ("relay", "redis", "exits"):
        field = process + "_cores"
        result[field] = round(sum(r[field] * r["sample_seconds"] for r in rows) / seconds, 6)
    return result


class RelayHost(Fleet):
    """Independent catalogs on one host. No routing or failover between relays."""

    def __init__(self, options, directory):
        super().__init__(options, directory)
        self.fleets = []
        for index in range(options.host_relays):
            child = copy.copy(options)
            child.ws //= options.host_relays
            child.rate = (options.rate + index) // options.host_relays
            child.host_relays = 1
            child.log = self.logs / f"relay-{index}"
            child.out = None
            folder = self.directory / f"relay-{index}"
            folder.mkdir()
            fleet = Fleet(child, folder)
            fleet.port_offset = index * child.ws
            self.fleets.append(fleet)

    def prepare(self):
        # Allocate and bind each listener before choosing the next set of ports.
        for fleet in self.fleets:
            fleet.prepare()
        self.relay = self.fleets[0].relay

    def grow(self, wanted, held):
        started = time.monotonic()
        each = {kind: count // len(self.fleets) for kind, count in wanted.items()}
        with ThreadPoolExecutor(max_workers=len(self.fleets)) as pool:
            ready = list(pool.map(lambda f: f.grow(each, held), self.fleets))
        self.exits = [worker for f in self.fleets for worker in f.exits]
        self.report("host_connected", wanted=sum(wanted.values()), took=round(time.monotonic() - started, 1),
                    exits=self.counts())
        return all(ready) and all(f.relay.poll() is None for f in self.fleets)

    def program(self, *words, **more):
        # Both prime and measured calls share one Rust process, one Instant
        # and one rate for the entire machine.
        return [*super().program(*words, **more), "--host-relays", len(self.fleets)]

    @contextlib.contextmanager
    def observe(self):
        summary = {}
        with contextlib.ExitStack() as stack:
            samples = [stack.enter_context(observe_relay(f.metrics_port)) for f in self.fleets]
            yield summary
        summary.update(host_summary(samples, self.options.ws // len(self.fleets)))

    def snapshot(self):
        return [fleet.snapshot() for fleet in self.fleets]

    @staticmethod
    def compare(before, after):
        rows = [Fleet.compare(a, b) for a, b in zip(before, after)]
        seconds = after[-1]["at"] - before[0]["at"]
        # Each snapshot includes whole-machine counters. Only take their
        # outermost difference, even when multiple relay processes are busy.
        first, last = before[0]["computer"], after[-1]["computer"]
        host = dict(computer_cores=round((last[0] - first[0]) / seconds, 2),
                    cgroup_cores=cgroup_cores(before[0]["cgroup"], after[-1]["cgroup"], seconds),
                    stolen_cores=round((last[1] - first[1]) / seconds, 2) if last[1] is not None else None)
        return host_usage(rows, seconds, host)

    def stop(self):
        for fleet in self.fleets:
            fleet.stop()


def main():
    options = arguments()
    files = files_each()
    directory = Path(tempfile.mkdtemp(prefix="relay-fleet-"))
    fleet = None
    try:
        fleet = (RelayHost if options.host_relays > 1 else Fleet)(options, directory)
        fleet.report("start", files_each=files, cores=os.cpu_count(), private=options.private, embedded=options.embedded,
                     loopback_ports=options.loopback_ports, per_process=options.per_process,
                     interleave_workers=options.interleave_workers,
                     relay_workers=options.relay_workers, exit_workers=options.exit_workers,
                     inherited_workers=os.environ.get("TOKIO_WORKER_THREADS"),
                     **{kind: getattr(options, kind) for kind in KINDS})
        fleet.prepare()
        held = dict.fromkeys(KINDS, 0)
        for step in options.steps.split(","):
            wanted = {kind: round(getattr(options, kind) * float(step)) for kind in KINDS}
            whole = fleet.grow(wanted, held)
            held = wanted
            if fleet.relay.poll() is not None:
                raise SystemExit("the relay ended")
            if options.target_rps is not None and not whole:
                raise SystemExit("the entire requested fleet did not connect")
            fleet.idle()
            baseline = fleet.counts() if options.park_cycles else None
            for cycle in range(1, (options.park_cycles or 1) + 1):
                fleet.prime(held)
                fleet.call(held)
                if options.park_cycles:
                    fleet.check_parked(cycle, baseline)
            if not whole:
                break
        for what in filter(None, options.faults.split(",")):
            fleet.fault(what)
        if options.hostile:
            fleet.attack(held)
        if options.drop:
            fleet.drop()
        elif options.restart != "none":
            fleet.restart(held)
            fleet.idle()
    finally:
        if fleet is not None:
            fleet.stop()
        shutil.rmtree(directory)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    if sys.argv[1:2] == ["--far-away"]:
        asyncio.run(far_away(int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])))
    main()
