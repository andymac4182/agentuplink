#!/usr/bin/env python3
"""Compare direct exit transports over an isolated 200 ms Linux packet path."""
import argparse
import csv
import hashlib
import io
import json
import math
from pathlib import Path
import re
from statistics import median
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from http_load_packet_plan import CALLER_MODES, ONE_WAY_MS, SOURCES, SUITES, TCP_LIMIT_MODES, TCP_LIMITS, plan  # noqa: E402
from http_load_packet_probe import CALLER_PORT, PORT, check_tcp_defaults, require  # noqa: E402
import http_load_zstd  # noqa: E402

IMAGE = "agentuplink-packets:local"
MAX_LINE = 2 * 1024 * 1024

DEFAULT_MTU = 65536
# Only this fixed shell fragment has NET_ADMIN, with the one helper it starts
# to vary the delay of the `jitter` link. It runs inside a new Docker
# network namespace with only lo up. The test inputs arrive
# over stdin after dropping privileges. No host volume or published port.
SETUP = r"""
set -eu
place=root
limit=16384
if [ "$(ip -o link show up | wc -l)" -ne 1 ] || [ -z "$(ip -o link show up dev lo)" ]; then
    echo 'Expected isolated loopback networking' >&2
    exit 2
fi
tc qdisc add dev lo clsact
pair() {
    send=$1
    receive=$2
    selectors=$3
    shift 3
    ip link add "$send" type veth peer name "$receive"
    ip link set "$send" mtu 65535 up
    ip link set "$receive" mtu 65535 up
    [ "$place" = root ] || tc qdisc add dev "$send" root $split
    tc qdisc add dev "$send" $place handle 10: netem limit "$limit" delay "$delay" "$@"
    tc qdisc add dev "$receive" clsact
    for proto in 6 17; do
        for side in $selectors; do
            for number in $ports; do
                tc filter add dev lo egress protocol ip pref 10 u32 match ip protocol "$proto" 0xff \
                    match ip "$side" "$number" 0xffff action mirred egress redirect dev "$send"
            done
        done
    done
    tc filter add dev "$receive" ingress protocol ip u32 match u32 0 0 action skbedit ptype host
    ordered "$send" "$receive"
}
# Keep packets in order, as a real path nearly always does. A veth pair hands
# each packet to whichever CPU released it. TCP then takes the reordering
# for loss and shrinks its window. Receive offload gives the pair one ordered
# queue, but only once the sender stops segmentation offload (M6-C831).
ordered() {
    python3 -I - "$@" <<'ORDERED'
import array, fcntl, socket, struct, sys
def device(name, command, value=0):
    data = array.array("B", struct.pack("II", command, value))
    fcntl.ioctl(link, 0x8946, struct.pack("16sP16x", name.encode(), data.buffer_info()[0]))
    return struct.unpack("II", data.tobytes())[1]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as link:
    send, receive = sys.argv[1:]
    device(receive, 0x2C, 1)
    device(send, 0x1F, 0)
    if not device(receive, 0x2B) or device(send, 0x1E):
        raise SystemExit("Could not keep test packets in order")
ORDERED
}
# A link for the slow-start trials, one pair for each direction. The arguments
# are the delay in microseconds, Mbit/s, queue bytes, burst bytes, percent of
# random loss and a seed for jitter. 0 turns a part off.
shape() {
    limit=100000
    delay=$1us
    # TCP hands whole bursts to the device. The outer tbf is far too fast to
    # matter, but its small burst splits them, so that every loss and every
    # place in the queue is one real packet.
    place="parent 5:1"
    split="handle 5: tbf rate 20gbit burst 2000 limit 1000000000"
    extra=
    [ "$5" = 0 ] || extra="loss random $5%"
    # With a rate, netem never lets a packet overtake the one before it.
    [ "$6" = 0 ] || extra="rate 10gbit"
    pair aubuf auin dport $extra
    pair auback aubackin sport $extra
    for device in aubuf auback; do
        [ "$2" = 0 ] || tc qdisc add dev "$device" parent 10:1 handle 20: tbf \
            rate "$2mbit" burst "$4" limit "$3"
    done
    if [ "$6" != 0 ]; then
        python3 -I - "$1" "$6" <<'JITTER' | tc -batch - >/dev/null &
import random, sys, time
base, seed = map(int, sys.argv[1:])
draw = random.Random(seed)
while True:
    for device in "aubuf", "auback":
        delay = base + draw.randint(5000, 30000)
        print(f"qdisc change dev {device} parent 5:1 handle 10: netem limit 100000 delay {delay}us rate 10gbit", flush=True)
    time.sleep(.05)
JITTER
        sleep .3
    fi
}
ports=$1
delay=100ms
# Loopback sets the TCP segment size. Its default packs many segments into
# one delayed packet, which also makes random loss cheaper for TCP.
ip link set lo mtu "$5"
case "$2" in
    delay|base|send|receive|wide|far) pair aubuf auin 'sport dport' ;;
    loss) pair aubuf auin 'sport dport' loss random 0.1% ;;
    close) delay=1ms; pair aubuf auin 'sport dport' ;;
    direct) ;;
    access) pair aubuf auin dport rate 20mbit
            pair auback aubackin sport rate 100mbit ;;
    link) shape "$6" "$7" "$8" "$9" "${10}" "${11}" ;;
    *) exit 2 ;;
esac
exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs sh -ec '
    cd /tmp
    mkdir test
    cd test
    tar xf -
    exec python3 -IB scripts/http_load_packet_run.py "$1" "$2"
' packet-test "$3" "$4"
"""


def image_id(name):
    # Pin every batch to the same local build, even if its tag changes.
    info = json.loads(subprocess.check_output(
        ["docker", "image", "inspect", "--", name], timeout=30))
    item, = info
    require((item["Config"].get("Labels") or {}).get("dev.agentuplink.fixture") == "packet-test"
            and re.fullmatch(r"sha256:[0-9a-f]{64}", item["Id"]), "Build the packet-test image first")
    return item["Id"]


def command(image, suite, batch, mtu=DEFAULT_MTU):
    mode, _ = plan(suite)[batch]
    return container(image, mode, f"{PORT} {CALLER_PORT}" if mode in CALLER_MODES else str(PORT), suite, str(batch), str(mtu))


def container(image, mode, ports, *args, limits=None, options=()):
    """One offline container with the fixed setup. `limits` names other TCP ceilings than the mode's own."""
    limits = limits or mode
    settings = {
        # Keep loopback IPv6. The IPv4-only veth pair must stay unnumbered
        # so IPv6 address discovery does not contaminate rate calibration.
        "net.ipv6.conf.default.disable_ipv6": "1", "net.ipv6.conf.lo.disable_ipv6": "0",
        **{f"net.ipv4.conf.{scope}.{key}": value for scope in ("all", "default")
           for key, value in (("route_localnet", "1"), ("accept_local", "1"), ("rp_filter", "0"))},
    }
    if limits in TCP_LIMITS:
        settings.update({f"net.ipv4.{name}": " ".join(map(str, values))
                         for name, values in TCP_LIMITS[limits].items()})
    return [
        "docker", "run", "--pull=never", "--rm", "--init", "--network", "none",
        "--user", "0:0", "--cap-drop", "ALL", "--cap-add", "SETUID", "--cap-add", "SETGID",
        "--cap-add", "NET_ADMIN", "--security-opt", "no-new-privileges", "--read-only",
        "--tmpfs", "/tmp:rw,exec,nosuid,nodev,mode=1777,size=768m", "--pids-limit", "1024",
        *(arg for k, v in settings.items() for arg in ("--sysctl", f"{k}={v}")),
        *options, "-i", "--entrypoint", "/bin/sh", image, "-ec", SETUP, "packet-test", ports, mode, *args,
    ]


def inputs(output, root=HERE.parent, sources=SOURCES):
    digests = {}
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name in sources:
            path = root / name
            require(path.resolve() == path and path.is_file() and path.stat().st_size <= MAX_LINE,
                    "Expected regular files in the test checkout")
            data = path.read_bytes()
            digests[name] = hashlib.sha256(data).hexdigest()
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return digests


def per_second(stage, row):
    # The generator omits quiet seconds, including a possible rotation pause.
    # Account for them as zero and exclude only the post-deadline drain.
    seen = {}
    failures = 0
    for bucket in row["intervals"]:
        index = bucket["second"]
        require(type(index) is int and 0 <= index <= row["elapsedMs"] // 1000 and index not in seen
                and bucket["ok"] == bucket["exits"]["a"], "Inconsistent interval")
        failures += bucket["failed"]
        seen[index] = bucket["ok"]
    require(sum(seen.values()) == row["ok"] and failures == row["failed"], "Inconsistent interval totals")
    seconds = min(stage["seconds"], int(row["elapsedMs"] / 1000))
    counts = [seen.get(i, 0) for i in range(seconds)]
    return dict(seconds=seconds, secondsAt1000=sum(n >= 1000 for n in counts),
                zeroSeconds=counts.count(0), minimum=min(counts, default=""))


def exact_count(value):
    return value if type(value) is int and 0 <= value < 2**53 else None


def finite_number(value):
    return value if type(value) in (int, float) and math.isfinite(value) and value >= 0 else None


def process_summary(row, complete):
    processes = row.get("processes")
    relay = processes.get("relay") if isinstance(processes, dict) else None
    exit_a = processes.get("exitA") if isinstance(processes, dict) else None
    verified = exact_count(row.get("ok"))

    def cpu_cost(process):
        if not complete or not verified or not isinstance(process, dict):
            return ""
        cpu_ms = finite_number(process.get("cpuMs"))
        return round(cpu_ms * 1000 / verified, 3) if cpu_ms is not None else ""

    def sampled_peak(process):
        if not complete or not isinstance(process, dict):
            return ""
        return exact_count(process.get("peakSampledRssKiB")) or ""

    return dict(relayCpuUsPerVerified=cpu_cost(relay), exitCpuUsPerVerified=cpu_cost(exit_a),
                relayPeakRssKiB=sampled_peak(relay), exitPeakRssKiB=sampled_peak(exit_a))


def origin_summary(step):
    """Count accepted requests separately from locally finished replies."""
    def pair_total(values):
        if (isinstance(values, dict) and values.keys() == {"a", "b"}
                and all(exact_count(n) is not None and n <= 1_000_000 for n in values.values())):
            return sum(values.values())
        return ""

    receipts = step.get("originReceipts")
    total = pair_total(receipts)
    responses = step.get("originResponses")
    result = dict(originReceipts=total, originHeads="", originFinished="",
                  originClosedBeforeHead="", originClosedAfterHead="",
                  originClientErrors=pair_total(step.get("originClientErrors")),
                  originDroppedConnections=pair_total(step.get("originDroppedConnections")))
    if total == "" or not isinstance(responses, dict) or responses.keys() != {"a", "b"}:
        return result
    keys = ("heads", "finished", "closedBeforeHead", "closedAfterHead")
    for name, values in responses.items():
        if (not isinstance(values, dict) or set(values) != set(keys)
                or any(exact_count(n) is None for n in values.values())
                or values["heads"] + values["closedBeforeHead"] > receipts[name]
                or values["finished"] + values["closedAfterHead"] > values["heads"]):
            return result
    for key in keys:
        result["origin" + key[0].upper() + key[1:]] = responses["a"][key] + responses["b"][key]
    return result


def tcp_summary(name, delay):
    if not name.startswith("tcp-"):
        require("tcpInfo" not in delay, "Unexpected TCP profiling")
        return {}
    data = delay.get("tcpInfo")
    keys = ("ackedBytes", "busyMs", "receiveLimitedMs", "sendLimitedMs", "retransmits",
            "peakUnsentBytes", "medianCongestionBytes", "medianSendWindowBytes")
    row = {"tcpSamples": "", "tcpSpanMs": ""}
    for direction in ("toExit", "toRelay"):
        for field in keys:
            column = direction + field[0].upper() + field[1:]
            row[column] = ""
            if data is not None:
                number = data[direction][field]
                if field == "medianSendWindowBytes" and number is None:
                    continue
                if field.startswith("median"):
                    require(finite_number(number) is not None, "Invalid TCP observation")
                else:
                    require(exact_count(number) is not None, "Invalid TCP count")
                if field in ("ackedBytes", "busyMs", "medianCongestionBytes"):
                    require(number > 0, "Empty TCP observation")
                row[column] = number
    if data is not None:
        require(3 <= (exact_count(data["samples"]) or 0) <= 220 and
                0 < (finite_number(data["spanMs"]) or 0) <= 30000, "Invalid TCP sample span")
        row.update(tcpSamples=data["samples"], tcpSpanMs=data["spanMs"])
    return row


def summary(name, args, mode, report, digests):
    stage, = report["plan"]
    row, = report["steps"]
    delay = report["packetDelay"]
    check_tcp_defaults(mode, delay.get("tcpDefaults"))
    generators = int(args[args.index("--generator-workers") + 1]) if "--generator-workers" in args else 1
    profile = args[args.index("--http-open-profile") + 1] if "--http-open-profile" in args else None
    early = int(args[args.index("--min-early-percent") + 1]) if "--min-early-percent" in args else None
    congestion = args[args.index("--masque-congestion") + 1] if "--masque-congestion" in args else "cubic"
    zstd = args[args.index("--body-zstd") + 1] if "--body-zstd" in args else None
    target = int(args[args.index("--min-exit-rps") + 1]) if "--min-exit-rps" in args else None
    require(report["status"] in ("pass", "fail") and report["target"] == "local"
            and report["connection"] == "h2" and report["selector"] == "a"
            and report["tunnelRttMs"] == 0 and report["testDevicePort"] == PORT
            and report.get("testCallerPort") == (CALLER_PORT if mode in CALLER_MODES else None)
            and report.get("masqueCongestion", "cubic") == congestion
            and "tunnelDelay" not in report and "fleet" not in report
            and "redisProbe" not in report and "redisProbe" not in row and "redisProbeFailure" not in row
            and report.get("observer") is None and report.get("pathTiming") is True
            and report.get("httpOpenProfile") == profile and report.get("httpOpenReservations") is True
            and report.get("httpWindowLargePool") is True and report.get("httpWindowKiB") == 1024
            and report.get("minEarlyPercent") == early and report.get("minExitRps") == target
            and report.get("bodyZstd") == zstd
            and report["requireRotation"] == ("--require-rotation" in args)
            and report.get("rampSeconds") == (int(args[args.index("--ramp-seconds") + 1])
                                              if "--ramp-seconds" in args else None)
            and report["generatorWorkers"] == row.get("generatorWorkers", 1) == generators
            and report["tunnelTransport"] == args[args.index("--tunnel-transport") + 1]
            and stage["profile"] == row["profile"] == args[args.index("--profiles") + 1]
            and stage["seconds"] == int(args[args.index("--seconds") + 1])
            and stage["rate"] == int(args[args.index("--rate") + 1])
            and stage["warmup"] == int(args[args.index("--warmup") + 1])
            and stage["concurrency"] == row["concurrency"] == int(args[args.index("--steps") + 1])
            and delay["mode"] == mode and delay["oneWayMs"] == ONE_WAY_MS.get(mode, 100)
            and delay["sourceSha256"] == digests, "Packet report did not match its plan")
    require(all(exact_count(row[k]) is not None for k in ("attempted", "ok", "failed", "unknownPosts"))
            and row["attempted"] == row["ok"] + row["failed"] and row["elapsedMs"] > 0
            and 0 <= row["unknownPosts"] <= row["failed"]
            and math.isfinite(row["elapsedMs"]), "Invalid packet measurement")
    complete = row["elapsedMs"] >= stage["seconds"] * 1000 and "INCOMPLETE_RUN" not in row["failures"]
    require(report["status"] == "fail" or (complete and row["ok"] > 0 and not row["failures"] and not row["failed"]),
            "Passing report contains a failed or incomplete measurement")
    network = delay["counters"]
    metrics = row.get("metrics") or {}
    expired = metrics.get("httpOpenRefusals", {}).get("authorization_window_expired")
    waits = metrics.get("httpReclamation", {}).get("waits")
    errors = row.get("errors")
    limits = errors.get("STREAM_LIMIT", 0) if isinstance(errors, dict) else None
    rotations = row.get("rotations")
    recoveries = row.get("recoveries")
    return dict(trial=name, mode=mode, transport=report["tunnelTransport"] + ("-bbr" if congestion == "bbr" else ""), profile=stage["profile"],
                concurrent=stage["concurrency"], status=report["status"], complete=complete,
                verified=row["ok"], attempted=row["attempted"], unknownPosts=row["unknownPosts"],
                failed=row["failed"],
                **origin_summary(row), expiredOpenings=expired,
                streamLimits=exact_count(limits), journalWaits=exact_count(waits),
                verifiedRps=round(row["ok"] * 1000 / row["elapsedMs"], 3) if complete else "",
                p99Ms=finite_number(row["latencyMs"].get("p99")) if complete and row["ok"] else "",
                **per_second(stage, row),
                netemDrops=network["drops"], tcpRetransmits=network["TcpRetransSegs"],
                udpReceiveErrors=network["UdpInErrors"], clockChanges=len(delay["clockChecks"]),
                rotationsA=exact_count(rotations.get("a")) if isinstance(rotations, dict) else "",
                recoveriesA=exact_count(recoveries.get("a")) if isinstance(recoveries, dict) else "",
                **process_summary(row, complete), **tcp_summary(name, delay),
                **(http_load_zstd.columns(name, args, row) if zstd else {}))


def comparison(rows):
    """Summarize just the current pinned image, workload plan and source snapshot."""
    links = dict(delay="200 ms", wide="64 MiB TCP", access="20/100 Mbit/s", loss="0.1% loss",
                 far="200 ms on both legs, 64 MiB TCP")
    explicit = any(row["mode"] in ("base", "send", "receive") for row in rows)
    if explicit:
        for mode in TCP_LIMIT_MODES:
            settings = TCP_LIMITS[mode]
            send, receive = (settings[key][-1] // (1024 * 1024) for key in ("tcp_wmem", "tcp_rmem"))
            links[mode] = f"TCP {send} / {receive} MiB"
    payloads = dict(small="256 B GET", medium="64 KiB each way", upload="1 MiB upload", download="4 MiB reply")
    carriers = {"websocket": "WebSocket", "masque-h2": "MASQUE HTTP/2", "masque": "MASQUE HTTP/3",
                "masque-bbr": "MASQUE HTTP/3 with BBR"}
    groups = {}
    for row in rows:
        key = (row["mode"], row["profile"], row["concurrent"], row["transport"])
        groups.setdefault(key, []).append(row)
    lines = [
        "# Direct exit performance at 200 ms round trip",
        "",
        "Each row covers the same payload, concurrency, link and transport. Rates include drain time.",
        "Latency and CPU show the median of per-trial values. Verified/s is the median verified rate.",
        "Counts include every attempt, including early stops. A dash means a trial stopped early or",
        "the measurement was unavailable. A complete run can still miss a target.",
        "",
        "| Link | Payload | In flight | Transport | Passed | Complete | Verified / attempted | Uncertain POSTs "
        "| Verified/s | p99 (ms) | Relay CPU (µs/reply) | Exit CPU (µs/reply) |",
        "| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    if rows and "tcpSamples" in rows[0]:
        lines[2:2] = ["This diagnostic samples the data socket once per second. Compare its own TCP runs only.",
                      "See `summary.csv` for each sender’s receive-window and send-buffer waits.",
                      "Passed covers the HTTP checks. A blank sample count fails the separate TCP diagnostic.", ""]
    if explicit:
        lines[2:2] = ["Link shows send / receive ceilings for TCP auto-tuning. Both ends use the same limits.", ""]
    for (mode, profile, concurrent, transport), trials in groups.items():
        completed = sum(row["complete"] for row in trials)
        passed = sum(row["status"] == "pass" for row in trials)
        ok, attempted, unknown = (sum(row[k] for row in trials) for k in ("verified", "attempted", "unknownPosts"))
        estimates = []
        for key in ("verifiedRps", "p99Ms", "relayCpuUsPerVerified", "exitCpuUsPerVerified"):
            values = [r[key] for r in trials if r.get(key) not in (None, "")]
            estimates.append(f"{median(values):,.3f}" if completed == len(trials) == len(values) else "—")
        lines.append(f"| {links[mode]} | {payloads[profile]} | {concurrent} | {carriers[transport]} "
                     f"| {passed}/{len(trials)} | {completed}/{len(trials)} | {ok:,} / {attempted:,} | {unknown:,} "
                     f"| {' | '.join(estimates)} |")
    if rows and "tcpSamples" in rows[0]:
        lines += ["", "## Where the TCP sender waited", "",
                  "Each share divides the total time waiting on that limit by the total TCP busy time.",
                  "Only stable connections with complete workloads enter this table. Other attempts remain above.", "",
                  "| Link | Transport | Sender | Included | Busy (s) | Receive window | Send buffer |",
                  "| --- | --- | --- | ---: | ---: | ---: | ---: |"]
        for (mode, _, _, transport), trials in groups.items():
            included = [r for r in trials if r.get("tcpSamples") and r["complete"]]
            for direction, sender in (("toExit", "Relay"), ("toRelay", "Exit")):
                busy = sum(r[direction + "BusyMs"] for r in included)
                totals = [sum(r[direction + k] for r in included) for k in ("ReceiveLimitedMs", "SendLimitedMs")]
                stats = [f"{busy / 1000:.2f}", *(f"{100 * n / busy:.1f}%" for n in totals)] if busy else ["—"] * 3
                lines.append(f"| {links[mode]} | {carriers[transport]} | {sender} | {len(included)}/{len(trials)} "
                             f"| {' | '.join(stats)} |")
    lines += ["", "CPU covers each process during the timed workload, including any failed calls.",
              "See `summary.csv` for individual trials and `reports.jsonl` for receipt and failure details.", ""]
    return "\n".join(lines)


def consume(stream, trials, mode, digests, image, raw, table, *, rows=None, mtu=DEFAULT_MTU):
    failed = 0
    for tag, args in trials:
        line = stream.readline(MAX_LINE + 1)
        require(line, f"No result for {tag}. Check the preceding setup or workload error.")
        require(len(line) <= MAX_LINE, "Oversized packet report")
        name, report = json.loads(line)
        require(tag == name, "Unexpected order of packet reports")
        report["packetDelay"].update(imageId=image, loopbackMtu=mtu)
        raw.write(json.dumps([name, report], allow_nan=False, separators=(",", ":")) + "\n")
        raw.flush()
        result = summary(tag, args, mode, report, digests)
        writer = csv.DictWriter(table, fieldnames=result)
        if table.tell() == 0:
            writer.writeheader()
        writer.writerow(result)
        table.flush()
        if rows is not None:
            rows.append(result)
        missing_profile = result.get("tcpSamples") == ""
        if missing_profile:
            print(tag, "TCP profile unavailable", file=sys.stderr)
        failed += result["status"] == "fail" or missing_profile
        print(tag, result["status"], result["verified"], "verified of", result["attempted"],
              result["verifiedRps"] if result["complete"] else "incomplete", flush=True)
    require(not stream.read(1), "Unexpected extra packet report")
    return failed


def run(options):
    groups = plan(options.suite)
    if options.plan:
        for mode, trials in groups:
            for tag, args in trials:
                print(mode, tag, *args)
        return 0
    image = image_id(options.image)
    output = options.out
    output.mkdir(mode=0o700, parents=True)
    failed = 0
    rows = []
    with tempfile.TemporaryFile() as archive, (output / "reports.jsonl").open("x") as raw, \
            (output / "summary.csv").open("x", newline="") as table:
        digests = inputs(archive)
        for batch, (mode, trials) in enumerate(groups):
            archive.seek(0)
            with subprocess.Popen(command(image, options.suite, batch, options.mtu), stdin=archive,
                                  stdout=subprocess.PIPE) as process:
                try:
                    failed += consume(process.stdout, trials, mode, digests, image, raw, table, rows=rows,
                                      mtu=options.mtu)
                    require(process.wait(timeout=60) == 0, "Packet container exited with an error")
                finally:
                    if process.poll() is None:
                        process.terminate()
    with (output / "comparison.md").open("x", encoding="utf-8") as overview:
        report = http_load_zstd.comparison if options.suite.startswith("zstd") else comparison
        overview.write(report(rows) + f"\nPackets used a {options.mtu:,}-byte MTU.\n")
    print(f"Saved {output} with {failed} failed trials")
    return int(failed > 0)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == "slow-start":
        import http_load_slow_start
        return http_load_slow_start.main(argv[1:], image_id, container, inputs)
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog="Use slow-start --help to compare the opt-in TCP slow start with the default.")
    parser.add_argument("suite", choices=SUITES)
    parser.add_argument("--image", default=IMAGE, help="trusted local packet-test image")
    parser.add_argument("--mtu", type=int, choices=(1500, DEFAULT_MTU), default=DEFAULT_MTU,
                        help="loopback packet size, 1500 to match most networks")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--plan", action="store_true", help="list workloads offline")
    selection.add_argument("--out", type=Path, help="new directory for comparison.md, reports.jsonl and summary.csv")
    try:
        return run(parser.parse_args(argv))
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, RuntimeError) else
              "Check Docker, the packet-test image, the checkout and a fresh output directory.", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
