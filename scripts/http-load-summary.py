"""Summarize local HTTP capacity runs, CPU profiles or the direct caller control."""
import argparse
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import re
from statistics import median


PAYLOADS = {
    "small": ("256 B reply", 0, 256),
    "medium": ("64 KiB each way", 65536, 65536),
    "upload": ("1 MiB upload", 1048576, 256),
    "download": ("4 MiB reply", 0, 4194304),
}
ROUTES = {"a": "Pinned A", "b": "Pinned B", "group": "Group"}
FLOOR = 1000
GROUP_SECONDS = 335


def check(condition):
    if not condition:
        raise ValueError("inconsistent capacity evidence")


def count(value, *, limit=1_000_000):
    check(type(value) is int and 0 <= value <= limit)
    return value


def counter(value):
    """Counters emitted by the JS driver must be exact, nonnegative integers."""
    return count(value, limit=2**53 - 1)


def milliseconds(value):
    check(type(value) in (int, float) and math.isfinite(value) and 0 < value <= 750_000)
    return value


def verify_measurement(selected, profile, plan, step, workers, *, phase, seconds, concurrency, rate, rotation,
                       cpu_path=False, path_timing=False, warmup=64, requests=0):
    """Reconcile one measured HTTP step with the expected plan and both origins."""
    check(all((key in step) == (cpu_path or path_timing) for key in ("pathTiming", "redisScripts")))
    check(("diagnostics" in step) == cpu_path)
    _, upload, download = PAYLOADS[profile]
    check(plan["profile"] == step["profile"] == profile and plan["seconds"] == seconds)
    check(count(plan["phase"]) == count(step["phase"]) == phase)
    check(step["concurrency"] == plan["concurrency"] == concurrency)
    # A single local generator runs in the main thread and has no worker pool.
    step_workers = step.get("generatorWorkers", 1) if requests else step["generatorWorkers"]
    check(count(step_workers) == workers and 1 <= count(step["peakInFlight"]) <= concurrency)
    check(plan["rate"] == rate and count(plan["requests"]) == requests and plan["warmup"] == warmup)
    check(step["uploadBytes"] == upload and step["downloadBytes"] == download)
    duration = milliseconds(step["elapsedMs"])
    p95 = milliseconds(step["latencyMs"]["p95"])
    ok = count(step["ok"])
    check(duration >= seconds * 1000 and 0 < ok == count(step["attempted"]))
    if requests:
        check(seconds == 0 and ok == requests)
    check(rate == 0 or ok <= seconds * rate)
    check(count(step["failed"]) == count(step["unknownPosts"]) == 0 and step["errors"] == {})
    check("bodyMismatches" not in step)
    for field in ("exits", "exitRps", "warmupExits"):
        check(set(step[field]) == set("abl"))
    check(sum(count(step["warmupExits"][key]) for key in selected) == plan["warmup"])
    check(all(count(step["warmupExits"][key]) == 0 for key in "abl" if key not in selected))
    totals = {key: count(step["exits"][key]) for key in "abl"}
    check(sum(totals.values()) == ok and totals["l"] == 0)
    if rotation or "recoveries" in step:
        check(set(step["rotations"]) == set(step["recoveries"]) == set("ab"))
    for key in "ab":
        check(totals[key] == count(step["originReceipts"][key]))
        check((totals[key] > 0) == (key in selected))
        check(math.isclose(step["exitRps"][key], totals[key] * 1000 / duration, abs_tol=0.001))
        if rotation or "recoveries" in step:
            scheduled = count(step["rotations"][key]) - count(step["recoveries"][key])
            check(scheduled >= int(rotation))
        for field in ("originAborted", "originRejected"):
            if field in step:
                check(count(step[field][key]) == 0)
    # Include every drain completion in the average and the receipt ledger.
    # Only the planned full seconds contribute to the lowest-second column.
    intervals = step["intervals"]
    check(isinstance(intervals, list) and 0 < len(intervals) <= 700)
    observed = dict.fromkeys("abl", 0)
    lowest = ok
    previous = -1
    full_seconds = 0
    for interval in intervals:
        second = count(interval["second"])
        check(previous < second < 700 and second * 1000 <= duration)
        previous = second
        check(count(interval["failed"]) == 0)
        check(set(interval["exits"]) == set("abl"))
        bucket = {key: count(interval["exits"][key]) for key in "abl"}
        check(sum(bucket.values()) == count(interval["ok"]))
        for key in "abl":
            observed[key] += bucket[key]
        if second < seconds:
            full_seconds += 1
            lowest = min(lowest, *(bucket[key] for key in selected))
    check(observed == totals)
    # No completion means no bucket. Only infer a stall after reconciling
    # every completion with the per-exit receipts, including the drain.
    if full_seconds < seconds:
        lowest = 0
    return ok, totals, duration, p95, lowest


def measured_row(selector, profile, plan, step, workers):
    """Emit only fixed labels and counters, never input strings or error details."""
    group = selector == "group"
    selected = "ab" if group else selector
    ok, totals, duration, p95, lowest = verify_measurement(
        selected, profile, plan, step, workers, phase=tuple(PAYLOADS).index(profile),
        seconds=GROUP_SECONDS if group else 60, concurrency=12 if group else 16,
        rate=2950 if group else 1800, rotation=group,
    )
    below = any(totals[key] * 1000 < FLOOR * duration for key in selected)
    check(step["failures"] == (["BELOW_MIN_EXIT_RPS"] if below else []))
    rates = [f"{totals[key] * 1000 / duration:,.2f}" if key in selected else "—" for key in "ab"]
    return [f"{ok:,}", *rates, f"{lowest:,}", f"{p95:,.2f}"], below


def group_seconds(step):
    """Summarize a reconciled group step. A missing full second had no completions."""
    counts = {key: [0] * GROUP_SECONDS for key in "ab"}
    for bucket in step["intervals"]:
        second = bucket["second"]
        if second < GROUP_SECONDS:
            for key in counts:
                counts[key][second] = bucket["exits"][key]

    def pair(values):
        return " / ".join(f"{value:,}" for value in values)

    below = pair(sum(n < FLOOR for n in series) for series in counts.values())
    lowest = pair(min(series) for series in counts.values())
    when = pair(series.index(min(series)) for series in counts.values())
    around = [pair(series[i] for series in counts.values()) for i in (299, 300, 301)]
    return [below, lowest, when, *around]


def read_json(path):
    with path.open("rb") as source:
        content = source.read(8_000_001)
    check(len(content) <= 8_000_000)
    return json.loads(content)


def read_local_h2(path, selector, *, floor, rotation, steps, warmup, rtt, cpu_path=False,
                  caller_rtt=0, redis_rtt=0):
    """Check the common envelope before applying a suite's timing and queue rules."""
    report = read_json(path)
    check(report["schema"] == 1 and report["target"] == "local" and report["selector"] == selector)
    check(report["connection"] == "h2" and report["minExitRps"] == floor)
    check(report.get("tunnelTransport", "websocket") == "websocket")
    check(report["h2WindowKiB"] == 5120 and 1 <= count(report["generatorWorkers"]) <= 8)
    for key, expected in (("callerRttMs", caller_rtt), ("redisRttMs", redis_rtt)):
        check(count(report[key]) == expected if expected else key not in report)
    check(all(key not in report for key in ("exitStartGapSeconds", "redisScripts", "diagnostics",
                                             "httpOpenReservations", "httpWindowLargePool", "httpOpenProfile", "minEarlyPercent")))
    for field, required in (
        ("binarySha256", {"tunnel-relay", "tunnel-exit-node"}),
        ("scriptSha256", {"http-load.py", "http-load.cjs", "http-load-origin.cjs"}),
    ):
        digests = report[field]
        if cpu_path and field == "scriptSha256":
            required.update(("http-load-metrics.cjs", "http-load-report.cjs", "http-load-demo.cjs",
                             "http_load_profile.py"))
        check(isinstance(digests, dict) and required <= digests.keys())
        check(all(re.fullmatch("[0-9a-f]{64}", value) for value in digests.values()))
    check(isinstance(report["host"], dict) and {"os", "arch", "cpus"} <= report["host"].keys())
    check(isinstance(report["runtime"], dict) and {"node", "python"} <= report["runtime"].keys())
    check(report["warmup"] == warmup and report["originClose"] is False)
    check(report["delayMs"] == 0 and report["tunnelRttMs"] == rtt)
    check(report["requireRotation"] is rotation)
    check(report["requestedSteps"] == steps == len(report["plan"]) == len(report["steps"]))
    check(report["status"] == ("fail" if any(s["failures"] for s in report["steps"]) else "pass"))
    return report


def read_measurements(path, selector, *, floor, rotation, steps, cpu_path=False):
    report = read_local_h2(path, selector, floor=floor, rotation=rotation, steps=steps,
                           warmup=64, rtt=0, cpu_path=cpu_path)
    check(all(key not in report for key in ("httpWindowKiB", "relayQueueKiB", "exitQueueKiB")))
    if cpu_path:
        check(report["pathTiming"] is True and report["observer"] == "cpu-path")
    else:
        check("pathTiming" not in report and report.get("observer") is None)
    return report


def read_report(directory, selector):
    return read_measurements(directory / f"capacity-{selector}" / "report.json", selector,
                             floor=FLOOR, rotation=selector == "group", steps=len(PAYLOADS))


def run_identity(report):
    return tuple(report[k] for k in ("binarySha256", "scriptSha256", "host", "runtime", "generatorWorkers"))


def comparison_scripts():
    """Match the six workload drivers in http-load.py without following paths in a report."""
    here = Path(__file__).resolve().parent
    names = ("http-load.py", "http-load.cjs", "http-load-metrics.cjs", "http-load-report.cjs",
             "http-load-origin.cjs", "http-load-demo.cjs")
    return {name: hashlib.sha256((here / name).read_bytes()).hexdigest() for name in names}


def verify_comparison_run(report, previous):
    """Require a consistent build, current drivers, and sequential measured intervals."""
    identity = run_identity(report)
    started = datetime.fromisoformat(report["startedAt"])
    check(started.utcoffset() is not None)
    if previous is None:
        check(report["scriptSha256"] == comparison_scripts())
    else:
        expected, last_start, seconds = previous
        check(identity == expected and (started - last_start).total_seconds() >= seconds)
    # startedAt truncates to seconds. Two short serial runs may share a stamp.
    measured = sum(milliseconds(step["elapsedMs"]) for step in report["steps"])
    return identity, started, math.floor(measured / 1000)


def verify_warm_connections(step, calls, *, serial):
    check(count(step["connections"]) == 0 and count(step["reused"]) == calls)
    # Only concurrent trials can need additional connections at the origin.
    check(count(step["originConnections"]) <= (0 if serial else calls))


def profile_samples(diagnostics, calls, host_os):
    """Keep macOS wall stacks separate from Linux user-space CPU samples."""
    check(diagnostics["schema"] == 1 and diagnostics["mode"] == "cpu-path")
    check(diagnostics["status"] == "ok" and diagnostics["errors"] == [] and count(diagnostics["ok"]) == calls)
    platform = diagnostics["platform"]
    check((platform, host_os) in (("darwin", "Darwin"), ("linux", "Linux")))
    kind = "wall" if platform == "darwin" else "cpu"
    targets = diagnostics["targets"]
    check(isinstance(targets, dict) and set(targets) == {"caller", "relay", "redis", "originA", "originB", "a", "b"})
    samples = {}
    for role, data in targets.items():
        stack = data["stacks"][kind]
        check(stack["kind"] == kind)
        total = count(stack["samples"])
        categories, groups = stack["categories"], stack["cryptoGroups"]
        check(isinstance(categories, dict) and isinstance(groups, dict))
        check(total > 0 and sum(map(count, categories.values())) == total)
        check(sum(map(count, groups.values())) == categories["crypto"])
        samples[role] = (total, groups["sha256"], groups["aesGcm"], categories["crypto"])
    exits = [a + b for a, b in zip(samples["a"], samples["b"])]
    endpoints = [*samples["relay"][:3], *exits[:3]]
    if kind == "wall":
        # A blocked thread contributes wall samples. Pooling them across
        # processes would give the busiest thread pool undue weight.
        return endpoints, None
    # perf sampled the same event at the same frequency for each process.
    # Use actual sample counts, never a mean of seven percentages.
    total, sha, aes, crypto = map(sum, zip(*samples.values()))
    shares = [f"{n:,} ({n / total:.2%})" for n in (sha, aes, crypto)]
    return endpoints, [f"{total:,}", *shares]


def relay_stage_means(metrics, calls, mean_ms):
    """Use measured response heads only. Warm-up has its own scrape."""
    local = metrics["optional"]["localProxy"]
    check(count(local["heads"]) == calls)
    stages = ("identity", "selection", "grant", "admission", "open", "head")
    values = local["stageMicroseconds"]
    check(isinstance(values, dict) and set(values) == set(stages))
    elapsed = [counter(values[key]) / calls / 1000 for key in stages]
    check(sum(elapsed) <= mean_ms + 0.001)
    return elapsed


def redis_script_rates(step, calls):
    """Redis counters include warm-up and background operations on this fixture."""
    scripts = step["redisScripts"]
    check(isinstance(scripts, dict))
    runs = counter(scripts["calls"])
    check(runs > 0)
    requests = calls + sum(counter(n) for n in step["warmupExits"].values())
    return runs / requests, counter(scripts["microseconds"]) / requests


def relay_work(step, calls, mean_ms):
    """These intervals overlap the request path. Never add them to end-to-end time."""
    metrics = step["metrics"]
    elapsed = relay_stage_means(metrics, calls, mean_ms)
    runs_per_call, script_us = redis_script_rates(step, calls)

    # Busy time is relative to the metrics scrape window, which can be
    # slightly longer than the caller's elapsed time.
    counters = metrics["counters"]
    window = count(metrics["durationMs"]) * 1000
    commands = counter(counters["actorCommands"])
    check(window > 0 and commands > 0)
    handling_us = count(counters["actorBusyMicroseconds"], limit=window)
    busy = handling_us / window
    reported = metrics["actorBusyFractionLowerBound"]
    check(type(reported) in (float, int) and math.isclose(busy, reported))
    queue = metrics["sampled"]["queueBytes"]
    peak = counter(queue["peak"])
    check(counter(queue["min"]) <= counter(queue["max"]) == peak)

    # One relay command loop and one Redis server, each shared by both exits.
    # Use unrounded deltas. The two processes can work at the same time.
    target = 2 * FLOOR
    actor_us = handling_us / calls
    projected = [
        f"{commands * target / calls:,.0f}", f"{actor_us:,.2f}", f"{actor_us * target / 1000:,.1f}",
        f"{runs_per_call * target:,.0f}", f"{script_us * target / 1000:,.1f}",
    ]
    return [f"{v:.3f}" for v in elapsed], [
        f"{commands / calls:.2f}", f"{100 * busy:.1f}%", f"{peak / 1024:,.1f}",
        f"{runs_per_call:.2f}", f"{script_us:.2f}",
    ], projected


def resident_memory(step):
    """Report independent process peaks. They need not occur simultaneously."""
    peaks = []
    for key in ("relay", "exitA", "exitB", "redis", "originA", "originB"):
        proc = step["processes"][key]
        if "observations" not in proc and "peakSampledRssKiB" not in proc:
            peaks.append("—")
            continue
        check(count(proc["observations"]) > 2)
        peak = counter(proc["peakSampledRssKiB"])
        check(peak > 0 and counter(proc["endRssKiB"]) <= peak)
        peaks.append(f"{peak / 1024:,.1f}")
    caller = counter(step["generatorPeakRssKiB"])
    check(caller > 0)
    return [*peaks, f"{caller / 1024:,.1f}"]


def target_estimates(step, calls, duration, mean_ms, cpu_ms):
    """Project a fixed two-exit workload without predicting an achievable rate."""
    # The mean is rounded to the nearest microsecond. Every request interval
    # falls inside the measurement, including any drain after the deadline.
    check((mean_ms - 0.0005) * calls <= step["peakInFlight"] * duration)
    calls_per_ms = 2 * FLOOR / 1000
    in_flight = mean_ms * calls / duration
    cores = cpu_ms * calls_per_ms / calls
    gbps = FLOOR * 8 / 1_000_000_000
    return [f"{in_flight:.2f}", f"{mean_ms * calls_per_ms:.2f}", f"{cores:.2f}",
            f"{step['uploadBytes'] * gbps:.3f}", f"{step['downloadBytes'] * gbps:.3f}"]


PATH_STAGES = ("toOriginMs", "uploadMs", "originMs", "toHeadersMs", "receiveMs", "totalMs")


def path_means(timing, calls, duration):
    """Five contiguous stages and their total, rounded independently to a microsecond."""
    check(count(timing["count"]) == calls)
    values = [timing[name]["mean"] for name in PATH_STAGES]
    total = milliseconds(values[-1])
    check(total <= duration and all(type(v) in (int, float) and 0 <= v <= total for v in values[:-1]))
    check(abs(sum(values[:-1]) - total) <= 0.003001)
    return values


def verified_slowest(timing, calls):
    """Stage means on the same slowest calls. Older profiles lack the subset."""
    if "slowest" not in timing:
        return None
    slow = timing["slowest"]
    check(isinstance(slow, dict) and set(slow) == {"count", "cutoffMs", "means"})
    size = count(slow["count"])
    check(size == (calls + 19) // 20)
    check(isinstance(slow["means"], dict) and set(slow["means"]) == set(PATH_STAGES))
    values = [slow["means"][name] for name in PATH_STAGES]
    check(all(type(v) in (int, float) and 0 <= v <= 60_000 for v in [slow["cutoffMs"], *values]))
    check(slow["cutoffMs"] <= values[-1] and values[-1] >= timing["totalMs"]["mean"])
    check(math.isclose(sum(values[:-1]), values[-1], abs_tol=0.003001))
    # Each stage total for the subset must fit within the complete sample,
    # allowing for independently rounded microsecond means.
    for name, value in zip(PATH_STAGES, values):
        maximum = timing[name]["max"]
        check(type(maximum) in (int, float) and value <= maximum <= 60_033)
        check((value - 0.000501) * size <= (timing[name]["mean"] + 0.000501) * calls)
    return slow


def slow_path_row(timing, label, calls):
    slow = verified_slowest(timing, calls)
    if slow is None:
        return None
    return [label, f"{slow['count']:,}", f"{slow['cutoffMs']:.3f}",
            *[f"{slow['means'][name]:.3f}" for name in PATH_STAGES]]


def profile_row(directory, profile):
    report = read_measurements(directory / f"cpu-{profile}" / "report.json", "group", floor=None,
                               rotation=False, steps=1, cpu_path=True)
    check(report["generatorWorkers"] == 3 and report["status"] == "pass")
    step = report["steps"][0]
    calls, _, duration, _, _ = verify_measurement(
        "ab", profile, report["plan"][0], step, 3, phase=0, seconds=20, concurrency=12, rate=2950,
        rotation=False, cpu_path=True,
    )
    check(step["rotations"] == step["originAborted"] == step["originRejected"] == {"a": 0, "b": 0})
    timing = step["pathTiming"]
    means = path_means(timing, calls, duration)
    costs = step["processes"]
    check(isinstance(costs, dict) and set(costs) == {"relay", "exitA", "exitB", "redis", "originA", "originB"})
    cpu = {role: data["cpuMs"] for role, data in costs.items()}
    cpu["caller"] = step["generatorCpuMs"]
    check(all(type(v) in (float, int) and 0 < v <= 100_000_000_000_000 for v in cpu.values()))
    cpu_ms = [cpu["relay"], cpu["exitA"] + cpu["exitB"], cpu["redis"], cpu["caller"],
              cpu["originA"] + cpu["originB"], sum(cpu.values())]
    cores = cpu_ms[-1] / duration
    host_row = None
    if "cpuWindowMs" in step:
        # The main caller and fixture sample their counters in sequence at
        # the same two barriers. Use each side's own elapsed interval.
        interval = milliseconds(step["cpuWindowMs"])
        check(interval + 0.001 >= duration)
        cores = cpu["caller"] / interval
        for role, data in costs.items():
            span = milliseconds(data["sampleElapsedMs"])
            check(span + 0.001 >= duration)
            cores += cpu[role] / span
        cpus = count(report["host"]["cpus"], limit=65536)
        check(cpus > 0)
        busy = step.get("hostBusyPercent")
        check(busy is None or type(busy) in (int, float) and 0 <= busy <= 100)
        host_row = [PAYLOADS[profile][0], f"{busy:.1f}%" if busy is not None else "—",
                    f"{100 * cores / cpus:.1f}%" if cores <= cpus else "—"]
    samples, whole_path = profile_samples(step["diagnostics"], calls, report["host"]["os"])
    stages, work, projected = relay_work(step, calls, means[-1])
    label = PAYLOADS[profile][0]
    return run_identity(report), [
        [label, *[f"{v:.3f}" for v in means]],
        slow_path_row(timing, label, calls),
        [label, *[f"{v / calls:.3f}" for v in cpu_ms], f"{cores:.2f}"],
        [label, f"{calls:,}", *[f"{n:,}" for n in samples]],
        [label, *whole_path] if whole_path else None,
        [label, *stages],
        [label, *work],
        [label, *resident_memory(step)],
        [label, *target_estimates(step, calls, duration, means[-1], cpu_ms[-1])],
        [label, *projected],
        host_row,
    ]


def profile_summary(directory):
    """Publish the matched set together. Never interpolate input labels or diagnostics."""
    try:
        identities, rows = zip(*(profile_row(directory, name) for name in PAYLOADS))
        check(all(value == identities[0] for value in identities))
        check(all([v is None for v in row] == [v is None for v in rows[0]] for row in rows))
    except (OSError, KeyError, ValueError, OverflowError, TypeError, RecursionError):
        return "Missing or inconsistent CPU profiles. Check all four cpu-path reports.", 2
    sampling = ("Linux user-space CPU samples" if identities[0][2]["os"] == "Linux"
                else "macOS wall-clock samples, including waits")
    lines = ["## End-to-end group profiles", "",
             "These 20-second diagnostics exclude rotation. Run the separate capacity check for the rate verdict."]
    for index, (title, headings) in enumerate([
        ("Mean elapsed milliseconds per verified call",
         "Start to origin | Read upload | Origin work | Reply ready to headers | Headers to verified end | Total mean"),
        ("Mean milliseconds for the slowest 5% of verified calls",
         "Calls | Cutoff | Start to origin | Read upload | Origin work | Reply ready to headers | Headers to verified end | Total mean"),
        ("CPU milliseconds per verified group call and average cores in use",
         "Relay | Exits | Redis | Caller | Origins | Total CPU | Cores in use"),
        (sampling, "Calls | Relay samples | SHA-256 | AES/GCM | Exit samples | SHA-256 | AES/GCM"),
        ("Linux user-space CPU samples across all seven processes",
         "Total samples | SHA-256 | AES/GCM | All TLS and cryptography"),
        ("Mean milliseconds inside the relay through response headers",
         "Authenticate | Select exit | Check grant | Prepare | Register | Wait for headers"),
        ("Relay and Redis work",
         "Commands/call | Actor busy, minimum | Peak queue KiB | Scripts/call | Script µs/call"),
        ("Peak resident memory in MiB",
         "Relay | Exit A | Exit B | Redis | Origin A | Origin B | Caller"),
        (f"Estimates at {FLOOR:,} requests/s per exit",
         "Mean in flight now | Mean in flight at target | Total cores at target | Upload Gbit/s per exit | Reply Gbit/s per exit"),
        (f"Serialized work at {2 * FLOOR:,} requests/s across both exits",
         "Relay commands/s | Actor µs/call | Actor ms/s | Redis scripts/s | Redis script ms/s"),
        ("Whole-host CPU after warm-up", "Host busy | Seven test processes, estimated"),
    ]):
        if rows[0][index] is None:
            continue
        lines.extend(["", "### " + title, "", "| Payload | " + headings + " |",
                      "| --- |" + " ---: |" * (len(rows[0][index]) - 1)])
        lines.extend("| " + " | ".join(row[index]) + " |" for row in rows)
        if index == 1:
            lines.extend(["", "The cutoff is the shortest total time in this subset. Compare each column with "
                          "the mean above to see where these same calls spent extra time. Stage percentiles "
                          "can come from different calls and cannot be added."])
    if identities[0][2]["os"] == "Linux":
        lines.extend(["", "Whole-path percentages use the sum of user-space CPU samples from the caller, relay, "
                      "Redis, both exits and both origins. The TLS and cryptography count includes SHA-256 "
                      "and AES/GCM. These samples exclude kernel time and waits. They cannot predict time "
                      "saved per request."])
    scope = ("Host and process CPU counters exclude warm-up and include the shared worker start delay "
             "and collection of worker results. "
             "Host busy includes other applications. Sequential counter reads make the gap approximate."
             if rows[0][-1] else "Server process CPU time includes some setup and warm-up.")
    lines.extend(["", "The CPU table combines the two exits and the two origins. The relay and exit sample table "
                  "combines both exits. SHA-256 and AES/GCM are subsets of each sample total. " + scope,
                  "", "Relay stages overlap the request timeline. Waiting for headers can include the upload. "
                  "Redis counters include warm-up and background work. Script time excludes network transit.",
                  "", "The caller reports its process high-water mark. Other peaks are sampled independently. "
                  "A dash means too few samples. Use the allocation profiles to measure allocation volume.",
                  "", "The estimates hold mean latency and CPU cost per call constant across the two exits. "
                  "At 2,000 calls/s with 12 in flight the mean time budget is 6 ms. "
                  "Bandwidth counts payload bytes only. The estimates do not establish capacity.",
                  "", "The relay actor and the fixture Redis server each have 1,000 ms per second. "
                  "Compare each time column with that budget separately. Actor time covers elapsed time "
                  "handling commands, including waits. Redis time covers script execution only. "
                  "Both omit other work on the same resource. Values above 1,000 require lower cost per "
                  "call or more parallelism to reach this rate."])
    return "\n".join(lines), 0


def caller_summary(path):
    """Only a full balanced --measure run has meaningful rates across trials."""
    cases = [("upload", 3), ("upload", 6), ("download", 3), ("download", 6)]
    expected = [(i + 1, *cases[(i + j) % 4]) for i in range(4) for j in (0, 1, 3, 2)]
    rows = {case: [] for case in cases}
    keys = {"control", "round", "profile", "workers", "seconds", "ok", "elapsedMs", "totalRps",
            "p95Ms", "callerCpuMsPerCall", "listenerCpuMsPerCall", "hostBusyPercent"}
    try:
        with path.open("rb") as source:
            raw = source.read(65537)
        check(len(raw) <= 65536)
        for line, case in zip(raw.splitlines(), expected, strict=True):
            record = json.loads(line)
            check(set(record) == keys and record["control"] == "direct-loopback")
            check((count(record["round"]), record["profile"], count(record["workers"])) == case)
            seconds = count(record["seconds"])
            ok = count(record["ok"])
            duration = milliseconds(record["elapsedMs"])
            check(seconds == 16 and 0 < ok <= seconds * 2950 and seconds * 1000 <= duration <= 60000)
            rate = ok * 1000 / duration
            check(type(record["totalRps"]) in (int, float) and math.isclose(record["totalRps"], rate))
            p95 = milliseconds(record["p95Ms"])
            check(p95 <= duration)
            busy = record["hostBusyPercent"]
            check(busy is None or type(busy) in (int, float) and 0 <= busy <= 100)
            cpu = milliseconds(record["callerCpuMsPerCall"])
            listener = record["listenerCpuMsPerCall"]
            if listener is not None:
                milliseconds(listener)
            rows[case[1:]].append((ok, rate, p95, cpu, listener, busy))
    except (OSError, KeyError, ValueError, OverflowError, TypeError, RecursionError):
        return "Missing or inconsistent direct caller measurements. Supply all 16 measured steps.", 2

    def cell(values, decimals):
        return "—" if None in values else f"{median(values):,.{decimals}f}"

    lines = [
        "## Direct caller and TLS listener",
        "",
        "Each row covers four trials of 16 seconds with 12 calls in flight. Rates are totals on "
        "one host. No exit or relay participated. This control cannot pass the per-exit gate.",
        "",
        "| Payload | Workers | Verified | Median req/s | Range req/s | Median p95 ms | "
        "Caller CPU ms/call | Listener CPU ms/call | Host busy |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for (profile, workers), trials in rows.items():
        counts, rates, p95, caller, listener, busy = zip(*trials)
        utilization = "—" if None in busy else f"{median(busy):.1f}%"
        lines.append(f"| {PAYLOADS[profile][0]} | {workers} | {sum(counts):,} | {cell(rates, 2)} | "
                     f"{min(rates):,.2f}–{max(rates):,.2f} | {cell(p95, 2)} | {cell(caller, 3)} | "
                     f"{cell(listener, 3)} | {utilization} |")
    lines += ["", "Compare with 2,000 total requests/s for two exits at 1,000 each. "
              "CPU costs and host utilization are medians. Host activity includes other applications. "
              "Repeat wide ranges on an idle machine before choosing a worker count."]
    return "\n".join(lines), 0


def summary(directory):
    lines = [
        "## HTTP capacity per exit",
        "",
        "Each selected exit needs 1,000 validated requests/s on average, including drain time. "
        "Group runs also require both exits to rotate. Lowest second shows the smallest count "
        "on any selected exit during a full second.",
        "",
        "| Route | Payload | Verified | A req/s | B req/s | Lowest second | p95 ms | Result |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    verdict, reference = 0, None
    windows = []
    for selector, route in ROUTES.items():
        try:
            report = read_report(directory, selector)
            identity = run_identity(report)
            if reference is None:
                reference = identity
            check(reference == identity)
        except (OSError, KeyError, ValueError, OverflowError, TypeError, RecursionError):
            lines.append(f"| {route} | All | — | — | — | — | — | Missing or inconsistent report |")
            verdict = 2
            continue
        for index, (profile, (label, _, _)) in enumerate(PAYLOADS.items()):
            try:
                cells, below = measured_row(selector, profile, report["plan"][index],
                                            report["steps"][index], report["generatorWorkers"])
                if selector == "group":
                    windows.append("| " + " | ".join([label, *group_seconds(report["steps"][index])]) + " |")
                cells.append("Below rate" if below else "Passed")
                if below:
                    verdict = max(verdict, 1)
            except (KeyError, ValueError, OverflowError, TypeError):
                cells = ["—"] * 5 + ["Check failed or evidence inconsistent"]
                verdict = 2
            lines.append("| " + " | ".join([route, label, *cells]) + " |")
    if windows:
        lines += [
            "", "### Group completions by second", "",
            "Each pair shows A / B. Seconds start at zero. The first minimum and the seconds "
            f"below 1,000 cover all {GROUP_SECONDS} scheduled seconds, excluding drain. "
            "Seconds 299–301 show the counts around the scheduled rotation. Actual handover time can vary.",
            "",
            "| Payload | Seconds below 1,000 | Lowest count | First low at (s) | 299 s | 300 s | 301 s |",
            "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
            *windows,
        ]
    lines += ["", "The load step enforces the rate. See the JSON and offline HTML reports for failure details."]
    return "\n".join(lines), verdict


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="report directory, or direct JSON lines file with --caller")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--cpu-path", action="store_true", help="read cpu-{small,medium,upload,download} profiles")
    mode.add_argument("--caller", action="store_true", help="read a caller_capacity --measure JSON lines file")
    args = parser.parse_args()
    summarize = caller_summary if args.caller else profile_summary if args.cpu_path else summary
    markdown, status = summarize(args.path)
    print(markdown)
    raise SystemExit(status)
