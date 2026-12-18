"""Summarize three local capacity runs or four separate end-to-end CPU profiles."""
import argparse
import json
import math
from pathlib import Path
import re


PAYLOADS = {
    "small": ("256 B reply", 0, 256),
    "medium": ("64 KiB each way", 65536, 65536),
    "upload": ("1 MiB upload", 1048576, 256),
    "download": ("4 MiB reply", 0, 4194304),
}
ROUTES = {"a": "Pinned A", "b": "Pinned B", "group": "Group"}
FLOOR = 1000


def check(condition):
    if not condition:
        raise ValueError("inconsistent capacity evidence")


def count(value):
    check(type(value) is int and 0 <= value <= 1_000_000)
    return value


def milliseconds(value):
    check(type(value) in (int, float) and math.isfinite(value) and 0 < value <= 750_000)
    return value


def verify_measurement(selected, profile, plan, step, workers, *, phase, seconds, concurrency, rate, rotation,
                       cpu_path=False):
    """Reconcile one timed HTTP step with the expected plan and both origins."""
    check(all((key in step) == cpu_path for key in ("pathTiming", "redisScripts", "diagnostics")))
    _, upload, download = PAYLOADS[profile]
    check(plan["profile"] == step["profile"] == profile and plan["seconds"] == seconds)
    check(count(plan["phase"]) == count(step["phase"]) == phase)
    check(step["concurrency"] == plan["concurrency"] == concurrency)
    check(count(step["generatorWorkers"]) == workers and 1 <= count(step["peakInFlight"]) <= plan["concurrency"])
    check(plan["rate"] == rate and plan["requests"] == 0 and plan["warmup"] == 64)
    check(step["uploadBytes"] == upload and step["downloadBytes"] == download)
    duration = milliseconds(step["elapsedMs"])
    p95 = milliseconds(step["latencyMs"]["p95"])
    ok = count(step["ok"])
    check(duration >= seconds * 1000 and 0 < ok == count(step["attempted"]))
    check(rate == 0 or ok <= seconds * rate)
    check(count(step["failed"]) == count(step["unknownPosts"]) == 0 and step["errors"] == {})
    for field in ("exits", "exitRps", "warmupExits"):
        check(set(step[field]) == set("abl"))
    check(sum(count(step["warmupExits"][key]) for key in selected) == plan["warmup"])
    check(all(count(step["warmupExits"][key]) == 0 for key in "abl" if key not in selected))
    totals = {key: count(step["exits"][key]) for key in "abl"}
    check(sum(totals.values()) == ok and totals["l"] == 0)
    for key in "ab":
        check(totals[key] == count(step["originReceipts"][key]))
        check((totals[key] > 0) == (key in selected))
        check(math.isclose(step["exitRps"][key], totals[key] * 1000 / duration, abs_tol=0.001))
        if rotation:
            check(count(step["rotations"][key]) > 0)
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
        seconds=335 if group else 60, concurrency=12 if group else 16,
        rate=2950 if group else 1800, rotation=group,
    )
    below = any(totals[key] * 1000 < FLOOR * duration for key in selected)
    check(step["failures"] == (["BELOW_MIN_EXIT_RPS"] if below else []))
    rates = [f"{totals[key] * 1000 / duration:,.2f}" if key in selected else "—" for key in "ab"]
    return [f"{ok:,}", *rates, f"{lowest:,}", f"{p95:,.2f}"], below


def read_json(path):
    with path.open("rb") as source:
        content = source.read(8_000_001)
    check(len(content) <= 8_000_000)
    return json.loads(content)


def read_measurements(path, selector, *, floor, rotation, steps, cpu_path=False):
    report = read_json(path)
    check(report["schema"] == 1 and report["target"] == "local" and report["selector"] == selector)
    check(report["connection"] == "h2" and report["minExitRps"] == floor)
    check(report["h2WindowKiB"] == 5120 and 1 <= count(report["generatorWorkers"]) <= 8)
    check(all(key not in report for key in ("relayQueueKiB", "exitQueueKiB", "callerRttMs", "redisRttMs",
                                              "redisScripts", "diagnostics")))
    if cpu_path:
        check(report["pathTiming"] is True and report["observer"] == "cpu-path")
    else:
        check("pathTiming" not in report and report.get("observer") is None)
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
    check(report["warmup"] == 64 and report["originClose"] is False)
    check(report["delayMs"] == report["tunnelRttMs"] == 0)
    check(report["requireRotation"] is rotation)
    check(report["requestedSteps"] == steps == len(report["plan"]) == len(report["steps"]))
    check(report["status"] == ("fail" if any(s["failures"] for s in report["steps"]) else "pass"))
    return report


def read_report(directory, selector):
    return read_measurements(directory / f"capacity-{selector}" / "report.json", selector,
                             floor=FLOOR, rotation=selector == "group", steps=len(PAYLOADS))


def run_identity(report):
    return tuple(report[k] for k in ("binarySha256", "scriptSha256", "host", "runtime", "generatorWorkers"))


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
        samples[role] = (total, groups["sha256"], groups["aesGcm"])
    exits = [a + b for a, b in zip(samples["a"], samples["b"])]
    return [*samples["relay"], *exits]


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
    check(count(timing["count"]) == calls == count(step["metrics"]["optional"]["localProxy"]["heads"]))
    means = [timing[name + "Ms"]["mean"] for name in ("toOrigin", "upload", "origin", "toHeaders", "receive", "total")]
    check(all(type(v) in (float, int) and 0 <= v <= duration for v in means))
    # Each of the five stages and the overall mean is rounded to a microsecond.
    check(means[-1] > 0 and math.isclose(sum(means[:-1]), means[-1], abs_tol=0.003001))
    costs = step["processes"]
    check(isinstance(costs, dict) and set(costs) == {"relay", "exitA", "exitB", "redis", "originA", "originB"})
    cpu = {role: data["cpuMs"] for role, data in costs.items()}
    cpu["caller"] = step["generatorCpuMs"]
    check(all(type(v) in (float, int) and 0 < v <= 100_000_000_000_000 for v in cpu.values()))
    cpu_ms = [cpu["relay"], cpu["exitA"] + cpu["exitB"], cpu["redis"], cpu["caller"],
              cpu["originA"] + cpu["originB"], sum(cpu.values())]
    samples = profile_samples(step["diagnostics"], calls, report["host"]["os"])
    label = PAYLOADS[profile][0]
    return run_identity(report), [
        [label, *[f"{v:.3f}" for v in means]],
        [label, *[f"{v / calls:.3f}" for v in cpu_ms], f"{cpu_ms[-1] / duration:.2f}"],
        [label, f"{calls:,}", *[f"{n:,}" for n in samples]],
    ]


def profile_summary(directory):
    """Publish the matched set together. Never interpolate input labels or diagnostics."""
    try:
        identities, rows = zip(*(profile_row(directory, name) for name in PAYLOADS))
        check(all(value == identities[0] for value in identities))
    except (OSError, KeyError, ValueError, OverflowError, TypeError, RecursionError):
        return "Missing or inconsistent CPU profiles. Check all four cpu-path reports.", 2
    sampling = ("Linux user-space CPU samples" if identities[0][2]["os"] == "Linux"
                else "macOS wall-clock samples, including waits")
    lines = ["## End-to-end group profiles", "",
             "These 20-second diagnostics exclude rotation. Run the separate capacity check for the rate verdict."]
    for index, (title, headings) in enumerate([
        ("Mean elapsed milliseconds per verified call",
         "Start to origin | Read upload | Origin work | Reply ready to headers | Headers to verified end | Total mean"),
        ("CPU milliseconds per verified group call and average cores in use",
         "Relay | Exits | Redis | Caller | Origins | Total CPU | Cores in use"),
        (sampling, "Calls | Relay samples | SHA-256 | AES/GCM | Exit samples | SHA-256 | AES/GCM"),
    ]):
        lines.extend(["", "### " + title, "", "| Payload | " + headings + " |",
                      "| --- |" + " ---: |" * (len(rows[0][index]) - 1)])
        lines.extend("| " + " | ".join(row[index]) + " |" for row in rows)
    lines.extend(["", "Exits and origins each combine both processes. SHA-256 and AES/GCM are subsets "
                  "of each sample total. CPU time includes some setup and warm-up and can overlap across cores."])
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
                cells.append("Below rate" if below else "Passed")
                if below:
                    verdict = max(verdict, 1)
            except (KeyError, ValueError, OverflowError, TypeError):
                cells = ["—"] * 5 + ["Check failed or evidence inconsistent"]
                verdict = 2
            lines.append("| " + " | ".join([route, label, *cells]) + " |")
    lines += ["", "The load step enforces the rate. See the JSON and offline HTML reports for failure details."]
    return "\n".join(lines), verdict


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--cpu-path", action="store_true", help="read cpu-{small,medium,upload,download} profiles")
    args = parser.parse_args()
    markdown, status = (profile_summary if args.cpu_path else summary)(args.directory)
    print(markdown)
    raise SystemExit(status)
