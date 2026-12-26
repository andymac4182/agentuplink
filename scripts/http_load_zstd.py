"""Decide whether compressed HTTP bodies are worth it (M6-C867). Runs on the host only."""
from statistics import median

# Fixed before the first run. Do not change a limit after reading a result.
# Each limit is on one pair: the value with compression on, divided by the
# value with it off. "min" is the least allowed ratio and "max" the greatest.
SAVES = {"wireToExit": ("max", .50), "wireToRelay": ("max", .50)}
# Opting in adds a marker of about 22 bytes to every OPEN, toward the exit.
SAME_BYTES = {"wireToExit": ("max", 1.02), "wireToRelay": ("max", 1.02)}
SAME_SPEED = {"callsPerSecond": ("min", .95), "p50Ms": ("max", 1.05), "p99Ms": ("max", 1.20)}
SAME_CPU = {"relayCpuUs": ("max", 1.10), "exitCpuUs": ("max", 1.10)}
# On a fast link there is little to win, so some cost is acceptable.
FAST_LINK_COST = {"callsPerSecond": ("min", .80), "p50Ms": ("max", 1.25), "p99Ms": ("max", 1.50),
                  "relayCpuUs": ("max", 1.50), "exitCpuUs": ("max", 1.50)}
EVENTS = {**SAME_BYTES, "eventP50Ms": ("max", 1.10), "eventP99Ms": ("max", 1.25)}
LIMITS = {
    "small": {"direct": {**SAME_BYTES, **SAME_SPEED, **SAME_CPU},
              "far": {**SAME_BYTES, **SAME_SPEED}},
    "json": {"direct": {**SAME_BYTES, **SAME_SPEED, **SAME_CPU}, "close": {**SAVES, **FAST_LINK_COST},
             "far": {**SAVES, **SAME_SPEED}},
    "json-1m": {"direct": {**SAME_BYTES, **SAME_SPEED, **SAME_CPU}, "close": {**SAVES, **FAST_LINK_COST},
                "far": {**SAVES, **SAME_SPEED}},
    "random": {"direct": {**SAME_BYTES, **SAME_SPEED, **SAME_CPU}, "close": {**SAME_BYTES, **SAME_SPEED, **SAME_CPU},
               "far": {**SAME_BYTES, **SAME_SPEED}},
    "events": {"direct": {**EVENTS, **SAME_CPU}, "far": EVENTS},
}
# Of five pairs, at least four within the limit pass and at most one fails.
PAIRS, PASS_AT, FAIL_AT = 5, 4, 1

LINKS = {"direct": "No added delay", "close": "2 ms on both legs", "far": "200 ms on both legs"}
CASES = {"small": "256 B reply", "json": "JSON, 64 KiB each way", "json-1m": "JSON, 1 MiB each way",
         "random": "Random, 64 KiB each way", "events": "50 events of 160 B, 20 ms apart"}
NAMES = {"wireToExit": "Wire bytes to exit, per call", "wireToRelay": "Wire bytes to relay, per call",
         "callsPerSecond": "Calls/s", "p50Ms": "p50 (ms)", "p99Ms": "p99 (ms)",
         "relayCpuUs": "Relay CPU (µs/call)", "exitCpuUs": "Exit CPU (µs/call)",
         "eventP50Ms": "Event delay p50 (ms)", "eventP99Ms": "Event delay p99 (ms)"}
REFUSED = ("ROTATION_FREEZE", "CONNECTION_LIMIT", "RESOURCE_EXHAUSTED", "ADMISSION_LIMIT", "STREAM_LIMIT",
           "OWNER_NOT_READY", "DEVICE_OFFLINE", "AUTHORIZATION_UNAVAILABLE", "FORBIDDEN", "DEVICE_REJECTED",
           "NOT_DISPATCHED")
# The relay's counters. In a relay, compress is requests and expand is replies.
COUNTERS = {"RawBytes": ("compress", "expand"), "WireBytes": ("compress", "expand"),
            "Records": ("compress", "expand"),
            "Misses": ("little_saving", "over_ratio", "compressor_failed", "unexpected_frame"),
            "Untried": ("short_body", "compressed_type", "short_chunk", "private"),
            "Failures": ("corrupt", "local", "header", "not_negotiated"),
            "Streams": ("selected", "not_allowed", "session_off", "near_exit", "busy_relay")}


def number(value):
    return value if type(value) in (int, float) and value >= 0 else ""


def columns(name, args, step):
    """The extra summary.csv columns of one trial. A blank value was not measured."""
    arm = "off" if args[args.index("--body-zstd") + 1] == "off" else "on"
    metrics = step.get("metrics") or {}
    wire = step.get("wireBytes") or {}
    events = step.get("eventMs") or {}
    errors = step.get("errors") or {}
    row = dict(arm=arm, pair=int(name.split("-")[-2]), proven="BODY_ZSTD_MISMATCH" not in step["failures"],
               refused=sum(errors.get(code, 0) for code in REFUSED),
               uploadBodyBytes=step["ok"] * step["uploadBytes"], replyBodyBytes=step["ok"] * step["downloadBytes"],
               wireToExitBytes=number(wire.get("toExit")), wireToRelayBytes=number(wire.get("toRelay")),
               p50Ms=number(step["latencyMs"].get("p50")), eventP50Ms=number(events.get("p50")),
               eventP99Ms=number(events.get("p99")), hostBusyPercent=number(step.get("hostBusyPercent")))
    for family, keys in COUNTERS.items():
        counts = metrics.get("bodyZstd" + family) or {}
        row.update({f"zstd{family}_{key}": number(counts.get(key)) for key in keys})
    return row


def value(row, metric):
    """One figure of one trial, or None."""
    source = {"callsPerSecond": "verifiedRps", "relayCpuUs": "relayCpuUsPerVerified",
              "exitCpuUs": "exitCpuUsPerVerified", "wireToExit": "wireToExitBytes",
              "wireToRelay": "wireToRelayBytes"}.get(metric, metric)
    figure = row.get(source)
    if figure in (None, "", 0) or not row["complete"] or not row["verified"]:
        return None
    return figure / row["verified"] if metric.startswith("wire") else figure


def verdict(ratios, kind, limit):
    if len(ratios) != PAIRS or None in ratios:
        return "not decided"
    within = sum(ratio >= limit if kind == "min" else ratio <= limit for ratio in ratios)
    return "pass" if within >= PASS_AT else "fail" if within <= FAIL_AT else "unclear"


def comparison(rows):
    trials = {}
    for row in rows:
        trials.setdefault((row["profile"], row["mode"]), {}).setdefault(row["pair"], {})[row["arm"]] = row
    lines, verdicts = [], []
    for case, links in LIMITS.items():
        for mode, limits in links.items():
            pairs = trials.get((case, mode))
            if not pairs:
                verdicts.append("not decided")
                continue
            both = [pair for pair in pairs.values() if pair.keys() == {"off", "on"}]
            arms = {arm: [pair[arm] for pair in both] for arm in ("off", "on")}
            proven = len(both) == len(pairs) and all(row["proven"] for row in (*arms["off"], *arms["on"]))
            failed = {arm: sum(row["failed"] for row in arms[arm]) for arm in arms}
            refused = {arm: sum(row["refused"] for row in arms[arm]) for arm in arms}
            state = ("not decided" if len(both) != PAIRS or not proven else
                     "fail" if failed["on"] > failed["off"] else "pass")
            verdicts.append(state)
            lines += [f"## {CASES[case]} · {LINKS[mode]}", "",
                      f"Compression as asked in every trial: {'yes' if proven else '**no, ignore this case**'}. "
                      f"Failed calls off / on: {failed['off']} / {failed['on']}, "
                      f"of them refused {refused['off']} / {refused['on']}. Verdict: {state}.", "",
                      "| Measure | Off | On | On / off | Limit | Pairs within | Verdict |",
                      "| --- | ---: | ---: | ---: | ---: | ---: | --- |"]
            for metric in NAMES:
                figures = {arm: [value(row, metric) for row in arms[arm]] for arm in arms}
                ratios = [on / off if on and off else None for off, on in zip(figures["off"], figures["on"])]
                if metric not in limits and not any(ratios):
                    continue
                known = bool(ratios) and None not in ratios
                shown = [f"{median(figures[arm]):,.1f}" if known else "—" for arm in ("off", "on")]
                shown.append(f"{median(ratios):.3f}" if known else "—")
                if metric in limits:
                    kind, limit = limits[metric]
                    result = verdict(ratios, kind, limit) if proven else "not decided"
                    verdicts.append(result)
                    within = sum(r is not None and (r >= limit if kind == "min" else r <= limit) for r in ratios)
                    shown += [f"{'≥' if kind == 'min' else '≤'} {limit:.2f}", f"{within}/{len(ratios)}", result]
                else:
                    shown += ["—", "—", "recorded only"]
                lines.append(f"| {NAMES[metric]} | {' | '.join(shown)} |")
            lines.append("")
    overall = next((state for state in ("fail", "not decided", "unclear") if state in verdicts), "pass")
    return "\n".join([
        "# HTTP bodies with compression off and on", "", f"Overall: **{overall}**.", "",
        "Off and on ran one after the other, as a pair. Each figure is the median of its trials.",
        "On / off is the median of the ratios in each pair. The limits were fixed before the run.",
        f"A limit passes if {PASS_AT} of {PAIRS} pairs are within it, fails if {FAIL_AT} or fewer are, "
        "and is unclear between.", "Wire bytes are what the kernel sent on all device connections, control and data: "
        "TLS records and anything sent again, without TCP and IP headers.", "", *lines])
