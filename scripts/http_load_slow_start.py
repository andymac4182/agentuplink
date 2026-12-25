"""Run the paired slow-start trials and judge them by the rules fixed beforehand (M6-C846)."""
import argparse
import csv
import io
import json
from math import comb
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile
import time

from http_load_packet_plan import SOURCES
from http_load_packet_probe import CALLER_PORT, PORT, require
from http_load_slow_start_plan import (
    ARMS, FAR, FLOW_PORT, LINKS, LOW_SSTHRESH, REACHED_SHARE, REFUSED_LIMIT, SHORT_LINKS,
    SLOW_START_SOURCES, STAGES, TRANSPORTS, load_for, trials,
)

MAX_ROW = 4 * 1024 * 1024
MTU = 1500
# A trial with one of these lost a session, so a control timeout is possible.
SESSION_FAILURES = frozenset(("SESSION_CHANGED", "SESSION_SNAPSHOT_UNAVAILABLE", "EXIT_NOT_READY", "POSTFLIGHT_FAILED"))


# --- Running ---------------------------------------------------------------

def trial_command(container, image, trial, cpus=None):
    link = trial["link"]
    spec = json.dumps(trial, separators=(",", ":"))
    options = ["--name", f"reno-{os.getpid()}-{trial['tag'].replace('.', '-')}"]
    options += ["--cpus", str(cpus)] if cpus else []
    if link == FAR:
        # Exactly the link of the far-cold suite.
        return container(image, "far", f"{PORT} {CALLER_PORT}", "slow-start", spec, str(MTU), options=options)
    shape = LINKS[link]
    ports = f"{PORT} {FLOW_PORT}" if shape.flow else str(PORT)
    return container(image, "link", ports, "slow-start", spec, str(MTU), *shape.shell(trial["seed"]),
                     limits="wide", options=options)


def run_trial(command, archive, tag, seconds):
    """Return the measurement, or None when the fixture failed. Setup messages go to stderr."""
    archive.seek(0)
    try:
        done = subprocess.run(command, stdin=archive, stdout=subprocess.PIPE, timeout=seconds + 300)
        require(done.returncode == 0 and 0 < len(done.stdout) <= MAX_ROW, "The trial did not finish")
        name, result = json.loads(done.stdout)
        require(name == tag, "Unexpected trial")
        return result
    except (RuntimeError, ValueError, subprocess.SubprocessError):
        return None


def remove(command):
    """A timeout stops the client, not always the container. True when nothing of it is left running."""
    try:
        subprocess.run(["docker", "rm", "-f", command[command.index("--name") + 1]],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def start(options, image_id, inputs, archive):
    """Fix the whole plan on disk before the first trial, or load the one to continue."""
    path = options.out / "manifest.json"
    if options.resume:
        manifest = json.loads(path.read_text())
        digests = inputs(archive, sources=SOURCES + SLOW_START_SOURCES)
        require(manifest["sourceSha256"] == digests and manifest["imageId"] == image_id(manifest["imageId"])
                and manifest["cpus"] == options.cpus, "Continue only with the same image, CPUs and scripts")
        return manifest
    options.out.mkdir(mode=0o700, parents=True)
    links = options.links.split(",") if options.links else None
    manifest = dict(schema=1, stage=options.stage, seed=options.seed, imageId=image_id(options.image),
                    cpus=options.cpus, mtu=MTU, sourceSha256=inputs(archive, sources=SOURCES + SLOW_START_SOURCES),
                    trials=trials(options.stage, options.seed, options.blocks, links))
    path.write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def run(options, image_id, container, inputs):
    with tempfile.TemporaryFile() as archive:
        manifest = start(options, image_id, inputs, archive)
        done = {row["tag"] for row in read_rows(options.out) if row["result"]}
        waiting = [trial for trial in manifest["trials"] if trial["tag"] not in done]
        until = time.monotonic() + options.minutes * 60 if options.minutes else None
        void = 0
        with (options.out / "trials.jsonl").open("a") as output:
            for index, trial in enumerate(waiting):
                if until and time.monotonic() >= until:
                    print(f"Stopped at the time limit with {len(waiting) - index} trials left. Continue with --resume.")
                    return 3
                load, began = round(os.getloadavg()[0], 2), time.monotonic()
                command = trial_command(container, manifest["imageId"], trial, manifest["cpus"])
                try:
                    result = run_trial(command, archive, trial["tag"], trial["seconds"])
                finally:
                    removed = remove(command)
                void += result is None
                row = dict(tag=trial["tag"], hostLoad=load, tookSeconds=round(time.monotonic() - began, 1),
                           at=time.strftime("%Y-%m-%dT%H:%M:%S%z"), result=result)
                output.write(json.dumps(row, separators=(",", ":"), allow_nan=False) + "\n")
                output.flush()
                print(trial["tag"], describe(result), f"{row['tookSeconds']:.0f} s", flush=True)
                if not removed:
                    # It could still load the host during the next trial.
                    print("Stopped, because Docker did not remove the last container. Remove it, then use --resume.")
                    return 3
    print(f"Saved {options.out}" + (f" with {void} void trials. Repeat them with --resume." if void else ""))
    return int(void > 0)


def describe(result):
    if result is None:
        return "void"
    calls, sockets = result["calls"], result["sockets"]
    ends = " ".join(f"{way}={sockets[way]['finalAlgorithm']}/{(sockets[way]['slowStartEnd'] or {}).get('ssthresh', '-')}"
                    for way in ("toExit", "toRelay"))
    return f"{calls['answered']} answered, {calls['refused']} refused, {calls['otherFailures']} other, {ends}"


# --- Judging ---------------------------------------------------------------

def read_rows(directory):
    path = directory / "trials.jsonl"
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines()]


def fisher(a, a_total, b, b_total):
    """Two-sided exact test: add up every table no more likely than the one seen."""
    total, hits = a_total + b_total, a + b
    ways = [comb(a_total, k) * comb(b_total, hits - k) if 0 <= hits - k <= b_total else 0
            for k in range(min(a_total, hits) + 1)]
    return min(1.0, sum(w for w in ways if w <= ways[a]) / comb(total, hits))


def upper_bound(trials_without_failure):
    """Highest failure rate that 95% confidence still allows after no failures."""
    return 1 - .05 ** (1 / trials_without_failure)


def reached(per_second, rate):
    """Seconds before answers hold 95% of the asked rate on average over three seconds, or None."""
    for second in range(len(per_second) - 2):
        if sum(per_second[second:second + 3]) >= 3 * REACHED_SHARE * rate:
            return second
    return None


def flow_windows(row):
    """Split the other flow's rate at the moment the relay's data socket went back to CUBIC."""
    rates = row["result"]["sockets"]["flow"]["mbitPerSecond"]
    changes = row["result"]["sockets"]["toExit"]["algorithms"]
    back = next((ms for (ms, name), (_, last) in zip(changes[1:], changes) if last == "reno" and name == "cubic"), None)
    return rates, None if back is None else max(0, min(len(rates), round(back / 1000)))


def flatten(trial, row):
    """The figures the report needs, for one trial."""
    calls, sockets, kernel, link = (row["result"][k] for k in ("calls", "sockets", "kernel", "link"))
    full = trial["seconds"] * 1000
    ways = {way: sockets[way] for way in ("toExit", "toRelay")}
    thresholds = {way: (data["slowStartEnd"] or {}).get("ssthresh") for way, data in ways.items()}
    timed = kernel["timed"]
    return dict(
        refused=calls["refused"], other=calls["otherFailures"], failed=calls["refused"] > REFUSED_LIMIT,
        complete=calls["elapsedMs"] >= full and "INCOMPLETE_RUN" not in calls["failures"],
        # Answers after the asked seconds do not count toward the rate.
        rate=sum(calls["answeredPerSecond"]) / trial["seconds"], p50=calls["p50Ms"], p99=calls["p99Ms"],
        perSecond=calls["answeredPerSecond"],
        reached=reached(calls["answeredPerSecond"], load_for(trial["link"]).rate),
        retransmits=timed["RetransSegs"], timeouts=timed["TCPTimeouts"],
        dataRetransmits=sum(data["retransmits"] for data in ways.values()),
        queueDrops=sum(way["queueDrops"] for way in link.values()),
        randomDrops=sum(way["randomDrops"] for way in link.values()),
        hystartDelay=timed["TCPHystartDelayDetect"], hystartTrain=timed["TCPHystartTrainDetect"],
        hystartDelayTotal=kernel["sinceStart"]["TCPHystartDelayDetect"],
        hystartTrainTotal=kernel["sinceStart"]["TCPHystartTrainDetect"],
        low=any(n is not None and n < LOW_SSTHRESH for n in thresholds.values()), thresholds=thresholds,
        final={way: data["finalAlgorithm"] for way, data in ways.items()},
        switched=any(name == "reno" for data in ways.values() for _, name in data["algorithms"]),
        controlRtt=(sockets["controlRttMs"] or {}).get("median"),
        counts=calls["tcpStart"] or {},
        sessionLost=bool(SESSION_FAILURES & set(calls["failures"]) or calls["recoveries"]))


def middle(values):
    known = [v for v in values if v is not None]
    return median(known) if known else None


def show(value, digits=0):
    return "-" if value is None else f"{value:,.{digits}f}"


def arm_cells(rows):
    """One arm of one case as (label, text) pairs."""
    def med(key, digits=0):
        return show(middle(r[key] for r in rows), digits)

    late = [r["reached"] for r in rows if r["reached"] is not None]
    cells = [
        ("Trials", str(len(rows))),
        (f"Failures (over {REFUSED_LIMIT:,} refused)", str(sum(r["failed"] for r in rows))),
        ("Trials cut short", str(sum(not r["complete"] for r in rows))),
        ("Refused calls, median / most", f"{med('refused')} / {max(r['refused'] for r in rows):,}"),
        ("Other failed calls, median / most", f"{med('other')} / {max(r['other'] for r in rows):,}"),
        ("Answered per second", med("rate", 1)), ("p50 (ms)", med("p50")), ("p99 (ms)", med("p99")),
        ("Seconds to 95% of the asked rate", f"{show(middle(late))}, never in {len(rows) - len(late)}"),
        ("Retransmits on the data connection", med("dataRetransmits")),
        ("Retransmits on every socket", med("retransmits")), ("TCP timeouts", med("timeouts")),
        ("Queue drops / random drops, whole trial", f"{med('queueDrops')} / {med('randomDrops')}"),
        ("HyStart stops by delay / by train, timed part", f"{med('hystartDelay')} / {med('hystartTrain')}"),
        ("HyStart stops by delay / by train, whole trial", f"{med('hystartDelayTotal')} / {med('hystartTrainTotal')}"),
    ]
    for way, name in (("toExit", "relay"), ("toRelay", "exit")):
        names = [r["final"][way] or "unknown" for r in rows]
        cells.append((f"Last algorithm, {name}", ", ".join(f"{n} {names.count(n)}" for n in sorted(set(names)))))
        ended = [r["thresholds"][way] for r in rows if r["thresholds"][way] is not None]
        cells.append((f"ssthresh when slow start ended, {name}: lowest / median",
                      f"{show(min(ended, default=None))} / {show(middle(ended))}, not ended in {len(rows) - len(ended)}"))
    return cells + [
        (f"Trials with ssthresh under {LOW_SSTHRESH:,} packets", str(sum(r["low"] for r in rows))),
        ("RTT of the other device sockets (ms)", med("controlRtt", 1)),
        ("Trials that lost a session", str(sum(r["sessionLost"] for r in rows)))]


def harm_verdict(link, rows, pairs):
    """The proposed limits for one link: a list of (rule, met or None, detail)."""
    old, new = (rows[arm] for arm in ARMS)
    if link in SHORT_LINKS:
        count = sum(r["switched"] for r in new)
        return [("No socket switched", not count, f"{count} trials switched")]
    result = []
    for name, key, worst, sign in (("Rate at most 5% worse", "rate", .95, 1), ("p99 at most 10% worse", "p99", 1.10, -1)):
        a, b = (middle(r[key] for r in arm) for arm in (old, new))
        met = None if not a or b is None else sign * (b - a * worst) >= 0
        result.append((name, met, f"{show(a, 1)} to {show(b, 1)}"))
    lost = sum(r["sessionLost"] for r in new)
    result.append(("No control timeout", not lost, f"{lost} trials lost a session"))
    if link in LINKS and LINKS[link].flow:
        parts = {"whole run": [], "before the handover": [], "after the handover": []}
        for one, two in pairs:
            (a, _), (b, back) = flow_windows(one), flow_windows(two)
            length = min(len(a), len(b))
            for part, low, high in (("whole run", 0, length), ("before the handover", 0, length if back is None else back),
                                    ("after the handover", length if back is None else back, length)):
                if min(high, length) - low >= 2:  # One second alone is noise.
                    parts[part].append((median(a[low:high]), median(b[low:high])))
        for part, values in parts.items():
            a, b = middle(x for x, _ in values), middle(y for _, y in values)
            met = None if not a else b >= .9 * a
            result.append((f"Other flow's share at most 10% lower, {part}", met,
                           f"{show(a, 1)} to {show(b, 1)} Mbit/s in {len(values)} pairs"))
    return result


def decisions(rows):
    """What the setting's own counters say, added up over the trials. Control sockets count too."""
    parts = []
    for end, name in (("relay", "relay"), ("exitA", "exit")):
        total = {}
        for row in rows:
            for key, count in (row["counts"].get(end) or {}).items():
                if key != "active" and count:
                    total[key] = total.get(key, 0) + count
        parts.append(f"{name}: " + (", ".join(f"{key} {total[key]}" for key in sorted(total)) or "none"))
    return "Counters of the setting, all trials. " + "; ".join(parts) + "."


def word(met):
    return "NO DATA" if met is None else "met" if met else "NOT MET"


def report(directory):
    manifest = json.loads((directory / "manifest.json").read_text())
    plan = {trial["tag"]: trial for trial in manifest["trials"]}
    every = read_rows(directory)
    require(all(row["tag"] in plan for row in every), "Results do not belong to this plan")
    valid = {}
    for row in every:
        if row["result"]:
            require(row["tag"] not in valid, "A trial has two results")
            valid[row["tag"]] = row
    missing = len(plan) - len(valid)
    voids = {arm: sum(not row["result"] and plan[row["tag"]]["arm"] == arm for row in every) for arm in ARMS}
    lines = [f"# TCP slow start: {manifest['stage']}", "",
             f"{len(valid)} of {len(plan)} planned trials have a result. Seed {manifest['seed']}. Void attempts: "
             + ", ".join(f"{arm} {n}" for arm, n in voids.items()) + ".",
             f"A trial fails when it refuses more than {REFUSED_LIMIT:,} calls. Low ssthresh is counted on its own.",
             "Figures are medians over trials unless a row says otherwise.", ""]
    cases = list(dict.fromkeys((t["link"], t["transport"]) for t in manifest["trials"]))
    for link, transport in sorted(cases, key=lambda c: (c[0] != FAR, list(LINKS).index(c[0]) if c[0] in LINKS else 0,
                                                        TRANSPORTS.index(c[1]))):
        rows, blocks = {arm: [] for arm in ARMS}, {}
        for tag, row in valid.items():
            trial = plan[tag]
            if (trial["link"], trial["transport"]) == (link, transport):
                rows[trial["arm"]].append(flatten(trial, row))
                blocks.setdefault(trial["block"], {})[trial["arm"]] = row
        lines += [f"## {link}, {transport}", ""]
        shown = [arm for arm in ARMS if rows[arm]]
        if not shown:
            lines += ["No results.", ""]
            continue
        lines += ["| | " + " | ".join(shown) + " |", "| --- |" + " ---: |" * len(shown)]
        columns = [arm_cells(rows[arm]) for arm in shown]
        lines += [f"| {cells[0][0]} | " + " | ".join(text for _, text in cells) + " |" for cells in zip(*columns)]
        lines.append("")
        for arm in shown:
            seconds = [middle(values) for values in zip(*(r["perSecond"] for r in rows[arm]))]
            lines.append(f"Median answers in each second, {arm}: {' '.join(show(n).replace(',', '') for n in seconds)}")
        if rows["until-loss"]:
            lines += ["", decisions(rows["until-loss"])]
        lines += ["", *verdict(manifest["stage"], link, rows, blocks, missing), ""]
    return "\n".join(lines) + "\n"


def per_trial(directory):
    """One CSV line per finished trial, in plan order."""
    manifest = json.loads((directory / "manifest.json").read_text())
    valid = {row["tag"]: row for row in read_rows(directory) if row["result"]}
    output = io.StringIO()
    writer = None
    for trial in manifest["trials"]:
        if trial["tag"] not in valid:
            continue
        row = flatten(trial, valid[trial["tag"]])
        del row["counts"]
        row["perSecond"] = " ".join(map(str, row["perSecond"]))
        for key, name in (("thresholds", "ssthresh"), ("final", "algorithm")):
            row.update({f"{name}_{way}": value for way, value in row.pop(key).items()})
        row = dict(trial=trial["tag"], hostLoad=valid[trial["tag"]].get("hostLoad"), **row)
        if writer is None:
            writer = csv.DictWriter(output, fieldnames=row, lineterminator="\n")
            writer.writeheader()
        writer.writerow(row)
    return output.getvalue()


def verdict(stage, link, rows, blocks, missing):
    old, new = (rows[arm] for arm in ARMS)
    if stage == "smoke":
        return ["Smoke run: it shows that the link works. It supports no conclusion."]
    short = sum(not r["complete"] for r in old + new)
    if missing or short or not new or (stage != "confirm" and not old):
        return [f"**No verdict yet.** {missing} planned trials have no result and {short} were cut short."]
    if len(blocks) < STAGES[stage].blocks:
        return [f"**No verdict.** The stage needs at least {STAGES[stage].blocks} blocks. This run has {len(blocks)}."]
    if stage in ("main", "main-h2"):
        a, b = sum(r["failed"] for r in old), sum(r["failed"] for r in new)
        p = fisher(a, len(old), b, len(new))
        passed = p < .05 and b < a and b <= 1
        return [f"Failures: {a} of {len(old)} with system, {b} of {len(new)} with until-loss. "
                f"Two-sided Fisher p = {p:.4f}.",
                f"**{'PASS' if passed else 'NOT PASSED'}.** It needs p < 0.05, fewer failures, and at most 1 with until-loss."]
    if stage == "confirm":
        failed = sum(r["failed"] for r in new)
        bound = f" The failure rate is under {100 * upper_bound(len(new)):.1f}% with 95% confidence." if not failed else ""
        return [f"**{'PASS' if not failed else 'NOT PASSED'}.** {failed} of {len(new)} trials failed.{bound}"]
    pairs = [(block["system"], block["until-loss"]) for block in blocks.values() if len(block) == 2]
    checks = harm_verdict(link, rows, pairs)
    met = [m for _, m, _ in checks]
    overall = "NOT PASSED" if False in met else "PASS, with gaps" if None in met else "PASS"
    return [f"- {rule}: {word(m)} ({detail})" for rule, m, detail in checks] + ["", f"**{overall}.**"]


# --- Command line ----------------------------------------------------------

def parse(argv):
    parser = argparse.ArgumentParser(prog="http-load-packets.py slow-start", allow_abbrev=False, description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    shown = commands.add_parser("report", allow_abbrev=False, help="judge a saved run offline")
    shown.add_argument("out", type=Path)
    shown.add_argument("--trials", action="store_true", help="print one CSV line per trial instead")
    for name in ("plan", "run"):
        sub = commands.add_parser(name, allow_abbrev=False, help="list the trials" if name == "plan" else "run the trials")
        sub.add_argument("stage", choices=STAGES)
        sub.add_argument("--seed", type=int, default=1, help="fixes the order of the trials")
        sub.add_argument("--blocks", type=int, help="number of blocks, fixed before the first trial")
        sub.add_argument("--links", help="comma-separated links, default all of the stage")
        if name == "run":
            sub.add_argument("--out", type=Path, required=True, help="new directory, or the one to continue")
            sub.add_argument("--resume", action="store_true", help="run the trials that have no result yet")
            sub.add_argument("--minutes", type=float, help="start no trial after this long")
            sub.add_argument("--image", default="agentuplink-packets:local", help="trusted local packet-test image")
            sub.add_argument("--cpus", type=float, help="limit each container to this many CPUs")
    options = parser.parse_args(argv)
    if options.command == "run" and options.resume and (options.blocks or options.links):
        parser.error("A resumed run keeps its saved plan.")
    return options


def main(argv, image_id, container, inputs):
    try:
        options = parse(argv)
        if options.command == "report":
            print(per_trial(options.out) if options.trials else report(options.out), end="")
            return 0
        if options.command == "plan":
            for trial in trials(options.stage, options.seed, options.blocks,
                                options.links.split(",") if options.links else None):
                print(trial["tag"], trial["seconds"], "s")
            return 0
        return run(options, image_id, container, inputs)
    except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        print(str(error) if isinstance(error, RuntimeError) else
              "Check the link names, Docker, the packet-test image and the output directory.", file=sys.stderr)
        return 2
