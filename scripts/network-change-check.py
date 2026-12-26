#!/usr/bin/env python3
"""Move this machine between networks and see how soon its exit nodes are back.

Starts an exit node for each --exit directory, calls a service through each five
times a second, takes each step once for all of them and prints PASS or FAIL.
docs/network-change-check.md has the preparation and says what each mark means.

A call from here also needs this machine's own network, so a step is timed from
the moment the relay can be reached again, not from the change.
"""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import threading
import time

EVERY = 0.2  # seconds between calls through one exit
STEADY = 15  # seconds without a failed call before a step, and at its end
SLEPT = 30  # the relay lets go of a machine that is silent for this long

# Kind of step: seconds until calls work again.
LIMITS = {
    # The network it was on is gone.
    "move": 10,
    # The same network goes and comes back.
    "blip": 10,
    # No connection outlives a sleep of more than SLEPT.
    "sleep": 10,
    # The old network stays, so a TCP connection may stay on it or be cut off
    # without notice. Then only the exit's 25 seconds of silence end it.
    "join": 40,
}


def spans(marks, begin, end, gap):
    """When `marks`, a sorted list of times, has nothing for longer than `gap`."""
    inside = [begin, *(mark for mark in marks if begin < mark < end), end]
    return [(a, b) for a, b in zip(inside, inside[1:]) if b - a > gap]


def here():
    """The address this machine would send from, or None without a network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))  # for documentation; nothing is sent
            return sock.getsockname()[0]
        except OSError:
            return None


def begun(kind, seen):
    """When the change that somebody was asked for began, or None before it is over.

    seen: (time, address) twice a second. A machine that sleeps sees nothing.
    """
    if kind == "sleep":
        return next((a for (a, _), (b, _) in zip(seen, seen[1:]) if b - a > SLEPT), None)
    first, last = seen[0][1], seen[-1][1]
    if last in (None, first):
        return None
    return max(at for at, address in seen if address == first)


def judge(kind, began, ended, good, bad, network, sessions, asleep=0.0):
    """What one step did. Times are seconds on the wall clock.

    good, bad: when a call was sent that then worked or failed.
    network: when the relay itself was seen to be reachable.
    sessions: how many the exit had before and after, or None if it ended.
    """
    limit = LIMITS[kind]
    away = spans(network, began, ended, 2)
    # Without a break of the network itself, count from the change.
    back = away[-1][1] if away else began
    broken = spans(good, began, ended, 1)
    works = broken[-1][1] if broken else began
    late = max(0.0, works - max(back, began)) if broken else 0.0
    reasons = []
    if sessions[1] is None:
        reasons.append("the exit node ended")
    if away and away[-1][1] >= ended:
        reasons.append("the relay was never reachable again")
    elif late > limit:
        reasons.append(f"calls worked {late:.1f} s after the network was back, allowed are {limit}")
    if [at for at in bad if at > ended - STEADY]:
        reasons.append(f"calls failed in the last {STEADY} s")
    fresh = None if sessions[1] is None else sessions[1] - sessions[0]
    # More than one new session for one change means that two took turns.
    if fresh is not None and fresh > 1:
        reasons.append(f"{fresh} new sessions for one change")
    if kind == "sleep" and asleep <= SLEPT:
        reasons.append(f"it slept {asleep:.0f} s, which shows nothing below {SLEPT}")
    return {
        "late": round(late, 1),
        "away": round(sum(b - a for a, b in away), 1),
        "failed": len([at for at in bad if began < at < ended]),
        "new_sessions": fresh,
        "reasons": reasons,
    }


class Exit:
    """One exit node and the calls through it."""

    def __init__(self, program, directory, logs, done):
        self.name = directory.name
        self.program, self.config, self.done = program, directory / "client.toml", done
        self.curl = ["curl", "-qsf", "-K", str(directory / "curl.txt"), "-o", "/dev/null", "--max-time", "3",
                     "-w", "%{http_code}"]
        self.good, self.bad = [], []
        self.why = []  # what curl and the relay said of each failed call
        self.log = open(logs / f"{self.name}.log", "wb")
        self.process = subprocess.Popen(
            [program, "connect", "--config", self.config], stdout=self.log, stderr=self.log)
        threading.Thread(target=self.calls, daemon=True).start()

    def calls(self):
        # A relay keeps a call to a silent exit for longer than curl waits, and
        # what one caller may have open there is limited.
        room = threading.Semaphore(4)

        def one():
            sent = time.time()
            # A call that is cut off counts as failed after three seconds.
            done = subprocess.run(self.curl, capture_output=True, text=True)
            (self.bad if done.returncode else self.good).append(sent)
            if done.returncode:
                self.why.append((sent, f"curl {done.returncode}, HTTP {done.stdout}"))
            room.release()

        while not self.done.wait(EVERY):
            if room.acquire(blocking=False):
                threading.Thread(target=one, daemon=True).start()

    def sessions(self):
        if self.process.poll() is not None:
            return None
        asked = subprocess.run([self.program, "status", "--config", self.config, "--json"],
                               capture_output=True, text=True)
        try:
            return json.loads(asked.stdout)["result"]["sessions"]
        except (ValueError, KeyError):
            return None

    def steady(self):
        since = time.time() - STEADY
        return (len([at for at in self.good[-1000:] if at > since]) > STEADY / EVERY / 2
                and not [at for at in self.bad[-1000:] if at > since])


class Watch:
    """All exit nodes, the way to the relay and this machine's own state."""

    def __init__(self, options):
        self.options = options
        self.network, self.seen = [], []
        self.done = threading.Event()
        self.exits = [Exit(options.exit_node, directory, options.out, self.done) for directory in options.exit]
        for each in (self.reach, self.look):
            threading.Thread(target=each, daemon=True).start()

    def reach(self):
        host, port = self.options.relay.rsplit(":", 1)
        while not self.done.wait(0.25):
            try:
                socket.create_connection((host, int(port)), 1).close()
                self.network.append(time.time())
            except OSError:
                pass

    def look(self):
        while not self.done.wait(0.5):
            self.seen.append((time.time(), here()))

    def steady(self, seconds):
        """Wait until calls worked without a failure for STEADY seconds."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            if all(each.steady() for each in self.exits):
                return
            time.sleep(0.5)
        waiting = [each.name for each in self.exits if not each.steady()]
        raise SystemExit(f"calls through {', '.join(waiting)} did not work; see {self.options.out}")

    def ask(self, name, kind):
        """Ask for a change and wait until this machine has seen it."""
        since = time.time()
        print(f"\a>>> Now: {name}. Nothing to press here afterwards.", flush=True)
        while time.time() < since + 900:
            time.sleep(0.5)
            began = begun(kind, [one for one in self.seen[:] if one[0] > since - 1] or [(since, None)])
            if began:
                print("    Seen. Please leave the machine as it is until the next line.", flush=True)
                return began
        raise SystemExit(f"'{name}' did not happen within 15 minutes")

    def step(self, name, kind, command):
        self.steady(120)
        before, began = [each.sessions() for each in self.exits], time.time()
        if command:
            done = subprocess.run(command, shell=True, capture_output=True, text=True)
            # networksetup says "Failed to join" and still ends with 0.
            if done.returncode or "ailed" in done.stdout:
                raise SystemExit(f"'{name}' did not run: {(done.stdout + done.stderr).strip()}")
        else:
            began = self.ask(name, kind)
        ended = time.time() + self.options.watch
        while time.time() < ended:
            time.sleep(0.5)
        time.sleep(3.5)  # for the calls that are still out
        asleep = max((b - a for a, b in spans([at for at, _ in self.seen], began, ended, 2)), default=0.0)
        print(name, flush=True)
        return [self.report(name, kind, each, judge(
            "join" if kind == "move" and each.name in self.options.patient else kind,
            began, ended, sorted(each.good), sorted(each.bad), self.network[:],
            (sessions, each.sessions()), asleep), began, asleep) for each, sessions in zip(self.exits, before)]

    def report(self, name, kind, each, result, began, asleep):
        # Without the setting a move has to fail, or this shows nothing.
        off = each.name in self.options.control
        late = any("after the network was back" in reason for reason in result["reasons"])
        passed = (late or kind != "move") if off else not result["reasons"]
        with open(self.options.out / "steps.jsonl", "a") as out:
            out.write(json.dumps({"step": name, "kind": kind, "exit": each.name, "passed": passed,
                                  "asleep": round(asleep), **result, "failures": Counter(
                                      why for at, why in each.why[:] if began < at)}) + "\n")
        reasons = [] if off and passed else result["reasons"] or ["it was back as soon as with the setting on"] * (not passed)
        print(f"  {'PASS' if passed else 'FAIL'}  {each.name}: back {result['late']} s after the network, "
              f"{result['failed']} calls failed, {result['new_sessions']} new sessions"
              + (", as it should without the setting" if off and passed and kind == "move" else "")
              + "".join(f"\n        {reason}" for reason in reasons), flush=True)
        return passed

    def stop(self):
        self.done.set()
        for each in self.exits:
            if each.process.poll() is None:
                each.process.terminate()
        for each in self.exits:
            each.process.wait(60)


def plan(options):
    """The steps of one round as (name, kind, command, or None to ask for it)."""
    if options.step:
        return [(name, kind, command or None)
                for kind, name, command in (one.split(":", 2) for one in options.step)]
    steps = []
    if options.hotspot:
        steps += [("switch the Wi-Fi to the phone", "move", None), ("switch back to the usual Wi-Fi", "move", None)]
    if options.sleep:
        steps.append(("close the lid, wait a minute, open it and unlock", "sleep", None))
    if options.vpn:
        name = shlex.quote(options.vpn)
        steps += [(f"start {options.vpn}", "join", f"scutil --nc start {name}"),
                  (f"stop {options.vpn}", "move", f"scutil --nc stop {name}")]
    return steps


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exit-node", required=True, help="the tunnel-exit-node to test")
    parser.add_argument("--exit", type=Path, action="append", required=True, metavar="DIRECTORY",
                        help="client.toml of one exit, and curl.txt with the url and headers of a service behind it")
    parser.add_argument("--control", action="append", default=[], metavar="NAME",
                        help="an --exit directory without follow_network, which has to be late after a move")
    parser.add_argument("--patient", action="append", default=[], metavar="NAME",
                        help="an --exit directory that may take as long after a move as after a VPN")
    parser.add_argument("--relay", required=True, help="host:port of the relay, reachable over TCP")
    parser.add_argument("--out", type=Path, required=True, help="a new directory for the results")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--watch", type=int, default=75,
                        help="seconds to watch after each step; a session of less than a minute makes the next wait longer")
    parser.add_argument("--hotspot", action="store_true", help="ask for a phone's network and back")
    parser.add_argument("--sleep", action="store_true", help="ask for a sleep")
    parser.add_argument("--vpn", help="a VPN from System Settings, for scutil --nc")
    parser.add_argument("--step", action="append", metavar="KIND:NAME:COMMAND",
                        help="other steps in place of the Mac's; without a command it asks")
    options = parser.parse_args()
    steps = plan(options)
    if not steps:
        parser.error("nothing to do: give --hotspot, --sleep, --vpn or --step")
    options.out.mkdir(parents=True, exist_ok=False)
    # The machine may sleep only when it is asked to.
    awake = subprocess.Popen(["caffeinate", "-i", "-w", str(os.getpid())]) if sys.platform == "darwin" else None
    watch = Watch(options)
    try:
        results = [one for _ in range(options.rounds) for step in steps for one in watch.step(*step)]
    finally:
        watch.stop()
        if awake:
            awake.terminate()
    print(f"{sum(results)} of {len(results)} results passed. Everything is in {options.out}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
