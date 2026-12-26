#!/usr/bin/env python3
"""Move this machine between networks and see how soon its exit node is back.

Starts the exit node, calls a service through it ten times a second, takes each
step and prints PASS or FAIL. docs/network-change-check.md has the preparation
for a Mac and says what each mark means.

A call from here also needs this machine's own network, so a step is timed from
the moment the relay can be reached again, not from the change.
"""

import argparse
import json
from pathlib import Path
import shlex
import socket
import subprocess
import sys
import threading
import time

EVERY = 0.1  # seconds between calls
STEADY = 15  # seconds without a failed call before a step, and at its end
SLEPT = 30  # the relay lets go of a machine that is silent for this long

# Kind of step: seconds until calls work again.
LIMITS = {
    # The network it was on is gone.
    "move": 10,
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


class Watch:
    """The exit node, the calls through it and the way to the relay."""

    def __init__(self, options):
        self.options = options
        self.good, self.bad, self.network, self.ticks = [], [], [], []
        self.done = threading.Event()
        self.log = open(options.out / "exit-node.log", "wb")
        self.exit = subprocess.Popen(
            [options.exit_node, "connect", "--config", options.config], stdout=self.log, stderr=self.log)
        for each in (self.calls, self.reach, self.tick):
            threading.Thread(target=each, daemon=True).start()

    def calls(self):
        room = threading.Semaphore(40)

        def one():
            sent = time.time()
            # A call that is cut off counts as failed after three seconds.
            done = subprocess.run([*self.options.curl, "-qsf", "-o", "/dev/null", "--max-time", "3", self.options.url],
                                  capture_output=True)
            (self.bad if done.returncode else self.good).append(sent)
            room.release()

        while not self.done.wait(EVERY):
            if room.acquire(blocking=False):
                threading.Thread(target=one, daemon=True).start()

    def reach(self):
        host, port = self.options.relay.rsplit(":", 1)
        while not self.done.wait(0.25):
            try:
                socket.create_connection((host, int(port)), 1).close()
                self.network.append(time.time())
            except OSError:
                pass

    def tick(self):
        while not self.done.wait(0.5):
            self.ticks.append(time.time())

    def sessions(self):
        if self.exit.poll() is not None:
            return None
        asked = subprocess.run([self.options.exit_node, "status", "--config", self.options.config, "--json"],
                               capture_output=True, text=True)
        try:
            return json.loads(asked.stdout)["result"]["sessions"]
        except (ValueError, KeyError):
            return None

    def steady(self, seconds):
        """Wait until calls worked without a failure for STEADY seconds."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            since = time.time() - STEADY
            if len([at for at in self.good[-1000:] if at > since]) > STEADY / EVERY / 2 \
                    and not [at for at in self.bad[-1000:] if at > since]:
                return True
            time.sleep(0.5)
        return False

    def step(self, name, kind, command):
        if not self.steady(120):
            raise SystemExit(f"calls did not work before '{name}'; see {self.options.out}")
        before, began = self.sessions(), time.time()
        if command:
            done = subprocess.run(command, shell=True, capture_output=True, text=True)
            # networksetup says "Failed to join" and still ends with 0.
            if done.returncode or "ailed" in done.stdout:
                raise SystemExit(f"'{name}' did not run: {(done.stdout + done.stderr).strip()}")
        else:
            print(f"\a>>> Now: {name}. Press Return once it is done.", flush=True)
            sys.stdin.readline()
        ended = time.time() + self.options.watch
        while time.time() < ended:
            time.sleep(0.5)
        time.sleep(3.5)  # for the calls that are still out
        asleep = max((b - a for a, b in spans(self.ticks[:], began, ended, 2)), default=0.0)
        result = judge(kind, began, ended, sorted(self.good), sorted(self.bad),
                       self.network[:], (before, self.sessions()), asleep)
        passed = not result["reasons"]
        with open(self.options.out / "steps.jsonl", "a") as out:
            out.write(json.dumps({"step": name, "kind": kind, "passed": passed,
                                  "asleep": round(asleep), **result}) + "\n")
        print(f"{'PASS' if passed else 'FAIL'}  {name}: back {result['late']} s after the network, "
              f"{result['failed']} calls failed, {result['new_sessions']} new sessions"
              + "".join(f"\n      {reason}" for reason in result["reasons"]), flush=True)
        return passed

    def stop(self):
        self.done.set()
        if self.exit.poll() is None:
            self.exit.terminate()
            self.exit.wait(60)


def wifi(device, name):
    return f"networksetup -setairportnetwork {shlex.quote(device)} {shlex.quote(name)}"


def plan(options):
    """The steps of one round as (name, kind, command or None for by hand)."""
    if options.step:
        return [(name, kind, command or None)
                for kind, name, command in (one.split(":", 2) for one in options.step)]
    steps = []
    if options.wifi and options.hotspot:
        hand = options.by_hand
        steps += [(f"join {options.hotspot}", "move", None if hand else wifi(options.device, options.hotspot)),
                  (f"join {options.wifi}", "move", None if hand else wifi(options.device, options.wifi))]
    if options.sleep:
        steps.append(("sleep for more than a minute, wake and unlock", "sleep", None))
    if options.vpn:
        name = shlex.quote(options.vpn)
        steps += [(f"start {options.vpn}", "join", f"scutil --nc start {name}"),
                  (f"stop {options.vpn}", "move", f"scutil --nc stop {name}")]
    return steps


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--exit-node", required=True, help="the tunnel-exit-node to test")
    parser.add_argument("--config", required=True, help="its configuration, with follow_network = true")
    parser.add_argument("--url", required=True, help="an address that a service behind this exit answers with 2xx")
    parser.add_argument("--relay", required=True, help="host:port of the relay, reachable over TCP")
    parser.add_argument("--curl", default="curl", type=shlex.split, help="curl, with options such as -H @headers.txt")
    parser.add_argument("--out", type=Path, required=True, help="an empty directory for the results")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--watch", type=int, default=75,
                        help="seconds to watch after each step; a session of less than a minute makes the next wait longer")
    parser.add_argument("--device", default="en0", help="the Mac's Wi-Fi device")
    parser.add_argument("--wifi", help="the network this Mac is on")
    parser.add_argument("--hotspot", help="the phone's network, which this Mac has joined before")
    parser.add_argument("--by-hand", action="store_true", help="ask for each change of Wi-Fi")
    parser.add_argument("--sleep", action="store_true", help="ask for a sleep")
    parser.add_argument("--vpn", help="a VPN from System Settings, for scutil --nc")
    parser.add_argument("--step", action="append", metavar="KIND:NAME:COMMAND",
                        help="other steps in place of the Mac's; without a command it asks")
    options = parser.parse_args()
    steps = plan(options)
    if not steps:
        parser.error("nothing to do: give --wifi and --hotspot, --sleep, --vpn or --step")
    options.out.mkdir(parents=True, exist_ok=False)
    watch = Watch(options)
    try:
        results = [watch.step(*step) for _ in range(options.rounds) for step in steps]
    finally:
        watch.stop()
    print(f"{sum(results)} of {len(results)} steps passed. Everything is in {options.out}")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
