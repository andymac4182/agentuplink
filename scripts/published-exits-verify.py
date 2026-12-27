#!/usr/bin/env python3
"""See that exits of published versions join a relay again, whatever ends their first try.

People run the exit they once downloaded. A relay that says one word which that
exit doesn't know can end it for good, and nobody at the relay sees it. So this
runs the programs of published versions against today's relay. While they join,
Redis falls silent and the relay stops, dies or loses devices, so that many are
caught between WELCOME and DATA_READY. Afterwards every exit has to answer a
call, and none may have ended. Those whose device was revoked are the exception:
they may not answer.

Give the exits as VERSION=PROGRAM, from a release's files or built from its tag:

  git worktree add --detach /tmp/exit-634a94ff 634a94ff
  (cd /tmp/exit-634a94ff && cargo build --locked -p tunnel-exit-node --features masque)
  cargo build --release --locked -p tunnel-relay
  cargo build --release --locked -p tunnel-test-harness --features fleet --example relay_fleet
  scripts/published-exits-verify.py 634a94ff=/tmp/exit-634a94ff/target/debug/tunnel-exit-node ...

Take at least the versions of the running servers, which the T3 Connect run
sheet names, and the newest release. Each moment prints one line of JSON.
"""

import argparse
import collections
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
TRANSPORTS = {"ws": "websocket", "h2": "masque-h2", "h3": "masque"}
# What an exit says when it was caught in the moment that this is about: the
# relay closed its control socket, sent another word, or said nothing in time.
CAUGHT = ("data attachment failed", "expected DATA_READY", "handshake deadline exceeded")
# What an exit says once it has joined, and once a session has ended.
JOINED, LEFT = '"state":"ready"', '"state":"disconnected"'
# Redis is a slow way off, so that a join takes about a second and a silence
# finds exits in each of its steps. The relay waits 2 s for an answer.
REDIS_MS, SILENT, BETWEEN = 100, 2.2, 1.0


def fleet_module():
    spec = importlib.util.spec_from_file_location("relay_fleet_script", ROOT / "scripts/relay-fleet.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def arguments(fleet):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("exits", nargs="+", metavar="VERSION=PROGRAM")
    parser.add_argument("--relay-local-tickets", action="store_true",
                        help="also count exits observed waiting on two sockets (Linux)")
    parser.add_argument("--each", type=int, default=20, help="exits of each version and transport")
    parser.add_argument("--moments", default="silence,stop,kill,revoke")
    parser.add_argument("--within", type=float, default=60, help="seconds for all to be back after a moment")
    parser.add_argument("--log", type=Path, help="keep what the programs print here")
    parser.add_argument("--relay", type=Path, default=ROOT / "target/release/tunnel-relay")
    parser.add_argument("--program", type=Path, default=ROOT / "target/release/examples/relay_fleet")
    chosen = parser.parse_args()
    chosen.exits = [(name, Path(path)) for name, _, path in (one.partition("=") for one in chosen.exits)]
    for name, path in chosen.exits:
        if not path.is_file():
            parser.error(f"no program for {name}: {path}")
    held = str(chosen.each * len(chosen.exits))
    # Everything else as the fleet has it.
    own, sys.argv = sys.argv, [sys.argv[0], "--relay", str(chosen.relay), "--program", str(chosen.program),
                               "--redis-ms", str(REDIS_MS), *(word for kind in TRANSPORTS for word in (f"--{kind}", held))]
    options = fleet.arguments()
    sys.argv = own
    options.log = chosen.log
    return chosen, options


class Exits:
    """The exits of all versions, each a program of its own."""

    def __init__(self, fleet, chosen):
        self.count_waiting = chosen.relay_local_tickets
        self.fleet = fleet
        self.places = []
        self.versions = len(chosen.exits)
        place = json.loads((fleet.directory / "fleet.json").read_text())
        for kind, transport in TRANSPORTS.items():
            lines = (fleet.directory / f"exits-{kind}.jsonl").read_text().splitlines()
            # In turns, so that a call to exit n goes to a known version.
            for index, line in enumerate(lines):
                version, program = chosen.exits[index % len(chosen.exits)]
                exit = json.loads(line)
                home = fleet.directory / "published" / f"{kind}-{index}"
                home.mkdir(parents=True)
                (home / "device.pem").write_text(exit["certificate"])
                (home / "device.key").write_text(exit["key"])
                (home / "device.key").chmod(0o600)
                (home / "exit.toml").write_text(f"""
device_id = "{exit['device']}"
relay_url = "wss://{place.get('host', '127.0.0.1')}:{place['device_port']}/v1/tunnel/control"
[connection]
transport = "{transport}"
[credentials]
client_certificate = "device.pem"
client_key = "device.key"
server_ca = "{fleet.directory / 'device-server-ca.pem'}"
[exports."{exit['service']}"]
type = "http-forward"
[exports."{exit['service']}".proxy]
upstream = "http://127.0.0.1:{place['origin_port']}"
""")
                self.places.append((version, kind, index, exit["device"], program, home))
        self.running = []

    def start(self, moment, seconds):
        for version, kind, index, device, program, home in self.places:
            time.sleep(seconds / len(self.places))
            log = self.fleet.logs / f"{moment}-{version}-{kind}-{index}.log"
            child = subprocess.Popen([str(program), "connect", "--json", "--config", "exit.toml"], cwd=home,
                                     stdin=subprocess.DEVNULL, stdout=open(log, "wb"), stderr=subprocess.STDOUT)
            self.running.append((version, kind, index, device, child, log))

    def stop(self):
        for *_, child, _ in self.running:
            if child.poll() is None:
                child.kill()
            child.wait()
        self.running = []

    def waiting(self):
        """The exits that have opened their data socket and hear nothing on it.

        A relay that asks Redis again keeps them there, and they say nothing of
        it. Seen from outside: two sockets, and no word of having joined."""
        if not self.count_waiting:
            return set()
        sockets = set()
        for table in map(Path, ("/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6")):
            if table.exists():
                lines = table.read_text().splitlines()[1:]
                sockets.update(f"socket:[{line.split()[9]}]" for line in lines)
        found = set()
        for *_, child, log in self.running:
            text = log.read_text(errors="replace")
            if text.rfind(JOINED) > text.rfind(LEFT):
                continue
            try:
                held = [os.readlink(each) for each in Path(f"/proc/{child.pid}/fd").iterdir()]
            except OSError:
                continue
            if len(sockets.intersection(held)) >= 2:
                found.add(child.pid)
        return found

    def answer(self):
        """How many exits answer when each is called once."""
        held = str(len(self.places) // len(TRANSPORTS))
        words = [word for kind in TRANSPORTS for word in (f"--{kind}", held)]
        done = self.fleet.run("call", *words, "--rate", len(self.places), "--seconds", 1, "--callers", 64)
        return json.loads(done)["answered"]


def moment(name, fleet, exits, within):
    """Start all exits while Redis falls silent again and again, and do `name` in the second silence."""
    revoked, waited = [], set()
    starts = threading.Thread(target=exits.start, args=(name, 3 * (SILENT + BETWEEN)))
    starts.start()
    for turn in range(4):
        time.sleep(BETWEEN)
        fleet.redis.send_signal(signal.SIGSTOP)
        time.sleep(SILENT / 2)
        waited |= exits.waiting()
        if turn == 1 and name in ("stop", "kill"):
            fleet.relay.send_signal(signal.SIGKILL if name == "kill" else signal.SIGTERM)
        time.sleep(SILENT / 2)
        waited |= exits.waiting()
        fleet.redis.send_signal(signal.SIGCONT)
        if turn == 1 and name in ("stop", "kill"):
            fleet.relay.wait()
            fleet.children.remove(fleet.relay)
            fleet.start_relay()
        if turn == 1 and name == "revoke":
            # The first of each version and transport.
            revoked = [device for _, _, index, device, *_ in exits.places if index < exits.versions]
            fleet.redis_command("EVAL", """
for _, key in ipairs(redis.call('KEYS', 'tunnel-catalog:*:device:*')) do
  for i = 1, #ARGV do
    if string.sub(key, -36) == ARGV[i] then
      local prefix = string.match(key, '^(.*:)device:')
      redis.call('HSET', key, 'active', '0')
      local number = redis.call('INCR', prefix .. 'meta:catalog_generation')
        - tonumber(redis.call('GET', prefix .. 'coord:device_changes:kept') or '0')
      local device = string.match(key, ':device:(.*)$')
      redis.call('ZADD', prefix .. 'coord:device_changes', number, number .. ':' .. device)
    end
  end
end
return 'done'
""", "0", *revoked)
    starts.join()
    since, wanted, answered = time.monotonic(), len(exits.places) - len(revoked), 0
    while answered != wanted and time.monotonic() - since < within:
        time.sleep(1)
        answered = exits.answer()
    took = time.monotonic() - since
    said, ended = collections.defaultdict(collections.Counter), []
    for version, kind, index, device, child, log in exits.running:
        text = log.read_text(errors="replace")
        said[version]["caught"] += any(words in text for words in CAUGHT)
        if exits.count_waiting:
            said[version]["waited"] += child.pid in waited
        said[version]["tried again"] += text.count('"reconnecting"')
        if device not in revoked and child.poll() is not None:
            ended.append({"exit": f"{version} {kind} {index}", "last": text.strip().splitlines()[-1][-300:]})
    # A run in which nobody was caught proves nothing.
    good = answered == wanted and not ended and all(each["caught"] or each["waited"] for each in said.values())
    fleet.report("moment", what=name, good=good, exits=len(exits.places), revoked=len(revoked), answered=answered,
                 seconds=round(took, 1), versions=said, ended=len(ended), first_ended=ended[:3])
    exits.stop()
    return good


def main():
    module = fleet_module()
    chosen, options = arguments(module)
    fleet = module.Fleet(options, Path(tempfile.mkdtemp(prefix="published-exits-")))
    exits = None
    try:
        fleet.prepare()
        exits = Exits(fleet, chosen)
        good = [moment(name, fleet, exits, chosen.within) for name in chosen.moments.split(",")]
    finally:
        if exits:
            exits.stop()
        fleet.redis.send_signal(signal.SIGCONT)
        fleet.stop()
    return 0 if all(good) else 1


if __name__ == "__main__":
    sys.exit(main())
