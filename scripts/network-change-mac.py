#!/usr/bin/env python3
"""Check on one Mac, with nothing else, how its exit nodes follow a change of network.

Starts a relay, Redis, a service and four exit nodes of its own, all disposable:
WebSocket, HTTP/2 and HTTP/3 with follow_network, and WebSocket without it, which
has to be late. The exit nodes reach the relay at the Mac's own name on its
network, so the way there really breaks when the Mac moves.

First come the steps that need nobody, then those that ask for the Mac's owner.
docs/network-change-check.md says how to build, what this shows and what it does not.
"""

import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

ROOT = Path(__file__).resolve().parents[1]
CHECK = Path(__file__).with_name("network-change-check.py")
# The directory of each exit node, its kind in the fleet, transport and setting.
EXITS = [("ws", "ws", "websocket", True), ("h2", "h2", "masque-h2", True),
         ("h3", "h3", "masque", True), ("off", "ws", "websocket", False)]


def fleet_module():
    spec = importlib.util.spec_from_file_location("relay_fleet", Path(__file__).with_name("relay-fleet.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def output(*command):
    return subprocess.run(command, capture_output=True, text=True).stdout


def wifi_device():
    ports = output("networksetup", "-listallhardwareports").splitlines()
    return next((ports[at + 1].split()[-1] for at, line in enumerate(ports) if line.endswith("Port: Wi-Fi")), None)


def write_exit(home, fleet, exit_, transport, follow, host):
    """client.toml and curl.txt of one exit node."""
    home.mkdir(mode=0o700)
    device, service = exit_["device"], exit_["service"]
    ca = (home.parent / "device-server-ca.pem").read_text()
    for name, text in (("cert.pem", exit_["certificate"]), ("key.pem", exit_["key"]), ("ca.pem", ca)):
        (home / name).write_text(text)
        (home / name).chmod(0o600)
    (home / "client.toml").write_text(f"""device_id = "{device}"
relay_url = "wss://{host}:{fleet['device_port']}/v1/tunnel/control"
[credentials]
client_certificate = "cert.pem"
client_key = "key.pem"
server_ca = "ca.pem"
[connection]
transport = "{transport}"
follow_network = {str(follow).lower()}
[exports.{service}]
type = "http-forward"
[exports.{service}.proxy]
upstream = "http://127.0.0.1:{fleet['origin_port']}"
""")
    (home / "curl.txt").write_text(f"""url = "https://localhost:{fleet['consumer_port']}/16"
cacert = "{home.parent}/public-ca.pem"
data = "x"
header = "authorization: Bearer {fleet['token']}"
header = "x-exit-node-id: {device}"
header = "x-service-id: {service}"
""")


def keep_sudo(done):
    while not done.wait(60):
        subprocess.run(["sudo", "-n", "-v"], capture_output=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--programs", type=Path, default=ROOT / "target/release",
                        help="where tunnel-relay, tunnel-exit-node and examples/relay_fleet are")
    parser.add_argument("--out", type=Path, required=True, help="a new directory for the results")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--host", help="the Mac's name on its network; found by itself")
    parser.add_argument("--only", choices=["alone", "asking"],
                        help="alone: only the steps that need nobody; asking: only the others")
    parser.add_argument("--wake", action="store_true",
                        help="sleep and wake without anybody; asks once for the Mac's password, for pmset")
    parser.add_argument("--dry-run", action="store_true", help="only start everything, call through it and stop")
    parser.add_argument("--step", action="append", help="other steps, as network-change-check.py takes them")
    options = parser.parse_args()

    programs = {name: options.programs / name for name in ("tunnel-relay", "tunnel-exit-node", "examples/relay_fleet")}
    missing = [str(path) for path in programs.values() if not path.exists()]
    missing += [name for name in ("redis-server", "curl") if not shutil.which(name)]
    if missing:
        raise SystemExit(f"missing: {', '.join(missing)}; see docs/network-change-check.md")
    host = options.host or output("scutil", "--get", "LocalHostName").strip().lower() + ".local"

    alone, asking = [], ["--hotspot"]
    if options.step:
        alone, asking = [word for step in options.step for word in ("--step", step)], []
    elif options.dry_run:
        alone, asking = ["--step", "blip:change nothing:true", "--watch", "20", "--rounds", "1"], []
    else:
        device = wifi_device()
        if not device:
            raise SystemExit("this Mac has no Wi-Fi")
        alone = ["--step", f"blip:Wi-Fi off for 10 s and on:networksetup -setairportpower {device} off;"
                           f" sleep 10; networksetup -setairportpower {device} on"]
        if options.wake:
            subprocess.run(["sudo", "-v"], check=True)
            alone += ["--step", "sleep:sleep, and wake by itself:sudo -n pmset relative wake 75 && pmset sleepnow"
                                " && sleep 20 && caffeinate -u -t 5"]
        else:
            asking.append("--sleep")

    fleet_py = fleet_module()
    # Short, because an exit node's socket for `status` is next to its configuration.
    directory = Path(tempfile.mkdtemp(prefix="ncm-", dir="/tmp"))
    sys.argv = ["relay-fleet.py", "--ws", "2", "--h2", "1", "--h3", "1", "--device-host", host,
                # Calls to an exit that has silently gone wait at the relay, and
                # all four share one owner's allowance (task row LOSS-08).
                "--settings", "device_follow_network = true\nmax_pending_operations_per_owner = 128",
                "--relay", str(programs["tunnel-relay"]), "--program", str(programs["examples/relay_fleet"])]
    fleet = fleet_py.Fleet(fleet_py.arguments(), directory)
    done = threading.Event()
    try:
        fleet.prepare()
        plan = json.loads((directory / "fleet.json").read_text())
        rows = {kind: [json.loads(line) for line in (directory / f"exits-{kind}.jsonl").read_text().splitlines()]
                for kind in ("ws", "h2", "h3")}
        for name, kind, transport, follow in EXITS:
            write_exit(directory / name, plan, rows[kind].pop(0), transport, follow, host)
        options.out.mkdir(parents=True, exist_ok=False)
        threading.Thread(target=keep_sudo, args=(done,), daemon=True).start() if options.wake else None
        base = [sys.executable, "-uIB", str(CHECK), "--exit-node", str(programs["tunnel-exit-node"]),
                "--relay", f"{host}:{plan['device_port']}", "--control", "off",
                # The relay moves too, and an HTTP/3 connection cannot follow
                # it. Only the exit's 25 seconds of silence end that one.
                "--patient", "h3", "--rounds", str(options.rounds)]
        for name, *_ in EXITS:
            base += ["--exit", str(directory / name)]
        codes = [subprocess.run([*base, "--out", str(options.out / part), *steps]).returncode
                 for part, steps in (("alone", alone), ("asking", asking))
                 if steps and options.only in (None, part)]
        shutil.copy(directory / "logs/relay.log", options.out)
        return max(codes, default=1)
    finally:
        done.set()
        fleet.stop()
        # It holds keys and a token.
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
