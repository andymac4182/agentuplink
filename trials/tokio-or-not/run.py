"""run.py OUT SECONDS EXITS WHERE ROUNDS LANES SCENARIO...: the lanes in turn, a new relay for each.

LANES: name[=binary][;SETTING=value...],... Relay on processors 0 and 1, callers and exits on 2 and 3.
"""
import json, os, subprocess, sys

out, seconds, exits, where, rounds, lanes, *scenarios = sys.argv[1:]
here = os.path.dirname(os.path.abspath(__file__))
certs = os.environ.get("CERTS", "/home/claude/certs")
threads = os.environ.get("THREADS", "2")
cores = os.environ.get("CORES", "0,1")
lanes = lanes.split(",")
for number in range(int(rounds)):
    turn = number % len(lanes)
    for lane in lanes[turn:] + lanes[:turn]:
        name, *settings = lane.split(";")
        name, _, binary = name.partition("=")
        binary = binary or f"{here}/target/release/tokio-or-not"
        environment = {**os.environ, **dict(it.split("=", 1) for it in settings)}
        relay = subprocess.Popen(["taskset", "-c", cores, binary, name, threads, certs], stdout=subprocess.PIPE, text=True, env=environment)
        ports = relay.stdout.readline().split()
        load = subprocess.run(["taskset", "-c", "2,3", f"{here}/target/release/load", *ports, str(relay.pid), certs, seconds, exits, where, *scenarios],
                              capture_output=True, text=True)
        if load.returncode:
            print(lane, "FAILED", load.stderr[-600:], relay.poll())
        relay.kill()
        relay.wait()
        for line in load.stdout.splitlines():
            row = {"lane": lane.replace(binary, "").replace("=;", ";"), "round": number, "where": where, **json.loads(line)}
            with open(out, "a") as file:
                file.write(json.dumps(row) + "\n")
            print(f"{row['lane']:28}", " ".join(f"{k}={v}" for k, v in row.items() if k not in ("lane", "round", "where")), flush=True)
