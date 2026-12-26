#!/usr/bin/env python3
"""Measure one request through a real caller, relay, relay, exit node and service.

Needs root on Linux, redis-server and a release build:

    cargo build --release --locked --bins -p tunnel-relay -p tunnel-authority \\
      -p tunnel-exit-node --features tunnel-exit-node/masque
    cargo build --release --locked -p tunnel-test-harness --example relay_path
    sudo python3 scripts/path-bench.py --far relay --link 80:0 -- \\
      --transport websocket --runs down:200000000:1,up:200000000:1

--far names the connections that take the measured link: caller, relay, exit.
Everything after -- goes to the example. docs/relay-mesh-http.md has results.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(*command, check=True):
    return subprocess.run([str(part) for part in command], check=check, capture_output=True, text=True).stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--far", default="", help="caller,relay,exit; empty for none")
    parser.add_argument("--link", default="80:0", help="round trip in ms, and loss in percent")
    parser.add_argument("--rate", type=float, default=10_000, help="Mbit/s in each direction of each host")
    parser.add_argument("--buffer-ms", type=float, default=50)
    parser.add_argument("--tcp-buffer", type=int, default=268_435_456, help="ceiling in bytes; 0 for Linux's own")
    parser.add_argument("--congestion", default="cubic", help="of the kernel")
    parser.add_argument("--sysctl", action="append", default=[], help="NAME=VALUE for every host")
    parser.add_argument("--target", default=os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    parser.add_argument("--name", default="", help="a word for the result lines")
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--keep", action="store_true", help="keep the logs")
    parser.add_argument("rest", nargs="*")
    options = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("network namespaces need root")
    release = pathlib.Path(options.target) / "release"
    work = pathlib.Path(tempfile.mkdtemp(prefix="path-bench-"))
    tag = f"pb{os.getpid() % 100_000}x"
    spaces = [f"{tag}{node}" for node in range(4)]
    link = None
    try:
        rtt, loss = (float(part) for part in options.link.split(":"))
        run("cc", "-O2", "-o", work / "mesh-link", ROOT / "scripts/mesh-link.c", "-lpthread")
        log = work / "link.log"
        link = subprocess.Popen(
            [str(part) for part in (work / "mesh-link", 4, int(rtt * 500), int(loss * 10_000),
                                    options.rate, int(options.buffer_ms * 1_000), 1, f"{tag}l")],
            stdout=log.open("w"))
        while "ready" not in log.read_text():
            time.sleep(0.01)
        far = options.far.split(",")
        for node, space in enumerate(spaces):
            run("ip", "netns", "add", space)
            run("ip", "-n", space, "link", "set", "lo", "up")
        run("ip", "-n", spaces[0], "link", "add", "near", "type", "bridge")
        for node, space in enumerate(spaces):
            if node:
                run("ip", "link", "add", "near", "netns", space, "type", "veth",
                    "peer", "name", f"port{node}", "netns", spaces[0])
                run("ip", "-n", spaces[0], "link", "set", f"port{node}", "master", "near", "up")
            run("ip", "-n", space, "addr", "add", f"10.78.0.{node + 1}/24", "dev", "near")
            run("ip", "-n", space, "link", "set", "near", "up")
            name = f"{tag}l{node}"
            run("ip", "link", "set", name, "netns", space)
            run("ip", "-n", space, "addr", "add", f"10.77.0.{node + 1}/24", "dev", name)
            run("ip", "-n", space, "link", "set", name, "up", "mtu", "1500")
            run("ip", "-n", space, "link", "set", name, "txqueuelen", "20000")
            values = [f"net.ipv4.tcp_congestion_control={options.congestion}"]
            if options.tcp_buffer:
                values += [f"net.ipv4.tcp_rmem=4096 131072 {options.tcp_buffer}",
                           f"net.ipv4.tcp_wmem=4096 16384 {options.tcp_buffer}"]
            run("ip", "netns", "exec", space, "sysctl", "-qw", *values, *options.sysctl)
            # Every program knows the others as `localhost`, which is the name
            # in the certificates.
            home = {1: "10.78.0.1", 2: "10.78.0.1", 3: f"10.{77 if 'exit' in far else 78}.0.3"}.get(node, "127.0.0.1")
            etc = pathlib.Path("/etc/netns") / space
            etc.mkdir(parents=True)
            (etc / "hosts").write_text(f"{home} localhost\n")
        command = ["ip", "netns", "exec", spaces[0], str(release / "examples/relay_path"),
                   "--tag", tag, "--directory", str(work / "run"), "--far", options.far,
                   *options.rest]
        if "--binaries" not in options.rest:
            command += ["--binaries", str(release)]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
            for line in process.stdout:
                facts = json.loads(line)
                facts["name"], facts["link"], facts["far"] = options.name, options.link, options.far
                print(json.dumps(facts), flush=True)
                if options.out:
                    with options.out.open("a") as out:
                        out.write(json.dumps(facts) + "\n")
        return process.returncode
    finally:
        if link:
            link.terminate()
            link.wait()
            print(log.read_text(), file=sys.stderr)
        for space in spaces:
            run("ip", "netns", "del", space, check=False)
            shutil.rmtree(pathlib.Path("/etc/netns") / space, ignore_errors=True)
        if options.keep:
            print(work, file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
