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
from concurrent.futures import ThreadPoolExecutor
import json
import math
import os
import pathlib
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent


def run(*command, check=True):
    return subprocess.run([str(part) for part in command], check=check, capture_output=True, text=True).stdout


def create_space(host, space, created):
    host("ip", "netns", "add", space)
    created.append((host, space))
    host("ip", "-n", space, "link", "set", "lo", "up")


def second_host(options, tag, spaces, created):
    """Four namespaces on two hosts, two on each. The relays reach each other
    over the hosts' own network, and everything else goes through a VXLAN
    beside it."""
    def there(*command, check=True):
        # As ssh does, it hands what it is given to a shell.
        return run(*options.second_host.split(), shlex.join(map(str, command)), check=check)

    ways = [run, run, there, there]
    own, other = options.host_addresses.split(",")
    delay = float(options.link.split(":")[0]) / 2
    for host, near, local, remote in ((run, 0, own, other), (there, 2, other, own)):
        first, second = spaces[near], spaces[near + 1]
        for space in (first, second):
            create_space(host, space, created)
        host("ip", "-n", first, "link", "add", "near", "type", "bridge")
        host("ip", "link", "add", "near", "netns", second, "type", "veth",
             "peer", "name", "port", "netns", first)
        host("ip", "link", "add", f"{tag}v", "type", "vxlan", "id", "78", "dstport", "4789",
             "local", local, "remote", remote, "dev", options.link_device)
        host("ip", "link", "set", f"{tag}v", "netns", first)
        for port in ("port", f"{tag}v"):
            host("ip", "-n", first, "link", "set", port, "master", "near", "up")
        for node in (near, near + 1):
            host("ip", "-n", spaces[node], "addr", "add", f"10.78.0.{node + 1}/24", "dev", "near")
            host("ip", "-n", spaces[node], "link", "set", "near", "up", "mtu", "1400")
    for node, address in zip((1, 2), options.link_addresses.split(",")):
        host, space, name = ways[node], spaces[node], f"{tag}l"
        # The same hardware address as the host's own, which AWS insists on.
        host("ip", "link", "add", "link", options.link_device, "name", name, "netns", space,
             "type", "ipvlan", "mode", "l2")
        host("ip", "-n", space, "addr", "add", address, "dev", name)
        host("ip", "-n", space, "link", "set", name, "up")
        if delay:
            host("ip", "netns", "exec", space, "tc", "qdisc", "add", "dev", name, "root",
                 "netem", "delay", f"{delay}ms", "limit", "1000000")
    return ways


def start_link(options, work, tag):
    """A program that delays what passes between four network devices."""
    rtt, loss = (float(part) for part in options.link.split(":"))
    run("cc", "-O2", "-o", work / "path-link", ROOT / "scripts/path-link.c", "-lpthread")
    log = work / "link.log"
    with log.open("w") as output:
        link = subprocess.Popen(
            [str(part) for part in (work / "path-link", 4, int(rtt * 500), int(loss * 10_000),
                                    options.rate, int(options.buffer_ms * 1_000), 1, f"{tag}l")],
            stdin=subprocess.PIPE, text=True, stdout=output)
    deadline = time.monotonic() + 15
    try:
        while "ready" not in log.read_text():
            if link.poll() is not None:
                raise RuntimeError(f"path-link exited before it was ready ({link.returncode})")
            if time.monotonic() >= deadline:
                raise TimeoutError("path-link did not become ready in 15 seconds")
            time.sleep(0.01)
        return link, log
    except BaseException:
        if link.poll() is None:
            link.kill()
        link.wait()
        raise


def steps(text):
    """Validate the entire schedule before the benchmark creates any resources."""
    result = []
    for step in text.split(","):
        try:
            at, rtt, loss, *rest = step.split(":")
            at, rtt, loss = float(at), float(rtt), float(loss)
        except ValueError as error:
            raise argparse.ArgumentTypeError("expected AT:RTT:LOSS[:noudp]") from error
        if (rest not in ([], ["noudp"]) or not all(map(math.isfinite, (at, rtt, loss)))
                or at < 0 or rtt < 0 or not 0 <= loss <= 100 or result and at < result[-1][0]):
            raise argparse.ArgumentTypeError(f"invalid or out-of-order link step {step}")
        result.append((at, rtt, loss, bool(rest)))
    return result


def configure(link, rtt, loss, no_udp=False):
    print(f"{int(rtt * 500)} {int(loss * 10_000)} {int(no_udp)}", file=link.stdin, flush=True)


def change(link, schedule, stopped):
    began = time.monotonic()
    for at, rtt, loss, no_udp in schedule:
        if stopped.wait(max(0, began + at - time.monotonic())):
            return False
        configure(link, rtt, loss, no_udp)
    return True


def reports(lines, link, options):
    """Keep one schedule per mix. A dropped step invalidates that measurement."""
    with ThreadPoolExecutor(max_workers=1) as worker:
        stopped = threading.Event()
        applying = None
        try:
            for line in lines:
                facts = json.loads(line)
                if options.steps and facts["event"] == "mix":
                    if applying or options.steps[-1][0] >= facts["seconds"]:
                        raise ValueError("the link schedule must fit within one mix")
                    stopped.clear()
                    applying = worker.submit(change, link, options.steps, stopped)
                elif applying and facts["event"] == "mixed":
                    stopped.set()
                    if not applying.result():
                        raise RuntimeError("mix ended before all link changes were applied")
                    applying = None
                    configure(link, *map(float, options.link.split(":")))
                yield facts
            if applying:
                raise RuntimeError("missing mixed result")
        finally:
            stopped.set()


def one_host(tag, spaces, created):
    """All four namespaces on this host, each with a device of that program."""
    for space in spaces:
        create_space(run, space, created)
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


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--far", default="", help="caller,relay,exit; empty for none")
    parser.add_argument("--link", default="80:0", help="round trip in ms, and loss in percent")
    parser.add_argument("--steps", type=steps, default=(), help="AT:RTT:LOSS[:noudp],...: change the link that many seconds into each mix")
    parser.add_argument("--rate", type=float, default=10_000, help="Mbit/s in each direction of each host")
    parser.add_argument("--buffer-ms", type=float, default=50)
    parser.add_argument("--tcp-buffer", type=int, default=268_435_456, help="ceiling in bytes; 0 for Linux's own")
    parser.add_argument("--congestion", default="cubic", help="of the kernel")
    parser.add_argument("--sysctl", action="append", default=[], help="NAME=VALUE for every host")
    parser.add_argument("--target", default=os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
    parser.add_argument("--name", default="", help="a word for the result lines")
    parser.add_argument("--out", type=pathlib.Path)
    parser.add_argument("--second-host", default="",
                        help="what goes in front of a shell command to run it as root on a second host, such as "
                             "\"ssh root@HOST\". It then has the second relay and the exit node. Needs the next "
                             "three, and leaves out --rate and loss")
    parser.add_argument("--link-device", default="", help="the network device of both hosts")
    parser.add_argument("--host-addresses", default="", help="of this host and the second one on it, with a comma")
    parser.add_argument("--link-addresses", default="", help="a further address of each host with its prefix length")
    parser.add_argument("--keep", action="store_true", help="keep the logs")
    parser.add_argument("rest", nargs="*")
    options = parser.parse_args()
    if options.steps and options.second_host:
        parser.error("--steps needs the local path simulator")
    if sys.platform != "linux" or os.geteuid() != 0:
        sys.exit("network namespaces need Linux and root")
    release = pathlib.Path(options.target) / "release"
    work = pathlib.Path(tempfile.mkdtemp(prefix="path-bench-"))
    tag = f"pb{work.name[-8:]}x"
    created = []
    host_dirs = []
    spaces = [f"{tag}{node}" for node in range(4)]
    link = None
    ways = [run] * 4
    try:
        far = options.far.split(",")
        if options.second_host:
            ways = second_host(options, tag, spaces, created)
        else:
            link, log = start_link(options, work, tag)
            one_host(tag, spaces, created)
        for host, node, space in zip(ways, range(4), spaces):
            values = [f"net.ipv4.tcp_congestion_control={options.congestion}"]
            if options.tcp_buffer:
                values += [f"net.ipv4.tcp_rmem=4096 131072 {options.tcp_buffer}",
                           f"net.ipv4.tcp_wmem=4096 16384 {options.tcp_buffer}"]
            host("ip", "netns", "exec", space, "sysctl", "-qw", *values, *options.sysctl)
            # Every program knows the others as `localhost`, which is the name
            # in the certificates.
            home = {1: "10.78.0.1", 2: "10.78.0.1", 3: f"10.{77 if 'exit' in far else 78}.0.3"}.get(node, "127.0.0.1")
            host("mkdir", "-p", "/etc/netns")
            host("mkdir", f"/etc/netns/{space}")
            host_dirs.append((host, space))
            host("sh", "-c", f"echo {home} localhost > /etc/netns/{space}/hosts")
        command = ["ip", "netns", "exec", spaces[0], str(release / "examples/relay_path"),
                   "--tag", tag, "--directory", str(work / "run"), "--far", options.far,
                   *options.rest]
        if "--binaries" not in options.rest:
            command += ["--binaries", str(release)]
        if options.second_host:
            addresses = ",".join(part.split("/")[0] for part in options.link_addresses.split(","))
            command += ["--second-host", options.second_host, "--link-addresses", addresses]
        with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
            for facts in reports(process.stdout, link, options):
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
        for host, space in created:
            for process in host("ip", "netns", "pids", space, check=False).split():
                host("kill", "-9", process, check=False)
            host("ip", "netns", "del", space, check=False)
        for host, space in host_dirs:
            host("rm", "-r", f"/etc/netns/{space}", check=False)
        if options.second_host and ways[3] is not run and not options.keep:
            ways[3]("rm", "-r", str(work / "run"), check=False)
        if options.keep:
            print(work, file=sys.stderr)
        else:
            shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
