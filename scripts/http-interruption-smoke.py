"""Opt-in Item 11 smoke. Local prebuilt relay and exit only."""
from collections import Counter
from contextlib import redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("http_load", HERE / "http-load.py")
load = module_from_spec(spec)
spec.loader.exec_module(load)
demo = load.demo


class Smoke(load.LoadStack):
    def _start_status(self):
        # The caller owns the controlled origin. Readiness sends no HTTP calls.
        pass

    def _wait_for_direct(self, name):
        def ready():
            conn = http.client.HTTPConnection("127.0.0.1", self.metrics, timeout=2)
            try:
                conn.request("GET", "/metrics")
                data = conn.getresponse().read().decode()
                return "tunnel_relay_device_sessions 2\n" in data and "tunnel_relay_ready 1\n" in data
            except OSError:
                return False
            finally:
                conn.close()
        demo._wait_for(ready, timeout=12, message="session readiness")


def traces(path):
    owner, exits = Counter(), Counter()
    for line in path.read_text(errors="replace").splitlines():
        if "http-exchange-failed " in line:
            e = json.loads(line.partition("http-exchange-failed ")[2])
            exits[e.get("error"), e.get("execution"), e.get("confirmations"),
                  e.get("request_ends"), e.get("parked_high_water")] += 1
        elif "http_forward_owner_stream_unfinished" in line:
            f = json.loads(line)["fields"]
            r = json.loads(f["record"])
            owner[r["reset_reason"], f["challenges_started"], f["confirmations_sent"],
                  f.get("authorization_failure"), f["writer_parks"], r["delivered_bytes"],
                  f["age_ms"] // 1000] += 1
    print("owner reset/challenges/confirms/authFailure/parks/delivered/ageSeconds", dict(owner))
    print("exit code/execution/confirms/requestEnds/parkedHighWater", dict(exits))


def run(root, binaries, node):
    processes = []
    log = root / "fixture.log"
    class Tracked(subprocess.Popen):
        def __init__(self, args, **kwargs):
            exe = Path(args[0]).name
            if exe not in ("openssl", "tunnel-relay", "tunnel-exit-node", "node", "redis-server"):
                raise RuntimeError("unexpected fixture child")
            if kwargs.get("start_new_session"):
                kwargs["stderr"] = output
            super().__init__(args, **kwargs)
            processes.append(self)
            print(exe, self.pid, file=sys.stderr, flush=True)
    stack = None
    env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root),
               TOKIO_WORKER_THREADS="2", RUST_LOG="warn", AGENT_TUNNEL_HTTP_EXCHANGE_LOG="1")
    with log.open("wb") as output, patch.dict(os.environ, env, clear=True), patch.object(subprocess, "Popen", Tracked):
        try:
            # Validate only the rewritten loopback config during stack.start().
            # The initial template still names the default Redis port.
            with patch.object(demo.prepare, "_verify_available_binaries", lambda *_: None):
                layout = demo._build_layout(root, bin_dir=binaries, consumer_algorithm=demo.prepare.ML_DSA_65)
            stack = Smoke(layout, "medium", 0, close=True, path_timing=True)
            stack.start()
            before = stack.snapshots()
            with redirect_stdout(io.StringIO()) as token:
                demo.prepare._token(layout.root, 90)
            settings = dict(id=layout.client_a_id, service=layout.service_id,
                            bearer=token.getvalue().strip(), ca=layout.consumer_ca.read_text(),
                            port=layout.consumer_port, metricsPort=stack.metrics, originPort=layout.status_a_port)
            result = subprocess.run([node, str(HERE / "test-http-interruption-controls.cjs"), "--relay-smoke"],
                                    input=json.dumps(settings).encode(), stdout=subprocess.PIPE,
                                    stderr=output, timeout=65, check=True)
            for line in result.stdout.splitlines():
                print(json.loads(line), flush=True)
            print("sessions unchanged", before == stack.snapshots())
        finally:
            if stack:
                stack.cleanup()
            for child in reversed(processes):
                if child.poll() is None:
                    child.kill()
                child.wait(timeout=3)
            print("reaped", len(processes), flush=True)
            traces(log)


def main():
    binaries, node = [Path(arg).resolve() for arg in sys.argv[1:]]
    hashes = {name: digest for digest, name in (line.split() for line in
              (binaries / "manifest.sha256").read_text().splitlines())}
    for name in ("tunnel-relay", "tunnel-exit-node"):
        with (binaries / name).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != hashes[name]:
                raise RuntimeError("manifest mismatch")
    def stop(*_):
        raise TimeoutError("smoke interrupted")
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(150)
    os.umask(0o077)
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="curlew-", dir="/private/tmp") as directory:
        run(Path(directory), binaries, str(node))
    print("elapsed seconds", round(time.monotonic() - start, 2))


if __name__ == "__main__":
    main()
