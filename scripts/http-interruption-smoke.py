"""Opt-in Item 11 smoke. Local prebuilt relay and exit only."""
from collections import Counter
from contextlib import ExitStack, redirect_stdout
from importlib.util import module_from_spec, spec_from_file_location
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
from typing import NamedTuple
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
spec = spec_from_file_location("http_load", HERE / "http-load.py")
load = module_from_spec(spec)
spec.loader.exec_module(load)
demo = load.demo
require = load.require
PINNED = {
    "tunnel-relay": "0d8686cdb624cdfee319a4f4f74945851b42f13aefdac91bcca66cac91e66de0",
    "tunnel-exit-node": "360ae3f7d4812556ba5b12608d7cec627ec11d2921e0882f5f61edae600f477f",
}
# One wave per process. Allow 30s for the request, 2s per metrics
# endpoint, 5.5s for origin drain, plus process and scheduling slack.
CALLER_SECONDS = 50
WORK_SECONDS = 300
TOKEN_SECONDS = WORK_SECONDS + 60
CLEANUP_SECONDS = 12
REAP_SECONDS = 5
INTERRUPTED = "HTTP_STREAM_INTERRUPTED"
DISPATCHED = "HTTP_INTERRUPTED_AFTER_DISPATCH"


class Case(NamedTuple):
    phase: int
    name: str
    width: int
    cap: int
    ok: int
    drops: int
    dispatched: int
    unknown: int


# Exact comparison against the historical observation. A different public
# execution split is a discrepancy to investigate, never a reason to retry.
CASES = (
    Case(0, "limited", 8, 4, 4, 4, 3, 1),
    Case(1, "normal", 8, 256, 8, 0, 0, 0),
    Case(2, "renewal-witness", 1, 256, 0, 0, 1, 0),
)


def verify_binaries(directory):
    rows = [line.split() for line in (directory / "manifest.sha256").read_text().splitlines()]
    require(sorted(rows) == sorted([digest, name] for name, digest in PINNED.items()),
            "Expected the staged Item 11 manifest.")
    for name, digest in PINNED.items():
        binary = directory / name
        require(binary.is_file() and not binary.is_symlink() and load.fingerprint(binary) == digest,
                "Staged smoke binary mismatch.")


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


def exact(actual, expected, message):
    # JSON numbers, booleans and strings must not compare interchangeably.
    require(json.dumps(actual, sort_keys=True, allow_nan=False) ==
            json.dumps(expected, sort_keys=True, allow_nan=False), message)


def parse(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Repeated evidence field.")
        return result
    return json.loads(raw, object_pairs_hook=unique)


def check_wave(case, raw):
    require(0 < len(raw) <= 65536 and len(raw.splitlines()) == 1, "Expected exactly one smoke result.")
    result = parse(raw)
    step = result["step"]
    phase, width = case.phase, case.width
    witness = phase == 2
    failed = width - case.ok
    received = width - case.drops
    args = load.cli().parse_args([
        "local", "--profiles", "medium", "--selector", "a", "--connection", "fresh",
        "--steps", str(width), "--requests", str(width), "--warmup", "0",
        "--delay-ms", "1900", "--origin-close", "--path-timing",
    ])
    stage, = load.plan(args)
    load.check_result(args, dict(stage, phase=phase), step)
    errors = {k: v for k, v in ((DISPATCHED, case.dispatched), (INTERRUPTED, case.unknown)) if v}
    flags = ["REQUEST_ERRORS"] if failed else []
    expected = dict(phase=phase, attempted=width, concurrency=width, peakInFlight=width, ok=case.ok, failed=failed,
                    connections=width, reused=0, unknownPosts=failed, errors=errors, failures=flags,
                    exits=dict(a=case.ok, b=0, l=0), warmupExits=dict(a=0, b=0, l=0))
    exact({k: step[k] for k in expected}, expected, "Unexpected caller results or failure flags.")
    exact([result["cap"], result["accepted"], result["idleConnections"], result["injected"]],
          [case.cap, received, 0, witness], "Origin limit, admission or deliberate close changed.")
    metrics = step["metrics"]
    exact(metrics["httpOpenings"], dict(ordinary=width, reserved=0, early_data=0),
          "Missing or extra HTTP OPEN.")
    for key, value in (("ready", 1), ("deviceSessions", 2)):
        sample = metrics["sampled"][key]
        exact([sample["min"], sample["max"]], [value, value], "Unexpected relay readiness.")

    # runStep verifies the prefix, exit label and entire body of every
    # success. Require the same indexes on the independently observed hop.
    calls = result["calls"]
    exact(sorted(call["index"] for call in calls), list(range(width)), "Repeated or missing POST.")
    executions = Counter()
    accepted = []
    for call in calls:
        if call["status"] == 200:
            exact(call, dict(index=call["index"], status=200), "Unexpected success fields.")
            accepted.append(call["index"])
        else:
            exact(call, dict(index=call["index"], status=502, code=INTERRUPTED, execution=call["execution"]),
                  "Unexpected public error.")
            executions[call["execution"]] += 1
    require(executions == Counter(dispatched=case.dispatched, unknown=case.unknown),
            "Public execution tally differs from the control.")
    exact(sorted(result["receipts"]), [0] if witness else sorted(accepted),
          "Receipt IDs disagree with caller outcomes.")

    origins = result["origins"]
    deltas = {}
    for name, origin in origins.items():
        active = name == "a"
        counts = dict(received=received, unique=received, connections=received, duplicates=0)
        responses = [case.ok, case.ok, int(witness), 0]
        deltas[name] = dict(clientErrors=0, droppedConnections=case.drops if active else 0)
        exact(origin, dict(invalid=0, aborted=0, rejected=0, phases={str(phase): counts} if active else {},
                           responseCounters=dict(**deltas[name], phases={str(phase): responses} if active else {})),
              "Unexpected origin receipts, drops or response completion.")
        load.validated_response_counters(origin, final=True)
    load.reconcile([step], origins, warmup=0, response_deltas=deltas)
    exact(step["failures"], flags + (["RECEIPT_MISMATCH"] if witness else []),
          "Unexpected receipt reconciliation.")
    return dict(name=case.name, attempted=width, ok=step["ok"], errors=step["errors"],
                failures=step["failures"], unknownPosts=step["unknownPosts"], elapsedMs=step["elapsedMs"],
                receipts=step["originReceipts"], drops=step["originDroppedConnections"]["a"],
                responses=step["originResponses"]["a"],
                public502=dict(executions))


OWNER = "http_forward_owner_stream_unfinished"
EXCHANGE = "http_forward_exchange_failed"
PUMPS = "http_forward_exchange_pumps"
REFUSED = "http_forward_actor_write_refused"
EXIT = "tunnel-exit-node: http-exchange-failed "


def read_traces(readers):
    """Read only the new bytes from each daemon's own file, never the shared write offset."""
    for role, reader in readers.items():
        data = reader.read(1_048_577)
        require(len(data) <= 1_048_576 and (not data or data.endswith(b"\n")), "Oversize or partial trace.")
        for line in data.decode().splitlines():
            if EXIT in line:
                require(role == "a", "Unexpected exit trace source.")
                yield "exit", parse(line.partition(EXIT)[2]), None
            elif any(key in line for key in (OWNER, EXCHANGE, PUMPS, REFUSED)):
                fields = parse(line)["fields"]
                kind = fields["phase"]
                require(role == "relay" and kind in (OWNER, EXCHANGE, PUMPS, REFUSED), "Unexpected relay trace.")
                yield kind, fields if kind in (PUMPS, REFUSED) else parse(fields["record"]), fields


def check_traces(case, readers, session, seen, public):
    # Local gateway errors have no request ID. Fence each wave by stopping
    # the caller and checking both sessions before attributing any stream.
    groups = {kind: {} for kind in (OWNER, EXCHANGE, PUMPS, "exit", REFUSED)}
    # The pinned actor starts at one and increments once per OPEN. This
    # fixture has no probes or warmups. Never assume the order within a wave.
    first = 1 + sum(previous.width for previous in CASES[:case.phase])
    for kind, record, fields in read_traces(readers):
        stream = record["stream_id"]
        require(type(stream) is int and first <= stream < first + case.width, "Stream outside this wave.")
        key = ("a", *session[:2], stream)
        require(key not in seen and key not in groups[kind], "Duplicate or stale failure trace.")
        groups[kind][key] = record, fields
    refused = groups.pop(REFUSED)
    owners = groups[OWNER]
    require(len(owners) == case.width - case.ok and all(g.keys() == owners.keys() for g in groups.values()),
            "Owner, exchange, pump and exit stream IDs disagree.")
    # The cap can close a stream while its last request write is in flight.
    require(all(case.phase == 0 and key in owners and event["code"] == "STREAM_NOT_FOUND"
                for key, (event, _) in refused.items()), "Unpaired or unexpected actor write refusal.")
    seen.update(owners)
    executions = Counter()
    joined = []
    for key, (record, fields) in owners.items():
        exchange, _ = groups[EXCHANGE][key]
        device, _ = groups["exit"][key]
        require(exchange["role"] == "ingress_local" and exchange["error_code"] == INTERRUPTED
                and record["request_id"] is None and exchange["request_id"] is None
                and exchange["progress_expired"] is None and exchange["execution"] in ("unknown", "dispatched")
                and device["error"] == INTERRUPTED and device["execution"] == "dispatched"
                and device["progress_expired"] is None, "Unexpected exchange failure.")
        executions[exchange["execution"]] += 1
        exact([record["release"], record["reset_reason"], record["delivered_bytes"], fields["writer_parks"],
               fields.get("authorization_failure"), device["parked_high_water"]],
              ["reset", 4004, 0, 0, None, 0], "Unexpected reset, authorization, delivery or backpressure.")
        started, sent = fields["challenges_started"], fields["confirmations_sent"]
        confirmed, ends = device["confirmations"], device["request_ends"]
        require(all(type(v) is int and v >= 0 for v in (started, sent, confirmed, ends, record["request"]["ends"]))
                and started == sent and 1 <= confirmed <= sent <= confirmed + 1
                and ends <= record["request"]["ends"] <= 1, "Inconsistent grant or request trace.")
        if case.phase == 2:
            require(ends == 1 and confirmed >= 2, "No completed request with a confirmed renewal.")
        else:
            require(confirmed == 1, "Unexpected exit renewal in the cap control.")
        joined.append(dict(stream=record["stream_id"], relayExecution=exchange["execution"],
                           exitExecution=device["execution"], ownerSent=sent, exitConfirmed=confirmed,
                           requestEnds=ends, writeRefused=key in refused))
    require(dict(executions) == public, "Gateway and relay execution tallies disagree.")
    return joined


def measure(stack, settings, node, readers):
    baseline = stack.snapshots()
    require(set(baseline) == {"a", "b"} and baseline["a"][0] != baseline["b"][0]
            and all(len(s) == 4 and isinstance(s[0], str) and s[0] and type(s[1]) is int and s[1] >= 0
                    for s in baseline.values()),
            "Two distinct ready sessions required.")
    seen = set()
    reports = []
    for case in CASES:
        if reports:
            exact(stack.snapshots(), baseline, "Session changed between waves.")
        require(not list(read_traces(readers)), "Unexpected failure before measurement.")
        result = subprocess.run([node, str(HERE / "test-http-interruption-controls.cjs"), "--relay-smoke"],
                                input=json.dumps(dict(settings, phase=case.phase)).encode(),
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                timeout=CALLER_SECONDS, check=True)
        report = check_wave(case, result.stdout)
        exact(stack.snapshots(), baseline, "Session, epoch, rotation or recovery changed.")
        report["joined"] = check_traces(case, readers, baseline["a"], seen, report["public502"])
        reports.append(report)
    return reports


def reap(processes):
    # Signal every surviving child first. One stubborn wait must not leave
    # the rest alive or multiply the cleanup allowance by the spawn count.
    deadline = time.monotonic() + REAP_SECONDS
    failed = False
    children = {child.pid: child for child in processes}
    for child in reversed(children.values()):
        try:
            if child.poll() is None:
                child.kill()
        except ProcessLookupError:
            pass
        except Exception:
            failed = True
    for child in reversed(children.values()):
        try:
            child.wait(timeout=max(0, deadline - time.monotonic()))
        except Exception:
            failed = True
    require(not failed, "Could not reap all smoke children.")
    return len(children)


def cleanup(stack, processes):
    try:
        signal.alarm(CLEANUP_SECONDS)
        if stack is not None:
            stack.cleanup()
    finally:
        signal.alarm(0)
        count = reap(processes)
        print("reaped", count, file=sys.stderr, flush=True)


def run(root, binaries, node):
    processes = []
    stack = None
    env = dict(PATH=os.environ["PATH"], HOME=str(root), TMPDIR=str(root), NODE_DISABLE_COMPILE_CACHE="1",
               TOKIO_WORKER_THREADS="2", RUST_LOG="warn", AGENT_TUNNEL_HTTP_EXCHANGE_LOG="1")
    with ExitStack() as files, patch.dict(os.environ, env, clear=True):
        paths = {role: root / (role + ".log") for role in ("relay", "a", "b")}
        outputs = {role: files.enter_context(path.open("wb")) for role, path in paths.items()}
        readers = {role: files.enter_context(path.open("rb")) for role, path in paths.items()}

        class Tracked(subprocess.Popen):
            def __init__(self, args, **kwargs):
                exe = Path(args[0]).name
                if exe not in ("openssl", "tunnel-relay", "tunnel-exit-node", "node", "redis-server"):
                    raise RuntimeError("unexpected fixture child")
                if exe == "tunnel-relay" and args[1] == "serve":
                    kwargs["stderr"] = outputs["relay"]
                elif exe == "tunnel-exit-node" and args[1] == "connect":
                    kwargs["stderr"] = outputs[roles[kwargs["cwd"]]]
                try:
                    super().__init__(args, **kwargs)
                finally:
                    if getattr(self, "pid", None) is not None:
                        processes.append(self)
                        print(exe, self.pid, file=sys.stderr, flush=True)

        with patch.object(subprocess, "Popen", Tracked):
            try:
                # The initial template still names the default Redis port.
                # Validate only the rewritten loopback config during start().
                with patch.object(demo.prepare, "_verify_available_binaries", lambda *_: None):
                    layout = demo._build_layout(root, bin_dir=binaries, consumer_algorithm=demo.prepare.ML_DSA_65)
                roles = {layout.client_a_config.parent: "a", layout.client_b_config.parent: "b"}
                stack = Smoke(layout, "medium", 0, close=True, path_timing=True)
                stack.start()
                with redirect_stdout(io.StringIO()) as token:
                    demo.prepare._token(layout.root, TOKEN_SECONDS)
                settings = dict(id=layout.client_a_id, service=layout.service_id,
                                bearer=token.getvalue().strip(), ca=layout.consumer_ca.read_text(),
                                port=layout.consumer_port, metricsPort=stack.metrics,
                                originPort=layout.status_a_port, idlePort=layout.status_b_port)
                reports = measure(stack, settings, node, readers)
            finally:
                cleanup(stack, processes)
        require(not list(read_traces(readers)), "Late failure traces after measurement.")
        return reports


def main():
    binaries, node = [Path(arg).resolve() for arg in sys.argv[1:]]

    def stop(*_):
        raise SystemExit("Smoke interrupted or timed out.")

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(WORK_SECONDS)
    os.umask(0o077)
    start = time.monotonic()
    verify_binaries(binaries)
    try:
        with tempfile.TemporaryDirectory(prefix="curlew-", dir="/private/tmp") as directory:
            reports = run(Path(directory), binaries, str(node))
    finally:
        verify_binaries(binaries)
        signal.alarm(0)
    for report in reports:
        print(json.dumps(report))
    print("elapsed seconds", round(time.monotonic() - start, 2))


if __name__ == "__main__":
    try:
        main()
    except load.LoadError as error:
        sys.exit(str(error))
    except Exception:
        sys.exit("Smoke failed. Check fixture inputs, child status and evidence format.")
