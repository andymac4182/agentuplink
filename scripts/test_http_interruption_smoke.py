"""Offline Item 11 contracts. No sockets, binaries, child processes or credentials."""
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

spec = spec_from_file_location("smoke", Path(__file__).with_name("http-interruption-smoke.py"))
smoke = module_from_spec(spec)
spec.loader.exec_module(smoke)
Rejected = smoke.load.LoadError
SESSIONS = {"a": ("first", 1, 0, 0), "b": ("second", 1, 0, 0)}


def wave(phase):
    """Construct the historical counts with invented, nonconsecutive receipt IDs."""
    width = (8, 8, 1)[phase]
    ok = (4, 8, 0)[phase]
    drops = (4, 0, 0)[phase]
    received = width - drops
    accepted = ([0, 2, 4, 6], list(range(8)), [0])[phase]
    errors = ({"HTTP_INTERRUPTED_AFTER_DISPATCH": 3, "HTTP_STREAM_INTERRUPTED": 1},
              {}, {"HTTP_INTERRUPTED_AFTER_DISPATCH": 1})[phase]
    calls = []
    for index in range(width):
        if index in accepted and phase != 2:
            calls.append(dict(index=index, status=200))
        else:
            calls.append(dict(index=index, status=502, code="HTTP_STREAM_INTERRUPTED",
                              execution="unknown" if index == 7 else "dispatched"))
    counts = dict(received=received, unique=received, duplicates=0, connections=received)
    a = dict(invalid=0, aborted=0, rejected=0, phases={str(phase): counts},
             responseCounters=dict(clientErrors=0, droppedConnections=drops,
                                   phases={str(phase): [ok, ok, int(phase == 2), 0]}))
    b = dict(invalid=0, aborted=0, rejected=0, phases={},
             responseCounters=dict(clientErrors=0, droppedConnections=0, phases={}))
    exits = dict(a=ok, b=0, l=0)
    metrics = dict(httpOpenings=dict(ordinary=width, reserved=0, early_data=0),
                   sampled=dict(ready=dict(min=1, max=1), deviceSessions=dict(min=2, max=2)))
    timing = {"count": ok}
    for name, value in zip(("toOriginMs", "uploadMs", "originMs", "toHeadersMs", "receiveMs", "totalMs"),
                           (10, 10, 1900, 10, 10, 1940)):
        timing[name] = dict.fromkeys(("mean", "p50", "p95", "p99", "max"), value if ok else None)
    step = dict(phase=phase, profile="medium", uploadBytes=65536, downloadBytes=65536,
                concurrency=width, peakInFlight=width, attempted=width, failed=width-ok, ok=ok,
                elapsedMs=2000, unknownPosts=width-ok, connections=width, reused=0, errors=errors,
                exits=exits, exitRps=dict(a=ok/2, b=0, l=0), warmupExits=dict(a=0, b=0, l=0),
                intervals=[dict(second=1, ok=ok, failed=width-ok, exits=exits)],
                pathTiming=timing, metrics=metrics, failures=["REQUEST_ERRORS"] if errors else [])
    return dict(step=step, cap=4 if phase == 0 else 256, calls=calls, receipts=accepted,
                origins=dict(a=a, b=b), accepted=received, idleConnections=0, injected=phase == 2)


def traces(phase):
    streams = ([2, 4, 6, 8], [], [17])[phase]
    relay, device = [], []
    for stream in streams:
        confirmed = 3 if phase == 2 else 1
        sent = confirmed + int(stream == 2)
        ends = int(stream in (8, 17))
        owner = dict(stream_id=stream, request_id=None, reset_reason=4004, release="reset", delivered_bytes=0,
                     request=dict(ends=ends))
        exchange = dict(stream_id=stream, request_id=None, role="ingress_local", error_code="HTTP_STREAM_INTERRUPTED",
                        execution="unknown" if stream == 8 else "dispatched", progress_expired=None)
        relay.extend([dict(phase=smoke.PUMPS, stream_id=stream),
                      dict(phase=smoke.OWNER, record=json.dumps(owner), challenges_started=sent,
                           confirmations_sent=sent, writer_parks=0),
                      dict(phase=smoke.EXCHANGE, record=json.dumps(exchange))])
        device.append(dict(stream_id=stream, error="HTTP_STREAM_INTERRUPTED", execution="dispatched",
                           confirmations=confirmed, parked_high_water=0, request_ends=ends, progress_expired=None))
    return relay, device


def readers(relay, device, idle=()):
    def lines(entries):
        return io.BytesIO("".join(line + "\n" for line in entries).encode())

    def exit_lines(events):
        return lines(smoke.EXIT + json.dumps(e) for e in events)

    return dict(relay=lines(json.dumps(dict(fields=f)) for f in relay), a=exit_lines(device), b=exit_lines(idle))


def check(phase, evidence, seen=None):
    public = ({"dispatched": 3, "unknown": 1}, {}, {"dispatched": 1})[phase]
    return smoke.check_traces(smoke.CASES[phase], evidence, SESSIONS["a"], set() if seen is None else seen, public)


class WaveChecks(unittest.TestCase):
    def test_all_phases_use_independent_receipts_and_exact_failure_sets(self):
        reports = [smoke.check_wave(case, json.dumps(wave(case.phase))) for case in smoke.CASES]
        for key, total in (("attempted", 17), ("ok", 12), ("unknownPosts", 5), ("drops", 4)):
            self.assertEqual(sum(report[key] for report in reports), total)
        self.assertEqual([r["receipts"]["a"] for r in reports], [4, 8, 1])
        self.assertEqual([r["failures"] for r in reports],
                         [["REQUEST_ERRORS"], [], ["REQUEST_ERRORS", "RECEIPT_MISMATCH"]])

    def test_bad_phase_or_session_stops_before_next_caller(self):
        valid = json.dumps(wave(0))
        incomplete = wave(0)
        incomplete["step"]["failures"].append("INCOMPLETE_RUN")
        cases = [("", SESSIONS), (valid + "\n" + valid, SESSIONS), (json.dumps(wave(1)), SESSIONS),
                 (json.dumps(incomplete), SESSIONS)]
        for item in (("other", 1, 0, 0), ("first", 2, 0, 0), ("first", 1, 1, 0), ("first", 1, 0, 1)):
            cases.append((valid, dict(SESSIONS, a=item)))
        for raw, final in cases:
            stack = Mock()
            stack.snapshots.side_effect = [SESSIONS, final]
            with self.subTest(size=len(raw), final=final), patch.object(smoke.subprocess, "run") as caller:
                caller.return_value.stdout = raw
                with self.assertRaises(Rejected):
                    smoke.measure(stack, {}, "node", readers([], []))
                caller.assert_called_once()

    def test_replay_and_missing_or_inconsistent_results_fail(self):
        for phase, mutate in (
            (0, lambda r: r["calls"][0].update(index=2)),
            (0, lambda r: r.update(receipts=[1, 2, 4, 6])),
            (0, lambda r: r.update(receipts=[0, 0, 4, 6])),
            (0, lambda r: r["origins"]["a"]["phases"]["0"].update(duplicates=1)),
            (0, lambda r: r["origins"]["a"]["responseCounters"].update(droppedConnections=3)),
            (0, lambda r: r["step"].update(unknownPosts=3)),
            (0, lambda r: r["step"].update(peakInFlight=7)),
            (0, lambda r: r["step"].update(failures=["REQUEST_ERRORS", "SESSION_CHANGED"])),
            (0, lambda r: r["calls"][1].update(status=503)),
            (0, lambda r: r["calls"][1].update(code="HTTP_DEADLINE_EXCEEDED")),
            (0, lambda r: r["calls"][7].update(execution="dispatched")),
            (0, lambda r: r["step"].update(errors={"HTTP_INTERRUPTED_AFTER_DISPATCH": 4})),
            (1, lambda r: r["step"]["metrics"]["httpOpenings"].update(ordinary=9)),
            (1, lambda r: r["step"].update(connections=9)),
            (1, lambda r: r["step"]["warmupExits"].update(a=1)),
            (1, lambda r: r["step"]["pathTiming"].update(count=7)),
            (1, lambda r: r["step"].update(failures=["INCOMPLETE_RUN"])),
            (1, lambda r: r["origins"]["b"].update(invalid=1)),
            (1, lambda r: r.update(idleConnections=1)),
            (1, lambda r: r["origins"]["a"].update(aborted=1)),
            (2, lambda r: r.update(injected=False)),
            (2, lambda r: r["origins"]["a"]["responseCounters"]["phases"].update({"2": [1, 0, 0, 1]})),
            (2, lambda r: r.update(receipts=[])),
        ):
            data = wave(phase)
            mutate(data)
            with self.subTest(line=mutate.__code__.co_firstlineno), self.assertRaises(Rejected):
                smoke.check_wave(smoke.CASES[phase], json.dumps(data))

    def test_witness_must_acquire_its_own_mismatch_from_reconciliation(self):
        with patch.object(smoke.load, "reconcile"), self.assertRaises(Rejected):
            smoke.check_wave(smoke.CASES[2], json.dumps(wave(2)))


class TraceChecks(unittest.TestCase):
    def test_pair_by_stream_not_log_order_or_aggregate(self):
        relay, devices = traces(0)
        joined = check(0, readers(relay, reversed(devices)))
        self.assertEqual(joined[0], dict(stream=2, ownerSent=2, exitConfirmed=1, requestEnds=0,
                                        exitExecution="dispatched", relayExecution="dispatched", writeRefused=False))
        self.assertEqual(check(1, readers([], [])), [])
        witness, = check(2, readers(*traces(2)))
        self.assertEqual((witness["stream"], witness["exitConfirmed"], witness["requestEnds"]), (17, 3, 1))
        # Same keys and totals, but the new pairing claims an END never sent.
        devices[0]["stream_id"], devices[-1]["stream_id"] = devices[-1]["stream_id"], devices[0]["stream_id"]
        with self.assertRaises(Rejected):
            check(0, readers(relay, devices))

    def test_swapped_witness_and_cap_stream_ids_preserve_totals_but_fail_both(self):
        cap, short = traces(0)
        witness, long = traces(2)
        short[0]["stream_id"], long[0]["stream_id"] = long[0]["stream_id"], short[0]["stream_id"]
        for phase, evidence in ((0, readers(cap, short)), (2, readers(witness, long))):
            with self.subTest(phase=phase), self.assertRaises(Rejected):
                check(phase, evidence)

    def test_no_duplicate_stale_missing_or_wrong_exit(self):
        relay, devices = traces(2)
        seen = set()
        check(2, readers(relay, devices), seen)
        with self.assertRaises(Rejected):
            check(2, readers(relay, devices), seen)
        for evidence in (readers(relay, devices * 2), readers(relay * 2, devices), readers(relay[1:], devices),
                         readers(relay, []), readers(relay, [], devices), readers(relay, devices, devices)):
            with self.assertRaises(Rejected):
                check(2, evidence)

    def test_refused_write_only_belongs_to_a_closed_cap_stream(self):
        relay, devices = traces(0)
        event = dict(phase=smoke.REFUSED, stream_id=2, code="STREAM_NOT_FOUND")
        self.assertTrue(check(0, readers(relay + [event], devices))[0]["writeRefused"])
        for change in (dict(stream_id=1), dict(code="AUTHORIZATION_EXPIRED")):
            with self.assertRaises(Rejected):
                check(0, readers(relay + [dict(event, **change)], devices))

    def test_missing_renewal_or_wrong_cause(self):
        for changes in (dict(confirmations=1), dict(request_ends=0), dict(parked_high_water=1),
                        dict(execution="unknown"), dict(progress_expired="record"), dict(error="TIMEOUT")):
            relay, devices = traces(2)
            devices[0].update(changes)
            with self.subTest(changes=changes), self.assertRaises(Rejected):
                check(2, readers(relay, devices))
        relay, devices = traces(2)
        relay[1].update(authorization_failure="expired")
        with self.assertRaises(Rejected):
            check(2, readers(relay, devices))


class Lifecycle(unittest.TestCase):
    def test_manifest_cannot_replace_pinned_pair_or_repeat_an_entry(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            manifest = root / "manifest.sha256"
            lines = []
            for name, digest in smoke.PINNED.items():
                (root / name).write_bytes(b"")
                lines.append(f"{digest}  {name}\n")
            manifest.write_text("".join(lines))
            with self.assertRaisesRegex(Rejected, "binary mismatch"):
                smoke.verify_binaries(root)
            with patch.object(smoke.load, "fingerprint", lambda path: smoke.PINNED[path.name]):
                smoke.verify_binaries(root)
                manifest.write_text("".join(lines + lines[:1]))
                with self.assertRaisesRegex(Rejected, "manifest"):
                    smoke.verify_binaries(root)
            manifest.write_text("".join(f"{smoke.load.fingerprint(root / name)}  {name}\n" for name in smoke.PINNED))
            with self.assertRaisesRegex(Rejected, "manifest"):
                smoke.verify_binaries(root)

    def test_partial_start_and_cleanup_exceptions_still_reap_spawned_children(self):
        stack, children, log = Mock(), [], io.StringIO()

        class FakeProcess:
            def __init__(self, command, **kwargs):
                self.pid = 42 + len(children)
                self.poll = Mock(return_value=None)
                self.kill, self.wait = Mock(), Mock()
                children.append(self)

        def start():
            subprocess.Popen(["tunnel-relay", "serve"])
            for name in ("a", "b"):
                subprocess.Popen(["tunnel-exit-node", "connect"], cwd=root / name)
            raise RuntimeError("start failed")

        stack.start.side_effect = start
        stack.cleanup.side_effect = RuntimeError("cleanup failed")
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            root = Path(directory)
            layout = SimpleNamespace(client_a_config=root / "a/client.toml", client_b_config=root / "b/client.toml")
            with patch.object(smoke.demo, "_build_layout", return_value=layout), \
                    patch.object(smoke, "Smoke", return_value=stack), patch.object(subprocess, "Popen", FakeProcess), \
                    patch.object(smoke.signal, "alarm"), patch.object(smoke.sys, "stderr", log), \
                    self.assertRaisesRegex(RuntimeError, "cleanup failed"):
                smoke.run(root, root, "node")
        self.assertEqual(log.getvalue().splitlines(),
                         ["tunnel-relay 42", "tunnel-exit-node 43", "tunnel-exit-node 44", "reaped 3"])
        for child in children:
            child.kill.assert_called_once()
            child.wait.assert_called_once()

    def test_three_independent_wave_boundaries_with_fixed_timeouts(self):
        stream = readers([], [])
        launched = []

        def fake_caller(command, *, input, timeout, **kwargs):
            phase = json.loads(input)["phase"]
            self.assertEqual(timeout, smoke.CALLER_SECONDS)
            launched.append(phase)
            stream.update(readers(*traces(phase)))
            return SimpleNamespace(stdout=json.dumps(wave(phase)).encode())

        stack = Mock()
        stack.snapshots.return_value = SESSIONS
        with patch.object(smoke.subprocess, "run", fake_caller):
            results = smoke.measure(stack, {}, "node", stream)
        self.assertEqual(launched, [0, 1, 2])
        self.assertEqual([r["attempted"] for r in results], [8, 8, 1])
        self.assertEqual(stack.snapshots.call_count, 6)
        stack.snapshots.side_effect = [SESSIONS, SESSIONS, dict(SESSIONS, b=("changed", 1, 0, 0))]
        launched.clear()
        with patch.object(smoke.subprocess, "run", fake_caller), self.assertRaisesRegex(Rejected, "between waves"):
            smoke.measure(stack, {}, "node", stream)
        self.assertEqual(launched, [0])
        self.assertGreater(smoke.CALLER_SECONDS, 30 + 2 * 2 + 5.5)
        self.assertGreaterEqual(smoke.TOKEN_SECONDS, smoke.WORK_SECONDS + 60)
        self.assertLess(smoke.WORK_SECONDS + smoke.CLEANUP_SECONDS + smoke.REAP_SECONDS, 360)

    def test_cleanup_throws_and_every_pid_still_reaped_once(self):
        stack, live, done = Mock(), Mock(pid=10), Mock(pid=11)
        live.poll.return_value = None
        done.poll.return_value = 0
        stack.cleanup.side_effect = RuntimeError("cleanup failed")
        with patch.object(smoke.signal, "alarm") as alarm, patch.object(smoke.sys, "stderr", io.StringIO()), \
                self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            smoke.cleanup(stack, [live, done, live])
        self.assertEqual(alarm.call_args_list, [call(smoke.CLEANUP_SECONDS), call(0)])
        live.kill.assert_called_once()
        done.kill.assert_not_called()
        for child in (live, done):
            child.wait.assert_called_once()
            self.assertLessEqual(child.wait.call_args.kwargs["timeout"], smoke.REAP_SECONDS)

    def test_failed_kill_and_timeout_do_not_skip_other_children_or_reset_budget(self):
        other, slow = Mock(pid=10), Mock(pid=11)
        for child in (other, slow):
            child.poll.return_value = None
        slow.kill.side_effect = OSError()
        slow.wait.side_effect = subprocess.TimeoutExpired("fixture", smoke.REAP_SECONDS)
        with patch.object(smoke.time, "monotonic", side_effect=[0, 0, smoke.REAP_SECONDS]), \
                self.assertRaises(Rejected):
            smoke.reap([other, slow])
        slow.wait.assert_called_once_with(timeout=smoke.REAP_SECONDS)
        other.kill.assert_called_once()
        other.wait.assert_called_once_with(timeout=0)


if __name__ == "__main__":
    unittest.main()
