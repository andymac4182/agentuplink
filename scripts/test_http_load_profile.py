"""Pure contracts for the optional HTTP load profiler; no tools or network."""
from importlib.util import module_from_spec, spec_from_file_location
import io
import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch


SPEC = spec_from_file_location("http_load_profile", Path(__file__).with_name("http_load_profile.py"))
PROFILE = module_from_spec(SPEC)
SPEC.loader.exec_module(PROFILE)


class ChildProcess:
    def __init__(self, pid, output=b""):
        self.pid = pid
        self.stdout = io.BytesIO(output)
        self.returncode = None
        self.terminated = False
        self.killed = False

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        self.returncode = 0
        return 0

    def terminate(self):
        self.terminated = True
        self.returncode = -15

    def kill(self):
        self.killed = True
        self.returncode = -9


def stack(relay_pid=101, a_pid=202, b_pid=303):
    return SimpleNamespace(
        relay=SimpleNamespace(process=ChildProcess(relay_pid)),
        clients={
            "a": SimpleNamespace(process=ChildProcess(a_pid)),
            "b": SimpleNamespace(process=ChildProcess(b_pid)),
        },
    )


def full_stack():
    fixture = stack()
    fixture.redis = SimpleNamespace(process=ChildProcess(404))
    fixture.status = {
        "a": SimpleNamespace(child=SimpleNamespace(process=ChildProcess(505))),
        "b": SimpleNamespace(child=SimpleNamespace(process=ChildProcess(606))),
    }
    return fixture


class PureParsers(unittest.TestCase):
    def test_malloc_history_is_aggregated_and_does_not_expose_symbols(self):
        parsed = PROFILE.parse_malloc_history(
            [
                b"ALLOC 0xaaa-0xbbb [size=12]: 0x123 (dyld) start | "
                b"0x456 (tunnel-relay) tunnel_protocol_frame_decode | "
                b"0x789 (libsystem_malloc.dylib) _malloc\n",
                b"ALLOC 0xaaa-0xbbb [size=7]: 0x123 (dyld) start | "
                b"0x456 (tunnel-exit-node) aws_lc_sha256 | "
                b"0x789 (libsystem_malloc.dylib) _malloc\n",
                b"FREE stack [size=999]\n",
                b"ALLOC malformed\n",
            ]
        )
        self.assertEqual(parsed["events"], 2)
        self.assertEqual(parsed["bytes"]["tunnel"], 12)
        self.assertEqual(parsed["bytes"]["crypto"], 7)
        self.assertNotIn("tunnel-relay", json.dumps(parsed))
        self.assertEqual(set(parsed["counts"]), set(PROFILE.CATEGORIES))

    def test_sample_parser_keeps_wall_waits_separate_from_cpu_categories(self):
        sample = """Call graph:
Sort by top of stack, same collapsed (when >= 5):
        __psynch_cvwait  (in libsystem_kernel.dylib)        8
        aws_lc_0_48_0_aesv8_gcm_8x_enc_256  (in tunnel-relay)        3
        _RNvMs_tokio_runtime  (in tunnel-relay)        2
Binary Images:
"""
        parsed = PROFILE.parse_sample(sample)
        self.assertEqual(parsed["kind"], "wall")
        self.assertEqual(parsed["samples"], 13)
        self.assertEqual(parsed["categories"]["wait"], 8)
        self.assertEqual(parsed["categories"]["crypto"], 3)
        self.assertEqual(parsed["categories"]["runtime"], 2)
        self.assertNotIn("aws_lc", json.dumps(parsed))

    def test_wall_sha_attribution_uses_exclusive_counts_and_respects_siblings(self):
        for caller in ("tunnel_protocol::sequence::FrameFingerprint::of",
                       "_R15tunnel_protocol8sequence16FrameFingerprint2of"):
            sample = f"""Call graph:
    20 Thread_unknown_private_path
    + 13 {caller}  (in tunnel-relay) + 48
    + ! 12 sha256_outer  (in tunnel-relay) + 3
    + ! : 6 sha256_compress256  (in tunnel-relay) + 2
    + ! : 1 memmove  (in libc)
    + 7 another_caller  (in tunnel-relay)
    + ! 7 sha256_compress256  (in tunnel-relay)
Total number in stack (recursive counted multiple, when >=5):
Sort by top of stack, same collapsed (when >= 5):
        sha256_outer  (in tunnel-relay)        5
        sha256_compress256  (in tunnel-relay)        13
Binary Images:
"""
            result = PROFILE.parse_sample(sample)
            self.assertEqual(result["cryptoGroups"]["sha256"], 18)
            self.assertEqual(result["fingerprintSha256"], 11)
            self.assertNotIn("private_path", json.dumps(result))
            self.assertNotIn(caller, json.dumps(result))
            for broken in (
                sample[sample.index("Sort by top"):],
                sample.replace(f"13 {caller}", f"10 {caller}"),
                # Same overall count, wrong per-symbol counts.
                sample.replace("5\n", "7\n").replace("13\n", "11\n"),
                sample.replace("7 another_caller", "bad line"),
            ):
                self.assertNotIn("fingerprintSha256", PROFILE.parse_sample(broken))
            other = PROFILE.parse_sample(sample.replace(caller, "another_caller"))
            self.assertEqual(other["fingerprintSha256"], 0)

    def test_io_symbols_are_not_waits(self):
        parsed = PROFILE.parse_sample(
            "Sort by top:\n"
            " __recvfrom (in libsystem_kernel.dylib) 4\n"
            " writev (in libsystem_kernel.dylib) 3\n"
            " kevent (in libsystem_kernel.dylib) 2\n"
        )
        self.assertEqual(parsed["categories"]["io"], 7)
        self.assertEqual(parsed["categories"]["wait"], 2)
        self.assertEqual(PROFILE.classify_symbol("thread_reader"), "other")
        self.assertEqual(PROFILE.classify_symbol("sha256_compress256"), "crypto")

    def test_perf_parser_uses_sample_counts_and_cpu_kind(self):
        report = """# Samples: 7
# Overhead  Samples  Command       Shared Object  Symbol
  71.43%       5  tunnel-relay  [.] aws_lc_encrypt
  28.57%       2  tunnel-relay  [.] tokio_runtime_worker
"""
        parsed = PROFILE.parse_perf_report(report)
        self.assertEqual(parsed["kind"], "cpu")
        self.assertEqual(parsed["samples"], 7)
        self.assertEqual(parsed["categories"]["crypto"], 5)
        self.assertEqual(parsed["categories"]["runtime"], 2)
        self.assertNotIn("aws_lc_encrypt", json.dumps(parsed))

    def test_perf_parser_handles_wide_columns_and_empty_symbols(self):
        # A long demangled symbol can widen every row in a perf report.
        padding = " " * 65_536
        report = (
            f"  60.0%  3  [.] sha256_compress256{padding}\n"
            f"  40.0%  2  [u] tokio::runtime::worker{padding}(clone){padding}\n"
            f"   0.0% 99  [k] {padding}\n"
        )
        parsed = PROFILE.parse_perf_report(report)
        self.assertEqual(parsed["samples"], 5)
        self.assertEqual(parsed["cryptoGroups"]["sha256"], 3)
        self.assertEqual(parsed["categories"]["runtime"], 2)
        self.assertNotIn("clone", json.dumps(parsed))

    def test_crypto_counts_reconcile_and_omit_symbols_on_both_platforms(self):
        symbols = [
            ("sha2::sha256::aarch64_sha2::compress", "sha256"),
            ("aes_v8_ctr32_encrypt_blocks", "aesGcm"),
            ("aws_lc_rs::aead::chacha20_poly1305", "chachaPoly"),
            ("aws_lc_sys::HMAC_sha256", "otherDigest"),
            ("KEM_ml_kem_768_init", "postQuantum"),
            ("rustls::crypto::x25519", "publicKey"),
            ("rustls::client::handshake", "handshake"),
            ("<rustls::record_layer::RecordLayer>::decrypt_incoming", "record"),
            ("rustls::conn::Connection", "tlsLibrary"),
            ("aws_lc_sys::synthetic_private_name", "provider"),
            ("__tls_get_addr", None),
        ]
        perf = "".join(f"  1.00% {i} [.] {s}\n" for i, (s, _) in enumerate(symbols, 1))
        sample = "Sort by top:\n" + "".join(f" {s} (in synthetic) {i}\n" for i, (s, _) in enumerate(symbols, 1))
        for parsed in (PROFILE.parse_perf_report(perf), PROFILE.parse_sample(sample)):
            groups = parsed["cryptoGroups"]
            self.assertEqual(set(groups), set(PROFILE.CRYPTO_GROUPS))
            self.assertEqual(groups, {k: i for i, (_, k) in enumerate(symbols, 1) if k})
            self.assertEqual(sum(groups.values()), parsed["categories"]["crypto"])
            self.assertEqual(parsed["categories"]["runtime"], 11)
            self.assertEqual(parsed["samples"], 66)
            self.assertNotIn("synthetic_private_name", json.dumps(parsed))

    def test_crypto_breakdown_cannot_exceed_saturated_total(self):
        parsed = PROFILE.parse_perf_report(
            f" 50.0% {PROFILE.MAX_COUNTER} [.] aes_v8_encrypt\n 50.0% 12 [.] sha256\n")
        self.assertEqual(parsed["cryptoGroups"]["aesGcm"], PROFILE.MAX_COUNTER)
        self.assertEqual(sum(parsed["cryptoGroups"].values()), parsed["categories"]["crypto"])

    def test_allocation_delta_has_fixed_categories_and_per_request_values(self):
        before = {"counts": {"tunnel": 2}, "bytes": {"tunnel": 20}}
        after = {"counts": {"tunnel": 5, "crypto": 1}, "bytes": {"tunnel": 50, "crypto": 7}}
        result = PROFILE.allocation_delta(before, after, 2)
        self.assertEqual((result["events"], result["bytes"]), (4, 37))
        self.assertEqual(result["eventsPerOk"], 2.0)
        self.assertEqual(result["bytesPerOk"], 18.5)
        self.assertEqual(set(result["categories"]), set(PROFILE.CATEGORIES))

    def test_decreasing_allocation_totals_are_incomplete_not_zero(self):
        result = PROFILE.allocation_delta(
            {"counts": {"tunnel": 4}, "bytes": {"tunnel": 40}},
            {"counts": {"tunnel": 3}, "bytes": {"tunnel": 30}},
            1,
        )
        self.assertEqual(result["status"], "incomplete")
        self.assertIsNone(result["events"])
        self.assertIsNone(result["categories"]["tunnel"]["count"])


class ProfileContracts(unittest.TestCase):
    def test_modes_and_child_only_allocation_environment(self):
        with self.assertRaises(PROFILE.ProfileError):
            PROFILE.Profile("unknown", Path("unused"))
        with tempfile.TemporaryDirectory() as temp:
            profile = PROFILE.Profile("alloc-relay", Path(temp))
            relay = profile.environment("relay")
            self.assertEqual(set(relay), {"MallocStackLoggingNoCompact", "MallocStackLoggingDirectory"})
            self.assertEqual(relay["MallocStackLoggingNoCompact"], "1")
            self.assertTrue(Path(relay["MallocStackLoggingDirectory"]).is_dir())
            self.assertEqual(profile.environment("a"), {})
            self.assertEqual(profile.environment("b"), {})
            self.assertNotIn("MallocStackLogging", relay)
            self.assertEqual(PROFILE.Profile("cpu", Path(temp)).environment("relay"), {})
            with self.assertRaises(PROFILE.ProfileError):
                profile.environment("unknown")

    def test_finish_before_start_is_json_safe_and_close_is_idempotent(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "work"
            profile = PROFILE.Profile("cpu", root)
            result = profile.finish(0)
            self.assertEqual(result["status"], "not_started")
            json.dumps(result, allow_nan=False)
            profile.close()
            profile.close()
            self.assertFalse(root.exists())

    def test_no_samples_cannot_pass_as_a_cpu_profile(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=[
                    ChildProcess(9001), ChildProcess(9002), ChildProcess(9003, b"# Samples: 0\n"),
                    ChildProcess(9004, b"unexpected profiler output")]):
            profile = PROFILE.Profile("cpu", Path(temp))
            fixture = stack()
            profile.start(fixture)
            result = profile.finish(5)
        self.assertEqual(result["status"], "error")
        self.assertIn("output_invalid", result["errors"])

    def test_linux_cpu_targets_exact_relay_and_a_pids_and_parses_perf(self):
        commands = []
        record = ChildProcess(9001)
        record_a = ChildProcess(9002)
        report = ChildProcess(9003, b"  100.00%       4  tunnel-relay [.] tokio_runtime\n")
        report_a = ChildProcess(9004, b"  100.00%       3  tunnel-exit [.] aws_lc_encrypt\n")
        responses = iter((record, record_a, report, report_a))

        def fake_popen(command, **kwargs):
            commands.append((command, kwargs))
            return next(responses)

        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=fake_popen):
            item = stack()
            profile = PROFILE.Profile("cpu", Path(temp))
            profile.start(item)
            result = profile.finish(4)
            profile.close()
        self.assertEqual([command[:2] for command, _ in commands], [["perf", "record"], ["perf", "record"],
                                                                     ["perf", "report"], ["perf", "report"]])
        self.assertEqual(commands[0][0][commands[0][0].index("-p") + 1], "101")
        self.assertEqual(commands[1][0][commands[1][0].index("-p") + 1], "202")
        self.assertNotIn("303", json.dumps(result))
        self.assertNotIn("pid", json.dumps(result))
        self.assertEqual(result["status"], "ok")
        self.assertEqual(set(result["targets"]), {"relay", "a"})
        self.assertEqual(result["targets"]["relay"]["stacks"]["cpu"]["categories"]["runtime"], 4)
        self.assertEqual(result["targets"]["a"]["stacks"]["cpu"]["categories"]["crypto"], 3)
        json.dumps(result, allow_nan=False)

    def test_darwin_cpu_uses_wall_sample_and_keeps_waits_separate(self):
        commands = []
        sample_text = ("Sort by top of stack, same collapsed (when >= 5):\n"
                       " __psynch_cvwait (in libsystem_kernel.dylib) 5\n"
                       " aws_lc_encrypt (in tunnel-relay) 2\n"
                       "Binary Images:\n")
        samples = []

        def fake_popen(command, **kwargs):
            commands.append((command, kwargs))
            process = ChildProcess(8000 + len(samples), b"")
            if "-file" in command:
                Path(command[command.index("-file") + 1]).write_text(sample_text)
            samples.append(process)
            return process

        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "darwin"), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=fake_popen):
            profile = PROFILE.Profile("cpu", Path(temp))
            profile.start(stack())
            result = profile.finish(1)
        self.assertEqual([command[:4] for command, _ in commands],
                         [["/usr/bin/sample", "101", "5", "1"], ["/usr/bin/sample", "202", "5", "1"]])
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["targets"]["relay"]["stacks"]["wall"]["categories"]["wait"], 5)
        self.assertEqual(result["targets"]["relay"]["stacks"]["cpu"]["kind"], None)
        self.assertEqual(result["targets"]["a"]["stacks"]["wall"]["categories"]["crypto"], 2)

    def test_darwin_allocation_is_differential_and_only_a_or_relay_is_instrumented(self):
        calls = []
        snapshots = iter(
            [
                # The second snapshot may resolve a previously unknown symbol.
                b"ALLOC 0xaaa [size=10]: 0x1 (tunnel-relay) unresolved | "
                b"0x2 (libsystem_malloc.dylib) _malloc\n",
                b"ALLOC 0xaaa [size=10]: 0x1 (tunnel-relay) tunnel-frame | "
                b"0x2 (libsystem_malloc.dylib) _malloc\n"
                b"ALLOC 0xaaa [size=5]: 0x1 (tunnel-relay) aws_lc | "
                b"0x2 (libsystem_malloc.dylib) _malloc\n",
            ]
        )

        def fake_popen(command, **kwargs):
            calls.append(command)
            return ChildProcess(7000 + len(calls), next(snapshots))

        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "darwin"), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=fake_popen):
            profile = PROFILE.Profile("alloc-relay", Path(temp))
            self.assertEqual(profile.environment("a"), {})
            profile.start(stack())
            result = profile.finish(1)
        self.assertEqual(calls[0][0:2], ["/usr/bin/malloc_history", "101"])
        self.assertEqual(calls[1][0:2], ["/usr/bin/malloc_history", "101"])
        self.assertEqual(result["status"], "ok")
        allocation = result["targets"]["relay"]["allocation"]
        self.assertEqual((allocation["events"], allocation["bytes"]), (1, 5))
        self.assertEqual(allocation["categories"]["tunnel"]["count"], 0)
        self.assertEqual(allocation["categories"]["crypto"]["count"], 1)
        self.assertEqual(allocation["categories"]["crypto"]["bytes"], 5)
        self.assertNotIn("clients", json.dumps(result))

    def test_allocation_capture_rejects_empty_missing_or_reordered_history(self):
        start = b"ALLOC 0xaaa [size=10]: initial\n"
        tail = b"ALLOC 0xbbb [size=10]: final\n"
        for after in (b"", start, tail, tail + start):
            with self.subTest(after=after), tempfile.TemporaryDirectory() as temp, \
                 patch.object(PROFILE.sys, "platform", "darwin"), \
                 patch.object(PROFILE.subprocess, "Popen", side_effect=[
                     ChildProcess(7001, start), ChildProcess(7002, after)]):
                profile = PROFILE.Profile("alloc-relay", Path(temp))
                profile.start(stack())
                result = profile.finish(1)
                self.assertIn("allocation_incomplete", result["errors"])
                self.assertNotEqual(result["status"], "ok")
                self.assertNotIn("0xaaa", json.dumps(result))

    def test_dead_child_is_not_profiled_and_failure_diagnostics_are_static(self):
        item = stack()
        item.relay.process.returncode = 1
        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE.subprocess, "Popen") as popen:
            profile = PROFILE.Profile("cpu", Path(temp))
            profile.start(item)
            result = profile.finish(1)
        popen.assert_called_once()  # only exit A remains live
        self.assertIn("target_not_live", result["errors"])
        self.assertNotIn("1", json.dumps(result["targets"]))
        json.dumps(result, allow_nan=False)

    def test_linux_cpu_path_covers_all_owned_targets_and_caller(self):
        commands = []
        record_pids = []
        report = b"  100.00%       4  fixture [.] tokio_runtime\n"

        def fake_popen(command, **kwargs):
            commands.append((command, kwargs))
            if command[:2] == ["perf", "record"]:
                record_pids.append(command[command.index("-p") + 1])
                return ChildProcess(9000 + len(record_pids))
            return ChildProcess(9100 + len(commands), report)

        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE, "CPU_PATH_STAGGER", 0), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=fake_popen):
            profile = PROFILE.Profile("cpu-path", Path(temp))
            profile.start(full_stack())
            profile.start_caller(ChildProcess(707))
            result = profile.finish(12)
            profile.close()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(set(result["targets"]), set(PROFILE.CPU_PATH_ROLES))
        self.assertEqual(len(record_pids), len(PROFILE.CPU_PATH_ROLES))
        self.assertEqual(set(record_pids), {"101", "202", "303", "404", "505", "606", "707"})
        self.assertTrue(all(entry["stacks"]["cpu"]["samples"] == 4
                            for entry in result["targets"].values()))
        self.assertNotIn("707", json.dumps(result))
        self.assertNotIn("pid", json.dumps(result))
        json.dumps(result, allow_nan=False)

    def test_cpu_path_does_not_launch_if_any_target_is_dead(self):
        item = full_stack()
        item.redis.process.returncode = 1
        caller = ChildProcess(707)
        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE, "CPU_PATH_STAGGER", 0), \
                patch.object(PROFILE.subprocess, "Popen") as popen:
            profile = PROFILE.Profile("cpu-path", Path(temp))
            profile.start(item)
            profile.start_caller(caller)
            result = profile.finish(1)
        popen.assert_not_called()
        self.assertEqual(result["status"], "error")
        self.assertIn("target_not_live", result["errors"])
        self.assertNotIn("707", json.dumps(result))
        self.assertIsNone(caller.poll())

    def test_cpu_path_profiler_failure_is_partial_and_reaps(self):
        commands = []
        report = b"  100.00%       2  fixture [.] tokio_runtime\n"

        def fake_popen(command, **kwargs):
            commands.append(command)
            if command[:2] == ["perf", "record"] and command[command.index("-p") + 1] == "303":
                raise OSError("synthetic profiler failure")
            if command[:2] == ["perf", "record"]:
                return ChildProcess(9000 + len(commands))
            return ChildProcess(9100 + len(commands), report)

        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE, "CPU_PATH_STAGGER", 0), \
                patch.object(PROFILE.subprocess, "Popen", side_effect=fake_popen):
            profile = PROFILE.Profile("cpu-path", Path(temp))
            profile.start(full_stack())
            profile.start_caller(ChildProcess(707))
            result = profile.finish(1)
            profile.close()
        self.assertEqual(result["status"], "partial")
        self.assertIn("profiler_start_failed", result["errors"])
        self.assertEqual(set(result["targets"]), set(PROFILE.CPU_PATH_ROLES))
        self.assertEqual(result["targets"]["b"]["stacks"]["cpu"]["samples"], 0)
        self.assertTrue(all(process.returncode == 0 for process, _kind, _path in profile._profiler_processes.values()))

    def test_cpu_path_close_cancels_delayed_capture_and_removes_scratch(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(PROFILE.sys, "platform", "linux"), \
                patch.object(PROFILE, "CPU_PATH_STAGGER", 0.5), \
                patch.object(PROFILE.subprocess, "Popen") as popen:
            root = Path(temp) / "work"
            profile = PROFILE.Profile("cpu-path", root)
            profile.start(full_stack())
            caller = ChildProcess(707)
            profile.start_caller(caller)
            profile.close()
        popen.assert_not_called()
        self.assertFalse(root.exists())
        self.assertIsNone(caller.poll())


if __name__ == "__main__":
    unittest.main()
