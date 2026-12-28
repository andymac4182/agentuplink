"""Failure modes of the redis-rs crosswalk and the local results reader."""
from contextlib import redirect_stderr, redirect_stdout
import csv
from io import StringIO
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import audit
from inventory import Case, STREAM_PIN


class Decisions(unittest.TestCase):
    case = Case("redis/src/parser.rs", 12, "test", "integer")
    row = "12 | wire::check | - wire::guard | The second client rejects this type."

    def parse(self, text):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "review.cases"
            path.write_text(f"[{self.case.path}]\n{text}\n")
            return audit.mapping([self.case], path.parent)

    def test_source_must_be_known_and_unique(self):
        with self.assertRaisesRegex(ValueError, "unknown or ambiguous"):
            self.parse(self.row.replace("12", "13"))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.parse(self.row + "\n" + self.row.replace("12", "integer"))

    def test_seeds_require_their_own_check_even_if_excluded(self):
        seed = Case("afl/parser/in/big-number", 1, "seed", "big-number")
        with TemporaryDirectory() as directory:
            path = Path(directory) / "seed.cases"
            for other in ("wire::seeds::array", "- wire::refuses_resp3", "-"):
                path.write_text("[afl/parser/in]\nbig-number | - wire::seeds::big_number | "
                                + other + " | No arbitrary precision number.\n")
                with self.assertRaisesRegex(ValueError, "missing exact seed"):
                    audit.mapping([seed], path.parent)

    def test_newer_pin_can_extend_but_cannot_replace_decisions(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            addition = root / STREAM_PIN[:8] / "check.cases"
            addition.parent.mkdir()
            addition.write_text(f"[{self.case.path}]\n{self.row}\n")
            self.assertFalse(audit.mapping([self.case], root))
            newer = Case(self.case.path, 12, "test", "integer", revision=STREAM_PIN)
            self.assertIn(STREAM_PIN, newer.url)
            self.assertEqual(audit.mapping([newer], root)[newer][3], "50ff1eb9/check.cases:2")
            (root / "both.cases").write_text(addition.read_text())
            with self.assertRaisesRegex(ValueError, "duplicate"):
                audit.mapping([newer], root)

    def test_missing_decision(self):
        with redirect_stderr(StringIO()), self.assertRaisesRegex(ValueError, "1 missing"):
            audit.audit([self.case], self.parse(""), False)

    def test_invalid_targets(self):
        for name in ("=", "probe/unknown", "a::", "wire::x wire::x", "x -", "crate/check | ="):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.parse(self.row.replace("wire::check | - wire::guard", name if "|" in name else name + " | ="))

    def test_exclusion_with_guard_does_not_count(self):
        rows = self.parse(self.row)
        for run, status in [(False, "adaptation_mapped"), (True, "local_checks_passed")]:
            with redirect_stdout(StringIO()) as result:
                audit.write([self.case], rows, run)
            item, = csv.DictReader(result.getvalue().splitlines(), delimiter="\t")
            self.assertEqual(item["upstream_execution"], "not_run")
            self.assertEqual(item["transport"], status)
            self.assertEqual(item["twin_check_result"], "passed" if run else "not_run")
            self.assertEqual(item["twin"], "excluded")
            self.assertEqual(item["twin_checks"], "wire::guard")
            self.assertEqual(item["decision"], "review.cases:2")
            self.assertEqual(item["source"], self.case.url)

    def test_local_extensions_are_required_but_never_credited(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {both} | = | Check the client boundary.")
        with self.assertRaisesRegex(ValueError, "local-only checks linked"):
            audit.audit([self.case], rows, False, {"wire::check"})
        with patch.object(audit, "execute", return_value=({"wire::check"}, audit.PROBE_NAMES)):
            with self.assertRaisesRegex(ValueError, "missing transport local checks"):
                audit.audit([self.case], rows, True, {"commands::server_time"})
            with self.assertRaisesRegex(ValueError, "local-only checks linked"):
                audit.audit([self.case], rows, True, {"wire::check"})

    def test_each_link_and_each_local_check_is_required(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {both} | - wire::guard {both} | Check the client boundary.")
        actual = [({"wire::check"}, audit.PROBE_NAMES), (set(), audit.PROBE_NAMES)]
        with patch.object(audit, "execute", side_effect=actual), redirect_stderr(StringIO()):
            with self.assertRaisesRegex(ValueError, "missing twin checks"):
                audit.audit([self.case], rows, True)
        with patch.object(audit, "execute", return_value=({"wire::check", "extra"}, audit.PROBE_NAMES)):
            with self.assertRaisesRegex(ValueError, "unmapped transport checks"):
                audit.audit([self.case], rows, True)

    def test_supervisor_and_login_guards_never_earn_source_credit(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        for guard in (*audit.CONTRACT_GUARDS, "crate/" + audit.TLS_GUARD,
                      "server::disposable::child_identity_is_unambiguous",
                      "crate/disposable::forced_owner_exit_cleans_up_redis",
                      "crate/tls_disposable::forced_owner_exit_cleans_up_redis"):
            rows = self.parse(f"12 | {guard} {both} | {both} | Synthetic fixture guard.")
            with self.subTest(guard=guard), self.assertRaisesRegex(ValueError, "fixture checks linked"):
                audit.audit([self.case], rows, False)


class AuditProcess(unittest.TestCase):
    def test_only_success_returns_output(self):
        for code in (0, 17):
            args = [sys.executable, "-I", "-c", f"print('captured'); raise SystemExit({code})"]
            with redirect_stderr(StringIO()) as log:
                if code == 0:
                    self.assertEqual(audit.checked_command(args), "captured\n")
                else:
                    with self.assertRaises(subprocess.CalledProcessError) as error:
                        audit.checked_command(args)
                    self.assertEqual(error.exception.returncode, code)
            self.assertEqual(log.getvalue(), "captured\n")

    @unittest.skipUnless(os.name == "posix", "requires process groups and a FIFO")
    def test_timeout_interruption_and_dead_leader_close_descendant(self):
        # The grandchild inherits the writer. EOF proves it has gone away,
        # even if the group leader was killed before the audit could reap it.
        program = """
import os, signal, subprocess, sys
with open(sys.argv[1], "wb", buffering=0) as writer:
    helper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(5)"],
                              stdout=writer)
    writer.write(b"!")
if sys.argv[2] == "killed":
    os.kill(os.getpid(), signal.SIGKILL)
helper.wait()
"""
        for mode in ("timeout", "interrupted", "killed"):
            with self.subTest(mode=mode), TemporaryDirectory() as tmp:
                fifo = Path(tmp) / "ready"
                os.mkfifo(fifo)
                reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
                with os.fdopen(reader, "rb", buffering=0) as ready:
                    args = [sys.executable, "-I", "-c", program, str(fifo), mode]
                    if mode == "timeout":
                        with self.assertRaises(subprocess.TimeoutExpired):
                            audit.checked_command(args, timeout=0.5)
                    elif mode == "interrupted":
                        wait = subprocess.Popen.wait
                        first_wait = True

                        def interrupt_once(child, timeout):
                            nonlocal first_wait
                            if first_wait:
                                first_wait = False
                                self.assertTrue(select.select([ready], [], [], 1)[0])
                                audit.interrupted(signal.SIGTERM, None)
                            return wait(child, timeout=timeout)

                        with patch.object(subprocess.Popen, "wait", interrupt_once):
                            with self.assertRaises(SystemExit) as error:
                                audit.checked_command(args, timeout=2)
                        self.assertEqual(error.exception.code, 128 + signal.SIGTERM)
                    else:
                        with self.assertRaises(subprocess.CalledProcessError) as error:
                            audit.checked_command(args, timeout=2)
                        self.assertEqual(error.exception.returncode, -signal.SIGKILL)
                    self.assertEqual(ready.read(1), b"!")
                    self.assertTrue(select.select([ready], [], [], 1)[0])
                    self.assertEqual(ready.read(1), b"")


class CaseIsolation(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        env = patch.dict(os.environ, CARGO_TARGET_DIR=folder.name, TMPDIR=folder.name)
        env.start()
        self.addCleanup(env.stop)
        self.log = StringIO()

    @staticmethod
    def ok(name):
        return (f"test {name} ... ok\n"
                "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 1 filtered out;\n")

    def test_one_invocation_and_result_for_each_selected_name(self):
        path = str(self.root / "shared-current")
        artifact = json.dumps({"reason": "compiler-artifact", "profile": {"test": True},
                               "target": {"name": "shared"}, "executable": path})
        for mode, flags, names in [("offline", [], ["a"]), ("live", ["--ignored"], ["b"]),
                                   ("full", ["--include-ignored"], ["a", "b"])]:
            outputs = [artifact, "a: test\nb: test\n", "b: test\n", *map(self.ok, names)]
            with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=outputs) as run:
                result = audit.suite(["--test", "shared"], {"shared"}, mode=mode)
            self.assertEqual(result, {"shared": set(names)})
            commands = [c.args[0] for c in run.call_args_list]
            self.assertEqual(commands[0], ["cargo", "test", "--locked", "--offline", "-j", "1",
                                           "--test", "shared", "--no-run", "--message-format=json"])
            self.assertEqual(commands[3:], [[path, "--test-threads=1", "--format=pretty",
                                             *flags, "--exact", name] for name in names])

    def test_wrong_mode_or_malformed_inventory_never_reaches_a_case(self):
        for all_tests, ignored in [("a: test\n", "a: test\n"), ("", ""), ("b: test\n", ""),
                                   ("a: test\na: test\n", ""), ("a: test\nb: test\n", ""),
                                   ("a: test\n", "b: test\n"), ("a: bench\n", "")]:
            with patch.object(audit, "binaries", return_value={"shared": "executable"}), \
                    patch.object(audit, "checked_command", side_effect=[all_tests, ignored]), \
                    patch.object(audit, "run_cases") as run, self.assertRaises(ValueError):
                audit.suite([], {"shared"}, mode="offline", selected={"shared": {"a"}})
            run.assert_not_called()

    def test_misclassified_fixture_stops_before_the_first_case(self):
        for binary, module in audit.FIXTURE_MODULES.items():
            names = {f"{module}::{name}" for name in audit.FIXTURE}
            live = {f"{module}::{name}" for name in audit.LIVE_FIXTURE}
            for wrong in (live - {min(live)}, live | {min(names - live)}):
                with patch.object(audit, "binaries", return_value={binary: "executable"}), \
                        patch.object(audit, "listed", side_effect=[names, wrong]), \
                        patch.object(audit, "run_cases") as run, self.assertRaisesRegex(ValueError, "fixture"):
                    audit.suite([], {binary}, mode="full")
                run.assert_not_called()

    def test_doctest_names_and_listing_totals(self):
        name = "crates/redis-twin/src/lib.rs - (line 11)"
        listing = name + ": test\n\n1 test, 0 benchmarks\n"
        with patch.object(audit, "checked_command", return_value=listing):
            self.assertEqual(audit.listed(["docs"]), {name})
        self.assertEqual(audit.passed(self.ok(name), exact=name), {name})
        with patch.object(audit, "checked_command", return_value=listing.replace("1 test,", "2 tests,")):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                audit.listed(["docs"])

    def test_bad_result_failure_or_timeout_stops_before_the_next_case(self):
        for result in ["", self.ok("other"), self.ok("a") + self.ok("b"),
                       self.ok("a").replace("0 ignored", "1 ignored"),
                       subprocess.CalledProcessError(17, ["a"]), subprocess.TimeoutExpired(["a"], 1)]:
            expected = type(result) if isinstance(result, Exception) else ValueError
            with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=[result]) as run, \
                    self.assertRaises(expected):
                audit.run_cases(["binary"], {"a", "b"})
            self.assertEqual(run.call_count, 1)

    def test_residue_stops_on_success_failure_timeout_and_before_entry(self):
        leftover = self.root / "redis-contract-123.moved"
        for result in [self.ok("a"), subprocess.CalledProcessError(17, ["a"]),
                       subprocess.TimeoutExpired(["a"], 1)]:
            def leave_residue(*args, **kwargs):
                leftover.mkdir()
                if isinstance(result, Exception):
                    raise result
                return result

            with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=leave_residue) as run:
                with self.assertRaisesRegex(ValueError, "fixture residue"):
                    audit.run_cases(["binary"], {"a", "b"})
                with self.assertRaisesRegex(ValueError, "fixture residue"):
                    audit.run_cases(["binary"], {"b"})
                self.assertEqual(run.call_count, 1)
            leftover.rmdir()


class Results(unittest.TestCase):
    def test_fixture_roster_and_full_run_are_required_per_binary(self):
        def fixture(module):
            return {f"{module}::{name}" for name in audit.FIXTURE}

        contract = fixture("server::disposable") | audit.CONTRACT_GUARDS | {"wire::check"}
        real = fixture("disposable") | {audit.TLS_GUARD}
        tls = fixture("tls_disposable") | {"certificate_user_and_fallback"}

        def outputs(upstream, plain, certificate):
            return [{"upstream": upstream}, {"real": plain, "upstream_tls": certificate}]

        for transport in (False, True):
            with patch.object(audit, "probes", return_value=set()), redirect_stderr(StringIO()), \
                    patch.object(audit, "cargo", return_value=""), \
                    patch.object(audit, "suite", side_effect=outputs(contract, real, tls)) as suite:
                self.assertEqual(audit.execute(transport), (
                    {"wire::check"}, {"crate/certificate_user_and_fallback"} if transport else set()
                ))
                self.assertEqual(len(suite.call_args_list), 2 if transport else 1)
                for call in suite.call_args_list:
                    self.assertEqual(call.kwargs, {"mode": "full"})

        for upstream, plain, certificate in [
            (contract - audit.CONTRACT_GUARDS, real, tls),
            (contract - fixture("server::disposable"), real, tls),
            (contract | {"server::disposable::extra"}, real, tls),
            (contract, set(), tls),
            (contract, real, set()),
            (contract, real - {audit.TLS_GUARD}, tls),
            (contract, real - {audit.TLS_GUARD}, tls | {audit.TLS_GUARD}),
            (contract, real - {"disposable::stalled_close_defers_reaping"}, tls),
            (contract - {"server::disposable::simulated_owner_exits_on_parent_eof"}, real, tls),
        ]:
            with patch.object(audit, "probes", return_value=set()), redirect_stderr(StringIO()), \
                    patch.object(audit, "cargo", return_value=""), \
                    patch.object(audit, "suite", side_effect=outputs(upstream, plain, certificate)):
                with self.assertRaises(ValueError):
                    audit.execute(True)

    def test_incomplete_or_ambiguous_test_run(self):
        test = "test wire::check ... ok\n"
        summary = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;\n"
        ok = test + summary
        self.assertEqual(audit.passed(ok), {"wire::check"})
        for log in (test, summary, ok + ok, ok + summary.replace("0 ignored", "1 ignored"),
                    ok.replace("0 filtered", "1 filtered"), ok.replace("1 passed", "2 passed")):
            with self.subTest(log=log), self.assertRaises(ValueError):
                audit.passed(log)

    def test_probe_parameter_cannot_be_missing_repeated_or_failed(self):
        self.assertEqual(len(audit.PROBE_ROWS), 78)
        header = "case,parameter,virtual_ms,result\n"
        rows = [f"{name},{arg},0,pass\n" for name, arg in sorted(audit.PROBE_ROWS)]
        good = header + "".join(rows)
        self.assertEqual(audit.probes(good), audit.PROBE_NAMES)
        for log in (good.replace("pass", "fail", 1), good.replace(rows[0], rows[1]), good + rows[0],
                    good.replace(rows[0], "")):
            with self.assertRaises(ValueError):
                audit.probes(log)


if __name__ == "__main__":
    unittest.main()
