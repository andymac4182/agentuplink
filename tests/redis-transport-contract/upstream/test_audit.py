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
import trial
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
            self.assertEqual(item["oracle_check_result"], "passed" if run else "not_run")
            self.assertEqual(item["oracle"], "excluded")
            self.assertEqual(item["oracle_checks"], "wire::guard")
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
            with self.assertRaisesRegex(ValueError, "missing oracle checks"):
                audit.audit([self.case], rows, True)
        with patch.object(audit, "execute", return_value=({"wire::check", "extra"}, audit.PROBE_NAMES)):
            with self.assertRaisesRegex(ValueError, "unmapped transport checks"):
                audit.audit([self.case], rows, True)

    def test_transport_debugger_is_required_only_locally_and_never_linked(self):
        (debugger,) = audit.TRANSPORT_LOCAL
        self.assertIn(debugger, trial.TRANSPORT_LIVE)
        probes = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {probes} | = | Both clients verify the same reply.")
        options = {"transport_local": audit.TRANSPORT_LOCAL}
        checks = ({"wire::check"}, audit.PROBE_NAMES)
        with patch.object(audit, "execute", return_value=checks):
            with self.assertRaisesRegex(ValueError, "missing transport local checks"):
                audit.audit([self.case], rows, True, **options)
        transport = ({"wire::check", debugger}, audit.PROBE_NAMES)
        with patch.object(audit, "execute", side_effect=[transport, checks]):
            with redirect_stderr(StringIO()) as summary:
                audit.audit([self.case], rows, True, **options)
        self.assertIn("transport: 2 local tests passed (1 local-only)", summary.getvalue())
        self.assertIn("oracle: 1 local tests passed (0 local-only)", summary.getvalue())
        for left, right in ((debugger, "wire::check"), ("wire::check", debugger)):
            linked = self.parse(f"12 | {left} {probes} | {right} {probes} | Invalid attribution.")
            with self.assertRaisesRegex(ValueError, "local-only checks linked"):
                audit.audit([self.case], linked, False, **options)

    def test_transport_only_never_runs_or_credits_the_oracle_mapping(self):
        both = " ".join(sorted(audit.PROBE_NAMES))
        rows = self.parse(f"12 | wire::check {both} | wire::legacy {both} | Client choices.")
        with patch.object(audit, "execute", return_value=({"wire::check"}, audit.PROBE_NAMES)) as execute:
            with redirect_stderr(StringIO()) as summary:
                audit.audit([self.case], rows, True, transport_only=True)
        execute.assert_called_once_with(True)
        self.assertIn("transport_checks_passed=1", summary.getvalue())
        with redirect_stdout(StringIO()) as result:
            audit.write([self.case], rows, True, transport_only=True)
        item, = csv.DictReader(result.getvalue().splitlines(), delimiter="\t")
        self.assertEqual(item["transport_check_result"], "passed")
        self.assertEqual(item["oracle"], "adaptation_mapped")
        self.assertEqual(item["oracle_check_result"], "not_run")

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
    def test_each_command_outcome_closes_descendants(self):
        # The grandchild inherits the writer. EOF proves it has gone away,
        # even if the tested command exits before its descendants.
        program = """
import os, signal, subprocess, sys
with open(sys.argv[1], "wb", buffering=0) as writer:
    helper = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(5)"],
                              stdout=writer)
    writer.write(b"!")
if sys.argv[2] == "killed":
    os.kill(os.getpid(), signal.SIGKILL)
if sys.argv[2] == "success":
    raise SystemExit(0)
helper.wait()
"""
        for mode in ("timeout", "interrupted", "killed", "success", "runner_lost"):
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
                        def interrupt_before_status(control, invocation, timeout):
                            self.assertTrue(select.select([ready], [], [], 1)[0])
                            audit.interrupted(signal.SIGTERM, None)

                        with patch.object(audit, "read_command_status", interrupt_before_status):
                            with self.assertRaises(SystemExit) as error:
                                audit.checked_command(args, timeout=2)
                        self.assertEqual(error.exception.code, 128 + signal.SIGTERM)
                    elif mode == "killed":
                        with self.assertRaises(subprocess.CalledProcessError) as error:
                            audit.checked_command(args, timeout=2)
                        self.assertEqual(error.exception.returncode, -signal.SIGKILL)
                    elif mode == "success":
                        self.assertEqual(audit.checked_command(args, timeout=2), "")
                    else:
                        launch = ("import sys; sys.path.insert(0, sys.argv[1]); "
                                  "import audit; audit.checked_command(sys.argv[2:], timeout=5)")
                        with subprocess.Popen(
                            [sys.executable, "-I", "-B", "-c", launch, str(audit.HERE), *args]
                        ) as runner:
                            try:
                                self.assertTrue(select.select([ready], [], [], 2)[0])
                            finally:
                                runner.kill()
                                runner.wait(timeout=2)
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

    def artifact(self, name="upstream", features=("upstream",), *, manifest_path=None,
                 kind=("test",), defaults=False):
        path = self.root / (name + "-current")
        path.write_text("synthetic")
        path.chmod(0o700)
        reported = set(features) | ({"default", "io"} if defaults else set())
        return {"reason": "compiler-artifact", "profile": {"test": True},
                "manifest_path": str(manifest_path or audit.MANIFEST), "features": sorted(reported),
                "target": {"name": name, "kind": list(kind)}, "executable": str(path)}

    def test_oracle_binaries_require_the_contract_manifest_and_default_features(self):
        options = ["--manifest-path", str(audit.MANIFEST), "--test", "oracle"]
        artifact = self.artifact("oracle", (), manifest_path=audit.MANIFEST, defaults=True)
        with redirect_stderr(self.log), patch.object(audit, "cargo", return_value=json.dumps(artifact)) as run:
            program, = audit.binaries(options, {"oracle"}).values()
        self.assertEqual(program.features, frozenset())
        run.assert_called_once_with("test", *options, "--no-run", "--message-format=json")

        other_manifest = str(self.root / "other" / "Cargo.toml")
        for invalid in [["-p", "redis-contract-probe", "--test", "oracle"],
                        ["--manifest-path", other_manifest, "--test", "oracle"],
                        [*options, "--features", "transport"], [*options, "--all-features"]]:
            with self.subTest(options=invalid), patch.object(audit, "cargo") as run, \
                    self.assertRaisesRegex(ValueError, "contract manifest|default feature"):
                audit.binaries(invalid, {"oracle"})
            run.assert_not_called()

        for changed in [dict(artifact, manifest_path=other_manifest),
                        dict(artifact, features=["transport"]),
                        dict(artifact, target={"name": "oracle", "kind": ["lib"]})]:
            with self.subTest(artifact=changed), redirect_stderr(self.log), \
                    patch.object(audit, "cargo", return_value=json.dumps(changed)), \
                    self.assertRaises(ValueError):
                audit.binaries(options, {"oracle"})

    def test_one_invocation_and_result_for_each_selected_name(self):
        entry = self.artifact("shared", ())
        path = entry["executable"]
        artifact = json.dumps(entry)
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
            with patch.object(audit, "binaries", return_value={"shared": ["executable"]}), \
                    patch.object(audit, "checked_command", side_effect=[all_tests, ignored]), \
                    patch.object(audit, "run_cases") as run, self.assertRaises(ValueError):
                audit.suite([], {"shared"}, mode="offline", selected={"shared": {"a"}})
            run.assert_not_called()

    def test_strict_ignored_roster_fails_before_dispatch(self):
        with patch.object(audit, "binaries", return_value={"shared": ["executable"]}), \
                patch.object(audit, "listed", side_effect=[{"a", "b", "new_ignored_case"},
                                                             {"b", "new_ignored_case"}]), \
                patch.object(audit, "run_cases") as run, \
                self.assertRaisesRegex(ValueError, "unreviewed ignored"):
            audit.suite([], {"shared"}, mode="live", selected={"shared": {"b"}},
                        strict_ignored={"shared": {"b"}})
        run.assert_not_called()

    def test_misclassified_fixture_stops_before_the_first_case(self):
        for binary, module in audit.FIXTURE_MODULES.items():
            names = {f"{module}::{name}" for name in audit.FIXTURE}
            live = {f"{module}::{name}" for name in audit.LIVE_FIXTURE}
            for wrong in (live - {min(live)}, live | {min(names - live)}):
                with patch.object(audit, "binaries", return_value={binary: ["executable"]}), \
                        patch.object(audit, "listed", side_effect=[names, wrong]), \
                        patch.object(audit, "run_cases") as run, self.assertRaisesRegex(ValueError, "fixture"):
                    audit.suite([], {binary}, mode="full")
                run.assert_not_called()

    @staticmethod
    def contract_listing(transport):
        # Both binaries can answer every name in the short oracle live trial.
        live = trial.CONTRACT_LIVE | trial.fixture("server::disposable", audit.LIVE_FIXTURE)
        if transport:
            live |= trial.TRANSPORT_LIVE
        other = trial.SCRIPTED_TRANSPORT if transport else {"runtime::excluded_verbs"}
        return ["".join(f"{name}: test\n" for name in sorted(items))
                for items in (live | trial.SCRIPTED | other, live)]

    def test_shared_live_names_require_the_requested_client(self):
        oracle = self.artifact(defaults=True)
        transport = self.artifact(features=("transport", "upstream"), defaults=True)
        answers = []
        for entry, client in ((oracle, False), (transport, True)):
            names = trial.CONTRACT_LIVE | (trial.TRANSPORT_LIVE if client else set())
            answers.extend([json.dumps(entry), *self.contract_listing(client), *map(self.ok, sorted(names))])
        with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=answers) as run:
            trial.contracts("live")
        cases = [call.args[0][-1] for call in run.call_args_list if "--exact" in call.args[0]]
        shared_count = len(trial.CONTRACT_LIVE)
        self.assertEqual(len(cases), 2 * shared_count + len(trial.TRANSPORT_LIVE))
        self.assertEqual(set(cases[:shared_count]), trial.CONTRACT_LIVE)
        self.assertEqual(set(cases[shared_count:]), trial.CONTRACT_LIVE | trial.TRANSPORT_LIVE)
        self.assertFalse(set(cases[:shared_count]) & trial.TRANSPORT_LIVE)

        # Even a complete set of matching live names cannot establish identity.
        for entry, listing, reason in [
            (transport, self.contract_listing(True), "Cargo features"),
            (oracle, self.contract_listing(True), "wrong client listing"),
        ]:
            outputs = [json.dumps(entry), *listing]
            with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=outputs) as run, \
                    self.assertRaisesRegex(ValueError, reason):
                trial.contracts("live")
            self.assertFalse(any("--exact" in call.args[0] for call in run.call_args_list))

    def test_contract_rejects_incomplete_or_unrelated_artifacts(self):
        entry = self.artifact(defaults=True)
        wrong = [
            {k: v for k, v in entry.items() if k != "features"},
            dict(entry, features=["upstream", "upstream"]),
            dict(entry, features=["upstream", "upstream-seeds"]),
            dict(entry, manifest_path=str(self.root / "Cargo.toml")),
            dict(entry, target={"name": "upstream", "kind": ["bin"]}),
        ]
        for item in wrong:
            with patch.object(audit, "cargo", return_value=json.dumps(item)), \
                    patch.object(audit, "listed") as listing, self.assertRaises(ValueError):
                trial.contracts("live")
            listing.assert_not_called()

    @unittest.skipUnless(os.name == "posix", "Unix private target")
    def test_executable_cannot_be_a_link_or_alias_another_target(self):
        entry = self.artifact("real", ())
        other = self.root / "alias"
        other.symlink_to(entry["executable"])
        alias = dict(entry, executable=str(other), target={"name": "upstream_tls", "kind": ["test"]})
        with patch.object(audit, "cargo", return_value=json.dumps(alias)), \
                self.assertRaisesRegex(ValueError, "regular executable"):
            audit.binaries([], {"upstream_tls"})
        other.unlink()
        other.hardlink_to(entry["executable"])
        output = "\n".join(map(json.dumps, (entry, alias)))
        with patch.object(audit, "cargo", return_value=output), \
                self.assertRaisesRegex(ValueError, "duplicate test executable"):
            audit.binaries([], {"real", "upstream_tls"})

    def test_seed_feature_and_registration_must_agree(self):
        marker = {"setup::urls"}
        seeds = {f"wire::seeds::case_{i}" for i in range(24)}
        entry = self.artifact(features=("upstream-seeds", "transport", "upstream"))
        options = ["--features", "transport", "--features", "upstream-seeds", "--test", "upstream"]
        with patch.object(audit, "cargo", return_value=json.dumps(entry)):
            features = audit.binaries(options, {"upstream"})["upstream"].features
        audit.check_client(marker | seeds, set(), features)
        for names, ignored, enabled in [
            (marker, set(), features),
            (marker | seeds, {min(seeds)}, features),
            (marker | seeds, set(), features - {"upstream-seeds"}),
            (marker | seeds, marker, features),
            (marker | seeds | {"runtime::excluded_verbs"}, set(), features),
        ]:
            with self.assertRaises(ValueError):
                audit.check_client(names, ignored, enabled)

    def test_replacing_oracle_after_listing_prevents_first_live_case(self):
        entry = self.artifact(defaults=True)
        path = Path(entry["executable"])
        listed = audit.listed

        def swap_after_listing(*args):
            result = listed(*args)
            if "--ignored" in args:
                previous = path.stat()
                other = self.root / "transport"
                other.write_text("transport")
                other.chmod(0o700)
                os.utime(other, ns=(previous.st_atime_ns, previous.st_mtime_ns))
                self.assertEqual(other.stat().st_size, previous.st_size)
                other.replace(path)
            return result

        outputs = [json.dumps(entry), *self.contract_listing(False)]
        with redirect_stderr(self.log), patch.object(audit, "listed", side_effect=swap_after_listing), \
                patch.object(audit, "checked_command", side_effect=outputs) as run, \
                self.assertRaisesRegex(ValueError, "executable changed"):
            trial.contracts("live")
        self.assertEqual(run.call_count, 3)

    def test_in_place_change_invalidates_listing_or_passing_result(self):
        for phase in (1, 2, 3):
            entry = self.artifact(defaults=True)
            outputs = [json.dumps(entry), *self.contract_listing(False), self.ok(min(trial.CONTRACT_LIVE))]
            responses = enumerate(outputs)

            def change_while_running(command, **kwargs):
                index, output = next(responses)
                if index == phase:
                    Path(entry["executable"]).write_text("changed in place")
                return output

            with self.subTest(phase=phase), redirect_stderr(self.log), \
                    patch.object(audit, "checked_command", side_effect=change_while_running) as run, \
                    self.assertRaisesRegex(ValueError, "executable changed"):
                trial.contracts("live")
            self.assertEqual(run.call_count, phase + 1)

    def test_offline_plan_includes_each_transport_binary_with_scripted_checks(self):
        # The separate acceptance binary consists entirely of live Redis tests.
        test_dir = Path(__file__).resolve().parents[3] / "crates/redis-transport/tests"
        expected = {p.stem for p in test_dir.glob("*.rs")} - {"mesh_redis_acceptance"}
        self.assertTrue({"monitor", "owner", "wave_3c_regressions"} <= expected)
        with patch.object(audit, "suite") as suite:
            trial.transport_offline_suites()
        options, targets = suite.call_args.args
        self.assertEqual(suite.call_args.kwargs["mode"], "offline")
        self.assertEqual(set(suite.call_args.kwargs["selected"]), targets)
        self.assertEqual(targets, expected | {"redis_transport"})
        self.assertIn("--lib", options)
        self.assertEqual({options[i + 1] for i, flag in enumerate(options) if flag == "--test"}, expected)
        self.assertTrue({"monitor", "owner", "wave_3c_regressions"}.isdisjoint(audit.TRANSPORT))

    def test_offline_plan_rejects_a_live_increment_that_lost_its_ignore(self):
        live = "issue_390_cancelled_incr_does_not_change_real_redis"
        with patch.object(audit, "suite") as selection:
            trial.transport_offline_suites()
        real = selection.call_args.kwargs["selected"]["real"]
        names = trial.fixture("disposable", audit.FIXTURE) | {audit.TLS_GUARD, live}
        ignored = trial.fixture("disposable", audit.LIVE_FIXTURE)
        with patch.object(audit, "binaries", return_value={"real": object()}), \
                patch.object(audit, "listed", side_effect=[names, ignored]), \
                patch.object(audit, "run_cases") as run, \
                self.assertRaisesRegex(ValueError, "unreviewed offline"):
            audit.suite([], {"real"}, mode="offline", selected={"real": real})
        run.assert_not_called()

    def test_offline_oracle_contract_uses_the_disposable_roster(self):
        with patch.object(trial, "transport_offline_suites"), patch.object(trial, "contracts"), \
                patch.object(trial, "oracle_doctests"), patch.object(trial, "repeat_offline"), \
                patch.object(audit, "suite") as suite:
            trial.offline()
        self.assertEqual(suite.call_args_list[0].args,
                         (["--manifest-path", str(audit.MANIFEST), "--lib"], {"redis_contract_probe"}))
        oracle_call = suite.call_args_list[1]
        self.assertEqual(oracle_call.kwargs["selected"]["oracle"],
                         trial.fixture("disposable", audit.OFFLINE_FIXTURE)
                         | {"coalesced_tail_is_processed_without_a_follow_up_read"})
        self.assertEqual(oracle_call.args,
                         (["--manifest-path", str(audit.MANIFEST), "--test", "oracle"], {"oracle"}))
        self.assertEqual(oracle_call.kwargs["strict_ignored"], {"oracle": trial.ORACLE_LIVE})

    def test_live_oracle_selector_uses_contract_manifest_and_exact_ignored_names(self):
        with patch.object(trial, "contracts"), patch.object(trial, "transport_live_suites"), \
                patch.object(audit, "suite") as suite:
            trial.live()
        options, targets = suite.call_args.args
        self.assertEqual(options, ["--manifest-path", str(audit.MANIFEST), "--test", "oracle"])
        self.assertEqual(targets, {"oracle"})
        self.assertEqual(suite.call_args.kwargs["selected"], {"oracle": trial.ORACLE_LIVE})
        self.assertEqual(suite.call_args.kwargs["strict_ignored"], {"oracle": trial.ORACLE_LIVE})

    def test_repeat_live_oracle_selector_uses_contract_manifest_and_exact_ignored_names(self):
        with patch.object(audit, "suite") as suite:
            trial.repeat_live()
        oracle_calls = [call for call in suite.call_args_list
                        if call.args[0] == ["--manifest-path", str(audit.MANIFEST), "--test", "oracle"]]
        self.assertEqual(len(oracle_calls), 3)
        expected = trial.fixture("disposable", audit.LIVE_FIXTURE)
        for call in oracle_calls:
            self.assertEqual(call.args[0], ["--manifest-path", str(audit.MANIFEST), "--test", "oracle"])
            self.assertEqual(call.kwargs["selected"], {"oracle": expected})
            self.assertEqual(call.kwargs["strict_ignored"], {"oracle": trial.ORACLE_LIVE})

    def test_current_live_plan_selects_transport_connection_modes(self):
        with patch.object(audit, "suite") as suite:
            trial.live_transport()
        contract, supervised, cluster = suite.call_args_list
        self.assertEqual(len(contract.kwargs["selected"]["upstream"]), 13)
        self.assertIn("transport", contract.args[0])
        self.assertEqual(contract.kwargs["mode"], "live")
        self.assertEqual(set(supervised.args[1]), {"real", "upstream_tls"})
        cases = supervised.kwargs["selected"]
        self.assertIn("exclusive_resp2_subscriptions_deliver_binary_messages", cases["real"])
        self.assertIn("exclusive_resp2_monitor_observes_commands_on_a_separate_socket", cases["real"])
        self.assertIn("terminal_resp2_commands_acknowledge_and_retire_verified_sockets", cases["real"])
        self.assertIn("exclusive_resp2_reply_modes_preserve_reply_alignment", cases["real"])
        self.assertIn("exclusive_resp2_replication_reads_fixed_and_diskless_snapshots", cases["real"])
        self.assertIn("exclusive_resp2_tracking_redirects_key_and_flush_invalidations", cases["real"])
        self.assertIn("exclusive_resp2_tracking_default_mode_invalidates_reads_on_owned_redis", cases["real"])
        self.assertIn("exclusive_resp2_tracking_optout_caching_no_skips_only_one_owned_read", cases["real"])
        self.assertIn("exclusive_resp2_tracking_broadcast_prefix_filters_binary_keys_on_owned_redis", cases["real"])
        self.assertIn("exclusive_resp2_tracking_noloop_suppresses_own_writes_on_owned_redis", cases["real"])
        self.assertIn("exclusive_resp2_tracking_off_acknowledges_on_the_owned_socket", cases["real"])
        self.assertIn("exclusive_resp2_client_eviction_and_touch_modes_toggle_on_owned_redis",
                      cases["real"])
        self.assertIn("exclusive_resp2_subscriptions_mix_families_and_unsubscribe_all", cases["real"])
        self.assertIn("every_command_of_this_redis_has_a_place", cases["real"])
        self.assertIn("exclusive_resp2_valkey_client_modes_are_socket_scoped", cases["real"])
        self.assertIn("issue_390_cancelled_incr_does_not_change_real_redis", cases["real"])
        self.assertEqual(sum(map(len, cases.values())), 24)
        self.assertEqual(cluster.kwargs["selected"], {
            "cluster_modes": {"asking_readonly_and_readwrite_work_on_an_owned_cluster_node"},
        })

    def test_offline_repeats_check_the_new_artifact_before_dispatch(self):
        # The repeat build is selected again after the contract probes.
        # Its TLS check cannot go missing or become ignored.
        names = trial.fixture("disposable", audit.FIXTURE)
        ignored = trial.fixture("disposable", audit.LIVE_FIXTURE)
        artifact = json.dumps(self.artifact("real", ()))
        for tests, skipped in [(names, ignored), (names | {audit.TLS_GUARD}, ignored | {audit.TLS_GUARD})]:
            with patch.object(audit, "cargo", return_value=artifact), \
                    patch.object(audit, "listed", side_effect=[tests, skipped]), \
                    patch.object(audit, "run_cases") as run, self.assertRaisesRegex(ValueError, "repeat"):
                trial.repeat_offline()
            run.assert_not_called()

    def test_doctest_names_and_listing_totals(self):
        name = "src/lib.rs - (line 11)"
        listing = name + ": test\n\n1 test, 0 benchmarks\n"
        with patch.object(audit, "checked_command", return_value=listing):
            self.assertEqual(audit.listed(["docs"]), {name})
        self.assertEqual(audit.passed(self.ok(name), exact=name), {name})
        with patch.object(audit, "checked_command", return_value=listing.replace("1 test,", "2 tests,")):
            with self.assertRaisesRegex(ValueError, "incomplete"):
                audit.listed(["docs"])

    def test_merged_rustdoc_timing_is_only_valid_at_the_end_of_doc_listings(self):
        names = "src/lib.rs - (line 17): test\nsrc/lib.rs - (line 33): test\n"
        timing = "all doctests ran in 0.40s; merged doctests compilation took 0.39s\n"
        with patch.object(audit, "checked_command", return_value=names + timing):
            self.assertEqual(audit.listed(["cargo", "test", "--doc"]),
                             {"src/lib.rs - (line 17)", "src/lib.rs - (line 33)"})
            with self.assertRaisesRegex(ValueError, "ambiguous libtest listing"):
                audit.listed(["cargo", "test", "--lib"])
        for listing in (timing + names, names + timing * 2, names + timing + "unexpected\n",
                        names + timing.replace("0.39s", "unknown"), names + "3 tests, 0 benchmarks\n" + timing):
            with self.subTest(listing=listing), \
                    patch.object(audit, "checked_command", return_value=listing), \
                    self.assertRaises(ValueError):
                audit.listed(["cargo", "test", "--doc"])

    def test_oracle_doctests_use_unique_filters_and_keep_full_names(self):
        names = [f"tests/redis-transport-contract/src/lib.rs - (line {n})" for n in (11, 27)]

        def rustdoc(command, **kwargs):
            if "--list" in command:
                return "".join(f"{name}: test\n" for name in reversed(names))
            # Model the observed successful command with zero selected cases.
            if "--exact" in command:
                return "test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;\n"
            token = command[-1]
            self.assertEqual(token.split(), [token])
            match, = [name for name in names if token in name]
            return self.ok(match)

        with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=rustdoc) as run:
            trial.oracle_doctests()
        commands = [c.args[0] for c in run.call_args_list]
        docs = ["cargo", "test", "--locked", "--offline", "-j", "1",
                "--manifest-path", str(audit.MANIFEST), "--doc", "--"]
        self.assertEqual(commands, [[*docs, "--list", "--format=terse"],
                                    *[[*docs, "--test-threads=1", "--format=pretty", token]
                                      for token in ("11", "27")]])

    def test_oracle_doctests_reject_ambiguous_inventory_before_dispatch(self):
        for entries in [(), ("11",), ("11", "27", "33"), ("11", "111"), ("11", "x"), ("11", "0")]:
            listing = "".join(
                f"tests/redis-transport-contract/src/lib.rs - (line {n}): test\n" for n in entries)
            with self.subTest(entries=entries), \
                    patch.object(audit, "checked_command", side_effect=[listing]) as run, \
                    self.assertRaisesRegex(ValueError, "doctest"):
                trial.oracle_doctests()
            run.assert_called_once()

    def test_oracle_doctests_require_contract_source_and_distinct_names(self):
        source = "tests/redis-transport-contract/src/lib.rs"
        for second, message in [(f"{source} - (line 11)", "ambiguous libtest listing"),
                                ("other.rs - (line 27)", "doctest"),
                                ("crates/redis-twin/src/lib.rs - (line 27)", "doctest")]:
            listing = f"{source} - (line 11): test\n{second}: test\n"
            with self.subTest(second=second), \
                    patch.object(audit, "checked_command", side_effect=[listing]) as run, \
                    self.assertRaisesRegex(ValueError, message):
                trial.oracle_doctests()
            run.assert_called_once()

    def test_doctest_filter_never_relaxes_result_or_cleanup_checks(self):
        a, b = ("tests/redis-transport-contract/src/lib.rs - (line 11)",
                "tests/redis-transport-contract/src/lib.rs - (line 27)")
        listing = f"{a}: test\n{b}: test\n"
        for output in ["test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 2 filtered out;\n",
                       self.ok("11)"), self.ok("other.rs - (line 11)"), self.ok(b),
                       self.ok(a) + self.ok(b), self.ok(a).replace("0 ignored", "1 ignored")]:
            with self.subTest(output=output), redirect_stderr(self.log), \
                    patch.object(audit, "checked_command", side_effect=[listing, output]) as run, \
                    self.assertRaises(ValueError):
                trial.oracle_doctests()
            self.assertEqual(run.call_count, 2)

        def leave_residue(command, **kwargs):
            if "--list" in command:
                return listing
            (self.root / "redis-contract-doc").mkdir()
            return self.ok(a)

        with redirect_stderr(self.log), patch.object(audit, "checked_command", side_effect=leave_residue) as run, \
                self.assertRaisesRegex(ValueError, "fixture residue"):
            trial.oracle_doctests()
        self.assertEqual(run.call_count, 2)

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
