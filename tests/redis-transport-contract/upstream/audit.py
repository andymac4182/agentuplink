"""Resolve the reviewed mapping against the exact upstream tree and local test results."""
import argparse
from collections import Counter
from contextlib import suppress
import csv
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile

from inventory import HERE, PIN, SOURCE_COLUMNS, SUPPLEMENT, TREES, collect_files, report, require, sources

MANIFEST = HERE.parent / "Cargo.toml"
AUDIT_GROUP = "REDIS_TEST_AUDIT_GROUP"
# These local checks have no matching upstream assertion. Require them
# on each client without attaching them to source rows.
LOCAL_ONLY = {
    "commands::set_removal", "commands::sorted_counts_and_removal", "commands::milliseconds",
    "commands::server_time", "commands::leased_wait", "commands::shared_expire_and_single_error",
    "wire::incomplete_at_cap", "wire::pipeline_at_cap", "wire::numeric_line_limit",
    "wire::padded_lengths", "wire::alignment::malformed_after_dispatch",
}
# The bounded debugger session exists only on Transport. Keep it mandatory
# there and give neither client upstream compatibility credit for it.
TRANSPORT_LOCAL = {"scripts::lua_debug_yes_sync_and_no_use_bounded_owned_sessions"}
# Each fixture integration binary includes the supervisor's exact-name entry
# point. Check its complete roster separately, with no source credit.
OFFLINE_FIXTURE = {
    "child_identity_is_unambiguous", "identity_reply_has_a_byte_limit_and_one_deadline",
    "fixture_controls_its_own_addresses_and_storage",
    "stalled_close_defers_reaping", "simulated_owner_exits_on_parent_eof",
}
LIVE_FIXTURE = {
    "forced_owner_exit_cleans_up_redis", "primary_loss_cannot_redirect_raw_connections_or_replication",
}
if os.name == "posix":
    OFFLINE_FIXTURE.add("owner_exit_precedes_readiness_error")
    LIVE_FIXTURE.add("teardown_reports_a_deadline_and_a_missing_directory")
FIXTURE = OFFLINE_FIXTURE | LIVE_FIXTURE
FIXTURE_MODULES = {"upstream": "server::disposable", "real": "disposable",
                   "upstream_tls": "tls_disposable", "oracle": "disposable",
                   "cluster_modes": "disposable"}
ORACLE_TARGET_KINDS = {"oracle": ["test"]}
TRANSPORT = {"redis_transport", "connect", "lease", "shared", "modes", "reply_control", "pubsub",
             "real", "upstream_tls", "cluster_modes", "tracking"}
ORACLE = {"oracle"}
CONTRACT_GUARDS = {"setup::guarded_login", "server::replacement"}
TLS_GUARD = "cancelled_tls_dial_cannot_redirect_a_reconnect"
FIXTURE_PREFIXES = ("server::disposable::", "crate/disposable::", "crate/tls_disposable::")
PROBES = {
    "request_cut": range(29), "failed_flush": [29], "reply_cut": range(6),
    "fragmented": range(29), "abandon_middle": [3], "duplex": [1, 4, 8, 16, 32, 128],
    "continuous_progress": [500, 900, 1500], "idle_eof": [0], "silent_after_slow_write": [0, 1400],
}
PROBE_ROWS = {(name, str(arg)) for name, args in PROBES.items() for arg in args}
PROBE_NAMES = {"probe/" + name for name in PROBES}
TEST = re.compile(r"(?:crate/)?[a-z_]\w*(?:::[a-z_]\w*)*")


@dataclass(frozen=True)
class Target:
    excluded: bool
    tests: tuple[str, ...]

    @classmethod
    def parse(cls, value):
        words = value.split()
        require(words, "empty target")
        excluded = words[0] == "-"
        tests = tuple(words[1:] if excluded else words)
        require(len(tests) == len(set(tests)), f"duplicate target in {value}")
        require(all(t in PROBE_NAMES or TEST.fullmatch(t) for t in tests), f"invalid target {value}")
        return cls(excluded, tests)

    def status(self, verified):
        if self.excluded:
            return "excluded"
        return "local_checks_passed" if verified else "adaptation_mapped"

    def check_result(self, verified):
        if not self.tests:
            return "none"
        return "passed" if verified else "not_run"


def mapping(cases, directory=HERE / "cases"):
    index = {}
    for c in cases:
        path = "afl/parser/in" if c.kind == "seed" else c.path
        for key in {c.name, str(c.line)} if c.kind != "seed" else {c.name}:
            index.setdefault((path, key), []).append(c)

    rows = {}
    revision, = {case.revision for case in cases}
    # Shared decisions use stable names if a later pin moved an item.
    files = sorted(directory.glob("*.cases"))
    files += sorted((directory / revision[:8]).glob("*.cases"))
    for file in files:
        path = None
        for n, line in enumerate(file.read_text().splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("[") and line.endswith("]"):
                path = line[1:-1]
                continue
            where = f"{file.relative_to(directory)}:{n}"
            fields = [part.strip() for part in line.split("|")]
            require(len(fields) == 4 and all(fields), where)
            keys, transport, oracle, note = fields
            require(len(note) >= 12, f"{where} missing scope")
            left = Target.parse(transport)
            right = left if oracle == "=" else Target.parse(oracle)
            require(not any(t.startswith("crate/") for t in right.tests),
                    f"{where} transport crate test linked to the oracle")
            for key in keys.split():
                matches = index.get((path, key), [])
                require(len(matches) == 1, f"{where} unknown or ambiguous {path}:{key}")
                case = matches[0]
                require(case not in rows, f"{where} duplicate {path}:{key}")
                if case.kind == "seed":
                    test = "wire::seeds::" + case.name.replace("-", "_")
                    require(test in left.tests and test in right.tests,
                            f"{where} missing exact seed check {test}")
                rows[case] = (left, right, note, where)
    return rows


# The leader pins the private group ID. The control socket also lets it
# contain the group if the audit runner itself exits without cleanup.
COMMAND_OWNER = """
import os
import signal
import socket
import subprocess
import sys
import threading

if os.getpgrp() != os.getpid():
    raise RuntimeError("audit worker requires its own process group")

def contain_on_parent_loss(control):
    try:
        control.recv(1)
    finally:
        os.killpg(0, signal.SIGKILL)

with socket.socket(fileno=int(sys.argv[1])) as control:
    watchdog = threading.Thread(target=contain_on_parent_loss, args=(control,), daemon=True)
    watchdog.start()
    try:
        command = subprocess.Popen(sys.argv[2:])
        code = command.wait()
        control.sendall(code.to_bytes(4, "big", signed=True))
        watchdog.join()
    finally:
        os.killpg(0, signal.SIGKILL)
"""


def read_command_status(control, invocation, timeout):
    control.settimeout(timeout)
    try:
        with control.makefile("rb") as status:
            value = status.read(4)
    except TimeoutError as error:
        raise subprocess.TimeoutExpired(invocation, timeout) from error
    if len(value) != 4:
        raise OSError("command owner closed before reporting its child's status")
    return int.from_bytes(value, "big", signed=True)


def run_owned_command(invocation, timeout, log):
    control, inherited = socket.socketpair()
    with control, inherited:
        owner = subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", COMMAND_OWNER,
             str(inherited.fileno()), *invocation],
            cwd=HERE.parents[2],
            stdout=log,
            start_new_session=True,
            pass_fds=(inherited.fileno(),),
            env={**os.environ, AUDIT_GROUP: "1"},
        )
        inherited.close()
        try:
            return read_command_status(control, invocation, timeout)
        finally:
            if owner.returncode is None:
                # An unreaped child pins the numeric group ID through this call.
                # Only this scope is allowed to wait for it.
                with suppress(ProcessLookupError):
                    os.killpg(owner.pid, signal.SIGKILL)
                owner.wait(timeout=5)


def checked_command(invocation, timeout=180, *, echo=True):
    # A crashed test can leave a child holding stdout. Use a regular log file
    # so descendants do not keep the caller waiting for pipe EOF.
    with TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as log:
        code = None
        try:
            if os.name == "posix":
                code = run_owned_command(invocation, timeout, log)
            else:
                child = subprocess.Popen(invocation, cwd=HERE.parents[2], stdout=log)
                try:
                    code = child.wait(timeout=timeout)
                finally:
                    if child.returncode is None:
                        with suppress(ProcessLookupError):
                            child.kill()
                        child.wait(timeout=5)
        finally:
            log.seek(0)
            output = log.read()
            if echo or code != 0:
                print(output, file=sys.stderr, end="")
        if code:
            raise subprocess.CalledProcessError(code, invocation, output)
        return output


def interrupted(signum, _frame):
    # Unwind through checked_command and the seed directory on termination.
    raise SystemExit(128 + signum)


def cargo(*args):
    invocation = ["cargo", args[0], "--locked", "--offline", "-j", "1", *args[1:]]
    print(" ".join(invocation), file=sys.stderr, flush=True)
    return checked_command(invocation, echo="--message-format=json" not in args)


def passed(output, *, exact=None):
    names = re.findall(r"^test (.+) \.\.\. ok$", output, re.MULTILINE)
    summaries = re.findall(r"^test result: .*", output, re.MULTILINE)
    filtered = "0" if exact is None else r"\d+"
    totals = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; "
                        rf"0 measured; {filtered} filtered out;", output, re.MULTILINE)
    require(names and len(summaries) == len(totals) and len(names) == sum(map(int, totals)),
            "missing, ignored, filtered or unreported Rust tests")
    require(len(names) == len(set(names)), "ambiguous Rust test names")
    if exact is not None:
        require(names == [exact] and totals == ["1"], f"expected only {exact}, observed {names}")
    return set(names)


def clean_target():
    require("REDIS_TEST_SUPERVISOR_ROLE" not in os.environ and AUDIT_GROUP not in os.environ,
            "unexpected inherited fixture role or audit group")
    target = Path(os.environ["CARGO_TARGET_DIR"])
    require(target.is_absolute() and target.is_dir() and not target.is_symlink()
            and Path(os.environ["TMPDIR"]) == target,
            "set TMPDIR and CARGO_TARGET_DIR to the same private absolute directory")
    residue = sorted(p.name for p in target.iterdir() if p.name.startswith("redis-contract-"))
    require(not residue, f"fixture residue in private target: {residue}")
    return target


def executable_id(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK),
            f"expected a regular executable for {path.name}")
    # Catch replacement and in-place writes without rereading an entire
    # binary per case. Execution alone can update atime, so omit it.
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


@dataclass(frozen=True)
class Executable:
    path: Path
    identity: tuple[int, ...]
    features: frozenset[str]

    def check(self):
        require(executable_id(self.path) == self.identity, f"test executable changed: {self.path.name}")


def binaries(options, targets):
    # Only executables emitted by this exact build. A shared target can
    # hold both versions of upstream, and old binaries after a source edit.
    root = clean_target()
    # Both contract clients build a target named upstream. Match Cargo's
    # enabled features to this invocation, including the implied feature.
    features = {name for i, flag in enumerate(options) if flag == "--features"
                for name in options[i + 1].replace(",", " ").split()}
    if "upstream-seeds" in features:
        features.add("upstream")
    if set(ORACLE_TARGET_KINDS) & targets:
        manifests = [options[i + 1] for i, flag in enumerate(options[:-1]) if flag == "--manifest-path"]
        require(manifests == [str(MANIFEST)] and not {"-p", "--package"} & set(options),
                "oracle selectors must use the contract manifest")
        require(not features and "--all-features" not in options,
                "oracle selectors must use the default feature set")
    artifact_features = features | ({"default", "io"} if str(MANIFEST) in options else set())
    output = cargo("test", *options, "--no-run", "--message-format=json")
    found = {}
    for line in output.splitlines():
        entry = json.loads(line)
        if (entry["reason"] != "compiler-artifact" or not entry["profile"]["test"]
                or not entry["executable"]):
            continue
        name = entry["target"]["name"]
        path = Path(entry["executable"])
        require(name not in found and path.is_absolute() and path.resolve().is_relative_to(root.resolve()),
                f"ambiguous or non-private executable for {name}")
        if name == "upstream":
            require(entry.get("manifest_path") == str(MANIFEST) and entry["target"].get("kind") == ["test"]
                    and {"upstream"} <= features <= {"upstream", "upstream-seeds", "transport"},
                    "unexpected upstream test target")
        if name in ORACLE_TARGET_KINDS:
            require(entry.get("manifest_path") == str(MANIFEST)
                    and entry["target"].get("kind") == ORACLE_TARGET_KINDS[name],
                    f"unexpected contract oracle test target {name}")
        reported = entry.get("features")
        require(isinstance(reported, list) and all(isinstance(f, str) for f in reported)
                and sorted(reported) == sorted(artifact_features),
                f"{name}: expected Cargo features {sorted(artifact_features)}, got {reported}")
        identity = executable_id(path)
        require(all(other.path != path and other.identity[:2] != identity[:2] for other in found.values()),
                f"duplicate test executable for {name}")
        found[name] = Executable(path, identity, frozenset(features))
    require(found.keys() == set(targets), f"expected binaries {sorted(targets)}, got {sorted(found)}")
    return found


def test_output(command, *args, **kwargs):
    # Rustdoc is launched through Cargo. For built tests retain the same
    # artifact from selection through both listings and every result.
    if isinstance(command, Executable):
        command.check()
        output = checked_command([str(command.path), *args], **kwargs)
        command.check()
        return output
    return checked_command([*command, *args], **kwargs)


def listed(command, *flags):
    output = test_output(command, "--list", "--format=terse", *flags, timeout=30, echo=False)
    lines = [line for line in output.splitlines() if line]
    # Rustdoc 1.100.1 appends one timing line for merged examples.
    # Accept only that footer, and only for doctest listings.
    if (lines and not isinstance(command, Executable) and "--doc" in command
            and re.fullmatch(r"all doctests ran in [0-9]+\.[0-9]+s; "
                             r"merged doctests compilation took [0-9]+\.[0-9]+s", lines[-1])):
        lines.pop()
    if lines and (summary := re.fullmatch(r"(\d+) tests?, 0 benchmarks", lines[-1])):
        lines.pop()
        require(len(lines) == int(summary[1]), "incomplete libtest listing")
    names = [line.removesuffix(": test") for line in lines if line.endswith(": test")]
    require(len(names) == len(set(names)) == len(lines) and all(names), "ambiguous libtest listing")
    return set(names)


def run_case(command, name, *selection):
    # Selectors can differ for rustdoc. Only the full listed name earns a pass.
    clean_target()
    print(f"Checking {name}", file=sys.stderr, flush=True)
    try:
        output = test_output(command, "--test-threads=1", "--format=pretty", *selection, timeout=60)
        passed(output, exact=name)
    finally:
        clean_target()


def run_cases(command, names, *flags):
    # One process per case. Serial libtest alone keeps going after failure.
    require(names, "empty case selection")
    for name in sorted(names):
        run_case(command, name, *flags, "--exact", name)


def check_client(names, ignored, features):
    # All ten oracle live trial names also occur in Transport. Verify a
    # mutually exclusive pair of scripted cases before dispatching any.
    marker = "setup::urls" if "transport" in features else "runtime::excluded_verbs"
    require(names & {"setup::urls", "runtime::excluded_verbs"} == {marker} and marker not in ignored,
            f"wrong client listing for {sorted(features)}")
    seeds = {name for name in names if name.startswith("wire::seeds::")}
    require(len(seeds) == (24 if "upstream-seeds" in features else 0) and not seeds & ignored,
            f"wrong seed listing for {sorted(features)}")


def roster(target, program):
    names = listed(program)
    ignored = listed(program, "--ignored")
    require(ignored <= names, f"{target}: inconsistent ignored listing")
    if target in FIXTURE_MODULES:
        module = FIXTURE_MODULES[target]
        check_fixture(names, target, module, FIXTURE)
        check_fixture(ignored, target, module, LIVE_FIXTURE)
    if target == "upstream":
        check_client(names, ignored, program.features)
    return names, ignored


def suite(options, targets, *, mode, selected=None, strict_ignored=None):
    """Run one explicit slice of a fresh build, retaining the binary identity."""
    flags = {"offline": (), "live": ("--ignored",), "full": ("--include-ignored",)}[mode]
    programs = binaries(options, targets)
    if selected is not None:
        require(selected.keys() == programs.keys() and mode != "full", "incomplete binary selection")
    if strict_ignored is not None:
        require(strict_ignored.keys() <= programs.keys(), "incomplete ignored roster")
    results = {}
    for target, program in sorted(programs.items()):
        names, ignored = roster(target, program)
        if strict_ignored is not None and target in strict_ignored:
            require(ignored == strict_ignored[target],
                    f"{target}: unreviewed ignored checks: {sorted(ignored ^ strict_ignored[target])}")
        available = {"offline": names - ignored, "live": ignored, "full": names}[mode]
        wanted = available if selected is None or selected[target] is None else selected[target]
        require(wanted <= available, f"{target}: missing or wrong mode: {sorted(wanted-available)}")
        if mode == "offline":
            require(available == wanted, f"{target}: unreviewed offline checks: {sorted(available-wanted)}")
        print(f"Checking {target} ({mode})", file=sys.stderr, flush=True)
        run_cases(program, wanted, *flags)
        results[target] = wanted
        print(f"{target}: {len(wanted)} {mode} checks passed", file=sys.stderr)
    return results


def check_fixture(tests, binary, module, required):
    expected = {module + "::" + name for name in required}
    actual = {name for name in tests if name.startswith(module + "::")}
    require(expected == actual,
            f"{binary} fixture checks: missing {sorted(expected-actual)}, extra {sorted(actual-expected)}")
    return actual


def separate_fixture(tests, binary):
    actual = check_fixture(tests, binary, FIXTURE_MODULES[binary], FIXTURE)
    print(f"{binary}: {len(actual)} fixture checks passed", file=sys.stderr)
    return tests - actual


def probes(output):
    lines = list(csv.DictReader(output.splitlines()))
    require(len(lines) == len(PROBE_ROWS) and {(r["case"], r["parameter"]) for r in lines
            if r["result"] == "pass"} == PROBE_ROWS, "incomplete baseline probe suite")
    return PROBE_NAMES.copy()


def transport_options(targets=TRANSPORT):
    options = ["-p", "redis-transport", "--lib"]
    for target in sorted(targets - {"redis_transport"}):
        options.extend(["--test", target])
    return options


def execute(transport):
    options = ["--manifest-path", str(MANIFEST)]
    if transport:
        options += ["--features", "transport"]
    baseline = probes(cargo("run", *options))
    tests = suite([*options, "--features", "upstream-seeds", "--test", "upstream"],
                  {"upstream"}, mode="full")["upstream"]
    client = "transport" if transport else "oracle"
    tests = separate_fixture(tests, "upstream")
    require(not CONTRACT_GUARDS - tests, f"missing {client} guards: {sorted(CONTRACT_GUARDS-tests)}")
    tests -= CONTRACT_GUARDS
    if transport:
        crate = suite(transport_options(), TRANSPORT, mode="full")
        require(TLS_GUARD in crate["real"], "missing Transport TLS cancellation check")
        for binary in sorted(crate.keys() & FIXTURE_MODULES.keys()):
            crate[binary] = separate_fixture(crate[binary], binary)
        existing = set().union(*crate.values())
        require(len(existing) == sum(map(len, crate.values())), "ambiguous Transport test names")
        existing.remove(TLS_GUARD)
        print(f"transport: {len(existing)} crate checks passed", file=sys.stderr)
        baseline.update("crate/" + test for test in existing)
    return tests, baseline


def audit(cases, rows, run, local_only=frozenset(), *, transport_local=frozenset(), transport_only=False):
    missing = [c for c in cases if c not in rows]
    if missing:
        for c in missing:
            print(f"unmapped {c.path}:{c.line} {c.name}", file=sys.stderr)
        raise ValueError(f"{len(missing)} missing of {len(cases)}")
    for i, name in enumerate(("transport", "oracle")):
        linked = {test for c in cases for test in rows[c][i].tests}
        require(not (CONTRACT_GUARDS & linked or "crate/" + TLS_GUARD in linked
                     or any(t.startswith(FIXTURE_PREFIXES) for t in linked)),
                f"{name} fixture checks linked to upstream")
        require(not (PROBE_NAMES - linked), f"unmapped {name} probes: {sorted(PROBE_NAMES - linked)}")
        required_local = local_only | transport_local if i == 0 else local_only
        require(not ((local_only | transport_local) & linked), f"{name} local-only checks linked to upstream")
        if run and (i == 0 or not transport_only):
            tests, baseline = execute(i == 0)
            require(not (linked - tests - baseline), f"missing {name} checks: {sorted(linked - tests - baseline)}")
            require(not (required_local - tests), f"missing {name} local checks: {sorted(required_local - tests)}")
            extra = tests - linked - required_local
            require(not extra, f"unmapped {name} checks: {sorted(extra)}")
            print(f"{name}: {len(tests)} local tests passed ({len(required_local)} local-only) "
                  f"and {len(PROBE_ROWS)} baseline probes passed",
                  file=sys.stderr)
    for kind, subset in [("bodies", [c for c in cases if c.kind not in SUPPLEMENT]),
                         *[(k, [c for c in cases if c.kind == k]) for k in sorted(SUPPLEMENT)],
                         ("supplement", [c for c in cases if c.kind in SUPPLEMENT]),
                         ("all", cases)]:
        categories = Counter(tuple(not field.excluded for field in rows[c][:2]) for c in subset)
        both = categories[True, True]
        only_a = categories[True, False]
        only_b = categories[False, True]
        if run and transport_only:
            status, covered = "transport_checks_passed", both + only_a
        elif run:
            status, covered = "local_checks_passed", both + only_a + only_b
        else:
            status, covered = "adaptations_mapped", both + only_a + only_b
        print(f"{kind}: {len(subset)} rows, both={both} transport-only={only_a} oracle-only={only_b} "
              f"neither={categories[False, False]}, {status}={covered} "
              f"transport={both+only_a} oracle={both+only_b}", file=sys.stderr)


def write(cases, rows, run, *, transport_only=False):
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow([*SOURCE_COLUMNS, "upstream_execution",
                     "transport", "transport_checks", "transport_check_result",
                     "oracle", "oracle_checks", "oracle_check_result", "scope", "decision", "source"])
    for c in cases:
        left, right, note, where = rows[c]
        writer.writerow([*c.source_fields(), "not_run",
                         left.status(run), " ".join(left.tests), left.check_result(run),
                         right.status(run and not transport_only), " ".join(right.tests),
                         right.check_result(run and not transport_only),
                         note, where, c.url])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--run", action="store_true", help="require fresh passing local results")
    parser.add_argument("--transport-only", action="store_true",
                        help="verify only Transport and retain the independent oracle mapping")
    parser.add_argument("--revision", choices=TREES, default=PIN)
    args = parser.parse_args()
    if args.transport_only and not args.run:
        parser.error("--transport-only requires --run")
    files = sources(args.checkout, args.revision)
    items = collect_files(files, args.revision)
    report(items)
    assignments = mapping(items)
    if args.run:
        if os.name == "posix":
            signal.signal(signal.SIGTERM, interrupted)
            signal.signal(signal.SIGHUP, interrupted)
        # Reuse the pinned bytes from the inventory, even for a bare repo.
        # No input from the caller's working tree or a prior audit.
        with TemporaryDirectory(prefix="redis-audit-seeds-", dir=clean_target()) as tmp:
            for case in items:
                if case.kind == "seed":
                    (Path(tmp) / case.name).write_bytes(files[case.path])
            os.environ["REDIS_CONTRACT_SEEDS"] = tmp
            audit(items, assignments, True, LOCAL_ONLY, transport_local=TRANSPORT_LOCAL,
                  transport_only=args.transport_only)
    else:
        audit(items, assignments, False, LOCAL_ONLY, transport_local=TRANSPORT_LOCAL)
    write(items, assignments, args.run, transport_only=args.transport_only)
