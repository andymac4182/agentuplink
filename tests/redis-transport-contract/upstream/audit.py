"""Resolve the reviewed mapping against the exact upstream tree and local test results."""
import argparse
from collections import Counter
from contextlib import suppress
import csv
from dataclasses import dataclass
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile

from inventory import HERE, PIN, SOURCE_COLUMNS, SUPPLEMENT, TREES, collect_files, report, require, sources

MANIFEST = HERE.parent / "Cargo.toml"
# These local checks have no matching upstream assertion. Require them
# on each client without attaching them to source rows.
LOCAL_ONLY = {
    "commands::set_removal", "commands::sorted_counts_and_removal", "commands::milliseconds",
    "commands::server_time", "commands::leased_wait", "commands::shared_expire_and_single_error",
    "wire::incomplete_at_cap", "wire::pipeline_at_cap", "wire::numeric_line_limit",
    "wire::padded_lengths", "wire::alignment::malformed_after_dispatch",
}
# Each integration binary includes the supervisor's exact-name entry point.
# Check its complete roster separately, with no credit against redis-rs.
FIXTURE = {
    "child_identity_is_unambiguous", "identity_reply_has_a_byte_limit_and_one_deadline",
    "fixture_controls_its_own_addresses_and_storage", "forced_owner_exit_cleans_up_redis",
    "primary_loss_cannot_redirect_raw_connections_or_replication",
    "stalled_close_defers_reaping", "simulated_owner_exits_on_parent_eof",
}
if os.name == "posix":
    FIXTURE.add("teardown_reports_a_deadline_and_a_missing_directory")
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
            keys, transport, twin, note = fields
            require(len(note) >= 12, f"{where} missing scope")
            left = Target.parse(transport)
            right = left if twin == "=" else Target.parse(twin)
            require(not any(t.startswith("crate/") for t in right.tests),
                    f"{where} transport crate test linked to Twin")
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


def checked_command(invocation, timeout=180):
    # A crashed test can leave a child holding stdout. A regular file lets
    # us wait for Cargo alone and read its log without waiting for pipe EOF.
    grouped = os.name == "posix"
    with TemporaryFile(mode="w+", encoding="utf-8", errors="replace") as log:
        child = subprocess.Popen(invocation, cwd=HERE.parents[2], stdout=log,
                                 start_new_session=grouped)
        try:
            code = child.wait(timeout=timeout)
        finally:
            if child.returncode != 0:
                # Include descendants even if the group leader already died.
                with suppress(ProcessLookupError):
                    if grouped:
                        os.killpg(child.pid, signal.SIGKILL)
                    else:
                        child.kill()
                child.wait(timeout=5)
            log.seek(0)
            output = log.read()
            print(output, file=sys.stderr, end="")
        if code:
            raise subprocess.CalledProcessError(code, invocation, output)
        return output


def interrupted(signum, _frame):
    # Unwind through checked_command and the seed directory on termination.
    raise SystemExit(128 + signum)


def cargo(*args):
    invocation = ["cargo", args[0], "--locked", *args[1:]]
    print(" ".join(invocation), file=sys.stderr, flush=True)
    return checked_command(invocation)


def passed(output):
    names = re.findall(r"^test (\S+) \.\.\. ok$", output, re.MULTILINE)
    summaries = re.findall(r"^test result: .*", output, re.MULTILINE)
    totals = re.findall(r"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; "
                        r"0 measured; 0 filtered out;", output, re.MULTILINE)
    require(names and len(summaries) == len(totals) and len(names) == sum(map(int, totals)),
            "missing, ignored, filtered or unreported Rust tests")
    require(len(names) == len(set(names)), "ambiguous Rust test names")
    return set(names)


def separate_fixture(tests, binary, module):
    expected = {module + "::" + name for name in FIXTURE}
    actual = {name for name in tests if name.startswith(module + "::")}
    require(expected == actual,
            f"{binary} fixture checks: missing {sorted(expected-actual)}, extra {sorted(actual-expected)}")
    print(f"{binary}: {len(actual)} fixture checks passed", file=sys.stderr)
    return tests - actual


def probes(output):
    lines = list(csv.DictReader(output.splitlines()))
    require(len(lines) == len(PROBE_ROWS) and {(r["case"], r["parameter"]) for r in lines
            if r["result"] == "pass"} == PROBE_ROWS, "incomplete baseline probe suite")
    return PROBE_NAMES.copy()


def execute(transport):
    options = ["--manifest-path", str(MANIFEST)]
    if transport:
        options += ["--features", "transport"]
    baseline = probes(cargo("run", *options))
    run_all = ["--", "--include-ignored", "--test-threads=1", "--format=pretty"]
    tests = passed(cargo("test", *options, "--features", "upstream-seeds", "--test", "upstream",
                         *run_all))
    client = "transport" if transport else "twin"
    tests = separate_fixture(tests, f"{client} upstream", "server::disposable")
    require(not CONTRACT_GUARDS - tests, f"missing {client} guards: {sorted(CONTRACT_GUARDS-tests)}")
    tests -= CONTRACT_GUARDS
    if transport:
        existing = passed(cargo("test", "-p", "redis-transport", *run_all))
        existing = separate_fixture(existing, "real", "disposable")
        existing = separate_fixture(existing, "upstream_tls", "tls_disposable")
        require(TLS_GUARD in existing, "missing Transport TLS cancellation check")
        existing.remove(TLS_GUARD)
        print(f"transport: {len(existing)} crate checks passed", file=sys.stderr)
        baseline.update("crate/" + test for test in existing)
    return tests, baseline


def audit(cases, rows, run, local_only=frozenset()):
    missing = [c for c in cases if c not in rows]
    if missing:
        for c in missing:
            print(f"unmapped {c.path}:{c.line} {c.name}", file=sys.stderr)
        raise ValueError(f"{len(missing)} missing of {len(cases)}")
    for i, name in enumerate(("transport", "twin")):
        linked = {test for c in cases for test in rows[c][i].tests}
        require(not (CONTRACT_GUARDS & linked or "crate/" + TLS_GUARD in linked
                     or any(t.startswith(FIXTURE_PREFIXES) for t in linked)),
                f"{name} fixture checks linked to upstream")
        require(not (PROBE_NAMES - linked), f"unmapped {name} probes: {sorted(PROBE_NAMES - linked)}")
        require(not (local_only & linked), f"{name} local-only checks linked to upstream")
        if run:
            tests, baseline = execute(i == 0)
            require(not (linked - tests - baseline), f"missing {name} checks: {sorted(linked - tests - baseline)}")
            require(not (local_only - tests), f"missing {name} local checks: {sorted(local_only - tests)}")
            extra = tests - linked - local_only
            require(not extra, f"unmapped {name} checks: {sorted(extra)}")
            print(f"{name}: {len(tests)} local tests passed ({len(local_only)} local-only) "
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
        status = "local_checks_passed" if run else "adaptations_mapped"
        print(f"{kind}: {len(subset)} rows, both={both} transport-only={only_a} twin-only={only_b} "
              f"neither={categories[False, False]}, {status}={both+only_a+only_b} "
              f"transport={both+only_a} twin={both+only_b}", file=sys.stderr)


def write(cases, rows, run):
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow([*SOURCE_COLUMNS, "upstream_execution",
                     "transport", "transport_checks", "transport_check_result",
                     "twin", "twin_checks", "twin_check_result", "scope", "decision", "source"])
    for c in cases:
        left, right, note, where = rows[c]
        writer.writerow([*c.source_fields(), "not_run",
                         left.status(run), " ".join(left.tests), left.check_result(run),
                         right.status(run), " ".join(right.tests), right.check_result(run),
                         note, where, c.url])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--run", action="store_true", help="require fresh passing local results")
    parser.add_argument("--revision", choices=TREES, default=PIN)
    args = parser.parse_args()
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
        with TemporaryDirectory(prefix="redis-contract-seeds-") as tmp:
            for case in items:
                if case.kind == "seed":
                    (Path(tmp) / case.name).write_bytes(files[case.path])
            os.environ["REDIS_CONTRACT_SEEDS"] = tmp
            audit(items, assignments, True, LOCAL_ONLY)
    else:
        audit(items, assignments, False, LOCAL_ONLY)
    write(items, assignments, args.run)
