"""Check the catalog batcher in an isolated, dependency-free crate."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BATCH = ROOT / "crates/tunnel-catalog/src/redis/batch.rs"
# Historical snapshots are opt-in. A stale checkout must fail the default audit.
ORIGINAL_REV = "d7223d51e97c7a339e48133238dc8ccabb2412cc"
DIGEST = "4e5f3abb58c4c52562589e178a386e9237fd45a513acff3892f76434fd30b699"
COUNT_REV = "356dab1429b0587a0c7efb08dc681a870ade3ca8"
COUNT_DIGEST = "7e18ec6c72065840199cbd685e91520500f1a72de5f70efe96c90268bb15c0b6"
HISTORICAL = {ORIGINAL_REV[:8]: (ORIGINAL_REV, DIGEST), COUNT_REV[:8]: (COUNT_REV, COUNT_DIGEST)}
# 8855727c adds an owned script adapter. The current checkout adds the
# read-only diagnostics accessor. Both keep the 629b89f4 gather and delivery.
SCAN_DIGEST = "48fece362653659fa319b4aa28f5b33dd313576e52b376993e5797fa5511b9ca"
# Original scripts from 541dd60d. Reuse their checks without copying a second
# version of the client proof suite into this tree.
PINS = {
    "verify-kani": "5a4897aeef1d05e1fb38ba9546c0837021777712bc8fe6e2b7970f76cf525e2b",
    "verify-lean": "5ec8a3340b992a2e60a4af52d48e8a9ffefcb6eab07bf2c6971f60e3e6ca1b7e",
}

HARNESSES = {
    "ticket": 4,
    "admission": 6,
    "fifo::boundary": 3,
    "reply_pair": 4,
    "reply_three": 2,
    "first_poll": 2,
    "reset": 2,
    "adapter_single": 3,
    "adapter_pipeline": 4,
    "atomic_pipeline": 2,
    "ordinary_pipeline": 2,
    "coalesced": 2,
    "fifo::follower": 3,
    "fifo::live_pipeline": 2,
    "fifo::refused_pipeline": 2,
}
# Give headroom to bounded harnesses that timed out at their configured cap or
# ran close to it under shared-host load. All other cases retain 30 seconds.
KANI_TIMEOUTS = {
    "admission": 60,
    "reply_pair": 120,
    "reply_three": 120,
    "ordinary_pipeline": 240,
    "atomic_pipeline": 120,
    "coalesced": 120,
    "adapter_pipeline": 120,
    "adapter_single": 120,
}
PIPELINE_READ = ".send_packed_commands(pipeline, *offset, *count)\n                .await?;"
MUTATIONS = [
    ("ticket", "Self::WAITING, outcome,", "Self::WAITING, Self::WAITING,",
     "ticket trace diverged"),
    ("ticket", "== Ticket::SENT", "== Ticket::GIVEN_UP",
     "ticket trace diverged"),
    ("admission", "Instant::now() < deadline", "Instant::now() <= deadline",
     "wrong admission"),
    ("reply_pair", "replies.into_iter().rev()", "replies.into_iter()",
     "reply moved to another owner"),
    ("fifo::boundary", "Some(first) => Some(first)", "Some(_) => waiting.recv().await",
     "deferred range overtaken"),
    ("reset", "batches.ticket = Arc::default()", "drop(Arc::clone(&batches.ticket))",
     "stale ticket before first poll"),
    ("adapter_single", "batches.ask(self.deadline, work).await?",
     "batches.ask(None, work).await?", "single adapter deadline"),
    ("adapter_pipeline", "batches.ask(self.deadline, work).await\n",
     "batches.ask(None, work).await\n", "pipeline adapter deadline"),
    ("adapter_pipeline", "pipeline: pipeline.clone(),\n                        offset,",
     "pipeline: pipeline.clone(),\n                        offset: 0,", "pipeline adapter offset"),
    ("adapter_pipeline", "                        offset,\n                        count,",
     "                        offset,\n                        count: 1,", "pipeline adapter count"),
    ("atomic_pipeline", "send_packed_commands(pipeline, *offset, *count)",
     "send_packed_commands(pipeline, 0, *count)", "request pipeline offset"),
    ("ordinary_pipeline", "send_packed_commands(pipeline, *offset, *count)",
     "send_packed_commands(pipeline, *offset, 1)", "request pipeline count"),
    ("atomic_pipeline", PIPELINE_READ, PIPELINE_READ + " let mut values = values; let _ = values.pop();",
     "atomic pipeline result"),
    ("ordinary_pipeline", PIPELINE_READ, PIPELINE_READ + " let mut values = values; values.reverse();",
     "ordinary pipeline result"),
    ("reply_three", "let answer = answers.pop()",
     "if reply.is_closed() { continue; } let answer = answers.pop()", "middle receiver shifted replies"),
    ("coalesced", "for one in work {", "for one in work.into_iter().rev() {",
     "request command order"),
    ("first_poll", "Poll::Ready(future.as_mut().poll(context))",
     "let _ = future.as_mut().poll(context); Poll::Ready(future.as_mut().poll(context))",
     "repolled the handoff"),
    ("fifo::follower", "if leaves(&next) {", "if next.ticket.settle(Ticket::SENT) {",
     "wrong second admission"),
    ("fifo::live_pipeline", "let mut bytes = first.work.size();", "let mut bytes = Some(0);",
     "pipeline went with successor"),
    ("fifo::refused_pipeline", "bytes = Some(0);", "bytes = None;", "lost pipeline boundary"),
]

ATOMIC = "atomic_adapter_returns_one_exec_then_the_sentinel"
ORDINARY = "ordinary_adapter_returns_four_values_then_the_sentinel"
DEADLINES = "both_adapter_deadlines_refuse_at_the_sample"
# Reuse the Kani mutations for cheap executable checks. Each must fail the
# specified test at the intended assertion, even after a future source repin.
REGRESSIONS = {
    "single adapter deadline": (DEADLINES, "single adapter deadline"),
    "pipeline adapter deadline": (DEADLINES, "pipeline adapter deadline"),
    "pipeline adapter offset": (ATOMIC, "pipeline adapter offset"),
    "pipeline adapter count": (ORDINARY, "pipeline adapter count"),
    "request pipeline offset": (ATOMIC, "request pipeline range"),
    "request pipeline count": (ORDINARY, "request pipeline range"),
    "atomic pipeline result": (ATOMIC, "pipeline result"),
    "ordinary pipeline result": (ORDINARY, "pipeline result"),
    "middle receiver shifted replies": (ATOMIC, "middle cancellation shifted A"),
}


def regressions(checks_counts, bounded_scan):
    for _, before, after, label in MUTATIONS:
        if label in REGRESSIONS:
            yield before, after, *REGRESSIONS[label]
    yield "Ok(proof_vec![proof_vec![value]])", "Ok(proof_vec![Vec::new()])", ORDINARY, "sentinel result"
    if checks_counts:
        yield ("results.and_then(|answers| exact_count(answers, replies.len()))", "results",
               "malformed_groups_at_delivery", "delivered a malformed group list")
        yield ("exact_count(values, *count)?", "values", "malformed_pipeline_at_request",
               "unexpected pipeline length")
    if bounded_scan:
        test = "scan_boundary_counts_refusals_and_the_first_item"
        for before, after in [
            ("let mut examined = 1;", "let mut examined = 2;"),
            ("let mut examined = 1;", "let mut examined = if batch.is_empty() { 2 } else { 1 };"),
            ("while examined < QUEUE", "while examined <= QUEUE"),
            ("examined += 1;", "examined = batch.len() + 1;"),
        ]:
            yield before, after, test, "candidate scan boundary"


def pinned(path, digest):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise SystemExit(f"Unexpected source bytes in {path}. Review before updating the pin.")
    return raw.decode("utf-8")


def script(work, name):
    path = work / (name + ".py")
    src = pinned(path, PINS[name])
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    # Execute exactly the checked bytes, never a cached pyc.
    exec(compile(src, str(path), "exec"), module.__dict__)
    return module


def batch_source(revision):
    if revision:
        commit, expected = HISTORICAL[revision]
        raw = subprocess.check_output(["git", "show", f"{commit}:{BATCH.relative_to(ROOT)}"],
                                      cwd=ROOT, timeout=10, env=dict(os.environ, GIT_NO_LAZY_FETCH="1"))
    else:
        expected = SCAN_DIGEST
        raw = BATCH.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != expected:
        raise SystemExit(f"Unexpected batch.rs SHA-256 {digest}. Review before updating the pin.")
    source = raw.decode("utf-8")
    if not revision:
        marker = "pub(super) fn transport_diagnostics(&self) -> Option<redis_transport::Diagnostics> {"
        required = (
            "Carrier::Batches(_) => None,",
            "Carrier::Transport(transport) => Some(transport.diagnostics()),",
        )
        if source.count(marker) != 1 or any(source.count(line) != 1 for line in required):
            raise SystemExit("Unexpected catalog transport diagnostics projection")
    print(f"Checked batch.rs SHA-256 {digest}", flush=True)
    return source, digest != DIGEST, digest == SCAN_DIGEST


def excerpts(src, item, checks_counts, bounded_scan):
    """All source spans below come from the previously pinned file."""
    def span(start, end):
        if src.count(start) != 1 or src.count(end) != 1:
            raise SystemExit(f"Ambiguous or missing span: {start!r} .. {end!r}")
        return src[src.index(start):src.index(end, src.index(start))].rstrip()

    if checks_counts:
        delivery = [item(src, "fn distribute<G>("),
                    item(src, "fn exact_count<T>(values: Vec<T>, expected: usize) -> RedisResult<Vec<T>> {")]
    else:
        delivery = ["fn distribute<G>(replies: Vec<oneshot::Sender<RedisResult<G>>>,",
                    "                 results: RedisResult<Vec<G>>) -> bool {",
                    span("    match results {", "/// The values of each piece of work.")]
    if not delivery or not delivery[0].startswith("fn distribute<G>("):
        raise SystemExit("Ambiguous reply distributor extraction")
    delivery[0] = delivery[0].replace("fn distribute<G>(", "pub(super) fn distribute<G>(", 1)
    request_exact_count = None
    delivery_exports = "use reply_delivery::distribute;"
    delivery_imports = "use super::{closed, lane_lost, oneshot, RedisResult};"
    if checks_counts:
        if len(delivery) != 2 or not delivery[1].startswith("fn exact_count<T>("):
            raise SystemExit("Ambiguous exact reply-count extraction")
        request_exact_count = delivery[1]
        delivery_imports = "use super::{closed, lane_lost, oneshot, redis, RedisResult};"

    queue_next = item(src, "async fn next(")
    queue_gather = item(src, "fn gather(")
    request = item(src, "async fn request(")
    if request.count("vec!") != 4:
        raise SystemExit("Ambiguous request vector construction")
    # Keep the extracted request algorithm while letting the fixture choose
    # allocator-backed Vec in Rust tests and checked inline Vec under Kani.
    request = request.replace("vec!", "proof_vec!")
    if queue_gather.count("Ticket::SENT") != 1:
        raise SystemExit("Ambiguous ticket settlement in gather")
    # Let the FIFO submodule instantiate the exact gather body over its
    # single-writer ticket and finite-batch abstractions. Rust tests retain
    # the original Vec and production ticket.
    queue_gather = queue_gather.replace("Ticket::SENT", "<$ticket>::SENT")
    if queue_gather.count(") -> Vec<Waiting> {") != 1 or queue_gather.count("let mut batch = Vec::new();") != 1:
        raise SystemExit("Ambiguous gather batch construction")
    queue_gather = queue_gather.replace(") -> Vec<Waiting> {", ") -> $batch {")
    queue_gather = queue_gather.replace("let mut batch = Vec::new();", "let mut batch = <$batch>::new();")

    return "\n".join([
        "#[cfg(test)]",
        f"const CHECKS_COUNTS: bool = {str(checks_counts).lower()};",
        "#[cfg(test)]",
        f"const BOUNDED_SCAN: bool = {str(bounded_scan).lower()};",
        span("const COMMANDS:", "/// A caller's deadline runs"),
        span("#[derive(Default)]\nstruct Ticket", "/// One physical connection,"),
        "impl BatchedConnection {",
        item(src, "    pub(super) fn send_before(&mut self, deadline: Instant) {"),
        item(src, "    pub(super) fn has_sent(&self) -> bool {"),
        "}",
        item(src, "impl Batches {"),
        item(src, "impl ConnectionLike for BatchedConnection {"),
        # Instantiate the same two bodies for shared and inline tickets.
        "macro_rules! queue_methods { ($ticket:ty, $batch:ty) => {",
        queue_next,
        queue_gather,
        "} }",
        "#[cfg(test)]",
        "queue_methods!(Ticket, Vec<Waiting>);",
        "#[cfg(kani)]",
        "queue_methods!(Ticket, FixedBatch<Waiting>);",
        span("async fn poll_once<", "async fn next("),
        # Factor send at the external select. Keep its original work/reply
        # split, request and delivery branch, including reverse pop order.
        "#[cfg(test)]",
        "async fn send(connection: MultiplexedConnection, batch: Vec<Waiting>) -> bool {",
        span("    let (work, replies):", "    let results = tokio::select!"),
        "    distribute(replies, request(connection, work).await)",
        "}",
        "mod reply_delivery {",
        f"    {delivery_imports}",
        "    use std::vec::Vec;",
        *delivery,
        "}",
        delivery_exports,
        request_exact_count or "",
        request,
    ]) + "\n"


def audit(runner, original, checks_counts, bounded_scan):
    """Check the projected code and the test inventory without a compiler."""
    reports = runpy.run_path(str(HERE / "reports.py"))
    reports["install"](runner)
    reports["self_test"](runner.validate)
    bodies = {}
    for file, prefix in (("proofs.rs", ""), ("fifo.rs", "fifo::")):
        src = (HERE / "rust" / file).read_text()
        proofs = re.findall(r"^#\[kani::proof\]\n#\[kani::unwind\([1-9]\d*\)\]\n"
                            r"fn (\w+)\(\) \{(.*?)^\}", src, re.M | re.S)
        runner.check(len(proofs) == src.count("#[kani::proof]"), f"Unrecognized proof in {file}")
        for name, body in proofs:
            runner.check(prefix + name not in bodies, f"Duplicate proof {name}")
            bodies[prefix + name] = body
    found = {name: body.count("kani::cover!") for name, body in bodies.items()}
    runner.check(found == HARNESSES, "Check harness and cover inventory")
    runner.check({m[0] for m in MUTATIONS} == set(found), "Check mutation inventory")
    runner.check(set(REGRESSIONS) <= {m[3] for m in MUTATIONS}, "Missing regression control")
    sink = runner.item((HERE / "rust/fixture.rs").read_text(), "impl MultiplexedConnection {")
    for name, before, after, label in MUTATIONS:
        runner.check(original.count(before) == 1 and before != after,
                     f"Missing, ambiguous or inert mutation in {name}: {before}")
        scope = bodies[name]
        if name in ("atomic_pipeline", "ordinary_pipeline", "coalesced"):
            scope += sink
        assertions = re.findall(r"\bassert!\((.*?)\);", scope, re.S)
        runner.check(sum(f'"{label}"' in a for a in assertions) == 1,
                     f"Missing or ambiguous assertion in {name}: {label}")
    tests = (HERE / "rust/tests.rs").read_text()
    # The negative runner checks for "failed: <reason>". A custom assert!
    # panic prints only its message, so require the assert_eq! form here.
    equalities = re.findall(r"\bassert_eq!\((.*?)\);", tests, re.S)
    runner.check(original.count("const QUEUE: usize = 256;") == 1, "Missing or changed scan limit")
    for before, after, test, reason in regressions(checks_counts, bounded_scan):
        runner.check(original.count(before) == 1 and before != after
                     and tests.count(f"#[test]\nfn {test}()") == 1
                     and sum(f'"{reason}"' in a for a in equalities) == 1,
                     f"Missing regression control for {test}: {reason}")
    runner.check("impl ConnectionLike for BatchedConnection {" in original
                 and original.count("batches.ask(self.deadline, work).await") == 2,
                 "Missing adapter or ambiguous deadline forwarding")
    print(f"Audited {len(found)} harnesses, {sum(found.values())} cover sites and "
          f"{len(MUTATIONS)} mutation sites", flush=True)


def stage(crate, source):
    (crate / "Cargo.toml").write_text("""[workspace]
[package]
name = "catalog-proof"
version = "0.0.0"
edition = "2024"
publish = false

[lib]
path = "lib.rs"

[lints.rust]
unexpected_cfgs = { level = "deny", check-cfg = ['cfg(kani)'] }
""")
    (crate / "Cargo.lock").write_text("""version = 4
[[package]]
name = "catalog-proof"
version = "0.0.0"
""")
    for path in (HERE / "rust").glob("*.rs"):
        shutil.copyfile(path, crate / path.name)
    (crate / "production.rs").write_text(source)


def rust(crate, original, negative, checks_counts, bounded_scan):
    def check(*args):
        subprocess.run(args, cwd=crate, check=True, timeout=30)

    version = subprocess.check_output(["rustc", "--version"], cwd=crate, text=True).strip()
    if not version.startswith("rustc 1.100.1 "):
        raise SystemExit(f"Unexpected project toolchain: {version}")
    print(version, flush=True)
    check("rustfmt", "--edition", "2024", "--check", *sorted((HERE / "rust").glob("*.rs")))
    check("cargo", "clippy", "--locked", "--offline", "--all-targets", "--", "-D", "warnings")
    args = ["cargo", "test", "--locked", "--offline", "--lib", "--", "--test-threads=1"]
    result = subprocess.run(args, cwd=crate, stdout=subprocess.PIPE, text=True, timeout=30)
    print(result.stdout, flush=True)
    result.check_returncode()
    tests = (crate / "tests.rs").read_text()
    required = re.findall(r"^#\[test\]\nfn (\w+)\(", tests, re.M)
    seen = re.findall(r"^test batch::tests::(\w+) \.\.\. ok$", result.stdout, re.M)
    if sorted(seen) != sorted(required) or len(seen) != tests.count("#[test]"):
        raise SystemExit("Missing, ignored or unexpected Rust test")
    if negative:
        try:
            for before, after, test, reason in regressions(checks_counts, bounded_scan):
                (crate / "production.rs").write_text(original.replace(before, after))
                name = "batch::tests::" + test
                result = subprocess.run(args + ["--exact", name], cwd=crate, text=True, timeout=30,
                                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
                if (result.returncode != 101 or f"test {name} ... FAILED\n" not in result.stdout
                        or f"failed: {reason}\n" not in result.stdout):
                    raise SystemExit(f"Missing exact regression failure for {name}: {reason}\n{result.stdout}")
                print(f"Expected failure in {test} ({reason})", flush=True)
        finally:
            (crate / "production.rs").write_text(original)


def kani(work, target, crate, runner, original, selected, negative, timeout_override):
    if not target.exists():
        # Let Cargo tag the private target, so cargo clean will accept it.
        subprocess.run(["cargo", "check", "--locked", "--offline", "--lib"],
                       cwd=crate, check=True, timeout=30)
    runner.ROOT = crate
    driver = work / "tools/kani-0.69.0/bin/kani-driver"
    env = dict(os.environ, RUSTUP_TOOLCHAIN="beta-2026-12-22",
               CARGO_PROFILE_DEV_OPT_LEVEL="2",
               PATH=str(driver.parent) + os.pathsep + os.environ["PATH"])
    args = [driver, "kani", "--manifest-path", crate / "Cargo.toml", "--lib", "-j", "1"]
    names = {f"batch::proofs::{k}": v for k, v in HARNESSES.items()
             if not selected or k in selected}
    def limit(full_name):
        name = full_name.removeprefix("batch::proofs::")
        if timeout_override is not None:
            return timeout_override
        return KANI_TIMEOUTS.get(name, 30)

    groups = {}
    for full_name, covers in names.items():
        groups.setdefault(limit(full_name), {})[full_name] = covers
    for timeout, group in groups.items():
        filters = ["--exact"]
        for full_name in group:
            filters.extend(["--harness", full_name])
        runner.run_kani(target, work / f"kani-positive-{timeout}.json", args + filters, group,
                        timeout_seconds=timeout, env=env)
    controls = 0
    if negative:
        for i, (name, before, after, failure) in enumerate(MUTATIONS):
            full = "batch::proofs::" + name
            if full not in names:
                continue
            runner.check(original.count(before) == 1, f"Missing mutation site: {before}")
            (crate / "production.rs").write_text(original.replace(before, after))
            runner.run_kani(target, work / f"kani-control{i}.json",
                            args + ["--exact", "--harness", full], {full: names[full]},
                            failure, timeout_seconds=limit(full), env=env)
            controls += 1
        runner.check(controls > 0, "No mutation selected")
    print(f"Kani verified {len(names)} harnesses, reached {sum(names.values())} covers "
          f"and detected {controls} deliberate mutations", flush=True)


def comparison_table(crate, name, cases):
    """Accept only the numeric Rust observations used by this comparison."""
    table = json.loads((crate / f"{name}.json").read_text())
    measured = name == "scan"
    max_tag = 1 if measured else 2
    if not isinstance(table, list) or len(table) != cases:
        raise SystemExit(f"Incomplete Rust {name} table")
    for rounds in table:
        if not isinstance(rounds, list) or not 1 <= len(rounds) <= (2 if measured else 3):
            raise SystemExit(f"Invalid Rust {name} rounds")
        for row in rounds:
            if not isinstance(row, list) or len(row) > 3 or any(type(n) is not int for n in row):
                raise SystemExit(f"Invalid Rust {name} row")
            if measured:
                if not row or row[0] not in (1, 256, 257):
                    raise SystemExit("Invalid Rust scan consumption")
                row = row[1:]
            if any(n < 0 or n > max_tag for n in row):
                raise SystemExit(f"Invalid Rust {name} tag")
    return json.dumps(table)


def lean(work, crate, negative, bounded_scan):
    audit = script(work, "verify-lean")
    audit.SOURCES = shutil.copytree(HERE / "lean", crate / "lean")
    audit.THEOREMS = {
        "CatalogTicket": "deadline closed inTime oneStep count atMostOnce finalWord classification",
        "CatalogBatch": "defer fifo scanLimit shape bounds progress drainFifo",
        "CatalogReplies": "position singlesMatch groupShape pairing exactRanges shortSuccess",
    }
    audit.CONTROLS = [
        ("CatalogTicket", "if now < due", "if now ≤ due",
         "⊢ (if (live && if now ≤ due then true else false)"),
        ("CatalogTicket", "then .ambiguous else .unsent", "then .unsent else .ambiguous",
         "(step Word.sent Event.classify).snd = Effect.ambiguous"),
        ("CatalogBatch", "else ([], x :: xs)", "else ([], xs)",
         "full : fits limit (some bytes) x.work = false"),
        ("CatalogBatch", "(x :: tail.1, tail.2)", "(tail.1 ++ [x], tail.2)",
         "congrArg (List.cons x) (ih k"),
        ("CatalogBatch", "some _, .pipeline _ _ => false", "some _, .pipeline _ _ => true",
         "case cons.succ.succ.true.true.pipeline.some.refl"),
        ("CatalogBatch", "else gather limit xs (k+1) scan used",
         "else gather limit xs (k+1) (scan+1) used",
         "gather limit (xs ++ rest) (k + 1) (xs.length + 1) used"),
        ("CatalogReplies", "[⟨offset, count⟩]", "[⟨count, offset⟩]", "case pipeline"),
        ("CatalogReplies", "let tail := pop live xs rs", "let tail := pop live xs (r :: rs)",
         "⊢ plan live (i + 1) xs"),
    ]
    if (crate / "groups.json").is_file():
        template = (HERE / "Comparison.lean.in").read_text()
        for name, rows in [("groups", 216), ("scan", 4)]:
            trace = comparison_table(crate, name, rows)
            marker = f"__RUST_{name.upper()}__"
            if template.count(marker) != 1:
                raise SystemExit(f"Missing or duplicate {marker}")
            template = template.replace(marker, trace)
        # Historical gathers could scan the entire finite queue.
        if template.count("__SCAN_LIMIT__") != 1:
            raise SystemExit("Missing or duplicate scan limit")
        budget = "256" if bounded_scan else "(x :: xs).length"
        template = template.replace("__SCAN_LIMIT__", budget)
        (audit.SOURCES / "Comparison.lean").write_text(template)
        audit.THEOREMS["Comparison"] = "rustAgreement scanAgreement"
        audit.CONTROLS.append(("Comparison", ") 64 ", ") 1 ", "tactic 'rfl' failed"))
        if bounded_scan:
            audit.CONTROLS.append(("Comparison", "256 none", "257 none", "tactic 'rfl' failed"))
            audit.CONTROLS.append(("Comparison", "256 none", "(if x.live then 256 else 255) none",
                                   "tactic 'rfl' failed"))
    saved = sys.argv
    try:
        sys.argv = [audit.__file__, str(work / "tools")] + (["--negative"] if negative else [])
        audit.main()
    finally:
        sys.argv = saved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work", type=Path)
    parser.add_argument("--source", choices=list(HISTORICAL),
                        help="Read a pinned historical batcher from local Git instead of the checkout")
    parser.add_argument("--target-dir", type=Path,
                        help="Reuse an existing Cargo target directory (for example, a supplied warm proof target)")
    parser.add_argument("--only", choices=["audit", "rust", "kani", "lean", "compare"])
    parser.add_argument("--harness", choices=list(HARNESSES), action="append")
    parser.add_argument("--timeout-seconds", type=int,
                        help="Override the per-harness Kani timeouts for this run")
    parser.add_argument("--negative", action="store_true")
    opt = parser.parse_args()
    if opt.harness and opt.only != "kani":
        parser.error("--harness requires --only kani")
    if opt.harness and len(opt.harness) != len(set(opt.harness)):
        parser.error("Duplicate --harness")
    if opt.timeout_seconds is not None and opt.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    if opt.only == "audit" and opt.negative:
        parser.error("The source audit does not execute mutations")
    work = opt.work.resolve(strict=True)
    if work.parent != ROOT / "work" or not work.name.startswith("catalog."):
        parser.error("Use a private catalog.* directory in this checkout's work/")
    private_target = work / "target"
    if private_target.is_symlink():
        parser.error("Refusing a redirected target directory")
    if opt.target_dir is None:
        target = private_target
    else:
        if opt.target_dir.is_symlink():
            parser.error("--target-dir must be a real directory, not a symlink")
        try:
            target = opt.target_dir.resolve(strict=True)
        except FileNotFoundError:
            parser.error("--target-dir must name an existing directory")
        if not target.is_dir() or target.is_symlink():
            parser.error("--target-dir must be an existing, real directory")
    tools = work / "tools"
    os.umask(0o077)
    os.environ.update(CARGO_TARGET_DIR=str(target), TMPDIR=str(work),
                      RUSTUP_HOME=str(tools / "rustup"), CARGO_HOME=str(tools / "cargo"),
                      RUSTUP_TOOLCHAIN="1.100.1", KANI_HOME=str(tools), CARGO_BUILD_JOBS="1",
                      CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                      CARGO_PROFILE_TEST_DEBUG="0", CARGO_PROFILE_TEST_STRIP="none")
    runner = script(work, "verify-kani")
    source, checks_counts, bounded_scan = batch_source(opt.source)
    original = excerpts(source, runner.item, checks_counts, bounded_scan)
    audit(runner, original, checks_counts, bounded_scan)
    if opt.only == "audit":
        return
    with tempfile.TemporaryDirectory(dir=work, prefix="crate-") as tmp:
        crate = Path(tmp)
        stage(crate, original)
        if opt.only in (None, "rust", "compare"):
            rust(crate, original, opt.negative, checks_counts, bounded_scan)
            for name in ("groups", "scan"):
                runner.check((crate / f"{name}.json").is_file(), f"Missing Rust {name} table")
        if opt.only in (None, "lean", "compare"):
            lean(work, crate, opt.negative, bounded_scan)
        if opt.only in (None, "kani"):
            kani(work, target, crate, runner, original, opt.harness, opt.negative,
                 opt.timeout_seconds)


if __name__ == "__main__":
    main()
