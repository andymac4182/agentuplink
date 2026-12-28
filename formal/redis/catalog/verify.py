"""Check the catalog batcher in an isolated, dependency-free crate."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BATCH = ROOT / "crates/tunnel-catalog/src/redis/batch.rs"
DIGEST = "4e5f3abb58c4c52562589e178a386e9237fd45a513acff3892f76434fd30b699"
# Original scripts from 541dd60d. Reuse their checks without copying a second
# version of the client proof suite into this tree.
PINS = {
    "verify-kani": "5a4897aeef1d05e1fb38ba9546c0837021777712bc8fe6e2b7970f76cf525e2b",
    "verify-lean": "5ec8a3340b992a2e60a4af52d48e8a9ffefcb6eab07bf2c6971f60e3e6ca1b7e",
}

HARNESSES = {
    "ticket": 4,
    "admission": 6,
    "fifo::boundary": 2,
    "reply_pair": 4,
    "first_poll": 2,
    "reset": 2,
    "pipeline_range": 2,
    "coalesced": 2,
    "follower": 3,
    "fifo::live_pipeline": 2,
    "fifo::refused_pipeline": 2,
}
MUTATIONS = [
    ("ticket", "Self::WAITING, outcome,", "Self::WAITING, Self::WAITING,",
     "ticket lost the winner"),
    ("ticket", "== Ticket::SENT", "== Ticket::GIVEN_UP",
     "incorrect ambiguity"),
    ("admission", "Instant::now() < deadline", "Instant::now() <= deadline",
     "wrong admission"),
    ("reply_pair", "replies.into_iter().rev()", "replies.into_iter()",
     "reply moved to another owner"),
    ("fifo::boundary", "Some(first) => Some(first)", "Some(_) => waiting.recv().await",
     "deferred range overtaken"),
    ("reset", "batches.ticket = Arc::default()", "drop(Arc::clone(&batches.ticket))",
     "stale ticket before first poll"),
    ("pipeline_range", "send_packed_commands(pipeline, *offset, *count)",
     "send_packed_commands(pipeline, 0, *count)", "changed pipeline range"),
    ("coalesced", "for one in work {", "for one in work.into_iter().rev() {",
     "changed FIFO order"),
    ("first_poll", "Poll::Ready(future.as_mut().poll(context))",
     "let _ = future.as_mut().poll(context); Poll::Ready(future.as_mut().poll(context))",
     "repolled the handoff"),
    ("follower", "if leaves(&next) {", "if next.ticket.settle(Ticket::SENT) {",
     "wrong second admission"),
    ("fifo::live_pipeline", "let mut bytes = first.work.size();", "let mut bytes = Some(0);",
     "pipeline went with successor"),
    ("fifo::refused_pipeline", "bytes = Some(0);", "bytes = None;", "lost pipeline boundary"),
]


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


def excerpts(src, item):
    """All source spans below come from the previously pinned file."""
    def span(start, end):
        if src.count(start) != 1 or src.count(end) != 1:
            raise SystemExit(f"Ambiguous or missing span: {start!r} .. {end!r}")
        return src[src.index(start):src.index(end, src.index(start))].rstrip()

    return "\n".join([
        span("const COMMANDS:", "/// Commands that wait here."),
        span("#[derive(Default)]\nstruct Ticket", "/// One physical connection,"),
        "impl BatchedConnection {",
        item(src, "    pub(super) fn send_before(&mut self, deadline: Instant) {"),
        item(src, "    pub(super) fn has_sent(&self) -> bool {"),
        "}",
        "#[cfg(test)]",
        item(src, "impl Batches {"),
        # Instantiate the same two bodies for shared and inline tickets.
        "macro_rules! queue_methods { () => {",
        item(src, "async fn next("),
        item(src, "fn gather("),
        "} }",
        "queue_methods!();",
        span("async fn poll_once<", "async fn next("),
        # Factor send at the external select. Keep its original work/reply
        # split, request and delivery branch, including reverse pop order.
        "#[cfg(test)]",
        "async fn send(connection: MultiplexedConnection, batch: Vec<Waiting>) -> bool {",
        span("    let (work, replies):", "    let results = tokio::select!"),
        "    distribute(replies, request(connection, work).await)",
        "}",
        "fn distribute<G>(replies: Vec<oneshot::Sender<RedisResult<G>>>,",
        "                 results: RedisResult<Vec<G>>) -> bool {",
        span("    match results {", "/// The values of each piece of work."),
        item(src, "async fn request("),
    ]) + "\n"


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


def rust(crate):
    def check(*args):
        subprocess.run(args, cwd=crate, check=True, timeout=30)

    version = subprocess.check_output(["rustc", "--version"], cwd=crate, text=True).strip()
    if not version.startswith("rustc 1.100.1 "):
        raise SystemExit(f"Unexpected project toolchain: {version}")
    print(version, flush=True)
    check("rustfmt", "--edition", "2024", "--check", *sorted((HERE / "rust").glob("*.rs")))
    check("cargo", "clippy", "--locked", "--offline", "--all-targets", "--", "-D", "warnings")
    check("cargo", "test", "--locked", "--offline", "--lib", "--", "--test-threads=1")


def kani(work, crate, runner, original, selected, negative):
    target = work / "target"
    if not target.exists():
        # Let Cargo tag the private target, so cargo clean will accept it.
        subprocess.run(["cargo", "check", "--locked", "--offline", "--lib"],
                       cwd=crate, check=True, timeout=30)
    runner.ROOT = crate
    driver = work / "tools/kani-0.69.0/bin/kani-driver"
    env = dict(os.environ, RUSTUP_TOOLCHAIN="beta-2026-12-22",
               PATH=str(driver.parent) + os.pathsep + os.environ["PATH"])
    args = [driver, "kani", "--manifest-path", crate / "Cargo.toml", "--lib", "-j", "1"]
    names = {f"batch::proofs::{k}": v for k, v in HARNESSES.items()
             if not selected or k in selected}
    filters = ["--exact"] if selected else []
    if selected:
        for name in names:
            filters.extend(["--harness", name])
    runner.run_kani(target, crate / "original.json", args + filters, names,
                    timeout_seconds=30, env=env)
    controls = 0
    if negative:
        for i, (name, before, after, failure) in enumerate(MUTATIONS):
            full = "batch::proofs::" + name
            if full not in names:
                continue
            runner.check(original.count(before) == 1, f"Missing mutation site: {before}")
            (crate / "production.rs").write_text(original.replace(before, after))
            runner.run_kani(target, crate / f"control{i}.json",
                            args + ["--exact", "--harness", full], {full: names[full]},
                            failure, timeout_seconds=30, env=env)
            controls += 1
        runner.check(controls > 0, "No mutation selected")
    print(f"Kani verified {len(names)} harnesses, reached {sum(names.values())} covers "
          f"and detected {controls} deliberate mutations", flush=True)


def lean(work, crate, negative):
    audit = script(work, "verify-lean")
    audit.SOURCES = shutil.copytree(HERE / "lean", crate / "lean")
    audit.THEOREMS = {
        "CatalogTicket": "deadline closed inTime oneStep count atMostOnce finalWord classification",
        "CatalogBatch": "defer fifo shape bounds progress drainFifo",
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
         "case cons.succ.true.true.pipeline.some.refl"),
        ("CatalogReplies", "[⟨offset, count⟩]", "[⟨count, offset⟩]", "case pipeline"),
        ("CatalogReplies", "let tail := pop live xs rs", "let tail := pop live xs (r :: rs)",
         "⊢ plan live (i + 1) xs"),
    ]
    if (crate / "groups.json").is_file():
        trace = (crate / "groups.json").read_text()
        if not re.fullmatch(r"[012 ,\[\]]+", trace) or len(json.loads(trace)) != 216:
            raise SystemExit("Incomplete or invalid Rust batch table")
        template = (HERE / "Comparison.lean.in").read_text()
        if template.count("__RUST_GROUPS__") != 1:
            raise SystemExit("Missing comparison table marker")
        (audit.SOURCES / "Comparison.lean").write_text(template.replace("__RUST_GROUPS__", trace))
        audit.THEOREMS["Comparison"] = "rustAgreement"
        audit.CONTROLS.append(("Comparison", "64 none", "1 none",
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
    parser.add_argument("--only", choices=["rust", "kani", "lean", "compare"])
    parser.add_argument("--harness", choices=list(HARNESSES), action="append")
    parser.add_argument("--negative", action="store_true")
    opt = parser.parse_args()
    if opt.harness and opt.only != "kani":
        parser.error("--harness requires --only kani")
    if opt.harness and len(opt.harness) != len(set(opt.harness)):
        parser.error("Duplicate --harness")
    if opt.only == "rust" and opt.negative:
        parser.error("Mutation controls require Kani or Lean")
    work = opt.work.resolve(strict=True)
    if work.parent != ROOT / "work" or not work.name.startswith("catalog."):
        parser.error("Use a private catalog.* directory in this checkout's work/")
    if (work / "target").is_symlink():
        parser.error("Refusing a redirected target directory")
    tools = work / "tools"
    os.umask(0o077)
    os.environ.update(CARGO_TARGET_DIR=str(work / "target"), TMPDIR=str(work),
                      RUSTUP_HOME=str(tools / "rustup"), CARGO_HOME=str(tools / "cargo"),
                      RUSTUP_TOOLCHAIN="1.100.1", KANI_HOME=str(tools), CARGO_BUILD_JOBS="1",
                      CARGO_NET_OFFLINE="true", CARGO_INCREMENTAL="0", CARGO_PROFILE_DEV_DEBUG="0",
                      CARGO_PROFILE_TEST_DEBUG="0")
    runner = script(work, "verify-kani")
    runner.check({m[0] for m in MUTATIONS} == set(HARNESSES), "Check mutation inventory")
    original = excerpts(pinned(BATCH, DIGEST), runner.item)
    print(f"Checked batch.rs SHA-256 {DIGEST}", flush=True)
    with tempfile.TemporaryDirectory(dir=work, prefix="crate-") as tmp:
        crate = Path(tmp)
        stage(crate, original)
        if opt.only in (None, "rust", "compare"):
            rust(crate)
            runner.check((crate / "groups.json").is_file(), "Missing Rust batch table")
        if opt.only in (None, "lean", "compare"):
            lean(work, crate, opt.negative)
        if opt.only in (None, "kani"):
            kani(work, crate, runner, original, opt.harness, opt.negative)


if __name__ == "__main__":
    main()
