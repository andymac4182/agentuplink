"""Run Kani on private Redis client methods with the workspace lockfile."""

import argparse
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
# module -> proof name -> required number of satisfiable coverage properties
PROOFS = {
    "redis-transport": {
        "words": {
            "transport_reservation": 4, "transport_withdrawals": 2,
            "transport_claim": 2, "transport_partial_refund": 2,
        },
        "error": {"transport_lost_reply": 2, "transport_script_code": 2},
        "shared": {
            "transport_dispatch": 5,
            "transport_dispatch_swap": 5,
            "transport_queued_expiry": 3,
            "transport_owed_expiry": 3,
            "transport_ready_reply": 4,
            "transport_reply_debt": 4,
            "transport_collect": 3,
            "transport_caller_loss": 2,
            "transport_caller_refusal": 1,
            "transport_caller_drop": 2,
            "transport_sent_drop": 2,
            "transport_shutdown": 4,
            "transport_notices": 3,
            "transport_drain": 4,
            "transport_terminal": 2,
            "transport_resume": 2,
            "transport_gap": 2,
            "transport_interrupted": 2,
        },
        "reply": {
            "transport_reply_budget": 5,
            "transport_reply_cursor": 2,
            "transport_nested_reply": 3,
        },
    },
    "redis-twin": {
        "capacity": {"twin_claim": 7, "twin_batch_refund": 1},
        "cancel": {"twin_hint_bounds": 2, "twin_hint_drain": 2},
        "handoff": {
            "twin_commit": 4,
            "twin_indexed": 4,
            "twin_recycle": 4,
            "twin_checkout": 3,
            "twin_lost_reply": 2,
            "twin_owned_delivery": 1,
            "twin_hint_owner": 2,
        },
        "lane": {"twin_expiry": 4},
        "script": {"twin_script_fallback": 2},
        "wire": {"twin_bulk_prefix": 4},
    },
}
TIMERS = {"twin_timer_retirement": 4, "twin_timer_withdrawal": 4, "twin_timer_priority": 3,
          "twin_reply_debt": 3}
# Mutate a private copy of the production code, never the oracle.
CONTROLS = {
    "transport_reservation": (
        "after & BYTES > self.bytes", "after & BYTES > self.bytes + 1",
        "transport admission differs from component limits",
    ),
    "transport_dispatch": (
        "if !parcel.sent.set() {\n                continue;\n            }",
        "let _ = parcel.sent.set();",
        "lost claim reached the output buffer",
    ),
    "transport_reply_debt": (
        "self.scanner.renew();", "let _ = &self.scanner;",
        "reply budget out of step with the queue",
    ),
    "transport_caller_drop": (
        "if waited && self.shared.room.left.tell() {", "if waited {",
        "incorrect cancellation wake count",
    ),
    "transport_caller_refusal": (
        "self.room.leave(Taken::share(commands, parcel.bytes.len()));", "let _ = commands;",
        "failed publication kept its reservation",
    ),
    "transport_collect": (
        "if parcel.abandoned() {", "if false {",
        "cancelled arrival kept queue credit",
    ),
    "transport_collect.bytes": (
        "if parcel.abandoned() {\n                    freed += Taken::share(parcel.commands, parcel.bytes.len());",
        "if parcel.abandoned() {\n                    freed += Taken::share(parcel.commands, parcel.bytes.len() + 1);",
        "excess byte refund",
    ),
    "transport_collect.commands": (
        "if parcel.abandoned() {\n                    freed += Taken::share(parcel.commands, parcel.bytes.len());",
        "if parcel.abandoned() {\n                    freed += Taken::share(parcel.commands + 1, parcel.bytes.len());",
        "excess command refund",
    ),
    "transport_caller_refusal.bytes": (
        "self.room.leave(Taken::share(commands, parcel.bytes.len()));",
        "self.room.leave(Taken::share(commands, parcel.bytes.len() + 1));",
        "excess byte refund",
    ),
    "transport_caller_refusal.commands": (
        "self.room.leave(Taken::share(commands, parcel.bytes.len()));",
        "self.room.leave(Taken::share(commands + 1, parcel.bytes.len()));",
        "excess command refund",
    ),
    "transport_caller_refusal.sender": (
        "parcel.back = None;\n        self.parcel = Some(parcel);",
        "self.parcel = Some(parcel);",
        "refusal retained a sender",
    ),
    "transport_caller_loss.signal": (
        "let _ = back.send(None);", "drop(back);",
        "missing explicit loss signal",
    ),
    "transport_ready_reply": (
        "if self.room.until(parcel.deadline) <= Instant::now() {",
        "if parcel.deadline <= Instant::now() {",
        "a late reply cannot confirm dispatch",
    ),
    "transport_ready_reply.sender": (
        "self.back.take() {\n            let _ = back.send(Some(self));",
        "self.back.clone() {\n            let _ = back.send(Some(self));",
        "reply retained its sender",
    ),
    "transport_drain": (
        "self.drain.fetch_min(due, Ordering::AcqRel)", "self.drain.swap(due, Ordering::AcqRel)",
        "lost earliest drain deadline",
    ),
    "transport_interrupted": (
        "Some(Err(kind)) => kind,", "Some(Err(_)) => Kind::Closed,",
        "interrupted cleanup lost protocol failure",
    ),
    "transport_resume.silent": (
        "let cause = if silent { Self::SILENT } else { Self::CLOSED };",
        "let _ = silent; let cause = Self::CLOSED;",
        "timeout lost silent admission",
    ),
    "transport_resume.repoll": (
        "Some(ended) => ended,", "Some(_) => ready!(self.step(context)),",
        "repeated terminal step",
    ),
    "transport_resume.result": (
        "Some(ended) => ended,", "Some(_) => Err(Kind::Closed),",
        "resumed cleanup lost timeout",
    ),
    "transport_gap": (
        "ending: self.ending,", "ending: false,",
        "lost FIFO rejection cutoff",
    ),
    "transport_gap.cause": (
        "self.ended = Some(ended);", "self.ended = None;",
        "interrupted cleanup lost timeout",
    ),
    "transport_terminal": (
        "self.leave(Taken::share(parcel.commands, parcel.bytes.len()));",
        "let _ = parcel.commands;",
        "terminal queue refund lost",
    ),
    "transport_shutdown": (
        "self.line.close();", "let _ = &self.line;",
        "line waiters missed shutdown",
    ),
    "twin_reply_debt": (
        "*count == 0", "*count <= 1",
        "premature reply index reuse",
    ),
    "twin_timer_withdrawal": (
        ".is_some_and(|slot| slot.target.withdrawn())", ".is_some()",
        "active hint displaced current owner",
    ),
    "twin_checkout": (
        "inner.ready.posted.store(PENDING, Ordering::Relaxed);", "let _ = &inner.ready;",
        "stale ready signal survived checkout",
    ),
    "twin_recycle": (
        "if Arc::strong_count(&cell) != 1 {", "if false {",
        "retired or shared cell entered cache",
    ),
    "twin_indexed": (
        ".mark(indexed - 1, before & SENT != 0);", ".mark(indexed - 1, before & SENT == 0);",
        "withdrawal targeted the wrong index",
    ),
    "twin_lost_reply": (
        "*cell.state.get_mut() & SENT == 0", "*cell.state.get_mut() & SENT != 0",
        "dispatch ambiguity lost",
    ),
    "twin_expiry": (
        "*reply = None;", "let _ = reply;",
        "expiry did not release exactly one producer",
    ),
}


# A qualified key selects another mutation of the same harness.
REQUEST_CONTROLS = {
    "transport_caller_refusal.sender", "transport_caller_loss.signal", "transport_ready_reply.sender",
}


def control_harness(control):
    return control.partition(".")[0]


def item(source, header):
    """Copy a rustfmt-formatted item up to its matching indentation."""
    check(source.splitlines().count(header) == 1, f"Missing or ambiguous item: {header}")
    start = source.index("\n" + header + "\n") + 1
    close = "\n" + header[:len(header) - len(header.lstrip())] + "}"
    end = source.index(close + "\n", start) + len(close)
    return source[start:end]


def stage_transitions(crate):
    """Use the original transitions with observable returns or resource drops."""
    if crate.name == "redis-twin":
        source = (crate / "src/lane.rs").read_text()
        headers = ("pub(crate) enum Group {", "pub(crate) enum Target {", "impl Target {")
        (crate / "proof-target.rs").write_text("\n\n".join(item(source, h) for h in headers))
        driver = (crate / "src/driver.rs").read_text()
        timers = [
            item(driver, "struct Slot {"),
            "impl Driver {",
            item(driver, "    fn withdraw(&mut self, id: usize, sent: bool) {"),
            item(driver, "    fn expire(&mut self, now: Instant, left: &mut usize) {"),
            "}",
        ]
        (crate / "proof-time.rs").write_text("\n\n".join(timers))
        read = item(driver, "    fn read(")
        (crate / "proof-read.rs").write_text("impl Driver {\n" + read + "\n}\n")
        commit = item(source, "    pub fn commit_at(&self, waiting: Option<usize>, active: usize) -> bool {")
        handoff = (crate / "src/handoff.rs").read_text()
        exchange = item(handoff, "pub(crate) struct Exchange<C: AsRef<Cache>> {")
        producer = item(handoff, "impl Producer {") + "\n"
        checkout = [
            exchange,
            item(handoff, "struct Cell {"),
            item(handoff, "impl std::ops::Deref for Producer {"),
            "impl Producer {",
            item(producer, "    fn cell(&self) -> &Cell {"),
            item(producer, "    pub fn commit_at(&self, waiting: Option<usize>, active: usize) -> bool {"),
            "}",
            "impl Cache {",
            item(handoff,
                 "    pub fn checkout(self: &Arc<Self>, permit: Permit<'_>, n: usize) -> (Ticket<'_>, Producer) {"),
            "}",
        ]
        (crate / "proof-checkout.rs").write_text("\n\n".join(checkout))
        transfer = [
            item(handoff, "pub struct Response {"),
            exchange,
            item(handoff, "impl Exchange<&Arc<Cache>> {"),
            "impl<C: AsRef<Cache>> Exchange<C> {",
            item(handoff, "    fn recycle(&mut self) {"),
            "}",
            item(handoff, "impl<C: AsRef<Cache>> Drop for Exchange<C> {"),
            "impl Cache {",
            item(handoff, "    fn store(&self, mut cell: Arc<Cell>) {"),
            "}",
        ]
        (crate / "proof-cache.rs").write_text("\n\n".join(transfer))
        withdraw = item(handoff, "    fn withdraw(&self) {")
        (crate / "proof-commit.rs").write_text(
            "impl Request {\n" + commit + "\n}\nimpl Indexed {\n" + withdraw + "\n}\n"
        )
    else:
        source = (crate / "src/shared.rs").read_text()
        request = (crate / "src/request.rs").read_text()

        def write(name, *blocks):
            (crate / f"proof-{name}.rs").write_text("\n\n".join(blocks) + "\n")

        def shared(header):
            return item(source, "    " + header + " {")

        def caller(header):
            return item(request, "    pub(crate) " + header + " {")

        answer = "type Answer = Option<Box<Parcel>>;"
        check(request.splitlines().count(answer) == 1, "Unexpected reply channel item")
        write("parcel", answer, item(request, "impl Parcel {"), item(request, "impl Drop for Parcel {"))
        write("mail", item(source, "enum Mail {"))
        write("clock",
              "impl Room {",
              shared("fn shorten(&self, deadline: Instant) -> bool"),
              shared("fn drain_deadline(&self) -> Option<Instant>"),
              shared("fn decode_deadline(&self, due: u64) -> Option<Instant>"),
              shared("fn until(&self, deadline: Instant) -> Instant"),
              shared("fn check_drain(&self) -> Result<(), Kind>"),
              shared("fn finish(&self, result: Result<(), Kind>)"),
              "}")
        deliver = shared("fn deliver(&self, parcel: Box<Parcel>)")
        owed = item(source, "struct Owed {")
        write("driver",
              item(request, "pub(crate) struct Parcel {"), owed,
              "impl Driver {",
              shared("fn gather(&mut self)"),
              shared("fn expire(&mut self, now: Instant)"),
              deliver, "}")
        write("replies",
              owed, "impl Driver {",
              shared("fn answer(&mut self, mut rest: &[u8]) -> Result<(), Violation>"),
              shared("fn settle(&mut self, now: Instant) -> Option<Box<Parcel>>"),
              shared("fn progress(&mut self, now: Option<Instant>)"),
              deliver, "}")
        write("caller",
              item(request, "pub(crate) struct Caller {"),
              "impl Caller {",
              caller("async fn come_back(&mut self) -> Option<&mut Parcel>"),
              caller("fn hand_over(&mut self, deadline: Instant) -> Option<Box<Parcel>>"),
              caller("fn had_left(&self) -> bool"),
              caller("fn withdraw(&self) -> bool"),
              caller("fn put_back(&mut self, mut parcel: Box<Parcel>)"),
              caller("fn parcel_mut(&mut self) -> Option<&mut Parcel>"),
              "}", "impl Room {",
              shared("async fn enter(&self, commands: usize, bytes: usize, deadline: Instant) -> Result<(), Error>"),
              "}",
              item(source, "struct Waits<'a> {"),
              item(source, "impl Drop for Waits<'_> {"),
              "impl Shared {",
              shared("fn publish(&self, mail: Mail) -> Result<(), Mail>"),
              shared("pub async fn run(&self, request: Request, deadline: Instant) -> Result<Reply, Error>"),
              "}")
        write("mailbox",
              "impl Room {",
              shared("fn leave(&self, share: u64)"),
              shared("fn reject(&self, parcel: Box<Parcel>, timed_out: bool)"),
              shared("fn reject_mail(&self, mail: Mail, timed_out: bool, ending: &mut bool)"),
              shared("fn queue_failure(&self) -> Kind"),
              shared("fn close(&self, silent: bool)"),
              "}", "impl Driver {",
              shared("fn collect(&mut self, context: &mut Context<'_>)"),
              "}")
        publishers = "struct Publishers(OnceLock<Remaining>);"
        check(source.splitlines().count(publishers) == 1, "Unexpected publication guard")
        write("shutdown",
              publishers, item(source, "struct Remaining {"),
              item(source, "impl Drop for Publishers {"), owed,
              item(source, "fn poll_last<T>(mailbox: &mut UnboundedReceiver<T>, context: &mut Context<'_>) -> Poll<Option<T>> {"),
              "impl<S> Driver<S> {",
              shared("fn end(&mut self, ended: &Result<(), Kind>, context: &mut Context<'_>) -> Poll<()>"),
              "}", item(source, "impl<S> Drop for Driver<S> {"),
              item(source, "impl<S: AsyncRead + AsyncWrite + Unpin> Future for Driver<S> {"))


def stage(work):
    """Copy only the two clients. Preserve workspace membership for --locked."""
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(ROOT / name, work / name)
    for name in ("vendor", ".cargo"):
        (work / name).symlink_to(ROOT / name, target_is_directory=True)
    crates = work / "crates"
    crates.mkdir()
    for src in (ROOT / "crates").iterdir():
        dst = crates / src.name
        if src.name not in PROOFS:
            dst.symlink_to(src, target_is_directory=True)
            continue
        dst.mkdir()
        for name in ("Cargo.toml", "README.md", "tests"):
            (dst / name).symlink_to(src / name)
        shutil.copytree(src / "src", dst / "src")
        stage_transitions(dst)
        proofs = HERE / "kani" / src.name
        if {p.stem for p in proofs.glob("*.rs")} != set(PROOFS[src.name]):
            raise SystemExit(f"Proof inventory mismatch for {src.name}")
        for module in PROOFS[src.name]:
            proof = proofs / f"{module}.rs"
            with (dst / "src" / proof.name).open("a") as source:
                # Ordinary child modules can inspect private state. No
                # conditional compilation or source edits in the checkout.
                path = json.dumps(str(proof), ensure_ascii=False)
                source.write(f'\n#[path = {path}]\nmod proofs;\n')


def check(condition, message):
    if not condition:
        raise SystemExit(message)


# Kani 0.69 exports successful checks as a count and all other results as
# property IDs. An ID alone cannot tell us that a helper was irrelevant.
# Do not grant a positive result with an unreachable check in any function.
UNRESOLVED = {"undetermined", "error", "unknown", "other"}
ORACLE_ID = re.compile(r"(?:^|\.)(assertion|panic)\.[0-9]+\Z")
COVER_ID = re.compile(r"(?:^|\.)cover\.[0-9]+\Z")
UNSUPPORTED_ID = re.compile(r"(?:^|\.)unsupported_construct\.[0-9]+\Z")
DIAGNOSTIC = re.compile(
    r"unwind|unsupported|not (?:currently )?supported|undefined function|missing definition",
    re.IGNORECASE,
)


def unique_ids(ids, name):
    check(isinstance(ids, list) and all(isinstance(i, str) and i for i in ids)
          and len(ids) == len(set(ids)), f"Invalid or duplicate property ID in {name}")


def validate_harness(h, expected, negative):
    name = h["name"]
    kind = h["outcome"]["kind"]
    check(kind == "COMPLETED", f"{name} did not complete ({kind})")
    check(h["has_refcount_caveat"] is False and h["attributes"]["kind"] == "Proof"
          and h["attributes"]["should_panic"] is False,
          f"Unexpected proof mode or reference-count caveat in {name}")
    check(h["warnings_truncated"] == 0 and h["warnings"] == [],
          f"Verifier warnings in {name}: {h['warnings']}")
    checks, covers = h["checks"], h["covers"]
    for bucket, fields in ((checks, {"success", "failure"}), (covers, {"satisfied", "unsatisfiable"})):
        check(set(bucket) == fields | {"total", "unreachable"} | UNRESOLVED
              and all(bucket[k] == [] for k in UNRESOLVED), f"Unresolved or unknown results in {name}")
    for count in (h["n_properties"], h["n_failed"], checks["total"], checks["success"], covers["total"]):
        check(type(count) is int and count >= 0, f"Invalid property count in {name}")
    dead = checks["unreachable"]
    failed = checks["failure"]
    cover_ids = covers["satisfied"] + covers["unsatisfiable"] + covers["unreachable"]
    check(h["n_properties"] == checks["total"] + covers["total"]
          and checks["total"] == checks["success"] + len(dead) + len(failed)
          and covers["total"] == len(cover_ids) == expected > 0,
          f"Inconsistent property counts in {name}")

    # A SUCCESS here means the guard against an unsupported operation
    # held. A failed, inconclusive or missing guard invalidates both modes.
    guards, failures = h["unsupported_constructs"], h["failed_properties"]
    check(isinstance(guards, list) and isinstance(failures, list), f"Malformed diagnostics in {name}")
    for guard in guards:
        check(guard["class"] == "unsupported_construct" and UNSUPPORTED_ID.search(guard["id"])
              and guard["status"] == "SUCCESS",
              f"Unsupported operation in {name}: {guard['id']} ({guard['status']})")
    guard_ids = [p["id"] for p in guards]
    unique_ids(guard_ids + dead + failed + cover_ids, name)
    check(all(COVER_ID.search(i) for i in cover_ids), f"Non-cover diagnostic in coverage for {name}")
    check(checks["success"] >= len(guards), f"Missing unsupported-operation guard in {name}")

    check(h["n_failed"] == len(failures) == len(failed)
          and {p["id"] for p in failures} == set(failed), f"Inconsistent failures in {name}")
    for p in failures:
        # A control can trip multiple Rust assertions. Never let the one
        # we wanted mask a broken unwind bound or unsupported operation.
        marker = ORACLE_ID.search(p["id"])
        check(marker and marker[1] == p["class"] and p["status"] == "FAILURE"
              and not DIAGNOSTIC.search(p["description"]),
              f"Collateral failure in {name}: {p['id']} {p['description']}")

    if negative is None:
        check(h["outcome"]["verdict"] == "SUCCESS" and h["failure_kind"] == "NONE"
              and not failed and checks["success"] > len(guards), f"No clean proof in {name}")
        check(not dead, f"Unreachable checks in {name}: {dead}")
        check(len(covers["satisfied"]) == expected, f"Missing or unreachable coverage in {name}")
    else:
        failure_kind = "PANICS_ONLY" if all(p["class"] == "panic" for p in failures) else "OTHER"
        messages = {negative, f'"{negative}"', f"assertion failed: {negative}"}
        check(h["outcome"]["verdict"] == "FAILURE" and h["failure_kind"] == failure_kind
              and any(p["description"] in messages for p in failures),
              f"Expected specific counterexample: {negative}")
        # A deliberate failure can stop later assertions and covers. They
        # earn no credit. Even here reject unclassified dead diagnostics.
        check(all(ORACLE_ID.search(i) for i in dead), f"Unreachable diagnostics in {name}: {dead}")


def validate(report, expected, negative):
    try:
        validate_report(report, expected, negative)
    except (KeyError, TypeError, AttributeError) as exc:
        raise SystemExit(f"Malformed Kani report: {exc}") from exc

    # Only print results after validating every harness and the summary.
    for h in report["harnesses"]:
        name = h["name"]
        if h["unsupported_constructs"]:
            ids = [p["id"] for p in h["unsupported_constructs"]]
            print(f"{name} discharged unsupported-operation guards: {ids}", flush=True)
        if negative is not None:
            if h["checks"]["unreachable"]:
                print(f"{name} mutation only, unreachable checks not credited: "
                      f"{h['checks']['unreachable']}", flush=True)
            print(f"Expected counterexample confirmed in {name}", flush=True)
        else:
            print(f"{name} passed, {expected[name]} covers reached", flush=True)


def validate_report(report, expected, negative):
    check(report["schema_version"] == "0.1.0", "Unexpected Kani report format")
    check(report["run_state"] == "COMPLETE" and report["outcome"]["kind"] == "COMPLETED",
          "Incomplete Kani run")
    check(report["tools"]["kani"] == "0.69.0", "Unexpected Kani version")
    check(report["tools"]["cbmc"].startswith("6.11.0 "), "Unexpected CBMC version")
    check(report["tools"]["rustc"] == "1.102.0-beta.1 (0330530c0 2026-12-21)",
          "Unexpected Kani Rust compiler")
    config = report["configuration"]["checks"]
    for name in ("memory_safety", "overflow", "unwinding", "undefined_function", "assertion_reach_checks"):
        check(config[name] is True, f"Missing check: {name}")
    check(config["prove_safety_only"] is False, "Assertions must be enabled")
    check(report["configuration"]["cbmc_args"] == [], "Unexpected CBMC overrides")
    harnesses = report["harnesses"]
    check(len(harnesses) == len(expected) and {h["name"] for h in harnesses} == set(expected),
          "Missing, duplicate or unexpected Kani harness")
    check(expected and (negative is None or (len(expected) == 1 and negative)),
          "Expected a positive inventory or a single mutation")
    for h in harnesses:
        validate_harness(h, expected[h["name"]], negative)
    check(report["summary"] == {
        "total": len(harnesses),
        "successful": len(harnesses) if negative is None else 0,
        "failed": int(negative is not None),
        "checks_total": sum(h["checks"]["total"] for h in harnesses),
        "checks_success": sum(h["checks"]["success"] for h in harnesses),
        "covers_total": sum(h["covers"]["total"] for h in harnesses),
        "covers_satisfied": sum(len(h["covers"]["satisfied"]) for h in harnesses),
    }, "Inconsistent Kani summary")


def run_kani(target, report, args, expected, negative=None, *, timeout_seconds, env=None):
    check(shutil.disk_usage(target).free > 7 * 2**30, "Need 7 GiB available before checking")
    args.extend([
        "--target-dir", target, "--output-format", "terse", "-Z", "export-json",
        "--export-json", report, "-Z", "unstable-options",
        "--harness-timeout", f"{timeout_seconds}s",
    ])
    if negative:
        print(f"Checking a deliberate mutation. Expecting: {negative}", flush=True)
    result = subprocess.run(args, cwd=ROOT, check=False, env=env)
    check(report.is_file(), f"Missing Kani report for {report.stem}")
    check(result.returncode == int(negative is not None),
          f"Unexpected verifier status for {report.stem}: {result.returncode}")
    validate(json.loads(report.read_text()), expected, negative)


def inventory(crate, selected):
    return {
        f"{module}::proofs::{name}": count
        for module, harnesses in PROOFS[crate].items()
        for name, count in harnesses.items()
        if not selected or name in selected
    }


def verify(driver, target, work, suite, expected, *, timeout_seconds, selected, mutate=None):
    report = work / f"{suite}-{mutate or 'positive'}.json"
    env = None
    if suite == "timers":
        # Compile the actual deadline index against an ordered tick type.
        package = work / "crates/redis-twin"
        args = [driver, HERE / "timers.rs"]
        env = dict(os.environ, RUSTFLAGS="--edition=2024 --check-cfg=cfg(test)",
                   TWIN_TRANSITIONS=str(package))
    else:
        package = work / "crates" / suite
        args = [driver, "kani", "--manifest-path", work / "Cargo.toml", "-p", suite, "--lib"]
    if mutate is None:
        if selected:
            args.append("--exact")
            for name in expected:
                args.extend(["--harness", name])
        run_kani(target, report, args, expected, timeout_seconds=timeout_seconds, env=env)
        return
    old, new, negative = CONTROLS[mutate]
    full, = (name for name in expected if name.split("::")[-1] == control_harness(mutate))
    module = "driver" if suite == "timers" else full.split("::")[0]
    if mutate in REQUEST_CONTROLS:
        module = "request"
    print(f"Control {mutate} in {module}.rs", flush=True)
    file = package / "src" / f"{module}.rs"
    text = file.read_text()
    check(text.count(old) == 1, "Missing or ambiguous mutation site")
    args.extend(["--exact", "--harness", full])
    try:
        file.write_text(text.replace(old, new))
        stage_transitions(package)
        run_kani(target, report, args, {full: expected[full]}, negative,
                 timeout_seconds=timeout_seconds, env=env)
    finally:
        file.write_text(text)
        stage_transitions(package)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tools", type=Path, help="Directory populated by install.sh")
    parser.add_argument("--negative", action="store_true", help="Also check the client mutations")
    parser.add_argument("--control", action="append", choices=CONTROLS, default=[],
                        help="Limit --negative to named mutations of the selected harnesses (repeatable)")
    parser.add_argument("--crate", choices=PROOFS, help="Check just this client")
    parser.add_argument("--harness", action="append", default=[],
                        help="Check a named harness, e.g. transport_claim (repeatable)")
    parser.add_argument("--timeout-seconds", type=int, default=45,
                        help="Solver wall time per harness, including controls (default 45)")
    options = parser.parse_args()
    if options.timeout_seconds < 1:
        parser.error("--timeout-seconds must be positive")
    print(f"Per-harness timeout: {options.timeout_seconds}s", flush=True)
    tools = options.tools.resolve()
    kani = tools / "kani-0.69.0/bin"
    driver = kani / "kani-driver"
    check("CARGO_TARGET_DIR" in os.environ, "Set CARGO_TARGET_DIR to a dedicated build directory")
    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    check(not target.is_relative_to(ROOT), "Use a target outside the checkout")
    target.mkdir(parents=True, exist_ok=True)
    os.environ.update(
        RUSTUP_HOME=str(tools / "rustup"),
        RUSTUP_TOOLCHAIN="beta-2026-12-22",
        KANI_HOME=str(tools),
        PATH=str(kani) + os.pathsep + os.environ["PATH"],
        CARGO_TARGET_DIR=str(target),
        CARGO_PROFILE_DEV_DEBUG="0", CARGO_PROFILE_TEST_DEBUG="0", CARGO_INCREMENTAL="0",
        CARGO_BUILD_JOBS="1",
    )
    crates = [options.crate] if options.crate else list(PROOFS)
    registered = [n for modules in PROOFS.values() for group in modules.values() for n in group]
    registered.extend(TIMERS)
    check(len(registered) == len(set(registered)), "Duplicate Kani harness name")
    check({control_harness(c) for c in CONTROLS}.issubset(registered), "Control without a matching harness")
    check(REQUEST_CONTROLS.issubset(CONTROLS), "Unknown request control")
    selected = set(options.harness)
    groups = {c: inventory(c, selected) for c in crates}
    if "redis-twin" in crates:
        groups["timers"] = {n: c for n, c in TIMERS.items() if not selected or n in selected}
    names = [n.split("::")[-1] for group in groups.values() for n in group]
    if selected and sorted(options.harness) != sorted(names):
        parser.error("Unknown, duplicate or out-of-scope --harness")
    controls = [(suite, control) for suite, group in groups.items() for full in group
                for control in CONTROLS if options.negative and control_harness(control) == full.split("::")[-1]
                and (not options.control or control in options.control)]
    if options.control and sorted(options.control) != sorted(name for _, name in controls):
        parser.error("Use --negative and select each control exactly once within the chosen harnesses")
    if options.negative and not controls:
        parser.error("No negative control for the selected harnesses")
    with tempfile.TemporaryDirectory(prefix="redis-kani-", dir=target) as tmp:
        work = Path(tmp)
        stage(work)
        for suite, group in groups.items():
            if group:
                verify(driver, target, work, suite, group, timeout_seconds=options.timeout_seconds,
                       selected=selected)
        for suite, name in controls:
            verify(driver, target, work, suite, groups[suite], timeout_seconds=options.timeout_seconds,
                   selected=selected, mutate=name)
    counts = [count for group in groups.values() for count in group.values()]
    print(f"Kani verified {len(counts)} harness{'es' if len(counts) != 1 else ''}, "
          f"reached {sum(counts)} covers and detected {len(controls)} deliberate "
          f"mutation{'s' if len(controls) != 1 else ''}")


if __name__ == "__main__":
    main()
