"""Stage the REDIS-RS-07 standalone crate and reuse the Redis Kani verifier."""

import argparse
import os
from pathlib import Path
import re
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CLIENT = ROOT / "crates/redis-transport/src"
REFERENCE = "53dcdcb5ce72cd821e4f8cc7dafa946850f83907"


def reference(name):
    """Read the reviewed verifier and fixtures from local Git, even after integration."""
    return subprocess.check_output(
        ["git", "--no-replace-objects", "show", f"{REFERENCE}:formal/redis/{name}"],
        cwd=ROOT, env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )


def verifier():
    path = HERE.parent / "verify-kani.py"
    scope = {"__name__": "redis_kani", "__file__": str(path)}
    exec(compile(reference(path.name), str(path), "exec"), scope)
    return scope


support = verifier()
item, check = support["item"], support["check"]
PROOFS = {"budget.rs": "", "scanner.rs": "reply::", "shared.rs": "shared::", "leased.rs": "leased::"}

# Fully qualified name -> expected satisfiable covers. Keep the inventory
# independent of both the source scan and the verifier's exported results.
COVERS = {
    "reply::held_open": 2, "reply::integer_cut": 4, "reply::pair": 2, "reply::pipeline": 6,
    "reply::array": 6, "reply::shapes": 5, "reply::exhausted_values": 2, "reply::suffix": 6,
    "reply::bulk_header": 5, "reply::read_cap": 5, "reply::clipped_child": 2,
    "shared::silent": 4, "shared::neighbour": 3,
    "leased::blocked": 3, "leased::flush": 5, "leased::three": 2, "dispatch": 2,
}

SUFFIX_CHECK = """        if owed > 1 {
            let later = owed - 1;
            if later > self.bytes / LEAST || later > self.values {
                return Err(Violation::Limit);
            }
        }
"""
READ_CAP = "let input = &input[..input.len().min(self.bytes)];"


def ignore_debt(prefix, harness="reply::suffix", reason="impossible reply suffix admitted"):
    """Change just one of the three real exits to whole."""
    site = prefix + "return self.whole(at, owed);"
    return harness, "reply.rs", site, site.replace("at, owed", "at, 1"), reason


# Each mutation applies to one staged production item, never to a proof.
# The last field identifies the required failing assertion.
CONTROLS = {
    "old_whole": (
        "reply::held_open", "reply.rs", SUFFIX_CHECK,
        "        let _ = owed;\n", "waited for another marker",
    ),
    "old_values": (
        "reply::exhausted_values", "reply.rs", SUFFIX_CHECK,
        "        if self.bytes == 0 && owed > 1 {\n            return Err(Violation::Limit);\n        }\n",
        "waited after last value slot",
    ),
    "fast_exit": ignore_debt(
        "at += end;\n                        if self.value_ends() {\n                            ",
        "reply::held_open", "waited for another marker",
    ),
    "number_exit": ignore_debt(
        "if ended {\n                        if self.value_ends() {\n                            ",
    ),
    "text_body_exit": ignore_debt("if self.value_ends() {\n                        "),
    "one_slot": (
        "reply::suffix", "reply.rs", "later > self.values", "self.values == 0",
        "impossible reply suffix admitted",
    ),
    "one_byte": (
        "reply::suffix", "reply.rs", "later > self.bytes / LEAST", "self.bytes == 0",
        "impossible reply suffix admitted",
    ),
    "reject_min_bytes": (
        "reply::suffix", "reply.rs", "later > self.bytes / LEAST", "later >= self.bytes / LEAST",
        "possible reply suffix rejected",
    ),
    "reject_min_slots": (
        "reply::suffix", "reply.rs", "later > self.values", "later >= self.values",
        "possible reply suffix rejected",
    ),
    "charge_later": (
        "reply::suffix", "reply.rs", SUFFIX_CHECK,
        SUFFIX_CHECK.replace("            }\n", "            }\n            self.values -= later;\n"),
        "suffix charged at admission",
    ),
    "reject_prepaid": (
        "reply::suffix", "reply.rs", "if at >= self.bytes {",
        "if at >= self.bytes || (self.depth > 0 && owed > 1 && self.values == 0) {",
        "rejected prepaid prefix",
    ),
    "free_children": (
        "reply::array", "reply.rs", "self.values.checked_sub(count)", "self.values.checked_sub(0)",
        "wrong value charge",
    ),
    "short_trailer": (
        "reply::bulk_header", "reply.rs", "let overhead = at.checked_add(2)", "let overhead = at.checked_add(1)",
        "waited for impossible bulk trailer",
    ),
    "charge_trailer": (
        "reply::bulk_header", "reply.rs", "let left = self.fits(value, 1, overhead)?;",
        "let left = self.fits(value, 1, overhead)?;\n                            self.bytes -= 2;",
        "bulk trailer charged early",
    ),
    "unclipped": (
        "reply::read_cap", "reply.rs", READ_CAP, "", "read beyond remaining cap",
    ),
    "original_cap": (
        "reply::clipped_child", "reply.rs", READ_CAP, READ_CAP.replace("self.bytes", "self.limits.bytes"),
        "fast path closed clipped child",
    ),
    "reject_exact": (
        "reply::pair", "reply.rs", "if owed > 1 {",
        "if self.bytes == 0 { return Err(Violation::Limit); }\n        if owed > 1 {",
        "exact final reply refused",
    ),
    "wait_for_lf": (
        "reply::pair", "reply.rs", "if at >= self.bytes {", "if at > self.bytes {",
        "waited inside the last reply",
    ),
    "skip_partial": (
        "reply::integer_cut", "reply.rs", "self.bytes -= at;", "", "wrong byte charge",
    ),
    "detach": (
        "shared::silent", "driver.rs", ".scan(rest, owed.left)?",
        ".scan(rest, if owed.parcel.is_none() { 1 } else { owed.left })?",
        "shared reply debt ignored",
    ),
    "in_place": (
        "shared::silent", "driver.rs", ".scan(&parcel.bytes[at..], owed.left)?",
        ".scan(&parcel.bytes[at..], 1)?", "shared reply debt ignored",
    ),
    "keep_spent": (
        "shared::neighbour", "driver.rs", "self.scanner.renew();", "",
        "missing renewal at settlement",
    ),
    "keep_slots": (
        "shared::neighbour", "reply.rs", "self.values = self.limits.values;", "",
        "missing renewal at settlement",
    ),
    "early_renewal": (
        "shared::neighbour", "driver.rs", "if !whole {",
        "if whole { self.scanner.renew(); }\n            if !whole {",
        "renewed before the last reply",
    ),
    "lease_debt": (
        "leased::blocked", "turn.rs", ".scan(&input[self.at..], self.left)",
        ".scan(&input[self.at..], 1)", "write stall hid the reply limit",
    ),
    "rewind": (
        "leased::flush", "turn.rs", "self.flushed = true;",
        "self.flushed = true;\n                self.at = 0;", "early bytes charged twice",
    ),
    "shared_unsent": (
        "dispatch", "error.rs", "Self::new(kind, Stage::Reply, Sent::Unknown)",
        "Self::new(kind, Stage::Reply, Sent::No)", "lost dispatch classification",
    ),
    "lease_unsent": (
        "dispatch", "classification.rs", "Sent::Unknown", "Sent::No",
        "lost dispatch classification",
    ),
    "map_unsent": (
        "dispatch", "mapping.rs", "transport::Sent::Unknown => Error::OutcomeUnknown",
        "transport::Sent::Unknown => Error::NotDispatched", "lost unknown outcome",
    ),
}


def replace_once(text, old, new):
    check(text.count(old) == 1, f"Missing or ambiguous production site: {old}")
    return text.replace(old, new)


def stage():
    """Read the checkout once, using the same sources for all controls in this run."""
    error = (CLIENT / "error.rs").read_text()
    error = replace_once(error, "use tokio_rustls::rustls;", "")
    error = replace_once(error, item(error, "pub(crate) fn broken(error: &std::io::Error) -> Kind {"), "")
    shared = (CLIENT / "shared.rs").read_text()
    line = (CLIENT / "line.rs").read_text()
    adapter = (ROOT / "tests/redis-transport-contract/src/adapter.rs").read_text()
    fixture = (ROOT / "crates/redis-twin/src/lib.rs").read_text()
    ahead, = (s for s in shared.splitlines() if s.startswith("pub(crate) const AHEAD:"))
    look, = (s for s in line.splitlines() if s.startswith("const LOOK:"))
    end = item(shared, "    fn end(&mut self, ended: &Result<(), Kind>, context: &mut Context<'_>) -> Poll<()> {")
    why = "        let why = ended.clone().err().unwrap_or(Kind::Closed);"
    returns = why + "\n" + item(end, "        for owed in self.owed.drain(..) {")
    check(end.count(returns) == 1, "Changed shared failure path")
    run = item(line, "    pub(crate) async fn run(")
    files = {
        "reply.rs": (CLIENT / "reply.rs").read_text() + '\ninclude!("scanner.rs");\n',
        "error.rs": error,
        "driver.rs": "\n".join([
            ahead, item(shared, "struct Owed {"), "impl Driver {",
            item(shared, "    fn answer(&mut self, mut rest: &[u8]) -> Result<(), Violation> {"),
            item(shared, "    fn answer_in_place(&mut self, mut at: usize) -> Result<(), Violation> {"),
            item(shared, "    fn settle(&mut self, now: Instant) -> Option<Box<Parcel>> {"), "}",
        ]),
        "turn.rs": "\n".join([
            ahead, look, item(line, "struct Turn {"), "impl Turn {",
            item(line, "    fn poll<S: AsyncRead + AsyncWrite + Unpin>("), "}",
        ]),
        "classification.rs": "\n".join([
            "impl Driver<'_> { fn fail_owed(&mut self, ended: &Result<(), Kind>) {",
            returns, "} }",
            "fn lease_failure(turn: Turn, answered: Result<(), Kind>, stage: Stage) -> Result<(), Error> {",
            item(run, "        if let Err(kind) = answered {"), "    Ok(())", "}",
        ]),
        "mapping.rs": "\n".join([
            item(fixture, "pub enum Error {"),
            item(adapter, "fn observed_code(code: Option<&str>) -> String {"),
            item(adapter, "pub(crate) fn failure(error: transport::Error) -> Error {"),
        ]),
    }
    files.update({name: (HERE / name).read_text() for name in PROOFS})
    return files


def mutate(files, control):
    _, name, old, new, _ = CONTROLS[control]
    check(name not in PROOFS and old != new, f"Invalid control {control}")
    return {**files, name: replace_once(files[name], old, new)}


def preflight(files):
    counts = {}
    locations = {}
    for path, module in PROOFS.items():
        text = files[path]
        headers = re.findall(r"^#\[kani::proof\]\n#\[kani::unwind\([1-9]\d*\)\]\n(fn (\w+)\(\) \{)$",
                             text, re.MULTILINE)
        check(len(headers) == text.count("#[kani::proof]"), f"Missing unwind bound in {path}")
        for header, name in headers:
            check(module + name not in counts, f"Duplicate harness {module + name}")
            counts[module + name] = item(text, header).count("kani::cover!")
            locations[module + name] = path
    check(counts == COVERS, f"Proof inventory changed: {counts}")
    for key, (harness, _, _, _, description) in CONTROLS.items():
        check(harness in COVERS, f"Unregistered control {key}")
        check(f'"{description}"' in files[locations[harness]], f"Missing assertion for {key}")
        mutate(files, key)


def run(files, tools, target, names, timeout, control=None):
    negative = CONTROLS[control][-1] if control else None
    if control:
        files = mutate(files, control)
    binary = tools / "kani-0.69.0/bin"
    env = dict(os.environ, RUSTUP_HOME=str(tools / "rustup"), RUSTUP_TOOLCHAIN="beta-2026-12-22",
               KANI_HOME=str(tools), PATH=str(binary) + os.pathsep + os.environ["PATH"],
               RUSTFLAGS="--edition=2024 --check-cfg=cfg(test)", CARGO_NET_OFFLINE="true",
               RUSTUP_AUTO_INSTALL="0")
    with tempfile.TemporaryDirectory(prefix="redis-budget-", dir=target) as tmp:
        work = Path(tmp)
        for name, text in files.items():
            (work / name).write_text(text)
        args = [binary / "kani-driver", work / "budget.rs", "--exact"]
        for name in names:
            args.extend(["--harness", name])
        report = work / f"{control or 'positive'}.json"
        expected = {name: COVERS[name] for name in names}
        # The pinned runner owns both exit-code and strict full-report validation.
        support["run_kani"](target, report, args, expected, negative, timeout_seconds=timeout, env=env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--static", action="store_true", help="Stage in memory only")
    mode.add_argument("--tools", type=Path, help="Private directory from the shared pinned install")
    parser.add_argument("--harness", action="append", choices=COVERS)
    parser.add_argument("--negative", action="store_true", help="Also check selected mutations")
    parser.add_argument("--control", action="append", choices=CONTROLS, default=[],
                        help="Limit --negative to named mutations of the selected harnesses (repeatable)")
    parser.add_argument("--timeout-seconds", type=int, default=45)
    opts = parser.parse_args()
    names = opts.harness or list(COVERS)
    if len(names) != len(set(names)) or opts.timeout_seconds < 1:
        parser.error("Use distinct harness names and a positive timeout")
    if opts.static and (opts.harness or opts.negative or opts.control):
        parser.error("--static always checks the full inventory without running it")
    controls = [key for key, (name, *_) in CONTROLS.items()
                if opts.negative and name in names and (not opts.control or key in opts.control)]
    if opts.control and sorted(opts.control) != sorted(controls):
        parser.error("Use --negative and select each control once within the chosen harnesses")
    if opts.negative and not controls:
        parser.error("No mutation for selected harnesses")
    sources = stage()
    preflight(sources)
    if opts.static:
        print(f"Static staging only: {len(COVERS)} harnesses, {sum(COVERS.values())} declared covers, "
              f"{len(CONTROLS)} mutation sites. No Rust or Kani execution.")
        return
    check("CARGO_TARGET_DIR" in os.environ, "Set CARGO_TARGET_DIR to a dedicated private target")
    target = Path(os.environ["CARGO_TARGET_DIR"]).resolve()
    check(not target.is_relative_to(ROOT) and target.is_dir(), "Use a private target outside the checkout")
    tools = opts.tools.resolve()
    check((tools / "kani-0.69.0/bin/kani-driver").is_file(), "Missing pinned Kani driver")
    print(f"Checking {', '.join(names)} with {opts.timeout_seconds}s per harness", flush=True)
    run(sources, tools, target, names, opts.timeout_seconds)
    for key in controls:
        print(f"Control {key}", flush=True)
        run(sources, tools, target, [CONTROLS[key][0]], opts.timeout_seconds, key)
    print(f"Kani verified {len(names)} harnesses, reached {sum(COVERS[n] for n in names)} covers "
          f"and detected {len(controls)} mutations")


if __name__ == "__main__":
    main()
