"""Stage the REDIS-RS-07 standalone crate and reuse the Redis Kani verifier."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CLIENT = ROOT / "crates/redis-transport/src"
REFERENCE = "9947c02e4a897282b049003a264896a639cc9f9e"


def verifier():
    """Use the shared runner after integration, or its reviewed local Git object before it."""
    path = HERE.parent / "verify-kani.py"
    if path.is_file():
        return runpy.run_path(str(path))
    source = subprocess.check_output(
        ["git", "--no-replace-objects", "show", f"{REFERENCE}:formal/redis/verify-kani.py"],
        cwd=ROOT, env=dict(os.environ, GIT_NO_LAZY_FETCH="1"),
    )
    scope = {"__name__": "redis_kani", "__file__": str(path)}
    exec(compile(source, str(path), "exec"), scope)
    return scope


support = verifier()
item, check = support["item"], support["check"]
PROOFS = {"budget.rs": "", "scanner.rs": "reply::", "shared.rs": "shared::", "leased.rs": "leased::"}

# Fully qualified name -> expected satisfiable covers. Keep the inventory
# independent of both the source scan and the verifier's exported results.
COVERS = {
    "reply::held_open": 2, "reply::integer_cut": 4, "reply::pair": 2, "reply::pipeline": 5,
    "reply::array": 4, "reply::shapes": 5,
    "shared::silent": 3, "shared::neighbour": 3,
    "leased::blocked": 2, "leased::flush": 5, "leased::three": 2, "dispatch": 2,
}

# Each mutation applies to one staged production item, never to a proof.
# The last field identifies the required failing assertion.
CONTROLS = {
    "old_whole": (
        "reply::held_open", "reply.rs",
        "        if self.bytes == 0 && owed > 1 {\n            return Err(Violation::Limit);\n        }\n",
        "        let _ = owed;\n", "waited for another marker",
    ),
    "reject_exact": (
        "reply::pair", "reply.rs", "self.bytes == 0 && owed > 1",
        "self.bytes == 0 && owed > 0", "exact final reply refused",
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
    for path, module in PROOFS.items():
        text = files[path]
        headers = re.findall(r"^#\[kani::proof\]\n#\[kani::unwind\([1-9]\d*\)\]\n(fn (\w+)\(\) \{)$",
                             text, re.MULTILINE)
        check(len(headers) == text.count("#[kani::proof]"), f"Missing unwind bound in {path}")
        for header, name in headers:
            counts[module + name] = item(text, header).count("kani::cover!")
    check(counts == COVERS, f"Proof inventory changed: {counts}")
    for key, (harness, _, _, _, description) in CONTROLS.items():
        check(harness in COVERS, f"Unregistered control {key}")
        check(any(f'"{description}"' in files[p] for p in PROOFS),
              f"Missing assertion for {key}")
        mutate(files, key)


def check_control(result, negative):
    """The shared verifier requires the named failure. Also reject a mixed failure."""
    check(not result["has_refcount_caveat"] and all(
        op["status"] in ("SUCCESS", "UNREACHABLE") for op in result["unsupported_constructs"]
    ), "Incomplete control")
    failures = result["failed_properties"]
    check(failures and all(f["status"] == "FAILURE" and negative in f["description"] for f in failures),
          f"Expected only the named assertion: {negative}")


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
        support["run_kani"](target, report, args, expected, negative, timeout_seconds=timeout, env=env)
        if negative:
            result, = json.loads(report.read_text())["harnesses"]
            check_control(result, negative)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--static", action="store_true", help="Stage in memory only")
    mode.add_argument("--tools", type=Path, help="Private directory from the shared pinned install")
    parser.add_argument("--harness", action="append", choices=COVERS)
    parser.add_argument("--negative", action="store_true", help="Also check selected mutations")
    parser.add_argument("--timeout-seconds", type=int, default=45)
    opts = parser.parse_args()
    names = opts.harness or list(COVERS)
    if len(names) != len(set(names)) or opts.timeout_seconds < 1:
        parser.error("Use distinct harness names and a positive timeout")
    if opts.static and (opts.harness or opts.negative):
        parser.error("--static always checks the full inventory without running it")
    sources = stage()
    preflight(sources)
    if opts.static:
        print(f"Static staging only: {len(COVERS)} harnesses, {sum(COVERS.values())} declared covers, "
              f"{len(CONTROLS)} mutation sites. No Rust or Kani execution.")
        return
    controls = [key for key, (name, *_) in CONTROLS.items() if opts.negative and name in names]
    check(not opts.negative or controls, "No mutation for selected harnesses")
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
