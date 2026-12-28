"""List source cases in the reviewed redis-rs tree, independently of local Cargo features."""
import argparse
from collections import Counter
import csv
from dataclasses import dataclass, replace
from functools import cache
import io
import itertools
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile

PIN = "beae89b8cf8880bb69520421cdba8a68344efda3"
STREAM_PIN = "50ff1eb9bc9fa41ea6282022769bb3693f592d79"
TREES = {
    PIN: "539a7e218b1da4f841ac4a94f4aa81bc161944fc",
    STREAM_PIN: "77d6ff6e88d983d7c78ac98f396051bf4df6dc1a",
}
HERE = Path(__file__).resolve().parent
ATTRIBUTE = re.compile(
    r"^\s*#\[(test|(?:test_macros::)?async_test|tokio::test|rstest(?:::rstest)?)(?:\(.*\))?\]$"
)
FUNCTION = re.compile(r"^\s*(?:async\s+)?fn\s+(\w+)\s*\(")
FENCE = re.compile(r"^\s*(?://[/!]\s*)?\x60{3}([a-z_,]*)\s*$")
QUICK = re.compile(r"^\s*agree_on_(?:int|double)!\((\w+),")
SUPPLEMENT = {"doc", "seed", "harness", "example", "bench_check"}


SOURCE_COLUMNS = ["path", "line", "kind", "name", "source_variants_or_mode", "ignored",
                  "feature_guards", "variant_guards", "server_guards", "source_conditions"]


@dataclass(frozen=True)
class Case:
    path: str
    line: int
    kind: str
    name: str
    variants: tuple[str, ...] = ()
    ignored: bool = False
    feature_guards: tuple[str, ...] = ()
    variant_guards: tuple[str, ...] = ()
    server_guards: tuple[str, ...] = ()
    conditions: tuple[str, ...] = ()
    revision: str = PIN

    def source_fields(self):
        return (self.path, self.line, self.kind, self.name, ";".join(self.variants), self.ignored,
                *(" | ".join(values) for values in (self.feature_guards, self.variant_guards,
                                                    self.server_guards, self.conditions)))

    @property
    def url(self):
        return f"https://github.com/redis-rs/redis-rs/blob/{self.revision}/{self.path}#L{self.line}"


def require(check, why):
    if not check:
        raise ValueError(why)


def sources(repo, revision=PIN):
    # Read only the pinned objects. Local changes, untracked files and target/
    # contents must never add cases or hide failures.
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, "--no-replace-objects", *args])

    require(revision in TREES, "unreviewed revision")
    require(git("rev-parse", f"{revision}^{{tree}}").decode().strip() == TREES[revision], "wrong tree")
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", revision))) as archive:
        files = {f.name: archive.extractfile(f).read() for f in archive if f.isfile()}
        for member in archive.getmembers():
            if member.issym():
                require(member.linkname == "../LICENSE", member.name)
                files[member.name] = files["LICENSE"]
    require(len(files) == 206 and sum(p.endswith(".rs") for p in files) == 142, "unexpected inputs")
    for path in ("LICENSE", "redis/LICENSE", "redis-test/LICENSE"):
        require(files[path] == (HERE / "LICENSE.redis-rs").read_bytes(), path)
    require(files["redis/src/cluster_handling/async_connection/LICENSE"] ==
            (HERE / "LICENSE.cluster").read_bytes(), "cluster notice changed")
    return files


def parameters(attribute, header, signature):
    # Expand the reviewed test-macros implementation and explicit rstest data.
    # Count a source body once. These are possible harness invocations, not
    # claims to have run smol, a manager, a particular cfg or a server version.
    if "async_test" in attribute:
        runtimes = ["tokio", "smol"]
        if "multi_thread" in header:
            runtimes.append("tokio_multi_thread")
        if "impl " in signature:
            require(re.search(r"(ConnectionLike|AsyncTypedCommands|AsyncCommands)", signature), signature)
            args = ["multiplexed", "manager"]
        elif "bool" in signature:
            args = ["true", "false"]
        else:
            require(re.search(r"\(\s*\)", signature), signature)
            args = [""]
        return tuple(f"{rt}/{arg}".rstrip("/") for rt, arg in itertools.product(runtimes, args))
    if "rstest" not in attribute:
        return ()
    cases = re.findall(r"(?:#\[|, )case::(\w+)\(", header)
    cases.extend(s.replace(" ", "") for s in re.findall(r"#\[case\((.*)\)\]", header))
    values = [s.split(", ") for s in re.findall(r"#\[values\((.*)\)\]", signature)]
    require(cases, f"unrecognised rstest data {header}")
    return tuple("/".join(item) for item in itertools.product(cases, *values))


def rust_cases(path, source):
    # Intentionally pin-specific, not a general Rust parser. No test bodies
    # are hidden in macro_rules! here apart from the two QuickCheck templates.
    lines = source.splitlines()
    if path == "test-macros/src/lib.rs":
        require(source.count("#[rstest::rstest]") == 4, "async_test expansion changed")
        return
    fence = None
    for index, line in enumerate(lines):
        # In this tree one example runs to the end of its doc comment.
        if fence and fence[0] == 307 and path.endswith("/sync_connection/mod.rs") and not line.strip().startswith("///"):
            yield Case(path, 307, "doc", "doc307", ("rust",))
            fence = None
        opening = FENCE.fullmatch(line)
        if opening:
            if fence is None:
                fence = index + 1, opening[1] or "rust"
            else:
                start, mode = fence
                require(not opening[1], f"unbalanced fence {path}:{start}")
                if mode not in {"text", "plain", "sh", "ini"}:
                    if path == "redis/examples/acl.rs" and start == 22:
                        mode = "diagram"
                    yield Case(path, start, "doc", f"doc{start}", (mode,), "ignore" in mode)
                fence = None
            continue
        if fence:
            continue
        if match := QUICK.match(line):
            yield Case(path, index + 1, "quickcheck", match[1])
        attr = ATTRIBUTE.fullmatch(line)
        quick = line.strip() == "quickcheck! {" and path == "redis/tests/parser.rs"
        if not (attr or quick):
            continue
        for pos in range(index + 1, len(lines)):
            fn = FUNCTION.match(lines[pos])
            if fn:
                break
            require(not ATTRIBUTE.fullmatch(lines[pos]), f"unmatched {path}:{index+1}")
        require(fn, f"unmatched {path}:{index+1}")
        header = "\n".join(lines[index:pos])
        signature = "\n".join(lines[pos:pos+16]).split("{", 1)[0]
        kind = "quickcheck" if quick else attr[1].removeprefix("test_macros::").removeprefix("rstest::")
        yield Case(path, pos + 1, kind, fn[1], parameters(kind, header, signature), "#[ignore]" in header)
    require(fence is None, f"unclosed fence {path}:{fence}")
    if path.startswith("redis/examples/"):
        pos = next(i for i, s in enumerate(lines, 1) if re.search(r"\bfn main\(", s))
        yield Case(path, pos, "example", "main")
    if path in ("afl/parser/src/main.rs", "afl/parser/src/codec.rs"):
        pos = next(i for i, s in enumerate(lines, 1) if "fuzz!(" in s)
        yield Case(path, pos, "harness", "codec" if path.endswith("codec.rs") else "parser")
    if path.startswith("redis/benches/"):
        for i, line in enumerate(lines, 1):
            if re.search(r"\b(?:debug_)?assert(?:_eq|_ne)?!", line):
                function = next(FUNCTION.match(item)[1] for item in reversed(lines[:i])
                                if FUNCTION.match(item))
                yield Case(path, i, "bench_check", function)


def compact(expression):
    return " ".join(expression.split())


def end_of_item(lines, start):
    # Both the pins and this reader use rustfmt's aligned closing braces.
    first = lines[start - 1]
    close = first[:len(first) - len(first.lstrip())] + "}"
    if first.endswith(("}", ";")):
        return start
    for n in range(start + 1, len(lines) + 1):
        if lines[n - 1] == close:
            return n
    raise ValueError(f"no item end at {start} {first}")


def item_attributes(path, lines):
    """Associate attributes with their item and docs, preserving all/any/not."""
    roots, scopes, items, variants = [], [], {}, {}
    pending, cases, docs = [], [], []
    number = 0
    while number < len(lines):
        number += 1
        line = lines[number - 1].strip()
        if not line or line.startswith("//"):
            if line.startswith("///"):
                docs.append(number)
            continue
        if line.startswith(("#[", "#![")):
            location = f"{path}:{number}"
            while line.count("[") > line.count("]") and number < len(lines):
                number += 1
                line += " " + lines[number - 1].strip()
            attr = re.fullmatch(r"#(!?)\[cfg\((.+)\)\]", line)
            if attr and attr[2] != "test":
                guard = f"{location} cfg({compact(attr[2])})"
                (roots if attr[1] else pending).append(guard)
            if line.startswith("#[cfg_attr(") and "case::" in line:
                cases.append(f"{location} {line[2:-1]}")
            continue
        if pending:
            if re.match(r"(?:pub(?:\([^)]*\))? )?(?:mod \w+|impl\b|trait\b)", line) and not line.endswith(";"):
                scopes.append((number, end_of_item(lines, number), tuple(pending)))
            for which in [number, *docs]:
                items[which] = tuple(pending)
        if cases:
            variants[number] = tuple(cases)
        pending, cases, docs = [], [], []
    return tuple(roots), scopes, items, variants


def cargo_guards(files):
    # All required-features arrays in these manifests fit on one line.
    source = files["redis/Cargo.toml"].decode()
    targets = {}
    directories = {"test": "tests", "example": "examples", "bench": "benches"}
    for match in re.finditer(r"(?ms)^\[\[(test|example|bench)\]\]\s*\n(.*?)(?=^\[|\Z)", source):
        kind, section = match.groups()
        req = re.search(r'^required-features = (\[.*?\])', section, re.M)
        if req:
            name = re.search(r'^name = "([^"]+)"', section, re.M)[1]
            line = source.count("\n", 0, match.start(2) + req.start()) + 1
            target = f"redis/{directories[kind]}/{name}.rs"
            targets[target] = (f"redis/Cargo.toml:{line} required-features={req[1]}",)
    require(len(targets) == source.count("required-features = "), "unread Cargo gate")
    return targets


def body_guards(case, body):
    # Keep conditional assertions distinct from prerequisites. In particular
    # supports() may choose one of two assertions instead of skipping a test.
    def matches(pattern):
        return tuple(f"L{case.line + body.count(chr(10), 0, m.start())} {compact(m[0])}"
                     for m in re.finditer(pattern, body, re.S))

    gates = matches(r"(?:run_test_if_version_supported|skip_if_context_does_not_support)!\(.*?\);")
    if "setup_cluster_and_target(" in body:
        gates += ("redis/tests/test_hotkeys.rs:342 setup_cluster_and_target requires REDIS_CE_8_6",)
    modules = tuple(sorted(set(re.findall(r"\bModule::\w+", body))))
    conditions = matches(r"#\[cfg\([^]]+\)\]")
    if case.path.startswith("redis/"):
        conditions += matches(r"\.supports\([^)]+\)")
    if "needs_sanitize_payload(" in body:
        conditions += ("redis/tests/test_acl.rs:30 needs_sanitize_payload (Valkey version branches)",)
    return gates + modules, conditions


def annotate(files, cases):
    targets = cargo_guards(files)

    @cache
    def source(path):
        return files[path].decode().splitlines()

    @cache
    def attributes(path):
        return item_attributes(path, source(path))

    @cache
    def inherited(path):
        root = attributes(path)[0] + targets.get(path, ())
        p = PurePosixPath(path)
        if path.startswith("afl/"):
            return ("afl/parser/Cargo.toml redis features=[tokio-comp]",)
        if "/src/" not in path or p.name == "lib.rs":
            return root
        item = p.parent if p.name == "mod.rs" else p.with_suffix("")
        folder = item.parent
        parent = next(key for key in (str(folder / "lib.rs"), str(folder / "mod.rs"),
                                      str(folder) + ".rs") if key in files)
        decl = re.compile(rf"^(?:pub(?:\([^)]*\))? )?mod {re.escape(item.name)};")
        line, = [n for n, s in enumerate(source(parent), 1) if decl.match(s)]
        return inherited(parent) + attributes(parent)[2].get(line, ()) + root

    for case in cases:
        if case.kind == "seed":
            yield case
            continue
        path = case.path
        lines = source(path)
        _, scopes, items, variants = attributes(path)
        guards = inherited(path)
        for begin, end, outer in scopes:
            if begin < case.line <= end:
                guards += outer
        guards += items.get(case.line, ())
        variant_gates = variants.get(case.line, ())
        if case.kind == "async_test":
            # The macro emits different cfg attributes for each invocation.
            variant_gates = ("tokio => tokio-comp", "smol => smol-comp")
            if any(v.startswith("tokio_multi_thread") for v in case.variants):
                variant_gates += ("tokio_multi_thread => tokio-comp",)
            if any(v.endswith("/manager") for v in case.variants):
                variant_gates += ("manager => connection-manager",)
        server, conditions = (), ()
        if case.kind not in {"doc", "bench_check", "harness", "quickcheck"}:
            body = "\n".join(lines[case.line - 1:end_of_item(lines, case.line)])
            server, conditions = body_guards(case, body)
        yield replace(case, feature_guards=guards, variant_guards=variant_gates,
                      server_guards=server, conditions=conditions)


def collect(repo, revision=PIN):
    return collect_files(sources(repo, revision), revision)


def collect_files(files, revision=PIN):
    require(revision in TREES, "unreviewed revision")
    added = 2 if revision == STREAM_PIN else 0
    cases = []
    for path, data in sorted(files.items()):
        if path.endswith(".rs"):
            cases.extend(rust_cases(path, data.decode()))
        elif path.startswith("afl/parser/in/"):
            cases.append(Case(path, 1, "seed", Path(path).name))
    # Independent totals from reviewing test attributes, expansions and programs.
    require(Counter(c.kind for c in cases) == {
        "test": 997 + added, "async_test": 209, "tokio::test": 34, "rstest": 26, "quickcheck": 22,
        "doc": 167, "harness": 2, "seed": 24, "example": 15, "bench_check": 2,
    }, "reconcile the corpus before updating the pin")
    require(len({(c.path, c.line) for c in cases}) == len(cases), "duplicate source locations")
    result = [replace(c, revision=revision) for c in annotate(files, cases)]
    require(guard_counts(result) == (73, 923 + added, 105, 19), "source guards changed")
    return result


def guard_counts(cases):
    bodies = [c for c in cases if c.kind not in SUPPLEMENT]
    feature = sum(any("feature" in g for g in c.feature_guards) for c in bodies)
    version = sum(any("run_test_if_version_supported!" in g for g in c.server_guards) for c in bodies)
    skip = sum(any("skip_if_context_does_not_support!" in g for g in c.server_guards) for c in bodies)
    return len({c.path for c in bodies}), feature, version, skip


def report(cases):
    print(f"source: redis-rs/redis-rs {cases[0].revision}", file=sys.stderr)
    kinds = Counter(c.kind for c in cases)
    bodies = [c for c in cases if c.kind not in SUPPLEMENT]
    print(f"{len(bodies)} test bodies ({sum('/src/' in c.path for c in bodies)} inline, "
          f"{sum(c.ignored for c in bodies)} ignored), "
          f"{sum(len(c.variants) or 1 for c in bodies)} potential invocations", file=sys.stderr)
    count, feature, version, skip = guard_counts(cases)
    print(f"{count} test files, {feature} feature-gated bodies, "
          f"{version} direct version checks, {skip} direct context skips", file=sys.stderr)
    print(f"{len(cases)} source rows {dict(sorted(kinds.items()))}", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("--revision", choices=TREES, default=PIN)
    args = parser.parse_args()
    items = collect(args.checkout, args.revision)
    report(items)
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow([*SOURCE_COLUMNS, "source"])
    for c in items:
        writer.writerow([*c.source_fields(), c.url])
