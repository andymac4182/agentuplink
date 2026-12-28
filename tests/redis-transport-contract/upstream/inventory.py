"""List source cases in the reviewed redis-rs tree, independently of local Cargo features."""
import argparse
from collections import Counter
import csv
from dataclasses import dataclass
import io
import itertools
from pathlib import Path
import re
import subprocess
import sys
import tarfile

PIN = "beae89b8cf8880bb69520421cdba8a68344efda3"
TREE = "539a7e218b1da4f841ac4a94f4aa81bc161944fc"
HERE = Path(__file__).resolve().parent
ATTRIBUTE = re.compile(
    r"^\s*#\[(test|(?:test_macros::)?async_test|tokio::test|rstest(?:::rstest)?)(?:\(.*\))?\]$"
)
FUNCTION = re.compile(r"^\s*(?:async\s+)?fn\s+(\w+)\s*\(")
FENCE = re.compile(r"^\s*(?://[/!]\s*)?\x60{3}([a-z_,]*)\s*$")
QUICK = re.compile(r"^\s*agree_on_(?:int|double)!\((\w+),")
SUPPLEMENT = {"doc", "seed", "harness", "example", "bench_check"}


@dataclass(frozen=True)
class Case:
    path: str
    line: int
    kind: str
    name: str
    variants: tuple[str, ...] = ()
    ignored: bool = False

    @property
    def url(self):
        return f"https://github.com/redis-rs/redis-rs/blob/{PIN}/{self.path}#L{self.line}"


def require(check, why):
    if not check:
        raise ValueError(why)


def sources(repo):
    # Read only the pinned objects. Local changes, untracked files and target/
    # contents must never add cases or hide failures.
    def git(*args):
        return subprocess.check_output(["git", "-C", repo, "--no-replace-objects", *args])

    require(git("rev-parse", f"{PIN}^{{tree}}").decode().strip() == TREE, "wrong tree")
    with tarfile.open(fileobj=io.BytesIO(git("archive", "--format=tar", PIN))) as archive:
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


def collect(repo):
    return collect_files(sources(repo))


def collect_files(files):
    cases = []
    for path, data in sorted(files.items()):
        if path.endswith(".rs"):
            cases.extend(rust_cases(path, data.decode()))
        elif path.startswith("afl/parser/in/"):
            cases.append(Case(path, 1, "seed", Path(path).name))
    # Independent totals from reviewing test attributes, expansions and programs.
    require(Counter(c.kind for c in cases) == {
        "test": 997, "async_test": 209, "tokio::test": 34, "rstest": 26, "quickcheck": 22,
        "doc": 167, "harness": 2, "seed": 24, "example": 15, "bench_check": 2,
    }, "reconcile the corpus before updating the pin")
    require(len({(c.path, c.line) for c in cases}) == len(cases), "duplicate source locations")
    return cases


def report(cases):
    kinds = Counter(c.kind for c in cases)
    bodies = [c for c in cases if c.kind not in SUPPLEMENT]
    print(f"{len(bodies)} test bodies ({sum('/src/' in c.path for c in bodies)} inline, "
          f"{sum(c.ignored for c in bodies)} ignored), "
          f"{sum(len(c.variants) or 1 for c in bodies)} potential invocations", file=sys.stderr)
    print(f"{len(cases)} source rows {dict(sorted(kinds.items()))}", file=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path)
    args = parser.parse_args()
    items = collect(args.checkout)
    report(items)
    writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
    writer.writerow(["path", "line", "kind", "name", "variants_or_mode", "ignored", "source"])
    for c in items:
        writer.writerow((c.path, c.line, c.kind, c.name, ";".join(c.variants), c.ignored, c.url))
