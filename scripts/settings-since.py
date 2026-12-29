"""Which settings an older version does not know.

A relay, an exit node or an authority refuses to start on a file that holds a
setting it does not know, and a relay does not serve a customer whose settings
hold one. So whoever goes back to an older version has to take the newer
settings out first. This reads the names out of the sources, so that nobody
keeps the list by hand:

  settings-since.py OLD [NEW]       compare two commits (NEW: the files here)
  settings-since.py --names [REV]   every name a version knows
  settings-since.py --write         bring the table in docs/operator.md up to date
  settings-since.py --check         exit 1 if that table is not up to date
  settings-since.py --baseline REV  start the table over from that version

The table compares with the names in scripts/settings-baseline.txt, because a
checkout in CI has no history. It sees names and named values, not a wider range
of numbers or a list of words that is read by hand (`cluster.peer_transport`):
the older program's own check of the file is the last word.
"""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "scripts" / "settings-baseline.txt"
GUIDE = ROOT / "docs" / "operator.md"
START, END = "<!-- settings-since: written by scripts/settings-since.py --write -->", "<!-- settings-since: end -->"
# Each file with settings, the type it is read into, and the table that type is.
FILES = [
    ("relay", "crates/tunnel-relay/src/config.rs", "ServeConfig", ""),
    ("exit node", "crates/tunnel-exit-node/src/config.rs", "RawRuntimeConfig", ""),
    ("authority", "crates/tunnel-authority/src/online_config.rs", "Config", ""),
    # A customer's file is kept in Redis, so an older relay reads it too.
    ("customer", "crates/tunnel-public/src/settings.rs", "TenantSettings", ""),
    ("customer", "crates/t3-connect/src/settings.rs", "T3Settings", "adapter"),
]
# Types with a reader of their own, and what that reads into.
READ_AS = {"HttpProxySettings": "Options"}
WORDS = re.compile(r"[A-Z]?[a-z0-9]+|[A-Z]+(?![a-z])")


class Unreadable(Exception):
    """The sources have a shape this script does not understand."""


def sources(rev):
    """Path and text of every Rust source of the crates."""
    if rev is None:
        return {str(p.relative_to(ROOT)).replace("\\", "/"): p.read_text(encoding="utf-8")
                for p in ROOT.glob("crates/*/src/**/*.rs")}
    names = subprocess.run(["git", "ls-tree", "-r", "--name-only", rev, "--", "crates"], cwd=ROOT,
                           capture_output=True, text=True, check=True).stdout.split("\n")
    names = [n for n in names if re.fullmatch(r"crates/[^/]+/src/.*\.rs", n)]
    blobs = subprocess.run(["git", "cat-file", "--batch"], cwd=ROOT, check=True, capture_output=True,
                           input="".join(f"{rev}:{n}\n" for n in names).encode()).stdout
    texts, at = {}, 0
    for name in names:
        head = blobs.index(b"\n", at)
        size = int(blobs[at:head].split()[2])
        texts[name] = blobs[head + 1:head + 1 + size].decode("utf-8")
        at = head + 2 + size
    return texts


def split(text):
    """Split at the commas that stand outside brackets and strings."""
    parts, depth, begin, i = [], 0, 0, 0
    while i < len(text):
        c = text[i]
        if c == '"':
            i = re.compile(r'"(?:[^"\\]|\\.)*"').match(text, i).end()
            continue
        if text.startswith("//", i):
            i = (text.find("\n", i) + 1) or len(text)
            continue
        if text.startswith("->", i) or text.startswith("=>", i):
            i += 2
            continue
        if c in "([{<":
            depth += 1
        elif c in ")]}>":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(text[begin:i])
            begin = i + 1
        i += 1
    return [p for p in [*parts, text[begin:]] if re.sub(r"//[^\n]*", "", p).strip()]


def closing(text, at):
    """Where the bracket that opens at `at` closes."""
    depth, i = 0, at
    while i < len(text):
        if text.startswith("//", i):
            i = text.find("\n", i)
            continue
        if text[i] == '"':
            i = re.compile(r'"(?:[^"\\]|\\.)*"').match(text, i).end()
            continue
        depth += {"(": 1, "[": 1, "{": 1, ")": -1, "]": -1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return i
        i += 1
    raise Unreadable("a bracket that never closes")


def attributes(text):
    """The doc comment, the serde words and the rest of one field, variant or item."""
    doc, serde = [], []
    while True:
        text = text.lstrip()
        if text.startswith("//"):
            line, _, text = text.partition("\n")
            if line.startswith("///"):
                doc.append(line[3:].strip())
        elif text.startswith("#["):
            end = closing(text, 1)
            inside = text[2:end].strip()
            if inside.startswith("serde"):
                serde += [w.strip() for w in split(inside[inside.index("(") + 1:inside.rindex(")")])]
            text = text[end + 1:]
        else:
            return " ".join(doc), serde, text


def word(serde, name):
    return [m[1] for w in serde if (m := re.fullmatch(rf'{name}\s*=\s*"([^"]*)"', w))]


def cased(name, rule):
    if rule is None:
        return name
    words = [w.lower() for w in WORDS.findall(name)]
    joined = {"kebab-case": "-", "snake_case": "_", "lowercase": ""}
    if rule not in joined:
        raise Unreadable(f"rename_all = {rule}")
    return joined[rule].join(words)


class Types:
    """Every struct and enum that serde reads, by file."""

    def __init__(self, rev):
        self.texts, self.found = sources(rev), {}
        item = re.compile(r"^(?:pub(?:\([^)]*\))? )?(struct|enum) (\w+)[^\n{;(]*([{;(])", re.M)
        for path, text in self.texts.items():
            for m in item.finditer(text):
                head = text[:m.start()]
                lines = head.split("\n")
                # The attributes right above: back to the last blank line or closing brace.
                n = len(lines) - 1
                while n and lines[n - 1].strip() and not re.match(r"^[});]", lines[n - 1]):
                    n -= 1
                doc, serde, _ = attributes("\n".join(lines[n:]) + "struct")
                if "Deserialize" not in "\n".join(lines[n:]) or m[3] != "{":
                    continue
                body = text[m.end():closing(text, m.end() - 1)]
                self.found.setdefault(m[2], []).append((path, m[1], serde, body))

    def find(self, name, path):
        """The type that `name` means in this file."""
        name = READ_AS.get(name.rsplit("::", 1)[-1], name)
        options = self.found.get(name.rsplit("::", 1)[-1], [])
        last = name.rsplit("::", 1)[-1]
        used = re.findall(rf"\buse ([\w:]+)::(?:\{{[^}}]*\b)?{last}\b", self.texts[path])
        # A `use` names its crate even with no module after it.
        crates = [n.split("::")[0].replace("_", "-") for n in [*used, *([name] if "::" in name else [])]]
        for near in (lambda p: p == path, lambda p: any(p.startswith(f"crates/{c}/") for c in crates),
                     lambda p: p.split("/")[1] == path.split("/")[1], lambda p: True):
            some = [o for o in options if near(o[0])]
            if len(some) == 1:
                return some[0]
            if some:
                raise Unreadable(f"{name} in {path} could be one of {[o[0] for o in some]}")
        return None

    def names(self, name, path, prefix="", seen=()):
        """Each setting below a type, with what its comment says first."""
        found = self.find(name, path)
        if found is None or name in seen:
            return {}
        where, kind, serde, body = found
        rule, out = (word(serde, "rename_all") or [None])[0], {}
        if "untagged" in serde:
            return {}
        for part in split(body):
            doc, own, rest = attributes(part)
            if "skip" in own or "skip_deserializing" in own:
                continue
            if kind == "struct":
                m = re.match(r"(?:pub(?:\([^)]*\))?\s+)?(\w+)\s*:\s*(.*)", rest.strip(), re.S)
                if not m:
                    raise Unreadable(f"{name} in {where}: {rest.strip()[:60]}")
                if "flatten" in own:
                    out |= self.below(m[2], where, prefix, (*seen, name))
                    continue
                for known in [(word(own, "rename") or [cased(m[1], rule)])[0], *word(own, "alias")]:
                    full = f"{prefix}.{known}" if prefix else known
                    out[full] = doc
                    out |= self.below(m[2], where, full, (*seen, name))
            else:
                m = re.match(r"(\w+)\s*(.*)", rest.strip(), re.S)
                tag = word(serde, "tag")
                for known in [(word(own, "rename") or [cased(m[1], rule)])[0], *word(own, "alias")]:
                    out[f'{prefix}{"." + tag[0] if tag else ""} = "{known}"'] = doc
                if m[2].startswith("{"):
                    for field in split(m[2][1:closing(m[2], 0)]):
                        doc, own, rest = attributes(field)
                        f = re.match(r"(\w+)\s*:\s*(.*)", rest.strip(), re.S)
                        for known in [(word(own, "rename") or [f[1]])[0], *word(own, "alias")]:
                            out[f"{prefix}.{known}"] = doc
                            out |= self.below(f[2], where, f"{prefix}.{known}", (*seen, name))
        return out

    def below(self, type_, path, prefix, seen):
        """Settings inside a field's type: through Option, Box, lists and tables of names."""
        type_ = re.sub(r"\s+", "", type_).rstrip(",")
        if m := re.fullmatch(r"(?:[\w:]*::)?(Option|Box|Vec|Arc)<(.*)>", type_):
            return self.below(m[2], path, prefix, seen)
        if m := re.fullmatch(r"(?:[\w:]*::)?(?:BTreeMap|HashMap)<String,(.*)>", type_):
            return self.below(m[1], path, prefix + ".ID", seen)
        return self.names(type_, path, prefix, seen) if re.fullmatch(r"[\w:]+", type_) else {}


def known(rev=None):
    types, out = Types(rev), {}
    for program, path, name, prefix in FILES:
        if path not in types.texts:
            continue
        found = types.names(name, path, prefix)
        if not found:
            raise Unreadable(f"no settings in {name} of {path}")
        # ServeFile takes this file-only key out before decoding ServeConfig.
        # Check the reader in the revision being compared, including older ones.
        if name == "ServeConfig" and '.remove("device_quiet_tls")' in types.texts[path]:
            found["device_quiet_tls"] = "Use unbuffered TLS on the relay's device TCP listener."
        out |= {(program, setting): doc for setting, doc in found.items()}
    return out


def baseline():
    first, *lines = BASELINE.read_text(encoding="utf-8").splitlines()
    return first.split()[-1], {tuple(line.split(": ", 1)) for line in lines if line}


def sentence(doc):
    """The first sentence of a comment, fit for a table."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", doc).replace("[`", "`").replace("`]", "`")
    text = re.split(r"(?<=[a-z0-9)`\"]\.)\s", text, maxsplit=1)[0].replace("|", "\\|")
    return re.sub(r"\s+", " ", text)


def new_ones(old, new):
    """What only the newer version knows; a new table stands for all that is in it."""
    only = {k for k in new if k not in old}
    return sorted(k for k in only if not any(
        (k[0], up) in only for up in {k[1][:m.start()] for m in re.finditer(r"\.| = ", k[1])}))


def table(rev, old, new):
    rows = [f"| {p} | `{s}` | {sentence(new[(p, s)])} |" for p, s in new_ones(old, new)]
    if not rows:
        return f"Nothing is new since {rev}."
    return "\n".join([f"New since {rev}:", "", "| File of the | Take out | What it does |",
                      "| --- | --- | --- |", *rows])


def gone(old, new):
    return new_ones(new, dict.fromkeys(old, ""))


def missing(text, old, new):
    """Names that stopped loading and that the guide says nothing of."""
    return [s for _, s in gone(old, new) if f"`{re.split(r'[. ]', s)[-1]}`" not in text]


def guide():
    """The guide as it stands, and as it should be."""
    text = GUIDE.read_text(encoding="utf-8")
    if text.count(START) != 1 or text.count(END) != 1:
        raise Unreadable(f"{GUIDE.name} has no single place for the table")
    before, rest = text.split(START)
    _, after = rest.split(END)
    return text, f"{before}{START}\n{table(*baseline(), known())}\n{END}{after}"


def main(args):
    if args[:1] == ["--names"]:
        print("\n".join(f"{p}: {s}" for p, s in sorted(known(*args[1:2]))))
    elif args[:1] == ["--baseline"] and len(args) == 2:
        names = sorted(known(args[1]))
        BASELINE.write_text(f"Settings known to {args[1]}\n" + "".join(f"{p}: {s}\n" for p, s in names),
                            encoding="utf-8", newline="\n")
    elif args == ["--write"]:
        GUIDE.write_text(guide()[1], encoding="utf-8", newline="\n")
    elif args == ["--check"]:
        now, right = guide()
        if now != right:
            print("docs/operator.md: the table of new settings is not up to date. Run\n"
                  "  python3 scripts/settings-since.py --write\nand commit what it changes.")
            return 1
        if left := missing(now, baseline()[1], known()):
            print("docs/operator.md: say under \"Look for settings that no longer load\" what "
                  f"replaces {', '.join(left)}")
            return 1
        print("ok      settings-since")
    elif args and not args[0].startswith("-") and len(args) <= 2:
        old, new = known(args[0]), known(*args[1:2])
        print(table(args[0], old, new))
        if names := gone(old, new):
            print(f"\nThese load in {args[0]} but not in the newer one:\n")
            print("\n".join(f"- {p}: `{s}`" for p, s in names))
    else:
        print(__doc__)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
