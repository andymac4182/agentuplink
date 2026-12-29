#!/usr/bin/env python3
"""Pin exact production items to the Kani projection in Proof.rs."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).with_name("Proof.rs")
EXPECTED = {
    "preferred_pair": "12979992f3bcd024f1d466b7e5d43b33df065e37c4317c1959e925b6875c5ca3",
    "prefer_discovered_peers": "a30e1edfa28c9d0c7d976554d400dc879767800bcd3bbb9bee59877e829109cf",
}

ITEMS = tuple(EXPECTED)

def source_text():
    read = (ROOT / "crates/mesh-cache-distributed/src/read.rs").read_text()
    peers = (ROOT / "crates/mesh-cache-distributed/src/peers.rs").read_text()
    return {
        "preferred_pair": block(read, "pub fn preferred_pair<'a, P: Ord + ?Sized, S: Ord>("),
        "prefer_discovered_peers": block(peers, "pub fn prefer_discovered_peers<P: Clone + Eq>("),
    }



def block(text, marker):
    position = text.find(marker)
    if position < 0:
        raise ValueError(f"missing source item marker: {marker}")
    start = text.rfind("\n", 0, position) + 1
    opening = text.find("{", position)
    if opening < 0:
        raise ValueError(f"missing item body: {marker}")
    depth = 0
    for index in range(opening, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[start:index + 1]
    raise ValueError(f"unterminated source item: {marker}")


def line(text, marker):
    position = text.find(marker)
    if position < 0:
        raise ValueError(f"missing source line: {marker}")
    start = text.rfind("\n", 0, position) + 1
    end = text.find("\n", position)
    return text[start:] if end < 0 else text[start:end]


def projection(proof, name):
    lines = proof.splitlines()
    begin = f"// BEGIN SOURCE: {name}"
    end = f"// END SOURCE: {name}"
    starts = [index for index, line in enumerate(lines) if line.strip() == begin]
    ends = [index for index, line in enumerate(lines) if line.strip() == end]
    if len(starts) != 1 or len(ends) != 1 or ends[0] <= starts[0]:
        raise ValueError(f"expected one projection region for {name}")
    return "\n".join(lines[starts[0] + 1:ends[0]])


def verify(items, sections):
    for name, expected in EXPECTED.items():
        actual = hashlib.sha256(items[name].encode()).hexdigest()
        if actual != expected:
            raise ValueError(f"production source digest changed for {name}: {actual}")
        if sections[name] != items[name]:
            raise ValueError(f"Proof.rs projection differs from production source for {name}")


def expect_rejected(items, sections, label):
    try:
        verify(items, sections)
    except ValueError:
        return
    raise ValueError(f"negative control did not reject {label}")


def main():
    items = source_text()
    proof = PROOF.read_text()
    sections = {name: projection(proof, name) for name in ITEMS}
    if "--print-digests" in sys.argv:
        for name, item in items.items():
            print(f"{name} = {hashlib.sha256(item.encode()).hexdigest()}")
        return
    verify(items, sections)
    if "--self-test" in sys.argv:
        for name in items:
            changed_source = dict(items)
            changed_source[name] += " "
            expect_rejected(changed_source, sections, "changed source")
            changed_projection = dict(sections)
            changed_projection[name] += " "
            expect_rejected(items, changed_projection, "changed projection")
        print("source and projection negative controls rejected")
    else:
        print("source projections match pinned production items")


if __name__ == "__main__":
    main()
