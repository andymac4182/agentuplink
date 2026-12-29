#!/usr/bin/env python3
"""Pin exact production items to the Kani projection in Proof.rs."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).with_name("Proof.rs")
EXPECTED = {
    "limit_exceeded": "7e5726f123496497a023657589b7f938a5aaba1cbae2968f5e319585bb552cef",
    "body_budget": "e07a05c7f79b6259ca644707bb35a3c0a5b60790d8641f8483903aa8bbd2c69e",
    "reserve": "caabd5e0ee428dc073621fccbdcb945ec5c29b839494ffd47eded0b026a93edf",
    "body_charge": "7d5f93771885a147f047d4d96b2a916d88efd5bd8383e32e483b659b55c5a774",
    "body_charge_drop": "be02d3d1b85853036812b94b51cd08ce770d99b6fc4c4800b26b15864b46f563",
    "reserve_counter": "a17bf511332badecfe4855a7080e30bee7439a7cfdbf8e6671ac21d4271d15dc"
}

ITEMS = ("limit_exceeded", "body_budget", "reserve", "body_charge", "body_charge_drop", "reserve_counter")

def source_text():
    lib = (ROOT / "crates/mesh-http/src/lib.rs").read_text()
    return {
        "limit_exceeded": block(lib, "pub enum LimitExceeded"),
        "body_budget": block(lib, "pub struct BodyBudget"),
        "reserve": block(lib, "pub fn reserve(self: &Arc<Self>, length: usize) -> Result<BodyCharge, LimitExceeded>"),
        "body_charge": block(lib, "pub struct BodyCharge"),
        "body_charge_drop": block(lib, "impl Drop for BodyCharge"),
        "reserve_counter": block(lib, "fn reserve_counter("),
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
        name = next(iter(items))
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
