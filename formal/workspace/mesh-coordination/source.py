#!/usr/bin/env python3
"""Pin exact production items to the Kani projection in Proof.rs."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).with_name("Proof.rs")
EXPECTED = {
    "namespace_limit": "f5c94d0d4b6240deb7cf40c4a31d4b68138007df93f5228808c1389cc7aae263",
    "name_limit": "513255155c670cc1256c4e0a7b6e8d65b65fe7ddf9d9feb28b9e90f21de85047",
    "internal_namespace": "e1b9048a706c33ea297c3601800dbd115fb41e9d91bcc52912c9a7e88f2cb38c",
    "key_error": "53d7cf6f92fed40274cc9737c4755506b0c6a20cca1cefc5c13febf1562b26d3",
    "lease_key_struct": "d8d42c43e3dcefda6a067d1832bb3b09037120ca98237619357e8f4fd3acf5e1",
    "key_new": "81e14090a3e987e544bc99ef9a31abf0e8bd3d9451a63bd9d4f5b359a450852a",
    "valid_segment": "c6b5a623ebdc2c6cb2305677c40614099681a298300c119bde2e8594457587b5"
}

ITEMS = ("namespace_limit", "name_limit", "internal_namespace", "key_error", "lease_key_struct", "key_new", "valid_segment")

def source_text():
    lib = (ROOT / "crates/mesh-coordination/src/lib.rs").read_text()
    return {
        "namespace_limit": line(lib, "pub const MAX_NAMESPACE_BYTES: usize = 128;"),
        "name_limit": line(lib, "pub const MAX_NAME_BYTES: usize = 512;"),
        "internal_namespace": line(lib, 'const INTERNAL_NAMESPACE: &str = "__mesh_coordination_internal_v1";'),
        "key_error": block(lib, "pub enum LeaseKeyError"),
        "lease_key_struct": block(lib, "pub struct LeaseKey"),
        "key_new": block(lib, "pub fn new(namespace: impl AsRef<str>, name: impl AsRef<str>)"),
        "valid_segment": block(lib, "fn valid_segment(value: &str) -> bool"),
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
