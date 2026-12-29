#!/usr/bin/env python3
"""Pin exact production items to the Kani projection in Proof.rs."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).with_name("Proof.rs")
EXPECTED = {
    "preferred_pair": "12979992f3bcd024f1d466b7e5d43b33df065e37c4317c1959e925b6875c5ca3",
    "approved_holder": "33165efdad246b57664b38dbe5904368bdf4c466695a321107cc8c2504d696c4",
    "reference_stage_bytes": "2a29edd2f25aef240b093b9b73a536b8ea04e51d8db1e7ec03f9812dc0936b39",
    "reference_payload_fits": "113ef8ba58042d7946f7e98d44a1605c8799e5e147485ac893835913d191bdaf",
}

ITEMS = tuple(EXPECTED)
EXPECTED_CONSTANTS = {
    "inline_limit": "const INLINE_LIMIT: u64 = MAX_VALUE_BYTES as u64;",
    "reference_tag": 'const REFERENCE_TAG: &[u8] = b"mesh-reference-v1\\0";',
    "publication_limit": "pub const MAX_VALUE_BYTES: usize = 64 * 1024;",
}
PROOF_CONSTANTS = {
    "inline_limit": "const INLINE_LIMIT: u64 = 64 * 1024;",
    "reference_tag": 'const REFERENCE_TAG: &[u8] = b"mesh-reference-v1\\0";',
    "publication_limit": "const MAX_VALUE_BYTES: usize = 64 * 1024;",
}

def source_text():
    read = (ROOT / "crates/mesh-cache-distributed/src/read.rs").read_text()
    engine = (ROOT / "crates/mesh-cache-distributed/src/engine.rs").read_text()
    reference = (ROOT / "crates/mesh-cache-distributed/src/reference.rs").read_text()
    return {
        "preferred_pair": block(read, "pub fn preferred_pair<'a, P: Ord + ?Sized, S: Ord>("),
        "approved_holder": block(engine, "fn approved_holder<"),
        "reference_stage_bytes": block(reference, "fn reference_stage_bytes(expected: u64, maximum: u64) -> Option<usize> {"),
        "reference_payload_fits": block(reference, "fn reference_payload_fits(encoded_len: usize) -> bool {"),
    }


def source_constants():
    reference = (ROOT / "crates/mesh-cache-distributed/src/reference.rs").read_text()
    coordination = (ROOT / "crates/mesh-coordination/src/lib.rs").read_text()
    return {
        "inline_limit": line(reference, "const INLINE_LIMIT: u64 ="),
        "reference_tag": line(reference, "const REFERENCE_TAG: &[u8] ="),
        "publication_limit": line(coordination, "pub const MAX_VALUE_BYTES: usize ="),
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


def verify(items, sections, constants, proof):
    for name, expected in EXPECTED.items():
        actual = hashlib.sha256(items[name].encode()).hexdigest()
        if actual != expected:
            raise ValueError(f"production source digest changed for {name}: {actual}")
        if sections[name] != items[name]:
            raise ValueError(f"Proof.rs projection differs from production source for {name}")
    for name, expected in EXPECTED_CONSTANTS.items():
        if constants[name] != expected:
            raise ValueError(f"production constant changed for {name}: {constants[name]}")
    for name, expected in PROOF_CONSTANTS.items():
        if expected not in proof:
            raise ValueError(f"Proof.rs does not model production constant {name}")


def expect_rejected(items, sections, constants, proof, label):
    try:
        verify(items, sections, constants, proof)
    except ValueError:
        return
    raise ValueError(f"negative control did not reject {label}")


def main():
    items = source_text()
    proof = PROOF.read_text()
    sections = {name: projection(proof, name) for name in ITEMS}
    constants = source_constants()
    if "--print-digests" in sys.argv:
        for name, item in items.items():
            print(f"{name} = {hashlib.sha256(item.encode()).hexdigest()}")
        return
    verify(items, sections, constants, proof)
    if "--self-test" in sys.argv:
        for name in items:
            changed_source = dict(items)
            changed_source[name] += " "
            expect_rejected(changed_source, sections, constants, proof, "changed source")
            changed_projection = dict(sections)
            changed_projection[name] += " "
            expect_rejected(items, changed_projection, constants, proof, "changed projection")
        print("source and projection negative controls rejected")
    else:
        print("source projections match pinned production items")


if __name__ == "__main__":
    main()
