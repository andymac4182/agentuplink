#!/usr/bin/env python3
"""Pin the production items and the concrete Kani adapter in Proof.rs."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
PROOF = Path(__file__).with_name("Proof.rs")
EXPECTED = {
    "limit_exceeded": "7e5726f123496497a023657589b7f938a5aaba1cbae2968f5e319585bb552cef",
    "shared_limit": "947a94d35886aee3d90d6bc62ae11960316a6075fd5831ba0226da19a0dbb25c",
    "shared_budget": "3b182a9136963e1466d71d20c541ec6451be1b1303608fc88a0aac443301c19a",
    "shared_constructor": "987415c9e1c1e9f9739a5dd11ddd155edca3b6cf39c25ec3c85034fe2e8b009c",
    "body_budget": "1810b743c2c4132a3e9f0163cc145f96124345ea2f1e443c7ae8550ecffbc8bf",
    "budget_constructor": "2e87a0f6569acefc9ba1b626b2208b545a1b74df7ebfd2d31e41b3898207cb5f",
    "reserve": "577d39a680e1f19d6936002592150da88e6ecfca88eb52cddda57d63b07f8f36",
    "body_charge": "7d5f93771885a147f047d4d96b2a916d88efd5bd8383e32e483b659b55c5a774",
    "body_charge_drop": "6b4daf8ccf649be1932be9de192dcafa64de9a0a5bd9e0a5c3f93ed167c1277d",
    "reserve_counter": "a17bf511332badecfe4855a7080e30bee7439a7cfdbf8e6671ac21d4271d15dc",
}

ITEMS = tuple(EXPECTED)


# Keep the production trait, Arc ownership, constructor body and every
# accounting operation. Only the callback type is fixed for model checking.
CONCRETE_LIMIT = {
    "shared_budget": (("Arc<dyn SharedByteLimit>", "Arc<CheckedLimit>"),),
    "shared_constructor": (
        ("pub fn new(limit: impl SharedByteLimit + 'static)", "fn new(limit: CheckedLimit)"),
        ("pub fn from_arc(limit: Arc<dyn SharedByteLimit>)", "fn from_arc(limit: Arc<CheckedLimit>)"),
    ),
}


def expected_projection(name, source):
    for declaration, concrete in CONCRETE_LIMIT.get(name, ()):
        if source.count(declaration) != 1:
            raise ValueError(f"expected one limit declaration in {name}")
        source = source.replace(declaration, concrete)
    return source


def source_text():
    lib = (ROOT / "crates/mesh-http/src/lib.rs").read_text()
    return {
        "limit_exceeded": block(lib, "pub enum LimitExceeded"),
        "shared_limit": block(lib, "pub trait SharedByteLimit:"),
        "shared_budget": line(lib, "pub struct SharedByteBudget("),
        "shared_constructor": block(lib, "impl SharedByteBudget {"),
        "body_budget": block(lib, "pub struct BodyBudget"),
        "budget_constructor": block(lib, "pub fn new_with_shared_bytes("),
        "reserve": block(lib, "pub fn reserve(self: &Arc<Self>, length: usize) -> Result<BodyCharge, LimitExceeded>"),
        "body_charge": block(lib, "pub struct BodyCharge"),
        "body_charge_drop": block(lib, "impl Drop for BodyCharge"),
        "reserve_counter": block(lib, "fn reserve_counter("),
    }



def block(text, marker):
    position = text.find(marker)
    if text.count(marker) != 1:
        raise ValueError(f"expected one source item marker: {marker}")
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
    if text.count(marker) != 1:
        raise ValueError(f"expected one source line: {marker}")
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
        if sections[name] != expected_projection(name, items[name]):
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
        for name, substitutions in CONCRETE_LIMIT.items():
            for _, concrete in substitutions:
                changed = dict(sections)
                changed[name] = changed[name].replace(concrete, "WrongLimit")
                expect_rejected(items, changed, "wrong concrete limiter")
        print("source, projection and concrete limiter negative controls rejected")
    else:
        print("source projections match pinned production items")


if __name__ == "__main__":
    main()
