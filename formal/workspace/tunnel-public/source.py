"""Check the catalog constant supplied to the standalone solver."""
from pathlib import Path
import re

suite = Path(__file__).resolve().parent
source = suite.parents[2] / "crates/tunnel-catalog/src/redis/addresses.rs"
declaration = r"^pub const MAX_ADDRESS_NAME: usize = ([0-9]+);$"
expected = re.findall(declaration, source.read_text(encoding="utf-8"), re.MULTILINE)
actual = re.findall(declaration, (suite / "Proof.rs").read_text(encoding="utf-8"), re.MULTILINE)
if len(expected) != 1 or actual != expected:
    raise SystemExit("catalog address-length premise differs from the proof")
