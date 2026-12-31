from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
LIB = (ROOT / "tests/redis-transport-contract/src/lib.rs").read_text()
CAPACITY = (ROOT / "tests/redis-transport-contract/src/capacity.rs").read_text()
PRODUCTION = (ROOT / "tests/redis-transport-contract/src/capacity_word.rs").read_text()
PROOF = Path(__file__).with_name("Proof.rs").read_text()
CONFIG = LIB
WINDOW = (ROOT / "tests/redis-transport-contract/src/window.rs").read_text()

assert "mod capacity_word;" in LIB
assert "capacity_word::commit_word(" in CAPACITY
assert "Decision::Closed" in CAPACITY
assert "Decision::Wait(need)" in CAPACITY
assert "Decision::Grant(next)" in CAPACITY
assert "compare_exchange_weak(" in CAPACITY
assert "pub(crate) fn commit_word(" in PRODUCTION
assert '#[path = "../../../tests/redis-transport-contract/src/capacity_word.rs"]' in PROOF
assert "1..=65536" in CONFIG
assert "1..=1024" in CONFIG
assert "1..=16" in CONFIG
assert "(config.queue + 1 + initial).max(config.max_batches * config.batch_commands)" in WINDOW
assert "callers_limit <= 67_585" in PROOF
