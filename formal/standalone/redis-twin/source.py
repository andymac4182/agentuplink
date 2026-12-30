from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
LIB = (ROOT / "crates/redis-twin/src/lib.rs").read_text()
CAPACITY = (ROOT / "crates/redis-twin/src/capacity.rs").read_text()
PRODUCTION = (ROOT / "crates/redis-twin/src/capacity_word.rs").read_text()
PROOF = Path(__file__).with_name("Proof.rs").read_text()
CONFIG = (ROOT / "crates/redis-twin/src/lib.rs").read_text()
WINDOW = (ROOT / "crates/redis-twin/src/window.rs").read_text()

assert "mod capacity_word;" in LIB
assert "capacity_word::commit_word(" in CAPACITY
assert "Decision::Closed" in CAPACITY
assert "Decision::Wait(need)" in CAPACITY
assert "Decision::Grant(next)" in CAPACITY
assert "compare_exchange_weak(" in CAPACITY
assert "pub(crate) fn commit_word(" in PRODUCTION
assert '#[path = "../../../crates/redis-twin/src/capacity_word.rs"]' in PROOF
assert "1..=65536" in CONFIG
assert "1..=1024" in CONFIG
assert "1..=16" in CONFIG
assert "(config.queue + 1 + initial).max(config.max_batches * config.batch_commands)" in WINDOW
assert "callers_limit <= 67_585" in PROOF
