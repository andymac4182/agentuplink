#!/usr/bin/env bash
# AU-IDLE-STATE-01. Run only in a coordinated native slot, from the checkout root.
set -euo pipefail
export CARGO_TARGET_DIR="$PWD/target"
stamp="idle-session-$(date -u +%Y%m%dT%H%M%SZ)-$$ head=$(git rev-parse HEAD)"
echo "$stamp"
uname -sm
rustc +1.100.1 -Vv

# As in scripts/check-quic-event-allocations.sh, reuse the System counters
# without linking them into other targets or ordinary cargo test runs.
mkdir -p "$CARGO_TARGET_DIR"
meter=$(mktemp -d "$CARGO_TARGET_DIR/idle-session.XXXXXXXX")/libsession_heap.rlib
{
    cat crates/redis-twin/measure/src/meter.rs
    echo 'pub use heap::snapshot;'
} | rustc +1.100.1 --edition 2024 --crate-type rlib --crate-name session_heap - -o "$meter"

binary=$(
    cargo +1.100.1 rustc -j 1 --locked -p tunnel-relay --profile test --lib \
        --message-format=json-render-diagnostics -- --cfg au_session_alloc \
        --check-cfg 'cfg(au_session_alloc)' --extern "session_heap=$meter" |
        python3 -I -B -c '
import json, sys
binary, = (row["executable"] for row in map(json.loads, sys.stdin)
           if row.get("executable") and row["profile"]["test"])
print(binary)'
)
case_name=actor::data_budget_boundary_tests::idle_state_tests::retained_session
"$binary" --list --exact "$case_name" | grep -Fx "$case_name: test"
# The counter sees the whole process. Require the exact test AND meter output.
output=$("$binary" --exact "$case_name" --ignored --test-threads=1 --nocapture)
printf '%s\n' "$output"
grep -Eq 'case=fresh_repeat retained_bytes=[1-9][0-9]*$' <<<"$output"
echo "$stamp"
