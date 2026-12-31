#!/usr/bin/env bash
# Run from the repository root with a private CARGO_TARGET_DIR.
set -euo pipefail

: "${CARGO_TARGET_DIR:?set a private target directory for this trial}"
quinn=(--locked --manifest-path vendor/quinn-proto/Cargo.toml --no-default-features --lib)
modes=(rustls-aws-lc-rs "rustls-aws-lc-rs,compact-quic-events")

# Let Cargo create and tag the private target before adding the meter.
for features in "${modes[@]}"; do
    cargo +1.100.1 test "${quinn[@]}" --features "$features" -- \
        --test-threads=1 --nocapture packet::queue_tests::
done
meter_dir=$(mktemp -d "$CARGO_TARGET_DIR/quic-meter.XXXXXXXX")
meter="$(cd "$meter_dir" && pwd -P)/libqueue_heap.rlib"
trap 'rm -f "$meter"; rmdir "$meter_dir"' EXIT

# Reuse the existing System allocator counters without instrumenting Quinn
# in normal builds, the workspace, or any of the measured dependencies.
{
    cat crates/mesh-cache-distributed/measure/src/meter.rs
    # Keep the queue's four-counter interface independent of the optional
    # process-wide high-water mark reported by the shared meter.
    cat <<'RS'
pub fn snapshot() -> [u64; 4] {
    let [allocs, reallocs, requested, live, ..] = heap::snapshot();
    [allocs, reallocs, requested, live]
}
RS
} | (
    # rustc resolves modules in a stdin crate relative to its working directory.
    # Keep budget_policy.rs and any further siblings next to the shared meter.
    cd crates/mesh-cache-distributed/measure/src
    rustc +1.100.1 --edition 2024 --crate-type rlib --crate-name queue_heap - -o "$meter"
)

case_name=packet::queue_tests::allocation_counts
for features in "${modes[@]}"; do
    echo "quinn-proto features=$features"
    binary=$(
        cargo +1.100.1 rustc "${quinn[@]}" --features "$features" --profile test \
            --message-format=json-render-diagnostics -- --cfg au_queue_alloc --extern "queue_heap=$meter" |
        python3 -I -B -c '
import json, sys
binary, = (row["executable"] for row in map(json.loads, sys.stdin)
           if row.get("executable") and row["profile"]["test"])
print(binary)'
    )
    "$binary" --list --exact "$case_name" | grep -Fx "$case_name: test"
    "$binary" --test-threads=1 --nocapture --exact "$case_name"
done
