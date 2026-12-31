#!/bin/sh
# Task row M6-06: clean shutdown from every data-socket rotation phase, on
# shipped binaries against a real Redis.
#
#   TEST_REDIS_URL=redis://127.0.0.1:63790/ scripts/m6-shutdown-phases-verify.sh
#
# 1. Builds a separate m606-shutdown-client using
#    the exit node CLI entry point with test-hooks. Cargo reports the exact
#    binary path, including any configured target triple. The instrumented
#    client never replaces the ordinary tunnel-exit-node executable.
# 2. Runs `crates/tunnel-relay/tests/m6_shutdown_phases_process.rs`: for each
#    of active, preparing, quiescing, draining, committing, aborting and
#    retiring, the client and relay are sent SIGTERM while they report that
#    phase. A third test cuts only the active data path, holds the replacement
#    at a loopback proxy, witnesses `recovering` on both sides, and sends
#    SIGTERM to each side. Every case must exit 0 in order, leave no process
#    in its group, release the device's owner slot, and give the echo in flight
#    an explicit outcome.
#
# All four tests are `#[ignore]`d in the ordinary workspace run. A filtered or
# skipped test prints `0 passed` and exits 0, so this script requires the
# run's own pass count, every case's `m606-shutdown ok` line and all summary
# lines, and exits 1 when any is missing: green here means the tests ran.
set -eu

if [ -z "${TEST_REDIS_URL:-}" ]; then
  echo "m6-shutdown-phases-verify: TEST_REDIS_URL (a disposable plaintext Redis) is required." >&2
  exit 2
fi
export TEST_REDIS_URL

scratch=$(mktemp -d "${TMPDIR:-/tmp}/m6-shutdown-phases-verify.XXXXXX")
trap 'rm -rf "$scratch"' EXIT

# The integration test already builds the relay and obtains its path from
# CARGO_BIN_EXE_tunnel-relay. Do not let a stale override select another one.
unset TUNNEL_RELAY_BIN
echo "m6-shutdown-phases-verify: build separate rotation test client" >&2
TUNNEL_EXIT_NODE_BIN=$(python3 -I -B "$(dirname -- "$0")/build-test-harness.py" --shutdown-client)
export TUNNEL_EXIT_NODE_BIN

echo "m6-shutdown-phases-verify: shutdown matrix" >&2
cargo test -p tunnel-relay --test m6_shutdown_phases_process --locked -- --ignored --nocapture --test-threads=1 \
  > "$scratch/shutdown.log" 2>&1 || { cat "$scratch/shutdown.log" >&2; exit 1; }
cat "$scratch/shutdown.log"
for needle in "test result: ok. 4 passed" \
  "m606-shutdown matrix ok side=client cases=7" "m606-shutdown matrix ok side=relay cases=7" \
  "m606-shutdown recovery matrix ok cases=2" \
  "m606-shutdown relay status socket ok" "client=$TUNNEL_EXIT_NODE_BIN"; do
  if ! grep -Fq -- "$needle" "$scratch/shutdown.log"; then
    echo "m6-shutdown-phases-verify: FAILED: output lacks '$needle'" >&2
    exit 1
  fi
done
for side in client relay; do
  if ! grep -q -- "m606-shutdown witness case=$side-recovering side=$side client_phase=recovering relay_phase=recovering" "$scratch/shutdown.log"; then
    echo "m6-shutdown-phases-verify: FAILED: no bilateral recovering witness for $side" >&2
    exit 1
  fi
  if ! grep -q -- "m606-shutdown ok case=$side-recovering " "$scratch/shutdown.log"; then
    echo "m6-shutdown-phases-verify: FAILED: no ok line for $side-recovering" >&2
    exit 1
  fi
done
for side in client relay; do
  for phase in active preparing quiescing draining committing aborting retiring; do
    if ! grep -q -- "m606-shutdown ok case=$side-$phase " "$scratch/shutdown.log"; then
      echo "m6-shutdown-phases-verify: FAILED: no ok line for $side-$phase" >&2
      exit 1
    fi
  done
done
echo "m6-shutdown-phases-verify: ok" >&2
