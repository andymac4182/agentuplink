#!/bin/sh
# #403: stock single-node relay behind a synthetic HTTPS terminator.
#
# Run against a disposable plaintext Redis, for example:
#   TEST_REDIS_URL=redis://127.0.0.1:63790/ scripts/m7-proxy-terminated-verify.sh
# For the Linux ARM64 binary qualification, run this script natively on the
# target host with its disposable Redis and pinned Rust toolchain.
set -eu

if [ -z "${TEST_REDIS_URL:-}" ]; then
  echo "m7-proxy-terminated-verify: TEST_REDIS_URL (a disposable plaintext Redis) is required." >&2
  exit 2
fi

target_dir=${CARGO_TARGET_DIR:-$(pwd)/target}
export TUNNEL_RELAY_BIN="$target_dir/debug/tunnel-relay"
export TUNNEL_EXIT_NODE_BIN="$target_dir/debug/tunnel-exit-node"

echo "m7-proxy-terminated-verify: build stock relay and exit-node binaries" >&2
cargo build --locked -p tunnel-relay -p tunnel-exit-node --bins

echo "m7-proxy-terminated-verify: run #403 process acceptance" >&2
test_name=proxy_terminated::m7_proxy_terminated_stock_process_provisions_echo_and_recovers
# Cargo succeeds when no test matches. Require the live process marker.
if ! output=$(cargo test --locked -p tunnel-relay --test m6_provisioning_process \
  -- --exact "$test_name" --ignored --nocapture --test-threads=1); then
  printf '%s\n' "$output" >&2
  exit 1
fi
printf '%s\n' "$output"
if ! printf '%s\n' "$output" | grep -Fq 'm7-proxy-terminated-process ok nonce='; then
  echo "m7-proxy-terminated-verify: missing stock process result" >&2
  exit 1
fi
