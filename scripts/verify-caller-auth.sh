#!/bin/sh
# Run with a disposable plaintext loopback Redis. The fixture provisions
# fresh namespaces and presents the relay with a local, verified TLS endpoint.
set -eu
cd "$(dirname "$0")/.."
: "${TEST_REDIS_URL:?set TEST_REDIS_URL to a disposable loopback Redis}"
case "$TEST_REDIS_URL" in
  redis://127.0.0.1:*) ;;
  *) echo "Use redis://127.0.0.1:PORT/ for this test" >&2; exit 2 ;;
esac

umask 077
log=$(mktemp "${TMPDIR:-/tmp}/caller-auth.XXXXXXXX")
trap 'rm -f "$log"' EXIT
target_dir=${CARGO_TARGET_DIR:-$(pwd)/target}
export TUNNEL_EXIT_NODE_BIN="$target_dir/debug/tunnel-exit-node"
export TUNNEL_CALLER_VERIFIER_BIN="$target_dir/debug/examples/caller_verifier"
# Use Cargo's CARGO_BIN_EXE_tunnel-relay for this checkout.
unset TUNNEL_RELAY_BIN
cargo build --locked -p tunnel-exit-node --bin tunnel-exit-node
cargo build --locked -p tunnel-relay --example caller_verifier
cargo test --locked -p tunnel-relay --example caller_verifier
cargo test --locked -p tunnel-relay --lib caller_verification
if ! cargo test --locked -p tunnel-relay --test m6_provisioning_process -- \
    callers:: --ignored --nocapture --test-threads=1 >"$log" 2>&1; then
  cat "$log" >&2
  exit 1
fi
cat "$log"
for marker in "caller-identity ok" "caller-mixed ok" "caller-proxy ok" \
    "caller-origin ok gateway_pair=true gateway_renewal=true same_delegated_stream=true"; do
  grep -Fq "$marker" "$log" || { echo "Missing test result $marker" >&2; exit 1; }
done
