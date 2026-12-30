#!/bin/sh
# Independently authenticate the embedded relay's device and the TLS gateway's
# viewer. All identities are synthetic and all traffic stays on loopback.
set -eu
cd "$(dirname "$0")/.."
umask 077
log=$(mktemp "${TMPDIR:-/tmp}/viewer-mtls.XXXXXXXX")
trap 'rm -f "$log"' EXIT
target_dir=${CARGO_TARGET_DIR:-$(pwd)/target}
case "$target_dir" in
  /*) ;;
  *) target_dir="$(pwd)/$target_dir" ;;
esac
export TUNNEL_EXIT_NODE_BIN="$target_dir/debug/tunnel-exit-node"
cargo build --locked -p tunnel-exit-node --bin tunnel-exit-node
cargo test --locked -p tunnel-exit-core -p tunnel-exit-node --lib viewer_mtls
cargo test --locked -p tunnel-exit-node --bin tunnel-exit-node viewer_mtls
if ! cargo test --locked -p tunnel-test-harness --test e1_key_proof_client \
    viewer_mtls -- --include-ignored --test-threads=1 >"$log" 2>&1; then
  cat "$log" >&2
  exit 1
fi
cat "$log"
# A renamed filter must not turn this into a successful run of zero cases.
for case_name in \
  cli::viewer_mtls_cli_resolves_both_identities_and_exercises_the_example \
  viewer_mtls_pins_the_same_p256_identity_for_keyproof_rotation_and_reconnect \
  viewer_mtls_stays_pinned_while_a_broker_refreshes_on_supervised_reconnect \
  viewer_mtls_never_uses_the_client_issuer_as_a_server_root \
  viewer_mtls_rejects_a_missing_or_wrong_client_chain \
  viewer_mtls_does_not_replace_the_relay_device_key_proof \
  viewer_mtls_identity_is_not_sent_to_a_cross_origin_redirect
do
  grep -Fxq "test viewer_mtls::$case_name ... ok" "$log" || {
    echo "Missing viewer mTLS result for $case_name" >&2
    exit 1
  }
done
