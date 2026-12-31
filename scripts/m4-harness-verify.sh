#!/bin/sh
set -eu

# M4 harness gates.  The M4 filesystem gates run over the M7 production cluster
# fixture (three in-process relays, real HTTP/3 peers, real device WebSockets)
# but prove M4 behavior, so they are registered here rather than in the M7 or
# M3 suites.  Keep Cargo configuration supplied by the caller intact.
if [ -z "${TEST_REDIS_URL:-}" ]; then
  echo "m4-harness-verify: TEST_REDIS_URL is required for a disposable Redis primary." >&2
  exit 2
fi

if [ -z "${TUNNEL_CATALOG_REDIS_URL:-}" ]; then
  export TUNNEL_CATALOG_REDIS_URL="$TEST_REDIS_URL"
fi

. "$(dirname -- "$0")/harness-gates.sh"

gate "build locked workspace binaries" \
  cargo build --locked --workspace --bins

gate "M4 filesystem gate 4: split owner/data/consumer relays, descriptor and refusal matrix, 9P session, capability matrix and refused mutations" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-real-path

gate "M4-80: private peer-admission race held before 101, owner fencing, grant revision, typed refusals and cleanup" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-peer-admission

gate "M4 filesystem gate 5: split owner/data/consumer relays, write grants, hard-link rule, interrupted write and reply-path loss with unknown outcome" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-write-path

gate "M4 filesystem gate 6: the real TypeScript client against real relay and device sockets" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-client-e2e

# Unlike gate 6, this loads the actual pinned framework packages. Dependency
# installation is a separate prerequisite so a missing framework cannot be
# mistaken for an adapter passing against a local substitute.
TUNNEL_TEST_FS_ADAPTERS_ROTATION_INGRESS=owner \
gate "M4-68: four installed frameworks across an actual 300-second rotation and grant revocation" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-adapters-rotation

TUNNEL_TEST_FS_ADAPTERS_ROTATION_INGRESS=peer \
gate "M4-84: the same installed-framework rotation and revocation through non-owner ingress" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-adapters-rotation

gate "M6-C200: the real TypeScript client against a real relay listener at its connection limit" \
  cargo run --locked -p tunnel-test-harness -- verify-m6-ts-connection-limit

gate "M6-C244: real endpoint fid ownership until walk and clunk confirmation" \
  cargo run --locked -p tunnel-test-harness -- verify-m6-ts-fid-ordering

gate "M4 filesystem gate 7: split owner/data/consumer relays and a live 9P session across a real scheduled rotation" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-rotation

gate "M4 filesystem gate 8: a 9P session lost with a request outstanding, and a replacement session that restores no fids" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-consumer-loss

gate "M4 filesystem gate 9: a 9P session held across a real control-epoch change, with the exchange in flight" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-epoch-change

gate "M4 filesystem gate 10: a 9P mutation outstanding while the connector's real process is killed and replaced" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-process-restart

gate "M4 filesystem gate 11: split owner/data/consumer relays, failed data-socket replacement and retained 9P recovery (M4-29)" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-data-recovery

gate "M4 filesystem gate 11b: the same failure while the device's reply is parked for credit, so its ACK for the held Tread is lost (M6-C163)" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-data-recovery-lost-ack

gate "M4 filesystem gate 12: a Twrite and a Tflush held across two real scheduled rotations, classified from the export's own host directory" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-rotation-write

gate "M4 filesystem gate 13: a Twrite held across a real connector process failure, classified as an unknown outcome the caller may not retry" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-write-restart

gate "M4 filesystem gate 14: a Trename held across that same process failure, whose namespace effect is measured per name, proven native by its inode, and whose refusal is discriminated from a host refusal by errno" \
  cargo run --locked -p tunnel-test-harness -- verify-m4-fs-rename-restart

echo "m4-harness-verify: implemented M4 harness suite passed" >&2
