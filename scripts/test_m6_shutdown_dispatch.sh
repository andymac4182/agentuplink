#!/bin/sh
set -eu

# Exercise dispatch and witness checks without starting any services.
repo=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/m6-dispatch.XXXXXX")
trap 'rm -rf "$work"' EXIT
export PATH="$work:$PATH" CARGO_TARGET_DIR="$work/custom target"
export TUNNEL_RELAY_BIN="$work/stale-relay"
export TEST_REDIS_URL=redis://127.0.0.1:1/ TUNNEL_EXIT_NODE_BIN="$work/stale"
mkdir -p "$CARGO_TARGET_DIR/debug"
ordinary="$CARGO_TARGET_DIR/debug/tunnel-exit-node"
echo ordinary > "$ordinary"
cat > "$work/cargo" <<'STUB'
#!/bin/sh
set -eu
artifact="$CARGO_TARGET_DIR/triple/debug/m606-shutdown-client"
case "$1" in
  build)
    case " $* " in
      *" -p tunnel-relay "*) echo "redundant relay build" >&2; exit 1 ;;
      *" --bin m606-shutdown-client --features test-hooks "*) ;;
      *) echo hooked > "$CARGO_TARGET_DIR/debug/tunnel-exit-node"; exit 1 ;;
    esac
    mkdir -p "$(dirname "$artifact")"
    touch "$artifact"
    chmod +x "$artifact"
    case "$FAULT" in
      build) exit 73 ;;
      missing)
        printf '{"reason":"compiler-artifact","target":{"name":"tunnel-exit-node","kind":["bin"]},"profile":{"test":false},"executable":"%s"}\n' "$artifact"
        exit 0 ;;
    esac
    row=$(printf '{"reason":"compiler-artifact","target":{"name":"m606-shutdown-client","kind":["bin"]},"profile":{"test":false},"executable":"%s"}' "$artifact")
    echo "$row"
    if [ "$FAULT" = duplicate ]; then echo "$row"; fi
    ;;
  test)
    test -z "${TUNNEL_RELAY_BIN+x}"
    test "$TUNNEL_EXIT_NODE_BIN" = "$artifact"
    echo "client=$artifact"
    for side in client relay; do
      echo "m606-shutdown matrix ok side=$side cases=7"
      for phase in active preparing quiescing draining committing aborting retiring recovering; do
        echo "m606-shutdown ok case=$side-$phase ok"
      done
      if [ "$FAULT" != "$side" ]; then
        echo "m606-shutdown witness case=$side-recovering side=$side client_phase=recovering relay_phase=recovering"
      fi
    done
    echo "m606-shutdown recovery matrix ok cases=2"
    if [ "$FAULT" != status ]; then echo "m606-shutdown relay status socket ok"; fi
    echo "test result: ok. 4 passed"
    ;;
  *) exit 1 ;;
esac
STUB
chmod +x "$work/cargo"
for fault in none build missing duplicate client relay status; do
  if FAULT="$fault" sh "$repo/scripts/m6-shutdown-phases-verify.sh" >"$work/log" 2>&1; then
    test "$fault" = none || { echo "accepted $fault" >&2; exit 1; }
    grep -Fx 'm6-shutdown-phases-verify: ok' "$work/log"
  else
    code=$?
    case "$fault" in
      none) cat "$work/log" >&2; exit 1 ;;
      build) test "$code" -eq 73 ;;
      missing) grep -Fq "expected one m606-shutdown-client executable, found 0" "$work/log" ;;
      duplicate) grep -Fq "expected one m606-shutdown-client executable, found 2" "$work/log" ;;
      client|relay) grep -Fq "no bilateral recovering witness for $fault" "$work/log" ;;
      status) grep -Fq "output lacks 'm606-shutdown relay status socket ok'" "$work/log" ;;
    esac
  fi
  grep -qx ordinary "$ordinary"
done
echo "m6 dispatch: isolated binary, build failure, artifact checks and both recovery witnesses passed"
