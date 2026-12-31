#!/bin/sh
set -eu

# Exercise the real acceptance dispatcher without running Cargo or Redis.
repo=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)
root=$(mktemp -d "${TMPDIR:-/tmp}/m3-dispatch.XXXXXX")
trap 'rm -rf "$root"' EXIT
mkdir "$root/bin" "$root/target" "$root/stages"
export M3_SYNTHETIC_TARGET="$root/target"
export M3_WITNESS="$root/witness"
export TMPDIR="$root/stages"
export PATH="$root/bin:$PATH"

cat > "$root/bin/cargo" <<'STUB'
#!/bin/sh
set -eu
case "$1" in
  build)
    for binary in tunnel-test-harness tunnel-exit-node tunnel-deadman tunnel-mcp-fixture tunnel-acp-fixture; do
      [ "${M3_OMIT:-}" != "$binary" ] || continue
      artifact="$M3_SYNTHETIC_TARGET/$binary"
      if [ "$binary" = tunnel-test-harness ]; then
        cat > "$artifact" <<'HARNESS'
#!/bin/sh
set -eu
case "$1" in
  verify-m3-mcp-cloud-client)
    # Simulate Cargo losing the original executable while a gate is running.
    rm -f "$M3_SYNTHETIC_TARGET/tunnel-mcp-fixture"
    "${0%/*}/tunnel-mcp-fixture"
    echo respawn >> "$M3_WITNESS"
    ;;
  verify-m3-mcp-isolation)
    "${0%/*}/tunnel-mcp-fixture"
    echo isolation >> "$M3_WITNESS"
    ;;
esac
HARNESS
      else
        printf '#!/bin/sh\nexit 0\n' > "$artifact"
      fi
      chmod +x "$artifact"
      printf '{"reason":"compiler-artifact","target":{"name":"%s","kind":["bin"]},"profile":{"test":false},"executable":"%s"}\n' "$binary" "$artifact"
    done
    ;;
  test)
    case " $* " in
      *" process_residue "*)
        "$TUNNEL_MCP_FIXTURE_BIN"
        "$TUNNEL_DEADMAN_BIN"
        echo residue >> "$M3_WITNESS"
        ;;
      *" negotiated_http_window_ "*)
        test "$AGENT_TUNNEL_HTTP_EXCHANGE_LOG" = 1
        echo credit >> "$M3_WITNESS"
        ;;
      *) exit 93 ;;
    esac
    ;;
  *) exit 92 ;;
esac
STUB
chmod +x "$root/bin/cargo"

cd "$repo"
unset AGENT_TUNNEL_HTTP_EXCHANGE_LOG
export TEST_REDIS_URL=redis://synthetic.invalid/0
sh scripts/m3-harness-verify.sh > "$root/ok.log" 2>&1 || { cat "$root/ok.log" >&2; exit 1; }
printf 'respawn\nisolation\nresidue\ncredit\n' > "$root/expected"
cmp "$root/expected" "$M3_WITNESS"
test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"

if M3_OMIT=tunnel-mcp-fixture sh scripts/m3-harness-verify.sh > "$root/refused.log" 2>&1; then
  echo "missing fixture was accepted" >&2
  exit 1
fi
grep -Fq "expected one tunnel-mcp-fixture executable, found 0" "$root/refused.log"
test -z "$(find "$TMPDIR" -mindepth 1 -print -quit)"
echo "M3 dispatcher keeps the pinned fixture live through target reclamation and rejects missing artifacts"
