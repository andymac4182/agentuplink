#!/bin/sh
set -eu

# Regression coverage for the M7 harness's Cargo-to-direct-binary dispatch.
# The real suite is intentionally not started here: these cases replace Cargo,
# the three helper scripts, and the built harness with bounded synthetic shell
# stubs. They prove source-gate preservation, one targeted build, inherited
# environment/cwd, target-triple selection, and failure propagation.

repo=$(CDPATH="" cd -- "$(dirname -- "$0")/.." && pwd)
script="$repo/scripts/m7-harness-verify.sh"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/m7-harness-dispatch.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM

expected_count=$(awk '/^[[:space:]]+cargo run --locked -p tunnel-test-harness -- / {count++} END {print count + 0}' "$script")
test "$expected_count" -gt 0

run_case() {
  name=$1
  fail_gate=${2:-}
  root="$tmp/$name"
  stubbin="$root/bin"
  target="$root/custom-target"
  log="$root/commands.log"
  mkdir -p "$stubbin" "$target"
  : > "$log"

  # Cargo never reaches the network; it records commands and emits one exact
  # compiler-artifact path for the synthetic target-triple binary.
  cat > "$stubbin/cargo" <<'STUB'
#!/bin/sh
set -eu
printf 'cargo\t%s\n' "$*" >> "$M7_STUB_LOG"
case "${1:-}" in
  metadata)
    printf '{"target_directory":"%s"}\n' "$CARGO_TARGET_DIR"
    ;;
  build)
    artifact="$CARGO_TARGET_DIR/debug/tunnel-test-harness"
    emit_artifact=0
    case " $* " in
      *" --workspace --bins "*) ;;
      *)
        artifact="$CARGO_TARGET_DIR/${M7_TARGET_SUBDIR:-debug}/debug/tunnel-test-harness"
        emit_artifact=1
        ;;
    esac
    mkdir -p "$(dirname "$artifact")"
    cat > "$artifact" <<'HARNESS'
#!/bin/sh
set -eu
printf 'harness\t%s\tmarker=%s\tcwd=%s\tbin=%s\n' "$*" "${M7_DISPATCH_MARKER:-unset}" "$PWD" "$0" >> "$M7_STUB_LOG"
if [ "${M7_FAIL_GATE:-}" = "${1:-}" ]; then
  exit 37
fi
HARNESS
    chmod +x "$artifact"
    if [ "$emit_artifact" -eq 1 ]; then
      printf '{"reason":"compiler-artifact","target":{"name":"tunnel-test-harness","kind":["bin"]},"profile":{"test":false},"executable":"%s"}\n' "$artifact"
    fi
    ;;
esac
STUB
  chmod +x "$stubbin/cargo"

  # These helpers are separate gates in the source list.  Stub only those
  # exact scripts; an accidental unrelated bash command still uses real bash.
  cat > "$stubbin/bash" <<'STUB'
#!/bin/sh
set -eu
case "${1:-}" in
  scripts/m6-authority-faults-verify.sh|scripts/m6-authority-recovery-verify.sh|scripts/m7-redis-lane-restart-verify.sh)
    printf 'helper\t%s\n' "$*" >> "$M7_STUB_LOG"
    exit 0
    ;;
  *)
    exec /bin/bash "$@"
    ;;
esac
STUB
  chmod +x "$stubbin/bash"

  status=0
  (
    cd "$repo"
    TEST_REDIS_URL=redis://synthetic.invalid/0 \
      TUNNEL_CATALOG_REDIS_URL=redis://synthetic.invalid/0 \
      CARGO_TARGET_DIR="$target" \
      M7_STUB_LOG="$log" \
      M7_DISPATCH_MARKER="marker-$name" \
      M7_FAIL_GATE="$fail_gate" \
      M7_TARGET_SUBDIR=target-triple \
      PATH="$stubbin:$PATH" \
      sh "$script" >"$root/stdout.log" 2>"$root/stderr.log"
  ) || status=$?

  if [ -n "$fail_gate" ]; then
    test "$status" -eq 37
    actual_count=$(awk -F '\t' '$1 == "harness" {count++} END {print count + 0}' "$log")
    test "$actual_count" -gt 0
    test "$actual_count" -lt "$expected_count"
    last_gate=$(awk -F '\t' '$1 == "harness" {last=$2} END {print last}' "$log")
    test "$last_gate" = "$fail_gate"
  else
    test "$status" -eq 0
    actual_count=$(awk -F '\t' '$1 == "harness" {count++} END {print count + 0}' "$log")
    test "$actual_count" -eq "$expected_count"

    # Every source cargo-run gate reaches the direct artifact in the same order.
    python3 - "$script" "$log" "$repo" <<'PY'
import re
import sys
from pathlib import Path

script, log, repo = map(Path, sys.argv[1:])
expected = re.findall(
    r"^[ \t]+cargo run --locked -p tunnel-test-harness -- ([^\n]+)$",
    script.read_text(),
    re.MULTILINE,
)
actual = []
markers = []
directories = []
executables = []
for line in log.read_text().splitlines():
    fields = line.split("\t")
    if fields[0] != "harness":
        continue
    actual.append(fields[1])
    markers.append(fields[2])
    directories.append(fields[3])
    executables.append(fields[4])
assert actual == expected, (len(actual), len(expected), actual[:3], expected[:3])
assert markers == ["marker=marker-success"] * len(actual)
assert directories == [f"cwd={repo}"] * len(actual)
assert executables and all("/custom-target/target-triple/debug/tunnel-test-harness" in path for path in executables)
PY

    # One initial workspace build and one final targeted harness build.  The
    # exact compiler-artifact path selects the target-triple binary rather than
    # the stale host artifact, and no outer cargo run survives dispatch.
    test "$(awk -F '\t' '$1 == "cargo" && $2 == "build --locked --workspace --bins" {count++} END {print count + 0}' "$log")" -eq 1
    test "$(awk -F '\t' '$1 == "cargo" && $2 == "build --locked -p tunnel-test-harness --message-format=json-render-diagnostics" {count++} END {print count + 0}' "$log")" -eq 1
    test "$(awk -F '\t' '$1 == "cargo" && $2 ~ /^run --locked -p tunnel-test-harness --/ {count++} END {print count + 0}' "$log")" -eq 0
  fi
}

run_case success
run_case failure verify-m7-production
echo "test_m7_harness_dispatch: PASS (${expected_count} direct gates; failure propagation verified)"
