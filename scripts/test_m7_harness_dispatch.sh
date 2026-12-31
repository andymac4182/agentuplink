#!/bin/sh
set -eu

# Regression coverage for Cargo-to-direct-binary acceptance dispatch.
# The real suite is intentionally not started here: these cases replace Cargo,
# the three helper scripts, and the built harness with bounded synthetic shell
# stubs. They prove source-gate preservation, workspace reuse, inherited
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
  evict_after=${3:-}
  evict_binary=${4:-tunnel-test-harness}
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
  test)
    case " $* " in
      *" --test "*)
        # Simulate Cargo installing a different binary during integration tests.
        printf '#!/bin/sh\nexit 88\n' > "$CARGO_TARGET_DIR/target-triple/debug/tunnel-test-harness"
        ;;
    esac
    ;;
  build)
    artifact="$CARGO_TARGET_DIR/debug/tunnel-test-harness"
    emit_artifact=0
    case " $* " in
      *" --message-format=json-render-diagnostics "*)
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
if [ -n "${M7_EVICT_AFTER:-}" ] && [ "$M7_EVICT_AFTER" = "$1" ]; then
  # Only executables in this case's synthetic target can be removed.
  test "$0" = "$CARGO_TARGET_DIR/target-triple/debug/tunnel-test-harness"
  case "$M7_EVICT_BINARY" in tunnel-test-harness|tunnel-exit-node) ;; *) exit 89 ;; esac
  rm -f "${0%/*}/$M7_EVICT_BINARY"
fi
case "${1:-}" in
  verify-m7-production)
    test -x "${0%/*}/tunnel-exit-node"
    ;;
esac
if [ "${M7_MISSING_PASS_LINE:-}" != "${1:-}" ]; then
  case "${1:-}" in
    verify-m2|verify-m2-default) printf '%s\n' 'M2 continuous traffic passed: synthetic' ;;
    verify-m2-faults) printf '%s\n' 'M2 fault sequence passed: synthetic' ;;
  esac
fi
HARNESS
    chmod +x "$artifact"
    for sibling in tunnel-exit-node tunnel-deadman tunnel-mcp-fixture tunnel-acp-fixture; do
      printf '#!/bin/sh\nexit 0\n' > "${artifact%/*}/$sibling"
      chmod +x "${artifact%/*}/$sibling"
    done
    if [ "$emit_artifact" -eq 1 ] && [ "${M7_NO_ARTIFACT:-0}" -eq 0 ]; then
      for binary in tunnel-test-harness tunnel-exit-node tunnel-deadman tunnel-mcp-fixture tunnel-acp-fixture; do
        printf '{"reason":"compiler-artifact","target":{"name":"%s","kind":["bin"]},"profile":{"test":false},"executable":"%s"}\n' "$binary" "${artifact%/*}/$binary"
      done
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
  scripts/m7-redis-lane-restart-verify.sh)
    test "$HARNESS_BIN" = "$CARGO_TARGET_DIR/target-triple/debug/tunnel-test-harness"
    "$HARNESS_BIN" redis-lane-restart
    ;;
  scripts/m6-authority-faults-verify.sh|scripts/m6-authority-recovery-verify.sh)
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
    unset HARNESS_BIN
    TEST_REDIS_URL=redis://synthetic.invalid/0 \
      TUNNEL_CATALOG_REDIS_URL=redis://synthetic.invalid/0 \
      CARGO_TARGET_DIR="$target" \
      M7_STUB_LOG="$log" \
      M7_DISPATCH_MARKER="marker-$name" \
      M7_FAIL_GATE="$fail_gate" \
      M7_EVICT_AFTER="$evict_after" \
      M7_EVICT_BINARY="$evict_binary" \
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
    if [ "$status" -ne 0 ]; then
      printf 'dispatch case %s exited %s\n' "$name" "$status" >&2
      tail -n 3 "$root/stderr.log" >&2
      return 1
    fi
    actual_count=$(awk -F '\t' '$1 == "harness" {count++} END {print count + 0}' "$log")
    test "$actual_count" -eq "$((expected_count + 1))"

    # Every source cargo-run gate reaches the direct artifact in the same order.
    python3 - "$script" "$log" "$repo" "$name" <<'PY'
import re
import sys
from pathlib import Path

script, log, repo = map(Path, sys.argv[1:4])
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
assert actual == ["redis-lane-restart", *expected], (len(actual), len(expected), actual[:3], expected[:3])
assert markers == [f"marker=marker-{sys.argv[4]}"] * len(actual)
assert directories == [f"cwd={repo}"] * len(actual)
assert executables and all("/custom-target/target-triple/debug/tunnel-test-harness" in path for path in executables)
PY

    # Workspace build, refresh before the Redis helper and refresh again
    # after the remaining integration tests replace the artifact.
    builds=3
    if [ -n "$evict_after" ]; then builds=4; fi
    test "$(awk -F '\t' '$1 == "cargo" && $2 == "build --locked --workspace --bins --message-format=json-render-diagnostics" {count++} END {print count + 0}' "$log")" -eq "$builds"
    test "$(awk -F '\t' '$1 == "cargo" && $2 !~ /^(test |build --locked --workspace --bins )/ {count++} END {print count + 0}' "$log")" -eq 0
  fi
}

run_case success
run_case reclaimed '' verify-e1-33-held-cut-embedded
run_case reclaimed-sibling '' verify-m7-cluster tunnel-exit-node
run_case failure verify-m7-production

run_workspace_case() {
  name=$1
  milestone=$2
  argument=$3
  expected_gates=$4
  expected_status=$5
  fail_gate=${6:-}
  missing_pass_line=${7:-}
  no_artifact=${8:-0}
  root="$tmp/$name"
  log="$root/commands.log"
  mkdir -p "$root/custom-target"
  : > "$log"
  status=0
  (
    cd "$repo"
    unset HARNESS_BIN
    TEST_REDIS_URL=redis://synthetic.invalid/0 \
      CARGO_TARGET_DIR="$root/custom-target" \
      M7_STUB_LOG="$log" \
      M7_TARGET_SUBDIR=target-triple \
      M7_FAIL_GATE="$fail_gate" \
      M7_MISSING_PASS_LINE="$missing_pass_line" \
      M7_NO_ARTIFACT="$no_artifact" \
      PATH="$tmp/success/bin:$PATH" \
      sh "$repo/scripts/$milestone-harness-verify.sh" "$argument" \
      >"$root/stdout.log" 2>"$root/stderr.log"
  ) || status=$?
  test "$status" -eq "$expected_status"
  test "$(awk -F '\t' '$1 == "cargo" && $2 == "build --locked --workspace --bins --message-format=json-render-diagnostics" {count++} END {print count + 0}' "$log")" -eq 1
  test "$(awk -F '\t' '$1 == "cargo" && $2 !~ /^test / {count++} END {print count + 0}' "$log")" -eq 1
  actual_gates=$(awk -F '\t' '$1 == "harness" {print $2}' "$log" | paste -sd '|' -)
  test "$actual_gates" = "$expected_gates"
  if [ -n "$expected_gates" ]; then
    if [ "$milestone" = m3 ]; then
      awk -F '\t' '$1 == "harness" && $5 !~ /m3-gate-executables\.[^\/]+\/tunnel-test-harness$/ {exit 1}' "$log"
    else
      awk -F '\t' '$1 == "harness" && $5 !~ /custom-target\/target-triple\/debug\/tunnel-test-harness$/ {exit 1}' "$log"
    fi
  fi
}

run_workspace_case m1 m1 '--synthetic-argument' 'verify --synthetic-argument' 0
run_workspace_case m2 m2 accelerated 'verify-m2|verify-m2-faults' 0
run_workspace_case m2-default m2 default 'verify-m2-default' 0
run_workspace_case m2-failure m2 accelerated verify-m2 37 verify-m2
run_workspace_case m2-no-pass m2 accelerated verify-m2 1 '' verify-m2
run_workspace_case m1-no-artifact m1 '--synthetic-argument' '' 1 '' '' 1
for suite in m3 m4 m8; do
  expected=$(sed -n 's/^  cargo run --locked -p tunnel-test-harness -- //p' "$repo/scripts/$suite-harness-verify.sh" | paste -sd '|' -)
  test -n "$expected"
  run_workspace_case "$suite" "$suite" '' "$expected" 0
  run_workspace_case "$suite-failure" "$suite" '' "${expected%%|*}" 37 "${expected%%|*}"
  run_workspace_case "$suite-no-artifact" "$suite" '' '' 1 '' '' 1
done
echo "test_m7_harness_dispatch: PASS (M1-M4 and M8 single builds, ${expected_count} M7 gates and Redis helper)"
