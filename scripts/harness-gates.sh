# shellcheck shell=sh
# Shared by the acceptance scripts. Keep the original commands at their call
# sites so the M7 parallel runner and the evidence guard can read them.
gate_script=${0##*/}
gate_script=${gate_script%.sh}
gate_harness=

build_gate_harness() {
  if [ -n "${gate_stage_dir:-}" ]; then
    gate_harness=$(python3 -I -B "$(dirname -- "$0")/build-test-harness.py" \
      --workspace --stage-dir "$gate_stage_dir")
  else
    gate_harness=$(python3 -I -B "$(dirname -- "$0")/build-test-harness.py" --workspace)
  fi
}

require_gate_binaries() {
  if [ ! -f "$gate_harness" ] || [ ! -x "$gate_harness" ]; then
    printf '%s is missing or not executable\n' "${gate_harness:-tunnel-test-harness}"
    return 1
  fi
  gate_binary_dir=${gate_harness%/*}
  case "$gate_harness" in
    *.exe) gate_binary_suffix=.exe ;;
    *) gate_binary_suffix= ;;
  esac
  # Real-process gates discover these binaries beside the harness. An
  # executable harness by itself does not prove Cargo's outputs still exist.
  for gate_binary in tunnel-exit-node tunnel-deadman tunnel-mcp-fixture tunnel-acp-fixture; do
    gate_required="$gate_binary_dir/$gate_binary$gate_binary_suffix"
    if [ ! -f "$gate_required" ] || [ ! -x "$gate_required" ]; then
      printf '%s is missing or not executable\n' "$gate_required"
      return 1
    fi
  done
}

ensure_gate_harness() {
  # Resolve reclaimed artifacts before dispatch only. Never repeat a gate
  # that has already started.
  if gate_missing=$(require_gate_binaries); then
    return 0
  fi
  printf '%s: refreshing workspace binaries: %s\n' "$gate_script" "$gate_missing" >&2
  build_gate_harness
  if gate_missing=$(require_gate_binaries); then
    return 0
  fi
  printf '%s: %s after the workspace build\n' "$gate_script" "$gate_missing" >&2
  return 1
}

gate() {
  echo "$gate_script: $1" >&2
  shift
  if [ "$#" -eq 5 ] && [ "$1" = cargo ] && [ "$2" = build ] &&
     [ "$3" = --locked ] && [ "$4" = --workspace ] && [ "$5" = --bins ]; then
    build_gate_harness
  elif [ "$#" -ge 7 ] && [ "$1" = cargo ] && [ "$2" = run ] &&
       [ "$3" = --locked ] && [ "$4" = -p ] &&
       [ "$5" = tunnel-test-harness ] && [ "$6" = -- ]; then
    shift 6
    ensure_gate_harness
    "$gate_harness" "$@"
  elif [ "$#" -eq 2 ] && [ "$1" = bash ] &&
       [ "$2" = scripts/m7-redis-lane-restart-verify.sh ] && [ -z "${HARNESS_BIN:-}" ]; then
    ensure_gate_harness
    HARNESS_BIN="$gate_harness" "$@"
  else
    # Integration tests can replace a sibling binary with one from a
    # different feature graph. Re-resolve the workspace before its next use.
    if [ "$#" -ge 2 ] && [ "$1" = cargo ] && [ "$2" = test ]; then
      for gate_arg do
        case "$gate_arg" in
          --test|--tests|--test=*) gate_harness=; break ;;
          --) break ;;
        esac
      done
    fi
    "$@"
  fi
}
