# shellcheck shell=sh
# Shared by the acceptance scripts. Keep the original commands at their call
# sites so the M7 parallel runner and the evidence guard can read them.
gate_script=${0##*/}
gate_script=${gate_script%.sh}
gate_harness=

build_gate_harness() {
  gate_harness=$(python3 -I -B "$(dirname -- "$0")/build-test-harness.py" --workspace)
}

ensure_gate_harness() {
  # A managed target may be reclaimed between gates. Resolve it before
  # dispatch only. Never repeat a gate that has already started.
  if [ ! -f "$gate_harness" ] || [ ! -x "$gate_harness" ]; then
    build_gate_harness
  fi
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
