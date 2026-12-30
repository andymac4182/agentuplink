#!/usr/bin/env bash
# Sourced by both CUA demo runners. The caller owns the guest, relay and
# consumer session and supplies gexec to run commands in that guest.
M5_C23_RECOVERY="${M5_C23_RECOVERY:-0}"
case "${M5_C23_RECOVERY}" in
  0|1) ;;
  *) echo "refusing: M5_C23_RECOVERY must be 0 or 1" >&2; exit 2 ;;
esac

c23_same_device() {
  local pid start
  pid="$(gexec sudo -u cua cat "${GD}/client.pid")" || return 1
  [ "$pid" = "$CLIENT_PID" ] || return 1
  start="$(c23_process_start "$pid")" || return 1
  [ "$start" = "$CLIENT_START" ] && gexec sudo -u cua kill -0 "$pid" 2>/dev/null
}

c23_process_start() {
  gexec sudo -u cua python3 -c 'import sys; raw=open("/proc/"+sys.argv[1]+"/stat").read(); print(raw[raw.rfind(")")+2:].split()[19])' "$1"
}

# Retirement can precede the next health probe by 30 seconds. Releasing
# the old grant in that interval would destroy the evidence we need.
# Each invocation stays below the reuse runner's 30-second command bound.
c23_wait_for_replacement() {
  local address_file="$1"
  for _ in 1 2 3; do
    # The guest shell expands its own positional arguments.
    # shellcheck disable=SC2016
    if gexec sudo -u cua bash -c '
      for _ in {1..90}; do
        if [[ -f "$1" ]] && read -r generation <"$1" &&
           [[ "$generation" =~ ^[0-9a-f]{32}$ && "$generation" != "$2" ]] &&
           [[ -f "$3" ]] && [[ "$(cat "$3")" != "$4" ]]; then
          exit 0
        fi
        sleep 0.2
      done
      exit 1
    ' bash "$C23_GENERATION" "$OLD_GENERATION" "$address_file" "$OLD_ADDRESS"; then
      return 0
    fi
    kill -0 "$CONSUMER_PID" 2>/dev/null || break
  done
  return 1
}

run_m5_c23_recovery() {
  local address_file="$1"
  C23_OUT="${OUT}/m5-c23"
  C23_READY="${WORK}/m5-c23.ready"
  C23_GO="${WORK}/m5-c23.go"
  C23_GENERATION="${address_file}.m5-c23-${NONCE}.generation"
  C23_TRIGGER="${address_file}.m5-c23-${NONCE}.trigger"
  C23_VERDICT_PATH="${C23_OUT}/verdict.json"
  mkdir -m 700 "${C23_OUT}" || die "M5-C23 requires a fresh evidence directory"
  gexec sudo -u cua test -f "${address_file}" || die "M5-C23 requires a running supervised backend"

  CLIENT_PID="$(gexec sudo -u cua cat "${GD}/client.pid")"
  [[ "${CLIENT_PID}" =~ ^[0-9]+$ ]] || die "M5-C23 could not identify the existing device process"
  CLIENT_START="$(c23_process_start "$CLIENT_PID")"
  OLD_GENERATION="$(gexec sudo -u cua cat "${C23_GENERATION}")"
  [[ "${OLD_GENERATION}" =~ ^[0-9a-f]{32}$ ]] || die "M5-C23 did not find a valid initial backend generation"
  OLD_ADDRESS="$(gexec sudo -u cua cat "${address_file}")"
  [[ "${OLD_ADDRESS}" =~ ^127\.0\.0\.1:[0-9]+$ ]] || die "M5-C23 initial backend address is not guest loopback"

  log "M5-C23: preparing fixture capture and lease through the authenticated relay"
  python3 "${TOOLS}" run-bounded --timeout 180 python3 "${TOOLS}" m5-c23-recovery \
    --consumer-port "${CONSUMER_PORT}" --device "${DEVICE}" --service "${SERVICE}" \
    --ca "${S}/consumer-ca.pem" --token-file "${S}/token" --state "${S}/state.json" \
    --out "${C23_OUT}" --nonce "${NONCE}" --ready-file "${C23_READY}" --go-file "${C23_GO}" \
    --timeout 90 >"${C23_OUT}/consumer.log" 2>&1 &
  CONSUMER_PID=$!
  for _ in $(seq 1 300); do
    [ -f "${C23_READY}" ] && break
    kill -0 "${CONSUMER_PID}" 2>/dev/null || break
    sleep 0.1
  done
  [ -f "${C23_READY}" ] || die "M5-C23 consumer did not establish its capture and lease"

  log "M5-C23: asking the supervised wrapper to exit only its backend child"
  # The guest shell expands its own positional arguments.
  # shellcheck disable=SC2016
  gexec sudo -u cua bash -c 'set -eu; nonce=$1; trigger=$2; tmp="${trigger}.tmp"; printf "%s\n" "$nonce" >"$tmp"; mv "$tmp" "$trigger"' \
    bash "${NONCE}" "${C23_TRIGGER}"

  C23_RETIRED="${address_file}.m5-c23-${NONCE}.retired-${OLD_GENERATION}"
  set +e
  # The guest shell expands its own positional arguments.
  # shellcheck disable=SC2016
  C23_EXIT_STATUS="$(gexec sudo -u cua bash -c '
    set -eu
    retired=$1; nonce=$2; generation=$3
    for _ in $(seq 1 120); do
      if [ -f "$retired" ]; then
        IFS=" " read -r found_nonce found_generation signaled status <"$retired"
        [ "$found_nonce" = "$nonce" ] && [ "$found_generation" = "$generation" ] && [ "$signaled" = signaled ] || exit 1
        case "$status" in ""|*[!0-9]*) exit 1 ;; esac
        printf "%s\n" "$status"
        exit 0
      fi
      sleep 0.1
    done
    exit 1
  ' bash "${C23_RETIRED}" "${NONCE}" "${OLD_GENERATION}")"
  C23_RETIRE_WAIT_EXIT=$?
  set -e
  RETIREMENT_MATCHES=0
  if [ "${C23_RETIRE_WAIT_EXIT}" = 0 ] && [[ "${C23_EXIT_STATUS}" =~ ^[0-9]+$ ]]; then
    RETIREMENT_MATCHES=1
  fi

  SAME_DEVICE_PROCESS=0
  if [ "$RETIREMENT_MATCHES" = 1 ] && c23_wait_for_replacement "$address_file" && c23_same_device; then
    SAME_DEVICE_PROCESS=1
  fi
  C23_GO_VALUE="${NONCE}"
  [ "${RETIREMENT_MATCHES}" = 1 ] && [ "${SAME_DEVICE_PROCESS}" = 1 ] || C23_GO_VALUE="gate-precondition-failed"
  printf '%s\n' "${C23_GO_VALUE}" >"${C23_GO}.tmp"
  mv "${C23_GO}.tmp" "${C23_GO}"

  set +e
  wait "${CONSUMER_PID}"
  C23_CONSUMER_EXIT=$?
  CONSUMER_PID=""
  set -e

  NEW_GENERATION=""
  NEW_ADDRESS=""
  if NEW_GENERATION="$(gexec sudo -u cua cat "${C23_GENERATION}" 2>/dev/null)"; then :; fi
  if NEW_ADDRESS="$(gexec sudo -u cua cat "${address_file}" 2>/dev/null)"; then :; fi
  c23_same_device || SAME_DEVICE_PROCESS=0

  OLD_ENDPOINT_CLOSED=0
  OLD_PORT="${OLD_ADDRESS##*:}"
  if [[ "${OLD_PORT}" =~ ^[0-9]+$ ]]; then
    OLD_LISTENERS="$(gexec sudo -u cua ss -Hltn "sport = :${OLD_PORT}")"
    if [ -z "${OLD_LISTENERS}" ]; then
      OLD_ENDPOINT_CLOSED=1
    fi
  fi

  [ -f "${C23_OUT}/recovery.json" ] || printf '{"ok":false,"failure":"consumer_evidence_missing"}\n' >"${C23_OUT}/recovery.json"
  python3 - "${C23_OUT}/guest.json" "${NONCE}" "${OLD_GENERATION}" "${NEW_GENERATION}" \
    "${OLD_ADDRESS}" "${NEW_ADDRESS}" "${C23_EXIT_STATUS:-}" "${RETIREMENT_MATCHES}" \
    "${SAME_DEVICE_PROCESS}" "${OLD_ENDPOINT_CLOSED}" <<'C23_GUEST_EVIDENCE'
import json, re, sys
out, nonce, old_generation, new_generation, old_address, new_address = sys.argv[1:7]
status, retired, same, old_endpoint_closed = sys.argv[7:11]
try:
    status = int(status)
except ValueError:
    status = None
evidence = {
    "nonce_scoped": bool(re.fullmatch(r"[0-9a-f]{12}", nonce)),
    "retirement_marker_matches": retired == "1",
    "old_child_exit_status": status,
    "old_generation": old_generation,
    "new_generation": new_generation,
    "old_address": old_address,
    "new_address": new_address,
    "same_device_process": same == "1",
    "old_endpoint_closed": old_endpoint_closed == "1",
}
json.dump(evidence, open(out, "w"), indent=2, sort_keys=True)
C23_GUEST_EVIDENCE
  set +e
  python3 "${TOOLS}" m5-c23-verdict --consumer "${C23_OUT}/recovery.json" \
    --guest "${C23_OUT}/guest.json" --out "${C23_VERDICT_PATH}"
  C23_VERDICT_EXIT=$?
  set -e
  log "M5-C23 consumer exit=${C23_CONSUMER_EXIT} verdict_exit=${C23_VERDICT_EXIT}"
  [ "$C23_CONSUMER_EXIT" = 0 ] && [ "$C23_VERDICT_EXIT" = 0 ] || die "M5-C23 recovery check failed"
}
