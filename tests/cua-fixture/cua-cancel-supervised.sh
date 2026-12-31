#!/bin/sh
# M5-04 cancellation-only backend supervisor. Runs inside the dedicated Linux
# CUA guest; the normal and process-loss supervisor remains separate.
set -eu

address_file="${1:?address file}"
nonce="${2:?cancellation nonce}"
adapter_script="${3:?guest-local adapter script}"

case "${nonce}" in
  [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]) ;;
  *) echo "refusing: invalid M5 cancellation nonce" >&2; exit 2 ;;
esac
if [ "$(uname -s)" != Linux ] || [ ! -x /usr/local/bin/cua-server-start ]; then
  echo "refusing: M5 cancellation backend runs only inside the synthetic Linux guest" >&2
  exit 2
fi
if [ ! -f "${adapter_script}" ] || [ -L "${adapter_script}" ]; then
  echo "refusing: M5 cancellation adapter is not a guest-local regular file" >&2
  exit 2
fi

arm_file="${address_file}.m5-cancel-${nonce}.arm"
checkpoint_file="${address_file}.m5-cancel-${nonce}.checkpoint"
release_file="${address_file}.m5-cancel-${nonce}.release"
evidence_file="${address_file}.m5-cancel-${nonce}.json"
for path in "${arm_file}" "${checkpoint_file}" "${release_file}" "${evidence_file}"; do
  if [ -e "${path}" ] || [ -L "${path}" ]; then
    echo "refusing: stale M5 cancellation file exists" >&2
    exit 2
  fi
done

backend_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
adapter_port="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
[ "${backend_port}" != "${adapter_port}" ] || exit 1

/usr/local/bin/cua-server-start native "${backend_port}" &
backend_pid=$!
python3 "${adapter_script}" --mode cancel-after-dispatch \
  --address-file "${address_file}" --nonce "${nonce}" \
  --backend-port "${backend_port}" --bind-port "${adapter_port}" &
adapter_pid=$!

cleanup() {
  code=$?
  trap - EXIT HUP INT TERM
  kill -TERM "${adapter_pid}" "${backend_pid}" 2>/dev/null || true
  for _ in $(seq 1 20); do
    backend_state="$(ps -o stat= -p "${backend_pid}" 2>/dev/null || true)"
    adapter_state="$(ps -o stat= -p "${adapter_pid}" 2>/dev/null || true)"
    case "${backend_state}" in ''|*Z*) backend_done=1 ;; *) backend_done=0 ;; esac
    case "${adapter_state}" in ''|*Z*) adapter_done=1 ;; *) adapter_done=0 ;; esac
    [ "${backend_done}" = 1 ] && [ "${adapter_done}" = 1 ] && break
    sleep 0.1
  done
  kill -KILL "${adapter_pid}" "${backend_pid}" 2>/dev/null || true
  wait "${adapter_pid}" 2>/dev/null || true
  wait "${backend_pid}" 2>/dev/null || true
  exit "${code}"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

wait_ready() {
  pid="$1"
  port="$2"
  for _ in $(seq 1 120); do
    kill -0 "${pid}" 2>/dev/null || return 1
    if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${port}/status"; then
      return 0
    fi
    sleep 0.25
  done
  return 1
}

wait_ready "${backend_pid}" "${backend_port}" || {
  echo "M5 cancellation backend did not become ready" >&2
  exit 1
}
wait_ready "${adapter_pid}" "${adapter_port}" || {
  echo "M5 cancellation adapter did not become ready" >&2
  exit 1
}
printf '127.0.0.1:%s' "${adapter_port}" >"${address_file}.tmp"
mv "${address_file}.tmp" "${address_file}"

while :; do
  backend_state="$(ps -o stat= -p "${backend_pid}" 2>/dev/null || true)"
  adapter_state="$(ps -o stat= -p "${adapter_pid}" 2>/dev/null || true)"
  case "${backend_state}" in ''|*Z*) break ;; esac
  case "${adapter_state}" in ''|*Z*) break ;; esac
  sleep 0.1
done
exit 1
