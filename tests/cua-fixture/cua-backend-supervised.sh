#!/bin/sh
# The supervised CUA backend for the M5 Lane B demo. Runs INSIDE the Tart
# guest only, as the unprivileged `cua` user that owns the X session; the
# tunnel-exit-node CUA export starts it (never a person, never on the host).
#
# usage: cua-backend-supervised.sh ADDRESS_FILE [BACKEND]
#        [--m5-c23-test-nonce 12-lowercase-hex-digits |
#         --m5-lost-answer-nonce 12-lowercase-hex-digits]
#
# The export's supervisor reads the backend's address from ADDRESS_FILE and
# refuses anything that is not loopback; the address is observed, never
# configured. So this wrapper picks a free guest-loopback port, starts the
# pinned cua-computer-server on it (through the image's cua-server-start),
# waits until /status answers, and only then publishes 127.0.0.1:PORT
# atomically. Publishing before the server listens would hand the supervisor
# a port that nothing (or something else) is bound to.
#
# The server stays this script's child, in the process group the supervisor
# signals, so the group kill and the deadman sentinel reach it. The optional
# M5-C23 hook is enabled only by the opted-in synthetic demo. It watches one
# nonce-scoped file and signals only this wrapper's own server child. The
# M5 lost-answer hook adds a fixed loopback adapter beside that same backend.
set -eu

address_file="${1:?address file}"
shift
backend="native"
if [ "$#" -gt 0 ]; then
  case "$1" in
    --*) ;;
    *) backend="$1"; shift ;;
  esac
fi

test_nonce=""
lost_answer_nonce=""
if [ "$#" -gt 0 ]; then
  if [ "$#" -ne 2 ]; then
    echo "usage: cua-backend-supervised.sh ADDRESS_FILE [BACKEND] [--m5-c23-test-nonce 12-lowercase-hex-digits | --m5-lost-answer-nonce 12-lowercase-hex-digits]" >&2
    exit 2
  fi
  case "$1" in
    --m5-c23-test-nonce) test_nonce="$2" ;;
    --m5-lost-answer-nonce) lost_answer_nonce="$2" ;;
    *)
      echo "usage: cua-backend-supervised.sh ADDRESS_FILE [BACKEND] [--m5-c23-test-nonce 12-lowercase-hex-digits | --m5-lost-answer-nonce 12-lowercase-hex-digits]" >&2
      exit 2
      ;;
  esac
  nonce_value="$test_nonce$lost_answer_nonce"
  if [ "${#nonce_value}" -ne 12 ]; then
    echo "refusing: invalid M5 CUA test nonce" >&2
    exit 2
  fi
  case "$nonce_value" in
    *[!0-9a-f]*) echo "refusing: invalid M5 CUA test nonce" >&2; exit 2 ;;
  esac
fi

if [ "$(uname -s)" != Linux ] || [ ! -x /usr/local/bin/cua-server-start ]; then
  echo "refusing: cua-backend-supervised.sh runs only inside the cua-golden guest" >&2
  exit 2
fi

test_trigger=""
generation_file=""
lost_arm_file=""
lost_evidence_file=""
if [ -n "$test_nonce" ]; then
  test_trigger="${address_file}.m5-c23-${test_nonce}.trigger"
  generation_file="${address_file}.m5-c23-${test_nonce}.generation"
  if [ -e "$test_trigger" ]; then
    echo "refusing: M5-C23 trigger exists before backend startup" >&2
    exit 2
  fi
  rm -f "$generation_file"
fi
if [ -n "$lost_answer_nonce" ]; then
  lost_arm_file="${address_file}.m5-lost-${lost_answer_nonce}.arm"
  lost_evidence_file="${address_file}.m5-lost-${lost_answer_nonce}.json"
  if [ -e "$lost_arm_file" ] || [ -L "$lost_arm_file" ] || [ -e "$lost_evidence_file" ] || [ -L "$lost_evidence_file" ]; then
    echo "refusing: stale M5 lost-answer arm or evidence exists" >&2
    exit 2
  fi
fi

port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
/usr/local/bin/cua-server-start "${backend}" "${port}" &
server=$!

adapter=""
if [ -n "$lost_answer_nonce" ]; then
  cleanup_lost_children() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ -n "$adapter" ]; then
      kill -TERM "$adapter" 2>/dev/null || true
    fi
    kill -TERM "$server" 2>/dev/null || true
    for _ in $(seq 1 20); do
      server_state="$(ps -o stat= -p "$server" 2>/dev/null || true)"
      server_done=0
      case "$server_state" in ''|*Z*) server_done=1 ;; esac
      adapter_done=1
      if [ -n "$adapter" ]; then
        adapter_state="$(ps -o stat= -p "$adapter" 2>/dev/null || true)"
        case "$adapter_state" in ''|*Z*) adapter_done=1 ;; *) adapter_done=0 ;; esac
      fi
      if [ "$server_done" = 1 ] && [ "$adapter_done" = 1 ]; then
        break
      fi
      sleep 0.1
    done
    if [ -n "$adapter" ]; then
      kill -KILL "$adapter" 2>/dev/null || true
    fi
    kill -KILL "$server" 2>/dev/null || true
    if [ -n "$adapter" ]; then
      wait "$adapter" 2>/dev/null || true
    fi
    wait "$server" 2>/dev/null || true
    exit "$status"
  }
  trap 'cleanup_lost_children' EXIT
  trap 'exit 143' TERM
  trap 'exit 130' INT
fi

up=0
for _ in $(seq 1 120); do
  if ! kill -0 "${server}" 2>/dev/null; then
    echo "cua-backend-supervised: server exited before listening" >&2
    exit 1
  fi
  if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${port}/status"; then
    up=1
    break
  fi
  sleep 0.5
done
[ "${up}" = 1 ] || { kill "${server}" 2>/dev/null; echo "cua-backend-supervised: /status never answered" >&2; exit 1; }

address_port="$port"
if [ -n "$lost_answer_nonce" ]; then
  adapter_port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  if [ "$adapter_port" = "$port" ]; then
    echo "cua-backend-supervised: adapter port collided with backend port" >&2
    exit 1
  fi
  python3 /opt/cua-fixture/cua-lost-answer.py \
    --address-file "$address_file" \
    --nonce "$lost_answer_nonce" \
    --backend-port "$port" \
    --bind-port "$adapter_port" &
  adapter=$!
  adapter_up=0
  for _ in $(seq 1 40); do
    adapter_state="$(ps -o stat= -p "$adapter" 2>/dev/null || true)"
    case "$adapter_state" in ''|*Z*)
      echo "cua-backend-supervised: lost-answer adapter exited before listening" >&2
      exit 1
      ;;
    esac
    if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:${adapter_port}/status"; then
      adapter_up=1
      break
    fi
    sleep 0.5
  done
  [ "$adapter_up" = 1 ] || { echo "cua-backend-supervised: adapter /status never answered" >&2; exit 1; }
  address_port="$adapter_port"
fi

if [ -n "$test_nonce" ]; then
  generation="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  printf '%s\n' "$generation" >"${generation_file}.tmp"
  mv "${generation_file}.tmp" "$generation_file"
fi
printf '127.0.0.1:%s' "${address_port}" >"${address_file}.tmp"
mv "${address_file}.tmp" "${address_file}"

if [ -n "$lost_answer_nonce" ]; then
  exited_child=""
  while :; do
    server_state="$(ps -o stat= -p "$server" 2>/dev/null || true)"
    adapter_state="$(ps -o stat= -p "$adapter" 2>/dev/null || true)"
    case "$server_state" in ''|*Z*) exited_child="server"; break ;; esac
    case "$adapter_state" in ''|*Z*) exited_child="adapter"; break ;; esac
    sleep 0.1
  done
  set +e
  if [ "$exited_child" = "adapter" ]; then
    wait "$adapter"
    child_status=$?
  else
    wait "$server"
    child_status=$?
  fi
  set -e
  exit "$child_status"
fi

if [ -z "$test_nonce" ]; then
  wait "${server}"
  exit $?
fi

triggered=0
while :; do
  if [ -e "$test_trigger" ]; then
    if [ -L "$test_trigger" ] || [ ! -f "$test_trigger" ]; then
      rm -f "$test_trigger"
    else
      trigger_value="$(cat "$test_trigger" 2>/dev/null || true)"
      rm -f "$test_trigger"
      if [ "$trigger_value" = "$test_nonce" ]; then
        # This is deliberately the wrapper's exact child PID, never a process
        # name, guest-wide selector or host-side signal.
        if kill -TERM "${server}" 2>/dev/null; then
          triggered=1
          for _ in $(seq 1 20); do
            server_state="$(ps -o stat= -p "${server}" 2>/dev/null || true)"
            case "$server_state" in ''|*Z*) break ;; esac
            sleep 0.1
          done
          server_state="$(ps -o stat= -p "${server}" 2>/dev/null || true)"
          case "$server_state" in ''|*Z*) ;; *) kill -KILL "${server}" 2>/dev/null || true ;; esac
          break
        fi
      fi
    fi
  fi

  server_state="$(ps -o stat= -p "${server}" 2>/dev/null || true)"
  case "$server_state" in ''|*Z*) break ;; esac
  sleep 0.1
done

set +e
wait "${server}"
server_status=$?
set -e
if [ "${triggered}" = 1 ]; then
  retired_file="${address_file}.m5-c23-${test_nonce}.retired-${generation}"
  printf '%s %s signaled %s\n' "$test_nonce" "$generation" "$server_status" >"${retired_file}.tmp"
  mv "${retired_file}.tmp" "$retired_file"
fi
exit "${server_status}"
